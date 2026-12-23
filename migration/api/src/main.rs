mod config;
mod error;
mod fleet;
mod host_client;
mod pcr_registry;
mod proof;
mod routes;

use std::time::Duration;

use anyhow::Context;
use aws_config::BehaviorVersion;
use std::sync::Arc;
use telemetry_batteries::tracing::middleware::TraceLayer;
use tokio::net::TcpListener;
use world_id_proof_verification_client::JwtAuthProvider;

use di_migration_storage::{JobTable, PcpBucket};

use crate::{
    config::ProofJwtAlgorithm,
    fleet::{DnsResolver, Fleet},
    host_client::HostClient,
    pcr_registry::PcrRegistry,
};

fn verifier(
    config: &config::Config,
    aws_config: &aws_config::SdkConfig,
) -> anyhow::Result<proof::Verifier> {
    let kms = aws_sdk_kms::Client::new(aws_config);
    let key_id = config.proof_jwt_kms_key_id.clone();
    let subject = config.proof_jwt_subject.clone();
    let auth_provider = match config.proof_jwt_algorithm {
        ProofJwtAlgorithm::Es256 => JwtAuthProvider::new(kms, key_id, subject),
        ProofJwtAlgorithm::MlDsa65 => JwtAuthProvider::new_ml_dsa_65(kms, key_id, subject),
    }?;

    let client = world_id_proof_verification_client::Client::new(
        world_id_proof_verification_client::Config {
            host: config.proof_verification_host.clone(),
            timeout: Duration::from_secs(config.proof_verify_timeout_secs),
            pool_max_idle_per_host: config.proof_max_conns,
        },
        std::sync::Arc::new(auth_provider)
            as std::sync::Arc<dyn world_id_proof_verification_client::AuthProvider>,
    )?;
    Ok(proof::Verifier::new(
        config.proof_max_proof_body_bytes,
        config.proof_max_conns,
        std::sync::Arc::new(client),
    ))
}

#[derive(Clone)]
struct AppState {
    jobs: JobTable,
    bucket: PcpBucket,
    pcr_registry: Option<PcrRegistry>,
    biometric_engine_version: Option<String>,
    /// How long presigned upload URLs stay valid.
    presigned_url_ttl: Duration,
    /// How long after init migrate is accepted.
    upload_window: Duration,
    /// How long after migrate an unfinished job counts as timed out.
    job_deadline: Duration,
    /// How long job and lock rows are retained after init.
    job_retention: Duration,
    /// The port every host serves its internal API on.
    host_port: u16,
    verifier: Arc<proof::Verifier>,
    fleet: Arc<Fleet>,
    hosts: HostClient,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _telemetry = di_migration_telemetry::init()?;
    let config = config::Config::from_env()?;
    let aws_config = tokio::time::timeout(
        Duration::from_secs(5),
        aws_config::load_defaults(BehaviorVersion::latest()),
    )
    .await
    .context("timed out loading AWS configuration")?;
    anyhow::ensure!(
        aws_config.region().is_some(),
        "AWS region is not configured"
    );
    let verifier = verifier(&config, &aws_config)?;
    let jobs = JobTable::new(
        aws_sdk_dynamodb::Client::new(&aws_config),
        config.dynamodb_table_name,
    );
    let s3_config = aws_sdk_s3::config::Builder::from(&aws_config)
        .force_path_style(config.s3_force_path_style)
        .build();
    let s3 = aws_sdk_s3::Client::from_conf(s3_config);
    let bucket = PcpBucket::new(s3.clone(), config.pcp_bucket);
    let pcr_registry = config
        .pcr_registry_bucket
        .map(|bucket| PcrRegistry::new(s3, bucket));

    let hosts = HostClient::new().context("failed to build the host client")?;
    let poll_interval = Duration::from_secs(config.capacity_poll_interval_secs);
    let fleet = Arc::new(Fleet::new(
        Arc::new(DnsResolver::new(config.host_service, config.host_port)),
        hosts.clone(),
        // Three missed polls in a row and the fleet's load counts as unknown.
        poll_interval * 3,
        config.admission_threshold_percent,
    ));
    tokio::spawn(Arc::clone(&fleet).run(poll_interval));

    let state = AppState {
        jobs,
        bucket,
        pcr_registry,
        biometric_engine_version: config.biometric_engine_version,
        presigned_url_ttl: config.presigned_url_ttl,
        upload_window: Duration::from_secs(config.upload_window_secs),
        job_deadline: Duration::from_secs(config.job_deadline_secs),
        job_retention: Duration::from_secs(config.job_retention_secs),
        host_port: config.host_port,
        verifier: Arc::new(verifier),
        fleet,
        hosts,
    };
    let listener = TcpListener::bind(config.http_addr)
        .await
        .with_context(|| format!("failed to bind HTTP server to {}", config.http_addr))?;
    let internal_listener = TcpListener::bind(config.internal_http_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind internal HTTP server to {}",
                config.internal_http_addr
            )
        })?;

    // One signal stops both servers; each lets its in-flight requests finish.
    let (stop, _) = tokio::sync::watch::channel(());
    let stopped = |mut receiver: tokio::sync::watch::Receiver<()>| async move {
        let _ = receiver.changed().await;
    };
    let public = axum::serve(
        listener,
        routes::router(state.clone()).layer(TraceLayer::new_for_axum()),
    )
    .with_graceful_shutdown(stopped(stop.subscribe()));
    let internal = axum::serve(
        internal_listener,
        routes::internal_router(state).layer(TraceLayer::new_for_axum()),
    )
    .with_graceful_shutdown(stopped(stop.subscribe()));
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop.send(());
    });

    let (public, internal) = tokio::join!(public, internal);
    public.context("HTTP server failed")?;
    internal.context("internal HTTP server failed")
}

/// Resolves on the first shutdown signal; SIGTERM too, since that is what drains a pod.
/// In-flight requests then finish before the server exits.
async fn shutdown_signal() {
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to install Ctrl-C handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::error!(%error, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = interrupt => tracing::warn!("received Ctrl-C, shutting down"),
        () = terminate => tracing::warn!("received SIGTERM, shutting down"),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{Arc, Mutex},
        time::{Duration, UNIX_EPOCH},
    };

    use async_trait::async_trait;
    use attested_request::{
        Platform,
        sign::Signer,
        test_util::{SoftwareSigner, TestClaims, TestIssuer, test_key},
    };
    use axum::{
        Json, Router,
        body::Body,
        http::{Request, StatusCode, header},
        routing::{get, head, post},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use di_migration_primitives::{
        EnclaveId,
        app_api::DEVICE_KEY_THUMBPRINT,
        host_api::{AttestationResponse, Capacity},
    };
    use di_migration_storage::{JobTable, PcpBucket};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::{
        AppState, fleet::Fleet, host_client::HostClient, pcr_registry::PcrRegistry, proof, routes,
    };

    const CHALLENGE_ID: &str = "0b7f6c1e-6d3a-4f77-9c0d-2a1b9d5e4c31";
    const AMZ_JSON: &str = "application/x-amz-json-1.0";

    fn test_signer() -> SoftwareSigner {
        SoftwareSigner::new(test_key("migration-api-test"), Platform::Android)
    }

    fn test_integrity_token(signer: &SoftwareSigner) -> String {
        TestIssuer::new("https://attestation.example").mint(&TestClaims::valid(
            "migration-api",
            signer.platform(),
            signer.verifying_key(),
            UNIX_EPOCH + Duration::from_secs(1_790_000_000),
        ))
    }

    async fn serve(router: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        address
    }

    fn enclave_id() -> EnclaveId {
        EnclaveId::from_commitment([7; 32])
    }

    /// A host reporting `queued` of `capacity` that attests as [`enclave_id`].
    async fn host(queued: usize, capacity: usize) -> SocketAddr {
        serve(
            Router::new()
                .route(
                    "/capacity",
                    get(move || async move { Json(Capacity { queued, capacity }) }),
                )
                .route(
                    "/attestation",
                    get(|| async {
                        Json(AttestationResponse {
                            enclave_id: enclave_id(),
                            attestation: "attestation".to_owned(),
                            enclave_public_key: "enclave-key".to_owned(),
                            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        })
                    }),
                ),
        )
        .await
    }

    /// `DynamoDB` that accepts every write and records the request bodies.
    async fn dynamodb(seen: Arc<Mutex<Vec<serde_json::Value>>>) -> SocketAddr {
        serve(Router::new().route(
            "/",
            post(move |body: String| async move {
                seen.lock()
                    .unwrap()
                    .push(serde_json::from_str(&body).unwrap());
                ([(header::CONTENT_TYPE, AMZ_JSON)], "{}")
            }),
        ))
        .await
    }

    /// `DynamoDB` that refuses the lock because the `sub` has an active job.
    /// `DynamoDB` where the `sub` already holds the job `current`: a plain create is refused,
    /// reads serve `current`, and a replacement is accepted and recorded.
    async fn dynamodb_with_active_job(
        current: serde_json::Value,
        replacements: Arc<Mutex<Vec<serde_json::Value>>>,
    ) -> SocketAddr {
        serve(Router::new().route(
            "/",
            post(move |headers: axum::http::HeaderMap, body: String| async move {
                let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                let target = headers["x-amz-target"].to_str().unwrap();
                if target.ends_with("GetItem") {
                    let id = body["Key"]["id"]["S"].as_str().unwrap();
                    let item = if id.starts_with("sub#") {
                        serde_json::json!({"id": {"S": id}, "job_id": {"S": JOB_ID}, "active_until": {"N": "0"}})
                    } else {
                        current.clone()
                    };
                    return (StatusCode::OK, [(header::CONTENT_TYPE, AMZ_JSON)], serde_json::json!({"Item": item}).to_string());
                }
                if body["TransactItems"].as_array().unwrap().len() == 2 {
                    return (
                        StatusCode::BAD_REQUEST,
                        [(header::CONTENT_TYPE, AMZ_JSON)],
                        r#"{"__type":"com.amazonaws.dynamodb.v20120810#TransactionCanceledException","message":"canceled","CancellationReasons":[{"Code":"None"},{"Code":"ConditionalCheckFailed"}]}"#.to_owned(),
                    );
                }
                replacements.lock().unwrap().push(body);
                (StatusCode::OK, [(header::CONTENT_TYPE, AMZ_JSON)], "{}".to_owned())
            }),
        ))
        .await
    }

    fn job_table(endpoint: &str) -> JobTable {
        let config = aws_sdk_dynamodb::Config::builder()
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .behavior_version(aws_config::BehaviorVersion::latest())
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "test", "test", None, None, "test",
            ))
            .endpoint_url(endpoint)
            .retry_config(aws_sdk_dynamodb::config::retry::RetryConfig::disabled())
            .build();
        JobTable::new(
            aws_sdk_dynamodb::Client::from_conf(config),
            "test-table".to_owned(),
        )
    }

    /// Presigning is offline, so this client signs URLs even though the endpoint is unreachable.
    fn unavailable_bucket() -> PcpBucket {
        let config = aws_sdk_s3::Config::builder()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .behavior_version(aws_config::BehaviorVersion::latest())
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "test",
            ))
            .endpoint_url("http://127.0.0.1:9")
            .force_path_style(true)
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .build();
        PcpBucket::new(
            aws_sdk_s3::Client::from_conf(config),
            "test-bucket".to_owned(),
        )
    }

    fn verifier(accepted: bool) -> Arc<proof::Verifier> {
        Arc::new(proof::Verifier::new(
            1 << 20,
            16,
            Arc::new(MockVerifier {
                accepted,
                seen: Mutex::new(Vec::new()),
            }),
        ))
    }

    struct Fixed(Vec<SocketAddr>);

    #[async_trait]
    impl crate::fleet::Resolver for Fixed {
        async fn resolve(&self) -> Result<Vec<SocketAddr>, String> {
            Ok(self.0.clone())
        }
    }

    fn fleet(hosts: Vec<SocketAddr>) -> Arc<Fleet> {
        Arc::new(Fleet::new(
            Arc::new(Fixed(hosts)),
            HostClient::new().unwrap(),
            Duration::from_secs(15),
            70,
        ))
    }

    /// Every dependency unreachable and an unpolled, empty fleet.
    fn unavailable_state() -> AppState {
        AppState {
            jobs: job_table("http://127.0.0.1:9"),
            bucket: unavailable_bucket(),
            pcr_registry: None,
            biometric_engine_version: None,
            presigned_url_ttl: Duration::from_secs(300),
            upload_window: Duration::from_secs(420),
            job_deadline: Duration::from_secs(600),
            job_retention: Duration::from_secs(14 * 24 * 60 * 60),
            host_port: 9,
            verifier: verifier(true),
            fleet: fleet(Vec::new()),
            hosts: HostClient::new().unwrap(),
        }
    }

    /// A polled fleet of `hosts` and a `DynamoDB` at `dynamodb`.
    async fn state(hosts: Vec<SocketAddr>, dynamodb: SocketAddr) -> AppState {
        let state = AppState {
            jobs: job_table(&format!("http://{dynamodb}")),
            fleet: fleet(hosts),
            ..unavailable_state()
        };
        state.fleet.refresh().await;
        state
    }

    fn init_request(device_key: Option<&str>, sub: &str, proof: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri("/v1/init-migration")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(key) = device_key {
            request = request.header(DEVICE_KEY_THUMBPRINT, key);
        }
        request
            .body(Body::from(
                serde_json::json!({"sub": sub, "proof": proof, "challenge_id": CHALLENGE_ID})
                    .to_string(),
            ))
            .unwrap()
    }

    fn valid_init() -> Request<Body> {
        init_request(Some("device-key"), "test-sub", "YQ==")
    }

    async fn json(response: axum::response::Response) -> serde_json::Value {
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    async fn error_code(response: axum::response::Response) -> String {
        json(response).await["error"]["code"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn init_admits_places_and_pins_the_job() {
        let host = host(0, 4).await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut state = state(vec![host], dynamodb(Arc::clone(&writes)).await).await;
        state.job_retention = Duration::from_secs(3600);

        let response = routes::router(state).oneshot(valid_init()).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json(response).await;
        assert_eq!(body["enclave_id"], enclave_id().as_str());
        assert_eq!(body["attestation"], "attestation");
        assert_eq!(body["enclave_public_key"], "enclave-key");
        assert!(body.get("approved_pcr_registry").is_none());
        let upload_url = body["upload_url"].as_str().unwrap();
        assert!(
            upload_url.starts_with("http://127.0.0.1:9/test-bucket/pcp/")
                && upload_url.contains("X-Amz-Signature="),
            "{upload_url}"
        );

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1, "one transaction: job row and lock");
        let job = &writes[0]["TransactItems"][0]["Put"]["Item"];
        assert_eq!(job["attested_key_thumbprint"]["S"], "device-key");
        assert!(job.get("device_public_key").is_none());
        assert_eq!(job["host_ip"]["S"], "127.0.0.1");
        assert_eq!(job["enclave_id"]["S"], enclave_id().as_str());
        let lock = &writes[0]["TransactItems"][1]["Put"]["Item"];
        let created_at: u64 = job["created_at"]["N"].as_str().unwrap().parse().unwrap();
        let expected_ttl = (created_at + 3600).to_string();
        assert_eq!(job["ttl"]["N"], expected_ttl);
        assert_eq!(lock["ttl"]["N"], expected_ttl);
        let active_until: u64 = lock["active_until"]["N"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            active_until,
            created_at + 420,
            "the lock lasts the upload window"
        );
        assert_eq!(body["migrate_by"], active_until);
    }

    const REGISTRY_JSON: &[u8] = b" { \"approved_builds\": [] }\n";
    const BUNDLE_JSON: &[u8] = b"{ \"verificationMaterial\": {} }\n";
    const REGISTRY_REVISION: &str =
        "dd8c42f37367bb344dc039cc16408807c0b847571d5618fb5256947e56cd952a";

    async fn registry_s3(registry: &'static [u8], bundle: Option<&'static [u8]>) -> PcrRegistry {
        let pointer = Router::new()
            .route(
                "/registry-bucket/current.json",
                get(|| async { Json(serde_json::json!({"revision": REGISTRY_REVISION})) }),
            )
            .route(
                &format!("/registry-bucket/revisions/{REGISTRY_REVISION}/approved-pcrs.json"),
                get(move || async move { registry }),
            )
            .route(
                &format!(
                    "/registry-bucket/revisions/{REGISTRY_REVISION}/approved-pcrs.sigstore.json"
                ),
                get(move || async move { bundle.ok_or(StatusCode::NOT_FOUND) }),
            );
        PcrRegistry::new(
            s3_client(serve(pointer).await),
            "registry-bucket".to_owned(),
        )
    }

    #[tokio::test]
    async fn init_returns_the_exact_registry_and_bundle_from_current() {
        let state = AppState {
            pcr_registry: Some(registry_s3(REGISTRY_JSON, Some(BUNDLE_JSON)).await),
            ..state(vec![host(0, 4).await], dynamodb(Arc::default()).await).await
        };
        let response = routes::router(state).oneshot(valid_init()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json(response).await;
        let approval = &body["approved_pcr_registry"];
        assert_eq!(
            STANDARD
                .decode(approval["registry"].as_str().unwrap())
                .unwrap(),
            REGISTRY_JSON
        );
        assert_eq!(
            STANDARD
                .decode(approval["bundle"].as_str().unwrap())
                .unwrap(),
            BUNDLE_JSON
        );
    }

    #[tokio::test]
    async fn a_missing_or_mismatched_registry_artifact_fails_init_before_any_write() {
        for (registry, bundle) in [(REGISTRY_JSON, None), (&b"{}"[..], Some(BUNDLE_JSON))] {
            let writes = Arc::new(Mutex::new(Vec::new()));
            let state = AppState {
                pcr_registry: Some(registry_s3(registry, bundle).await),
                ..state(vec![host(0, 4).await], dynamodb(Arc::clone(&writes)).await).await
            };
            let response = routes::router(state).oneshot(valid_init()).await.unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error_code(response).await, "unavailable");
            assert!(writes.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn init_without_a_device_key_is_rejected() {
        let response = routes::router(unavailable_state())
            .oneshot(init_request(None, "test-sub", "YQ=="))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error_code(response).await, "invalid_device_key");
    }

    #[tokio::test]
    async fn requests_without_an_attested_key_thumbprint_are_rejected() {
        for mut request in [
            valid_init(),
            migrations_request("POST", "device-key"),
            migrations_request("GET", "device-key"),
        ] {
            request.headers_mut().remove(DEVICE_KEY_THUMBPRINT);
            let response = routes::router(unavailable_state())
                .oneshot(request)
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(error_code(response).await, "invalid_device_key");
        }
    }

    #[tokio::test]
    async fn both_versions_require_an_attested_device_key() {
        let router = routes::router(AppState {
            biometric_engine_version: Some("engine-v2.20.0".to_owned()),
            ..unavailable_state()
        });
        for key in [None, Some(" "), Some("device-key")] {
            let mut request = Request::builder().uri("/v1/version");
            if let Some(key) = key {
                request = request.header(DEVICE_KEY_THUMBPRINT, key);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();

            if key == Some("device-key") {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(
                    json(response).await,
                    serde_json::json!({
                        "api_version": env!("CARGO_PKG_VERSION"),
                        "biometric_engine_version": "engine-v2.20.0",
                    })
                );
            } else {
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                assert_eq!(error_code(response).await, "invalid_device_key");
            }
        }
    }

    #[tokio::test]
    async fn an_unconfigured_biometric_engine_version_is_unavailable() {
        let response = routes::router(unavailable_state())
            .oneshot(
                Request::builder()
                    .uri("/v1/version")
                    .header(DEVICE_KEY_THUMBPRINT, "device-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            error_code(response).await,
            "biometric_engine_version_unavailable"
        );
    }

    /// Hosts at the admission threshold take no jobs; the app backs off for a jittered while.
    #[tokio::test]
    async fn a_full_fleet_answers_at_capacity() {
        let state = state(vec![host(3, 4).await], dynamodb(Arc::default()).await).await;

        let response = routes::router(state).oneshot(valid_init()).await.unwrap();

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = response.headers()[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((30..=60).contains(&retry_after), "{retry_after}");
        assert_eq!(error_code(response).await, "at_capacity");
    }

    #[tokio::test]
    async fn an_unknown_fleet_admits_nothing() {
        let response = routes::router(unavailable_state())
            .oneshot(valid_init())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error_code(response).await, "capacity_unknown");
    }

    #[tokio::test]
    async fn a_second_init_for_a_running_or_foreign_job_is_in_progress() {
        let mut foreign = job_row("created", now(), &[]);
        foreign["attested_key_thumbprint"] = serde_json::json!({"S": "other-device"});
        for current in [job_row("migrating", now(), &[]), foreign] {
            let replacements = Arc::new(Mutex::new(Vec::new()));
            let dynamodb = dynamodb_with_active_job(current, Arc::clone(&replacements)).await;
            let state = state(vec![host(0, 4).await], dynamodb).await;

            let response = routes::router(state).oneshot(valid_init()).await.unwrap();

            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert_eq!(error_code(response).await, "migration_in_progress");
            assert!(replacements.lock().unwrap().is_empty());
        }
    }

    /// An app that lost its init response, or never uploaded, starts over with a new job.
    #[tokio::test]
    async fn a_second_init_replaces_the_device_s_unclaimed_job() {
        let replacements = Arc::new(Mutex::new(Vec::new()));
        let dynamodb =
            dynamodb_with_active_job(job_row("created", now(), &[]), Arc::clone(&replacements))
                .await;
        let state = state(vec![host(0, 4).await], dynamodb).await;

        let response = routes::router(state).oneshot(valid_init()).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(json(response).await["upload_url"].is_string());
        let replacements = replacements.lock().unwrap();
        assert_eq!(replacements.len(), 1);
        let lock = &replacements[0]["TransactItems"][1]["Put"];
        assert_eq!(lock["ExpressionAttributeValues"][":previous"]["S"], JOB_ID);
    }

    /// The host was polled but stops answering before init asks it to attest.
    #[tokio::test]
    async fn a_silent_host_fails_init_before_any_write() {
        let only_capacity = serve(Router::new().route(
            "/capacity",
            get(|| async {
                Json(Capacity {
                    queued: 0,
                    capacity: 4,
                })
            }),
        ))
        .await;
        let writes = Arc::new(Mutex::new(Vec::new()));
        let state = state(vec![only_capacity], dynamodb(Arc::clone(&writes)).await).await;

        let response = routes::router(state).oneshot(valid_init()).await.unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(writes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn init_rejects_a_blank_sub() {
        let response = routes::router(unavailable_state())
            .oneshot(init_request(Some("device-key"), "   ", "YQ=="))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error_code(response).await, "invalid_sub");
    }

    #[tokio::test]
    async fn init_reports_a_missing_proof() {
        let response = routes::router(unavailable_state())
            .oneshot(init_request(Some("device-key"), "test-sub", ""))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error_code(response).await, "proof_missing");
    }

    #[tokio::test]
    async fn init_reports_a_verification_service_failure() {
        let state = AppState {
            verifier: Arc::new(proof::Verifier::new(1 << 20, 16, Arc::new(FailingVerifier))),
            ..unavailable_state()
        };
        let response = routes::router(state).oneshot(valid_init()).await.unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error_code(response).await, "verification_error");
    }

    #[tokio::test]
    async fn a_rejected_proof_is_forbidden() {
        let state = AppState {
            verifier: verifier(false),
            ..unavailable_state()
        };
        let response = routes::router(state).oneshot(valid_init()).await.unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(error_code(response).await, "verification_failed");
    }

    /// The client sends the proof fields and the device key header the API expects.
    #[tokio::test]
    async fn the_client_round_trips_init() {
        let mock = Arc::new(MockVerifier {
            accepted: true,
            seen: Mutex::new(Vec::new()),
        });
        let state = AppState {
            verifier: Arc::new(proof::Verifier::new(
                1 << 20,
                16,
                Arc::clone(&mock)
                    as Arc<dyn world_id_proof_verification_client::ProofVerificationClient>,
            )),
            ..state(vec![host(0, 4).await], dynamodb(Arc::default()).await).await
        };
        let api = serve(routes::router(state)).await;

        let signer = Arc::new(test_signer());
        let token = test_integrity_token(&signer);
        let response = di_migration_client::MigrationApiClient::with_http_client(
            &format!("http://{api}").parse().unwrap(),
            reqwest::Client::new(),
        )
        .unwrap()
        .with_attested_key_thumbprint("device-key")
        .init_migration(
            &token,
            &signer,
            "test-sub",
            "0xa100ff00deadbeef",
            CHALLENGE_ID,
        )
        .await
        .unwrap();

        assert_eq!(response.enclave_id, enclave_id());
        let seen = mock.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].challenge_id.to_string(), CHALLENGE_ID);
        assert_eq!(seen[0].credential_sub, "test-sub");
        assert_eq!(seen[0].proof, "0xa100ff00deadbeef");
    }

    /// Internal routes must not be reachable through the public listener.
    #[tokio::test]
    async fn the_public_router_does_not_serve_internal_routes() {
        let response = routes::router(unavailable_state())
            .oneshot(
                Request::builder()
                    .uri("/internal/capacity")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// The scheduler pauses on an error, so an unknown fleet must not read as zero capacity.
    #[tokio::test]
    async fn capacity_is_unavailable_until_the_fleet_is_polled() {
        let response = routes::internal_router(unavailable_state())
            .oneshot(
                Request::builder()
                    .uri("/internal/capacity")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error_code(response).await, "capacity_unknown");
    }

    #[tokio::test]
    async fn capacity_reports_the_polled_fleet() {
        let state = state(vec![host(1, 4).await], dynamodb(Arc::default()).await).await;

        let response = routes::internal_router(state)
            .oneshot(
                Request::builder()
                    .uri("/internal/capacity")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json(response).await,
            serde_json::json!({"queued": 1, "capacity": 4, "open_slots": 2})
        );
    }

    #[tokio::test]
    async fn probes_when_dependencies_are_unavailable() {
        for (path, expected) in [
            ("/healthz", StatusCode::OK),
            ("/readyz", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let response = routes::router(unavailable_state())
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path}");
        }
    }

    #[tokio::test]
    async fn readiness_fails_when_only_the_bucket_is_unavailable() {
        let table = serve(Router::new().route(
            "/",
            post(|| async {
                (
                    [(header::CONTENT_TYPE, AMZ_JSON)],
                    r#"{"Table":{"TableName":"test-table","TableStatus":"ACTIVE"}}"#,
                )
            }),
        ))
        .await;
        let state = AppState {
            jobs: job_table(&format!("http://{table}")),
            ..unavailable_state()
        };
        assert!(state.jobs.check_ready().await.is_ok());

        let response = routes::router(state)
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    struct FailingVerifier;

    #[async_trait]
    impl world_id_proof_verification_client::ProofVerificationClient for FailingVerifier {
        async fn verify(
            &self,
            _request: world_id_proof_verification_client::VerificationRequest,
        ) -> Result<(), world_id_proof_verification_client::VerificationError> {
            Err(world_id_proof_verification_client::VerificationError::Unauthorized)
        }
    }

    struct MockVerifier {
        accepted: bool,
        seen: Mutex<Vec<world_id_proof_verification_client::VerificationRequest>>,
    }

    #[async_trait]
    impl world_id_proof_verification_client::ProofVerificationClient for MockVerifier {
        async fn verify(
            &self,
            request: world_id_proof_verification_client::VerificationRequest,
        ) -> Result<(), world_id_proof_verification_client::VerificationError> {
            self.seen.lock().unwrap().push(request);
            if self.accepted {
                Ok(())
            } else {
                Err(world_id_proof_verification_client::VerificationError::Rejected)
            }
        }
    }

    /// The stored job the fake table serves, and every write it receives.
    #[derive(Default)]
    struct Table {
        job: Option<serde_json::Value>,
        writes: Vec<serde_json::Value>,
        write_status: Option<StatusCode>,
        latest_job_id: Option<&'static str>,
        job_after_lost_claim: Option<(&'static str, serde_json::Value)>,
    }

    const JOB_ID: &str = "3f0c5e2a-8a51-4c47-9d8e-0b9f3c1d2e4a";

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// A job row as `DynamoDB` returns it.
    fn job_row(
        status: &str,
        created_at: u64,
        extra: &[(&str, serde_json::Value)],
    ) -> serde_json::Value {
        let mut row = serde_json::json!({
            "id": {"S": format!("job#{JOB_ID}")},
            "status": {"S": status},
            "attested_key_thumbprint": {"S": "device-key"},
            "host_ip": {"S": "127.0.0.1"},
            "enclave_id": {"S": enclave_id().as_str()},
            "created_at": {"N": created_at.to_string()},
        });
        for (key, value) in extra {
            row[*key] = value.clone();
        }
        row
    }

    /// `DynamoDB` serving the `sub`'s lock and `table.job`.
    async fn job_dynamodb(table: Arc<Mutex<Table>>) -> SocketAddr {
        serve(Router::new().route(
            "/",
            post(
                move |headers: axum::http::HeaderMap, body: String| async move {
                    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
                    let target = headers["x-amz-target"].to_str().unwrap().to_owned();
                    let mut table = table.lock().unwrap();
                    let reply = if target.ends_with("GetItem") {
                        let id = body["Key"]["id"]["S"].as_str().unwrap();
                        match (&table.job, id.starts_with("sub#")) {
                            (None, _) => serde_json::json!({}),
                            (Some(_), true) => serde_json::json!({"Item": {
                                "id": {"S": id},
                                "job_id": {"S": table.latest_job_id.unwrap_or(JOB_ID)},
                                "active_until": {"N": "0"},
                            }}),
                            (Some(job), false) if job["id"]["S"] == id => {
                                serde_json::json!({"Item": job})
                            }
                            (Some(_), false) => serde_json::json!({}),
                        }
                    } else {
                        table.writes.push(body);
                        if let Some((id, mut current)) = table.job_after_lost_claim.take() {
                            table.latest_job_id = Some(id);
                            current["id"] = serde_json::json!({"S": format!("job#{id}")});
                            table.job = Some(current);
                            return (
                                StatusCode::BAD_REQUEST,
                                [(header::CONTENT_TYPE, AMZ_JSON)],
                                serde_json::json!({
                                    "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
                                    "CancellationReasons": [{"Code": "ConditionalCheckFailed"}, {"Code": "None"}],
                                }).to_string(),
                            );
                        }
                        serde_json::json!({})
                    };
                    let status = if target.ends_with("GetItem") {
                        StatusCode::OK
                    } else {
                        table.write_status.unwrap_or(StatusCode::OK)
                    };
                    (
                        status,
                        [(header::CONTENT_TYPE, AMZ_JSON)],
                        reply.to_string(),
                    )
                },
            ),
        ))
        .await
    }

    fn bucket(endpoint: SocketAddr) -> PcpBucket {
        PcpBucket::new(s3_client(endpoint), "test-bucket".to_owned())
    }

    fn s3_client(endpoint: SocketAddr) -> aws_sdk_s3::Client {
        let config = aws_sdk_s3::Config::builder()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .behavior_version(aws_config::BehaviorVersion::latest())
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "test", "test", None, None, "test",
            ))
            .endpoint_url(format!("http://{endpoint}"))
            .force_path_style(true)
            .retry_config(aws_sdk_s3::config::retry::RetryConfig::disabled())
            .build();
        aws_sdk_s3::Client::from_conf(config)
    }

    /// A host whose `/jobs` answers `status` with error `code`, recording each request.
    async fn jobs_host(
        status: StatusCode,
        code: &'static str,
        seen: Arc<Mutex<Vec<serde_json::Value>>>,
    ) -> SocketAddr {
        serve(Router::new().route(
            "/jobs",
            post(move |Json(body): Json<serde_json::Value>| async move {
                seen.lock().unwrap().push(body);
                (
                    status,
                    Json(serde_json::json!({
                        "allowRetry": false,
                        "error": {"code": code, "message": ""},
                    })),
                )
            }),
        ))
        .await
    }

    /// State for one stored `job`, an S3 answering uploads with `uploaded`, and a host.
    async fn migration_state(
        job: Option<serde_json::Value>,
        uploaded: StatusCode,
        host: SocketAddr,
    ) -> (AppState, Arc<Mutex<Table>>) {
        let table = Arc::new(Mutex::new(Table {
            job,
            ..Table::default()
        }));
        let state = AppState {
            jobs: job_table(&format!(
                "http://{}",
                job_dynamodb(Arc::clone(&table)).await
            )),
            bucket: bucket(
                serve(Router::new().route(
                    &format!("/test-bucket/pcp/{JOB_ID}"),
                    head(move || async move { uploaded }),
                ))
                .await,
            ),
            host_port: host.port(),
            ..unavailable_state()
        };
        (state, table)
    }

    fn migrations_request(method: &str, device_key: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri("/v1/migrations/test-sub")
            .header(DEVICE_KEY_THUMBPRINT, device_key)
            .body(Body::empty())
            .unwrap()
    }

    fn acknowledgement_request(device_key: &str) -> Request<Body> {
        let mut request = migrations_request("POST", device_key);
        *request.uri_mut() = "/v1/migrations/test-sub/ack".parse().unwrap();
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        *request.body_mut() = Body::from(serde_json::json!({"job_id": JOB_ID}).to_string());
        request
    }

    #[tokio::test]
    async fn acknowledgement_checks_ownership_and_requires_a_migrated_job() {
        let host = "127.0.0.1:9".parse().unwrap();
        for (row, key, status, code) in [
            (None, "device-key", StatusCode::NOT_FOUND, "not_found"),
            (
                Some(job_row(
                    "migrated",
                    now(),
                    &[("signup_id", serde_json::json!({"S": "new-signup-id"}))],
                )),
                "",
                StatusCode::BAD_REQUEST,
                "invalid_device_key",
            ),
            (
                Some(job_row(
                    "migrated",
                    now(),
                    &[("signup_id", serde_json::json!({"S": "new-signup-id"}))],
                )),
                "other-key",
                StatusCode::FORBIDDEN,
                "device_key_mismatch",
            ),
            (
                Some(job_row("created", now(), &[])),
                "device-key",
                StatusCode::CONFLICT,
                "migration_in_progress",
            ),
            (
                Some(job_row(
                    "migrating",
                    now(),
                    &[("deadline", serde_json::json!({"N": "0"}))],
                )),
                "device-key",
                StatusCode::CONFLICT,
                "migration_in_progress",
            ),
            (
                Some(job_row("failed", now(), &[])),
                "device-key",
                StatusCode::CONFLICT,
                "invalid_state",
            ),
        ] {
            let (state, table) = migration_state(row, StatusCode::OK, host).await;
            let response = routes::router(state)
                .oneshot(acknowledgement_request(key))
                .await
                .unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(error_code(response).await, code);
            assert!(table.lock().unwrap().writes.is_empty());
        }
    }

    #[tokio::test]
    async fn acknowledgement_rejects_a_stale_or_malformed_job_id() {
        let (state, table) = migration_state(
            Some(job_row(
                "migrated",
                now(),
                &[("signup_id", serde_json::json!({"S": "new-signup-id"}))],
            )),
            StatusCode::OK,
            "127.0.0.1:9".parse().unwrap(),
        )
        .await;
        let router = routes::router(state);
        for (job_id, expected) in [
            (
                "00000000-0000-0000-0000-000000000000",
                StatusCode::NOT_FOUND,
            ),
            ("not-a-uuid", StatusCode::UNPROCESSABLE_ENTITY),
            ("", StatusCode::UNPROCESSABLE_ENTITY),
        ] {
            let mut request = acknowledgement_request("device-key");
            *request.body_mut() = Body::from(serde_json::json!({"job_id": job_id}).to_string());
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
        }
        let mut request = acknowledgement_request("device-key");
        *request.body_mut() = Body::from("{}");
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(table.lock().unwrap().writes.is_empty());
    }

    #[tokio::test]
    async fn acknowledgement_reads_the_requested_job_instead_of_the_latest_job() {
        let (mut state, table) = migration_state(
            Some(job_row("migrated", now(), &[])),
            StatusCode::OK,
            "127.0.0.1:9".parse().unwrap(),
        )
        .await;
        table.lock().unwrap().latest_job_id = Some("00000000-0000-0000-0000-000000000000");
        state.bucket =
            bucket(serve(Router::new().fallback(|| async { StatusCode::NO_CONTENT })).await);
        let router = routes::router(state);
        let rejected = router
            .clone()
            .oneshot(acknowledgement_request("other-key"))
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
        assert!(table.lock().unwrap().writes.is_empty());
        let response = router
            .oneshot(acknowledgement_request("device-key"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let table = table.lock().unwrap();
        assert_eq!(
            table.writes[0]["TransactItems"][0]["Update"]["Key"]["id"]["S"],
            format!("job#{JOB_ID}")
        );
    }

    #[tokio::test]
    async fn acknowledgement_retries_partial_deletion_before_recording_success() {
        let (mut state, table) = migration_state(
            Some(job_row(
                "migrated",
                now(),
                &[("signup_id", serde_json::json!({"S": "new-signup-id"}))],
            )),
            StatusCode::OK,
            "127.0.0.1:9".parse().unwrap(),
        )
        .await;
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&deleted);
        let job_table = Arc::clone(&table);
        state.bucket = bucket(
            serve(
                Router::new()
                    .route(
                        &format!("/test-bucket/result/debug-report/{JOB_ID}"),
                        head(|| async { StatusCode::NOT_FOUND }),
                    )
                    .fallback(move |request: Request<Body>| {
                        let recorder = Arc::clone(&recorder);
                        let job_table = Arc::clone(&job_table);
                        async move {
                            assert_eq!(request.method(), "DELETE");
                            assert!(
                                job_table.lock().unwrap().writes.is_empty(),
                                "delete before acknowledging"
                            );
                            let mut deleted = recorder.lock().unwrap();
                            deleted.push(request.uri().path().to_owned());
                            if deleted.len() == 2 {
                                StatusCode::INTERNAL_SERVER_ERROR
                            } else {
                                StatusCode::NO_CONTENT
                            }
                        }
                    }),
            )
            .await,
        );
        let router = routes::router(state);
        let failed = router
            .clone()
            .oneshot(acknowledgement_request("device-key"))
            .await
            .unwrap();
        assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(table.lock().unwrap().writes.is_empty());
        let success = router
            .clone()
            .oneshot(acknowledgement_request("device-key"))
            .await
            .unwrap();
        assert_eq!(success.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            *deleted.lock().unwrap(),
            [
                format!("/test-bucket/pcp/{JOB_ID}"),
                format!("/test-bucket/result/{JOB_ID}"),
                format!("/test-bucket/pcp/{JOB_ID}"),
                format!("/test-bucket/result/{JOB_ID}"),
            ]
        );
        {
            let mut table = table.lock().unwrap();
            let update = &table.writes[0]["TransactItems"][0]["Update"];
            assert_eq!(
                update["ExpressionAttributeValues"][":acknowledged"]["BOOL"],
                true
            );
            // Reflect the successful write in the fake table's subsequent reads.
            table.job.as_mut().unwrap()["acknowledged"] = serde_json::json!({"BOOL": true});
        }
        let repeated = router
            .clone()
            .oneshot(acknowledgement_request("device-key"))
            .await
            .unwrap();
        assert_eq!(repeated.status(), StatusCode::NO_CONTENT);
        assert_eq!(deleted.lock().unwrap().len(), 4);
        assert_eq!(table.lock().unwrap().writes.len(), 1);
        let denied = router
            .clone()
            .oneshot(migrations_request("GET", "other-key"))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let response = router
            .oneshot(migrations_request("GET", "device-key"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let status = json(response).await;
        assert_eq!(status["acknowledged"], true);
        assert_eq!(status["status"], "migrated");
        assert!(status.get("error").is_none());
        assert!(status.get("download_url").is_none());
        assert!(status.get("download_expires_at").is_none());
        assert!(status.get("debug_report_url").is_none());
        assert!(status.get("debug_report_expires_at").is_none());
    }

    #[tokio::test]
    async fn acknowledgement_surfaces_a_failed_table_write_and_can_be_retried() {
        let (mut state, table) = migration_state(
            Some(job_row(
                "migrated",
                now(),
                &[("signup_id", serde_json::json!({"S": "new-signup-id"}))],
            )),
            StatusCode::OK,
            "127.0.0.1:9".parse().unwrap(),
        )
        .await;
        state.bucket =
            bucket(serve(Router::new().fallback(|| async { StatusCode::NO_CONTENT })).await);
        table.lock().unwrap().write_status = Some(StatusCode::INTERNAL_SERVER_ERROR);
        let router = routes::router(state);
        let failed = router
            .clone()
            .oneshot(acknowledgement_request("device-key"))
            .await
            .unwrap();
        assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            table
                .lock()
                .unwrap()
                .job
                .as_ref()
                .unwrap()
                .get("acknowledged")
                .is_none()
        );
        table.lock().unwrap().write_status = None;
        let success = router
            .oneshot(acknowledgement_request("device-key"))
            .await
            .unwrap();
        assert_eq!(success.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn migrate_claims_then_dispatches_the_uploaded_job() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let host = jobs_host(StatusCode::ACCEPTED, "", Arc::clone(&seen)).await;
        let (state, table) =
            migration_state(Some(job_row("created", now(), &[])), StatusCode::OK, host).await;

        let response = routes::router(state)
            .oneshot(migrations_request("POST", "device-key"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = json(response).await;
        assert_eq!(body["status"], "migrating");
        let deadline = body["deadline"].as_u64().unwrap();
        assert!(deadline >= now() + 599, "{deadline}");

        let table = table.lock().unwrap();
        assert_eq!(table.writes.len(), 1, "only the claim");
        let claim = &table.writes[0]["TransactItems"][0]["Update"];
        assert_eq!(
            claim["ExpressionAttributeValues"][":deadline"]["N"],
            deadline.to_string()
        );

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["job_id"], JOB_ID);
        assert_eq!(seen[0]["object_key"], format!("pcp/{JOB_ID}"));
        assert_eq!(seen[0]["sub"], "test-sub");
        assert_eq!(seen[0]["attested_key_thumbprint"], "device-key");
        assert!(seen[0].get("device_public_key").is_none());
        assert_eq!(seen[0]["enclave_id"], enclave_id().as_str());
    }

    #[tokio::test]
    async fn a_lost_claim_rechecks_ownership_before_reporting_the_current_job() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let host = jobs_host(StatusCode::ACCEPTED, "", Arc::clone(&seen)).await;
        let (state, table) =
            migration_state(Some(job_row("created", now(), &[])), StatusCode::OK, host).await;
        table.lock().unwrap().job_after_lost_claim = Some((
            "00000000-0000-0000-0000-000000000001",
            job_row(
                "migrating",
                now(),
                &[
                    (
                        "attested_key_thumbprint",
                        serde_json::json!({"S": "other-device"}),
                    ),
                    (
                        "deadline",
                        serde_json::json!({"N": (now() + 600).to_string()}),
                    ),
                ],
            ),
        ));

        let response = routes::router(state)
            .oneshot(migrations_request("POST", "device-key"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(error_code(response).await, "device_key_mismatch");
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn migrate_refuses_jobs_it_must_not_start() {
        let host = jobs_host(StatusCode::ACCEPTED, "", Arc::default()).await;
        let cases = [
            (
                "no job",
                None,
                StatusCode::OK,
                "device-key",
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (
                "another device",
                Some(job_row("created", now(), &[])),
                StatusCode::OK,
                "other-key",
                StatusCode::FORBIDDEN,
                "device_key_mismatch",
            ),
            (
                "not uploaded",
                Some(job_row("created", now(), &[])),
                StatusCode::NOT_FOUND,
                "device-key",
                StatusCode::CONFLICT,
                "not_uploaded",
            ),
            (
                "upload window passed",
                Some(job_row("created", now() - 421, &[])),
                StatusCode::OK,
                "device-key",
                StatusCode::CONFLICT,
                "expired",
            ),
            (
                "already migrated",
                Some(job_row(
                    "migrated",
                    now(),
                    &[("signup_id", serde_json::json!({"S": "new-signup-id"}))],
                )),
                StatusCode::OK,
                "device-key",
                StatusCode::CONFLICT,
                "invalid_state",
            ),
            (
                "already failed",
                Some(job_row(
                    "failed",
                    now(),
                    &[("reason", serde_json::json!({"S": "enclave_error"}))],
                )),
                StatusCode::OK,
                "device-key",
                StatusCode::CONFLICT,
                "enclave_error",
            ),
        ];

        for (case, job, uploaded, device_key, status, code) in cases {
            let (state, table) = migration_state(job, uploaded, host).await;
            let response = routes::router(state)
                .oneshot(migrations_request("POST", device_key))
                .await
                .unwrap();

            assert_eq!(response.status(), status, "{case}");
            assert_eq!(error_code(response).await, code, "{case}");
            assert!(table.lock().unwrap().writes.is_empty(), "{case}");
        }
    }

    /// A retried migrate reports the running job instead of starting it again.
    #[tokio::test]
    async fn a_repeated_migrate_reports_the_running_job() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let host = jobs_host(StatusCode::ACCEPTED, "", Arc::clone(&seen)).await;
        let deadline = now() + 300;
        let row = job_row(
            "migrating",
            now(),
            &[("deadline", serde_json::json!({"N": deadline.to_string()}))],
        );
        let (state, table) = migration_state(Some(row), StatusCode::OK, host).await;

        let response = routes::router(state)
            .oneshot(migrations_request("POST", "device-key"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(json(response).await["deadline"], deadline);
        assert!(table.lock().unwrap().writes.is_empty());
        assert!(seen.lock().unwrap().is_empty());
    }

    /// A host that refuses or is gone fails the job with the matching reason and frees the `sub`.
    #[tokio::test]
    async fn a_failed_dispatch_fails_the_job() {
        let unreachable: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let cases = [
            (
                jobs_host(StatusCode::CONFLICT, "enclave_changed", Arc::default()).await,
                "enclave_changed",
            ),
            (
                jobs_host(StatusCode::SERVICE_UNAVAILABLE, "host_busy", Arc::default()).await,
                "host_busy",
            ),
            (unreachable, "enclave_changed"),
        ];

        for (host, reason) in cases {
            let (state, table) =
                migration_state(Some(job_row("created", now(), &[])), StatusCode::OK, host).await;
            let response = routes::router(state)
                .oneshot(migrations_request("POST", "device-key"))
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::CONFLICT, "{reason}");
            let body = json(response).await;
            assert_eq!(body["error"]["code"], reason);
            assert_eq!(body["allowRetry"], false);
            assert!(body.get("retry_policy").is_none());
            let table = table.lock().unwrap();
            assert_eq!(table.writes.len(), 2, "claim, then fail_dispatch");
            let failed = &table.writes[1]["TransactItems"];
            assert_eq!(
                failed[0]["Update"]["ExpressionAttributeValues"][":reason"]["S"],
                reason
            );
            assert_eq!(
                failed[1]["Update"]["ExpressionAttributeValues"][":active_until"]["N"],
                "0"
            );
        }
    }

    #[tokio::test]
    async fn status_resolves_the_job_on_read() {
        let host: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let past = now() - 1;
        let cases = [
            (
                job_row("created", now(), &[]),
                serde_json::json!({"status": "created"}),
            ),
            (
                job_row(
                    "migrating",
                    now(),
                    &[("deadline", serde_json::json!({"N": past.to_string()}))],
                ),
                serde_json::json!({
                    "status": "failed", "reason": "timeout", "deadline": past,
                    "retry_policy": "retryable",
                }),
            ),
            (
                job_row(
                    "failed",
                    now(),
                    &[("reason", serde_json::json!({"S": "host_busy"}))],
                ),
                serde_json::json!({
                    "status": "failed", "reason": "host_busy", "retry_policy": "retryable",
                }),
            ),
            (
                job_row(
                    "failed",
                    now(),
                    &[(
                        "reason",
                        serde_json::json!({"S": "biometric_quality_rejected"}),
                    )],
                ),
                serde_json::json!({
                    "status": "failed", "reason": "biometric_quality_rejected",
                    "retry_policy": "retry_on_version_update",
                }),
            ),
            (
                job_row("failed", now(), &[]),
                serde_json::json!({"status": "failed", "retry_policy": "non_retryable"}),
            ),
        ];

        for (row, mut expected) in cases {
            expected["acknowledged"] = serde_json::json!(false);
            expected["job_id"] = serde_json::json!(JOB_ID);
            let (state, table) = migration_state(Some(row), StatusCode::OK, host).await;
            let response = routes::router(state)
                .oneshot(migrations_request("GET", "device-key"))
                .await
                .unwrap();

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(json(response).await, expected);
            assert!(table.lock().unwrap().writes.is_empty(), "reads never write");
        }
    }

    #[tokio::test]
    async fn only_the_stored_attested_key_thumbprint_gets_a_result_url() {
        let host: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let row = job_row(
            "migrated",
            now(),
            &[
                ("signup_id", serde_json::json!({"S": "new-signup-id"})),
                (
                    "result_key",
                    serde_json::json!({"S": format!("result/{JOB_ID}")}),
                ),
                (
                    "attested_key_thumbprint",
                    serde_json::json!({"S": "result-owner"}),
                ),
            ],
        );
        let (state, _) = migration_state(Some(row), StatusCode::OK, host).await;

        for (thumbprint, expected_status, expected_code) in [
            (None, StatusCode::BAD_REQUEST, "invalid_device_key"),
            (Some(""), StatusCode::BAD_REQUEST, "invalid_device_key"),
            (Some(" "), StatusCode::BAD_REQUEST, "invalid_device_key"),
            (
                Some("device-key"),
                StatusCode::FORBIDDEN,
                "device_key_mismatch",
            ),
        ] {
            let mut request = migrations_request("GET", thumbprint.unwrap_or_default());
            if thumbprint.is_none() {
                request.headers_mut().remove(DEVICE_KEY_THUMBPRINT);
            }
            let response = routes::router(state.clone())
                .oneshot(request)
                .await
                .unwrap();

            assert_eq!(response.status(), expected_status);
            let body = json(response).await;
            assert_eq!(body["error"]["code"], expected_code);
            assert_eq!(body["allowRetry"], false);
            assert!(body.get("signup_id").is_none());
            assert!(body.get("download_url").is_none());
            assert!(body.get("download_expires_at").is_none());
        }

        let response = routes::router(state)
            .oneshot(migrations_request("GET", "result-owner"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = json(response).await;
        assert_eq!(body["status"], "migrated");
        assert_eq!(body["signup_id"], "new-signup-id");
        let url = body["download_url"].as_str().unwrap();
        assert!(
            url.contains(&format!("/test-bucket/result/{JOB_ID}")),
            "{url}"
        );
        assert!(body["download_expires_at"].as_u64().unwrap() >= now() + 299);
        assert!(body.get("debug_report_url").is_none());
        assert!(body.get("debug_report_expires_at").is_none());
    }

    #[tokio::test]
    async fn only_the_stored_attested_key_thumbprint_gets_a_debug_report_url() {
        let host: SocketAddr = "127.0.0.1:9".parse().unwrap();
        for status in ["created", "migrating", "migrated", "failed"] {
            let mut row = job_row(
                status,
                now(),
                &[(
                    "attested_key_thumbprint",
                    serde_json::json!({"S": "result-owner"}),
                )],
            );
            if status == "failed" {
                row["reason"] = serde_json::json!({"S": "enclave_error"});
            }
            let (mut state, _) = migration_state(Some(row), StatusCode::OK, host).await;
            state.bucket = bucket(
                serve(Router::new().route(
                    &format!("/test-bucket/result/debug-report/{JOB_ID}"),
                    head(|| async { StatusCode::OK }),
                ))
                .await,
            );

            let denied = routes::router(state.clone())
                .oneshot(migrations_request("GET", "another-device"))
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);

            let response = routes::router(state)
                .oneshot(migrations_request("GET", "result-owner"))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = json(response).await;
            assert_eq!(body["status"], status);
            let url = body["debug_report_url"].as_str().unwrap();
            assert!(
                url.contains(&format!("/test-bucket/result/debug-report/{JOB_ID}")),
                "{url}"
            );
            assert!(body["debug_report_expires_at"].as_u64().unwrap() >= now() + 299);
            if status == "migrated" {
                let download = body["download_url"].as_str().unwrap();
                assert!(download.contains(&format!("/test-bucket/result/{JOB_ID}")));
                assert_ne!(download, url);
            } else {
                assert!(body.get("download_url").is_none());
            }
        }
    }

    #[tokio::test]
    async fn report_lookup_errors_and_timeouts_preserve_migration_status() {
        for (status, stall) in [
            ("created", false),
            ("migrating", false),
            ("migrated", false),
            ("failed", false),
            ("migrated", true),
        ] {
            let mut row = job_row(status, now(), &[]);
            if status == "failed" {
                row["reason"] = serde_json::json!({"S": "enclave_error"});
            }
            let (mut state, _) =
                migration_state(Some(row), StatusCode::OK, "127.0.0.1:9".parse().unwrap()).await;
            state.bucket = bucket(
                serve(Router::new().route(
                    &format!("/test-bucket/result/debug-report/{JOB_ID}"),
                    head(move || async move {
                        if stall {
                            std::future::pending::<()>().await;
                        }
                        StatusCode::SERVICE_UNAVAILABLE
                    }),
                ))
                .await,
            );

            let requested_at = now();
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                routes::router(state).oneshot(migrations_request("GET", "device-key")),
            )
            .await
            .expect("report lookup must remain bounded")
            .unwrap();

            assert_eq!(response.status(), StatusCode::OK);
            let body = json(response).await;
            assert_eq!(body["status"], status);
            assert!(body.get("debug_report_url").is_none());
            assert!(body.get("debug_report_expires_at").is_none());
            if status == "migrated" {
                let download = body["download_url"].as_str().unwrap();
                assert!(download.contains(&format!("/test-bucket/result/{JOB_ID}")));
                assert!(body["download_expires_at"].as_u64().unwrap() >= requested_at + 299);
            } else {
                assert!(body.get("download_url").is_none());
                assert!(body.get("download_expires_at").is_none());
            }
            if status == "failed" {
                assert_eq!(body["reason"], "enclave_error");
            }
        }
    }

    #[tokio::test]
    async fn status_needs_the_job_s_device_key() {
        let host: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (state, _) =
            migration_state(Some(job_row("created", now(), &[])), StatusCode::OK, host).await;

        let response = routes::router(state)
            .oneshot(migrations_request("GET", "other-key"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_client_receives_the_stored_source_iris_failure_reason_and_policy() {
        let row = job_row(
            "failed",
            now(),
            &[(
                "reason",
                serde_json::json!({"S": "invalid_source_iris_data"}),
            )],
        );
        let (state, _) =
            migration_state(Some(row), StatusCode::OK, "127.0.0.1:9".parse().unwrap()).await;
        let api = serve(routes::router(state)).await;
        let client = di_migration_client::MigrationApiClient::with_http_client(
            &format!("http://{api}").parse().unwrap(),
            reqwest::Client::new(),
        )
        .unwrap()
        .with_attested_key_thumbprint("device-key");
        let signer = Arc::new(test_signer());
        let token = test_integrity_token(&signer);

        let status = client
            .migration_status(&token, &signer, "test-sub")
            .await
            .unwrap();

        assert_eq!(status.status, di_migration_primitives::Status::Failed);
        assert_eq!(
            status.reason,
            Some(di_migration_primitives::Reason::InvalidSourceIrisData)
        );
        assert_eq!(
            status.retry_policy,
            Some(di_migration_primitives::RetryPolicy::NonRetryable)
        );
    }

    /// The client's migrate and status calls match the routes.
    #[tokio::test]
    async fn the_client_round_trips_migrate_and_status() {
        let host = jobs_host(StatusCode::ACCEPTED, "", Arc::default()).await;
        let (state, _) =
            migration_state(Some(job_row("created", now(), &[])), StatusCode::OK, host).await;
        let api = serve(routes::router(state)).await;
        let client = di_migration_client::MigrationApiClient::with_http_client(
            &format!("http://{api}").parse().unwrap(),
            reqwest::Client::new(),
        )
        .unwrap()
        .with_attested_key_thumbprint("device-key");
        let signer = Arc::new(test_signer());
        let token = test_integrity_token(&signer);

        let migrating = client.migrate(&token, &signer, "test-sub").await.unwrap();
        // The fake table keeps serving the `created` row.
        let status = client
            .migration_status(&token, &signer, "test-sub")
            .await
            .unwrap();

        assert_eq!(migrating.status, di_migration_primitives::Status::Migrating);
        assert_eq!(status.status, di_migration_primitives::Status::Created);
        let other = client.with_attested_key_thumbprint("other-key");
        assert!(matches!(
            other
                .migration_status(&token, &signer, "test-sub")
                .await,
            Err(di_migration_client::ClientError::HttpResponse { code, .. }) if code == "device_key_mismatch"
        ));
    }
}
