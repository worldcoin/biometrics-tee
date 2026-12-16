//! The app side of DI migration: the migration API client and the sealed channel to the enclave.

pub mod sealing;

mod registry;
pub use registry::RegistryVerificationError;

pub use orb_pcp_defs::v1::Migration;

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use attested_request::{
    base::CanonicalRequest,
    sign::{Signer, sign_request},
};
use di_migration_primitives::app_api::{
    AcknowledgeMigrationRequest, DEVICE_KEY_THUMBPRINT, ErrorEnvelope, InitMigrationRequest,
    InitMigrationResponse, MigrateResponse, MigrationStatus, VersionResponse,
};
use orb_pcp_defs::prost::Message;
use reqwest::{
    Request, RequestBuilder, Url,
    header::{CONTENT_TYPE, HeaderName, HeaderValue},
};
use zeroize::Zeroizing;

use crate::sealing::{EnclaveVerifier, MigrationResponseOpener};

mod error;

pub use error::ClientError;

const VERSION_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const PCP_UPLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const SUBMIT_RESERVE: Duration = Duration::from_secs(10);

/// Decodes the binary `migration.pb` contents extracted from a PCP.
///
/// This only parses metadata; it does not verify the package's manifest or signature.
/// Missing optional fields remain unset, and unknown protobuf fields are ignored.
pub fn parse_migration_pb(bytes: &[u8]) -> Result<Migration, ClientError> {
    Migration::decode(bytes).map_err(|error| ClientError::ClientOperationFailed {
        reason: "invalid_migration_pb",
        source: Box::new(error),
    })
}

#[derive(Debug, Clone)]
pub struct MigrationApiClient {
    http: reqwest::Client,
    upload_http: Option<reqwest::Client>,
    /// Routes are appended to its path as segments.
    base_url: Url,
    /// Sent as [`DEVICE_KEY_THUMBPRINT`] when set.
    ///
    /// In production the auth proxy populates this header from the request signature; leave
    /// unset there. Under the `test-util` feature (and in this crate's tests), set it via
    /// [`Self::with_attested_key_thumbprint`].
    attested_key_thumbprint: Option<String>,
}

/// Arguments of [`MigrationApiClient::start_migration`].
#[derive(Clone, Copy)]
pub struct StartMigration<'a, S> {
    /// Attestation Gateway integrity token (JWT).
    pub integrity_token: &'a str,
    /// Signs the init request.
    pub signer: &'a Arc<S>,
    /// Trusts the enclave boot the API returns before the PCP is sealed to it.
    pub verifier: &'a EnclaveVerifier,
    /// Subject of the account being migrated.
    pub sub: &'a str,
    /// Standard-base64 ownership proof.
    pub proof: &'a str,
    /// Challenge id the proof was built for.
    pub challenge_id: &'a str,
    /// Standard-Base64, 32-byte device public key for the output PCP.
    pub device_public_key: &'a str,
    /// PCP sealed to the enclave and uploaded.
    pub pcp: &'a [u8],
    /// Self-custody credential sealed with the PCP.
    pub credential: &'a str,
}

impl MigrationApiClient {
    /// Uses the supplied HTTP client for API requests and artifact transfers.
    ///
    /// Configure connection and request timeouts on `http` before passing it here.
    /// The version lookup overrides the request timeout to ten seconds. PCP and debug report
    /// downloads use five minutes. These timeouts include body transfer; the supplied connection
    /// timeout still applies.
    pub fn with_http_client(base_url: &Url, http: reqwest::Client) -> Result<Self, ClientError> {
        if base_url.cannot_be_a_base() {
            return Err(ClientError::InvalidBaseUrl {
                base_url: base_url.clone(),
            });
        }
        Ok(Self {
            http,
            upload_http: None,
            base_url: base_url.clone(),
            attested_key_thumbprint: None,
        })
    }

    /// Uses a separately configured client for the sealed PCP PUT. A client without a read
    /// timeout can wait for S3's response while a large request body is still being sent.
    /// The PUT retains an overall deadline.
    #[must_use]
    pub fn with_upload_client(mut self, http: reqwest::Client) -> Self {
        self.upload_http = Some(http);
        self
    }

    /// Sets the attested key thumbprint header for tests and local tooling without an auth proxy.
    ///
    /// In production leave this unset; the proxy injects [`DEVICE_KEY_THUMBPRINT`] after
    /// verifying the signature.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_attested_key_thumbprint(&self, attested_key_thumbprint: impl Into<String>) -> Self {
        Self {
            attested_key_thumbprint: Some(attested_key_thumbprint.into()),
            ..self.clone()
        }
    }

    /// Returns the migration API and configured biometric engine versions using an attested GET.
    pub async fn version<S>(
        &self,
        integrity_token: &str,
        signer: &Arc<S>,
    ) -> Result<VersionResponse, ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let mut request = self
            .http
            .get(self.url(&["v1", "version"]))
            .timeout(VERSION_REQUEST_TIMEOUT);
        if let Some(attested_key_thumbprint) = &self.attested_key_thumbprint {
            request = request.header(DEVICE_KEY_THUMBPRINT, attested_key_thumbprint);
        }
        let signed = sign(request, integrity_token, Arc::clone(signer)).await?;
        let response = self
            .http
            .execute(signed)
            .await
            .map_err(ClientError::Transport)?;
        decode(response).await
    }

    /// Starts a migration for `sub` with a standard-base64 ownership `proof` and the
    /// `challenge_id` the proof was built for.
    ///
    /// The request is signed with `signer` and the Attestation Gateway `integrity_token`.
    /// Signing runs on Tokio's blocking pool, keeping the caller's executor thread responsive.
    /// Not retried here: each call creates a new migration record and must be re-signed.
    pub async fn init_migration<S>(
        &self,
        integrity_token: &str,
        signer: &Arc<S>,
        sub: &str,
        proof: &str,
        challenge_id: &str,
    ) -> Result<InitMigrationResponse, ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let body = serde_json::to_vec(&InitMigrationRequest {
            sub: sub.to_owned(),
            proof: proof.to_owned(),
            challenge_id: challenge_id.to_owned(),
        })
        .map_err(|error| ClientError::ClientOperationFailed {
            reason: "request_encoding_failed",
            source: Box::new(error),
        })?;

        let url = self.url(&["v1", "init-migration"]);
        let mut request = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(attested_key_thumbprint) = &self.attested_key_thumbprint {
            request = request.header(DEVICE_KEY_THUMBPRINT, attested_key_thumbprint);
        }

        let signed = sign(request, integrity_token, Arc::clone(signer)).await?;
        let response = self
            .http
            .execute(signed)
            .await
            .map_err(ClientError::Transport)?;
        decode(response).await
    }

    /// Hands the uploaded PCP to its host. A repeated call reports the running job.
    ///
    /// The request is signed with `signer` and the Attestation Gateway `integrity_token`.
    /// Signing, attestation verification, and PCP sealing run on Tokio's blocking pool, keeping
    /// the caller's executor thread responsive.
    pub async fn migrate<S>(
        &self,
        integrity_token: &str,
        signer: &Arc<S>,
        sub: &str,
    ) -> Result<MigrateResponse, ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let mut request = self.http.post(self.url(&["v1", "migrations", sub]));
        if let Some(attested_key_thumbprint) = &self.attested_key_thumbprint {
            request = request.header(DEVICE_KEY_THUMBPRINT, attested_key_thumbprint);
        }
        let request = sign(request, integrity_token, Arc::clone(signer)).await?;

        let response = self
            .http
            .execute(request)
            .await
            .map_err(ClientError::Transport)?;
        decode(response).await
    }

    /// Acknowledges a downloaded PCP and deletes the input and resulting PCP from S3.
    /// Only migrated jobs can be acknowledged. Repeating acknowledgement is safe;
    /// debug reports are retained but no longer linked. Requests use the same device key as init.
    pub async fn acknowledge<S>(
        &self,
        integrity_token: &str,
        signer: &Arc<S>,
        sub: &str,
        job_id: &di_migration_primitives::JobId,
    ) -> Result<(), ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let mut request = self
            .http
            .post(self.url(&["v1", "migrations", sub, "ack"]))
            .json(&AcknowledgeMigrationRequest {
                job_id: job_id.clone(),
            });
        if let Some(attested_key_thumbprint) = &self.attested_key_thumbprint {
            request = request.header(DEVICE_KEY_THUMBPRINT, attested_key_thumbprint);
        }
        let request = sign(request, integrity_token, Arc::clone(signer)).await?;
        let response = self
            .http
            .execute(request)
            .await
            .map_err(ClientError::Transport)?;
        if response.status().is_success() {
            Ok(())
        } else {
            decode::<serde::de::IgnoredAny>(response).await.map(|_| ())
        }
    }

    /// The `sub`'s latest migration, with a download URL once `migrated` and unacknowledged.
    ///
    /// The request is signed with `signer` and the Attestation Gateway `integrity_token`.
    /// Signing runs on Tokio's blocking pool, keeping the caller's executor thread responsive.
    pub async fn migration_status<S>(
        &self,
        integrity_token: &str,
        signer: &Arc<S>,
        sub: &str,
    ) -> Result<MigrationStatus, ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let mut request = self.http.get(self.url(&["v1", "migrations", sub]));
        if let Some(attested_key_thumbprint) = &self.attested_key_thumbprint {
            request = request.header(DEVICE_KEY_THUMBPRINT, attested_key_thumbprint);
        }
        let request = sign(request, integrity_token, Arc::clone(signer)).await?;

        let response = self
            .http
            .execute(request)
            .await
            .map_err(ClientError::Transport)?;
        decode(response).await
    }

    /// The base URL with `segments` appended, each percent-encoded, so a `sub` stays one segment.
    fn url(&self, segments: &[&str]) -> Url {
        let mut url = self.base_url.clone();
        url.path_segments_mut()
            .expect("checked to be a base URL in with_http_client")
            .pop_if_empty()
            .extend(segments);
        url
    }

    /// Downloads the migrated PCP from a presigned URL in [`MigrationStatus`] and unseals
    /// its Pontifex response envelope, returning PCP bytes that are zeroized on drop.
    ///
    /// `opener_key` is the secret exported by [`MigrationResponseOpener::into_secret_bytes`]
    /// for the migration request. The download has a five-minute timeout including
    /// body transfer. Unsealing runs on Tokio's blocking pool.
    pub async fn fetch_pcp(
        &self,
        download_url: &str,
        opener_key: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        let response = self
            .http
            .get(download_url)
            .timeout(DOWNLOAD_TIMEOUT)
            .send()
            .await
            .map_err(ClientError::Transport)?;

        let status = response.status();
        if !status.is_success() {
            return Err(ClientError::http(status));
        }
        let blob = response.bytes().await.map_err(ClientError::Transport)?;
        unseal_response(blob, opener_key).await
    }

    /// Downloads the report from the signed status request's `debug_report_url` and unseals
    /// its Pontifex response envelope, returning the worker's JSON report bytes in a
    /// buffer that is zeroized on drop.
    ///
    /// `opener_key` is the same exported response secret used by
    /// [`Self::fetch_pcp`]. The sealed download is bounded by
    /// [`di_migration_enclave_primitives::MAX_SEALED_MIGRATION_DIAGNOSTIC_BYTES`].
    /// The download has a five-minute timeout including body transfer.
    /// Unsealing runs on Tokio's blocking pool.
    pub async fn fetch_debug_report(
        &self,
        debug_report_url: &str,
        opener_key: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        use di_migration_enclave_primitives::MAX_SEALED_MIGRATION_DIAGNOSTIC_BYTES;

        let mut response = self
            .http
            .get(debug_report_url)
            .timeout(DOWNLOAD_TIMEOUT)
            .send()
            .await
            .map_err(ClientError::Transport)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ClientError::http(status));
        }
        let limit = MAX_SEALED_MIGRATION_DIAGNOSTIC_BYTES;
        if response
            .content_length()
            .is_some_and(|size| size > limit as u64)
        {
            return Err(ClientError::DebugReportTooLarge { limit });
        }
        let mut blob = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(ClientError::Transport)? {
            if chunk.len() > limit - blob.len() {
                return Err(ClientError::DebugReportTooLarge { limit });
            }
            blob.extend_from_slice(&chunk);
        }
        unseal_response(blob, opener_key).await
    }

    /// Uploads a sealed PCP to a presigned URL returned by [`Self::init_migration`].
    pub async fn upload_pcp(&self, upload_url: &str, pcp: Vec<u8>) -> Result<(), ClientError> {
        self.put_pcp(upload_url, pcp, PCP_UPLOAD_TIMEOUT).await
    }

    async fn put_pcp(
        &self,
        upload_url: &str,
        pcp: Vec<u8>,
        timeout: Duration,
    ) -> Result<(), ClientError> {
        let response = self
            .upload_http
            .as_ref()
            .unwrap_or(&self.http)
            .put(upload_url)
            .timeout(timeout)
            .body(pcp)
            .send()
            .await
            .map_err(|error| ClientError::Transport(error.without_url()))?;

        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(ClientError::http(status))
        }
    }

    /// Inits, verifies the enclave, seals and uploads the PCP, and starts the job.
    ///
    /// Returns the exported response secret for [`Self::fetch_pcp`] and
    /// [`Self::fetch_debug_report`]. The secret is zeroized on drop;
    /// keep it private and clone it when downloading both artifacts.
    /// Signing, attestation verification, and PCP sealing run on Tokio's blocking pool, keeping
    /// the caller's executor thread responsive.
    /// Not retried here: each call creates a new migration record and must be re-signed.
    pub async fn start_migration<S>(
        &self,
        request: StartMigration<'_, S>,
    ) -> Result<Zeroizing<Vec<u8>>, ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        self.start_migration_observed(request, |_, _, _| {}).await
    }

    /// Like [`Self::start_migration`], with a callback after each attempted stage.
    /// The callback receives the stage, elapsed time, and result. Error source chains can
    /// include sensitive data; log only the bounded stage and outcome.
    pub async fn start_migration_observed<S>(
        &self,
        request: StartMigration<'_, S>,
        mut observe: impl FnMut(&'static str, Duration, Result<(), &ClientError>) + Send,
    ) -> Result<Zeroizing<Vec<u8>>, ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let started = Instant::now();
        let response = self
            .init_migration(
                request.integrity_token,
                request.signer,
                request.sub,
                request.proof,
                request.challenge_id,
            )
            .await;
        let response = observe_stage(&mut observe, "init", started, response)?;
        let upload = PendingUpload {
            url: response.upload_url.clone(),
            expires_at: response.upload_expires_at,
            migrate_by: response.migrate_by,
        };
        let started = Instant::now();
        let sealed = attest_and_seal(
            request.verifier.clone(),
            response,
            request.pcp.to_vec(),
            request.credential.to_owned(),
            request.device_public_key.to_owned(),
        )
        .await;
        let (blob, opener) = observe_stage(&mut observe, "attest_and_seal", started, sealed)?;
        self.upload_and_submit(&request, &upload, blob, &mut observe)
            .await?;
        Ok(opener.into_secret_bytes())
    }

    async fn upload_and_submit<S>(
        &self,
        request: &StartMigration<'_, S>,
        upload: &PendingUpload,
        blob: Vec<u8>,
        observe: &mut impl FnMut(&'static str, Duration, Result<(), &ClientError>),
    ) -> Result<(), ClientError>
    where
        S: Signer + Send + Sync + 'static,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let started = Instant::now();
        let result = match upload.timeout(SystemTime::now()) {
            Ok(timeout) => self.put_pcp(&upload.url, blob, timeout).await,
            Err(error) => Err(error),
        };
        observe_stage(observe, "pcp_upload", started, result)?;

        let started = Instant::now();
        let submitted = self
            .migrate(request.integrity_token, request.signer, request.sub)
            .await;
        observe_stage(observe, "submit", started, submitted)?;
        Ok(())
    }
}

struct PendingUpload {
    url: String,
    expires_at: Option<u64>,
    migrate_by: u64,
}

impl PendingUpload {
    fn timeout(&self, now: SystemTime) -> Result<Duration, ClientError> {
        let now = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|error| ClientError::ClientOperationFailed {
                reason: "invalid_device_clock",
                source: Box::new(error),
            })?;
        let submit_by = Duration::from_secs(self.migrate_by).saturating_sub(SUBMIT_RESERVE);
        let upload_by = self.expires_at.map_or(submit_by, |expires| {
            submit_by.min(Duration::from_secs(expires))
        });
        let timeout = upload_by.saturating_sub(now).min(PCP_UPLOAD_TIMEOUT);
        if timeout.is_zero() {
            return Err(ClientError::UploadWindowExpired);
        }
        Ok(timeout)
    }
}

fn observe_stage<T>(
    observe: &mut impl FnMut(&'static str, Duration, Result<(), &ClientError>),
    stage: &'static str,
    started: Instant,
    result: Result<T, ClientError>,
) -> Result<T, ClientError> {
    observe(stage, started.elapsed(), result.as_ref().map(|_| ()));
    result
}

async fn unseal_response(
    blob: impl AsRef<[u8]> + Send + 'static,
    opener_key: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    tokio::task::spawn_blocking(move || {
        let opener =
            MigrationResponseOpener::from_secret_bytes(opener_key).map_err(ClientError::Sealing)?;
        opener.open(blob.as_ref()).map_err(ClientError::Sealing)
    })
    .await
    .map_err(|error| ClientError::ClientOperationFailed {
        reason: "unsealing_task_failed",
        source: Box::new(error),
    })?
}

/// Verifies an enclave's attestation and seals the potentially large PCP off the caller's
/// executor thread. Both operations are CPU-bound on mobile clients.
async fn attest_and_seal(
    verifier: EnclaveVerifier,
    response: InitMigrationResponse,
    pcp: Vec<u8>,
    credential: String,
    device_public_key: String,
) -> Result<(Vec<u8>, MigrationResponseOpener), ClientError> {
    let pcp = Zeroizing::new(pcp);
    let credential = Zeroizing::new(credential);
    tokio::task::spawn_blocking(move || {
        verifier
            .attested_channel(&response)
            .and_then(|channel| channel.seal(&pcp, &credential, &device_public_key))
            .map_err(ClientError::Sealing)
    })
    .await
    .map_err(|error| ClientError::ClientOperationFailed {
        reason: "sealing_task_failed",
        source: Box::new(error),
    })?
}

/// Signs `request` and returns it with the attested-request headers attached.
async fn sign<S: Signer + Send + Sync + 'static>(
    request: RequestBuilder,
    integrity_token: &str,
    signer: Arc<S>,
) -> Result<Request, ClientError>
where
    S::Error: std::error::Error + Send + Sync + 'static,
{
    let integrity_token = integrity_token.to_owned();
    tokio::task::spawn_blocking(move || sign_blocking(request, &integrity_token, signer.as_ref()))
        .await
        .map_err(|error| ClientError::ClientOperationFailed {
            reason: "signing_task_failed",
            source: Box::new(error),
        })?
}

/// Performs the potentially blocking hardware-key operation on a blocking thread.
fn sign_blocking<S: Signer>(
    request: RequestBuilder,
    integrity_token: &str,
    signer: &S,
) -> Result<Request, ClientError>
where
    S::Error: std::error::Error + Send + Sync + 'static,
{
    let mut request = request.build().map_err(ClientError::Transport)?;
    let signed = {
        let body = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .unwrap_or(&[]);
        let url = request.url();
        let canonical = CanonicalRequest::new(
            request.method().as_str(),
            url.scheme(),
            url.authority(),
            url.path(),
            url.query(),
            body,
        )
        .map_err(|error| ClientError::ClientOperationFailed {
            reason: "canonical_request_failed",
            source: Box::new(error),
        })?;
        sign_request(&canonical, integrity_token, signer).map_err(|error| {
            ClientError::ClientOperationFailed {
                reason: "signing_failed",
                source: error.into(),
            }
        })?
    };
    for (name, value) in signed.headers() {
        request.headers_mut().insert(
            HeaderName::from_bytes(name.as_bytes()).expect("attested-request header names"),
            HeaderValue::from_str(value).map_err(|error| ClientError::ClientOperationFailed {
                reason: "signing_failed",
                source: Box::new(error),
            })?,
        );
    }
    Ok(request)
}

/// The success body, or the API's reason, message and retry guidance.
async fn decode<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, ClientError> {
    let status = response.status();
    if !status.is_success() {
        return Err(match response.json::<ErrorEnvelope>().await {
            Ok(envelope) => ClientError::HttpResponse {
                status,
                code: envelope.error.code,
                message: envelope.error.message,
                allow_retry: envelope.allow_retry,
            },
            Err(_) => ClientError::http(status),
        });
    }
    response
        .json()
        .await
        .map_err(|error| ClientError::ClientOperationFailed {
            reason: "invalid_response",
            source: Box::new(error),
        })
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, ThreadId},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use attested_request::{
        Platform,
        sign::Signer,
        test_util::{SoftwareSigner, TestClaims, TestClient, TestIssuer, test_key},
    };
    use axum::{
        Json, Router,
        http::StatusCode,
        routing::{get, post, put},
    };

    use super::{
        ClientError, EnclaveVerifier, Migration, MigrationApiClient, PendingUpload, StartMigration,
        parse_migration_pb, sign,
    };
    use orb_pcp_defs::prost::Message;

    #[test]
    fn parses_migration_pb_metadata() {
        let expected = Migration {
            tee_software_version: Some("0.1.0-test".into()),
            src_signup_id: Some("previous-signup".into()),
            source_pcp_version: Some("2.8".into()),
            migrated_ts: Some(1800000000),
            biometric_pipeline_version: Some("pipeline-1".into()),
            signing_key_id: Some("00000000-0000-0000-0000-000000000001".into()),
        };
        assert_eq!(
            parse_migration_pb(&expected.encode_to_vec()).unwrap(),
            expected
        );
    }

    #[test]
    fn migration_pb_accepts_absent_and_unknown_fields() {
        assert_eq!(parse_migration_pb(&[]).unwrap(), Migration::default());
        let legacy = Migration {
            tee_software_version: Some("0.1.0-test".into()),
            ..Default::default()
        };
        let mut bytes = legacy.encode_to_vec();
        bytes.extend_from_slice(&[0x48, 0x01]);
        assert_eq!(parse_migration_pb(&bytes).unwrap(), legacy);
    }

    #[test]
    fn migration_pb_reports_malformed_protobuf() {
        for bytes in [&b"\x42\x03ab"[..], &b"\x42\x01\xff"[..]] {
            assert!(matches!(
                parse_migration_pb(bytes),
                Err(ClientError::ClientOperationFailed {
                    reason: "invalid_migration_pb",
                    ..
                })
            ));
        }
    }

    struct BlockingSigner {
        signing_thread: Arc<Mutex<Option<ThreadId>>>,
    }

    impl Signer for BlockingSigner {
        type Error = Infallible;

        fn platform(&self) -> Platform {
            Platform::Android
        }

        fn sign(&self, _: &[u8; 32]) -> Result<Vec<u8>, Self::Error> {
            *self.signing_thread.lock().unwrap() = Some(thread::current().id());
            thread::sleep(Duration::from_millis(10));
            Ok(vec![0])
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn signing_runs_on_tokios_blocking_pool() {
        let signing_thread = Arc::new(Mutex::new(None));
        let signer = Arc::new(BlockingSigner {
            signing_thread: Arc::clone(&signing_thread),
        });
        let caller_thread = thread::current().id();

        sign(
            reqwest::Client::new().post("https://api.test/v1/migrations"),
            "integrity-token",
            signer,
        )
        .await
        .unwrap();

        assert_ne!(
            signing_thread.lock().unwrap().unwrap(),
            caller_thread,
            "hardware signing must not run on the caller's thread"
        );
    }

    #[test]
    fn a_supplied_http_client_still_rejects_invalid_base_urls() {
        let base_url = "mailto:api@example.com".parse().unwrap();
        assert!(matches!(
            MigrationApiClient::with_http_client(&base_url, reqwest::Client::new()),
            Err(ClientError::InvalidBaseUrl { .. })
        ));
    }

    #[test]
    fn routes_extend_the_base_path_and_keep_the_sub_one_segment() {
        let client = MigrationApiClient::with_http_client(
            &"http://api.test/prefix/".parse().unwrap(),
            reqwest::Client::new(),
        )
        .unwrap();

        assert_eq!(
            client.url(&["v1", "init-migration"]).as_str(),
            "http://api.test/prefix/v1/init-migration"
        );
        assert_eq!(
            client.url(&["v1", "migrations", "a/b c"]).as_str(),
            "http://api.test/prefix/v1/migrations/a%2Fb%20c"
        );
    }

    fn test_signer() -> SoftwareSigner {
        SoftwareSigner::new(test_key("migration-api-client"), Platform::Android)
    }

    fn test_token(signer: &SoftwareSigner) -> String {
        TestIssuer::new("https://attestation.example").mint(&TestClaims::valid(
            "migration-api",
            signer.platform(),
            signer.verifying_key(),
            UNIX_EPOCH + Duration::from_secs(1_790_000_000),
        ))
    }

    async fn serve(router: Router) -> (reqwest::Url, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        (url, server)
    }

    #[test]
    fn pcp_upload_budget_respects_url_and_job_expiry() {
        let now = UNIX_EPOCH + Duration::from_secs(100);
        let mut upload = PendingUpload {
            url: String::new(),
            expires_at: None,
            migrate_by: 500,
        };
        assert_eq!(upload.timeout(now).unwrap(), Duration::from_secs(120));

        upload.migrate_by = 150;
        assert_eq!(upload.timeout(now).unwrap(), Duration::from_secs(40));

        upload.expires_at = Some(125);
        assert_eq!(upload.timeout(now).unwrap(), Duration::from_secs(25));

        assert!(matches!(
            upload.timeout(now + Duration::from_secs(25)),
            Err(ClientError::UploadWindowExpired)
        ));
    }

    #[tokio::test]
    async fn pcp_upload_can_outlast_the_api_read_timeout_and_then_submit() {
        let api_read_timeout = Duration::from_millis(300);
        let upload_delay = Duration::from_millis(600);
        let uploaded = Arc::new(AtomicBool::new(false));
        let (url, server) = serve(
            Router::new()
                .route(
                    "/pcp",
                    put({
                        let uploaded = uploaded.clone();
                        move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                            let uploaded = uploaded.clone();
                            async move {
                                assert_eq!(headers["user-agent"], "upload-client");
                                assert_eq!(body.as_ref(), b"sealed pcp");
                                tokio::time::sleep(upload_delay).await;
                                uploaded.store(true, Ordering::SeqCst);
                                StatusCode::NO_CONTENT
                            }
                        }
                    }),
                )
                .route(
                    "/v1/migrations/test-sub",
                    post(move |headers: axum::http::HeaderMap| async move {
                        assert_eq!(headers["user-agent"], "api-client");
                        assert!(uploaded.load(Ordering::SeqCst));
                        (
                            StatusCode::ACCEPTED,
                            Json(serde_json::json!({ "status": "migrating", "deadline": 123 })),
                        )
                    }),
                ),
        )
        .await;

        let http = reqwest::Client::builder()
            .user_agent("api-client")
            .read_timeout(api_read_timeout)
            .build()
            .unwrap();
        let upload_http = reqwest::Client::builder()
            .user_agent("upload-client")
            .build()
            .unwrap();
        let client = MigrationApiClient::with_http_client(&url, http)
            .unwrap()
            .with_upload_client(upload_http)
            .with_attested_key_thumbprint("device-key");
        let signer = Arc::new(test_signer());
        let request = StartMigration {
            integrity_token: &test_token(&signer),
            signer: &signer,
            verifier: &EnclaveVerifier::dangerously_skip_measurements(),
            sub: "test-sub",
            proof: "",
            challenge_id: "",
            device_public_key: "",
            pcp: b"",
            credential: "",
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let upload = PendingUpload {
            url: url.join("pcp").unwrap().to_string(),
            expires_at: Some(now + 60),
            migrate_by: now + 60,
        };
        let mut stages = Vec::new();
        client
            .upload_and_submit(
                &request,
                &upload,
                b"sealed pcp".to_vec(),
                &mut |stage, elapsed, result| {
                    assert!(result.is_ok());
                    if stage == "pcp_upload" {
                        assert!(elapsed > api_read_timeout);
                    }
                    stages.push(stage);
                },
            )
            .await
            .unwrap();
        assert_eq!(stages, ["pcp_upload", "submit"]);
        server.abort();
    }

    #[tokio::test]
    async fn version_signs_the_get_request_and_decodes_both_versions() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url: reqwest::Url = format!("http://{}/migration/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut test_client = TestClient::new(Platform::Android, url.authority());
        test_client.now = std::time::SystemTime::now();
        let verifier = test_client.verifier().scheme(url.scheme()).build().unwrap();
        let router = Router::new().route(
            "/migration/v1/version",
            get(move |request: axum::extract::Request| {
                let verifier = verifier.clone();
                async move {
                    let (parts, _) = request.into_parts();
                    verifier.verify(&parts, &[]).await.unwrap();
                    Json(serde_json::json!({
                        "api_version": "0.2.0-test",
                        "biometric_engine_version": "engine-v2.20.0",
                    }))
                }
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let token = test_client.token();
        let signer = Arc::new(test_client.signer);
        let version = MigrationApiClient::with_http_client(&url, reqwest::Client::new())
            .unwrap()
            .version(&token, &signer)
            .await
            .unwrap();

        assert_eq!(version.api_version, "0.2.0-test");
        assert_eq!(version.biometric_engine_version, "engine-v2.20.0");
        server.abort();
    }

    #[tokio::test]
    async fn init_migration_returns_the_decoded_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url: reqwest::Url = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let mut test_client = TestClient::new(Platform::Android, url.authority());
        test_client.now = std::time::SystemTime::now();
        let verifier = test_client.verifier().scheme(url.scheme()).build().unwrap();
        let router = Router::new().route(
            "/v1/init-migration",
            post(move |request: axum::extract::Request| {
                let verifier = verifier.clone();
                async move {
                    let (parts, body) = request.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    assert_eq!(
                        parts.headers[di_migration_primitives::app_api::DEVICE_KEY_THUMBPRINT],
                        "device-key"
                    );
                    assert_eq!(parts.headers["user-agent"], "custom-migration-client");
                    verifier.verify(&parts, &body).await.unwrap();

                    let mut tampered_body = body.to_vec();
                    tampered_body[0] ^= 1;
                    assert!(verifier.verify(&parts, &tampered_body).await.is_err());

                    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(body["sub"], "test-sub");
                    assert_eq!(body["proof"], "cHJvb2Y=");
                    assert!(body.get("device_public_key").is_none());
                    assert_eq!(body["challenge_id"], "0b7f6c1e-6d3a-4f77-9c0d-2a1b9d5e4c31");
                    Json(serde_json::json!({
                        "enclave_id": "ab".repeat(32),
                        "attestation": "",
                        "enclave_public_key": "key",
                        "upload_url": "http://s3.test/pcp/1",
                        "migrate_by": 1,
                    }))
                }
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let token = test_client.token();
        let signer = Arc::new(test_client.signer);
        let http = reqwest::Client::builder()
            .user_agent("custom-migration-client")
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let response = MigrationApiClient::with_http_client(&url, http)
            .unwrap()
            .with_attested_key_thumbprint("device-key")
            .init_migration(
                &token,
                &signer,
                "test-sub",
                "cHJvb2Y=",
                "0b7f6c1e-6d3a-4f77-9c0d-2a1b9d5e4c31",
            )
            .await
            .unwrap();

        assert_eq!(response.enclave_id.as_str(), "ab".repeat(32));
        assert_eq!(response.upload_url, "http://s3.test/pcp/1");
        assert_eq!(response.upload_expires_at, None);
        server.abort();
    }

    #[tokio::test]
    async fn api_failures_preserve_reason_message_and_retry_guidance() {
        for allow_retry in [false, true] {
            let (url, server) = serve(Router::new().route(
                "/",
                post(move || async move {
                    (
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({
                            "allowRetry": allow_retry,
                            "error": {"code": "not_uploaded", "message": "Upload the PCP first"},
                        })),
                    )
                }),
            ))
            .await;
            let response = reqwest::Client::new().post(url).send().await.unwrap();
            let error = super::decode::<serde_json::Value>(response)
                .await
                .unwrap_err();
            assert_eq!(error.reason(), "not_uploaded");
            assert_eq!(error.allow_retry(), allow_retry);
            assert!(
                matches!(error, ClientError::HttpResponse { status: StatusCode::CONFLICT, ref message, .. }
                if message == "Upload the PCP first")
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn acknowledgement_accepts_an_empty_response_and_surfaces_api_errors() {
        for status in [StatusCode::NO_CONTENT, StatusCode::CONFLICT] {
            let (url, server) = serve(Router::new().route(
                "/v1/migrations/test-sub/ack",
                post(move |headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(headers["x-attested-key-thumbprint"], "device-key");
                    assert_eq!(body["job_id"], "3f0c5e2a-8a51-4c47-9d8e-0b9f3c1d2e4a");
                    assert!(body.get("signup_id").is_none());
                    (status, Json(serde_json::json!({
                        "allowRetry": false,
                        "error": {"code": "migration_in_progress", "message": "Job in progress"},
                    })))
                }),
            )).await;
            let signer = Arc::new(test_signer());
            let result = MigrationApiClient::with_http_client(&url, reqwest::Client::new())
                .unwrap()
                .with_attested_key_thumbprint("device-key")
                .acknowledge(
                    &test_token(&signer),
                    &signer,
                    "test-sub",
                    &"3f0c5e2a-8a51-4c47-9d8e-0b9f3c1d2e4a".parse().unwrap(),
                )
                .await;
            if status == StatusCode::NO_CONTENT {
                result.unwrap();
            } else {
                assert!(
                    matches!(result, Err(ClientError::HttpResponse { code, .. }) if code == "migration_in_progress")
                );
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn init_migration_surfaces_error_statuses() {
        let (url, server) = serve(Router::new().route(
            "/v1/init-migration",
            post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        ))
        .await;

        let signer = Arc::new(test_signer());
        let token = test_token(&signer);
        let error = MigrationApiClient::with_http_client(&url, reqwest::Client::new())
            .unwrap()
            .with_attested_key_thumbprint("device-key")
            .init_migration(
                &token,
                &signer,
                "test-sub",
                "cHJvb2Y=",
                "0b7f6c1e-6d3a-4f77-9c0d-2a1b9d5e4c31",
            )
            .await
            .unwrap_err();

        assert!(
            matches!(
                error,
                ClientError::HttpResponse {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    allow_retry: true,
                    ..
                }
            ),
            "{error}"
        );
        server.abort();
    }
}
