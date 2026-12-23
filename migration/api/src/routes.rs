use std::time::{Duration, SystemTime, UNIX_EPOCH};

use std::net::SocketAddr;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use di_migration_primitives::{
    JobId, Reason, Status,
    app_api::{
        AcknowledgeMigrationRequest, DEVICE_KEY_THUMBPRINT, InitMigrationRequest,
        InitMigrationResponse, MigrateResponse, MigrationStatus, VersionResponse,
    },
    host_api::JobRequest,
};
use di_migration_storage::{JobRecord, NewJob, StorageError, schema::pcp_key};
use telemetry_batteries::reexports::metrics::counter;

use crate::{
    AppState,
    error::ApiError,
    fleet::{FleetLoad, Placement},
    host_client::DispatchError,
};

/// Bounds the subject we accept; real subjects are short opaque identifiers.
const MAX_SUB_LEN: usize = 255;

/// Bounds the attested key thumbprint accepted from the auth proxy.
const MAX_DEVICE_KEY_THUMBPRINT_LEN: usize = 1024;

/// Base `Retry-After` when the fleet is full; up to as much again is added as jitter, so
/// rejected apps do not return together.
const AT_CAPACITY_RETRY_AFTER_SECS: u64 = 30;

/// The public API the app calls, exposed through the gateway.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/v1/version", get(version))
        .route("/v1/init-migration", post(init_migration))
        .route("/v1/migrations/{sub}", post(migrate).get(migration_status))
        .route("/v1/migrations/{sub}/ack", post(acknowledge))
        .with_state(state)
}

/// Cluster-internal routes on their own listener, which is never routed publicly; the public
/// router has no path to them, whatever the gateway forwards.
pub fn internal_router(state: AppState) -> Router {
    Router::new()
        .route("/internal/capacity", get(capacity))
        .with_state(state)
}

/// The fleet's summed load for the notification scheduler, which pauses prompting on an error.
async fn capacity(State(state): State<AppState>) -> Result<Json<FleetLoad>, ApiError> {
    state
        .fleet
        .totals()
        .map(Json)
        .ok_or_else(ApiError::capacity_unknown)
}

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn ready(State(state): State<AppState>) -> StatusCode {
    let (jobs_result, bucket_result) =
        tokio::join!(state.jobs.check_ready(), state.bucket.check_ready());

    if let Err(error) = &jobs_result {
        tracing::warn!(%error, dependency = "dynamodb", "readiness check failed");
    }
    if let Err(error) = &bucket_result {
        tracing::warn!(%error, dependency = "s3", "readiness check failed");
    }
    if jobs_result.is_ok() && bucket_result.is_ok() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

async fn version(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, ApiError> {
    attested_key_thumbprint(&headers).ok_or_else(ApiError::invalid_device_key)?;
    let biometric_engine_version = state
        .biometric_engine_version
        .ok_or_else(ApiError::biometric_engine_version_unavailable)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(VersionResponse {
            api_version: env!("CARGO_PKG_VERSION").to_owned(),
            biometric_engine_version,
        }),
    ))
}

/// V1 verifies enrollment ownership once, before admitting the job.
async fn init_migration(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<InitMigrationRequest>,
) -> Result<Json<InitMigrationResponse>, ApiError> {
    let attested_key_thumbprint =
        attested_key_thumbprint(&headers).ok_or_else(ApiError::invalid_device_key)?;
    let sub = valid_sub(&request.sub)?;

    state
        .verifier
        .verify(request.challenge_id, sub.to_owned(), request.proof)
        .await
        .map_err(|error| ApiError::proof(&error))?;

    initialize_job(&state, sub, attested_key_thumbprint).await
}

/// Admits and places the job for an authorized subject and returns where to upload the PCP.
async fn initialize_job(
    state: &AppState,
    sub: &str,
    attested_key_thumbprint: String,
) -> Result<Json<InitMigrationResponse>, ApiError> {
    // Admission before the lock: a full fleet leaves nothing to release.
    let host = match state.fleet.place() {
        Placement::Host(host) => host,
        Placement::AtCapacity => {
            counter!("migration.init", "outcome" => "at_capacity").increment(1);
            return Err(ApiError::at_capacity(
                AT_CAPACITY_RETRY_AFTER_SECS + fastrand::u64(..=AT_CAPACITY_RETRY_AFTER_SECS),
            ));
        }
        Placement::Unknown => {
            counter!("migration.init", "outcome" => "capacity_unknown").increment(1);
            return Err(ApiError::capacity_unknown());
        }
    };
    let attestation = state
        .hosts
        .attestation(host)
        .await
        .map_err(|error| ApiError::host(error.to_string()))?;
    let approved_pcr_registry = match &state.pcr_registry {
        Some(registry) => Some(
            registry
                .current()
                .await
                .map_err(|error| ApiError::storage("pcr-registry", format!("{error:#}")))?,
        ),
        None => None,
    };

    let now = unix_now();
    let job = NewJob {
        job_id: JobId::new(),
        sub: sub.to_owned(),
        attested_key_thumbprint,
        // The address we reached, which migrate dials again.
        host_ip: host.ip(),
        enclave_id: attestation.enclave_id.clone(),
        created_at: now,
        active_until: now + state.upload_window.as_secs(),
        expires_at: now + state.job_retention.as_secs(),
    };
    // Presign before taking the lock, so a failure here leaves nothing that blocks a retry.
    let upload_url = state
        .bucket
        .presign_upload(&job.job_id, state.presigned_url_ttl)
        .await
        .map_err(|error| ApiError::storage("s3", error.to_string()))?;
    match state.jobs.create_job(&job).await {
        Ok(()) => {
            counter!("migration.init", "outcome" => "created").increment(1);
        }
        Err(StorageError::ActiveJob) => {
            replace_unclaimed_job(state, &job).await?;
            counter!("migration.init", "outcome" => "replaced").increment(1);
        }
        Err(error) => return Err(ApiError::storage("dynamodb", error.to_string())),
    }
    tracing::info!(job_id = %job.job_id, "migration job created");
    Ok(Json(InitMigrationResponse {
        enclave_id: attestation.enclave_id,
        attestation: attestation.attestation,
        enclave_public_key: attestation.enclave_public_key,
        upload_url,
        migrate_by: job.active_until,
        approved_pcr_registry,
    }))
}

/// Starts over for an app that holds an unclaimed job, e.g. it lost the init response or never
/// uploaded; nothing was queued for that job yet. Any other active job stays in progress.
async fn replace_unclaimed_job(state: &AppState, job: &NewJob) -> Result<(), ApiError> {
    let current = state
        .jobs
        .latest_job(&job.sub)
        .await
        .map_err(|error| ApiError::storage("dynamodb", error.to_string()))?;
    let Some(current) = current.filter(|current| {
        current.status == Status::Created
            && current.attested_key_thumbprint == job.attested_key_thumbprint
    }) else {
        return Err(ApiError::migration_in_progress());
    };
    state
        .jobs
        .replace_job(job, &current.job_id)
        .await
        .map_err(|error| match error {
            // Claimed or replaced concurrently.
            StorageError::ActiveJob => ApiError::migration_in_progress(),
            error => ApiError::storage("dynamodb", error.to_string()),
        })
}

async fn migrate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(sub): Path<String>,
) -> Result<(StatusCode, Json<MigrateResponse>), ApiError> {
    let (sub, job) = owned_job(&state, &headers, &sub).await?;
    let now = unix_now();
    if job.status != Status::Created {
        // A retry after an earlier call committed: report where that call left the job.
        return already_claimed(&job, now);
    }
    let Some(deadline) = claim_job(&state, sub, &job, now).await? else {
        // The latest job may have changed since the first read.
        let (_, current) = owned_job(&state, &headers, sub).await?;
        return already_claimed(&current, now);
    };
    dispatch_job(&state, sub, job, deadline).await
}

/// Commit the claim before dispatch. A lost race requires a fresh authorized read.
async fn claim_job(
    state: &AppState,
    sub: &str,
    job: &JobRecord,
    now: u64,
) -> Result<Option<u64>, ApiError> {
    if now > job.created_at + state.upload_window.as_secs() {
        return Err(ApiError::expired());
    }
    let uploaded = state
        .bucket
        .pcp_exists(&job.job_id)
        .await
        .map_err(|error| ApiError::storage("s3", error.to_string()))?;
    if !uploaded {
        counter!("migration.migrate", "outcome" => "not_uploaded").increment(1);
        tracing::warn!(job_id = %job.job_id, "migration job not uploaded");
        return Err(ApiError::not_uploaded());
    }

    let deadline = now + state.job_deadline.as_secs();
    match state.jobs.claim(&job.job_id, sub, now, deadline).await {
        Ok(()) => {
            tracing::info!(job_id = %job.job_id, deadline, "migration job claimed");
            counter!("migration.migrate", "outcome" => "claimed").increment(1);
            Ok(Some(deadline))
        }
        Err(StorageError::UploadWindowPassed) => Err(ApiError::expired()),
        Err(StorageError::NotCreated) => Ok(None),
        Err(error) => Err(ApiError::storage("dynamodb", error.to_string())),
    }
}

/// A dispatch failure fails the claimed job and frees the subject's lock.
async fn dispatch_job(
    state: &AppState,
    sub: &str,
    job: JobRecord,
    deadline: u64,
) -> Result<(StatusCode, Json<MigrateResponse>), ApiError> {
    let host = SocketAddr::new(job.host_ip, state.host_port);
    let request = JobRequest {
        object_key: pcp_key(&job.job_id),
        job_id: job.job_id.clone(),
        sub: sub.to_owned(),
        attested_key_thumbprint: job.attested_key_thumbprint,
        enclave_id: job.enclave_id,
        created_at: Some(job.created_at),
        deadline,
    };
    let Err(error) = state.hosts.submit(host, &request).await else {
        counter!("migration.migrate", "outcome" => "accepted").increment(1);
        return Ok(accepted(deadline));
    };
    let reason = match &error {
        DispatchError::HostBusy => Reason::HostBusy,
        // A host that is gone took its enclave's key with it.
        DispatchError::EnclaveChanged | DispatchError::Host(_) => Reason::EnclaveChanged,
    };
    counter!(
        "migration.migrate",
        "outcome" => "dispatch_failed",
        "reason" => reason.as_str()
    )
    .increment(1);
    tracing::warn!(job_id = %job.job_id, %error, %host, dependency = "host", reason = reason.as_str(), "dispatch failed");
    match state
        .jobs
        .fail_dispatch(&job.job_id, sub, reason, unix_now())
        .await
    {
        // The host may have queued it after all and already finished it.
        Ok(()) | Err(StorageError::NotMigrating) => Err(ApiError::failed(reason)),
        Err(error) => Err(ApiError::storage("dynamodb", error.to_string())),
    }
}

/// Authorize the requested attempt even when a newer migration exists.
async fn acknowledge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(sub): Path<String>,
    Json(request): Json<AcknowledgeMigrationRequest>,
) -> Result<StatusCode, ApiError> {
    let attested_key_thumbprint =
        attested_key_thumbprint(&headers).ok_or_else(ApiError::invalid_device_key)?;
    valid_sub(&sub)?;
    let job = state
        .jobs
        .job_by_id(&request.job_id)
        .await
        .map_err(|error| ApiError::storage("dynamodb", error.to_string()))?
        .ok_or_else(ApiError::not_found)?;
    if job.attested_key_thumbprint != attested_key_thumbprint {
        return Err(ApiError::device_key_mismatch());
    }
    acknowledge_job(&state, &job).await
}

/// Terminal migrated jobs cannot be claimed again. Persist the flag only after both deletes succeed.
async fn acknowledge_job(state: &AppState, job: &JobRecord) -> Result<StatusCode, ApiError> {
    match job.status {
        Status::Created | Status::Migrating => return Err(ApiError::migration_in_progress()),
        Status::Failed => return Err(ApiError::invalid_state()),
        Status::Migrated => {}
    }
    if job.acknowledged {
        return Ok(StatusCode::NO_CONTENT);
    }
    state
        .bucket
        .delete_pcps(&job.job_id)
        .await
        .map_err(|error| ApiError::storage("s3", error.to_string()))?;
    state
        .jobs
        .acknowledge(&job.job_id)
        .await
        .map_err(|error| match error {
            StorageError::NotMigrated => ApiError::invalid_state(),
            error => ApiError::storage("dynamodb", error.to_string()),
        })?;
    counter!("migration.acknowledge", "outcome" => "acknowledged").increment(1);
    tracing::info!(job_id = %job.job_id, "migration PCP download acknowledged");
    Ok(StatusCode::NO_CONTENT)
}

async fn migration_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(sub): Path<String>,
) -> Result<Json<MigrationStatus>, ApiError> {
    let (_, job) = owned_job(&state, &headers, &sub).await?;
    job_status(&state, job).await
}

/// The `sub`'s latest job. A `migrating` job past its deadline reads as `failed (timeout)`
/// without a write; an unacknowledged `migrated` job carries a fresh download URL.
/// Unacknowledged jobs may include a debug report URL when its lookup and signing succeed.
/// Acknowledged migrations return their status without artifact links or S3 lookups.
async fn job_status(state: &AppState, job: JobRecord) -> Result<Json<MigrationStatus>, ApiError> {
    let now = unix_now();
    let mut status = MigrationStatus {
        job_id: Some(job.job_id.clone()),
        acknowledged: job.acknowledged,
        signup_id: job.signup_id,
        status: job.status,
        reason: job.reason,
        retry_policy: (job.status == Status::Failed)
            .then(|| job.reason.unwrap_or(Reason::Unknown).retry_policy()),
        deadline: job.deadline,
        download_url: None,
        download_expires_at: None,
        debug_report_url: None,
        debug_report_expires_at: None,
    };
    tracing::info!(job_id = %job.job_id, status = %job.status.as_str(), "migration status checked");
    if job.acknowledged {
        return Ok(Json(status));
    }
    match job.status {
        Status::Migrating if job.deadline.is_some_and(|deadline| now > deadline) => {
            status.status = Status::Failed;
            status.reason = Some(Reason::Timeout);
            status.retry_policy = Some(Reason::Timeout.retry_policy());
            counter!("migration.status", "outcome" => "timeout").increment(1);
            tracing::warn!(job_id = %job.job_id, status = %job.status.as_str(), "migration timed out");
        }
        Status::Migrated => {
            status.download_url = Some(
                state
                    .bucket
                    .presign_download(&job.job_id, state.presigned_url_ttl)
                    .await
                    .map_err(|error| ApiError::storage("s3", error.to_string()))?,
            );
            status.download_expires_at = Some(now + state.presigned_url_ttl.as_secs());
            counter!("migration.status", "outcome" => "download").increment(1);
            tracing::info!(job_id = %job.job_id, status = %job.status.as_str(), "migration downloaded");
        }
        _ => {}
    }
    let debug_report_url = async {
        if !state.bucket.debug_report_exists(&job.job_id).await? {
            return Ok(None);
        }
        state
            .bucket
            .presign_debug_report(&job.job_id, state.presigned_url_ttl)
            .await
            .map(Some)
    }
    .await;
    match debug_report_url {
        Ok(Some(url)) => {
            status.debug_report_url = Some(url);
            status.debug_report_expires_at = Some(now + state.presigned_url_ttl.as_secs());
        }
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(job_id = %job.job_id, %error, dependency = "s3", operation = "resolve_debug_report", "debug report unavailable; returning migration status");
            counter!("migration.api.debug_report_failures", "reason" => "storage").increment(1);
        }
    }
    Ok(Json(status))
}

/// The answer to a migrate for a job that already left `created`.
fn already_claimed(
    job: &JobRecord,
    now: u64,
) -> Result<(StatusCode, Json<MigrateResponse>), ApiError> {
    match (job.status, job.deadline) {
        (Status::Migrating, Some(deadline)) if now <= deadline => Ok(accepted(deadline)),
        (Status::Migrating, _) => Err(ApiError::failed(Reason::Timeout)),
        (Status::Failed, _) => Err(ApiError::failed(job.reason.unwrap_or(Reason::Timeout))),
        (Status::Created | Status::Migrated, _) => Err(ApiError::invalid_state()),
    }
}

const fn accepted(deadline: u64) -> (StatusCode, Json<MigrateResponse>) {
    (
        StatusCode::ACCEPTED,
        Json(MigrateResponse {
            status: Status::Migrating,
            deadline,
        }),
    )
}

/// The `sub`'s latest job, if the caller's attested key thumbprint matches the stored one.
async fn owned_job<'a>(
    state: &AppState,
    headers: &HeaderMap,
    sub: &'a str,
) -> Result<(&'a str, JobRecord), ApiError> {
    let attested_key_thumbprint =
        attested_key_thumbprint(headers).ok_or_else(ApiError::invalid_device_key)?;
    let sub = valid_sub(sub)?;
    let job = state
        .jobs
        .latest_job(sub)
        .await
        .map_err(|error| ApiError::storage("dynamodb", error.to_string()))?
        .ok_or_else(ApiError::not_found)?;
    if job.attested_key_thumbprint != attested_key_thumbprint {
        return Err(ApiError::device_key_mismatch());
    }
    Ok((sub, job))
}

/// A trimmed `sub` that is not blank, too long or full of control characters.
fn valid_sub(sub: &str) -> Result<&str, ApiError> {
    let sub = sub.trim();
    if sub.is_empty() || sub.len() > MAX_SUB_LEN || sub.chars().any(char::is_control) {
        return Err(ApiError::invalid_sub());
    }
    Ok(sub)
}

/// The attested key thumbprint the auth proxy forwards; the API does not verify devices itself.
fn attested_key_thumbprint(headers: &HeaderMap) -> Option<String> {
    let key = headers.get(DEVICE_KEY_THUMBPRINT)?.to_str().ok()?.trim();
    (!key.is_empty() && key.len() <= MAX_DEVICE_KEY_THUMBPRINT_LEN).then(|| key.to_owned())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}
