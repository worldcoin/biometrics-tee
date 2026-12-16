//! The Migration API's public HTTP API, called by the app.

use serde::{Deserialize, Serialize};

use crate::{EnclaveId, JobId, Reason, RetryPolicy, Status};

pub use crate::host_api::{ErrorBody, ErrorEnvelope};

/// The caller's attested key thumbprint, set by the auth proxy in front of the API once it has
/// verified the device.
pub const DEVICE_KEY_THUMBPRINT: &str = "x-attested-key-thumbprint";

/// `200` body of `GET /v1/version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionResponse {
    /// The package version of the running migration API.
    pub api_version: String,
    /// The configured version identifier of the deployed biometric engine.
    pub biometric_engine_version: String,
}

/// `POST /v1/init-migration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitMigrationRequest {
    /// The account to migrate; the ownership proof is over it.
    pub sub: String,
    /// Standard base64 ownership proof.
    pub proof: String,
    /// The challenge the proof was built for.
    pub challenge_id: String,
}

/// `200` body of `POST /v1/init-migration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitMigrationResponse {
    /// The enclave boot the PCP must be sealed to.
    pub enclave_id: EnclaveId,
    /// COSE attestation document, standard padded base64.
    pub attestation: String,
    /// Full X-Wing public key, standard padded base64.
    pub enclave_public_key: String,
    /// Presigned S3 URL the sealed PCP is uploaded to with `PUT`.
    pub upload_url: String,
    /// Unix seconds at which the upload URL expires. Absent on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_expires_at: Option<u64>,
    /// Unix seconds by which migrate must be called; later the app must init again.
    pub migrate_by: u64,
    /// The current approved PCR registry and its matching Sigstore bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_pcr_registry: Option<ApprovedPcrRegistry>,
}

/// Signed PCR registry and Sigstore bundle from a single registry revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedPcrRegistry {
    /// Exact bytes of approved-pcrs.json, standard padded base64.
    pub registry: String,
    /// Exact bytes of approved-pcrs.sigstore.json, standard padded base64.
    pub bundle: String,
}

/// `202` body of `POST /v1/migrations/{sub}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrateResponse {
    /// Always `migrating`.
    pub status: Status,
    /// Unix seconds after which an unfinished job reads as `failed (timeout)`.
    pub deadline: u64,
}

/// `200` body of `GET /v1/migrations/{sub}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStatus {
    /// Identifies this attempt when acknowledging its download. Absent from older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<JobId>,
    /// The app acknowledged the download and both PCP objects were deleted.
    #[serde(default)]
    pub acknowledged: bool,
    /// Signup ID of the migrated PCP, present once migration succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signup_id: Option<String>,
    /// The job's state; a `migrating` job past its deadline reads as `failed`.
    pub status: Status,
    /// Why it failed, once `failed`. Newer backend reasons deserialize as [`Reason::Unknown`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_reason"
    )]
    pub reason: Option<Reason>,
    /// What to do after a job fails. Absent for other statuses and on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_policy: Option<RetryPolicy>,
    /// Unix seconds the job must finish by, once migrate was called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<u64>,
    /// Presigned S3 URL of the result, sealed to the app, once `migrated` and unacknowledged.
    /// Issued only to the job's stored attested key thumbprint; possession of the URL
    /// authorizes an S3 download until it expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    /// Unix seconds `download_url` stops working; poll again for a fresh one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_expires_at: Option<u64>,
    /// Presigned URL of the job's debug report, when present and not acknowledged.
    /// The report is sealed to the personal-custody key.
    /// Issued only to the stored attested key thumbprint; possession authorizes S3 download.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_report_url: Option<String>,
    /// Unix seconds `debug_report_url` expires; poll again for a fresh URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_report_expires_at: Option<u64>,
}

fn deserialize_reason<'de, D>(deserializer: D) -> Result<Option<Reason>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
        .map(|reason| reason.map(|value| value.parse().unwrap_or(Reason::Unknown)))
}

/// `POST /v1/migrations/{sub}/ack`. Binds deletion to the downloaded attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcknowledgeMigrationRequest {
    /// The job ID returned with the downloaded PCP's status.
    pub job_id: JobId,
}

/// Machine-readable error codes. A migrate whose dispatch failed answers with the [`Reason`]
/// as its code.
pub mod codes {
    /// The attested key thumbprint header is missing or invalid.
    pub const INVALID_DEVICE_KEY: &str = "invalid_device_key";
    /// The API has no configured biometric engine version.
    pub const BIOMETRIC_ENGINE_VERSION_UNAVAILABLE: &str = "biometric_engine_version_unavailable";
    /// The device public key is not standard Base64 encoding of 32 bytes.
    pub const INVALID_DEVICE_PUBLIC_KEY: &str = "invalid_device_public_key";
    /// No host has room; retry after `Retry-After`.
    pub const AT_CAPACITY: &str = "at_capacity";
    /// The `sub` already has an active migration; poll it instead.
    pub const MIGRATION_IN_PROGRESS: &str = "migration_in_progress";
    /// The `sub` has no migration.
    pub const NOT_FOUND: &str = "not_found";
    /// The attested key thumbprint does not match the one stored at init.
    pub const DEVICE_KEY_MISMATCH: &str = "device_key_mismatch";
    /// Migrate was called before the sealed PCP was uploaded.
    pub const NOT_UPLOADED: &str = "not_uploaded";
    /// Migrate came after the upload window; the app must init again.
    pub const EXPIRED: &str = "expired";
    /// The migration already finished.
    pub const INVALID_STATE: &str = "invalid_state";
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::MigrationStatus;
    use crate::{Reason, RetryPolicy};

    #[test]
    fn known_status_reasons_round_trip() {
        for reason in Reason::ALL {
            let status: MigrationStatus = serde_json::from_value(json!({
                "status": "failed", "reason": reason.as_str(),
            }))
            .unwrap();
            assert_eq!(status.reason, Some(reason));
            assert_eq!(status.retry_policy, None);
            assert_eq!(
                serde_json::to_value(status).unwrap()["reason"],
                reason.as_str()
            );
        }
    }

    #[test]
    fn future_status_reasons_fall_back_to_unknown() {
        let status: MigrationStatus = serde_json::from_value(json!({
            "status": "failed", "reason": "future_backend_reason", "deadline": 123,
            "retry_policy": "future_retry_policy",
        }))
        .unwrap();
        assert_eq!(status.reason, Some(Reason::Unknown));
        assert!(!status.reason.unwrap().is_retriable());
        assert_eq!(status.retry_policy, Some(RetryPolicy::NonRetryable));
        assert_eq!(status.deadline, Some(123));
        // Storage parsing remains strict.
        assert!("future_backend_reason".parse::<Reason>().is_err());
    }

    #[test]
    fn absent_status_reasons_remain_absent() {
        for body in [
            json!({"status": "created"}),
            json!({"status": "created", "reason": null}),
        ] {
            let status: MigrationStatus = serde_json::from_value(body).unwrap();
            assert_eq!(status.reason, None);
            assert!(
                serde_json::to_value(status)
                    .unwrap()
                    .get("reason")
                    .is_none()
            );
        }
    }

    #[test]
    fn non_string_status_reasons_are_rejected() {
        for reason in [json!(42), json!(true), json!([]), json!({})] {
            assert!(
                serde_json::from_value::<MigrationStatus>(json!({
                    "status": "failed", "reason": reason,
                }))
                .is_err()
            );
        }
    }
}
