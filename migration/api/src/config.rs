use std::{net::SocketAddr, time::Duration};

use clap::{Parser, ValueEnum};
use thiserror::Error;

/// S3 rejects presigned URLs that outlive seven days.
const MAX_PRESIGNED_URL_TTL_SECS: u64 = 7 * 24 * 60 * 60;
const DEFAULT_PRESIGNED_URL_TTL_SECS: &str = "300";

#[derive(Debug, Parser)]
#[command(name = "migration-api")]
pub struct Config {
    #[arg(long, env = "HTTP_ADDR", default_value = "0.0.0.0:8080")]
    pub http_addr: SocketAddr,
    /// Listener for cluster-internal routes; must never be exposed through the gateway.
    #[arg(long, env = "INTERNAL_HTTP_ADDR", default_value = "0.0.0.0:8081")]
    pub internal_http_addr: SocketAddr,
    #[arg(long, env = "DYNAMODB_TABLE_NAME")]
    pub dynamodb_table_name: String,
    #[arg(long, env = "PCP_BUCKET")]
    pub pcp_bucket: String,
    /// Version of the biometric engine deployed for migration.
    #[arg(long, env = "BIOMETRIC_ENGINE_VERSION")]
    pub biometric_engine_version: Option<String>,
    /// Private S3 bucket serving the current approved PCR registry.
    #[arg(long, env = "PCR_REGISTRY_BUCKET")]
    pub pcr_registry_bucket: Option<String>,
    #[arg(
        long,
        env = "PRESIGNED_URL_TTL_SECS",
        default_value = DEFAULT_PRESIGNED_URL_TTL_SECS,
        value_parser = parse_presigned_url_ttl
    )]
    pub presigned_url_ttl: Duration,
    /// How long after init migrate is accepted (Tᵤ); bounds how long an admitted job stays
    /// invisible to admission. Must cover the upload URL's validity.
    #[arg(long, env = "UPLOAD_WINDOW_SECS", default_value_t = 420)]
    pub upload_window_secs: u64,
    /// How long after migrate an unfinished job reads as `failed (timeout)`; must cover a full
    /// host queue, (queue cap + 1) times the job time.
    #[arg(long, env = "JOB_DEADLINE_SECS", default_value_t = 600)]
    pub job_deadline_secs: u64,
    /// Job and lock row retention after init. Configure alongside the PCP bucket lifecycle.
    #[arg(
        long,
        env = "JOB_RETENTION_SECS",
        default_value_t = 28 * 24 * 60 * 60,
        value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64)
    )]
    pub job_retention_secs: u64,
    /// LocalStack and other S3-compatible endpoints only serve path-style addressing.
    #[arg(long, env = "S3_FORCE_PATH_STYLE", default_value_t = false, action = clap::ArgAction::Set)]
    pub s3_force_path_style: bool,
    #[arg(long, env = "PROOF_VERIFICATION_HOST")]
    pub proof_verification_host: String,
    #[arg(long, env = "PROOF_VERIFY_TIMEOUT_SECS", default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..))]
    pub proof_verify_timeout_secs: u64,
    /// Proof verifications in flight per pod, and the idle connections kept for them.
    #[arg(long, env = "PROOF_MAX_CONNS", default_value_t = 16)]
    pub proof_max_conns: usize,
    #[arg(long, env = "PROOF_MAX_PROOF_BODY_BYTES", default_value_t = 1 << 20)]
    pub proof_max_proof_body_bytes: u64,
    /// Algorithm for signing proof verification bearer JWTs.
    #[arg(long, env = "PROOF_JWT_ALGORITHM", value_enum, default_value_t = ProofJwtAlgorithm::Es256)]
    pub proof_jwt_algorithm: ProofJwtAlgorithm,
    /// AWS KMS signing key matching the JWT algorithm. Use a key or alias ARN across accounts.
    #[arg(long, env = "PROOF_JWT_KMS_KEY_ID")]
    pub proof_jwt_kms_key_id: String,
    #[arg(long, env = "PROOF_JWT_SUBJECT", default_value = "tee-migration")]
    pub proof_jwt_subject: String,
    /// The hosts' headless Service; it resolves to every ready host pod.
    #[arg(long, env = "HOST_SERVICE")]
    pub host_service: String,
    /// The port hosts serve their internal API on.
    #[arg(long, env = "HOST_PORT", default_value_t = 8000)]
    pub host_port: u16,
    /// How often the fleet's load is polled.
    #[arg(long, env = "CAPACITY_POLL_INTERVAL_SECS", default_value_t = 5)]
    pub capacity_poll_interval_secs: u64,
    /// A host takes new jobs while its queue is below this share of its capacity; the rest is
    /// headroom for jobs admitted but not yet reported.
    #[arg(long, env = "ADMISSION_THRESHOLD_PERCENT", default_value_t = 70)]
    pub admission_threshold_percent: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ProofJwtAlgorithm {
    #[value(name = "ES256")]
    Es256,
    #[value(name = "ML-DSA-65")]
    MlDsa65,
}

fn parse_presigned_url_ttl(raw: &str) -> Result<Duration, std::num::ParseIntError> {
    raw.parse::<u64>().map(Duration::from_secs)
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("{0}")]
    Parse(#[from] clap::Error),
    #[error("DYNAMODB_TABLE_NAME is required")]
    MissingDynamodbTableName,
    #[error(
        "DYNAMODB_TABLE_NAME must be 3-255 ASCII letters, digits, underscores, hyphens, or dots"
    )]
    InvalidDynamodbTableName,
    #[error("PCP_BUCKET is required and must be 3-63 lowercase letters, digits, hyphens, or dots")]
    InvalidPcpBucket,
    #[error("PCR_REGISTRY_BUCKET must be 3-63 lowercase letters, digits, hyphens, or dots")]
    InvalidPcrRegistryBucket,
    #[error(
        "PRESIGNED_URL_TTL_SECS must be a positive number of seconds, at most {MAX_PRESIGNED_URL_TTL_SECS}"
    )]
    InvalidPresignedUrlTtl,
    #[error("UPLOAD_WINDOW_SECS must be at least PRESIGNED_URL_TTL_SECS")]
    InvalidUploadWindow,
    #[error("JOB_DEADLINE_SECS must be at least 1")]
    InvalidJobDeadline,

    #[error("PROOF_VERIFICATION_HOST is required")]
    MissingProofVerificationHost,
    #[error("PROOF_VERIFICATION_HOST must be an HTTP(S) URL")]
    InvalidProofVerificationHost,
    #[error("PROOF_JWT_KMS_KEY_ID is required")]
    MissingProofJwtKmsKeyId,
    #[error("PROOF_MAX_CONNS must be at least 1")]
    InvalidProofMaxConns,
    #[error("HOST_SERVICE is required")]
    MissingHostService,
    #[error("CAPACITY_POLL_INTERVAL_SECS must be at least 1")]
    InvalidCapacityPollInterval,
    #[error("ADMISSION_THRESHOLD_PERCENT must be between 1 and 100")]
    InvalidAdmissionThreshold,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let config = Self::try_parse()?;
        if config.dynamodb_table_name.trim().is_empty() {
            return Err(ConfigError::MissingDynamodbTableName);
        }
        if !(3..=255).contains(&config.dynamodb_table_name.len())
            || !config
                .dynamodb_table_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(ConfigError::InvalidDynamodbTableName);
        }
        if !valid_bucket_name(&config.pcp_bucket) {
            return Err(ConfigError::InvalidPcpBucket);
        }
        if config
            .pcr_registry_bucket
            .as_deref()
            .is_some_and(|bucket| !valid_bucket_name(bucket))
        {
            return Err(ConfigError::InvalidPcrRegistryBucket);
        }

        if !(1..=MAX_PRESIGNED_URL_TTL_SECS).contains(&config.presigned_url_ttl.as_secs()) {
            return Err(ConfigError::InvalidPresignedUrlTtl);
        }

        if config.upload_window_secs < config.presigned_url_ttl.as_secs() {
            return Err(ConfigError::InvalidUploadWindow);
        }
        if config.job_deadline_secs == 0 {
            return Err(ConfigError::InvalidJobDeadline);
        }

        let host = config.proof_verification_host.trim();
        if host.is_empty() {
            return Err(ConfigError::MissingProofVerificationHost);
        }
        let host_uri: axum::http::Uri = host
            .parse()
            .map_err(|_| ConfigError::InvalidProofVerificationHost)?;
        if !matches!(host_uri.scheme_str(), Some("http" | "https"))
            || host_uri.authority().is_none()
        {
            return Err(ConfigError::InvalidProofVerificationHost);
        }
        if config.proof_jwt_kms_key_id.trim().is_empty() {
            return Err(ConfigError::MissingProofJwtKmsKeyId);
        }
        if config.proof_max_conns == 0 {
            return Err(ConfigError::InvalidProofMaxConns);
        }
        if config.host_service.trim().is_empty() {
            return Err(ConfigError::MissingHostService);
        }
        if config.capacity_poll_interval_secs == 0 {
            return Err(ConfigError::InvalidCapacityPollInterval);
        }
        if !(1..=100).contains(&config.admission_threshold_percent) {
            return Err(ConfigError::InvalidAdmissionThreshold);
        }

        Ok(config)
    }
}

fn valid_bucket_name(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Config, ProofJwtAlgorithm};

    const REQUIRED: [&str; 11] = [
        "migration-api",
        "--dynamodb-table-name",
        "jobs",
        "--pcp-bucket",
        "pcp-bucket",
        "--proof-verification-host",
        "https://proof.example",
        "--proof-jwt-kms-key-id",
        "key",
        "--host-service",
        "hosts",
    ];

    #[test]
    fn proof_verification_requires_a_positive_timeout() {
        assert!(
            Config::try_parse_from(
                REQUIRED
                    .into_iter()
                    .chain(["--proof-verify-timeout-secs", "0"])
            )
            .is_err()
        );
    }

    #[test]
    fn proof_jwt_algorithm_defaults_to_es256() {
        let config = Config::try_parse_from(REQUIRED).expect("valid config");
        assert_eq!(config.proof_jwt_algorithm, ProofJwtAlgorithm::Es256);
    }

    #[test]
    fn proof_jwt_algorithm_accepts_supported_values() {
        for (value, algorithm) in [
            ("ES256", ProofJwtAlgorithm::Es256),
            ("ML-DSA-65", ProofJwtAlgorithm::MlDsa65),
        ] {
            let config = Config::try_parse_from(
                REQUIRED.into_iter().chain(["--proof-jwt-algorithm", value]),
            )
            .expect("supported algorithm");
            assert_eq!(config.proof_jwt_algorithm, algorithm);
        }
    }

    #[test]
    fn proof_jwt_algorithm_rejects_unsupported_values() {
        for value in ["es256", "ML_DSA_65", "none", ""] {
            assert!(
                Config::try_parse_from(
                    REQUIRED.into_iter().chain(["--proof-jwt-algorithm", value])
                )
                .is_err(),
                "accepted {value:?}"
            );
        }
    }

    #[test]
    fn job_retention_defaults_to_twenty_eight_days() {
        let config = Config::try_parse_from(REQUIRED).expect("valid config");
        assert_eq!(config.job_retention_secs, 28 * 24 * 60 * 60);
    }

    #[test]
    fn job_retention_accepts_two_days() {
        let config = Config::try_parse_from(
            REQUIRED
                .into_iter()
                .chain(["--job-retention-secs", "172800"]),
        )
        .expect("valid retention");
        assert_eq!(config.job_retention_secs, 2 * 24 * 60 * 60);
    }

    #[test]
    fn job_retention_rejects_invalid_durations() {
        for value in ["0", "-1", "9223372036854775808"] {
            assert!(
                Config::try_parse_from(REQUIRED.into_iter().chain(["--job-retention-secs", value]))
                    .is_err(),
                "accepted {value}"
            );
        }
    }
}
