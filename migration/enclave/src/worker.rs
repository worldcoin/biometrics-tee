//! Typed adapter over the byte-oriented sandboxed biometric worker.

use di_migration_pcp::PipelineInputs;
use di_worker_protocol::migration::{Failure, MigrationResult};
use zeroize::Zeroizing;

/// Successful output of one execution of the provisioned biometric pipeline.
pub struct MigrationOutput {
    /// Immutable release identifier of the worker bundle that produced the result.
    pub pipeline_version: String,
    /// Validated biometric pipeline result.
    pub result: MigrationResult,
    /// Optional worker JSON report, zeroized when it leaves scope.
    pub debug_report: Option<Zeroizing<String>>,
}

/// Biometric pipeline used for migration.
pub trait Worker: Send + Sync {
    /// Runs the complete migration pipeline, returning validated user-level rejection details.
    ///
    /// # Errors
    ///
    /// Returns a validated rejection from the biometric pipeline.
    fn migrate(&self, inputs: PipelineInputs<'_>) -> Result<MigrationOutput, Failure>;
}

/// Decodes a worker reply and ensures it belongs to the current migration request.
#[cfg(any(target_os = "linux", test))]
fn decode_result(bytes: &[u8], expected_id: u64) -> Result<Result<MigrationResult, Failure>, ()> {
    use di_worker_protocol::{failure::Kind, response::Outcome};

    let response = di_worker_protocol::protobuf::decode_response(bytes).map_err(|_| ())?;
    if expected_id == 0 || response.request_id != expected_id {
        return Err(());
    }
    match response.outcome.ok_or(())? {
        Outcome::Migration(result) => Ok(Ok(*result)),
        Outcome::Failure(failure) => match failure.kind {
            Some(Kind::Migration(failure)) => Ok(Err(failure)),
            _ => Err(()),
        },
    }
}

/// Bounds waiting for a ready worker plus its exchange, inside the host's request budget.
#[cfg(target_os = "linux")]
const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(270);

#[cfg(target_os = "linux")]
/// Sends each request to a fresh pooled worker, so no worker sees two users' images.
pub struct SandboxWorker {
    pool: tabernaculum::OneShotPool,
    /// Keeps one migration in flight at a time.
    in_flight: std::sync::Mutex<()>,
    next_id: std::sync::atomic::AtomicU64,
    pipeline_version: String,
}

#[cfg(target_os = "linux")]
impl SandboxWorker {
    /// Wraps a started pool with the immutable bundle release identifier.
    #[must_use]
    pub const fn new(pool: tabernaculum::OneShotPool, pipeline_version: String) -> Self {
        Self {
            pool,
            in_flight: std::sync::Mutex::new(()),
            next_id: std::sync::atomic::AtomicU64::new(1),
            pipeline_version,
        }
    }
}

#[cfg(target_os = "linux")]
impl Worker for SandboxWorker {
    /// Blocks on the pool, so it must run on a blocking thread inside the tokio runtime.
    fn migrate(&self, inputs: PipelineInputs<'_>) -> Result<MigrationOutput, Failure> {
        use di_worker_protocol::{Request, migration::MigrationRequest, request::Operation};
        use zeroize::Zeroize;

        let request = MigrationRequest {
            face: inputs.thumbnail_png.to_vec(),
            left_iris: inputs.left_ir_png.to_vec(),
            right_iris: inputs.right_ir_png.to_vec(),
        };
        di_worker_protocol::migration::check_image_limits(&request)?;

        let in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut request = Request::new(id, Operation::Migration(request));
        let mut encoded =
            zeroize::Zeroizing::new(di_worker_protocol::protobuf::encode_request(&request));
        if let Some(Operation::Migration(request)) = request.operation.as_mut() {
            request.face.zeroize();
            request.left_iris.zeroize();
            request.right_iris.zeroize();
        }
        let bytes = encoded.len();
        // TODO: tabernaculum drops the request buffer without zeroizing it.
        let request = std::mem::take(&mut *encoded);
        let mut decoded = None;
        let exchange = self.pool.exchange_checked(request, |response| {
            decoded = decode_result(response, id).ok();
            decoded.is_some()
        });
        let outcome = tokio::runtime::Handle::current()
            .block_on(tokio::time::timeout(EXCHANGE_TIMEOUT, exchange));
        drop(in_flight);
        let response = match outcome {
            Ok(Ok(response)) => response,
            Ok(Err(tabernaculum::PoolError::Request(_))) => {
                tracing::warn!(
                    dependency = "worker",
                    bytes,
                    "worker request rejected before sending"
                );
                return Err(Failure::invalid(
                    di_worker_protocol::migration::invalid_request_reason::Reason::ImageTooLarge(
                        di_worker_protocol::migration::ByteLimitExceeded {
                            limit_bytes: di_worker_protocol::framing::MAX_FRAME_BYTES as u64,
                        },
                    ),
                ));
            }
            Ok(Err(error)) => {
                tracing::error!(dependency = "worker", %error, "pooled worker failed");
                return Err(Failure::new(
                    di_worker_protocol::migration::FailureCode::Internal,
                ));
            }
            Err(_) => {
                tracing::error!(
                    dependency = "worker",
                    timeout_secs = EXCHANGE_TIMEOUT.as_secs(),
                    "pooled worker timed out"
                );
                return Err(Failure::new(
                    di_worker_protocol::migration::FailureCode::Internal,
                ));
            }
        };
        drop(Zeroizing::new(response));
        // The pool returns a response only after `accept` decoded it.
        let mut result = decoded.unwrap_or_else(|| {
            Err(Failure::new(
                di_worker_protocol::migration::FailureCode::Internal,
            ))
        })?;
        let debug_report = result.debug_report.take().map(Zeroizing::new);
        Ok(MigrationOutput {
            pipeline_version: self.pipeline_version.clone(),
            result,
            debug_report,
        })
    }
}

#[cfg(test)]
mod tests {
    use di_worker_protocol::{Response, migration, protobuf, response::Outcome};

    use super::decode_result;

    #[test]
    fn worker_response_must_match_request_and_operation() {
        let failure = migration::Failure::new(migration::FailureCode::Internal);
        let response = protobuf::encode_response(&Response::new(
            7,
            di_worker_protocol::Failure::from(failure.clone()).into(),
        ));

        assert_eq!(decode_result(&response, 7).unwrap().unwrap_err(), failure);
        assert!(decode_result(&response, 8).is_err());

        let protocol_failure = protobuf::encode_response(&Response::new(
            7,
            Outcome::Failure(
                di_worker_protocol::protocol_failure::Reason::InvalidOperation(
                    di_worker_protocol::EmptyReason {},
                )
                .into(),
            ),
        ));
        assert!(decode_result(&protocol_failure, 7).is_err());
        assert!(decode_result(b"not protobuf", 7).is_err());
    }
}
