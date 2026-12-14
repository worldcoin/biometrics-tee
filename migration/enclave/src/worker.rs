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

/// Budget for a worker's readiness frame, which follows model initialization.
#[cfg(target_os = "linux")]
pub const WORKER_STARTUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Budget for one exchange; leaves room for PCP assembly in the host's five-minute request budget.
#[cfg(target_os = "linux")]
pub const WORKER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(240);
/// Longest wait for an idle worker; an empty pool fails fast without retiring anything.
#[cfg(target_os = "linux")]
const ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// Safety net above tabernaculum's own timeouts, so they retire a hung worker as failed first.
#[cfg(target_os = "linux")]
const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(
    WORKER_STARTUP_TIMEOUT.as_secs() + WORKER_REQUEST_TIMEOUT.as_secs() + 30,
);
#[cfg(target_os = "linux")]
const IDLE_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// The pool operations [`SandboxWorker`] uses; tests substitute a fake.
#[cfg(target_os = "linux")]
pub trait WorkerPool: Send + Sync {
    /// Workers waiting for a request.
    fn idle(&self) -> usize;
    /// Sends one request to a fresh worker and kills it, as [`tabernaculum::OneShotPool`].
    fn exchange_checked(
        &self,
        request: Vec<u8>,
        accept: impl FnOnce(&[u8]) -> bool,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, tabernaculum::PoolError>>;
}

#[cfg(target_os = "linux")]
impl WorkerPool for tabernaculum::OneShotPool {
    fn idle(&self) -> usize {
        self.status().idle
    }

    fn exchange_checked(
        &self,
        request: Vec<u8>,
        accept: impl FnOnce(&[u8]) -> bool,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, tabernaculum::PoolError>> {
        Self::exchange_checked(self, request, accept)
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct Timeouts {
    acquire: std::time::Duration,
    exchange: std::time::Duration,
}

#[cfg(target_os = "linux")]
/// Sends each request to a fresh pooled worker, so no worker sees two users' images.
pub struct SandboxWorker<P = tabernaculum::OneShotPool> {
    pool: P,
    /// Keeps one migration in flight at a time.
    in_flight: std::sync::Mutex<()>,
    next_id: std::sync::atomic::AtomicU64,
    pipeline_version: String,
    timeouts: Timeouts,
}

#[cfg(target_os = "linux")]
impl<P: WorkerPool> SandboxWorker<P> {
    /// Wraps a started pool with the immutable bundle release identifier.
    #[must_use]
    pub const fn new(pool: P, pipeline_version: String) -> Self {
        Self {
            pool,
            in_flight: std::sync::Mutex::new(()),
            next_id: std::sync::atomic::AtomicU64::new(1),
            pipeline_version,
            timeouts: Timeouts {
                acquire: ACQUIRE_TIMEOUT,
                exchange: EXCHANGE_TIMEOUT,
            },
        }
    }

    /// Waits until the pool has an idle worker, so the exchange never waits on a launch.
    async fn wait_for_idle(&self) -> bool {
        tokio::time::timeout(self.timeouts.acquire, async {
            while self.pool.idle() == 0 {
                tokio::time::sleep(IDLE_POLL).await;
            }
        })
        .await
        .is_ok()
    }
}

#[cfg(target_os = "linux")]
fn internal() -> Failure {
    Failure::new(di_worker_protocol::migration::FailureCode::Internal)
}

#[cfg(target_os = "linux")]
impl<P: WorkerPool> Worker for SandboxWorker<P> {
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

        let runtime = tokio::runtime::Handle::current();
        let in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !runtime.block_on(self.wait_for_idle()) {
            tracing::error!(
                dependency = "worker",
                timeout_secs = self.timeouts.acquire.as_secs(),
                "no idle pooled worker"
            );
            return Err(internal());
        }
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
        // TODO: tabernaculum drops the request, and responses it rejects or abandons, without
        // zeroizing them.
        let request = std::mem::take(&mut *encoded);
        let mut decoded = None;
        let exchange = self.pool.exchange_checked(request, |response| {
            decoded = decode_result(response, id).ok();
            decoded.is_some()
        });
        let outcome = runtime.block_on(tokio::time::timeout(self.timeouts.exchange, exchange));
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
                return Err(internal());
            }
            Err(_) => {
                tracing::error!(
                    dependency = "worker",
                    timeout_secs = self.timeouts.exchange.as_secs(),
                    "pooled worker timed out"
                );
                return Err(internal());
            }
        };
        drop(Zeroizing::new(response));
        // The pool returns a response only after `accept` decoded it.
        let mut result = decoded.unwrap_or_else(|| Err(internal()))?;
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

#[cfg(all(test, target_os = "linux"))]
mod sandbox_tests {
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use di_migration_pcp::PipelineInputs;
    use di_worker_protocol::{
        Response,
        migration::{Failure, FailureCode, ImageRole},
        protobuf,
    };
    use tabernaculum::{ConnectionError, PoolError};

    use super::{SandboxWorker, Timeouts, Worker, WorkerPool};

    enum Reply {
        /// Answers with a worker failure for the request's ID.
        Rejection,
        /// Answers with a reply for another request.
        WrongId,
        Error(PoolError),
        Hang,
    }

    struct FakePool {
        idle: AtomicUsize,
        reply: Reply,
        exchanges: AtomicUsize,
        accepted: Mutex<Vec<bool>>,
    }

    impl WorkerPool for FakePool {
        fn idle(&self) -> usize {
            self.idle.load(Ordering::SeqCst)
        }

        async fn exchange_checked(
            &self,
            request: Vec<u8>,
            accept: impl FnOnce(&[u8]) -> bool,
        ) -> Result<Vec<u8>, PoolError> {
            self.exchanges.fetch_add(1, Ordering::SeqCst);
            let id = protobuf::decode_request(&request).unwrap().request_id;
            let failure = || di_worker_protocol::Failure::from(rejection());
            let response = match &self.reply {
                Reply::Rejection => protobuf::encode_response(&Response::new(id, failure().into())),
                Reply::WrongId => {
                    protobuf::encode_response(&Response::new(id + 1, failure().into()))
                }
                Reply::Error(error) => return Err(error.clone()),
                Reply::Hang => std::future::pending().await,
            };
            let accepted = accept(&response);
            self.accepted.lock().unwrap().push(accepted);
            if accepted {
                Ok(response)
            } else {
                Err(PoolError::Worker(ConnectionError::Protocol))
            }
        }
    }

    fn worker(idle: usize, reply: Reply) -> Arc<SandboxWorker<FakePool>> {
        let mut worker = SandboxWorker::new(
            FakePool {
                idle: AtomicUsize::new(idle),
                reply,
                exchanges: AtomicUsize::new(0),
                accepted: Mutex::new(Vec::new()),
            },
            "test".to_owned(),
        );
        worker.timeouts = Timeouts {
            acquire: Duration::from_millis(200),
            exchange: Duration::from_millis(200),
        };
        Arc::new(worker)
    }

    async fn migrate(worker: &Arc<SandboxWorker<FakePool>>) -> Result<(), Failure> {
        let worker = Arc::clone(worker);
        tokio::task::spawn_blocking(move || {
            worker
                .migrate(PipelineInputs {
                    left_ir_png: b"left",
                    right_ir_png: b"right",
                    thumbnail_png: b"face",
                })
                .map(|_| ())
        })
        .await
        .unwrap()
    }

    fn internal() -> Failure {
        Failure::new(FailureCode::Internal)
    }

    fn rejection() -> Failure {
        Failure::new(FailureCode::QualityRejected).at_image(ImageRole::Face)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_worker_rejection_passes_through() {
        let worker = worker(1, Reply::Rejection);
        assert_eq!(migrate(&worker).await.unwrap_err(), rejection());
        assert_eq!(*worker.pool.accepted.lock().unwrap(), [true]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reply_for_another_request_is_rejected() {
        let worker = worker(1, Reply::WrongId);
        assert_eq!(migrate(&worker).await.unwrap_err(), internal());
        assert_eq!(*worker.pool.accepted.lock().unwrap(), [false]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_pool_fails_without_an_exchange() {
        let worker = worker(0, Reply::Rejection);
        assert_eq!(migrate(&worker).await.unwrap_err(), internal());
        assert_eq!(worker.pool.exchanges.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_oversized_request_is_reported_as_too_large() {
        let worker = worker(
            1,
            Reply::Error(PoolError::Request(ConnectionError::InvalidRequest)),
        );
        let failure = migrate(&worker).await.unwrap_err();
        assert_eq!(failure.code(), FailureCode::InvalidRequest);
        assert!(failure.invalid_request_reason.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pool_errors_and_hangs_are_internal() {
        for reply in [
            Reply::Error(PoolError::Worker(ConnectionError::RequestTimeout)),
            Reply::Error(PoolError::ShutDown),
            Reply::Hang,
        ] {
            let worker = worker(1, reply);
            assert_eq!(migrate(&worker).await.unwrap_err(), internal());
            assert_eq!(worker.pool.exchanges.load(Ordering::SeqCst), 1);
        }
    }
}
