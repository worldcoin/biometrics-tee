//! Worker launch and enclave serving on Linux.

use std::{
    path::Path,
    sync::{Arc, LazyLock},
    time::Duration,
};

use anyhow::{Context, anyhow};
use di_migration_enclave::{
    attestation::{self, NsmAttestor},
    kms::{KeyWrapper, ManifestSigner},
    rng, server,
    startup_config::StartupConfig,
    state::EnclaveState,
    worker::{SandboxWorker, WORKER_REQUEST_TIMEOUT, WORKER_STARTUP_TIMEOUT},
};
use di_migration_enclave_primitives::{MAX_MIGRATION_DIAGNOSTIC_BYTES, PONTIFEX_PORT};
use pontifex::SecureModule;
use tabernaculum::{
    ConnectionConfig, Launcher, Limits, OneShotPool, PoolConfig, PoolError, RestartPolicy,
    SandboxConfig, SeccompPolicy, WorkerOutput,
    bundle::{
        BootstrapConfig,
        enclave::{self, Bootstrap},
    },
};
use tracing_subscriber::EnvFilter;

/// Worker's virtual address-space limit: 8 GiB.
const WORKER_ADDRESS_SPACE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Long enough that two slots hanging at startup exceed the default five failures, so a wedged
/// pool exits the enclave instead of reporting healthy.
const RESTART_WINDOW: Duration = Duration::from_secs(420);
const _: () = assert!(
    RESTART_WINDOW.as_secs() >= 3 * (WORKER_STARTUP_TIMEOUT.as_secs() + 20),
    "restart window must fit three startup timeouts per slot"
);

/// The reviewed default seccomp policy, unchanged.
static SANDBOX_POLICY: LazyLock<SeccompPolicy> = LazyLock::new(SeccompPolicy::default_worker);

/// Receives the worker and forks its launcher while the process is single-threaded, then serves.
pub(super) fn run() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
    // Panic messages can carry request data; log only that one happened.
    std::panic::set_hook(Box::new(|_| {
        tracing::error!("enclave panicked");
    }));

    // The boot key must come from hardware entropy; fail before taking the bundle.
    rng::verify_nsm_hwrng_current().context("Nitro hardware RNG is not configured")?;
    let boot = enclave::accept(&BootstrapConfig::default(), Path::new(enclave::STAGING_DIR))
        .context("worker bundle provisioning failed")?;
    let runtime = boot.runtime();
    let config = StartupConfig::from_value(
        runtime
            .application_config
            .clone()
            .context("migration startup configuration is missing")?,
    )?;
    tracing::info!(worker_sha384 = %runtime.sha384, "worker executable provisioned");
    let pipeline_version = runtime.sha384.clone();
    let output = worker_output().context("failed to read the boot measurements")?;
    let launcher = Launcher::fork(
        &runtime.binary,
        SandboxConfig {
            root: runtime.root.path(),
            limits: Limits {
                address_space_bytes: WORKER_ADDRESS_SPACE_BYTES,
                max_threads: 32,
            },
            policy: &SANDBOX_POLICY,
            output,
        },
        ConnectionConfig {
            startup_timeout: WORKER_STARTUP_TIMEOUT,
            request_timeout: WORKER_REQUEST_TIMEOUT,
            max_request_bytes: di_worker_protocol::framing::MAX_FRAME_BYTES,
            // Allow a maximum-size report plus the existing biometric result budget.
            max_response_bytes: MAX_MIGRATION_DIAGNOSTIC_BYTES + 1024 * 1024,
            ..ConnectionConfig::default()
        },
    )
    .context("sandboxed worker launcher failed to start")?;
    let pool_config = PoolConfig {
        size: config.pool_size,
        ready: di_worker_protocol::protobuf::decode_ready,
        restart: RestartPolicy {
            window: RESTART_WINDOW,
            ..RestartPolicy::default()
        },
        ..PoolConfig::default()
    };

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start enclave executor")?
        .block_on(async {
            let pool = OneShotPool::start(launcher, pool_config, pool_failed)
                .await
                .context("sandboxed worker pool failed to start")?;
            serve(boot, SandboxWorker::new(pool, pipeline_version), config).await
        })
}

/// Worker output can carry biometric diagnostics, so only a debug enclave exposes it.
fn worker_output() -> anyhow::Result<WorkerOutput> {
    // A local handle: the global one needs the async runtime, which must start after the fork.
    let nsm = SecureModule::connect()?;
    let document = nsm.attest(None::<Vec<u8>>, None::<Vec<u8>>, None::<Vec<u8>>)?;
    nsm.disconnect();
    if !attestation::has_zeroed_measurements(&document) {
        return Ok(WorkerOutput::Discard);
    }
    tracing::warn!(
        dependency = "worker",
        "debug enclave: worker stdout/stderr go to the console"
    );
    Ok(WorkerOutput::Inherit)
}

/// A crash-looping pool or a dead launcher cannot recover within a boot; init tears the
/// enclave down on exit.
fn pool_failed(error: PoolError) -> ! {
    tracing::error!(dependency = "worker", %error, "terminal worker pool failure; exiting enclave");
    std::process::exit(1)
}

/// Boots the attested state, acknowledges the bundle once everything is up, then serves.
// Err exits non-zero so the provisioner restarts the enclave rather than idling without a server.
async fn serve(
    boot: Bootstrap,
    worker: SandboxWorker,
    config: StartupConfig,
) -> anyhow::Result<()> {
    attestation::connect()
        .await
        .context("Nitro Secure Module is unavailable")?;
    let key_wrapper = KeyWrapper::from_parent(config.pcp_kms_key_arn)
        .context("invalid PCP wrapping KMS configuration")?;
    let mut state = EnclaveState::generate(
        Arc::new(NsmAttestor),
        config.issuer_pubkey,
        key_wrapper,
        Box::new(worker),
    )
    .map_err(|error| anyhow!("failed to boot enclave state: {error:?}"))?;
    tracing::info!("PCP key wrapping configured");
    state.set_manifest_signer(
        ManifestSigner::from_parent(config.pcp_kms_signing_key_arn)
            .await
            .context("failed to configure manifest-signing KMS key")?,
    );
    tracing::info!("PCP manifest signing configured");
    let refresh = state.start_attestation_refresh();

    let document = SecureModule::global()
        .attest(None::<Vec<u8>>, None::<Vec<u8>>, None::<Vec<u8>>)
        .context("failed to read the boot measurements")?;
    attestation::log_boot_measurements(&document);
    state.set_report_metadata(
        di_migration_enclave::debug_report::RuntimeMetadata::collect(
            boot.runtime().sha384.clone(),
            &document,
        ),
    );

    // The verified runtime root must outlive the workers, which the server owns.
    let _runtime = boot
        .acknowledge()
        .context("failed to acknowledge worker startup")?;

    tokio::select! {
        result = server::start(Arc::new(state), PONTIFEX_PORT) => {
            result.inspect_err(|error| tracing::error!(%error, "enclave Pontifex server stopped"))
        }
        result = refresh => Err(anyhow!("channel key attestation refresh stopped: {result:?}")),
    }
}
