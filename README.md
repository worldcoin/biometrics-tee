## Deep Identifier Migration

WIP

The API uses the [shared proof verification client](https://github.com/worldcoin/world-id-proof-verification/tree/main/client),
pinned in `Cargo.toml`, for verification and cached service JWTs.
`PROOF_JWT_ALGORITHM` accepts `ES256` (the default) or `ML-DSA-65`. Set
`PROOF_JWT_KMS_KEY_ID` to an AWS KMS `ECC_NIST_P256` key for `ES256` or an
`ML_DSA_65` key for `ML-DSA-65`. Use the full key or alias ARN for cross-account
signing. Before switching algorithms, configure the verifier to trust the matching
key for `PROOF_JWT_SUBJECT` (default `tee-migration`) and deploy the algorithm
and key ID together.
The verification service must support its request body: UUID `challenge_id`,
`credential_sub`, and `proof`. Challenge type is recovered from the stored challenge;
`PROOF_CHALLENGE_TYPE` is no longer configured on the migration API.
`PROOF_VERIFY_TIMEOUT_SECS` must be positive and bounds verification HTTP requests.
The shared JWT provider bounds KMS signing to ten seconds, including SDK retries.

Set `BIOMETRIC_ENGINE_VERSION` on the migration API to the version identifier of the
deployed biometric engine. Signed requests to `GET /v1/version` return
`api_version` from the running API's Cargo package version and
`biometric_engine_version` from that environment variable. The Rust client method
`MigrationApiClient::version` signs the request with the integrity token and
device key. Route this endpoint through the same attestation gateway policy as
the other migration routes, which verifies the signature and sets
`X-Attested-Key-Thumbprint`. If `BIOMETRIC_ENGINE_VERSION` is unset, the endpoint
returns 503.

When a job is `failed`, `GET /v1/migrations/{sub}` includes a `retry_policy`.

- `retryable` allows a fresh migration attempt with bounded retries and backoff.
- `non_retryable` requires investigation or correction before another attempt.
- `retry_on_version_update` applies to biometric quality and spoof rejections.
  Start a fresh attempt after the biometric engine is updated. Its configured
  version is available from `GET /v1/version`.

After saving the migrated PCP, call the signed `POST /v1/migrations/{sub}/ack`
endpoint with JSON `{"job_id": "<job ID>"}` from the status response
(Rust client: `MigrationApiClient::acknowledge`). It requires the device
key used at init and a `migrated` job; created, running (including timed-out), and
failed jobs return 409. A successful call returns 204 after deleting `pcp/{job_id}`
and `result/{job_id}` from S3 and setting the job's `acknowledged` flag in DynamoDB.
Subsequent status requests return 200 OK with `acknowledged: true`, without PCP
or debug report links or their expiries. Debug report objects
retain their existing retention policy. Repeating acknowledgement still returns 204.

Deletion or table-write failures return a retryable 503. Repeating acknowledgement
is safe, including after a partial deletion. The API's IAM role needs
`s3:DeleteObject` on the input and result prefixes. S3 lifecycle retention remains
necessary for abandoned jobs, retained object versions in versioned buckets, and
objects re-uploaded through a still-valid presigned upload URL.

The host emits `migration.host.job_failures`, tagged with the public `reason` value.
It counts each failed attempt observed by the runner, including jobs skipped after
their queue deadline, even if recording the outcome in DynamoDB fails. It is not
an authoritative count of persisted job statuses or API-side timeouts.

Datadog tracing (`TELEMETRY_PRESET=datadog`) does not enable metrics. Configure the
host to send DogStatsD metrics to the node's Datadog agent:

```yaml
TELEMETRY_METRICS_BACKEND: statsd
TELEMETRY_STATSD_HOST: "$(DATADOG_AGENT_HOST)"
TELEMETRY_STATSD_PORT: "8125"
```

`DATADOG_AGENT_HOST` must be defined earlier in the pod's environment from
`status.hostIP`. The agent must accept UDP traffic from pods on port 8125.
These settings also enable the existing `migration.kms_relay.*` metrics.
The host and API disable the exporter's UDP buffering so low-volume metrics are
sent immediately; the exporter has no periodic flush.
In Datadog, counts per reason can be queried with
`sum:migration.host.job_failures{*} by {reason}.as_count()`.

Debug-report upload failures preserve the primary migration outcome. They emit
`migration.host.debug_report_failures{reason:storage}` and a warning with the job
ID and storage error; the report contents are never logged.

Report lookup or signing failures also preserve the known migration status and
any PCP download URL. The response omits the report URL and expiry, logs a warning,
and increments `migration.api.debug_report_failures{reason:storage}`.

Migration clients seal the recipient `device_public_key` with the PCP and credential
in payload version 2. The key is absent from the init request and job metadata;
only the enclave reads it, for PCP tier encryption. Upgrade the API, hosts,
enclaves, and clients together: legacy payloads without a bound key are rejected.

The enclave seals the PCP response and debug report separately to the same
request-bound Pontifex response key. Export `MigrationResponseOpener::into_secret_bytes()` before
unsealing either artifact and pass the saved secret to the Rust client's
`fetch_pcp` and `fetch_debug_report`; both remove the
Pontifex response envelope and return its plaintext bytes. Response secrets and
unsealed payloads use `Zeroizing<Vec<u8>>` buffers that are wiped on drop. Clone the
saved secret when downloading both artifacts, and keep it private.

Debug reports may contain up to 2 MiB (2,097,152 bytes) of plaintext JSON. The
sealed size limit includes Pontifex overhead. The worker response budget is 3 MiB
to accommodate the report alongside the biometric result.

`JOB_RETENTION_SECS` (or `--job-retention-secs`) controls how long new DynamoDB
job and lock records are retained after init. The default is two weeks
(1,209,600 seconds); existing records keep their original expiration.
Configure S3 object retention separately through the PCP bucket's lifecycle
policy. Both DynamoDB and S3 delete expired data asynchronously. Presigned links
use `PRESIGNED_URL_TTL_SECS`, which defaults to five minutes (300 seconds).

The [migration debug report](migration/enclave/README.md) contains debug information
about the TEE migration.

Roll out matching host, enclave, and client versions: the report sealing format
and accepted size bounds changed. Previously stored reports still use device-key
encryption and cannot be opened with the response key.

### Stage release

1. Publish a GitHub release with a version tag such as `v0.1.0` pointing to a commit on `main`. **Build PCP migration release** publishes the images to GHCR and records the launcher digest, EIF digest, and PCRs from the build.
2. When the build succeeds, run **Publish PCP migration to stage** from `main` with that tag. Review the complete proposed registry and its SHA-256 in the run summary before approving publication.
3. After approval, the workflow signs with the stage KMS key, records the signature in Rekor, and switches the S3 pointer after writing both files. Deploy the approved launcher by its recorded digest with debug mode off.

## Sandboxed workers

The dev and Selfie Check enclaves run their workers through [tabernaculum](https://github.com/worldcoin/tabernaculum), pinned by git revision.
It receives the worker bundle, stages the executable at `bin/worker` and runs it under Minijail with its default seccomp policy.
Each enclave owns its worker protocol; tabernaculum's CI runs the bundle, transport and Minijail process tests.

## Selfie Check enrollment

See [selfie-enrollment](selfie-enrollment/README.md) for the separate embedding-extraction application, attestation contract, native/browser client and staging deployment boundary.
