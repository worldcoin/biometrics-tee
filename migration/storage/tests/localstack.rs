//! The job lifecycle and the upload check against `LocalStack`, which enforces the transaction
//! conditions the unit tests can only assert the shape of.
//!
//! Needs `LocalStack` with S3 and `DynamoDB`, e.g. `docker compose -f migration/api/docker-compose.yml
//! up -d localstack`, then `cargo test -p di-migration-storage --test localstack -- --ignored`.
//! `LOCALSTACK_ENDPOINT` overrides the default `http://localhost:4566`.

use std::net::{IpAddr, Ipv4Addr};

use aws_sdk_dynamodb::types::{
    AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
};
use di_migration_primitives::{EnclaveId, JobId, Reason, Status};
use di_migration_storage::{
    JobOwnership, JobTable, NewJob, PcpBucket, StorageError, schema::pcp_key,
};

const NOW: u64 = 1_800_000_000;

fn endpoint() -> String {
    std::env::var("LOCALSTACK_ENDPOINT").unwrap_or_else(|_| "http://localhost:4566".to_owned())
}

async fn sdk_config() -> aws_config::SdkConfig {
    aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new("us-east-1"))
        .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
            "test", "test", None, None, "test",
        ))
        .endpoint_url(endpoint())
        .load()
        .await
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", &JobId::new().as_str().replace('-', "")[..16])
}

async fn table() -> (JobTable, aws_sdk_dynamodb::Client, String) {
    let client = aws_sdk_dynamodb::Client::new(&sdk_config().await);
    let name = unique("storage-test");
    client
        .create_table()
        .table_name(&name)
        .billing_mode(BillingMode::PayPerRequest)
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("id")
                .attribute_type(ScalarAttributeType::S)
                .build()
                .expect("definition should build"),
        )
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("id")
                .key_type(KeyType::Hash)
                .build()
                .expect("key should build"),
        )
        .send()
        .await
        .expect("table should be created");
    (JobTable::new(client.clone(), name.clone()), client, name)
}

fn new_job(sub: &str, created_at: u64) -> NewJob {
    NewJob {
        job_id: JobId::new(),
        sub: sub.to_owned(),
        attested_key_thumbprint: "device-key".to_owned(),
        ownership: JobOwnership::Device,
        host_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
        enclave_id: EnclaveId::from_commitment([7; 32]),
        created_at,
        active_until: created_at + 420,
        expires_at: created_at + 172_800,
    }
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn the_job_lifecycle_honours_the_sub_lock() {
    let (jobs, client, name) = table().await;

    // An init creates the job and takes the lock.
    let first = new_job("sub-a", NOW);
    jobs.create_job(&first)
        .await
        .expect("first job should be created");
    let latest = jobs.latest_job("sub-a").await.expect("read").expect("job");
    assert_eq!(latest.job_id, first.job_id);
    assert_eq!(latest.status, Status::Created);
    assert_eq!(latest.enclave_id, first.enclave_id);
    assert!(!latest.acknowledged);
    assert_eq!(
        jobs.acknowledge(&first.job_id).await,
        Err(StorageError::NotMigrated)
    );

    // A second init for the same sub is refused while the first is active; another sub is not.
    assert_eq!(
        jobs.create_job(&new_job("sub-a", NOW + 1)).await,
        Err(StorageError::ActiveJob)
    );
    jobs.create_job(&new_job("sub-b", NOW + 1))
        .await
        .expect("another sub is independent");

    // Migrate claims it once, and keeps the lock until the deadline.
    let deadline = NOW + 600;
    jobs.claim(&first.job_id, "sub-a", NOW + 60, deadline)
        .await
        .expect("claim should succeed");
    assert_eq!(
        jobs.claim(&first.job_id, "sub-a", NOW + 60, deadline).await,
        Err(StorageError::NotCreated)
    );
    let latest = jobs.latest_job("sub-a").await.expect("read").expect("job");
    assert_eq!(latest.status, Status::Migrating);
    assert_eq!(
        jobs.acknowledge(&first.job_id).await,
        Err(StorageError::NotMigrated)
    );
    assert_eq!(latest.deadline, Some(deadline));
    assert_eq!(
        jobs.create_job(&new_job("sub-a", NOW + 500)).await,
        Err(StorageError::ActiveJob),
        "the claimed job stays active until its deadline"
    );

    // A failed dispatch fails the job and releases the lock at once.
    jobs.fail_dispatch(&first.job_id, "sub-a", Reason::EnclaveChanged, NOW + 60)
        .await
        .expect("dispatch failure should be recorded");
    let latest = jobs.latest_job("sub-a").await.expect("read").expect("job");
    assert_eq!(latest.status, Status::Failed);
    assert_eq!(latest.reason, Some(Reason::EnclaveChanged));
    assert_eq!(latest.completed_at, Some(NOW + 60));

    let retry = new_job("sub-a", NOW + 501);
    jobs.create_job(&retry)
        .await
        .expect("a new init is allowed after a failed dispatch");
    assert_eq!(
        jobs.latest_job("sub-a")
            .await
            .expect("read")
            .expect("job")
            .job_id,
        retry.job_id
    );

    // The superseded job can no longer be claimed or failed through the lock.
    assert_eq!(
        jobs.claim(&first.job_id, "sub-a", NOW + 60, deadline).await,
        Err(StorageError::NotCreated)
    );

    client.delete_table().table_name(&name).send().await.ok();
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn an_expired_init_frees_the_lock() {
    let (jobs, client, name) = table().await;

    let abandoned = new_job("sub-c", NOW);
    jobs.create_job(&abandoned).await.expect("created");

    let after_window = new_job("sub-c", abandoned.active_until + 1);
    jobs.create_job(&after_window)
        .await
        .expect("an init past the previous job's active window is allowed");

    client.delete_table().table_name(&name).send().await.ok();
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn a_migrate_after_the_upload_window_is_refused() {
    let (jobs, client, name) = table().await;

    let late = new_job("sub-d", NOW);
    jobs.create_job(&late).await.expect("created");

    assert_eq!(
        jobs.claim(&late.job_id, "sub-d", late.active_until + 1, NOW + 900)
            .await,
        Err(StorageError::UploadWindowPassed)
    );
    let latest = jobs.latest_job("sub-d").await.expect("read").expect("job");
    assert_eq!(latest.status, Status::Created);

    jobs.claim(&late.job_id, "sub-d", late.active_until, NOW + 900)
        .await
        .expect("the last second of the window still claims");

    client.delete_table().table_name(&name).send().await.ok();
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn a_finished_job_frees_its_sub_but_a_late_one_stays_timed_out() {
    let (jobs, client, name) = table().await;
    let deadline = NOW + 600;

    // Finishing in time records the outcome and lets the sub init again at once.
    let done = new_job("sub-e", NOW);
    jobs.create_job(&done).await.expect("created");
    jobs.claim(&done.job_id, "sub-e", NOW + 60, deadline)
        .await
        .expect("claimed");
    jobs.mark_migrated(
        &done.job_id,
        "sub-e",
        "result/done",
        "new-signup-id",
        deadline,
    )
    .await
    .expect("the last second of the deadline still records");
    let latest = jobs.latest_job("sub-e").await.expect("read").expect("job");
    assert_eq!(latest.status, Status::Migrated);
    assert_eq!(latest.result_key.as_deref(), Some("result/done"));
    jobs.create_job(&new_job("sub-e", NOW + 120))
        .await
        .expect("a finished job no longer blocks its sub");

    // Finishing after the deadline is refused, so `failed (timeout)` stays the answer.
    let late = new_job("sub-f", NOW);
    jobs.create_job(&late).await.expect("created");
    jobs.claim(&late.job_id, "sub-f", NOW + 60, deadline)
        .await
        .expect("claimed");
    assert_eq!(
        jobs.mark_failed(
            &late.job_id,
            "sub-f",
            Reason::EnclaveError,
            None,
            deadline + 1
        )
        .await,
        Err(StorageError::NotMigrating)
    );
    let latest = jobs.latest_job("sub-f").await.expect("read").expect("job");
    assert_eq!(latest.status, Status::Migrating);

    client.delete_table().table_name(&name).send().await.ok();
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn only_an_unclaimed_job_of_the_same_device_is_replaced() {
    let (jobs, client, name) = table().await;

    let lost = new_job("sub-g", NOW);
    jobs.create_job(&lost).await.expect("created");

    // Another device cannot take over the sub's job.
    let mut stranger = new_job("sub-g", NOW + 10);
    stranger.attested_key_thumbprint = "other-device".to_owned();
    assert_eq!(
        jobs.replace_job(&stranger, &lost.job_id).await,
        Err(StorageError::ActiveJob)
    );

    // The same device starts over: the lock moves to the new job.
    let retry = new_job("sub-g", NOW + 10);
    jobs.replace_job(&retry, &lost.job_id)
        .await
        .expect("an unclaimed job is replaced");
    let latest = jobs.latest_job("sub-g").await.expect("read").expect("job");
    assert_eq!(latest.job_id, retry.job_id);
    assert_eq!(
        jobs.claim(&lost.job_id, "sub-g", NOW + 20, NOW + 600).await,
        Err(StorageError::UploadWindowPassed),
        "the replaced job can no longer be claimed"
    );

    // Once claimed, the job runs on and is no longer replaced.
    jobs.claim(&retry.job_id, "sub-g", NOW + 20, NOW + 600)
        .await
        .expect("claimed");
    assert_eq!(
        jobs.replace_job(&new_job("sub-g", NOW + 30), &retry.job_id)
            .await,
        Err(StorageError::ActiveJob)
    );

    client.delete_table().table_name(&name).send().await.ok();
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn subject_replacement_allows_a_device_change_and_requires_the_same_mode() {
    let (jobs, client, name) = table().await;
    let legacy = new_job("sub-h", NOW);
    jobs.create_job(&legacy).await.expect("legacy job created");

    let mut subject = new_job("sub-h", NOW + 1);
    subject.ownership = JobOwnership::Subject;
    assert_eq!(
        jobs.replace_job(&subject, &legacy.job_id).await,
        Err(StorageError::ActiveJob)
    );

    let mut subject = new_job("sub-h", legacy.active_until + 1);
    subject.ownership = JobOwnership::Subject;
    jobs.create_job(&subject)
        .await
        .expect("subject job created");
    let device_retry = new_job("sub-h", subject.created_at + 1);
    assert_eq!(
        jobs.replace_job(&device_retry, &subject.job_id).await,
        Err(StorageError::ActiveJob)
    );

    let mut subject_retry = new_job("sub-h", subject.created_at + 1);
    subject_retry.ownership = JobOwnership::Subject;
    subject_retry.attested_key_thumbprint = "other-device".to_owned();
    jobs.replace_job(&subject_retry, &subject.job_id)
        .await
        .expect("the same subject can replace the job from another device");

    let latest = jobs.latest_job("sub-h").await.expect("read").expect("job");
    assert_eq!(latest.job_id, subject_retry.job_id);
    assert_eq!(latest.attested_key_thumbprint, "other-device");
    assert!(latest.owned_by_subject("sub-h"));
    assert!(!latest.owned_by_device("other-device"));

    client.delete_table().table_name(&name).send().await.ok();
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn the_upload_check_sees_the_sealed_pcp() {
    let config = sdk_config().await;
    let s3 = aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&config)
            .force_path_style(true)
            .build(),
    );
    let bucket = unique("storage-test");
    s3.create_bucket()
        .bucket(&bucket)
        .send()
        .await
        .expect("bucket should be created");
    let pcps = PcpBucket::new(s3.clone(), bucket.clone());
    let job_id = JobId::new();

    assert!(!pcps.pcp_exists(&job_id).await.expect("HEAD should answer"));

    s3.put_object()
        .bucket(&bucket)
        .key(pcp_key(&job_id))
        .body(b"sealed".to_vec().into())
        .send()
        .await
        .expect("upload");
    assert!(pcps.pcp_exists(&job_id).await.expect("HEAD should answer"));

    s3.delete_object()
        .bucket(&bucket)
        .key(pcp_key(&job_id))
        .send()
        .await
        .ok();
    s3.delete_bucket().bucket(&bucket).send().await.ok();
}

#[tokio::test]
#[ignore = "needs LocalStack"]
async fn source_iris_failure_round_trips_through_storage() {
    let (jobs, client, name) = table().await;
    let job = new_job("source-iris-test", NOW);
    jobs.create_job(&job).await.expect("created");
    jobs.claim(&job.job_id, "source-iris-test", NOW + 1, NOW + 600)
        .await
        .expect("claimed");
    jobs.mark_failed(
        &job.job_id,
        "source-iris-test",
        Reason::InvalidSourceIrisData,
        None,
        NOW + 2,
    )
    .await
    .expect("failed outcome persisted");
    let latest = jobs
        .latest_job("source-iris-test")
        .await
        .expect("read")
        .expect("job");
    assert_eq!(latest.status, Status::Failed);
    assert_eq!(latest.reason, Some(Reason::InvalidSourceIrisData));
    client
        .delete_table()
        .table_name(&name)
        .send()
        .await
        .expect("delete test table");
}
