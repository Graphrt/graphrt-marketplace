//! What the scanner function does with an SQS event, apart from the Lambda runtime so it can be tested.
//!
//! A scan that cannot finish still leaves a record, so the submission reaches a human:
//! - storage fails: the message is retried, and on the last receive a failed record is written instead;
//! - the scan runs out of time (the deadline of the invocation, less a margin): the task is stopped and a failed
//!   record is written;
//! - the scan panics: the panic is caught and a failed record is written, at once (a retry would panic again);
//! - the process is killed (out of memory, the platform's timeout): nothing runs afterwards, the message returns
//!   after the visibility timeout and, if it keeps failing, lands in the dead letter queue. The sweeper of the
//!   reconcile function turns a submission without a record into a review (`reconcile::sweep`).

use std::sync::Arc;
use std::time::Duration;

use aws_lambda_events::event::sqs::SqsEvent;

use super::clam::MalwareEngine;
use super::pipeline::{Pipeline, ScanError};
use crate::scan::record::ScanMessage;
use crate::store::{ObjectStore, PublishStore};

/// The receive on which a failing message stops being retried.
pub const LAST_ATTEMPT: u32 = 3;
/// Time left for writing the failed record when a scan runs out of time.
pub const DEADLINE_MARGIN: Duration = Duration::from_secs(20);

pub async fn handle_sqs<S, M>(
    pipeline: &Arc<Pipeline<S, M>>,
    event: SqsEvent,
    time_left: Duration,
) -> Result<(), String>
where
    S: ObjectStore + PublishStore + 'static,
    M: MalwareEngine + 'static,
{
    for record in event.records {
        let Some(body) = record.body.as_deref() else {
            continue;
        };
        let attempt: u32 = record
            .attributes
            .get("ApproximateReceiveCount")
            .and_then(|count| count.parse().ok())
            .unwrap_or(1);
        let message: ScanMessage = match serde_json::from_str(body) {
            Ok(message) => message,
            Err(failure) => {
                // Nobody can say which submission it was for; it is dropped, and the sweeper of the reconcile
                // function sends that submission to a human.
                tracing::error!(%failure, "a scan message is not readable; dropped");
                continue;
            }
        };
        scan_one(pipeline, message, attempt, time_left).await?;
    }
    Ok(())
}

async fn scan_one<S, M>(
    pipeline: &Arc<Pipeline<S, M>>,
    message: ScanMessage,
    attempt: u32,
    time_left: Duration,
) -> Result<(), String>
where
    S: ObjectStore + PublishStore + 'static,
    M: MalwareEngine + 'static,
{
    let budget = time_left.saturating_sub(DEADLINE_MARGIN);
    let task = {
        let (pipeline, message) = (Arc::clone(pipeline), message.clone());
        tokio::spawn(async move { pipeline.process(&message).await })
    };
    let abort = task.abort_handle();
    let outcome = tokio::time::timeout(budget, task).await;
    let message_ref = &message;
    let give_up = |why: String| async move {
        let message = message_ref;
        tracing::error!(%why, submission = %message.id, attempt, "the scan is given up; a human reviews the submission");
        pipeline
            .fail(message, &why)
            .await
            .map(|_| ())
            .map_err(|failure| failure.to_string())
    };
    match outcome {
        Err(_elapsed) => {
            abort.abort();
            give_up("the scan did not finish before the function's deadline".to_owned()).await
        }
        Ok(Err(joined)) if joined.is_panic() => give_up("the scanner panicked".to_owned()).await,
        Ok(Err(joined)) => Err(joined.to_string()),
        Ok(Ok(Ok(done))) => {
            tracing::info!(
                submission = %message.id,
                verdict = ?done.report.verdict,
                stable = done.is_stable(),
                findings = done.report.findings.len(),
                "scan stored"
            );
            Ok(())
        }
        Ok(Ok(Err(ScanError::BadMessage(why)))) => {
            tracing::error!(%why, submission = %message.id, "a scan message is invalid; dropped");
            Ok(())
        }
        Ok(Ok(Err(ScanError::Storage(why)))) if attempt >= LAST_ATTEMPT => {
            give_up(format!("the scan failed {attempt} times: {why}")).await
        }
        Ok(Ok(Err(failure))) => Err(failure.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::model::sha256_hex;
    use crate::scan::engine::clam::ClamOutcome;
    use crate::scan::engine::yara::YaraEngine;
    use crate::scan::record::{
        FEEDS_MANIFEST_KEY, FeedEntry, FeedsManifest, ScanRecord, pointer_key,
        submission_record_key, upload_key,
    };
    use crate::scan::rules::testing::plugin_archive;
    use crate::store::{ObjectInfo, SharedMemoryStore, StoreError, WriteCondition, WriteError};

    /// A store that fails reads of the upload on demand, and a malware layer that panics or never returns.
    #[derive(Clone, Default)]
    struct Flaky {
        store: SharedMemoryStore,
        storage_down: std::sync::Arc<AtomicBool>,
    }

    impl ObjectStore for Flaky {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
            if self.storage_down.load(Ordering::SeqCst) && key.starts_with("publish/uploads/") {
                return Err(StoreError::Read {
                    key: key.to_owned(),
                    message: "S3 is down".to_owned(),
                });
            }
            self.store.get(key).await
        }
    }

    impl PublishStore for Flaky {
        async fn get_tagged(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, StoreError> {
            self.store.get_tagged(key).await
        }
        async fn put(
            &self,
            key: &str,
            bytes: Vec<u8>,
            condition: WriteCondition,
        ) -> Result<(), WriteError> {
            self.store.put(key, bytes, condition).await
        }
        async fn head(&self, key: &str) -> Result<Option<ObjectInfo>, StoreError> {
            self.store.head(key).await
        }
        async fn copy(&self, from: &str, to: &str) -> Result<bool, StoreError> {
            self.store.copy(from, to).await
        }
        async fn presign_put(
            &self,
            key: &str,
            size: u64,
            sha: &str,
            expires: Duration,
        ) -> Result<String, StoreError> {
            self.store.presign_put(key, size, sha, expires).await
        }
    }

    #[derive(Clone, Copy)]
    enum Behaviour {
        Fine,
        Panic,
        Hang,
    }

    struct Engine(Behaviour);

    impl MalwareEngine for Engine {
        async fn prepare<S: ObjectStore>(&self, _: &S, _: &FeedsManifest) -> Result<(), String> {
            Ok(())
        }
        async fn scan(&self, _: &Path, _: &[(String, Vec<u8>)]) -> Result<ClamOutcome, String> {
            match self.0 {
                Behaviour::Fine => Ok(ClamOutcome {
                    findings: Vec::new(),
                    seconds: 0.0,
                }),
                Behaviour::Panic => panic!("a parser bug"),
                Behaviour::Hang => {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    Ok(ClamOutcome {
                        findings: Vec::new(),
                        seconds: 0.0,
                    })
                }
            }
        }
    }

    fn setup(behaviour: Behaviour) -> (Flaky, Arc<Pipeline<Flaky, Engine>>, ScanMessage) {
        let flaky = Flaky::default();
        let archive = plugin_archive("acme-crm", &[]);
        flaky.store.insert(&upload_key("sub-1"), archive.clone());
        let fresh = crate::clock::now_iso();
        let feeds = ["main.cvd", "daily.cvd", "bytecode.cvd", "osv-npm"]
            .iter()
            .map(|name| FeedEntry {
                name: (*name).to_owned(),
                key: format!("scan-feeds/{name}"),
                sha256: sha256_hex(b"{\"generated_at\":\"\",\"packages\":{}}"),
                bytes: 1,
                version: None,
                count: None,
                malicious: None,
                fetched_at: fresh.clone(),
            })
            .collect();
        let manifest = FeedsManifest {
            schema: crate::scan::record::FEEDS_SCHEMA.to_owned(),
            updated_at: fresh,
            feeds,
        };
        flaky
            .store
            .insert(FEEDS_MANIFEST_KEY, serde_json::to_vec(&manifest).unwrap());
        let pipeline = Arc::new(Pipeline::new(
            flaky.clone(),
            Engine(behaviour),
            YaraEngine::new().unwrap(),
            std::env::temp_dir(),
            "test".to_owned(),
        ));
        let message = ScanMessage {
            id: "sub-1".to_owned(),
            sha256: sha256_hex(&archive),
            baseline: None,
            enqueued_at: String::new(),
        };
        (flaky, pipeline, message)
    }

    fn event(message: &ScanMessage, receive_count: &str) -> SqsEvent {
        serde_json::from_value(serde_json::json!({"Records": [{
            "messageId": "m-1", "receiptHandle": "r", "body": serde_json::to_string(message).unwrap(),
            "md5OfBody": "", "attributes": {"ApproximateReceiveCount": receive_count},
            "messageAttributes": {}, "eventSourceARN": "arn:aws:sqs:ap-southeast-1:1:q", "eventSource": "aws:sqs", "awsRegion": "ap-southeast-1"
        }]}))
        .unwrap()
    }

    fn record_of(flaky: &Flaky, id: &str) -> ScanRecord {
        serde_json::from_slice(&flaky.store.read(&submission_record_key(id)).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn finding_14_the_receive_count_decides_between_retrying_and_giving_up() {
        let (flaky, pipeline, message) = setup(Behaviour::Fine);
        flaky.storage_down.store(true, Ordering::SeqCst);
        for attempt in ["1", "2"] {
            let result =
                handle_sqs(&pipeline, event(&message, attempt), Duration::from_secs(60)).await;
            assert!(result.is_err(), "attempt {attempt} is retried");
            assert!(flaky.store.read(&pointer_key("sub-1")).is_none());
        }
        handle_sqs(&pipeline, event(&message, "3"), Duration::from_secs(60))
            .await
            .unwrap();
        let record = record_of(&flaky, "sub-1");
        assert!(
            record
                .failure
                .as_deref()
                .is_some_and(|why| why.contains("failed 3 times")),
            "{:?}",
            record.failure
        );
        assert!(
            flaky.store.read(&pointer_key("sub-1")).is_some(),
            "the reconcile function is woken"
        );
        // A missing or unreadable count is the first attempt.
        let (flaky, pipeline, message) = setup(Behaviour::Fine);
        flaky.storage_down.store(true, Ordering::SeqCst);
        assert!(
            handle_sqs(
                &pipeline,
                event(&message, "not a number"),
                Duration::from_secs(60)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn finding_9_a_panic_leaves_a_failed_record_at_once() {
        let (flaky, pipeline, message) = setup(Behaviour::Panic);
        handle_sqs(&pipeline, event(&message, "1"), Duration::from_secs(60))
            .await
            .unwrap();
        let record = record_of(&flaky, "sub-1");
        assert_eq!(record.failure.as_deref(), Some("the scanner panicked"));
        assert!(!record.is_stable() && !record.report.complete);
        assert!(flaky.store.read(&pointer_key("sub-1")).is_some());
    }

    #[tokio::test]
    async fn finding_9_a_scan_that_runs_out_of_time_leaves_a_failed_record() {
        let (flaky, pipeline, message) = setup(Behaviour::Hang);
        // The invocation has 21 seconds left, 20 of them are kept for writing the record.
        let started = std::time::Instant::now();
        handle_sqs(
            &pipeline,
            event(&message, "1"),
            DEADLINE_MARGIN + Duration::from_millis(300),
        )
        .await
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        let record = record_of(&flaky, "sub-1");
        assert!(
            record
                .failure
                .as_deref()
                .is_some_and(|why| why.contains("deadline")),
            "{:?}",
            record.failure
        );
    }

    #[tokio::test]
    async fn messages_that_cannot_be_read_or_trusted_are_dropped_not_retried() {
        let (flaky, pipeline, message) = setup(Behaviour::Fine);
        let garbage: SqsEvent = serde_json::from_value(serde_json::json!({"Records": [{
            "messageId": "m", "receiptHandle": "r", "body": "not json", "md5OfBody": "", "attributes": {},
            "messageAttributes": {}, "eventSourceARN": "arn", "eventSource": "aws:sqs", "awsRegion": "r"
        }]}))
        .unwrap();
        handle_sqs(&pipeline, garbage, Duration::from_secs(60))
            .await
            .unwrap();
        let hostile = ScanMessage {
            id: "../x".to_owned(),
            ..message.clone()
        };
        handle_sqs(&pipeline, event(&hostile, "1"), Duration::from_secs(60))
            .await
            .unwrap();
        assert!(flaky.store.read(&pointer_key("sub-1")).is_none());
    }

    #[tokio::test]
    async fn a_normal_scan_goes_through_the_handler() {
        let (flaky, pipeline, message) = setup(Behaviour::Fine);
        handle_sqs(&pipeline, event(&message, "1"), Duration::from_secs(60))
            .await
            .unwrap();
        assert!(flaky.store.read(&pointer_key("sub-1")).is_some());
    }
}
