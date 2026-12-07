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
