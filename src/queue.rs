//! The scan queue (SQS): `complete` puts a submission on it, the scanner function takes it off.

use std::future::Future;
use std::sync::{Arc, Mutex};

use crate::scan::record::ScanMessage;

#[derive(Debug, thiserror::Error)]
#[error("scan queue: {0}")]
pub struct QueueError(pub String);

pub trait ScanQueue: Send + Sync {
    fn enqueue(&self, message: &ScanMessage)
    -> impl Future<Output = Result<(), QueueError>> + Send;
}

pub struct SqsQueue {
    client: aws_sdk_sqs::Client,
    url: String,
}

impl SqsQueue {
    pub fn new(client: aws_sdk_sqs::Client, url: String) -> Self {
        Self { client, url }
    }
}

impl ScanQueue for SqsQueue {
    async fn enqueue(&self, message: &ScanMessage) -> Result<(), QueueError> {
        let body =
            serde_json::to_string(message).map_err(|failure| QueueError(failure.to_string()))?;
        self.client
            .send_message()
            .queue_url(&self.url)
            .message_body(body)
            .send()
            .await
            .map(|_| ())
            .map_err(|failure| {
                QueueError(aws_sdk_sqs::error::DisplayErrorContext(&failure).to_string())
            })
    }
}

/// Keeps the messages in memory (tests).
#[derive(Default, Clone)]
pub struct MemoryQueue {
    pub messages: Arc<Mutex<Vec<ScanMessage>>>,
    pub fail: Arc<std::sync::atomic::AtomicBool>,
}

impl MemoryQueue {
    pub fn sent(&self) -> Vec<ScanMessage> {
        self.messages
            .lock()
            .map(|messages| messages.clone())
            .unwrap_or_default()
    }
}

impl ScanQueue for MemoryQueue {
    async fn enqueue(&self, message: &ScanMessage) -> Result<(), QueueError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(QueueError("the queue is down".to_owned()));
        }
        if let Ok(mut messages) = self.messages.lock() {
            messages.push(message.clone());
        }
        Ok(())
    }
}
