//! The audit log: one JSON object per event, written once to a bucket with Object Lock (governance, one year)
//! that the writers cannot read back, overwrite or delete (`audit/<year>/<month>/<day>/<time>-<id>.json`).
//!
//! Writing is best effort for the request that caused it: a failure is logged as an error (`audit write failed`),
//! which a metric filter counts and an alarm reports (template.yaml), and does not undo what the caller did.

use std::future::Future;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clock::{iso_from_unix, now_unix};
use crate::model::sha256_hex;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub at: String,
    /// `submission.created`, `submission.queued`, `scan.completed`, `decision.rejected`, `decision.review`,
    /// `ratelimit.hit`, ...
    pub kind: String,
    /// `api`, `reconcile` or `scanner`.
    pub source: String,
    pub account_id: Option<String>,
    pub publisher: Option<String>,
    pub plugin: Option<String>,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub submission: Option<String>,
    pub detail: Value,
}

static NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl AuditEvent {
    pub fn new(kind: &str, source: &str) -> Self {
        Self {
            at: iso_from_unix(now_unix()),
            kind: kind.to_owned(),
            source: source.to_owned(),
            account_id: None,
            publisher: None,
            plugin: None,
            version: None,
            sha256: None,
            submission: None,
            detail: Value::Null,
        }
    }

    /// `audit/2026/12/07/101500-<hash>-<kind>.json`: unique, so a write never replaces another.
    pub fn key(&self) -> String {
        let (date, time) = self
            .at
            .split_once('T')
            .unwrap_or(("0000-00-00", "00:00:00Z"));
        // Everything that tells two events apart is hashed, with a counter and the clock's nanoseconds: two events of
        // one second (two accounts hitting a limit) never share a key, or the second would be refused and lost.
        let nonce = NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0);
        let digest = sha256_hex(
            format!(
                "{}|{}|{:?}|{:?}|{:?}|{:?}|{nonce}|{nanos}",
                self.at, self.kind, self.submission, self.account_id, self.plugin, self.version
            )
            .as_bytes(),
        );
        format!(
            "audit/{}/{}-{}-{}.json",
            date.replace('-', "/"),
            time.trim_end_matches('Z').replace(':', ""),
            digest.get(0..10).unwrap_or("0"),
            self.kind.replace('.', "-")
        )
    }
}

pub trait AuditSink: Send + Sync {
    fn append(&self, event: AuditEvent) -> impl Future<Output = ()> + Send;
}

pub struct S3Audit {
    client: aws_sdk_s3::Client,
    bucket: String,
}

impl S3Audit {
    pub fn new(client: aws_sdk_s3::Client, bucket: String) -> Self {
        Self { client, bucket }
    }
}

impl AuditSink for S3Audit {
    async fn append(&self, event: AuditEvent) {
        let key = event.key();
        let body = match serde_json::to_vec(&event) {
            Ok(body) => body,
            Err(failure) => {
                tracing::error!(%failure, kind = %event.kind, "audit write failed");
                return;
            }
        };
        let result = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(&key)
            .content_type("application/json")
            .if_none_match("*")
            .body(body.into())
            .send()
            .await;
        if let Err(failure) = result {
            tracing::error!(%key, failure = %aws_sdk_s3::error::DisplayErrorContext(&failure), "audit write failed");
        }
    }
}

/// Drops events (a deployment without the audit bucket configured).
pub struct NoAudit;

impl AuditSink for NoAudit {
    async fn append(&self, event: AuditEvent) {
        tracing::warn!(kind = %event.kind, "audit bucket not configured; event dropped");
    }
}

/// Keeps events in memory (tests).
#[derive(Default, Clone)]
pub struct MemoryAudit {
    pub events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl MemoryAudit {
    pub fn kinds(&self) -> Vec<String> {
        self.events
            .lock()
            .map(|events| events.iter().map(|event| event.kind.clone()).collect())
            .unwrap_or_default()
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .map(|events| events.clone())
            .unwrap_or_default()
    }
}

impl AuditSink for MemoryAudit {
    async fn append(&self, event: AuditEvent) {
        if let Ok(mut events) = self.events.lock() {
            events.push(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_dated_and_unique_per_event() {
        let mut first = AuditEvent::new("scan.completed", "reconcile");
        first.at = "2026-12-07T10:15:00Z".to_owned();
        first.submission = Some("20261207-abc".to_owned());
        let mut second = first.clone();
        second.submission = Some("20261207-def".to_owned());
        assert!(
            first.key().starts_with("audit/2026/12/07/101500-"),
            "{}",
            first.key()
        );
        assert!(first.key().ends_with("-scan-completed.json"));
        assert_ne!(first.key(), second.key());
        // Two events with nothing but the second and the kind in common (the review found these colliding).
        let (mut one, mut two) = (
            AuditEvent::new("ratelimit.hit", "api"),
            AuditEvent::new("ratelimit.hit", "api"),
        );
        (one.at, two.at) = (
            "2026-12-07T10:15:00Z".to_owned(),
            "2026-12-07T10:15:00Z".to_owned(),
        );
        (one.account_id, two.account_id) = (Some("acct-a".to_owned()), Some("acct-b".to_owned()));
        assert_ne!(one.key(), two.key());
        assert_ne!(one.key(), one.key(), "even the same event twice");
    }
}
