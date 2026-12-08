//! Turns a finished scan into the state of its submission. The scanner's role can only write scan records, so
//! this runs with the API's role: when the scanner writes `publish/scans/by-submission/<id>.json`, S3 invokes the
//! `reconcile` function; a publisher asking about a submission that is still `scanning` runs the same code, and
//! a scan that never arrives is turned into a human review after [`STUCK_AFTER_SECONDS`] (fail closed).

use crate::audit::{AuditEvent, AuditSink};
use crate::catalog::Snapshot;
use crate::clock::unix_from_iso;
use crate::model::Kind;
use crate::publish::{
    Publisher, Status, Submission, legacy_upload_key, submission_key, upload_key,
};
use crate::scan::decision::{
    Decision, Outcome, PublisherFacts, Thresholds, decide, note_for, summarize,
};
use crate::scan::record::{BaselineRef, FeedState, Layers, ScanPointer, ScanRecord};
use crate::store::{PublishStore, WriteCondition, WriteError};

/// A submission that has waited this long for its scan record becomes a review.
pub const STUCK_AFTER_SECONDS: u64 = 30 * 60;

#[derive(Debug, PartialEq, Eq)]
pub enum Reconciled {
    /// Not scanning (already decided).
    Skipped,
    /// No such submission, or none this role can read (S3 answers 403 for a key that does not exist): not the same
    /// as "nothing to do".
    Missing,
    /// The scan has not finished; nothing changed.
    Waiting,
    Updated(Box<Submission>),
}

#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    #[error("storage: {0}")]
    Storage(String),
    #[error("the submission changed at the same time")]
    Conflict,
}

/// The last published version of this plugin by this publisher that is not yanked **and that a person approved**:
/// what a new version is compared with. A version published automatically (its statement says `approval: auto`, it
/// only raised the version number of one a person approved) is skipped, so ten updates in a row are each compared
/// with the same human-approved version and the chain is as strong as one update.
pub fn baseline_for(
    snapshot: Option<&Snapshot>,
    name: &str,
    publisher: &str,
) -> Option<BaselineRef> {
    let listing = snapshot?.listing(Kind::Plugin, name)?;
    listing
        .versions
        .iter()
        .filter(|release| {
            release.yanked.is_none()
                && release.approval.is_human()
                && release.publisher_slug.as_deref() == Some(publisher)
        })
        .max_by(|left, right| left.parsed_version.cmp(&right.parsed_version))
        .map(|release| BaselineRef {
            name: name.to_owned(),
            version: release.version.clone(),
            submission: String::new(),
            // The signed statement may one day carry the sha256 of the upload that was approved; when it does it is
            // the one to believe, and the record of the publisher's account has to agree with it.
            upload_sha256: serde_json::from_str::<serde_json::Value>(&release.signed.statement)
                .ok()
                .and_then(|statement| {
                    statement
                        .pointer("/entry/upload_sha256")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_default(),
        })
}

pub fn publisher_facts(
    snapshot: Option<&Snapshot>,
    publisher: Option<&Publisher>,
    submission: &Submission,
) -> PublisherFacts {
    let releases: Vec<_> = snapshot
        .and_then(|snapshot| snapshot.listing(Kind::Plugin, &submission.name))
        .map(|listing| {
            listing
                .versions
                .iter()
                .filter(|release| {
                    release.yanked.is_none()
                        // What counts for the publisher is what a person approved (dormancy, first submission): an
                        // automatic version has a human base and must not make a publisher look active.
                        && release.approval.is_human()
                        && release.publisher_slug.as_deref() == Some(submission.publisher.as_str())
                })
                .collect()
        })
        .unwrap_or_default();
    PublisherFacts {
        announced: (submission.name.clone(), submission.version.clone()),
        publisher_status: publisher.map(|publisher| publisher.status.clone()),
        same_account: publisher
            .is_some_and(|publisher| publisher.account_id == submission.account_id),
        published_versions: releases.len(),
        last_published_unix: releases
            .iter()
            .filter_map(|release| unix_from_iso(&release.published_at))
            .max(),
    }
}

async fn read<S: PublishStore, T: serde::de::DeserializeOwned>(
    store: &S,
    key: &str,
) -> Result<Option<(T, String)>, ReconcileError> {
    match store
        .get_tagged(key)
        .await
        .map_err(|failure| ReconcileError::Storage(failure.to_string()))?
    {
        None => Ok(None),
        Some((bytes, etag)) => serde_json::from_slice(&bytes)
            .map(|value| Some((value, etag)))
            .map_err(|failure| {
                ReconcileError::Storage(format!("{key} is not readable: {failure}"))
            }),
    }
}

/// Decides a submission whose scan finished, or fails closed when it never does. Safe to run any number of times
/// and concurrently: the write is conditional on the record it read.
///
/// - `scanning`: the record the pointer names decides it; no record after [`STUCK_AFTER_SECONDS`] is a review with a
///   provisional summary (`scan.provisional`);
/// - `pending` or `in_review` with a provisional summary: a record that arrives late replaces it, so a `block`
///   found after the timeout is not lost (a `pending` one is rejected; one already `in_review` gets the finding on
///   its note and summary for the reviewer, and the event is audited);
/// - anything else is left alone.
pub async fn reconcile_submission<S: PublishStore, A: AuditSink>(
    store: &S,
    audit: &A,
    snapshot: Option<&Snapshot>,
    thresholds: &Thresholds,
    id: &str,
    now_unix: u64,
) -> Result<Reconciled, ReconcileError> {
    let Some((submission, etag)) = read::<S, Submission>(store, &submission_key(id)).await? else {
        return Ok(Reconciled::Missing);
    };
    let provisional_before = submission
        .scan
        .as_ref()
        .is_some_and(|scan| scan.provisional);
    let open = match submission.status {
        Status::Scanning => true,
        Status::Pending | Status::InReview => provisional_before,
        _ => false,
    };
    if !open {
        return Ok(Reconciled::Skipped);
    }
    let found = real_record(store, &submission).await?;
    let (record, record_key, provisional) = match found {
        Some((record, key)) => (record, key, false),
        None if provisional_before => return Ok(Reconciled::Waiting),
        None => {
            let waited =
                now_unix.saturating_sub(unix_from_iso(&submission.updated_at).unwrap_or(now_unix));
            if waited < STUCK_AFTER_SECONDS {
                return Ok(Reconciled::Waiting);
            }
            let why = "the scan did not finish; a human reviews it";
            let record = ScanRecord::failed(
                &submission.sha256,
                id,
                "none",
                why,
                Vec::<FeedState>::new(),
                Layers::default(),
            );
            (record, String::new(), true)
        }
    };

    let publisher = read::<S, Publisher>(
        store,
        &format!("publish/publishers/{}.json", submission.publisher),
    )
    .await?
    .map(|(publisher, _)| publisher);
    let facts = publisher_facts(snapshot, publisher.as_ref(), &submission);
    let decision: Decision = decide(&record, &facts, thresholds, now_unix);
    let summary = summarize(&record, &record_key, decision, provisional);
    let rejected = summary.decision.outcome == Outcome::Rejected;
    let late = provisional_before && !provisional;
    let was_pending = submission.status != Status::InReview;
    // A late result on a submission a reviewer already has keeps the status the workflow gave it.
    let status = match (rejected, was_pending) {
        (true, true) => Status::Rejected,
        (_, _) if submission.status == Status::InReview => Status::InReview,
        _ => Status::Pending,
    };
    let mut note = note_for(&summary);
    if late && rejected && status == Status::InReview {
        // In front of what the reviewer wrote, which stays.
        let earlier = submission.note.as_deref().unwrap_or_default();
        note =
            format!("The scan finished late and found problems, do not merge. {note} | {earlier}");
        note = note.chars().take(500).collect();
    }
    let decided = Submission {
        status,
        updated_at: crate::clock::iso_from_unix(now_unix),
        note: Some(note),
        upload_key: Some(upload_key(id)),
        scan: Some(summary.clone()),
        ..submission
    };
    let bytes = serde_json::to_vec(&decided)
        .map_err(|failure| ReconcileError::Storage(failure.to_string()))?;
    match store
        .put(&submission_key(id), bytes, WriteCondition::Matches(etag))
        .await
    {
        Ok(()) => {}
        Err(WriteError::Conflict { .. }) => return Err(ReconcileError::Conflict),
        Err(failure) => return Err(ReconcileError::Storage(failure.to_string())),
    }
    // The review workflow of graphrt-plugins still reads the archive where the API used to keep it. Until it reads
    // `upload_key` of the record, a copy stays there for what goes to a human (the scanner never reads that path).
    // It is made after the record is written, so a conflict above leaves no copy of a submission nobody decided.
    if decided.status == Status::Pending {
        store
            .copy(&upload_key(id), &legacy_upload_key(id))
            .await
            .map_err(|failure| ReconcileError::Storage(failure.to_string()))?;
    }

    let mut completed = AuditEvent::new(
        if provisional {
            "scan.timed_out"
        } else if late {
            "scan.late_result"
        } else {
            "scan.completed"
        },
        "reconcile",
    );
    completed.account_id = Some(decided.account_id.clone());
    completed.publisher = Some(decided.publisher.clone());
    completed.plugin = Some(decided.name.clone());
    completed.version = Some(decided.version.clone());
    completed.sha256 = Some(decided.sha256.clone());
    completed.submission = Some(decided.id.clone());
    completed.detail = serde_json::json!({
        "verdict": summary.verdict,
        "complete": summary.complete,
        "ruleset": summary.ruleset,
        "record_key": summary.record_key,
        "feeds": record.feeds,
        "failure": record.failure,
        "status": decided.status,
    });
    let mut decision_event = completed.clone();
    decision_event.kind = if rejected {
        "decision.rejected"
    } else {
        "decision.review"
    }
    .to_owned();
    decision_event.detail = serde_json::json!({
        "auto_eligible": summary.decision.auto_eligible,
        "reasons": summary.decision.reasons,
        "shadow": true,
        "provisional": provisional,
    });
    audit.append(completed).await;
    audit.append(decision_event).await;
    Ok(Reconciled::Updated(Box::new(decided)))
}

/// The scan record the pointer of this submission names, when the scanner wrote it. A record found by the sha256
/// alone is not used: it may have been made for another baseline (design, review finding 4).
async fn real_record<S: PublishStore>(
    store: &S,
    submission: &Submission,
) -> Result<Option<(ScanRecord, String)>, ReconcileError> {
    let Some((pointer, _)) =
        read::<S, ScanPointer>(store, &crate::scan::record::pointer_key(&submission.id)).await?
    else {
        return Ok(None);
    };
    if pointer.sha256 != submission.sha256 || !pointer.record_key.starts_with("publish/scans/") {
        return Ok(None);
    }
    Ok(read::<S, ScanRecord>(store, &pointer.record_key)
        .await?
        .filter(|(record, _)| record.sha256 == submission.sha256)
        .map(|(record, _)| (record, pointer.record_key)))
}

/// The submissions that still wait for a scan, or have a provisional decision a late record may replace. The API
/// role cannot list the bucket, so this one document is the list; the reconcile role may read and write that
/// document and no other under `publish/sweep/`.
pub const SWEEP_KEY: &str = "publish/sweep/open.json";
/// A provisional decision is watched this long for a late record.
const PROVISIONAL_WATCH_SECONDS: u64 = 24 * 3600;
const SWEEP_ATTEMPTS: usize = 40;

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SweepIndex {
    pub entries: Vec<SweepEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SweepEntry {
    pub id: String,
    /// Unix seconds when it was queued for the scan.
    pub since: u64,
    /// Unix seconds of the last sweep that looked at it: the sweep takes the least recently looked at first, so
    /// work it could not finish in one invocation continues in the next.
    #[serde(default)]
    pub checked_at: u64,
}

/// S3 without `ListBucket` answers 403 for a key that does not exist, so "no list" and "a list this role may not
/// read" look the same. The list is therefore created when it is missing, and a list that exists but cannot be
/// read is an error: the sweep fails loudly (a Lambda error, the alarm) instead of finding nothing to do.
async fn read_index<S: PublishStore>(store: &S) -> Result<(SweepIndex, String), ReconcileError> {
    if let Some((index, etag)) = read::<S, SweepIndex>(store, SWEEP_KEY).await? {
        return Ok((index, etag));
    }
    let empty = serde_json::to_vec(&SweepIndex::default())
        .map_err(|failure| ReconcileError::Storage(failure.to_string()))?;
    match store.put(SWEEP_KEY, empty, WriteCondition::Absent).await {
        Ok(()) => match read::<S, SweepIndex>(store, SWEEP_KEY).await? {
            Some(found) => Ok(found),
            None => Err(ReconcileError::Storage(format!(
                "{SWEEP_KEY} was created but cannot be read (access denied?)"
            ))),
        },
        // Somebody created it a moment ago (readable now), or it exists and this role may not read it.
        Err(WriteError::Conflict { .. }) => {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            read::<S, SweepIndex>(store, SWEEP_KEY)
                .await?
                .ok_or_else(|| {
                    ReconcileError::Storage(format!(
                        "{SWEEP_KEY} exists but cannot be read (access denied?)"
                    ))
                })
        }
        Err(failure) => Err(ReconcileError::Storage(failure.to_string())),
    }
}

/// Changes the list under its ETag and tries again when somebody else wrote in between, a few dozen times with a
/// short random pause, so entries added at the same moment are not lost.
async fn edit_index<S: PublishStore>(
    store: &S,
    change: impl Fn(&mut SweepIndex),
) -> Result<(), ReconcileError> {
    for attempt in 0..SWEEP_ATTEMPTS {
        let (mut index, etag) = read_index(store).await?;
        change(&mut index);
        let bytes = serde_json::to_vec(&index)
            .map_err(|failure| ReconcileError::Storage(failure.to_string()))?;
        match store
            .put(SWEEP_KEY, bytes, WriteCondition::Matches(etag))
            .await
        {
            Ok(()) => return Ok(()),
            Err(WriteError::Conflict { .. }) => {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|elapsed| elapsed.subsec_nanos())
                    .unwrap_or(0);
                let millis = u64::from(nanos % 40) + 2 + (attempt as u64).min(20);
                tokio::time::sleep(std::time::Duration::from_millis(millis)).await;
            }
            Err(failure) => return Err(ReconcileError::Storage(failure.to_string())),
        }
    }
    Err(ReconcileError::Conflict)
}

/// Puts a submission on the list (when it is queued for the scan). It fails when the list cannot be written, and
/// then the submission is not queued: a submission that is `scanning` is always on the list.
pub async fn watch<S: PublishStore>(
    store: &S,
    id: &str,
    now_unix: u64,
) -> Result<(), ReconcileError> {
    edit_index(store, |index| {
        if !index.entries.iter().any(|entry| entry.id == id) {
            index.entries.push(SweepEntry {
                id: id.to_owned(),
                since: now_unix,
                checked_at: 0,
            });
        }
    })
    .await
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub checked: usize,
    pub decided: usize,
    pub kept: usize,
    pub dropped: usize,
    /// Entries left for the next invocation (the time budget ran out).
    pub remaining: usize,
    pub errors: Vec<String>,
}

/// Entries handled between two writes of the list, and the time one invocation spends before it stops and leaves
/// the rest to the next (the function's timeout is 120 seconds).
const SWEEP_BATCH: usize = 20;
pub const SWEEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(80);
/// A submission that does not exist any more after this long is dropped from the list.
const MISSING_DROP_SECONDS: u64 = 30 * 24 * 3600;

/// The scheduled run: every submission on the list is reconciled, so one whose scanner died, whose message went to
/// the dead letter queue or whose result came late reaches a decision without anybody asking about it. Progress is
/// written after every batch, the least recently looked at entries go first, and the run stops when its time is
/// used, so a long list is worked off over several invocations. Any storage error is returned in the report and
/// makes the invocation fail.
pub async fn sweep<S: PublishStore, A: AuditSink>(
    store: &S,
    audit: &A,
    snapshot: Option<&Snapshot>,
    thresholds: &Thresholds,
    now_unix: u64,
) -> Result<SweepReport, ReconcileError> {
    sweep_within(store, audit, snapshot, thresholds, now_unix, SWEEP_BUDGET).await
}

pub async fn sweep_within<S: PublishStore, A: AuditSink>(
    store: &S,
    audit: &A,
    snapshot: Option<&Snapshot>,
    thresholds: &Thresholds,
    now_unix: u64,
    budget: std::time::Duration,
) -> Result<SweepReport, ReconcileError> {
    let started = std::time::Instant::now();
    let mut report = SweepReport::default();
    let (index, _) = read_index(store).await?;
    let mut entries = index.entries;
    entries.sort_by_key(|entry| (entry.checked_at, entry.since));
    let total = entries.len();
    for batch in entries.chunks(SWEEP_BATCH) {
        if started.elapsed() >= budget {
            break;
        }
        let (mut done, mut looked_at) = (Vec::new(), Vec::new());
        for entry in batch {
            report.checked += 1;
            let age = now_unix.saturating_sub(entry.since);
            let outcome =
                reconcile_submission(store, audit, snapshot, thresholds, &entry.id, now_unix).await;
            match outcome {
                Ok(Reconciled::Updated(submission)) => {
                    report.decided += 1;
                    let provisional = submission
                        .scan
                        .as_ref()
                        .is_some_and(|scan| scan.provisional);
                    if !provisional || age > PROVISIONAL_WATCH_SECONDS {
                        done.push(entry.id.clone());
                    } else {
                        looked_at.push(entry.id.clone());
                    }
                }
                Ok(Reconciled::Waiting) if age > PROVISIONAL_WATCH_SECONDS => {
                    done.push(entry.id.clone())
                }
                Ok(Reconciled::Waiting) => looked_at.push(entry.id.clone()),
                Ok(Reconciled::Skipped) => done.push(entry.id.clone()),
                // The submission is on the list but cannot be read: not "nothing to do". It stays, and the
                // invocation fails, until it can be read (or is a month old).
                Ok(Reconciled::Missing) => {
                    report
                        .errors
                        .push(format!("{}: the submission cannot be read", entry.id));
                    if age > MISSING_DROP_SECONDS {
                        done.push(entry.id.clone());
                    } else {
                        looked_at.push(entry.id.clone());
                    }
                }
                Err(failure) => {
                    report.errors.push(format!("{}: {failure}", entry.id));
                    looked_at.push(entry.id.clone());
                }
            }
        }
        report.dropped += done.len();
        edit_index(store, |index| {
            index.entries.retain(|entry| !done.contains(&entry.id));
            for entry in &mut index.entries {
                if looked_at.contains(&entry.id) {
                    entry.checked_at = now_unix;
                }
            }
        })
        .await?;
    }
    report.remaining = total.saturating_sub(report.checked);
    report.kept = report.checked.saturating_sub(report.dropped);
    Ok(report)
}

/// `v1/publish/scans/by-submission/<id>.json` to `<id>`; anything else is not ours.
pub fn submission_id<'a>(prefix: &str, key: &'a str) -> Option<&'a str> {
    let id = key
        .strip_prefix(prefix)?
        .strip_prefix("publish/scans/by-submission/")?
        .strip_suffix(".json")?;
    (!id.is_empty()
        && id.len() <= 40
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    .then_some(id)
}

/// What the reconcile function does with an event: an S3 notification of a scan pointer reconciles that
/// submission, anything else (the schedule) sweeps the list. An error makes the invocation fail, which the platform
/// retries and an alarm reports.
pub async fn handle_event<S: PublishStore, A: AuditSink>(
    store: &S,
    audit: &A,
    snapshot: Option<&Snapshot>,
    thresholds: &Thresholds,
    prefix: &str,
    event: &serde_json::Value,
    now_unix: u64,
) -> Result<(), String> {
    let mut failures = Vec::new();
    match event.get("Records").and_then(serde_json::Value::as_array) {
        Some(records) => {
            for record in records {
                let key = record
                    .pointer("/s3/object/key")
                    .and_then(serde_json::Value::as_str);
                let Some(id) = key.and_then(|key| submission_id(prefix, key)) else {
                    tracing::warn!(?key, "not a scan pointer; ignored");
                    continue;
                };
                // Somebody else decided at the same moment (the sweep, a publisher's read): look again.
                let mut outcome =
                    reconcile_submission(store, audit, snapshot, thresholds, id, now_unix).await;
                for _ in 0..3 {
                    if !matches!(outcome, Err(ReconcileError::Conflict)) {
                        break;
                    }
                    outcome =
                        reconcile_submission(store, audit, snapshot, thresholds, id, now_unix)
                            .await;
                }
                match outcome {
                    // A scan pointer without a submission this role can read is not "nothing to do".
                    Ok(Reconciled::Missing) => {
                        failures.push(format!("{id}: the submission cannot be read"))
                    }
                    Ok(done) => {
                        tracing::info!(submission = id, result = ?std::mem::discriminant(&done), "reconciled")
                    }
                    Err(failure) => failures.push(format!("{id}: {failure}")),
                }
            }
        }
        None => match sweep(store, audit, snapshot, thresholds, now_unix).await {
            Ok(report) => {
                tracing::info!(?report, "swept");
                failures.extend(report.errors);
            }
            Err(failure) => failures.push(format!("sweep: {failure}")),
        },
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::audit::MemoryAudit;
    use crate::scan::record::{
        BaselineOutcome, Layers as RecordLayers, SCAN_SCHEMA, pointer_key, scan_key,
    };
    use crate::scan::rules::{Class, Finding, ScanReport, Verdict};
    use crate::store::SharedMemoryStore;

    const NOW: u64 = 1_796_600_000;

    fn submission(status: Status) -> Submission {
        Submission {
            id: "20261207-abc".to_owned(),
            account_id: "acct-a".to_owned(),
            publisher: "acme".to_owned(),
            name: "acme-crm".to_owned(),
            version: "1.0.0".to_owned(),
            size_bytes: 10,
            sha256: "a".repeat(64),
            status,
            created_at: crate::clock::iso_from_unix(NOW - 60),
            updated_at: crate::clock::iso_from_unix(NOW - 60),
            review_url: None,
            note: None,
            upload_key: Some(upload_key("20261207-abc")),
            requeued_at: None,
            scan: None,
        }
    }

    fn record(findings: Vec<Finding>) -> ScanRecord {
        let mut report = ScanReport::empty(&"a".repeat(64));
        report.complete = true;
        report.verdict = if findings.iter().any(|finding| finding.class == Class::Block) {
            Verdict::Reject
        } else {
            Verdict::Review
        };
        report.findings = findings;
        ScanRecord {
            schema: SCAN_SCHEMA.to_owned(),
            sha256: "a".repeat(64),
            submission: "20261207-abc".to_owned(),
            scanned_at: crate::clock::iso_from_unix(NOW - 30),
            scanner: "test".to_owned(),
            engine: Some(crate::scan::rules::engine_info()),
            feeds: Vec::new(),
            layers: RecordLayers {
                clamav: true,
                yara: true,
                osv: true,
            },
            failure: None,
            baseline: BaselineOutcome::None,
            diff: None,
            compare: None,
            report,
        }
    }

    fn setup(status: Status, record: Option<ScanRecord>) -> (SharedMemoryStore, MemoryAudit) {
        let store = SharedMemoryStore::default();
        let submission = submission(status);
        store.insert(
            &submission_key(&submission.id),
            serde_json::to_vec(&submission).unwrap(),
        );
        store.insert(&upload_key(&submission.id), b"tarball".to_vec());
        if let Some(record) = record {
            store.insert(
                &scan_key(&record.sha256),
                serde_json::to_vec(&record).unwrap(),
            );
            let pointer = ScanPointer {
                submission: submission.id.clone(),
                sha256: record.sha256.clone(),
                record_key: scan_key(&record.sha256),
                scanned_at: record.scanned_at.clone(),
            };
            store.insert(
                &pointer_key(&submission.id),
                serde_json::to_vec(&pointer).unwrap(),
            );
        }
        (store, MemoryAudit::default())
    }

    async fn run(
        store: &SharedMemoryStore,
        audit: &MemoryAudit,
        now: u64,
    ) -> Result<Reconciled, ReconcileError> {
        reconcile_submission(
            store,
            audit,
            None,
            &Thresholds::default(),
            "20261207-abc",
            now,
        )
        .await
    }

    fn stored(store: &SharedMemoryStore) -> Submission {
        serde_json::from_slice(&store.read(&submission_key("20261207-abc")).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn a_block_finding_rejects_with_the_reason_and_no_copy_for_the_reviewers() {
        let found = vec![
            Finding::new("secret.github", Class::Block, "a GitHub token").at("config.js", Some(3)),
        ];
        let (store, audit) = setup(Status::Scanning, Some(record(found)));
        let result = run(&store, &audit, NOW).await.unwrap();
        assert!(matches!(result, Reconciled::Updated(_)));
        let after = stored(&store);
        assert_eq!(after.status, Status::Rejected);
        assert_eq!(
            after.note.as_deref(),
            Some("Rejected by the automatic scan: secret.github (config.js:3)")
        );
        assert_eq!(
            after.scan.as_ref().map(|scan| scan.decision.outcome),
            Some(Outcome::Rejected)
        );
        assert!(store.read(&legacy_upload_key("20261207-abc")).is_none());
        assert_eq!(audit.kinds(), ["scan.completed", "decision.rejected"]);
    }

    #[tokio::test]
    async fn anything_else_waits_for_a_human_and_the_archive_stays_where_the_workflow_reads_it() {
        let (store, audit) = setup(Status::Scanning, Some(record(Vec::new())));
        run(&store, &audit, NOW).await.unwrap();
        let after = stored(&store);
        assert_eq!(
            after.status,
            Status::Pending,
            "shadow mode: a human reviews everything not rejected"
        );
        assert!(after.scan.as_ref().is_some_and(|scan| scan.shadow));
        assert_eq!(
            store.read(&legacy_upload_key("20261207-abc")).unwrap(),
            b"tarball"
        );
        assert_eq!(audit.kinds(), ["scan.completed", "decision.review"]);
        // Deciding twice changes nothing.
        assert_eq!(run(&store, &audit, NOW).await.unwrap(), Reconciled::Skipped);
        assert_eq!(audit.kinds().len(), 2);
    }

    #[tokio::test]
    async fn no_record_yet_waits_then_fails_closed() {
        let (store, audit) = setup(Status::Scanning, None);
        assert_eq!(run(&store, &audit, NOW).await.unwrap(), Reconciled::Waiting);
        assert_eq!(stored(&store).status, Status::Scanning);
        run(&store, &audit, NOW + STUCK_AFTER_SECONDS + 120)
            .await
            .unwrap();
        let after = stored(&store);
        assert_eq!(
            after.status,
            Status::Pending,
            "a scan that never arrived is a review, not a pass and not a rejection"
        );
        assert!(
            after
                .scan
                .as_ref()
                .is_some_and(|scan| !scan.decision.auto_eligible)
        );
        assert!(
            after
                .note
                .as_deref()
                .is_some_and(|note| note.contains("scan.failed"))
        );
    }

    #[tokio::test]
    async fn only_scanning_submissions_are_touched_and_foreign_records_are_ignored() {
        let (store, audit) = setup(Status::Pending, Some(record(Vec::new())));
        assert_eq!(run(&store, &audit, NOW).await.unwrap(), Reconciled::Skipped);
        let other = SharedMemoryStore::default();
        assert_eq!(run(&other, &audit, NOW).await.unwrap(), Reconciled::Missing);
        // A pointer to a record of other bytes is not believed.
        let (store, audit) = setup(Status::Scanning, Some(record(Vec::new())));
        let mut wrong = record(Vec::new());
        wrong.sha256 = "b".repeat(64);
        store.insert(
            &scan_key(&"a".repeat(64)),
            serde_json::to_vec(&wrong).unwrap(),
        );
        assert_eq!(run(&store, &audit, NOW).await.unwrap(), Reconciled::Waiting);
    }

    #[tokio::test]
    async fn the_baseline_is_the_newest_published_version_of_the_same_publisher() {
        use crate::catalog::{fixtures::*, load};
        let community = |publisher: &str| {
            plugin_entry(
                "acme-crm",
                "x",
                serde_json::json!({"source": "community", "publisher_slug": publisher}),
            )
        };
        let versions = [
            ("1.0.0", "acme"),
            ("1.1.0", "acme"),
            ("2.0.0", "someone-else"),
        ];
        let entries: Vec<_> = versions
            .iter()
            .map(|(version, publisher)| (version, community(publisher)))
            .collect();
        let list: Vec<Version<'_>> = entries
            .iter()
            .map(|(version, entry)| Version {
                kind: Kind::Plugin,
                name: "acme-crm",
                version,
                entry: entry.clone(),
            })
            .collect();
        let snapshot = load(&store_with(&list, 1), None).await.unwrap().unwrap();
        let base = baseline_for(Some(&snapshot), "acme-crm", "acme").unwrap();
        assert_eq!(
            (base.name.as_str(), base.version.as_str()),
            ("acme-crm", "1.1.0")
        );
        assert!(baseline_for(Some(&snapshot), "acme-crm", "nobody").is_none());
        assert!(baseline_for(Some(&snapshot), "other", "acme").is_none());
        assert!(baseline_for(None, "acme-crm", "acme").is_none());

        let publisher = Publisher {
            slug: "acme".into(),
            display_name: "Acme".into(),
            account_id: "acct-a".into(),
            status: "approved".into(),
            created_at: "2026-12-01T00:00:00Z".into(),
        };
        let facts = publisher_facts(
            Some(&snapshot),
            Some(&publisher),
            &submission(Status::Scanning),
        );
        assert_eq!((facts.published_versions, facts.same_account), (2, true));
        assert_eq!(facts.publisher_status.as_deref(), Some("approved"));
        assert_eq!(
            facts.last_published_unix,
            unix_from_iso("2026-12-02T00:00:00Z")
        );
        let nobody = publisher_facts(None, None, &submission(Status::Scanning));
        assert_eq!(
            (
                nobody.published_versions,
                nobody.same_account,
                nobody.publisher_status
            ),
            (0, false, None)
        );
    }

    #[tokio::test]
    async fn an_automatic_version_is_never_the_baseline_and_the_next_update_compares_with_the_human_one()
     {
        use crate::catalog::{Approval, fixtures::*, load};
        let entry = |extra: serde_json::Value| {
            let mut entry = serde_json::json!({"source": "community", "publisher_slug": "acme"});
            for (key, value) in extra.as_object().unwrap() {
                entry[key] = value.clone();
            }
            plugin_entry("acme-crm", "x", entry)
        };
        let entries = [
            ("1.0.0", entry(serde_json::json!({}))),
            ("1.0.5", entry(serde_json::json!({"approval": "human"}))),
            (
                "1.1.0",
                entry(serde_json::json!({"approval": "auto", "base_version": "1.0.5"})),
            ),
            (
                "1.1.1",
                entry(serde_json::json!({"approval": "auto", "base_version": "1.0.5"})),
            ),
            ("1.2.0", entry(serde_json::json!({"approval": "robot"}))),
            ("1.3.0", entry(serde_json::json!({"approval": ["auto"]}))),
            // `null` is no field; a person's approval that has a base_version is odd but stays a person's.
            ("1.0.6", entry(serde_json::json!({"approval": null}))),
            (
                "1.0.7",
                entry(serde_json::json!({"approval": "human", "base_version": "1.0.5"})),
            ),
            ("1.0.8", entry(serde_json::json!({"base_version": "1.0.5"}))),
        ];
        let list: Vec<Version<'_>> = entries
            .iter()
            .map(|(version, entry)| Version {
                kind: Kind::Plugin,
                name: "acme-crm",
                version,
                entry: entry.clone(),
            })
            .collect();
        let snapshot = load(&store_with(&list, 1), None).await.unwrap().unwrap();
        let listing = snapshot.listing(Kind::Plugin, "acme-crm").unwrap();
        let release = |version: &str| {
            listing
                .versions
                .iter()
                .find(|release| release.version == version)
                .unwrap()
        };
        assert_eq!(release("1.0.0").approval, Approval::Human, "no field");
        assert_eq!(release("1.0.5").approval, Approval::Human);
        for version in ["1.0.6", "1.0.7", "1.0.8"] {
            assert_eq!(release(version).approval, Approval::Human, "{version}");
        }
        assert_eq!(release("1.0.7").base_version.as_deref(), Some("1.0.5"));
        assert_eq!(release("1.1.0").approval, Approval::Auto);
        assert_eq!(release("1.1.0").base_version.as_deref(), Some("1.0.5"));
        assert!(matches!(
            release("1.2.0").approval,
            Approval::Unrecognized(_)
        ));
        assert!(matches!(
            release("1.3.0").approval,
            Approval::Unrecognized(_)
        ));
        // The newest published version is 1.3.0, the newest a person approved is 1.0.5: that is what is compared.
        let base = baseline_for(Some(&snapshot), "acme-crm", "acme").unwrap();
        assert_eq!(base.version, "1.0.8");
        // What counts for the publisher is the versions a person approved (the newest of those is the baseline).
        let facts = publisher_facts(Some(&snapshot), None, &submission(Status::Scanning));
        assert_eq!(facts.published_versions, 5);

        // A plugin that has only automatic versions has no baseline at all (they have a human base, so this is a
        // catalog that lost it): the next update is read in full, never compared with an automatic one.
        let only_auto = [Version {
            kind: Kind::Plugin,
            name: "acme-crm",
            version: "1.1.0",
            entry: entry(serde_json::json!({"approval": "auto", "base_version": "1.0.0"})),
        }];
        let snapshot = load(&store_with(&only_auto, 1), None)
            .await
            .unwrap()
            .unwrap();
        assert!(baseline_for(Some(&snapshot), "acme-crm", "acme").is_none());
        let facts = publisher_facts(Some(&snapshot), None, &submission(Status::Scanning));
        assert_eq!(facts.published_versions, 0);
    }

    // ---- Regression tests of the independent review of PR 7 (review-pr7-security.md) ----

    fn put_record(store: &SharedMemoryStore, record: &ScanRecord) {
        store.insert(
            &scan_key(&record.sha256),
            serde_json::to_vec(record).unwrap(),
        );
        let pointer = ScanPointer {
            submission: "20261207-abc".to_owned(),
            sha256: record.sha256.clone(),
            record_key: scan_key(&record.sha256),
            scanned_at: record.scanned_at.clone(),
        };
        store.insert(
            &pointer_key("20261207-abc"),
            serde_json::to_vec(&pointer).unwrap(),
        );
    }

    fn blocked() -> ScanRecord {
        record(vec![
            Finding::new("malware.signature", Class::Block, "ClamAV signature Eicar")
                .at("data.txt", None),
        ])
    }

    #[tokio::test]
    async fn finding_2_a_block_that_arrives_after_the_timeout_rejects_a_pending_submission() {
        let (store, audit) = setup(Status::Scanning, None);
        let late = NOW + STUCK_AFTER_SECONDS + 120;
        run(&store, &audit, late).await.unwrap();
        let after = stored(&store);
        assert_eq!(after.status, Status::Pending);
        let scan = after.scan.clone().unwrap();
        assert!(scan.provisional && scan.record_key.is_empty() && !scan.decision.auto_eligible);
        // Nothing yet from the scanner: nothing changes, and asking again is cheap.
        assert_eq!(
            run(&store, &audit, late + 60).await.unwrap(),
            Reconciled::Waiting
        );

        // The scanner was only slow: its record arrives and is used.
        put_record(&store, &blocked());
        assert!(matches!(
            run(&store, &audit, late + 120).await.unwrap(),
            Reconciled::Updated(_)
        ));
        let after = stored(&store);
        assert_eq!(after.status, Status::Rejected);
        assert!(!after.scan.unwrap().provisional);
        assert_eq!(
            after.note.as_deref(),
            Some("Rejected by the automatic scan: malware.signature (data.txt)")
        );
        assert_eq!(
            audit.kinds(),
            [
                "scan.timed_out",
                "decision.review",
                "scan.late_result",
                "decision.rejected"
            ]
        );
        // Done: a third run leaves it alone.
        assert_eq!(
            run(&store, &audit, late + 180).await.unwrap(),
            Reconciled::Skipped
        );
    }

    #[tokio::test]
    async fn finding_2_a_late_block_on_a_submission_a_reviewer_has_is_put_on_it_without_changing_its_status()
     {
        let (store, audit) = setup(Status::Scanning, None);
        let late = NOW + STUCK_AFTER_SECONDS + 120;
        run(&store, &audit, late).await.unwrap();
        // The review workflow opened its pull request in the meantime.
        let mut review = stored(&store);
        review.status = Status::InReview;
        review.review_url = Some("https://github.com/Graphrt/graphrt-plugins/pull/1".to_owned());
        store.insert(
            &submission_key("20261207-abc"),
            serde_json::to_vec(&review).unwrap(),
        );
        put_record(&store, &blocked());
        run(&store, &audit, late + 60).await.unwrap();
        let after = stored(&store);
        assert_eq!(after.status, Status::InReview);
        assert_eq!(
            after.review_url.as_deref(),
            Some("https://github.com/Graphrt/graphrt-plugins/pull/1")
        );
        assert!(
            after
                .note
                .as_deref()
                .is_some_and(|note| note
                    .starts_with("The scan finished late and found problems, do not merge.")),
            "{:?}",
            after.note
        );
        assert_eq!(after.scan.unwrap().decision.outcome, Outcome::Rejected);
        assert!(audit.kinds().contains(&"scan.late_result".to_owned()));
    }

    #[tokio::test]
    async fn finding_2_a_late_clean_result_replaces_the_provisional_summary() {
        let (store, audit) = setup(Status::Scanning, None);
        let late = NOW + STUCK_AFTER_SECONDS + 120;
        run(&store, &audit, late).await.unwrap();
        put_record(&store, &record(Vec::new()));
        run(&store, &audit, late + 60).await.unwrap();
        let after = stored(&store);
        assert_eq!(after.status, Status::Pending);
        assert!(!after.scan.unwrap().provisional);
    }

    #[tokio::test]
    async fn finding_2_and_9_the_sweeper_decides_what_nobody_asks_about() {
        let (store, audit) = setup(Status::Scanning, None);
        watch(&store, "20261207-abc", NOW).await.unwrap();
        watch(&store, "20261207-abc", NOW).await.unwrap();
        let index = |store: &SharedMemoryStore| -> SweepIndex {
            serde_json::from_slice(&store.read(SWEEP_KEY).unwrap()).unwrap()
        };
        assert_eq!(index(&store).entries.len(), 1, "listed once");

        // The scanner died (out of memory, timeout, the message is in the dead letter queue): no record, ever.
        let report = sweep(&store, &audit, None, &Thresholds::default(), NOW + 60)
            .await
            .unwrap();
        assert_eq!((report.checked, report.decided, report.kept), (1, 0, 1));
        assert_eq!(stored(&store).status, Status::Scanning, "not yet");
        let report = sweep(
            &store,
            &audit,
            None,
            &Thresholds::default(),
            NOW + STUCK_AFTER_SECONDS + 600,
        )
        .await
        .unwrap();
        assert_eq!(
            (report.decided, report.kept),
            (1, 1),
            "decided, and watched for a late record"
        );
        let after = stored(&store);
        assert_eq!(after.status, Status::Pending, "a human reviews it");
        assert!(
            after
                .note
                .as_deref()
                .is_some_and(|note| note.contains("scan.failed"))
        );
        assert!(
            audit.kinds().contains(&"scan.timed_out".to_owned()),
            "it leaves a trace: {:?}",
            audit.kinds()
        );

        // The record comes after all: the next sweep applies it and the entry is done.
        put_record(&store, &blocked());
        let report = sweep(
            &store,
            &audit,
            None,
            &Thresholds::default(),
            NOW + 2 * STUCK_AFTER_SECONDS + 900,
        )
        .await
        .unwrap();
        assert_eq!((report.decided, report.dropped), (1, 1));
        assert_eq!(stored(&store).status, Status::Rejected);
        assert!(index(&store).entries.is_empty());

        // An entry whose submission cannot be read is an error, not "nothing to do": it stays and the invocation
        // fails, until the submission can be read or the entry is a month old.
        watch(&store, "no-such", NOW).await.unwrap();
        let report = sweep(
            &store,
            &audit,
            None,
            &Thresholds::default(),
            NOW + 3 * STUCK_AFTER_SECONDS,
        )
        .await
        .unwrap();
        assert_eq!(report.dropped, 0);
        assert!(
            report.errors.iter().any(|error| error.contains("no-such")),
            "{report:?}"
        );
        assert_eq!(index(&store).entries.len(), 1);
        let report = sweep(
            &store,
            &audit,
            None,
            &Thresholds::default(),
            NOW + MISSING_DROP_SECONDS + 60,
        )
        .await
        .unwrap();
        assert_eq!(report.dropped, 1);
        assert!(index(&store).entries.is_empty());
        let (store, audit) = setup(Status::Scanning, None);
        watch(&store, "20261207-abc", NOW).await.unwrap();
        sweep(
            &store,
            &audit,
            None,
            &Thresholds::default(),
            NOW + STUCK_AFTER_SECONDS + 60,
        )
        .await
        .unwrap();
        let report = sweep(
            &store,
            &audit,
            None,
            &Thresholds::default(),
            NOW + PROVISIONAL_WATCH_SECONDS + 60,
        )
        .await
        .unwrap();
        assert_eq!(report.dropped, 1, "{report:?}");
    }

    #[tokio::test]
    async fn finding_7_the_tarball_must_be_the_plugin_that_was_announced() {
        let mut other = record(Vec::new());
        other.report.plugin = Some("other-plugin".to_owned());
        other.report.version = Some("1.0.0".to_owned());
        let (store, audit) = setup(Status::Scanning, Some(other));
        run(&store, &audit, NOW).await.unwrap();
        let after = stored(&store);
        assert_eq!(after.status, Status::Rejected);
        assert!(
            after
                .note
                .as_deref()
                .is_some_and(|note| note.contains("submission.mismatch")),
            "{:?}",
            after.note
        );

        let mut wrong_version = record(Vec::new());
        wrong_version.report.plugin = Some("acme-crm".to_owned());
        wrong_version.report.version = Some("2.0.0".to_owned());
        let (store, audit) = setup(Status::Scanning, Some(wrong_version));
        run(&store, &audit, NOW).await.unwrap();
        assert_eq!(stored(&store).status, Status::Rejected);

        let mut same = record(Vec::new());
        same.report.plugin = Some("acme-crm".to_owned());
        same.report.version = Some("1.0.0".to_owned());
        let (store, audit) = setup(Status::Scanning, Some(same));
        run(&store, &audit, NOW).await.unwrap();
        let after = stored(&store);
        assert_eq!(after.status, Status::Pending);
        assert!(
            !after
                .scan
                .unwrap()
                .decision
                .reasons
                .iter()
                .any(|reason| reason.code.starts_with("submission."))
        );
    }

    #[tokio::test]
    async fn finding_4_a_record_found_by_sha256_alone_is_not_used() {
        // The record of the same bytes exists, but this submission has no pointer to it.
        let (store, audit) = setup(Status::Scanning, None);
        store.insert(
            &scan_key(&"a".repeat(64)),
            serde_json::to_vec(&record(Vec::new())).unwrap(),
        );
        assert_eq!(run(&store, &audit, NOW).await.unwrap(), Reconciled::Waiting);
    }

    #[tokio::test]
    async fn finding_13_no_copy_is_left_when_the_write_is_refused() {
        let (store, audit) = setup(Status::Scanning, Some(record(Vec::new())));
        // Another writer changed the record after it was read: simulate by a store whose etag moved.
        let before = store.read(&submission_key("20261207-abc")).unwrap();
        let racing = SubmissionRace {
            store: store.clone(),
        };
        let result = reconcile_submission(
            &racing,
            &audit,
            None,
            &Thresholds::default(),
            "20261207-abc",
            NOW,
        )
        .await;
        assert!(matches!(result, Err(ReconcileError::Conflict)));
        assert!(
            store.read(&legacy_upload_key("20261207-abc")).is_none(),
            "no archive copy for a submission nobody decided"
        );
        assert_eq!(store.read(&submission_key("20261207-abc")).unwrap(), before);
    }

    /// A store whose submission record changes between the read and the conditional write.
    struct SubmissionRace {
        store: SharedMemoryStore,
    }

    impl PublishStore for SubmissionRace {
        async fn get_tagged(
            &self,
            key: &str,
        ) -> Result<Option<(Vec<u8>, String)>, crate::store::StoreError> {
            let found = self.store.get_tagged(key).await?;
            if key == submission_key("20261207-abc") {
                // The same bytes under a newer write number.
                if let Some((bytes, _)) = &found {
                    self.store.insert(key, bytes.clone());
                }
            }
            Ok(found)
        }
        async fn put(
            &self,
            key: &str,
            bytes: Vec<u8>,
            condition: WriteCondition,
        ) -> Result<(), WriteError> {
            self.store.put(key, bytes, condition).await
        }
        async fn head(
            &self,
            key: &str,
        ) -> Result<Option<crate::store::ObjectInfo>, crate::store::StoreError> {
            self.store.head(key).await
        }
        async fn copy(&self, from: &str, to: &str) -> Result<bool, crate::store::StoreError> {
            self.store.copy(from, to).await
        }
        async fn presign_put(
            &self,
            key: &str,
            size: u64,
            sha: &str,
            expires: std::time::Duration,
        ) -> Result<String, crate::store::StoreError> {
            self.store.presign_put(key, size, sha, expires).await
        }
    }

    #[tokio::test]
    async fn events_reconcile_a_pointer_and_a_schedule_sweeps() {
        let (store, audit) = setup(Status::Scanning, Some(blocked()));
        let thresholds = Thresholds::default();
        let event = serde_json::json!({"Records": [
            {"s3": {"object": {"key": "v1/publish/scans/by-submission/20261207-abc.json"}}},
            {"s3": {"object": {"key": "v1/publish/uploads/x.tar.gz"}}},
            {"s3": {"object": {"key": "v1/publish/scans/by-submission/..%2F..%2Fx.json"}}},
        ]});
        handle_event(&store, &audit, None, &thresholds, "v1/", &event, NOW)
            .await
            .unwrap();
        assert_eq!(stored(&store).status, Status::Rejected);

        let (store, audit) = setup(Status::Scanning, None);
        watch(&store, "20261207-abc", NOW).await.unwrap();
        let schedule =
            serde_json::json!({"source": "aws.events", "detail-type": "Scheduled Event"});
        handle_event(
            &store,
            &audit,
            None,
            &thresholds,
            "v1/",
            &schedule,
            NOW + STUCK_AFTER_SECONDS + 60,
        )
        .await
        .unwrap();
        assert_eq!(stored(&store).status, Status::Pending);

        assert_eq!(
            submission_id("v1/", "v1/publish/scans/by-submission/abc-1.json"),
            Some("abc-1")
        );
        assert_eq!(submission_id("v1/", "v1/publish/scans/abc.json"), None);
        assert_eq!(
            submission_id("v1/", "publish/scans/by-submission/abc.json"),
            None
        );
    }

    // ---- Regression tests of the second review of PR 7 (review-pr7-security-round2.md) ----

    /// What the reconcile role saw before it was given `publish/sweep/open.json`: S3 without `ListBucket` answers
    /// 403 for a key it may not read, which the store reports as "nothing there"; writing is refused too.
    struct DeniedList {
        store: SharedMemoryStore,
        exists: bool,
        may_write: bool,
    }

    impl PublishStore for DeniedList {
        async fn get_tagged(
            &self,
            key: &str,
        ) -> Result<Option<(Vec<u8>, String)>, crate::store::StoreError> {
            if key == SWEEP_KEY {
                return Ok(None);
            }
            self.store.get_tagged(key).await
        }
        async fn put(
            &self,
            key: &str,
            bytes: Vec<u8>,
            condition: WriteCondition,
        ) -> Result<(), WriteError> {
            if key == SWEEP_KEY {
                return if self.may_write && !self.exists {
                    self.store.put(key, bytes, condition).await
                } else if self.exists {
                    Err(WriteError::Conflict {
                        key: key.to_owned(),
                    })
                } else {
                    Err(WriteError::Failed {
                        key: key.to_owned(),
                        message: "AccessDenied".to_owned(),
                    })
                };
            }
            self.store.put(key, bytes, condition).await
        }
        async fn head(
            &self,
            key: &str,
        ) -> Result<Option<crate::store::ObjectInfo>, crate::store::StoreError> {
            self.store.head(key).await
        }
        async fn copy(&self, from: &str, to: &str) -> Result<bool, crate::store::StoreError> {
            self.store.copy(from, to).await
        }
        async fn presign_put(
            &self,
            key: &str,
            size: u64,
            sha: &str,
            expires: std::time::Duration,
        ) -> Result<String, crate::store::StoreError> {
            self.store.presign_put(key, size, sha, expires).await
        }
    }

    #[tokio::test]
    async fn finding_a_a_list_that_cannot_be_read_fails_the_sweep_loudly() {
        let (inner, audit) = setup(Status::Scanning, None);
        let thresholds = Thresholds::default();
        let schedule = serde_json::json!({"source": "aws.events"});
        // The list exists (the API wrote it) but this role may not read it.
        let denied = DeniedList {
            store: inner.clone(),
            exists: true,
            may_write: false,
        };
        let result = sweep(&denied, &audit, None, &thresholds, NOW).await;
        assert!(
            matches!(&result, Err(ReconcileError::Storage(why)) if why.contains("cannot be read")),
            "{result:?}"
        );
        let outcome = handle_event(&denied, &audit, None, &thresholds, "v1/", &schedule, NOW).await;
        assert!(
            outcome.is_err(),
            "the invocation fails, so the Lambda error and its alarm fire"
        );
        // Nothing may be written and nothing is there: also an error, not "an empty list".
        let denied = DeniedList {
            store: inner.clone(),
            exists: false,
            may_write: false,
        };
        assert!(
            sweep(&denied, &audit, None, &thresholds, NOW)
                .await
                .is_err()
        );
        // A list that is really missing is created, and that is a normal first run.
        let fresh = SharedMemoryStore::default();
        let report = sweep(&fresh, &audit, None, &thresholds, NOW).await.unwrap();
        assert_eq!(report, SweepReport::default());
        assert!(fresh.read(SWEEP_KEY).is_some());
    }

    #[tokio::test]
    async fn finding_a_a_scan_pointer_for_a_submission_that_cannot_be_read_is_an_error() {
        let store = SharedMemoryStore::default();
        let audit = MemoryAudit::default();
        let event = serde_json::json!({"Records": [{"s3": {"object": {"key": "v1/publish/scans/by-submission/20261207-abc.json"}}}]});
        let outcome = handle_event(
            &store,
            &audit,
            None,
            &Thresholds::default(),
            "v1/",
            &event,
            NOW,
        )
        .await;
        assert!(outcome.is_err_and(|why| why.contains("cannot be read")));
    }

    /// A store that takes a moment for every operation, as S3 does, so that concurrent callers really interleave.
    #[derive(Clone)]
    struct Slow {
        store: SharedMemoryStore,
        delay: std::time::Duration,
    }

    impl PublishStore for Slow {
        async fn get_tagged(
            &self,
            key: &str,
        ) -> Result<Option<(Vec<u8>, String)>, crate::store::StoreError> {
            tokio::time::sleep(self.delay).await;
            self.store.get_tagged(key).await
        }
        async fn put(
            &self,
            key: &str,
            bytes: Vec<u8>,
            condition: WriteCondition,
        ) -> Result<(), WriteError> {
            tokio::time::sleep(self.delay).await;
            self.store.put(key, bytes, condition).await
        }
        async fn head(
            &self,
            key: &str,
        ) -> Result<Option<crate::store::ObjectInfo>, crate::store::StoreError> {
            self.store.head(key).await
        }
        async fn copy(&self, from: &str, to: &str) -> Result<bool, crate::store::StoreError> {
            self.store.copy(from, to).await
        }
        async fn presign_put(
            &self,
            key: &str,
            size: u64,
            sha: &str,
            expires: std::time::Duration,
        ) -> Result<String, crate::store::StoreError> {
            self.store.presign_put(key, size, sha, expires).await
        }
    }

    #[tokio::test]
    async fn finding_e_fifty_submissions_queued_at_once_are_all_on_the_list() {
        let slow = Slow {
            store: SharedMemoryStore::default(),
            delay: std::time::Duration::from_millis(3),
        };
        let results = futures::future::join_all((0..50).map(|number| {
            let slow = slow.clone();
            async move { watch(&slow, &format!("sub-{number}"), NOW).await }
        }))
        .await;
        let ok = results.iter().filter(|result| result.is_ok()).count();
        let index: SweepIndex =
            serde_json::from_slice(&slow.store.read(SWEEP_KEY).unwrap()).unwrap();
        // Whoever was told "listed" is listed. (The review lost 44 of 50 with six tries and no pause.)
        assert_eq!(index.entries.len(), ok, "no entry is lost");
        assert_eq!(ok, 50, "{} of 50 gave up", 50 - ok);
    }

    #[tokio::test]
    async fn finding_e_the_sweep_stops_at_its_budget_and_the_next_one_carries_on() {
        let slow = Slow {
            store: SharedMemoryStore::default(),
            delay: std::time::Duration::from_millis(2),
        };
        // 60 submissions waiting for a scan that has not been long enough to be given up on.
        for number in 0..60 {
            let id = format!("sub-{number:03}");
            let mut submission = submission(Status::Scanning);
            submission.id = id.clone();
            slow.store.insert(
                &submission_key(&id),
                serde_json::to_vec(&submission).unwrap(),
            );
            watch(&slow.store, &id, NOW).await.unwrap();
        }
        let audit = MemoryAudit::default();
        let thresholds = Thresholds::default();
        let first = sweep_within(
            &slow,
            &audit,
            None,
            &thresholds,
            NOW + 60,
            std::time::Duration::from_millis(150),
        )
        .await
        .unwrap();
        assert!(
            first.checked > 0 && first.checked < 60,
            "it stopped at its budget: {first:?}"
        );
        assert_eq!(first.remaining, 60 - first.checked);
        let index: SweepIndex =
            serde_json::from_slice(&slow.store.read(SWEEP_KEY).unwrap()).unwrap();
        assert_eq!(index.entries.len(), 60, "nothing lost");
        let looked_at = index
            .entries
            .iter()
            .filter(|entry| entry.checked_at == NOW + 60)
            .count();
        assert_eq!(
            looked_at, first.checked,
            "progress is written, not kept for the end"
        );
        // The next invocation starts with the ones nobody looked at.
        let second = sweep_within(
            &slow,
            &audit,
            None,
            &Thresholds::default(),
            NOW + 120,
            std::time::Duration::from_millis(150),
        )
        .await
        .unwrap();
        let index: SweepIndex =
            serde_json::from_slice(&slow.store.read(SWEEP_KEY).unwrap()).unwrap();
        let untouched = index
            .entries
            .iter()
            .filter(|entry| entry.checked_at == 0)
            .count();
        assert!(
            untouched < 60 - first.checked || first.checked + second.checked >= 60,
            "the second run took new entries: {first:?} {second:?}"
        );
    }

    #[tokio::test]
    async fn finding_g_a_conflict_on_an_event_is_tried_again() {
        // The sweep and the event decide the same submission: the one that loses looks again and finds it decided.
        let (store, audit) = setup(Status::Scanning, Some(blocked()));
        let racing = SubmissionRace {
            store: store.clone(),
        };
        let event = serde_json::json!({"Records": [{"s3": {"object": {"key": "v1/publish/scans/by-submission/20261207-abc.json"}}}]});
        // Every try conflicts here, so the event fails (and is retried by the platform) without losing anything.
        let outcome = handle_event(
            &racing,
            &audit,
            None,
            &Thresholds::default(),
            "v1/",
            &event,
            NOW,
        )
        .await;
        assert!(outcome.is_err());
        assert_eq!(stored(&store).status, Status::Scanning);
    }
}
