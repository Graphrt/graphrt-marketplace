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
    /// Not scanning (already decided) or no such submission.
    Skipped,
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

/// The last published version of this plugin by this publisher that is not yanked: what a new version is
/// compared with.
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
            release.yanked.is_none() && release.publisher_slug.as_deref() == Some(publisher)
        })
        .max_by(|left, right| left.parsed_version.cmp(&right.parsed_version))
        .map(|release| BaselineRef {
            name: name.to_owned(),
            version: release.version.clone(),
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
        return Ok(Reconciled::Skipped);
    };
    let provisional_before = submission.scan.as_ref().is_some_and(|scan| scan.provisional);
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
            let waited = now_unix.saturating_sub(unix_from_iso(&submission.updated_at).unwrap_or(now_unix));
            if waited < STUCK_AFTER_SECONDS {
                return Ok(Reconciled::Waiting);
            }
            let why = "the scan did not finish; a human reviews it";
            let record = ScanRecord::failed(&submission.sha256, id, "none", why, Vec::<FeedState>::new(), Layers::default());
            (record, String::new(), true)
        }
    };

    let publisher = read::<S, Publisher>(store, &format!("publish/publishers/{}.json", submission.publisher))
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
        note = format!("The scan finished late and found problems, do not merge. {note}");
        note.truncate(500);
    }
    let decided = Submission {
        status,
        updated_at: crate::clock::iso_from_unix(now_unix),
        note: Some(note),
        upload_key: Some(upload_key(id)),
        scan: Some(summary.clone()),
        ..submission
    };
    let bytes = serde_json::to_vec(&decided).map_err(|failure| ReconcileError::Storage(failure.to_string()))?;
    match store.put(&submission_key(id), bytes, WriteCondition::Matches(etag)).await {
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
    decision_event.kind = if rejected { "decision.rejected" } else { "decision.review" }.to_owned();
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
/// role cannot list the bucket, so this one document (`publish/sweep/open.json`) is the list.
const SWEEP_KEY: &str = "publish/sweep/open.json";
/// A provisional decision is watched this long for a late record.
const PROVISIONAL_WATCH_SECONDS: u64 = 24 * 3600;
const SWEEP_ATTEMPTS: usize = 6;

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SweepIndex {
    pub entries: Vec<SweepEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SweepEntry {
    pub id: String,
    /// Unix seconds when it was queued for the scan.
    pub since: u64,
}

async fn edit_index<S: PublishStore>(
    store: &S,
    change: impl Fn(&mut SweepIndex),
) -> Result<(), ReconcileError> {
    for _ in 0..SWEEP_ATTEMPTS {
        let (mut index, condition) = match read::<S, SweepIndex>(store, SWEEP_KEY).await? {
            Some((index, etag)) => (index, WriteCondition::Matches(etag)),
            None => (SweepIndex::default(), WriteCondition::Absent),
        };
        change(&mut index);
        let bytes = serde_json::to_vec(&index).map_err(|failure| ReconcileError::Storage(failure.to_string()))?;
        match store.put(SWEEP_KEY, bytes, condition).await {
            Ok(()) => return Ok(()),
            Err(WriteError::Conflict { .. }) => {}
            Err(failure) => return Err(ReconcileError::Storage(failure.to_string())),
        }
    }
    Err(ReconcileError::Conflict)
}

/// Puts a submission on the list (when it is queued for the scan).
pub async fn watch<S: PublishStore>(store: &S, id: &str, now_unix: u64) -> Result<(), ReconcileError> {
    edit_index(store, |index| {
        if !index.entries.iter().any(|entry| entry.id == id) {
            index.entries.push(SweepEntry { id: id.to_owned(), since: now_unix });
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
    pub errors: Vec<String>,
}

/// The scheduled run: every submission on the list is reconciled, so one whose scanner died, whose message went to
/// the dead letter queue or whose result came late reaches a decision without anybody asking about it.
pub async fn sweep<S: PublishStore, A: AuditSink>(
    store: &S,
    audit: &A,
    snapshot: Option<&Snapshot>,
    thresholds: &Thresholds,
    now_unix: u64,
) -> Result<SweepReport, ReconcileError> {
    let mut report = SweepReport::default();
    let Some((index, _)) = read::<S, SweepIndex>(store, SWEEP_KEY).await? else {
        return Ok(report);
    };
    let mut done = Vec::new();
    for entry in &index.entries {
        report.checked += 1;
        let age = now_unix.saturating_sub(entry.since);
        match reconcile_submission(store, audit, snapshot, thresholds, &entry.id, now_unix).await {
            Ok(Reconciled::Updated(submission)) => {
                report.decided += 1;
                let provisional = submission.scan.as_ref().is_some_and(|scan| scan.provisional);
                if !provisional || age > PROVISIONAL_WATCH_SECONDS {
                    done.push(entry.id.clone());
                }
            }
            Ok(Reconciled::Waiting) if age > PROVISIONAL_WATCH_SECONDS => done.push(entry.id.clone()),
            Ok(Reconciled::Waiting) => {}
            Ok(Reconciled::Skipped) => done.push(entry.id.clone()),
            Err(failure) => report.errors.push(format!("{}: {failure}", entry.id)),
        }
    }
    report.dropped = done.len();
    report.kept = report.checked - done.len();
    if !done.is_empty() {
        edit_index(store, |index| index.entries.retain(|entry| !done.contains(&entry.id))).await?;
    }
    Ok(report)
}

/// `v1/publish/scans/by-submission/<id>.json` to `<id>`; anything else is not ours.
pub fn submission_id<'a>(prefix: &str, key: &'a str) -> Option<&'a str> {
    let id = key
        .strip_prefix(prefix)?
        .strip_prefix("publish/scans/by-submission/")?
        .strip_suffix(".json")?;
    (!id.is_empty() && id.len() <= 40 && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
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
                let key = record.pointer("/s3/object/key").and_then(serde_json::Value::as_str);
                let Some(id) = key.and_then(|key| submission_id(prefix, key)) else {
                    tracing::warn!(?key, "not a scan pointer; ignored");
                    continue;
                };
                match reconcile_submission(store, audit, snapshot, thresholds, id, now_unix).await {
                    Ok(done) => tracing::info!(submission = id, result = ?std::mem::discriminant(&done), "reconciled"),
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
    if failures.is_empty() { Ok(()) } else { Err(failures.join("; ")) }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::audit::MemoryAudit;
    use crate::scan::record::{BaselineOutcome, Layers as RecordLayers, SCAN_SCHEMA, pointer_key, scan_key};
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
            feeds: Vec::new(),
            layers: RecordLayers {
                clamav: true,
                yara: true,
                osv: true,
            },
            failure: None,
            baseline: BaselineOutcome::None,
            diff: None,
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
        assert_eq!(run(&other, &audit, NOW).await.unwrap(), Reconciled::Skipped);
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
}
