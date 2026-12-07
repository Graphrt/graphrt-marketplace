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
use crate::scan::record::{BaselineRef, FeedState, Layers, ScanPointer, ScanRecord, scan_key};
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

/// Decides a submission that is `scanning`. Safe to run any number of times and concurrently: the write is
/// conditional on the record it read.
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
    if submission.status != Status::Scanning {
        return Ok(Reconciled::Skipped);
    }
    let pointer = read::<S, ScanPointer>(store, &crate::scan::record::pointer_key(id)).await?;
    let (record, record_key) = match pointer {
        Some((pointer, _))
            if pointer.sha256 == submission.sha256
                && pointer.record_key.starts_with("publish/scans/") =>
        {
            match read::<S, ScanRecord>(store, &pointer.record_key).await? {
                Some((record, _)) if record.sha256 == submission.sha256 => {
                    (record, pointer.record_key)
                }
                _ => return Ok(Reconciled::Waiting),
            }
        }
        // A record of the same bytes written for an earlier submission, whose pointer this one never got.
        _ => match read::<S, ScanRecord>(store, &scan_key(&submission.sha256)).await? {
            Some((record, _)) if record.sha256 == submission.sha256 => {
                (record, scan_key(&submission.sha256))
            }
            _ => {
                let waited = now_unix
                    .saturating_sub(unix_from_iso(&submission.updated_at).unwrap_or(now_unix));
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
                (record, scan_key(&submission.sha256))
            }
        },
    };

    let publisher = read::<S, Publisher>(
        store,
        &format!("publish/publishers/{}.json", submission.publisher),
    )
    .await?
    .map(|(publisher, _)| publisher);
    let facts = publisher_facts(snapshot, publisher.as_ref(), &submission);
    let decision: Decision = decide(&record, &facts, thresholds, now_unix);
    let summary = summarize(&record, &record_key, decision);
    let note = note_for(&summary);
    let rejected = summary.decision.outcome == Outcome::Rejected;
    let decided = Submission {
        status: if rejected {
            Status::Rejected
        } else {
            Status::Pending
        },
        updated_at: crate::clock::iso_from_unix(now_unix),
        note: Some(note),
        upload_key: Some(upload_key(id)),
        scan: Some(summary.clone()),
        ..submission
    };
    // The review workflow of graphrt-plugins still reads the archive where the API used to keep it. Until it reads
    // `upload_key` of the record, a copy stays there for what goes to a human (the scanner never reads that path).
    if !rejected {
        store
            .copy(&upload_key(id), &legacy_upload_key(id))
            .await
            .map_err(|failure| ReconcileError::Storage(failure.to_string()))?;
    }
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

    let mut completed = AuditEvent::new("scan.completed", "reconcile");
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
    });
    audit.append(completed).await;
    audit.append(decision_event).await;
    Ok(Reconciled::Updated(Box::new(decided)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::audit::MemoryAudit;
    use crate::scan::record::{BaselineOutcome, Layers as RecordLayers, SCAN_SCHEMA, pointer_key};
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
