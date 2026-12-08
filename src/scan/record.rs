//! What the scanner writes and what travels to it: the queue message, the feed manifest and the scan record.
//!
//! A scan record is written once per sha256 of the tarball (`publish/scans/<sha256>.json`, `If-None-Match: *`), so
//! nothing, not even the scanner, can change what was found for those bytes. A second object per submission
//! (`publish/scans/by-submission/<id>.json`) points at it and is what wakes the reconcile function.

use serde::{Deserialize, Serialize};

use super::rules::{Class, Finding, ScanReport, Verdict};

pub const SCAN_SCHEMA: &str = "graphrt.scan/1";
pub const FEEDS_SCHEMA: &str = "graphrt.scan-feeds/1";
/// A feed older than this makes the scan incomplete (design 3, 4.3 rule 2): a human decides.
pub const FEED_STALE_SECONDS: u64 = 48 * 3600;

pub const FEEDS_MANIFEST_KEY: &str = "scan-feeds/manifest.json";
/// Name of the advisory index in the manifest. The objects are stored under versioned keys (the sha256 is in the
/// key), so a file the manifest names is never overwritten and a half finished refresh changes nothing.
pub const FEED_OSV: &str = "osv-npm";
/// The databases ClamAV needs, as freshclam names them.
pub const CLAMAV_FILES: [&str; 3] = ["main.cvd", "daily.cvd", "bytecode.cvd"];

pub fn scan_key(sha256: &str) -> String {
    format!("publish/scans/{sha256}.json")
}

/// The record of one submission when the shared one of its sha256 cannot be used (it exists for another baseline
/// or is older than the feeds allow, or this scan is not stable). Written once per submission as well.
pub fn submission_record_key(submission_id: &str) -> String {
    format!("publish/scans/submissions/{submission_id}.json")
}

pub fn pointer_key(submission_id: &str) -> String {
    format!("publish/scans/by-submission/{submission_id}.json")
}

pub fn upload_key(submission_id: &str) -> String {
    format!("publish/uploads/{submission_id}.tar.gz")
}

/// The last published version of the plugin by the same publisher: the base of "permissions grew" (design D-5) and
/// of the comparison. What a person approved is the publisher's **upload** (the registry pins its `tarball_sha256`),
/// which has the shape of a new submission; the canonical repack that is served adds checksums and drops the tests,
/// so it is not what an update is compared with. `submission` and `upload_sha256` name that upload: the approved
/// submission of this name and version, found by the API in the records of the publisher's account. Both are empty
/// when there is none (a version published before uploads were kept): the scan then has no baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineRef {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub submission: String,
    #[serde(default)]
    pub upload_sha256: String,
}

/// The queue message. The API Lambda writes it; the scanner treats every field as input to validate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanMessage {
    pub id: String,
    pub sha256: String,
    #[serde(default)]
    pub baseline: Option<BaselineRef>,
    pub enqueued_at: String,
}

/// One feed the scanner used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedState {
    pub name: String,
    /// Version of the database (ClamAV `daily.cvd` 28000, the OSV dump date).
    pub version: Option<String>,
    pub fetched_at: Option<String>,
    pub age_seconds: Option<u64>,
    pub stale: bool,
}

/// `scan-feeds/manifest.json`, written by the feeds function after it stored the files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedsManifest {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub feeds: Vec<FeedEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedEntry {
    pub name: String,
    pub key: String,
    pub sha256: String,
    pub bytes: u64,
    pub version: Option<String>,
    /// Records in the file (advisories of the index), to refuse a refresh that shrinks a feed.
    #[serde(default)]
    pub count: Option<u64>,
    /// Of those, the `MAL-*` reports (a hijacked source can keep a canary and drop the rest).
    #[serde(default)]
    pub malicious: Option<u64>,
    /// When the feed function last confirmed this file against its source.
    pub fetched_at: String,
}

impl FeedsManifest {
    pub fn entry(&self, name: &str) -> Option<&FeedEntry> {
        self.feeds.iter().find(|entry| entry.name == name)
    }
}

/// Where the report of an approved upload is kept when it was made by a new scan of that upload (the record of its
/// own submission is from an older engine, or from feeds that were stale). Written once (`If-None-Match`); it is the
/// result of a scan, not an approval. The slot is bound to the engine revision (`engine.rev`, first 12 characters): a
/// record of an older engine cannot occupy the slot of the one that is running, which would send every update to a
/// scan again (the slot is written once).
pub fn baseline_key(approved_sha256: &str, engine_rev: &str) -> String {
    let rev: String = engine_rev.chars().take(12).collect();
    format!("publish/scans/baselines/{approved_sha256}.{rev}.json")
}

/// The same for a baseline scan that cannot be the shared one (the shared one is older than the feeds allow, or was
/// made for other feeds).
pub fn baseline_submission_key(approved_sha256: &str, submission_id: &str) -> String {
    format!("publish/scans/baselines/{approved_sha256}-{submission_id}.json")
}

/// How the comparison with the last published version went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BaselineOutcome {
    /// Nothing published by this publisher under this name: there is nothing to compare with.
    None,
    Compared {
        name: String,
        version: String,
        /// sha256 of the approved upload (the `tarball_sha256` of the registry), not of the repack that is served.
        #[serde(default)]
        approved_sha256: Option<String>,
        /// Where the report of the approved version comes from: `approved_scan` (the record the scanner wrote when it
        /// was submitted) or `rescan_of_approved_upload` (a new scan of that upload, a result and not an approval).
        #[serde(default)]
        source: Option<String>,
        /// The record of that report.
        #[serde(default)]
        record_key: Option<String>,
    },
    /// There is a published version but its tarball could not be read or scanned.
    Unavailable {
        name: String,
        version: String,
        reason: String,
    },
}

/// How much of the source changed against the baseline (design 4.3 rule 6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffStats {
    pub changed_bytes: u64,
    pub base_bytes: u64,
    pub changed_ratio: f64,
    pub new_files: usize,
}

/// Which optional layers ran to the end. A layer that did not run makes the record incomplete.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layers {
    pub clamav: bool,
    pub yara: bool,
    pub osv: bool,
}

/// How the new version compares with the last published one: exactly what the review queue of graphrt-plugins reads
/// (`docs/scan-record-compare.md` there). Absent on a first submission and when the published version could not be
/// compared; never half written.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Compare {
    /// sha256 of the published tarball the approved report is about.
    pub approved_sha256: String,
    /// The engine's `Comparison` (schema 1), unchanged.
    pub comparison: serde_json::Value,
}

/// The engine that produced a record (written by every scan since 0.7.0; older records have none). `ruleset` is the
/// report's `ruleset` repeated so a reader of the record has the two in one place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfo {
    pub name: String,
    pub version: String,
    /// The git revision of the crate: what tells two builds of the same `version` apart.
    pub rev: String,
    pub ruleset: String,
    pub report_schema: u32,
    pub comparison_schema: u32,
}

/// The full result for one tarball.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanRecord {
    pub schema: String,
    pub sha256: String,
    /// The first submission that carried these bytes.
    pub submission: String,
    pub scanned_at: String,
    pub scanner: String,
    /// The engine (crate, version, revision, ruleset) behind `report` and `compare`. Absent in a record written
    /// before 0.7.0, which a reader that needs a minimum engine treats as too old.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineInfo>,
    pub feeds: Vec<FeedState>,
    pub layers: Layers,
    /// Why the scan stopped early or could not run, when it did not finish: the record is then a review.
    #[serde(default)]
    pub failure: Option<String>,
    pub baseline: BaselineOutcome,
    #[serde(default)]
    pub diff: Option<DiffStats>,
    /// What changed against the last published version, for the review queue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compare: Option<Compare>,
    /// The crate's report with the findings of the service layers (ClamAV, YARA, OSV, typosquat, diff) added.
    pub report: ScanReport,
}

impl ScanRecord {
    /// A record for bytes that could not be scanned: a review, never a pass and never a rejection.
    pub fn failed(
        sha256: &str,
        submission: &str,
        scanner: &str,
        why: &str,
        feeds: Vec<FeedState>,
        layers: Layers,
    ) -> Self {
        Self {
            schema: SCAN_SCHEMA.to_owned(),
            sha256: sha256.to_owned(),
            submission: submission.to_owned(),
            scanned_at: crate::clock::now_iso(),
            scanner: scanner.to_owned(),
            engine: Some(crate::scan::rules::engine_info()),
            feeds,
            layers,
            failure: Some(why.to_owned()),
            baseline: BaselineOutcome::None,
            diff: None,
            compare: None,
            report: ScanReport::empty(sha256),
        }
    }

    pub fn verdict(&self) -> Verdict {
        self.report.verdict
    }

    /// Every layer of the service ran and no feed is stale: the record says the same for the same bytes, so it
    /// is written once under the sha256. Otherwise it is kept for its submission only.
    pub fn is_stable(&self) -> bool {
        self.failure.is_none()
            && self.layers.clamav
            && self.layers.yara
            && self.layers.osv
            && !self.feeds.iter().any(|feed| feed.stale)
    }

    /// Stable and the engine read everything.
    pub fn is_complete(&self) -> bool {
        self.is_stable() && self.report.complete
    }

    pub fn stale_feeds(&self) -> impl Iterator<Item = &FeedState> {
        self.feeds.iter().filter(|feed| feed.stale)
    }

    pub fn blocks(&self) -> impl Iterator<Item = &Finding> {
        self.report.of_class(Class::Block)
    }
}

/// Written under `publish/scans/by-submission/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanPointer {
    pub submission: String,
    pub sha256: String,
    /// Where the record is: `publish/scans/<sha256>.json` when it is complete, else a record of its own.
    pub record_key: String,
    pub scanned_at: String,
}
