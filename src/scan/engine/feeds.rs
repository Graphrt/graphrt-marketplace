//! The feeds function: the only part of the scan pipeline with internet access, and it never sees an upload.
//! It downloads the ClamAV databases (with `freshclam`, which signs its own User-Agent and verifies the
//! signatures) and the OSV npm dump, reduces the dump to an [`OsvIndex`], stores both under `scan-feeds/` and
//! writes the manifest with the sha256 and the time of each file. The scanner trusts only what the manifest names.

use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use futures::StreamExt;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::clock::now_iso;
use crate::scan::osv::OsvIndex;
use crate::scan::record::{
    CLAMAV_FILES, FEED_OSV, FEEDS_MANIFEST_KEY, FEEDS_SCHEMA, FeedEntry, FeedsManifest,
};
use crate::store::FileStore;

pub const OSV_NPM_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip";
const FRESHCLAM_TIMEOUT: Duration = Duration::from_secs(600);
const OSV_MAX_BYTES: u64 = 1 << 30;

/// What a refreshed feed must look like before it replaces the one in use. A source that is hijacked, truncated or
/// rolled back must not turn into a feed the scanner calls fresh.
#[derive(Debug, Clone)]
pub struct FeedLimits {
    /// Packages and advisories the npm dump has (2026: about 228,000 and 236,000).
    pub min_packages: usize,
    pub min_advisories: usize,
    /// `MAL-*` reports a real dump has (2026: about 225,000 of its 236,000 advisories): the blocking rests on them.
    pub min_malicious: usize,
    /// A feed that shrinks by more than this share against the one in use is refused.
    pub max_shrink: f64,
    /// The same for the `MAL-*` reports, which a hijacked source can drop while keeping the totals plausible.
    pub max_shrink_malicious: f64,
    /// Malicious packages every real dump has, `(name, version)`: all but one must be in the dump.
    pub canaries: Vec<(String, String)>,
    /// A dump whose `Last-Modified` is older than this is a frozen source and is refused (seconds).
    pub max_age_seconds: u64,
    /// Unpacked bytes of the dump.
    pub max_unpacked: u64,
}

impl Default for FeedLimits {
    fn default() -> Self {
        Self {
            min_packages: 150_000,
            min_advisories: 150_000,
            min_malicious: 150_000,
            max_shrink: 0.2,
            max_shrink_malicious: 0.05,
            canaries: [
                ("node-ipc", "10.1.1"),
                ("arpan-package", "2.0.5"),
                ("atez", "1.0.0"),
                ("atezzz", "3.0.0"),
            ]
            .iter()
            .map(|(name, version)| ((*name).to_owned(), (*version).to_owned()))
            .collect(),
            max_age_seconds: 7 * 86_400,
            max_unpacked: 3 << 30,
        }
    }
}

impl FeedLimits {
    /// For tests with a few records.
    pub fn lenient() -> Self {
        Self {
            min_packages: 1,
            min_advisories: 1,
            min_malicious: 0,
            max_shrink: 1.0,
            max_shrink_malicious: 1.0,
            canaries: Vec::new(),
            max_age_seconds: u64::MAX,
            max_unpacked: 1 << 30,
        }
    }
}

pub struct FeedsJob<S> {
    pub store: S,
    pub work_dir: PathBuf,
    pub freshclam: PathBuf,
    pub osv_url: String,
    pub limits: FeedLimits,
}

/// What a run did, for the log.
#[derive(Debug, Default)]
pub struct FeedsReport {
    pub updated: Vec<String>,
    pub confirmed: Vec<String>,
    pub errors: Vec<String>,
}

fn sha256_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|failure| failure.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|failure| failure.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
    }
    Ok(hex::encode(hasher.finalize()))
}

/// `ClamAV-VDB:<date>:<version>:<signatures>:<flevel>:...`: the database version, from the first 512 bytes.
pub fn cvd_version(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut header = [0u8; 512];
    std::fs::File::open(path)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    let text = String::from_utf8_lossy(&header);
    let mut parts = text.split(':');
    (parts.next()? == "ClamAV-VDB").then_some(())?;
    parts.nth(1).map(str::to_owned)
}

/// A new ClamAV database against the one in use: readable, not empty, not much smaller, not older.
pub fn check_cvd(
    file: &str,
    previous: Option<&FeedEntry>,
    size: u64,
    version: Option<&str>,
) -> Result<(), String> {
    let version = version.ok_or_else(|| format!("{file} has no ClamAV header"))?;
    let number: u64 = version
        .parse()
        .map_err(|_| format!("{file} has the version `{version}`"))?;
    if size == 0 {
        return Err(format!("{file} is empty"));
    }
    if let Some(previous) = previous {
        if previous.bytes > 0 && size.saturating_mul(2) < previous.bytes {
            return Err(format!(
                "{file} shrank from {} to {size} bytes",
                previous.bytes
            ));
        }
        if let Some(before) = previous
            .version
            .as_deref()
            .and_then(|text| text.parse::<u64>().ok())
            && number < before
        {
            return Err(format!(
                "{file} went back from version {before} to {number}"
            ));
        }
    }
    Ok(())
}

impl<S: FileStore> FeedsJob<S> {
    pub async fn run(&self) -> FeedsReport {
        let mut report = FeedsReport::default();
        let mut manifest = match self.store.get(FEEDS_MANIFEST_KEY).await {
            Ok(Some(bytes)) => serde_json::from_slice::<FeedsManifest>(&bytes).unwrap_or_default(),
            _ => FeedsManifest::default(),
        };
        manifest.schema = FEEDS_SCHEMA.to_owned();
        if let Err(why) = tokio::fs::create_dir_all(&self.work_dir).await {
            report.errors.push(format!("work directory: {why}"));
            return report;
        }
        // Each source is stored under a versioned key and only then named by the manifest, which is written after
        // each source: a run that dies half way leaves a manifest that names files that exist unchanged.
        if let Err(why) = self.clamav(&mut manifest, &mut report).await {
            report.errors.push(format!("clamav: {why}"));
        }
        self.write_manifest(&mut manifest, &mut report).await;
        if let Err(why) = self.osv(&mut manifest, &mut report).await {
            report.errors.push(format!("osv: {why}"));
        }
        self.write_manifest(&mut manifest, &mut report).await;
        let _ = tokio::fs::remove_dir_all(&self.work_dir).await;
        report
    }

    async fn write_manifest(&self, manifest: &mut FeedsManifest, report: &mut FeedsReport) {
        manifest.updated_at = now_iso();
        match serde_json::to_vec(manifest) {
            Ok(bytes) => {
                if let Err(why) = self.store.put_bytes(FEEDS_MANIFEST_KEY, bytes).await {
                    report.errors.push(format!("manifest: {why}"));
                }
            }
            Err(why) => report.errors.push(format!("manifest: {why}")),
        }
    }

    fn upsert(manifest: &mut FeedsManifest, entry: FeedEntry) {
        manifest
            .feeds
            .retain(|existing| existing.name != entry.name);
        manifest.feeds.push(entry);
        manifest
            .feeds
            .sort_by(|left, right| left.name.cmp(&right.name));
    }

    async fn clamav(
        &self,
        manifest: &mut FeedsManifest,
        report: &mut FeedsReport,
    ) -> Result<(), String> {
        let database = self.work_dir.join("clamav");
        tokio::fs::create_dir_all(&database)
            .await
            .map_err(|failure| failure.to_string())?;
        // What the last run stored goes first into the directory: freshclam then downloads only a database that
        // changed upstream, not all of them every time.
        for file in CLAMAV_FILES {
            if let Some(entry) = manifest.entry(file)
                && let Ok(Some(bytes)) = self.store.get(&entry.key).await
            {
                tokio::fs::write(database.join(file), bytes)
                    .await
                    .map_err(|failure| failure.to_string())?;
            }
        }
        let config = self.work_dir.join("freshclam.conf");
        let text = format!(
            "DatabaseDirectory {}\nDatabaseMirror database.clamav.net\nDNSDatabaseInfo no\nScriptedUpdates no\nMaxAttempts 3\nConnectTimeout 30\nReceiveTimeout 120\n",
            database.display()
        );
        tokio::fs::write(&config, text)
            .await
            .map_err(|failure| failure.to_string())?;
        let child = Command::new(&self.freshclam)
            .arg(format!("--config-file={}", config.display()))
            .arg("--stdout")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(FRESHCLAM_TIMEOUT, child)
            .await
            .map_err(|_| "freshclam did not finish in time".to_owned())?
            .map_err(|failure| format!("freshclam cannot run: {failure}"))?;
        if !output.status.success() {
            let tail: String = String::from_utf8_lossy(&output.stdout)
                .lines()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .join(" | ");
            return Err(format!(
                "freshclam exited with {:?}: {tail}",
                output.status.code()
            ));
        }
        let mut refused = Vec::new();
        for file in CLAMAV_FILES {
            let path = database.join(file);
            if !path.exists() {
                refused.push(format!("freshclam did not produce {file}"));
                continue;
            }
            let size = tokio::fs::metadata(&path)
                .await
                .map(|meta| meta.len())
                .unwrap_or(0);
            let version = cvd_version(&path);
            // The databases keep what is in use (the old entry) when the new one is refused.
            if let Err(why) = check_cvd(file, manifest.entry(file), size, version.as_deref()) {
                refused.push(why);
                continue;
            }
            let sha256 = sha256_file(&path)?;
            let known = manifest
                .entry(file)
                .filter(|entry| entry.sha256 == sha256)
                .map(|entry| entry.key.clone());
            let key = match known {
                Some(key) => {
                    report.confirmed.push(key.clone());
                    key
                }
                None => {
                    let key = format!(
                        "scan-feeds/clamav/{}/{file}",
                        sha256.get(..16).unwrap_or(&sha256)
                    );
                    self.store
                        .put_file(&key, &path)
                        .await
                        .map_err(|failure| failure.to_string())?;
                    report.updated.push(key.clone());
                    key
                }
            };
            Self::upsert(
                manifest,
                FeedEntry {
                    name: file.to_owned(),
                    key,
                    sha256,
                    bytes: size,
                    version,
                    count: None,
                    malicious: None,
                    fetched_at: now_iso(),
                },
            );
        }
        if refused.is_empty() {
            Ok(())
        } else {
            Err(refused.join("; "))
        }
    }

    async fn osv(
        &self,
        manifest: &mut FeedsManifest,
        report: &mut FeedsReport,
    ) -> Result<(), String> {
        let archive = self.work_dir.join("osv-npm.zip");
        let client = reqwest::Client::builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(600))
            .redirect(reqwest::redirect::Policy::limited(3))
            .build()
            .map_err(|failure| failure.to_string())?;
        let response = client
            .get(&self.osv_url)
            .send()
            .await
            .map_err(|failure| failure.to_string())?;
        if !response.status().is_success() {
            return Err(format!("{} answered {}", self.osv_url, response.status()));
        }
        let version = response
            .headers()
            .get("last-modified")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        // A source that stopped being updated still answers: its age is the one thing the answer says.
        if self.limits.max_age_seconds != u64::MAX {
            check_age(
                version.as_deref(),
                crate::clock::now_unix(),
                self.limits.max_age_seconds,
            )?;
        }
        let mut file = tokio::fs::File::create(&archive)
            .await
            .map_err(|failure| failure.to_string())?;
        let mut stream = response.bytes_stream();
        let mut total = 0u64;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|failure| failure.to_string())?;
            total += chunk.len() as u64;
            if total > OSV_MAX_BYTES {
                return Err("the OSV dump is bigger than expected".to_owned());
            }
            file.write_all(&chunk)
                .await
                .map_err(|failure| failure.to_string())?;
        }
        file.flush().await.map_err(|failure| failure.to_string())?;
        drop(file);

        let (path, max_unpacked) = (archive.clone(), self.limits.max_unpacked);
        let index = tokio::task::spawn_blocking(move || build_index(&path, max_unpacked))
            .await
            .map_err(|failure| failure.to_string())??;
        let advisories: usize = index.packages.values().map(Vec::len).sum();
        let malicious_total = index.malicious_count();
        self.check_index(&index, advisories, manifest.entry(FEED_OSV))?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
        serde_json::to_writer(&mut encoder, &index).map_err(|failure| failure.to_string())?;
        let compressed = encoder.finish().map_err(|failure| failure.to_string())?;
        let sha256 = hex::encode(Sha256::digest(&compressed));
        let bytes = compressed.len() as u64;
        let known = manifest
            .entry(FEED_OSV)
            .filter(|entry| entry.sha256 == sha256)
            .map(|entry| entry.key.clone());
        let key = match known {
            Some(key) => {
                report.confirmed.push(key.clone());
                key
            }
            None => {
                let key = format!(
                    "scan-feeds/osv/{}-npm.json.gz",
                    sha256.get(..16).unwrap_or(&sha256)
                );
                self.store
                    .put_bytes(&key, compressed)
                    .await
                    .map_err(|failure| failure.to_string())?;
                report.updated.push(key.clone());
                key
            }
        };
        tracing::info!(
            packages = index.packages.len(),
            advisories,
            bytes,
            "advisory index built"
        );
        Self::upsert(
            manifest,
            FeedEntry {
                name: FEED_OSV.to_owned(),
                key,
                sha256,
                bytes,
                version,
                count: Some(advisories as u64),
                malicious: Some(malicious_total as u64),
                fetched_at: now_iso(),
            },
        );
        Ok(())
    }

    /// Floors, the canary and the shrink check. The index in use stays when a refresh does not pass.
    fn check_index(
        &self,
        index: &OsvIndex,
        advisories: usize,
        previous: Option<&FeedEntry>,
    ) -> Result<(), String> {
        let limits = &self.limits;
        if index.packages.len() < limits.min_packages || advisories < limits.min_advisories {
            return Err(format!(
                "the dump has {} packages and {advisories} advisories, fewer than the {} and {} it must have",
                index.packages.len(),
                limits.min_packages,
                limits.min_advisories
            ));
        }
        let malicious = index.malicious_count();
        if malicious < limits.min_malicious {
            return Err(format!(
                "the dump has {malicious} malicious package reports, fewer than the {} it must have",
                limits.min_malicious
            ));
        }
        let missing: Vec<String> = limits
            .canaries
            .iter()
            .filter(|(name, version)| {
                !index
                    .advisories(name, version)
                    .iter()
                    .any(|advisory| advisory.malicious)
            })
            .map(|(name, version)| format!("{name}@{version}"))
            .collect();
        if missing.len() > 1 {
            return Err(format!(
                "the dump does not report {} as malicious",
                missing.join(", ")
            ));
        }
        if let Some(before) = previous.and_then(|entry| entry.count)
            && (advisories as f64) < (before as f64) * (1.0 - limits.max_shrink)
        {
            return Err(format!(
                "the dump shrank from {before} to {advisories} advisories"
            ));
        }
        if let Some(before) = previous.and_then(|entry| entry.malicious)
            && (malicious as f64) < (before as f64) * (1.0 - limits.max_shrink_malicious)
        {
            return Err(format!(
                "the malicious package reports shrank from {before} to {malicious}"
            ));
        }
        Ok(())
    }
}

/// Unix seconds of an HTTP date (`Mon, 07 Dec 2026 15:33:36 GMT`).
pub fn http_date(text: &str) -> Option<u64> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    let [_, day, month, year, time, "GMT"] = parts.as_slice() else {
        return None;
    };
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|name| name == month)?
        + 1;
    crate::clock::unix_from_iso(&format!("{year}-{month:02}-{:0>2}T{time}Z", day))
}

/// The dump must say when it was made, and that must be recent (and not in the future).
pub fn check_age(last_modified: Option<&str>, now: u64, max_age: u64) -> Result<(), String> {
    let Some(made) = last_modified.and_then(http_date) else {
        return Err(
            "the dump does not say when it was made (no readable Last-Modified)".to_owned(),
        );
    };
    if made > now + 3600 {
        return Err("the dump is dated in the future".to_owned());
    }
    if now.saturating_sub(made) > max_age {
        return Err(format!(
            "the dump is {} days old, the source is not being updated",
            now.saturating_sub(made) / 86_400
        ));
    }
    Ok(())
}

/// Reduces the dump to the index. A record that does not parse is skipped (and counted in the log).
pub fn build_index(archive: &Path, max_unpacked: u64) -> Result<OsvIndex, String> {
    let file = std::fs::File::open(archive).map_err(|failure| failure.to_string())?;
    let mut zip = zip::ZipArchive::new(std::io::BufReader::new(file))
        .map_err(|failure| failure.to_string())?;
    let mut index = OsvIndex {
        generated_at: now_iso(),
        ..OsvIndex::default()
    };
    let mut skipped = 0usize;
    let mut unpacked = 0u64;
    for position in 0..zip.len() {
        let entry = zip
            .by_index(position)
            .map_err(|failure| failure.to_string())?;
        if !entry.name().is_ok_and(|name| name.ends_with(".json"))
            || entry.size() > 64 * 1024 * 1024
        {
            continue;
        }
        unpacked = unpacked.saturating_add(entry.size());
        if unpacked > max_unpacked {
            return Err("the OSV dump is bigger unpacked than expected".to_owned());
        }
        match serde_json::from_reader::<_, serde_json::Value>(entry) {
            Ok(record) => index.add_record(&record),
            Err(_) => skipped += 1,
        }
    }
    if skipped > 0 {
        tracing::warn!(skipped, "OSV records that did not parse");
    }
    if index.packages.is_empty() {
        return Err("the OSV dump held no npm advisory".to_owned());
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::store::SharedMemoryStore;

    fn zip_of(records: &[(&str, &str)]) -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            for (name, body) in records {
                writer
                    .start_file(*name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                writer.write_all(body.as_bytes()).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const MAL: &str = r#"{"id":"MAL-1","affected":[{"package":{"ecosystem":"npm","name":"evil"},"versions":["1.0.0"]}]}"#;

    #[test]
    fn the_dump_becomes_an_index() {
        let dir = temp("feeds-dump");
        let path = dir.join("npm.zip");
        std::fs::write(
            &path,
            zip_of(&[
                ("MAL-1.json", MAL),
                ("broken.json", "{"),
                ("readme.txt", "not a record"),
            ]),
        )
        .unwrap();
        let index = build_index(&path, 1 << 20).unwrap();
        assert_eq!(index.advisories("evil", "1.0.0").len(), 1);
        assert!(
            build_index(&path, 10).is_err(),
            "an unpacked size over the bound is refused"
        );
        std::fs::write(&path, zip_of(&[("x.json", r#"{"id":"PYSEC-1"}"#)])).unwrap();
        assert!(
            build_index(&path, 1 << 20).is_err(),
            "a dump without npm advisories is not trusted"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn job(limits: FeedLimits) -> FeedsJob<SharedMemoryStore> {
        FeedsJob {
            store: SharedMemoryStore::default(),
            work_dir: temp("feeds-work"),
            freshclam: "/nonexistent".into(),
            osv_url: "https://127.0.0.1:9/npm/all.zip".to_owned(),
            limits,
        }
    }

    fn index_of(records: &[&str]) -> OsvIndex {
        let mut index = OsvIndex::default();
        for record in records {
            index.add_record(&serde_json::from_str(record).unwrap());
        }
        index
    }

    fn malware(name: &str, version: &str, number: usize) -> String {
        format!(
            r#"{{"id":"MAL-2022-{number}","affected":[{{"package":{{"ecosystem":"npm","name":"{name}"}},"versions":["{version}"]}}]}}"#
        )
    }

    #[test]
    fn a_small_or_canary_less_or_shrunken_dump_is_refused() {
        let dump = index_of(&[MAL]);
        // The floors of a real dump refuse a one record dump, however well formed.
        assert!(
            job(FeedLimits::default())
                .check_index(&dump, 1, None)
                .is_err()
        );
        // All but one canary must be reported as malicious.
        let strict = FeedLimits {
            canaries: vec![
                ("evil".into(), "1.0.0".into()),
                ("gone".into(), "1.0.0".into()),
            ],
            ..FeedLimits::lenient()
        };
        assert!(
            job(strict.clone()).check_index(&dump, 1, None).is_ok(),
            "one missing is allowed"
        );
        let strict = FeedLimits {
            canaries: vec![
                ("evil".into(), "1.0.0".into()),
                ("gone".into(), "1.0.0".into()),
                ("gone2".into(), "1.0.0".into()),
            ],
            ..strict
        };
        assert!(
            job(strict).check_index(&dump, 1, None).is_err(),
            "two missing is a dump without its reports"
        );
        // Shrinking by more than a fifth keeps the index in use.
        let limits = FeedLimits {
            max_shrink: 0.2,
            ..FeedLimits::lenient()
        };
        let previous = FeedEntry {
            name: FEED_OSV.into(),
            key: "k".into(),
            sha256: "s".into(),
            bytes: 1,
            version: None,
            count: Some(100),
            malicious: None,
            fetched_at: now_iso(),
        };
        assert!(
            job(limits.clone())
                .check_index(&dump, 79, Some(&previous))
                .is_err()
        );
        assert!(job(limits).check_index(&dump, 80, Some(&previous)).is_ok());
    }

    #[test]
    fn finding_f_a_dump_that_keeps_its_size_and_a_canary_but_drops_the_malware_reports_is_refused()
    {
        // The review's case: padding packages, one canary, previously 165,000.
        let mut records: Vec<String> = (0..60).map(|n| format!(r#"{{"id":"GHSA-{n}","affected":[{{"package":{{"ecosystem":"npm","name":"pad-{n}"}},"versions":["1.0.0"]}}]}}"#)).collect();
        records.push(malware("node-ipc", "10.1.1", 1));
        let refs: Vec<&str> = records.iter().map(String::as_str).collect();
        let hijacked = index_of(&refs);
        let advisories: usize = hijacked.packages.values().map(Vec::len).sum();
        let limits = FeedLimits {
            min_malicious: 50,
            canaries: vec![("node-ipc".into(), "10.1.1".into())],
            ..FeedLimits::lenient()
        };
        assert!(
            job(limits.clone())
                .check_index(&hijacked, advisories, None)
                .is_err(),
            "too few malware reports for a real dump"
        );
        // And against the one in use: the totals are about the same but the reports are 1 of 100.
        let limits = FeedLimits {
            max_shrink_malicious: 0.05,
            ..FeedLimits::lenient()
        };
        let previous = FeedEntry {
            name: FEED_OSV.into(),
            key: "k".into(),
            sha256: "s".into(),
            bytes: 1,
            version: None,
            count: Some(61),
            malicious: Some(100),
            fetched_at: now_iso(),
        };
        assert!(
            job(limits)
                .check_index(&hijacked, advisories, Some(&previous))
                .unwrap_err()
                .contains("malicious package reports shrank")
        );
    }

    #[test]
    fn finding_f_a_dump_must_be_recent() {
        let now = http_date("Mon, 07 Dec 2026 16:00:00 GMT").unwrap();
        assert_eq!(crate::clock::iso_from_unix(now), "2026-12-07T16:00:00Z");
        let week = 7 * 86_400;
        assert!(check_age(Some("Mon, 07 Dec 2026 15:33:36 GMT"), now, week).is_ok());
        assert!(
            check_age(Some("Mon, 30 Nov 2026 15:00:00 GMT"), now, week)
                .unwrap_err()
                .contains("not being updated")
        );
        assert!(
            check_age(Some("Tue, 08 Dec 2026 18:00:00 GMT"), now, week)
                .unwrap_err()
                .contains("future")
        );
        assert!(check_age(None, now, week).is_err());
        assert!(check_age(Some("yesterday"), now, week).is_err());
    }

    #[test]
    fn cvd_headers_and_rollbacks() {
        let dir = temp("feeds-cvd");
        let path = dir.join("daily.cvd");
        let mut header =
            b"ClamAV-VDB:07 Dec 2026 10-00 +0000:28123:99999:90:md5:sig:builder:1796000000"
                .to_vec();
        header.resize(512, b' ');
        std::fs::write(&path, header).unwrap();
        assert_eq!(cvd_version(&path).as_deref(), Some("28123"));
        std::fs::write(&path, vec![b'x'; 600]).unwrap();
        assert_eq!(cvd_version(&path), None);
        std::fs::remove_dir_all(&dir).unwrap();

        let previous = FeedEntry {
            name: "daily.cvd".into(),
            key: "k".into(),
            sha256: "s".into(),
            bytes: 1000,
            version: Some("100".into()),
            count: None,
            malicious: None,
            fetched_at: now_iso(),
        };
        assert!(check_cvd("daily.cvd", Some(&previous), 1000, Some("100")).is_ok());
        assert!(check_cvd("daily.cvd", Some(&previous), 1000, Some("101")).is_ok());
        assert!(
            check_cvd("daily.cvd", Some(&previous), 1000, Some("99"))
                .unwrap_err()
                .contains("went back")
        );
        assert!(
            check_cvd("daily.cvd", Some(&previous), 400, Some("101"))
                .unwrap_err()
                .contains("shrank")
        );
        assert!(check_cvd("daily.cvd", Some(&previous), 0, Some("101")).is_err());
        assert!(check_cvd("daily.cvd", None, 10, None).is_err());
    }

    /// A stand-in for freshclam that writes the three databases with the version in the file `version` next to it.
    fn fake_freshclam(dir: &Path, version: &str, size: usize) -> PathBuf {
        std::fs::write(dir.join("version"), version).unwrap();
        let script = dir.join("freshclam");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do case $a in --config-file=*) c=${{a#--config-file=}};; esac; done\nd=$(sed -n 's/^DatabaseDirectory //p' \"$c\")\nv=$(cat \"$(dirname \"$0\")/version\")\nfor f in main daily bytecode; do {{ printf '%-512s' \"ClamAV-VDB:d:$v:1:90:\"; head -c {size} /dev/zero | tr '\\\\0' 'x'; }} > \"$d/$f.cvd\"; done\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    #[tokio::test]
    async fn databases_get_versioned_keys_and_a_rollback_keeps_what_is_in_use() {
        let tools = temp("feeds-tools");
        let store = SharedMemoryStore::default();
        let run = |freshclam: PathBuf| {
            let job = FeedsJob {
                store: store.clone(),
                work_dir: temp("feeds-run"),
                freshclam,
                osv_url: "https://127.0.0.1:9/npm/all.zip".to_owned(),
                limits: FeedLimits::lenient(),
            };
            async move { job.run().await }
        };
        let report = run(fake_freshclam(&tools, "200", 2000)).await;
        assert_eq!(report.updated.len(), 3, "{report:?}");
        let manifest: FeedsManifest =
            serde_json::from_slice(&store.read(FEEDS_MANIFEST_KEY).unwrap()).unwrap();
        let daily = manifest.entry("daily.cvd").unwrap().clone();
        assert!(
            daily.key.starts_with("scan-feeds/clamav/") && daily.key.ends_with("/daily.cvd"),
            "{}",
            daily.key
        );
        assert!(store.read(&daily.key).is_some());
        assert!(
            report.errors.iter().any(|error| error.starts_with("osv:")),
            "the dump could not be fetched: {report:?}"
        );
        assert!(manifest.entry(FEED_OSV).is_none());

        // The same version again: confirmed, nothing uploaded.
        let report = run(fake_freshclam(&tools, "200", 2000)).await;
        assert_eq!(
            (report.updated.len(), report.confirmed.len()),
            (0, 3),
            "{report:?}"
        );

        // An older version and a much smaller file are refused, the entries in use stay.
        let report = run(fake_freshclam(&tools, "150", 2000)).await;
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("went back")),
            "{report:?}"
        );
        let report = run(fake_freshclam(&tools, "201", 100)).await;
        assert!(
            report.errors.iter().any(|error| error.contains("shrank")),
            "{report:?}"
        );
        let after: FeedsManifest =
            serde_json::from_slice(&store.read(FEEDS_MANIFEST_KEY).unwrap()).unwrap();
        assert_eq!(after.entry("daily.cvd").unwrap().key, daily.key);
        assert_eq!(
            after.entry("daily.cvd").unwrap().version.as_deref(),
            Some("200")
        );
        std::fs::remove_dir_all(&tools).unwrap();
    }

    #[tokio::test]
    async fn a_failing_download_leaves_the_manifest_with_what_it_had() {
        let report = job(FeedLimits::lenient()).run().await;
        assert_eq!(report.errors.len(), 2, "{:?}", report.errors);
    }

    /// `OSV_NPM_ZIP=/path/all.zip cargo test --release --all-features real_dump -- --ignored --nocapture`
    #[test]
    #[ignore = "needs the real OSV dump (OSV_NPM_ZIP)"]
    fn real_dump_to_index() {
        let Ok(path) = std::env::var("OSV_NPM_ZIP") else {
            return;
        };
        let started = std::time::Instant::now();
        let index = build_index(Path::new(&path), FeedLimits::default().max_unpacked).unwrap();
        let advisories: usize = index.packages.values().map(Vec::len).sum();
        job(FeedLimits::default())
            .check_index(&index, advisories, None)
            .unwrap();
        eprintln!(
            "packages {}, advisories {advisories}, {:.1}s",
            index.packages.len(),
            started.elapsed().as_secs_f64()
        );
    }
}
