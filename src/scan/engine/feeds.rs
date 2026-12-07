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
    CLAMAV_FILES, CLAMAV_PREFIX, FEEDS_MANIFEST_KEY, FEEDS_SCHEMA, FeedEntry, FeedsManifest,
    OSV_INDEX_KEY,
};
use crate::store::FileStore;

pub const OSV_NPM_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip";
const FRESHCLAM_TIMEOUT: Duration = Duration::from_secs(600);
const OSV_MAX_BYTES: u64 = 1 << 30;

pub struct FeedsJob<S> {
    pub store: S,
    pub work_dir: PathBuf,
    pub freshclam: PathBuf,
    pub osv_url: String,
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
        match self.clamav(&mut manifest, &mut report).await {
            Ok(()) => {}
            Err(why) => report.errors.push(format!("clamav: {why}")),
        }
        match self.osv(&mut manifest, &mut report).await {
            Ok(()) => {}
            Err(why) => report.errors.push(format!("osv: {why}")),
        }
        manifest.updated_at = now_iso();
        match serde_json::to_vec(&manifest) {
            Ok(bytes) => {
                if let Err(why) = self.store.put_bytes(FEEDS_MANIFEST_KEY, bytes).await {
                    report.errors.push(format!("manifest: {why}"));
                }
            }
            Err(why) => report.errors.push(format!("manifest: {why}")),
        }
        let _ = tokio::fs::remove_dir_all(&self.work_dir).await;
        report
    }

    fn upsert(manifest: &mut FeedsManifest, entry: FeedEntry) {
        manifest.feeds.retain(|existing| existing.key != entry.key);
        manifest.feeds.push(entry);
        manifest
            .feeds
            .sort_by(|left, right| left.key.cmp(&right.key));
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
            let key = format!("{CLAMAV_PREFIX}{file}");
            if manifest.feeds.iter().any(|entry| entry.key == key)
                && let Ok(Some(bytes)) = self.store.get(&key).await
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
        for file in CLAMAV_FILES {
            let path = database.join(file);
            if !path.exists() {
                return Err(format!("freshclam did not produce {file}"));
            }
            let sha256 = sha256_file(&path)?;
            let key = format!("{CLAMAV_PREFIX}{file}");
            let known = manifest
                .feeds
                .iter()
                .find(|entry| entry.key == key)
                .is_some_and(|entry| entry.sha256 == sha256);
            if !known {
                self.store
                    .put_file(&key, &path)
                    .await
                    .map_err(|failure| failure.to_string())?;
                report.updated.push(key.clone());
            } else {
                report.confirmed.push(key.clone());
            }
            let bytes = tokio::fs::metadata(&path)
                .await
                .map(|meta| meta.len())
                .unwrap_or(0);
            Self::upsert(
                manifest,
                FeedEntry {
                    name: file.to_owned(),
                    key,
                    sha256,
                    bytes,
                    version: cvd_version(&path),
                    fetched_at: now_iso(),
                },
            );
        }
        Ok(())
    }

    async fn osv(
        &self,
        manifest: &mut FeedsManifest,
        report: &mut FeedsReport,
    ) -> Result<(), String> {
        let archive = self.work_dir.join("osv-npm.zip");
        let response = reqwest::get(&self.osv_url)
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

        let path = archive.clone();
        let index = tokio::task::spawn_blocking(move || build_index(&path))
            .await
            .map_err(|failure| failure.to_string())??;
        let packages = index.packages.len();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
        serde_json::to_writer(&mut encoder, &index).map_err(|failure| failure.to_string())?;
        let compressed = encoder.finish().map_err(|failure| failure.to_string())?;
        let sha256 = hex::encode(Sha256::digest(&compressed));
        let key = OSV_INDEX_KEY.to_owned();
        let known = manifest
            .feeds
            .iter()
            .find(|entry| entry.key == key)
            .is_some_and(|entry| entry.sha256 == sha256);
        let bytes = compressed.len() as u64;
        if known {
            report.confirmed.push(key.clone());
        } else {
            self.store
                .put_bytes(&key, compressed)
                .await
                .map_err(|failure| failure.to_string())?;
            report.updated.push(key.clone());
        }
        tracing::info!(packages, bytes, "advisory index built");
        Self::upsert(
            manifest,
            FeedEntry {
                name: "osv-npm".to_owned(),
                key,
                sha256,
                bytes,
                version,
                fetched_at: now_iso(),
            },
        );
        Ok(())
    }
}

/// Reduces the dump to the index. A record that does not parse is skipped (and counted in the log).
pub fn build_index(archive: &Path) -> Result<OsvIndex, String> {
    let file = std::fs::File::open(archive).map_err(|failure| failure.to_string())?;
    let mut zip = zip::ZipArchive::new(std::io::BufReader::new(file))
        .map_err(|failure| failure.to_string())?;
    let mut index = OsvIndex {
        generated_at: now_iso(),
        ..OsvIndex::default()
    };
    let mut skipped = 0usize;
    for position in 0..zip.len() {
        let entry = zip
            .by_index(position)
            .map_err(|failure| failure.to_string())?;
        if !entry.name().is_ok_and(|name| name.ends_with(".json"))
            || entry.size() > 64 * 1024 * 1024
        {
            continue;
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

    #[test]
    fn the_dump_becomes_an_index() {
        let dir = std::env::temp_dir().join(format!("feeds-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("npm.zip");
        std::fs::write(
            &path,
            zip_of(&[
                ("MAL-1.json", r#"{"id":"MAL-1","affected":[{"package":{"ecosystem":"npm","name":"evil"},"versions":["1.0.0"]}]}"#),
                ("broken.json", "{"),
                ("readme.txt", "not a record"),
            ]),
        )
        .unwrap();
        let index = build_index(&path).unwrap();
        assert_eq!(index.advisories("evil", "1.0.0").len(), 1);
        std::fs::write(&path, zip_of(&[("x.json", r#"{"id":"PYSEC-1"}"#)])).unwrap();
        assert!(
            build_index(&path).is_err(),
            "a dump without npm advisories is not trusted"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cvd_headers_give_the_version() {
        let dir = std::env::temp_dir().join(format!("cvd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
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
    }

    #[tokio::test]
    async fn a_failing_download_leaves_the_manifest_with_what_it_had() {
        let store = SharedMemoryStore::default();
        let job = FeedsJob {
            store: store.clone(),
            work_dir: std::env::temp_dir().join(format!("feeds-job-{}", std::process::id())),
            freshclam: "/nonexistent/freshclam".into(),
            osv_url: "http://127.0.0.1:9/npm/all.zip".to_owned(),
        };
        let report = job.run().await;
        assert_eq!(report.errors.len(), 2, "{:?}", report.errors);
        let manifest: FeedsManifest =
            serde_json::from_slice(&store.read(FEEDS_MANIFEST_KEY).unwrap()).unwrap();
        assert!(manifest.feeds.is_empty());
    }

    /// `OSV_NPM_ZIP=/path/all.zip cargo test --release --all-features real_dump -- --ignored --nocapture`
    #[test]
    #[ignore = "needs the real OSV dump (OSV_NPM_ZIP)"]
    fn real_dump_to_index() {
        let Ok(path) = std::env::var("OSV_NPM_ZIP") else {
            return;
        };
        let started = std::time::Instant::now();
        let index = build_index(Path::new(&path)).unwrap();
        let json = serde_json::to_vec(&index).unwrap();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
        encoder.write_all(&json).unwrap();
        let gzipped = encoder.finish().unwrap();
        eprintln!(
            "packages {}, advisories {}, json {} bytes, gzip {} bytes, {:.1}s",
            index.packages.len(),
            index.packages.values().map(Vec::len).sum::<usize>(),
            json.len(),
            gzipped.len(),
            started.elapsed().as_secs_f64()
        );
        let back: OsvIndex = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.packages.len(), index.packages.len());
        // A well known malicious package of 2022 is in the dump.
        assert!(!index.advisories("node-ipc", "10.1.1").is_empty());
    }
}
