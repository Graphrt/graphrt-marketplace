//! Layer 3a: ClamAV signatures. The files of the plugin are written under generated names (never a name from
//! the archive) into a work directory and `clamscan` reads them; its output is mapped back to the plugin paths.
//!
//! `clamscan` loads the databases for every run (15 to 40 seconds, about 1.5 GB), so one run scans the whole
//! plugin. Limits are set with `--alert-exceeds-max`: a file ClamAV would skip for size or depth is a finding,
//! never a silent pass.

use std::path::{Path, PathBuf};
use std::time::Duration;

use std::future::Future;

use crate::scan::rules::{Class, Finding};
use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::scan::record::{CLAMAV_FILES, FeedsManifest};
use crate::store::ObjectStore;

pub const CLAMSCAN_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_FILE_BYTES: &str = "40M";
const MAX_SCAN_BYTES: &str = "300M";

/// What a run found, mapped to the paths of the plugin.
#[derive(Debug, Clone, PartialEq)]
pub struct ClamOutcome {
    pub findings: Vec<Finding>,
    pub seconds: f64,
}

/// The malware layer, so the pipeline can be tested without a 300 MB database.
pub trait MalwareEngine: Send + Sync {
    /// Makes the signature databases ready (downloads what this container does not have yet).
    fn prepare<S: ObjectStore>(
        &self,
        store: &S,
        manifest: &FeedsManifest,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn scan(
        &self,
        work_dir: &Path,
        files: &[(String, Vec<u8>)],
    ) -> impl Future<Output = Result<ClamOutcome, String>> + Send;
}

pub struct ClamScanner {
    pub binary: PathBuf,
    pub database_dir: PathBuf,
}

impl MalwareEngine for ClamScanner {
    async fn prepare<S: ObjectStore>(
        &self,
        store: &S,
        manifest: &FeedsManifest,
    ) -> Result<(), String> {
        tokio::fs::create_dir_all(&self.database_dir)
            .await
            .map_err(|failure| format!("database directory: {failure}"))?;
        for file in CLAMAV_FILES {
            let entry = manifest
                .entry(file)
                .ok_or_else(|| format!("the feed manifest has no {file}"))?;
            let key = entry.key.clone();
            if !key.starts_with("scan-feeds/") {
                return Err(format!(
                    "the feed manifest names {key}, outside scan-feeds/"
                ));
            }
            let target = self.database_dir.join(file);
            if let Ok(existing) = tokio::fs::read(&target).await
                && hex::encode(Sha256::digest(&existing)) == entry.sha256
            {
                continue;
            }
            let bytes = store
                .get(&key)
                .await
                .map_err(|failure| failure.to_string())?
                .ok_or_else(|| format!("{key} is not in the feed store"))?;
            if hex::encode(Sha256::digest(&bytes)) != entry.sha256 {
                return Err(format!(
                    "{key} does not match the sha256 of the feed manifest"
                ));
            }
            tokio::fs::write(&target, bytes)
                .await
                .map_err(|failure| format!("{file}: {failure}"))?;
        }
        Ok(())
    }

    async fn scan(
        &self,
        work_dir: &Path,
        files: &[(String, Vec<u8>)],
    ) -> Result<ClamOutcome, String> {
        self.run(work_dir, files).await
    }
}

impl ClamScanner {
    /// Writes `files` (plugin path, bytes) into `work_dir/files/<n>` and scans the directory.
    async fn run(
        &self,
        work_dir: &Path,
        files: &[(String, Vec<u8>)],
    ) -> Result<ClamOutcome, String> {
        let directory = work_dir.join("files");
        tokio::fs::create_dir_all(&directory)
            .await
            .map_err(|failure| format!("work directory: {failure}"))?;
        for (index, (_, data)) in files.iter().enumerate() {
            tokio::fs::write(directory.join(index.to_string()), data)
                .await
                .map_err(|failure| format!("work file: {failure}"))?;
        }
        let started = std::time::Instant::now();
        let child = Command::new(&self.binary)
            .arg(format!("--database={}", self.database_dir.display()))
            .args([
                "--recursive",
                "--no-summary",
                "--infected",
                "--stdout",
                "--alert-exceeds-max=yes",
                "--alert-encrypted=yes",
                "--detect-pua=no",
                "--max-files=20000",
                "--max-recursion=12",
            ])
            .arg(format!("--max-filesize={MAX_FILE_BYTES}"))
            .arg(format!("--max-scansize={MAX_SCAN_BYTES}"))
            .arg(&directory)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|failure| format!("clamscan cannot start: {failure}"))?;
        let output = tokio::time::timeout(CLAMSCAN_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| "clamscan did not finish in time".to_owned())?
            .map_err(|failure| format!("clamscan failed: {failure}"))?;
        let seconds = started.elapsed().as_secs_f64();
        let text = String::from_utf8_lossy(&output.stdout);
        match output.status.code() {
            Some(0 | 1) => Ok(ClamOutcome {
                findings: parse(&text, &directory, files),
                seconds,
            }),
            code => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let tail: String = stderr.lines().rev().take(3).collect::<Vec<_>>().join(" | ");
                Err(format!("clamscan exited with {code:?}: {tail}"))
            }
        }
    }
}

/// `<directory>/<n>: <Signature> FOUND` lines to findings.
fn parse(output: &str, directory: &Path, files: &[(String, Vec<u8>)]) -> Vec<Finding> {
    let prefix = format!("{}/", directory.display());
    let mut findings = Vec::new();
    for line in output.lines() {
        let Some((path, rest)) = line.split_once(": ") else {
            continue;
        };
        let Some(signature) = rest.strip_suffix(" FOUND") else {
            continue;
        };
        let plugin_path = path
            .strip_prefix(&prefix)
            .and_then(|index| index.split('/').next())
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| files.get(index))
            .map(|(path, _)| path.as_str());
        let finding = if signature.starts_with("Heuristics.Encrypted.") {
            // An encrypted file inside the plugin cannot be looked into: a person decides.
            Finding::new(
                "malware.encrypted",
                Class::Review,
                format!("an encrypted file ClamAV could not open ({signature})"),
            )
        } else if signature.starts_with("Heuristics.Limits.") {
            Finding::new(
                "malware.incomplete",
                Class::Review,
                format!("ClamAV did not scan all of it ({signature})"),
            )
        } else {
            Finding::new(
                "malware.signature",
                Class::Block,
                format!("ClamAV signature {signature}"),
            )
        };
        findings.push(match plugin_path {
            Some(plugin_path) => finding.at(plugin_path, None),
            None => finding,
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn found_lines_map_back_to_plugin_paths() {
        let files = vec![
            ("lib/a.js".to_owned(), vec![]),
            ("data.txt".to_owned(), vec![]),
        ];
        let output = "/tmp/w/files/1: Win.Test.EICAR_HDB-1 FOUND\n/tmp/w/files/0: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n/tmp/w/files/9: Other FOUND\nnoise\n";
        let found = parse(output, Path::new("/tmp/w/files"), &files);
        assert_eq!(found.len(), 3);
        assert_eq!(
            (
                found[0].code.as_str(),
                found[0].class,
                found[0].file.as_deref()
            ),
            ("malware.signature", Class::Block, Some("data.txt"))
        );
        assert_eq!(
            (
                found[1].code.as_str(),
                found[1].class,
                found[1].file.as_deref()
            ),
            ("malware.incomplete", Class::Review, Some("lib/a.js"))
        );
        assert_eq!(
            found[2].file, None,
            "an index outside the list names no plugin file"
        );
    }

    #[test]
    fn encrypted_files_are_reviewed_and_only_limits_are_incomplete() {
        let files = vec![
            ("secret.zip".to_owned(), vec![]),
            ("a.js".to_owned(), vec![]),
        ];
        let output = "/w/files/0: Heuristics.Encrypted.Zip FOUND\n/w/files/1: Js.Trojan.ExceedsDetection-1 FOUND\n";
        let found = parse(output, Path::new("/w/files"), &files);
        assert_eq!(
            (found[0].code.as_str(), found[0].class),
            ("malware.encrypted", Class::Review)
        );
        // A real detection whose name holds the word is still a detection, not an incomplete scan.
        assert_eq!(
            (found[1].code.as_str(), found[1].class),
            ("malware.signature", Class::Block)
        );
    }

    #[tokio::test]
    async fn a_missing_binary_is_an_error_not_a_pass() {
        let work = std::env::temp_dir().join(format!("clam-test-{}", std::process::id()));
        let scanner = ClamScanner {
            binary: "/nonexistent/clamscan".into(),
            database_dir: "/nonexistent".into(),
        };
        let result = scanner.run(&work, &[("a".to_owned(), b"x".to_vec())]).await;
        let _ = tokio::fs::remove_dir_all(&work).await;
        assert!(result.is_err());
    }
}
