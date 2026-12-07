//! Streaming read of a plugin tarball for the layers that need file contents (YARA, ClamAV, lockfile, diff).
//!
//! `graphrt-plugin-scan` has already judged the archive (zip slip, links, bombs): this reader runs only when it
//! found no archive problem, still holds its own bounds, and never writes a path from the archive anywhere. A file
//! is handed to the callback as bytes with its path relative to the plugin directory.

use std::io::Read;

use flate2::read::GzDecoder;

#[derive(Debug, Clone, Copy)]
pub struct ReadLimits {
    pub max_entries: usize,
    pub max_unpacked: u64,
    pub max_file: u64,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_unpacked: 256 * 1024 * 1024,
            max_file: 32 * 1024 * 1024,
        }
    }
}

/// Calls `visit(path, bytes)` for each regular file. Files over `max_file` are skipped and counted; the return
/// value is how many files were skipped (the caller marks the scan incomplete when it is not zero).
pub fn for_each_file<F>(archive: &[u8], limits: ReadLimits, mut visit: F) -> Result<usize, String>
where
    F: FnMut(&str, Vec<u8>),
{
    let mut tar =
        tar::Archive::new(GzDecoder::new(archive).take(limits.max_unpacked.saturating_add(1)));
    let entries = tar
        .entries()
        .map_err(|failure| format!("the archive cannot be read: {failure}"))?;
    let (mut count, mut total, mut skipped) = (0usize, 0u64, 0usize);
    for entry in entries {
        let mut entry =
            entry.map_err(|failure| format!("the archive cannot be read: {failure}"))?;
        count += 1;
        if count > limits.max_entries {
            return Err("the archive has more entries than the reader allows".to_owned());
        }
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()
            .map_err(|failure| failure.to_string())?
            .to_string_lossy()
            .into_owned();
        let Some((_, relative)) = path.split_once('/') else {
            continue;
        };
        if relative.is_empty() {
            continue;
        }
        let size = entry.header().size().unwrap_or(u64::MAX);
        if size > limits.max_file {
            skipped += 1;
            continue;
        }
        total = total.saturating_add(size);
        if total > limits.max_unpacked {
            return Err("the archive is bigger unpacked than the reader allows".to_owned());
        }
        let mut data = Vec::with_capacity(usize::try_from(size).unwrap_or(0).min(1 << 20));
        entry
            .by_ref()
            .take(limits.max_file)
            .read_to_end(&mut data)
            .map_err(|failure| failure.to_string())?;
        visit(relative, data);
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::scan::rules::testing::plugin_archive;

    #[test]
    fn files_come_with_paths_below_the_plugin_directory() {
        let archive = plugin_archive(
            "acme",
            &[
                ("index.mjs", "export default 1;"),
                ("lib/a.mjs", "export const a = 1;"),
            ],
        );
        let mut seen = Vec::new();
        let skipped = for_each_file(&archive, ReadLimits::default(), |path, data| {
            seen.push((path.to_owned(), data.len()))
        })
        .unwrap();
        assert_eq!(skipped, 0);
        let paths: Vec<&str> = seen.iter().map(|(path, _)| path.as_str()).collect();
        assert!(
            paths.contains(&"index.mjs")
                && paths.contains(&"lib/a.mjs")
                && paths.contains(&"graphrt-plugin.json"),
            "{paths:?}"
        );
    }

    #[test]
    fn bounds_are_held() {
        let archive = plugin_archive(
            "acme",
            &[("big.mjs", &"x".repeat(5000)), ("small.mjs", "1")],
        );
        let limits = ReadLimits {
            max_file: 1000,
            ..ReadLimits::default()
        };
        let mut names = Vec::new();
        assert_eq!(
            for_each_file(&archive, limits, |path, _| names.push(path.to_owned())).unwrap(),
            1
        );
        assert!(!names.contains(&"big.mjs".to_owned()));
        let limits = ReadLimits {
            max_unpacked: 100,
            ..ReadLimits::default()
        };
        assert!(for_each_file(&archive, limits, |_, _| {}).is_err());
        let limits = ReadLimits {
            max_entries: 1,
            ..ReadLimits::default()
        };
        assert!(for_each_file(&archive, limits, |_, _| {}).is_err());
        assert!(for_each_file(b"not an archive", ReadLimits::default(), |_, _| {}).is_err());
    }
}
