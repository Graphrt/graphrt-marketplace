//! How much of a plugin changed against the last published version (design 4.3 rule 6).

use std::collections::BTreeMap;

use super::record::DiffStats;

/// Path (below the plugin directory) -> size and sha256 of the source files of a tarball: everything outside
/// `node_modules` and the lockfiles.
pub type FileTable = BTreeMap<String, (u64, String)>;

pub fn counts_as_source(path: &str) -> bool {
    !path.split('/').any(|segment| segment == "node_modules")
        && !matches!(
            path.rsplit('/').next(),
            Some("package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml")
        )
}

/// Bytes of added or changed files plus bytes of removed files, over the larger of the two trees, and the files
/// that did not exist before.
pub fn compare(base: &FileTable, new: &FileTable) -> DiffStats {
    let mut changed = 0u64;
    let mut new_files = 0usize;
    for (path, (size, hash)) in new {
        match base.get(path) {
            None => {
                changed += size;
                new_files += 1;
            }
            Some((_, base_hash)) if base_hash != hash => changed += size,
            Some(_) => {}
        }
    }
    for (path, (size, _)) in base {
        if !new.contains_key(path) {
            changed += size;
        }
    }
    let base_bytes: u64 = base.values().map(|(size, _)| size).sum();
    let new_bytes: u64 = new.values().map(|(size, _)| size).sum();
    let largest = base_bytes.max(new_bytes).max(1);
    let ratio = (changed as f64 / largest as f64).min(1.0);
    DiffStats {
        changed_bytes: changed,
        base_bytes,
        changed_ratio: ratio,
        new_files,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(files: &[(&str, u64, &str)]) -> FileTable {
        files
            .iter()
            .map(|(path, size, hash)| ((*path).to_owned(), (*size, (*hash).to_owned())))
            .collect()
    }

    #[test]
    fn nothing_changed_is_zero() {
        let base = table(&[("a.mjs", 100, "h1"), ("b.mjs", 50, "h2")]);
        let stats = compare(&base, &base);
        assert_eq!((stats.changed_bytes, stats.new_files), (0, 0));
        assert!(stats.changed_ratio.abs() < f64::EPSILON);
    }

    #[test]
    fn changed_new_and_removed_files_count() {
        let base = table(&[
            ("a.mjs", 100, "h1"),
            ("b.mjs", 100, "h2"),
            ("gone.mjs", 50, "h3"),
        ]);
        let new = table(&[
            ("a.mjs", 100, "h1"),
            ("b.mjs", 100, "changed"),
            ("c.mjs", 50, "h4"),
        ]);
        let stats = compare(&base, &new);
        assert_eq!(stats.changed_bytes, 100 + 50 + 50);
        assert_eq!(stats.new_files, 1);
        assert!((stats.changed_ratio - 200.0 / 250.0).abs() < 1e-9);
    }

    #[test]
    fn dependencies_and_lockfiles_are_not_source() {
        assert!(counts_as_source("index.mjs"));
        assert!(counts_as_source("lib/x.js"));
        assert!(!counts_as_source("node_modules/a/index.js"));
        assert!(!counts_as_source("package-lock.json"));
        assert!(!counts_as_source("sub/yarn.lock"));
    }
}
