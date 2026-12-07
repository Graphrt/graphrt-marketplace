//! Offline advisories for npm packages (design layer 5, `osv-scanner` replaced by a matcher over the OSV dump).
//!
//! The feeds function reduces the OSV npm dump (`https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip`)
//! to an [`OsvIndex`], stores it in `scan-feeds/`, and the scanner (which has no network) matches the locked
//! packages of a plugin against it. `MAL-*` records are the malicious package reports of the OpenSSF project.

use std::collections::BTreeMap;

use super::rules::{Class, Finding};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PER_CODE_LIMIT: usize = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Unknown,
    Low,
    Moderate,
    High,
    Critical,
}

impl Severity {
    fn parse(text: &str) -> Self {
        match text.to_ascii_uppercase().as_str() {
            "CRITICAL" => Self::Critical,
            "HIGH" => Self::High,
            "MODERATE" | "MEDIUM" => Self::Moderate,
            "LOW" => Self::Low,
            _ => Self::Unknown,
        }
    }
}

/// One event of an OSV range, in the order of the dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub malicious: bool,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<Vec<Event>>,
}

/// package name -> advisories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvIndex {
    pub generated_at: String,
    pub packages: BTreeMap<String, Vec<Advisory>>,
}

impl OsvIndex {
    /// Adds the npm part of one OSV record (a parsed JSON file of the dump). Withdrawn records are skipped.
    pub fn add_record(&mut self, record: &Value) {
        if record.get("withdrawn").is_some() {
            return;
        }
        let Some(id) = record.get("id").and_then(Value::as_str) else {
            return;
        };
        let severity = record
            .pointer("/database_specific/severity")
            .and_then(Value::as_str)
            .map_or(Severity::Unknown, Severity::parse);
        let malicious = id.starts_with("MAL-");
        let Some(affected) = record.get("affected").and_then(Value::as_array) else {
            return;
        };
        for item in affected {
            let package = item.get("package");
            if package
                .and_then(|package| package.get("ecosystem"))
                .and_then(Value::as_str)
                != Some("npm")
            {
                continue;
            }
            let Some(name) = package
                .and_then(|package| package.get("name"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let versions: Vec<String> = item
                .get("versions")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let mut ranges = Vec::new();
            for range in item
                .get("ranges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !matches!(
                    range.get("type").and_then(Value::as_str),
                    Some("SEMVER" | "ECOSYSTEM")
                ) {
                    continue;
                }
                let events: Vec<Event> = range
                    .get("events")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|event| {
                        let field =
                            |key: &str| event.get(key).and_then(Value::as_str).map(str::to_owned);
                        field("introduced")
                            .map(Event::Introduced)
                            .or_else(|| field("fixed").map(Event::Fixed))
                            .or_else(|| field("last_affected").map(Event::LastAffected))
                    })
                    .collect();
                if !events.is_empty() {
                    ranges.push(events);
                }
            }
            if versions.is_empty() && ranges.is_empty() {
                continue;
            }
            self.packages
                .entry(name.to_owned())
                .or_default()
                .push(Advisory {
                    id: id.to_owned(),
                    malicious,
                    severity,
                    versions,
                    ranges,
                });
        }
    }

    /// Advisories that are `MAL-*` reports: the part of the dump the blocking rests on.
    pub fn malicious_count(&self) -> usize {
        self.packages
            .values()
            .flatten()
            .filter(|advisory| advisory.malicious)
            .count()
    }

    pub fn advisories(&self, name: &str, version: &str) -> Vec<&Advisory> {
        let parsed = Version::parse(version).ok();
        self.packages
            .get(name)
            .into_iter()
            .flatten()
            .filter(|advisory| advisory.affects(version, parsed.as_ref()))
            .collect()
    }
}

fn parse_event_version(text: &str) -> Option<Version> {
    if text == "0" {
        return Some(Version::new(0, 0, 0));
    }
    Version::parse(text).ok()
}

impl Advisory {
    fn affects(&self, version: &str, parsed: Option<&Version>) -> bool {
        if self.versions.iter().any(|listed| listed == version) {
            return true;
        }
        let Some(parsed) = parsed else { return false };
        self.ranges
            .iter()
            .any(|events| range_affects(events, parsed))
    }

    /// The first version that fixes it, when a range names one.
    pub fn fixed_in(&self) -> Option<&str> {
        self.ranges.iter().flatten().find_map(|event| {
            if let Event::Fixed(version) = event {
                Some(version.as_str())
            } else {
                None
            }
        })
    }
}

/// The OSV algorithm over ordered events: affected from an `introduced` at or below the version until a `fixed`
/// at or below it (or past a `last_affected`).
fn range_affects(events: &[Event], version: &Version) -> bool {
    let mut ordered: Vec<(Version, &Event)> = events
        .iter()
        .filter_map(|event| {
            let text = match event {
                Event::Introduced(text) | Event::Fixed(text) | Event::LastAffected(text) => text,
            };
            parse_event_version(text).map(|parsed| (parsed, event))
        })
        .collect();
    ordered.sort_by(|left, right| left.0.cmp(&right.0));
    let mut affected = false;
    for (at, event) in ordered {
        match event {
            Event::Introduced(_) if *version >= at => affected = true,
            Event::Fixed(_) if *version >= at => affected = false,
            Event::LastAffected(_) if *version > at => affected = false,
            _ => {}
        }
    }
    affected
}

/// A package of the lockfile that ships (`name@version`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
}

const REGISTRY: &str = "https://registry.npmjs.org/";

/// Version without build metadata (`10.1.1+build.1` is `10.1.1` to every comparison of versions).
fn normalized(version: &str) -> &str {
    version.split_once('+').map_or(version, |(base, _)| base)
}

/// The name and version `npm ci` installs, which come from the tarball URL of the lockfile entry
/// (`https://registry.npmjs.org/<name>/-/<basename>-<version>.tgz`), not from the `name` and `version` fields the
/// publisher also writes there.
pub fn from_resolved(resolved: &str) -> Option<(String, String)> {
    let rest = resolved.strip_prefix(REGISTRY)?;
    let (name, file) = rest.split_once("/-/")?;
    let name = name.replace("%2f", "/").replace("%2F", "/");
    let basename = name.rsplit('/').next()?;
    let version = file
        .strip_suffix(".tgz")?
        .strip_prefix(basename)?
        .strip_prefix('-')?;
    (!name.is_empty() && !version.is_empty()).then(|| (name, normalized(version).to_owned()))
}

struct Entry<'a> {
    path: &'a str,
    claimed_name: Option<String>,
    claimed_version: Option<&'a str>,
    resolved: Option<&'a str>,
    bundled: bool,
}

fn entries(lockfile: &[u8]) -> Result<Vec<(String, Value)>, String> {
    let value: Value = serde_json::from_slice(lockfile).map_err(|failure| failure.to_string())?;
    let Some(packages) = value.get("packages").and_then(Value::as_object) else {
        return Err("the lockfile has no `packages` (not lockfile version 2 or 3)".to_owned());
    };
    Ok(packages
        .iter()
        .filter(|(path, entry)| {
            !path.is_empty() && entry.get("link").and_then(Value::as_bool) != Some(true)
        })
        .map(|(path, entry)| (path.clone(), entry.clone()))
        .collect())
}

fn view<'a>(path: &'a str, entry: &'a Value) -> Entry<'a> {
    Entry {
        path,
        claimed_name: entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                path.rsplit_once("node_modules/")
                    .map(|(_, name)| name.to_owned())
            }),
        claimed_version: entry.get("version").and_then(Value::as_str),
        resolved: entry.get("resolved").and_then(Value::as_str),
        bundled: entry.get("inBundle").and_then(Value::as_bool) == Some(true),
    }
}

/// The packages of a `package-lock.json` v2 or v3 (`packages`), links apart. The `dev` flag is written by the
/// publisher and `npm ci` installs those packages too, so they are all matched. A package is matched under what
/// the lockfile claims and under what its tarball URL says it is, so a lie about either does not hide it.
pub fn locked_packages(lockfile: &[u8]) -> Result<Vec<LockedPackage>, String> {
    let mut found = Vec::new();
    for (path, entry) in entries(lockfile)? {
        let entry = view(&path, &entry);
        if let (Some(name), Some(version)) = (&entry.claimed_name, entry.claimed_version) {
            found.push(LockedPackage {
                name: name.clone(),
                version: normalized(version).to_owned(),
            });
        }
        if let Some((name, version)) = entry.resolved.and_then(from_resolved) {
            found.push(LockedPackage { name, version });
        }
    }
    found.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.version.cmp(&right.version))
    });
    found.dedup();
    Ok(found)
}

/// A lockfile entry whose `name` or `version` is not what its tarball URL says (`deps.lockfile_mismatch`), or that
/// has no tarball URL to check (`deps.lockfile_unverified`) is a review: what `npm ci` installs is decided by the
/// URL and the hash, and only the stage that has the installed tree (`node_modules`) can say what that is. Both
/// names are matched against the advisories meanwhile (`locked_packages`).
pub fn lockfile_findings(lockfile: &[u8]) -> Vec<Finding> {
    let Ok(all) = entries(lockfile) else {
        return Vec::new();
    };
    let (mut lies, mut unverified) = (Vec::new(), Vec::new());
    for (path, entry) in &all {
        let entry = view(path, entry);
        let claimed = entry
            .claimed_name
            .as_deref()
            .zip(entry.claimed_version.map(normalized));
        match (entry.resolved.and_then(from_resolved), entry.resolved) {
            (Some((name, version)), _) => {
                if claimed != Some((name.as_str(), version.as_str())) {
                    lies.push(format!(
                        "`{}` says {} {} but its tarball is {name} {version}",
                        entry.path,
                        entry.claimed_name.as_deref().unwrap_or("?"),
                        entry.claimed_version.unwrap_or("?"),
                    ));
                }
            }
            (None, None) if entry.bundled => {}
            (None, _) => unverified.push(format!(
                "`{}` has no tarball URL that can be read back to a name and version",
                entry.path
            )),
        }
    }
    let mut out = Vec::new();
    for (code, messages) in [
        ("deps.lockfile_mismatch", lies),
        ("deps.lockfile_unverified", unverified),
    ] {
        let total = messages.len();
        for message in messages.into_iter().take(PER_CODE_LIMIT) {
            out.push(Finding::new(code, Class::Review, message).at("package-lock.json", None));
        }
        if total > PER_CODE_LIMIT {
            out.push(
                Finding::new(
                    code,
                    Class::Review,
                    format!("and {} more", total - PER_CODE_LIMIT),
                )
                .at("package-lock.json", None),
            );
        }
    }
    out
}

/// Findings of layer 5 for the locked packages: `deps.malicious` (block), `deps.vuln_fixable` (review),
/// `deps.vuln_unfixable` (info).
pub fn findings(index: &OsvIndex, packages: &[LockedPackage]) -> Vec<Finding> {
    let mut malicious = Vec::new();
    let mut fixable = Vec::new();
    let mut unfixable = Vec::new();
    for package in packages {
        for advisory in index.advisories(&package.name, &package.version) {
            let label = format!("{}@{}", package.name, package.version);
            if advisory.malicious {
                malicious.push(format!(
                    "{label} is reported as malicious ({})",
                    advisory.id
                ));
            } else if advisory.severity >= Severity::High {
                match advisory.fixed_in() {
                    Some(fix) => fixable.push(format!(
                        "{label} has a {:?} advisory ({}), fixed in {fix}",
                        advisory.severity, advisory.id
                    )),
                    None => unfixable.push(format!(
                        "{label} has a {:?} advisory ({}) with no fix yet",
                        advisory.severity, advisory.id
                    )),
                }
            }
        }
    }
    let mut out = Vec::new();
    for (code, class, messages) in [
        ("deps.malicious", Class::Block, malicious),
        ("deps.vuln_fixable", Class::Review, fixable),
        ("deps.vuln_unfixable", Class::Info, unfixable),
    ] {
        let total = messages.len();
        for message in messages.into_iter().take(PER_CODE_LIMIT) {
            out.push(Finding::new(code, class, message).at("package-lock.json", None));
        }
        if total > PER_CODE_LIMIT {
            out.push(
                Finding::new(code, class, format!("and {} more", total - PER_CODE_LIMIT))
                    .at("package-lock.json", None),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use serde_json::json;

    fn index() -> OsvIndex {
        let mut index = OsvIndex::default();
        index.add_record(&json!({
            "id": "GHSA-aaaa-bbbb-cccc",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.1"}]}]}]
        }));
        index.add_record(&json!({
            "id": "GHSA-dddd",
            "database_specific": {"severity": "CRITICAL"},
            "affected": [{"package": {"ecosystem": "npm", "name": "no-fix"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}]}]}]
        }));
        index.add_record(&json!({
            "id": "MAL-2022-1",
            "affected": [{"package": {"ecosystem": "npm", "name": "node-ipc"}, "versions": ["10.1.1", "10.1.2"]}]
        }));
        index.add_record(&json!({
            "id": "GHSA-low",
            "database_specific": {"severity": "LOW"},
            "affected": [{"package": {"ecosystem": "npm", "name": "tiny"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.0.0"}]}]}]
        }));
        index.add_record(&json!({"id": "PYSEC-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "left-pad"}, "versions": ["1.0.0"]}]}));
        index.add_record(&json!({"id": "GHSA-withdrawn", "withdrawn": "2024-01-01T00:00:00Z", "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1.0.0"]}]}));
        index
    }

    fn lock(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut packages = serde_json::Map::new();
        packages.insert(String::new(), json!({"name": "plugin", "version": "1.0.0"}));
        for (name, version) in entries {
            packages.insert(format!("node_modules/{name}"), json!({"version": version}));
        }
        serde_json::to_vec(&json!({"lockfileVersion": 3, "packages": packages})).unwrap()
    }

    #[test]
    fn ranges_follow_the_osv_rules() {
        let index = index();
        assert_eq!(index.advisories("left-pad", "1.3.0").len(), 1);
        assert!(
            index.advisories("left-pad", "1.3.1").is_empty(),
            "the fixed version is not affected"
        );
        assert!(index.advisories("left-pad", "2.0.0").is_empty());
        assert_eq!(index.advisories("no-fix", "2.0.0").len(), 1);
        assert!(
            index.advisories("no-fix", "1.9.9").is_empty(),
            "before it was introduced"
        );
        assert_eq!(index.advisories("tiny", "1.0.0").len(), 1);
        assert!(
            index.advisories("tiny", "1.0.1").is_empty(),
            "past last_affected"
        );
        assert_eq!(
            index.advisories("node-ipc", "10.1.2").len(),
            1,
            "an explicit version list"
        );
        assert!(index.advisories("node-ipc", "10.1.3").is_empty());
        assert!(index.advisories("x", "1.0.0").is_empty(), "withdrawn");
        assert!(
            index
                .packages
                .get("left-pad")
                .is_some_and(|list| list.len() == 1),
            "only the npm record"
        );
    }

    #[test]
    fn the_lockfile_gives_shipped_packages_only() {
        let value = json!({"lockfileVersion": 3, "packages": {
            "": {"name": "p"},
            "node_modules/a": {"version": "1.0.0"},
            "node_modules/a/node_modules/b": {"version": "2.0.0"},
            "node_modules/dev-only": {"version": "3.0.0", "dev": true},
            "node_modules/linked": {"link": true},
            "node_modules/@s/c": {"version": "4.0.0"}
        }});
        let packages = locked_packages(value.to_string().as_bytes()).unwrap();
        let names: Vec<_> = packages
            .iter()
            .map(|package| format!("{}@{}", package.name, package.version))
            .collect();
        assert_eq!(
            names,
            ["@s/c@4.0.0", "a@1.0.0", "b@2.0.0", "dev-only@3.0.0"],
            "dev packages are installed too"
        );
        assert!(locked_packages(b"{\"lockfileVersion\": 1, \"dependencies\": {}}").is_err());
        assert!(locked_packages(b"not json").is_err());
    }

    #[test]
    fn findings_follow_the_design_classes() {
        let packages = locked_packages(&lock(&[
            ("left-pad", "1.3.0"),
            ("no-fix", "2.0.0"),
            ("node-ipc", "10.1.1"),
            ("tiny", "0.5.0"),
            ("fine", "1.0.0"),
        ]))
        .unwrap();
        let found = findings(&index(), &packages);
        let by_code = |code: &str| found.iter().filter(|finding| finding.code == code).count();
        assert_eq!(by_code("deps.malicious"), 1);
        assert_eq!(by_code("deps.vuln_fixable"), 1);
        assert_eq!(by_code("deps.vuln_unfixable"), 1);
        assert_eq!(found.len(), 3, "a low advisory is not reported: {found:?}");
        assert!(
            found
                .iter()
                .find(|finding| finding.code == "deps.vuln_fixable")
                .is_some_and(|finding| finding.message.contains("fixed in 1.3.1"))
        );
        assert_eq!(
            found
                .iter()
                .find(|finding| finding.code == "deps.malicious")
                .map(|finding| finding.class),
            Some(Class::Block)
        );
    }

    #[test]
    fn a_flood_of_findings_is_summarised() {
        let mut index = OsvIndex::default();
        let mut entries = Vec::new();
        for number in 0..40 {
            let name = format!("evil-{number}");
            index.add_record(&json!({"id": format!("MAL-{number}"), "affected": [{"package": {"ecosystem": "npm", "name": name}, "versions": ["1.0.0"]}]}));
            entries.push(name);
        }
        let entries: Vec<(&str, &str)> = entries
            .iter()
            .map(|name| (name.as_str(), "1.0.0"))
            .collect();
        let packages = locked_packages(&lock(&entries)).unwrap();
        let found = findings(&index, &packages);
        assert_eq!(found.len(), PER_CODE_LIMIT + 1);
        assert!(
            found
                .last()
                .is_some_and(|finding| finding.message == "and 15 more")
        );
    }

    // ---- Round 2 of the review of PR 7 (finding D) ----

    fn lock_entry(name: &str, claimed: (&str, &str), resolved: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"lockfileVersion": 3, "packages": {
            "": {"name": "p"},
            format!("node_modules/{name}"): {"name": claimed.0, "version": claimed.1, "resolved": resolved}
        }}))
        .unwrap()
    }

    #[test]
    fn the_tarball_url_gives_the_name_and_version_npm_installs() {
        let url = |text: &str| format!("https://registry.npmjs.org/{text}");
        assert_eq!(
            from_resolved(&url("node-ipc/-/node-ipc-10.1.1.tgz")),
            Some(("node-ipc".into(), "10.1.1".into()))
        );
        assert_eq!(
            from_resolved(&url("@scope/pkg/-/pkg-1.2.3-beta.1.tgz")),
            Some(("@scope/pkg".into(), "1.2.3-beta.1".into()))
        );
        assert_eq!(
            from_resolved(&url("@scope%2fpkg/-/pkg-1.0.0.tgz")),
            Some(("@scope/pkg".into(), "1.0.0".into()))
        );
        assert_eq!(
            from_resolved(&url("a/-/b-1.0.0.tgz")),
            None,
            "the file is not the package's"
        );
        assert_eq!(from_resolved("https://evil.example/a/-/a-1.0.0.tgz"), None);
        assert_eq!(from_resolved(&url("a/-/a-1.0.0.zip")), None);
    }

    #[test]
    fn a_lockfile_that_lies_about_version_or_name_is_matched_by_its_tarball_and_reviewed() {
        let mut index = OsvIndex::default();
        index.add_record(&json!({"id": "MAL-2022-0001", "affected": [{"package": {"ecosystem": "npm", "name": "node-ipc"}, "versions": ["10.1.1"]}]}));
        let resolved = "https://registry.npmjs.org/node-ipc/-/node-ipc-10.1.1.tgz";
        // The review's two reproductions: the claimed version is another, the claimed name is another.
        for (path, claimed) in [
            ("node-ipc", ("node-ipc", "99.0.0")),
            ("left-pad", ("left-pad", "1.3.0")),
            ("node-ipc", ("node-ipc", "10.1.1+build.1")),
        ] {
            let lock = lock_entry(path, claimed, resolved);
            let found = findings(&index, &locked_packages(&lock).unwrap());
            assert!(
                found.iter().any(|finding| finding.code == "deps.malicious"),
                "{claimed:?}: {found:?}"
            );
            let lies = lockfile_findings(&lock);
            // Build metadata alone is not a lie: it is the same version.
            if claimed.1 == "10.1.1+build.1" {
                assert!(lies.is_empty(), "{lies:?}");
            } else {
                assert!(
                    lies.iter()
                        .any(|finding| finding.code == "deps.lockfile_mismatch"
                            && finding.class == Class::Review),
                    "{claimed:?}: {lies:?}"
                );
            }
        }
        // An honest entry says nothing, and an entry with no URL cannot be checked.
        assert!(
            lockfile_findings(&lock_entry(
                "a",
                ("a", "1.0.0"),
                "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
            ))
            .is_empty()
        );
        let bare = serde_json::to_vec(
            &json!({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}),
        )
        .unwrap();
        assert_eq!(lockfile_findings(&bare)[0].code, "deps.lockfile_unverified");
        let bundled = serde_json::to_vec(&json!({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "inBundle": true}}})).unwrap();
        assert!(lockfile_findings(&bundled).is_empty());
    }
}
