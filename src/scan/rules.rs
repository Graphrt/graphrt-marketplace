//! The one module that touches `graphrt-plugin-scan` (Graphrt/graphrt#302), the rule engine for what the archive
//! alone shows. Everything else works with the types defined here, so a change of that crate (its API, the codes
//! or number of its findings) stays in this file and the stored records keep their layout.
//!
//! Outside this module only the classes are relied upon: `block` rejects, `review` goes to a human, `info` is
//! noted; and the verdicts `reject`, `review` and `clean`. A few codes of the crate are named here and nowhere else.

use std::collections::BTreeSet;

use graphrt_plugin_scan as engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a finding does to the outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Info,
    Review,
    Block,
}

/// One thing a rule found. `code` is stable and documented for publishers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub class: Class,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub message: String,
}

impl Finding {
    pub fn new(code: &str, class: Class, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            class,
            file: None,
            line: None,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn at(mut self, file: &str, line: Option<u32>) -> Self {
        self.file = Some(file.to_owned());
        self.line = line;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Reject,
    Review,
    Clean,
}

/// One capability the new version has and the baseline did not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Added {
    pub group: String,
    pub item: String,
}

/// The result of the rules over one archive, in this service's own shape.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    /// The layout of the crate's report this one was made from (`REPORT_SCHEMA`).
    #[serde(default = "default_schema")]
    pub schema: u32,
    /// The rule profile (`publish`, `first-party`, `built-tree`).
    #[serde(default = "default_profile")]
    pub profile: String,
    pub ruleset: String,
    pub sha256: String,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    pub verdict: Verdict,
    /// Everything was read and understood. A scan that is not complete is never `clean`.
    pub complete: bool,
    pub findings: Vec<Finding>,
    /// What the plugin can do (the crate's capability model as JSON; handed back to it as a baseline).
    #[serde(default)]
    pub capabilities: Value,
    pub baseline_compared: bool,
    #[serde(default)]
    pub permissions_added: Vec<Added>,
    #[serde(default)]
    pub stats: Value,
    /// One entry per file of the archive: `path`, `sha256`, `bytes`, `class`, the indices into `findings` of the
    /// findings about it and, for the manifest and the JSON files the rules read field by field, the digest of each
    /// field. The engine's `FileReport`s as JSON, which this service does not interpret except for the indices.
    #[serde(default)]
    pub files: Vec<Value>,
}

fn default_schema() -> u32 {
    engine::REPORT_SCHEMA
}

fn default_profile() -> String {
    "publish".to_owned()
}

impl ScanReport {
    /// Points the files at their findings again. The service adds findings (ClamAV, YARA, advisories) after the
    /// engine and sorts them all, so the indices the engine wrote no longer point at the right ones; the engine's
    /// comparison refuses a report whose files and findings disagree.
    pub fn reindex_files(&mut self) {
        let mut by_file: std::collections::BTreeMap<&str, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (index, finding) in self.findings.iter().enumerate() {
            if let Some(path) = finding.file.as_deref() {
                by_file.entry(path).or_default().push(index);
            }
        }
        for file in &mut self.files {
            let indices = file
                .get("path")
                .and_then(Value::as_str)
                .and_then(|path| by_file.get(path))
                .cloned()
                .unwrap_or_default();
            if let Some(object) = file.as_object_mut() {
                object.insert("findings".to_owned(), serde_json::json!(indices));
            }
        }
    }

    /// The sha256 of one file, from the file records.
    pub fn file_sha256(&self, path: &str) -> Option<String> {
        self.files
            .iter()
            .find(|file| file.get("path").and_then(Value::as_str) == Some(path))
            .and_then(|file| file.get("sha256"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    pub fn of_class(&self, class: Class) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(move |finding| finding.class == class)
    }

    /// The archive could not be read as a plugin tarball (so no layer should unpack it).
    pub fn archive_unreadable(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.class == Class::Block && finding.code.starts_with("archive."))
    }

    /// A report for bytes nobody could scan.
    pub fn empty(sha256: &str) -> Self {
        Self {
            schema: engine::REPORT_SCHEMA,
            profile: default_profile(),
            files: Vec::new(),
            ruleset: engine::RULESET.to_owned(),
            sha256: sha256.to_owned(),
            plugin: None,
            version: None,
            verdict: Verdict::Review,
            complete: false,
            findings: Vec::new(),
            capabilities: Value::Null,
            baseline_compared: false,
            permissions_added: Vec::new(),
            stats: Value::Null,
        }
    }

    /// The observed capabilities, for the summary the publisher sees.
    pub fn observed(&self) -> BTreeSet<String> {
        string_set(self.capabilities.get("observed"))
    }

    pub fn domains(&self) -> BTreeSet<String> {
        string_set(self.capabilities.get("domains"))
    }

    /// The declared `permissions` of the manifest.
    pub fn declared(&self) -> Value {
        self.capabilities
            .get("manifest")
            .cloned()
            .unwrap_or(Value::Null)
    }
}

fn string_set(value: Option<&Value>) -> BTreeSet<String> {
    value
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn convert_class(class: engine::Class) -> Class {
    match class {
        engine::Class::Info => Class::Info,
        engine::Class::Review => Class::Review,
        engine::Class::Block => Class::Block,
    }
}

fn convert(report: engine::Report) -> ScanReport {
    ScanReport {
        schema: report.schema,
        profile: report.profile.as_str().to_owned(),
        files: report
            .files
            .iter()
            .filter_map(|file| serde_json::to_value(file).ok())
            .collect(),
        ruleset: report.ruleset,
        sha256: report.sha256,
        plugin: report.plugin,
        version: report.version,
        verdict: match report.verdict {
            engine::Verdict::Reject => Verdict::Reject,
            engine::Verdict::Review => Verdict::Review,
            engine::Verdict::Clean => Verdict::Clean,
        },
        complete: report.complete,
        findings: report
            .findings
            .into_iter()
            .map(|finding| Finding {
                code: finding.code,
                class: convert_class(finding.class),
                file: finding.file,
                line: finding.line,
                message: finding.message,
            })
            .collect(),
        capabilities: serde_json::to_value(&report.capabilities).unwrap_or(Value::Null),
        baseline_compared: report.baseline_compared,
        permissions_added: report
            .permissions_added
            .into_iter()
            .map(|added| Added {
                group: added.group,
                item: added.item,
            })
            .collect(),
        stats: serde_json::to_value(&report.stats).unwrap_or(Value::Null),
    }
}

/// The rules over a submitted tarball (the `publish` profile), compared with the capabilities of the last
/// published version when there is one. Never panics and never fails: an archive that cannot be read is a report
/// with a `block` finding.
pub fn scan(archive: &[u8], baseline: Option<&Value>) -> ScanReport {
    let baseline = baseline
        .and_then(|value| serde_json::from_value::<engine::Capabilities>(value.clone()).ok());
    let options = engine::Options {
        profile: engine::Profile::Publish,
        baseline,
        ..engine::Options::default()
    };
    convert(engine::scan(archive, &options))
}

/// The capabilities of a published tarball, to use as the baseline of a new version. `Err` when it cannot be
/// read as a plugin tarball.
pub fn capabilities_of(archive: &[u8]) -> Result<Value, String> {
    let report = scan(archive, None);
    if report.archive_unreadable() {
        return Err("the published tarball cannot be read".to_owned());
    }
    Ok(report.capabilities)
}

/// What the new version changed against the last published one (`Comparison` schema 1 of the engine, as JSON,
/// unchanged), from the report of the published tarball and the report of the new one. `approved_sha256` is the
/// sha256 of the published tarball the approved report is about. `Err` when a report cannot be given to the engine
/// (then there is no comparison: it is all or nothing).
pub fn compare(
    approved: &ScanReport,
    approved_sha256: &str,
    new: &ScanReport,
) -> Result<Value, String> {
    let engine_report = |report: &ScanReport| -> Result<engine::Report, String> {
        serde_json::from_value(serde_json::to_value(report).map_err(|failure| failure.to_string())?)
            .map_err(|failure| format!("a report is not one the engine reads: {failure}"))
    };
    let comparison = engine::compare(
        &engine_report(approved)?,
        approved_sha256,
        &engine_report(new)?,
    );
    serde_json::to_value(comparison).map_err(|failure| failure.to_string())
}

/// Whether the engine will take this report as the report of an approved version (its layout and rules are known and
/// not too old, it read everything, it is not a rejection and it has its files). A record the scanner wrote before
/// the engine kept files, or from a scan that did not finish, is not: the upload it is about is scanned again.
pub fn approved_usable(report: &ScanReport) -> bool {
    let number = report
        .ruleset
        .strip_prefix("plugin-scan/")
        .and_then(|text| text.parse::<u32>().ok());
    let current = engine::RULESET
        .strip_prefix("plugin-scan/")
        .and_then(|text| text.parse::<u32>().ok());
    (engine::MIN_APPROVED_SCHEMA..=engine::REPORT_SCHEMA).contains(&report.schema)
        && matches!((number, current), (Some(number), Some(current))
            if (engine::MIN_APPROVED_RULESET..=current).contains(&number))
        && report.complete
        && report.verdict != Verdict::Reject
        && !report.files.is_empty()
}

/// The version of the rule set, written in every record.
pub fn ruleset() -> &'static str {
    engine::RULESET
}

/// The git revision of `graphrt-plugin-scan` this build pins (`Cargo.toml`; a test keeps the two equal).
pub const ENGINE_REV: &str = "65988d84f58a155ba2f8ffb352c4bb1d1cf96107";
/// The version of that crate (`Cargo.lock`; a test keeps the two equal). It does **not** change with every engine
/// change (the number fix of Graphrt/graphrt PR 309 did not move it, nor `RULESET`), which is why the revision is
/// recorded too.
pub const ENGINE_VERSION: &str = "0.12.1";

/// What the record says about the engine that made it: the crate, its version and revision, the ruleset of the report
/// and the schemas it writes. The reader applies its minimum to these and to `scanner` (the marketplace's own version,
/// which moves with every engine pin); the record does not decide whether it is new enough.
pub fn engine_info() -> crate::scan::record::EngineInfo {
    crate::scan::record::EngineInfo {
        name: "graphrt-plugin-scan".to_owned(),
        version: ENGINE_VERSION.to_owned(),
        rev: ENGINE_REV.to_owned(),
        ruleset: engine::RULESET.to_owned(),
        report_schema: engine::REPORT_SCHEMA,
        comparison_schema: engine::COMPARISON_SCHEMA,
    }
}

/// Archives for tests, built in memory by the crate's test kit.
#[cfg(test)]
pub mod testing {
    pub use graphrt_plugin_scan::testkit::{Content, Entry, Kind, tar_gz};

    /// A plugin tarball: the base manifest of the crate, its entrypoint `plugin.mjs` unless `files` has one, and
    /// `files`.
    pub fn plugin_archive(name: &str, files: &[(&str, &str)]) -> Vec<u8> {
        plugin_with_manifest(
            name,
            graphrt_plugin_scan::testkit::base_manifest(name),
            files,
        )
    }

    pub fn plugin_with_manifest(
        name: &str,
        manifest: serde_json::Value,
        files: &[(&str, &str)],
    ) -> Vec<u8> {
        let text = format!("{manifest}\n");
        let mut all: Vec<(&str, &str)> = vec![("graphrt-plugin.json", &text)];
        if !files.iter().any(|(path, _)| *path == "plugin.mjs") {
            all.push((
                "plugin.mjs",
                graphrt_plugin_scan::testkit::BASE_PLUGIN_SOURCE,
            ));
        }
        all.extend_from_slice(files);
        graphrt_plugin_scan::testkit::plugin_archive(name, &all)
    }

    pub fn manifest(name: &str) -> serde_json::Value {
        graphrt_plugin_scan::testkit::base_manifest(name)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn the_recorded_engine_is_the_one_that_is_pinned() {
        let manifest = include_str!("../../Cargo.toml");
        let pin = manifest
            .lines()
            .find(|line| line.starts_with("graphrt-plugin-scan = {") && !line.contains("testkit"))
            .expect("the pin of the crate");
        assert!(pin.contains(&format!("rev = \"{ENGINE_REV}\"")), "{pin}");
        let lock = include_str!("../../Cargo.lock");
        let at = lock
            .find("name = \"graphrt-plugin-scan\"")
            .expect("the crate in the lock");
        let block: Vec<&str> = lock[at..].lines().take(4).collect();
        assert_eq!(block[1], format!("version = \"{ENGINE_VERSION}\""));
        assert!(block[2].contains(ENGINE_REV), "{block:?}");
        assert_eq!(engine_info().ruleset, ruleset());
    }

    #[test]
    fn garbage_is_a_rejection_not_a_failure() {
        let report = scan(b"not an archive", None);
        assert_eq!(report.verdict, Verdict::Reject);
        assert!(report.archive_unreadable());
        assert!(!report.complete);
    }

    #[test]
    fn a_plain_plugin_is_clean_and_its_capabilities_are_a_baseline() {
        let archive = testing::plugin_archive("acme-crm", &[("index.mjs", "export default 1;\n")]);
        let report = scan(&archive, None);
        assert_eq!(report.verdict, Verdict::Clean, "{:?}", report.findings);
        assert_eq!(report.plugin.as_deref(), Some("acme-crm"));
        let base = capabilities_of(&archive).unwrap();
        let again = scan(&archive, Some(&base));
        assert!(again.baseline_compared);
        assert!(again.permissions_added.is_empty());
        assert!(capabilities_of(b"junk").is_err());
    }

    #[test]
    fn a_new_capability_against_the_baseline_is_added() {
        let base = capabilities_of(&testing::plugin_archive(
            "acme-crm",
            &[("index.mjs", "export default 1;\n")],
        ))
        .unwrap();
        let spawning = testing::plugin_archive(
            "acme-crm",
            &[(
                "plugin.mjs",
                "import { spawn } from 'node:child_process';\nexport default () => spawn('ffmpeg', ['-version']);\n",
            )],
        );
        let report = scan(&spawning, Some(&base));
        assert!(report.baseline_compared);
        assert!(
            !report.permissions_added.is_empty(),
            "{:?}",
            report.findings
        );
        assert_ne!(report.verdict, Verdict::Clean);
    }

    #[test]
    fn a_new_program_the_code_starts_is_growth_against_the_baseline() {
        let plain = testing::plugin_archive("acme-crm", &[]);
        let base = capabilities_of(&plain).unwrap();
        let version = |programs: &[&str]| {
            let calls: String = programs
                .iter()
                .map(|program| format!("spawn('{program}', ['-version']);\n"))
                .collect();
            testing::plugin_archive(
                "acme-crm",
                &[(
                    "plugin.mjs",
                    &format!(
                        "import {{ spawn }} from 'node:child_process';\nexport function run() {{\n{calls}}}\n"
                    ),
                )],
            )
        };
        // The programs it starts are part of what the plugin can do: the baseline that started one is not grown by
        // the same one, and is by another.
        let with_ffmpeg = capabilities_of(&version(&["ffmpeg"])).unwrap();
        let same = scan(&version(&["ffmpeg"]), Some(&with_ffmpeg));
        assert!(
            same.baseline_compared && same.permissions_added.is_empty(),
            "{:?}",
            same.permissions_added
        );
        let more = scan(&version(&["ffmpeg", "curl"]), Some(&with_ffmpeg));
        assert!(!more.permissions_added.is_empty(), "{:?}", more.findings);
        assert_ne!(more.verdict, Verdict::Clean);
        // And anything against a baseline that started nothing.
        assert!(
            !scan(&version(&["ffmpeg"]), Some(&base))
                .permissions_added
                .is_empty()
        );
    }

    #[test]
    fn a_source_file_over_the_size_the_rules_read_is_not_clean() {
        // The rules read files up to a bound (256 KiB in the pinned crate); a bigger one is reported, not skipped.
        let big = format!("export const data = '{}';\n", "a".repeat(400 * 1024));
        let report = scan(
            &testing::plugin_archive("acme-crm", &[("plugin.mjs", &big)]),
            None,
        );
        assert_ne!(report.verdict, Verdict::Clean, "{:?}", report.findings);
        assert!(
            !report.complete
                || report
                    .findings
                    .iter()
                    .any(|finding| finding.class != Class::Info)
        );
    }
}
