//! The decision rules of the design (4.3), as a pure function of the scan record and what the marketplace knows
//! about the publisher. In shadow mode (M5) the result is recorded and `rejected` is acted on; `auto_eligible`
//! only says "this would have been published without a human", nothing is published by it.
//!
//! Order of the design, first match decides the outcome, all matching rules are listed as reasons so the shadow
//! run can be compared with what the human decided:
//!
//! 1. a `block` finding: rejected;
//! 2. the scan failed, is incomplete or a feed is stale: a human (fail closed), never auto, never rejected;
//! 3. first submission of the publisher or plugin, or the publisher is not approved;
//! 4. a capability grew;
//! 5. a `review` finding;
//! 6. a big diff against the last published version;
//! 7. otherwise the scan alone would allow publishing without a human.

use serde::{Deserialize, Serialize};

use super::record::ScanRecord;
use super::rules::{Added, Class, Finding, Verdict};

use super::record::BaselineOutcome;

/// The design's first numbers (4.3 rule 6, 4.2 butir 5), tuned in shadow mode.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub max_changed_ratio: f64,
    pub max_new_files: usize,
    /// A publisher with no human approved version in this many days goes back to review once (4.2 butir 5).
    pub dormant_after_days: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            max_changed_ratio: 0.40,
            max_new_files: 25,
            dormant_after_days: 180,
        }
    }
}

/// What the marketplace knows about who submitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherFacts {
    /// The plugin name and version the publisher announced for this submission, to be found in the tarball.
    pub announced: (String, String),
    /// `approved` once Graphrt merged a first version of this publisher.
    pub publisher_status: Option<String>,
    /// The account that owns the publisher slug is the account that submitted.
    pub same_account: bool,
    /// Published, not yanked versions of this plugin name by this publisher.
    pub published_versions: usize,
    /// Unix seconds of the newest of them (what a human approved last).
    pub last_published_unix: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Turned down by the scanner: the publisher sees the findings.
    Rejected,
    /// A human decides.
    Review,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    /// The rule number of design 4.3.
    pub rule: u8,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub outcome: Outcome,
    /// Shadow mode: the rules would publish this without a human. Nothing acts on it yet.
    pub auto_eligible: bool,
    pub reasons: Vec<Reason>,
}

fn reason(rule: u8, code: &str, detail: impl Into<String>) -> Reason {
    Reason {
        rule,
        code: code.to_owned(),
        detail: detail.into(),
    }
}

/// What the publisher and the reviewer see of a scan, stored in the submission record (the full record stays in
/// `publish/scans/`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub sha256: String,
    /// Where the scan record is, relative to the bucket prefix.
    pub record_key: String,
    pub ruleset: String,
    pub verdict: Verdict,
    pub complete: bool,
    pub scanned_at: String,
    pub findings: Vec<Finding>,
    pub permissions: PermissionsSummary,
    pub decision: Decision,
    /// Made without a scan record (the scan did not finish in time): a record that arrives later replaces it.
    #[serde(default)]
    pub provisional: bool,
    /// Shadow mode: the decision is recorded and a rejection is acted on, nothing is published by it.
    pub shadow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsSummary {
    pub declared: serde_json::Value,
    pub observed: Vec<String>,
    pub domains: Vec<String>,
    pub added: Vec<Added>,
}

const SUMMARY_FINDINGS: usize = 100;

pub fn summarize(
    record: &ScanRecord,
    record_key: &str,
    decision: Decision,
    provisional: bool,
) -> ScanSummary {
    ScanSummary {
        sha256: record.sha256.clone(),
        record_key: record_key.to_owned(),
        ruleset: record.report.ruleset.clone(),
        verdict: record.report.verdict,
        complete: record.is_complete(),
        scanned_at: record.scanned_at.clone(),
        findings: record
            .report
            .findings
            .iter()
            .take(SUMMARY_FINDINGS)
            .cloned()
            .collect(),
        permissions: PermissionsSummary {
            declared: record.report.declared(),
            observed: record.report.observed().into_iter().collect(),
            domains: record.report.domains().into_iter().collect(),
            added: record.report.permissions_added.clone(),
        },
        decision,
        provisional,
        shadow: true,
    }
}

/// The `note` of a submission the scan turned down or sent to review (500 characters at most, plain text).
pub fn note_for(summary: &ScanSummary) -> String {
    let (lead, items): (&str, Vec<String>) = match summary.decision.outcome {
        Outcome::Rejected => (
            "Rejected by the automatic scan: ",
            summary
                .findings
                .iter()
                .filter(|finding| finding.class == Class::Block)
                .map(|finding| match (&finding.file, finding.line) {
                    (Some(file), Some(line)) => format!("{} ({file}:{line})", finding.code),
                    (Some(file), None) => format!("{} ({file})", finding.code),
                    _ => finding.code.clone(),
                })
                .collect(),
        ),
        Outcome::Review => (
            "Waiting for a human review: ",
            summary
                .decision
                .reasons
                .iter()
                .map(|reason| reason.code.clone())
                .collect(),
        ),
    };
    // A rejection that is not a finding of the scan (the tarball is not the announced plugin) names its reasons.
    let items = if items.is_empty() {
        summary
            .decision
            .reasons
            .iter()
            .map(|reason| format!("{} ({})", reason.code, reason.detail))
            .collect()
    } else {
        items
    };
    let mut unique: Vec<String> = Vec::new();
    for item in items {
        if !unique.contains(&item) {
            unique.push(item);
        }
    }
    let mut note = format!("{lead}{}", unique.join(", "));
    if note.chars().count() > 500 {
        note = note.chars().take(497).collect::<String>() + "...";
    }
    note
}

pub fn decide(
    record: &ScanRecord,
    facts: &PublisherFacts,
    thresholds: &Thresholds,
    now_unix: u64,
) -> Decision {
    let mut reasons = Vec::new();
    let blocks: Vec<_> = record.blocks().collect();
    if !blocks.is_empty() {
        for finding in blocks.iter().take(20) {
            reasons.push(reason(1, &finding.code, finding.message.clone()));
        }
        return Decision {
            outcome: Outcome::Rejected,
            auto_eligible: false,
            reasons,
        };
    }

    // 1b. The tarball must be the plugin the publisher announced: names, claims and the baseline all follow the
    // announced name, so bytes of another plugin would pass them.
    let (name, version) = &facts.announced;
    match (&record.report.plugin, &record.report.version) {
        (Some(found), Some(found_version)) if found != name || found_version != version => {
            return Decision {
                outcome: Outcome::Rejected,
                auto_eligible: false,
                reasons: vec![reason(
                    1,
                    "submission.mismatch",
                    format!(
                        "announced {name} {version}, but the tarball holds {found} {found_version}"
                    ),
                )],
            };
        }
        (Some(_), Some(_)) => {}
        _ => reasons.push(reason(
            2,
            "submission.unverified",
            "the plugin name and version in the tarball could not be read",
        )),
    }

    // 2. Fail closed: not knowing is a human's job.
    if let Some(failure) = &record.failure {
        reasons.push(reason(2, "scan.failed", failure.clone()));
    }
    if !record.report.complete {
        reasons.push(reason(
            2,
            "scan.incomplete",
            "the scan could not read or analyse everything",
        ));
    }
    for feed in record.stale_feeds() {
        reasons.push(reason(
            2,
            "scan.feed_stale",
            format!("the {} feed is missing or older than 48 hours", feed.name),
        ));
    }
    if let BaselineOutcome::Unavailable {
        name,
        version,
        reason: why,
    } = &record.baseline
    {
        reasons.push(reason(
            2,
            "scan.baseline_unavailable",
            format!("{name} {version}: {why}"),
        ));
    }

    // 3. Who submitted.
    if facts.publisher_status.as_deref() != Some("approved") {
        reasons.push(reason(
            3,
            "publisher.not_approved",
            "the publisher has no version a human approved yet",
        ));
    }
    if !facts.same_account {
        reasons.push(reason(
            3,
            "publisher.owner_changed",
            "the submitting account does not own the publisher",
        ));
    }
    if facts.published_versions == 0 {
        reasons.push(reason(
            3,
            "plugin.first_submission",
            "no published version of this plugin by this publisher",
        ));
    }
    if let Some(last) = facts.last_published_unix
        && now_unix.saturating_sub(last) > thresholds.dormant_after_days * 86_400
    {
        reasons.push(reason(
            3,
            "publisher.dormant",
            "no version approved by a human in the last 180 days",
        ));
    }

    // 4. Capabilities that grew (the crate already turned them into `perm.increase`, `deps.*` findings).
    for added in &record.report.permissions_added {
        reasons.push(reason(
            4,
            "perm.increase",
            format!("{}: {}", added.group, added.item),
        ));
    }

    // 5. Findings that need a person.
    for finding in record.report.of_class(Class::Review) {
        reasons.push(reason(5, &finding.code, finding.message.clone()));
    }

    // 6. A big change.
    if let Some(diff) = &record.diff {
        if diff.changed_ratio > thresholds.max_changed_ratio {
            reasons.push(reason(
                6,
                "diff.large",
                format!("{:.0}% of the source changed", diff.changed_ratio * 100.0),
            ));
        }
        if diff.new_files > thresholds.max_new_files {
            reasons.push(reason(
                6,
                "diff.new_files",
                format!("{} new files", diff.new_files),
            ));
        }
    }

    let auto_eligible = reasons.is_empty();
    reasons.truncate(60);
    if auto_eligible {
        reasons.push(reason(
            7,
            "scan.clean",
            "nothing needs a human; shadow mode, so a human still reviews it",
        ));
    }
    Decision {
        outcome: Outcome::Review,
        auto_eligible,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::scan::record::{Layers, SCAN_SCHEMA};
    use crate::scan::rules::{Added, Finding, Verdict, scan, testing::plugin_archive};

    pub(crate) fn clean_record() -> ScanRecord {
        let archive = plugin_archive("acme-crm", &[("index.mjs", "export default 1;\n")]);
        let report = scan(&archive, None);
        ScanRecord {
            schema: SCAN_SCHEMA.to_owned(),
            sha256: report.sha256.clone(),
            submission: "s1".to_owned(),
            scanned_at: "2026-12-07T00:00:00Z".to_owned(),
            scanner: "test".to_owned(),
            engine: Some(crate::scan::rules::engine_info()),
            feeds: Vec::new(),
            layers: Layers {
                clamav: true,
                yara: true,
                osv: true,
            },
            failure: None,
            baseline: BaselineOutcome::Compared {
                approved_sha256: None,
                source: None,
                record_key: None,
                name: "acme-crm".into(),
                version: "1.0.0".into(),
            },
            diff: None,
            compare: None,
            report,
        }
    }

    fn known() -> PublisherFacts {
        PublisherFacts {
            announced: ("acme-crm".to_owned(), "1.0.0".to_owned()),
            publisher_status: Some("approved".to_owned()),
            same_account: true,
            published_versions: 3,
            last_published_unix: Some(1_796_000_000),
        }
    }

    const NOW: u64 = 1_796_600_000;

    fn codes(decision: &Decision) -> Vec<&str> {
        decision
            .reasons
            .iter()
            .map(|reason| reason.code.as_str())
            .collect()
    }

    #[test]
    fn a_clean_scan_of_a_known_publisher_would_publish_by_itself() {
        let record = clean_record();
        assert_eq!(
            record.verdict(),
            Verdict::Clean,
            "{:?}",
            record.report.findings
        );
        let decision = decide(&record, &known(), &Thresholds::default(), NOW);
        assert!(decision.auto_eligible);
        assert_eq!(
            decision.outcome,
            Outcome::Review,
            "shadow mode: a human still reviews it"
        );
    }

    #[test]
    fn a_block_finding_rejects_before_anything_else() {
        let mut record = clean_record();
        record
            .report
            .findings
            .push(Finding::new("secret.github", Class::Block, "a token"));
        record.failure = Some("also failed".to_owned());
        let decision = decide(
            &record,
            &PublisherFacts {
                publisher_status: None,
                ..known()
            },
            &Thresholds::default(),
            NOW,
        );
        assert_eq!(decision.outcome, Outcome::Rejected);
        assert!(!decision.auto_eligible);
        assert_eq!(codes(&decision), ["secret.github"]);
    }

    #[test]
    fn failures_stale_feeds_and_missing_baselines_go_to_a_human() {
        let mut record = clean_record();
        record.failure = Some("clamscan exited 2".to_owned());
        record.report.complete = false;
        record.feeds.push(crate::scan::record::FeedState {
            name: "osv".into(),
            version: None,
            fetched_at: None,
            age_seconds: Some(200_000),
            stale: true,
        });
        record.baseline = BaselineOutcome::Unavailable {
            name: "acme-crm".into(),
            version: "1.0.0".into(),
            reason: "not mirrored".into(),
        };
        let decision = decide(&record, &known(), &Thresholds::default(), NOW);
        assert_eq!(decision.outcome, Outcome::Review);
        assert!(!decision.auto_eligible);
        for code in [
            "scan.failed",
            "scan.incomplete",
            "scan.feed_stale",
            "scan.baseline_unavailable",
        ] {
            assert!(
                codes(&decision).contains(&code),
                "{code} in {:?}",
                codes(&decision)
            );
        }
    }

    #[test]
    fn who_submitted_decides_rule_three() {
        let record = clean_record();
        let first = PublisherFacts {
            published_versions: 0,
            ..known()
        };
        assert_eq!(
            codes(&decide(&record, &first, &Thresholds::default(), NOW)),
            ["plugin.first_submission"]
        );
        let pending = PublisherFacts {
            publisher_status: Some("pending".into()),
            ..known()
        };
        assert_eq!(
            codes(&decide(&record, &pending, &Thresholds::default(), NOW)),
            ["publisher.not_approved"]
        );
        let other = PublisherFacts {
            same_account: false,
            ..known()
        };
        assert_eq!(
            codes(&decide(&record, &other, &Thresholds::default(), NOW)),
            ["publisher.owner_changed"]
        );
        let asleep = PublisherFacts {
            last_published_unix: Some(NOW - 181 * 86_400),
            ..known()
        };
        assert_eq!(
            codes(&decide(&record, &asleep, &Thresholds::default(), NOW)),
            ["publisher.dormant"]
        );
        let awake = PublisherFacts {
            last_published_unix: Some(NOW - 179 * 86_400),
            ..known()
        };
        assert!(decide(&record, &awake, &Thresholds::default(), NOW).auto_eligible);
    }

    #[test]
    fn grown_permissions_review_findings_and_big_diffs_are_not_automatic() {
        let mut record = clean_record();
        record.report.permissions_added.push(Added {
            group: "domain".into(),
            item: "evil.example".into(),
        });
        let decision = decide(&record, &known(), &Thresholds::default(), NOW);
        assert_eq!(codes(&decision), ["perm.increase"]);

        let mut record = clean_record();
        record
            .report
            .findings
            .push(Finding::new("code.exec", Class::Review, "spawns"));
        assert_eq!(
            codes(&decide(&record, &known(), &Thresholds::default(), NOW)),
            ["code.exec"]
        );

        let mut record = clean_record();
        record.diff = Some(crate::scan::record::DiffStats {
            changed_bytes: 60,
            base_bytes: 100,
            changed_ratio: 0.6,
            new_files: 30,
        });
        assert_eq!(
            codes(&decide(&record, &known(), &Thresholds::default(), NOW)),
            ["diff.large", "diff.new_files"]
        );
        record.diff = Some(crate::scan::record::DiffStats {
            changed_bytes: 40,
            base_bytes: 100,
            changed_ratio: 0.4,
            new_files: 25,
        });
        assert!(
            decide(&record, &known(), &Thresholds::default(), NOW).auto_eligible,
            "the limits are exclusive"
        );
    }
}
