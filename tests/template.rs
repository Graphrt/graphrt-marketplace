//! What template.yaml must keep saying about the scan pipeline (graphrt-landing-page PR 63 defines the roles and
//! the network; this stack names them and carries the bucket policy). Text checks: a change that loosens one of
//! these fails here before it reaches CloudFormation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

const TEMPLATE: &str = include_str!("../template.yaml");

/// The text of one top level resource of the template (from its name to the next resource).
fn resource(name: &str) -> &'static str {
    let start = TEMPLATE
        .find(&format!("\n  {name}:\n"))
        .unwrap_or_else(|| panic!("no resource {name}"));
    let rest = &TEMPLATE[start + 1..];
    let end = rest[name.len() + 4..]
        .find("\n  ")
        .and_then(|_| {
            rest[name.len() + 4..]
                .lines()
                .scan(name.len() + 4, |offset, line| {
                    let here = *offset;
                    *offset += line.len() + 1;
                    Some((here, line))
                })
                .skip(1)
                .find(|(_, line)| {
                    line.starts_with("  ")
                        && !line.starts_with("   ")
                        && line.trim_end().ends_with(':')
                })
                .map(|(at, _)| at)
        })
        .unwrap_or(rest.len() - name.len() - 4);
    &rest[..name.len() + 4 + end]
}

#[test]
fn reconcile_and_the_sweep_run_as_the_reconcile_role_not_the_api_role() {
    let parameter = resource("ReconcileRoleName");
    assert!(
        parameter.contains("Default: graphrt-marketplace-reconcile"),
        "{parameter}"
    );
    let function = resource("ReconcileFunction");
    assert!(function.contains("role/${ReconcileRoleName}"));
    assert!(!function.contains("graphrt-marketplace-api"));
    assert!(function.contains("Schedule: rate(10 minutes)"), "the sweep");
    assert!(function.contains("Type: S3"), "the scan pointer event");
}

#[test]
fn each_function_has_its_own_role() {
    assert!(resource("ApiFunction").contains("role/graphrt-marketplace-api"));
    assert!(resource("ScannerFunction").contains("role/graphrt-marketplace-scanner"));
    assert!(resource("FeedsFunction").contains("role/graphrt-marketplace-feeds"));
}

#[test]
fn the_bucket_policy_lets_only_the_scanner_write_scan_records_and_only_once() {
    let policy = resource("DataBucketPolicy");
    assert!(policy.contains("Sid: ScanRecordsOnlyScanner"));
    assert!(policy.contains(
        "aws:PrincipalArn: !Sub arn:aws:iam::${AWS::AccountId}:role/graphrt-marketplace-scanner"
    ));
    assert!(policy.contains("ArnNotEquals"));
    assert!(policy.contains("Sid: ScanRecordsWriteOnce"));
    assert!(policy.contains("'Null': { 's3:if-none-match': 'true' }"));
    assert_eq!(
        policy.matches("Effect: Deny").count(),
        3,
        "the two above and HTTPS only"
    );
    assert_eq!(
        policy
            .matches("Resource: !Sub ${DataBucket.Arn}/v1/publish/scans/*")
            .count(),
        2
    );
    assert_eq!(policy.matches("Action: s3:PutObject").count(), 2);
}

#[test]
fn the_scanner_sits_in_the_vpc_without_internet_from_the_roles_stack() {
    let scanner = resource("ScannerFunction");
    assert!(scanner.contains("!ImportValue graphrt-marketplace-scanner-subnet-ids"));
    assert!(scanner.contains("!ImportValue graphrt-marketplace-scanner-security-group-id"));
    assert!(scanner.contains("PackageType: Image"));
    assert!(
        !scanner.contains("Secret") && !scanner.contains("TOKEN"),
        "no secrets in its environment"
    );
    // The feeds function is the one without a VPC.
    assert!(!resource("FeedsFunction").contains("VpcConfig"));
}

#[test]
fn nothing_but_the_api_may_queue_and_the_alarms_exist() {
    for name in [
        "ScanDeadLetterAlarm",
        "FeedsNotRunningAlarm",
        "FeedsFailedAlarm",
        "ScannerFailedAlarm",
        "ReconcileFailedAlarm",
        "SweepNotRunningAlarm",
        "AuditFailedAlarm",
    ] {
        assert!(
            resource(name)
                .contains("AlarmActions: [!ImportValue graphrt-marketplace-alarm-topic-arn]"),
            "{name} notifies the alarm topic"
        );
    }
    assert!(resource("AuditFailedApiFilter").contains("audit write failed"));
}

#[test]
fn every_alarm_of_the_template_has_an_action() {
    // Not a list of names: every `AWS::CloudWatch::Alarm` there is or will be. An alarm nobody hears is not one.
    let alarms: Vec<&str> = TEMPLATE
        .lines()
        .enumerate()
        .filter(|(_, line)| line.trim() == "Type: AWS::CloudWatch::Alarm")
        .map(|(at, _)| {
            TEMPLATE
                .lines()
                .take(at)
                .last()
                .unwrap_or_default()
                .trim()
                .trim_end_matches(':')
        })
        .collect();
    assert!(alarms.len() >= 7, "{alarms:?}");
    for name in alarms {
        let alarm = resource(name);
        assert!(
            alarm.contains("AlarmActions: [!ImportValue graphrt-marketplace-alarm-topic-arn]"),
            "{name} has no action"
        );
        assert!(
            alarm.contains("TreatMissingData:"),
            "{name} says what no data means"
        );
    }
}

#[test]
fn the_alarms_that_must_always_have_data_treat_no_data_as_a_failure() {
    for name in ["FeedsNotRunningAlarm", "SweepNotRunningAlarm"] {
        assert!(
            resource(name).contains("TreatMissingData: breaching"),
            "{name}"
        );
    }
}

#[test]
fn every_function_has_its_log_group_in_the_template_with_a_name_its_role_allows() {
    // The roles may write `/aws/lambda/graphrt-marketplace-<role>*` and have no `logs:CreateLogGroup`: a function
    // whose group is not created by this template logs nowhere, silently.
    for (function, group, name) in [
        (
            "ApiFunction",
            "ApiLogGroup",
            "/aws/lambda/graphrt-marketplace-api",
        ),
        (
            "ScannerFunction",
            "ScannerLogGroup",
            "/aws/lambda/graphrt-marketplace-scanner",
        ),
        (
            "FeedsFunction",
            "FeedsLogGroup",
            "/aws/lambda/graphrt-marketplace-feeds",
        ),
        (
            "ReconcileFunction",
            "ReconcileLogGroup",
            "/aws/lambda/graphrt-marketplace-reconcile",
        ),
    ] {
        let group_text = resource(group);
        assert!(group_text.contains("Type: AWS::Logs::LogGroup"), "{group}");
        assert!(
            group_text.contains(&format!("LogGroupName: {name}\n")),
            "{group} is named {name}"
        );
        assert!(
            group_text.contains("RetentionInDays: 14"),
            "{group} has a retention"
        );
        let function_text = resource(function);
        assert!(
            function_text.contains(&format!("DependsOn: {group}")),
            "{function} waits for its log group"
        );
        assert!(
            function_text.contains(&format!(
                "FunctionName: graphrt-marketplace-{}",
                name.rsplit('-').next().unwrap()
            )),
            "{function}"
        );
    }
}

#[test]
fn the_scanner_timeout_covers_the_plugin_rules_budget_and_the_queue_outwaits_it() {
    let scanner = resource("ScannerFunction");
    let number = |text: &str, key: &str| -> u64 {
        text.lines()
            .find_map(|line| line.trim().strip_prefix(key))
            .and_then(|rest| rest.trim().parse().ok())
            .unwrap_or_else(|| panic!("no {key}"))
    };
    let timeout = number(scanner, "Timeout:");
    // graphrt-plugin-scan stops one scan after 90 seconds; the upload and the published version are two scans, and
    // ClamAV (180) and YARA (120) come on top.
    assert!(
        timeout >= 2 * 90 + 120,
        "the scanner timeout of {timeout} s does not cover two scans of 90 s and YARA"
    );
    let memory = number(scanner, "MemorySize:");
    assert!(
        memory >= 3008,
        "ClamAV needs about 1.2 GB, the review's worst plugin 274 MB more"
    );
    let visibility = number(resource("ScanQueue"), "VisibilityTimeout:");
    assert!(
        visibility >= 3 * timeout,
        "a message must not come back while it is being scanned"
    );
}

#[test]
fn the_audit_bucket_is_not_a_resource_of_this_stack() {
    // It lives in the github-deploy-roles stack: a rollback of this stack must not leave it behind and the role
    // that deploys this stack must not hold its policy. The functions import its name.
    assert!(
        !TEMPLATE
            .contains("AWS::S3::BucketPolicy\n    Properties:\n      Bucket: !Ref AuditBucket")
    );
    assert!(!TEMPLATE.contains("\n  AuditBucket:"));
    assert!(!TEMPLATE.contains("!Ref AuditBucket"));
    assert!(!TEMPLATE.contains("ObjectLock"));
    for function in ["ApiFunction", "ReconcileFunction"] {
        assert!(
            resource(function)
                .contains("AUDIT_BUCKET: !ImportValue graphrt-marketplace-audit-bucket-name"),
            "{function} takes the audit bucket from the roles stack"
        );
    }
}

#[test]
fn uploads_that_were_never_completed_or_were_rejected_expire_and_the_rest_stays() {
    let bucket = resource("DataBucket");
    for (id, prefix) in [
        ("expire-incoming-uploads", "v1/publish/incoming/"),
        ("expire-rejected-uploads", "v1/publish/uploads-rejected/"),
    ] {
        let at = bucket
            .find(&format!("Id: {id}"))
            .unwrap_or_else(|| panic!("no rule {id}"));
        let rule: String = bucket[at..].lines().take(5).collect::<Vec<_>>().join("\n");
        assert!(rule.contains(&format!("Prefix: {prefix}")), "{rule}");
        assert!(rule.contains("ExpirationInDays: 90"), "{rule}");
    }
    // What stays: nothing expires uploads/ (the baseline of an update), the records, the scans or the feeds.
    assert!(!bucket.contains("Prefix: v1/publish/uploads/"));
    assert!(!bucket.contains("Prefix: v1/publish/submissions/"));
    assert!(!bucket.contains("Prefix: v1/publish/scans/"));
    assert!(
        bucket.contains("Id: expire-old-versions"),
        "the rule that was there stays"
    );
}
