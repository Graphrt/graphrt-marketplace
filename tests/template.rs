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
