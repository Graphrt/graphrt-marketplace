# Plugin scan (M5, shadow mode)

The scan stage between a publisher's upload and the human review. Design (approved 2026-12-07):
[`docs/plans/marketplace-publish-security.md`](https://github.com/Graphrt/graphrt-plugins/blob/main/docs/plans/marketplace-publish-security.md)
in Graphrt/graphrt-plugins, sections 3 to 5, 8 and 12. This page is what the code does, where it differs from the
design and how to operate it.

**Shadow mode.** The decision is computed and recorded, and a `block` finding rejects the submission, but nothing
is published by the scan: every submission that is not rejected goes to a human exactly as before. `auto_eligible`
in the record says what a later phase would have done, to compare with what the humans decide.

## Flow

```text
POST /v1/publish/submissions            record (status uploading), presigned PUT to v1/publish/uploads/<id>.tar.gz
POST .../complete                       size and sha256 checked; status scanning; SQS message {id, sha256, baseline}
SQS -> scanner (container, VPC without internet, role graphrt-marketplace-scanner)
        reads  publish/uploads/<id>.tar.gz (and the approved upload of the last published version), scan-feeds/*, publish/scans/*
        writes publish/scans/<sha256>.json          once per sha256 (If-None-Match: *), or
               publish/scans/submissions/<id>.json   when it cannot be the shared one: a layer could not run, a feed was stale,
               or one exists for another baseline or is older than 12 hours
               publish/scans/by-submission/<id>.json   pointer {submission, sha256, record_key}
S3 event on the pointer -> reconcile (API role) -> submission becomes rejected | pending, note and scan on it,
        audit events appended; the same code runs when a publisher reads a submission that is still scanning
feeds (container, internet, role graphrt-marketplace-feeds), every 12 hours:
        freshclam -> scan-feeds/clamav/<sha>/{main,daily,bytecode}.cvd, OSV npm dump -> scan-feeds/osv/<sha>-npm.json.gz,
        scan-feeds/manifest.json (name, key, sha256, time of each file; the scanner trusts only what it names)
reconcile every 10 minutes (sweep): submissions on publish/sweep/open.json that still wait for a scan, or whose
        decision was provisional, are decided; a scan that never arrives becomes a review, a late one replaces it
```

The scanner's role cannot read `publish/submissions/` (publisher and account metadata) or write submissions, which
is why the archive moved to `publish/uploads/` and why reconcile exists. Nothing in the pipeline executes plugin
code: archives are read as bytes, files are written to `/tmp` under generated names for `clamscan`, and ClamAV and
YARA only match them.

## Layers

| Layer | Where | Findings |
|-------|-------|----------|
| archive, manifest, secrets, lockfile structure, code patterns, declared against observed, capability growth | crate `graphrt-plugin-scan`, behind `src/scan/rules.rs` (the only file that names it) | its codes, `block` / `review` / `info` |
| ClamAV signatures | `clamscan` over every file, `--alert-exceeds-max` so a skipped file is a finding | `malware.signature` (block), `malware.incomplete` (review) |
| YARA rules of this project | `rules/plugin-malware.yar`, compiled into the binary (yara-x) | `malware.pattern` (class from the rule's `class`) |
| advisories | OSV npm dump reduced to an index by the feeds function and matched offline, `package-lock.json` only, `dev` packages skipped | `deps.malicious` (`MAL-*`, block), `deps.vuln_fixable` (High/Critical with a fix, review), `deps.vuln_unfixable` (info) |
| typosquats | direct dependencies one or two edits from a list of popular packages (`src/scan/typosquat.rs`) | `deps.typosquat` (review) |
| size of the change | against the approved upload of the last published version of the same publisher | rule 6 of the decision |

Baseline of "permissions grew" and of the comparison: the last published, not yanked version of the same plugin by the
same publisher **that a person approved** (from the signed catalog; a version whose statement says `approval: "auto"`,
published automatically because its upload only raised the version number of an approved one, is skipped, and so is a
statement whose `approval` is a value this code does not know), and the **upload a person approved** for it: the API finds the approved
submission of that name and version in the records of the submitter's account (only the review workflow writes that
status; the registry pins the same sha256 as `tarball_sha256`) and puts its id and upload sha256 in the queue
message. The report is the record the scanner wrote when that upload was submitted (see below). Nothing of it comes
from anything the new submission sent, and the canonical repack that is served is not used: it adds checksums to the
manifest and drops the tests, so an update would differ from it in every file the review reads. When no approved
upload is known (a version published before uploads were kept) the scan says so (`baseline.state = unavailable`) and
a human reviews it, without a comparison.

## Decision (design 4.3)

Computed in `src/scan/decision.rs`, in this order, all matching rules listed as reasons:

1. a `block` finding: rejected;
2. scan failed, incomplete, a feed older than 48 hours, or an unreadable baseline: review (fail closed);
3. publisher not approved, owner changed, first version of the plugin, or nothing approved in 180 days: review;
4. a capability grew: review;
5. a `review` finding: review;
6. more than 40 percent of the source changed or more than 25 new files: review;
7. otherwise `auto_eligible` (shadow: recorded, still reviewed by a human).

Not in this PR (design sections of later phases): waivers (`scan-waivers.json`), name similarity of plugin names,
suspension and cooldown after repeated rejections, rescans and auto yank, the rate-limit counters in S3 (the limits
are computed from the account's own submissions, which are all the API can read).

## Review of PR 7

An independent review (findings 1 to 14) changed these points; each has a regression test named `finding_<n>_...`:

- the `dev` flag of a lockfile is the publisher's and `npm ci` installs those packages, so every locked package is
  matched against the advisories;
- a scan result that arrives after the 30 minute rule replaces the provisional decision (a `block` rejects a
  `pending` submission, and is put on the note of one already in review); a scheduled sweep decides what no event
  will (a scanner killed by memory or time, a message in the dead letter queue); a panic or a missing deadline
  writes a failed record at once;
- a shared record of a sha256 is used for another submission only for the same baseline, the same rules and
  scanner, and while it is under 12 hours old; otherwise the submission gets its own record, and both are written
  once (`If-None-Match`); the reconcile function follows only the pointer of the submission;
- feeds: floors on the size of the advisory dump, a canary (`node-ipc@10.1.1` must be malicious), a refusal to
  shrink by more than 20 percent, ClamAV databases refused when empty, much smaller or older than the one in use,
  versioned keys (a manifest names files that are never overwritten), HTTPS only with timeouts, a bound on the
  unpacked size, and a time in the future is stale;
- the tarball must be the plugin and version that were announced (`submission.mismatch` rejects);
- asking `complete` again queues once per 5 minutes; an upload nobody completed stops counting as open after an
  hour; an account's submissions are read 16 at a time;
- ClamAV encrypted files are a review (`--alert-encrypted`), only `Heuristics.Limits.*` is "incomplete";
- audit keys include the account and a nonce; the reconcile log names the submission only;
- alarms: feeds not running (no data is a failure), feeds failed, scanner failed, reconcile failed, sweep not
  running, dead letters, audit write failed (log metric filter). They notify the SNS topic of github-deploy-roles
  (export `graphrt-marketplace-alarm-topic-arn`).

## Roles and network (graphrt-landing-page PR 63)

- **reconcile** and the sweep run as `graphrt-marketplace-reconcile` (reads the catalog, scans, publishers, uploads and
  submissions, writes submissions, appends to audit; no Bedrock, no queue, cannot write scan records). The sweep list
  is `publish/sweep/open.json`, the one document of that prefix the role may read and write.
- **scanner**: S3 only through its VPC gateway endpoint, writes `publish/scans/*` only with `If-None-Match: *` (every
  record, pointer and per-submission record is written that way). The DNS firewall of its VPC answers only
  `s3.ap-southeast-1.amazonaws.com` and `graphrt-marketplace-<account>.s3.ap-southeast-1.amazonaws.com`, so the
  scanner builds its AWS configuration from the Lambda environment alone (`store::scanner_sdk_config`: region and
  credentials from the environment, no IMDS, no STS, no other endpoint). Tests: the SDK's request goes to the
  regional virtual host name for every key.
- The audit bucket `graphrt-marketplace-<account>-audit` is created in the github-deploy-roles stack, not here (a
  rollback of this stack must not leave it behind; the deploying role must not hold its policy).
- **feeds** has no queue access. **API, publish and cfn-exec** are denied writing scan records; the bucket policy of
  this stack (`ScanRecordsOnlyScanner`, `ScanRecordsWriteOnce`) denies it to every other principal and to a write
  without `If-None-Match`.
- `deploy.yml` checks after the deploy that each function runs as its own role, that the scanner is in the VPC with
  the pushed image, that feeds is not, and that the deployed template carries the two bucket policy statements. The
  deploy role cannot invoke functions or read data, so the end to end test is the live test after the deploy.

## Round 2 of the review

Regression tests named `finding_a_...` to `finding_g_...` and `round2_...`:

- **A** the sweep never treats "cannot read" as "nothing to do". S3 answers 403 for a key it will not show, which the
  store reports as missing, so the list is created when it is missing (`If-None-Match`) and a list that exists but
  cannot be read fails the invocation (Lambda error, `reconcile-failed` alarm). A scan pointer or a listed
  submission that cannot be read is an error too.
- **B** every alarm has `AlarmActions: [!ImportValue graphrt-marketplace-alarm-topic-arn]`; `tests/template.rs`
  checks every `AWS::CloudWatch::Alarm` of the template, not a list of names. The email subscription of the topic
  must be confirmed by a person.
- **D** a lockfile entry is matched under what it says and under what its tarball URL says it is (that decides what
  `npm ci` installs); a disagreement, or an entry without a URL, is a `review` (`deps.lockfile_mismatch`,
  `deps.lockfile_unverified`); `+build` metadata is ignored. Comparing with the installed `node_modules` needs the
  built tree stage (design layer 8, not in this PR), which closes it for auto publishing.
- **E** the sweep list is written under its ETag with up to 40 tries and a pause, so 50 submissions queued at once are
  all listed; `complete` puts the submission on the list before the queue, and when it cannot, the submission goes
  back to `uploading` (a submission that is `scanning` is always listed). A sweep stops at 80 seconds, writes
  progress after every 20 entries and takes the least recently looked at first.
- **F** the dump must have `MAL-*` reports (at least 150,000, may shrink 5 percent), four canaries (all but one),
  a `Last-Modified` no older than 7 days; the scanner's version includes the digest of the YARA rules.
- **G** asking `complete` again no longer moves `updated_at` (`requeued_at`), a late `block` keeps the reviewer's note,
  and a conflict of two deciders is tried again.

Not done: `scan-feeds/` has no lifecycle (the manifest names objects that may be old, so expiry needs a copy
step); `apt` packages are not pinned; ClamAV databases are still accepted one by one.

## The rule engine crate (pinned: Graphrt/graphrt d24bb05, PR 302)

`graphrt-plugin-scan` is used only through `src/scan/rules.rs`. Its posture is an allow list: most plugins are `review`
and `clean` is rare (the sample plugins of the smoke test are the simple ones that stay clean). The service relies on
classes only, so its new codes (`code.indirect`, `code.shadow`, `code.import_missing`, `deps.unanalysed`,
`scan.budget`, ...) need nothing here, and its capability model (now with `commands`, the programs the code starts)
passes through as JSON into the baseline. What the pin changes for the service:

- the crate bounds one scan to 90 seconds itself and reads source files up to 256 KiB (a bigger one is reported, the
  scan is not complete); its parser runs on threads of its own with a large stack. The pipeline runs it on a blocking
  thread, so the function's deadline watch is not stuck behind it, and the scanner's timeout is 600 seconds (two scans
  of 90 s, YARA 120 s, ClamAV 180 s), the queue's visibility 1800 s; memory stays 3008 MB (ClamAV about 1.2 GB, the
  review's worst plugin 12.7 s and 274 MB). A test of the template holds these relations;
- `yara-x` is `=1.14.0` with its feature `inventory`: the crate pins `bumpalo =3.19.0` (through oxc) and every
  `yara-x` after 1.14 needs a `wasmtime` that wants `bumpalo 3.20`. Move it up when the crate's `oxc` does.

## Comparison with the last version a person approved (`compare`)

For an update (a plugin that has a published version by the same publisher) the record has, next to `report`:

```json
"compare": {"approved_sha256": "<tarball_sha256 of the approved version: the sha256 of its upload>", "comparison": {"schema": 1, "eligible": ...}}
```

exactly the contract of `docs/scan-record-compare.md` in graphrt-plugins (the engine's `Comparison` unchanged;
`approved_sha256` is the registry's `tarball_sha256` of the last published version, the sha256 of the upload a person
reviewed, which has the shape of a new submission). `report.files` has the sha256 and the findings (by index) of every
file; the service layers (ClamAV, YARA, advisories) are added to the report and the indices rewritten, because the
engine refuses a report whose files and findings disagree.

**Who approved a version** is read from the signed statement: `entry.approval` is absent or `"human"` for a version a
person reviewed (every statement written so far), `"auto"` for a version the automatic path published (with
`entry.base_version`, the human version it derives from). `null` is the same as no field, and `base_version` on a statement that reads as a person's approval stays a person's approval but is logged as an unexpected shape. Anything else is not a person's approval. The submission
record of an automatic version has the status `auto_published` (written by the release of graphrt-plugins): it is not
open, it is never the baseline, and the account's records stay readable with it. For the decision rules (a publisher's
first submission, dormancy) only the versions a person approved count. Ten automatic updates in a row are therefore
each compared with the same human-approved upload.

**The engine behind a record.** `scanner` is the marketplace's version (it moves with every engine pin and with the YARA
rules) and the record has `engine`: `{name, version, rev, ruleset, report_schema, comparison_schema}`, the crate, its
git revision, the ruleset of the report and the schemas written (a record of before 0.7.0 has no `engine`, which a
reader that needs a minimum treats as too old). A baseline record with no `engine`, or with another `engine.rev` than this build pins, is not used: the approved upload is scanned again (the hash of a field with a number changed with PR 309, so an old record would report a change that is not one). A submission record with a status this version does not know is read as `unknown`: it is not open and not a baseline, and the account's other submissions and baselines are unaffected. A record of an unknown status that names the very version of the baseline is treated like one that cannot be parsed (no baseline). The scan again of an approved upload is kept at `publish/scans/baselines/<sha256>.<first 12 of engine.rev>.json` (written once), so a record of an older engine cannot occupy the slot and send every update to a scan again. A record that cannot be parsed at all (not JSON, a field of the wrong type) is skipped with a warning and does the same; only when it names the very version of the baseline (it could be a second approved upload) or is the only candidate is there no baseline, and a person reads the update in full. The crate's `version` and the `ruleset` did not move with the fix of
Graphrt/graphrt PR 309 (numbers compared as written; both are `0.12.1` and `plugin-scan/1` before and after): the
first marketplace version with it is **0.7.0** (engine `rev` `65988d84f58a`), so a minimum is applied to `scanner`
(semver of the marketplace) and to `engine.rev`, not to the crate's version or the ruleset alone.

Where the approved report comes from, in this order (`baseline.source`, `baseline.record_key`):

1. `approved_scan`: the record the scanner wrote when that upload was submitted (its pointer, else the one under the
   sha256), when the engine accepts it as an approved report: it has its files, its rules are known and not too old, it
   is complete and not a rejection;
2. `rescan_of_approved_upload`: when that record is from an older engine or a scan that did not finish, the upload
   (`publish/uploads/<submission>.tar.gz`) is scanned again, after its sha256 is checked against the approved one,
   within 150 seconds, and written once at `publish/scans/baselines/<sha256>.json` (a result, not an approval; used
   again for 12 hours by the same scanner; a scan that is not stable, with a stale feed or ClamAV down, is kept for
   the submission only and never takes the shared slot);
3. otherwise no baseline: no `compare` (all of it or none), `baseline.state = unavailable` with the reason, and a
   review (`scan.baseline_unavailable`). A first submission has no `compare`; neither has a scan that is not stable
   (what is new and what is inherited cannot be told apart with a stale feed), nor a record too large for the review
   queue (7 MiB: the comparison goes first, then the file records, and the record says so). Nothing here publishes.

Uploads are kept at `v1/publish/uploads/<submission>.tar.gz`: nothing deletes them (no lifecycle rule expires current
versions, the publish role has no delete, `NoncurrentVersionExpiration` of 90 days only touches replaced versions).
Versions published before this scanner have their upload at `publish/submissions/<id>.tar.gz` (not readable by the
scanner) and no record: their first update is reviewed in full, the next ones have a baseline.

## Failure behaviour

- A message that cannot be scanned (S3 error) is retried (visibility 15 minutes); on the third receive the scanner stores a failed record
  instead (`failure` set), so the submission goes to a human and does not wait in the dead letter queue. A message
  that does not parse is dropped.
- A submission still `scanning` after 30 minutes with no record is made a review by the next read or reconcile.
- The dead letter queue, the feeds function and the reconcile function have alarms.
- A record that is not stable is kept for its submission (`publish/scans/submissions/<id>.json`), not under the sha256, so a
  scan that failed once does not stand for those bytes forever.

## Operating

- The first scans after the first deploy are incomplete (no feed yet) until the feeds function has run once
  (every 12 hours; run it by hand from the Lambda console to start now).
- The image is `graphrt-marketplace-scanner:<version>` in ECR (tags are immutable); `deploy.yml` builds and pushes it
  before the stack. Debian 13 with ClamAV 1.4.
- Limits per account are configuration: the `RateLimits` parameter of the stack (JSON, see `RateLimits` in
  `src/publish.rs`).
- Until graphrt-plugins' review workflow reads `upload_key` of the record, reconcile leaves a copy of every
  archive that goes to a human at the old path `publish/submissions/<id>.tar.gz` (the scanner cannot read it).
  Submissions made before this version keep their archive there and have no `scan`.

## Measurements

On a development machine (24 cores), image as deployed, container run like Lambda (`--read-only`, 3008 MB limit,
no network, unprivileged user), ClamAV 1.4 with the databases of 2026-12-07 (`main` 89 MB, `daily` 23 MB,
`bytecode` 0.3 MB):

| What | Result |
|------|--------|
| `scanner --local` on a two file plugin, all layers, ClamAV databases loaded for the run | 5.2 s |
| peak memory of the container for two scans (cgroup `memory.peak`), databases installed through the production `prepare` path, crate d24bb05 | 1191 MiB |
| `freshclam` of all three databases from nothing | 15 s |
| OSV npm dump to index (`all.zip` 223 MB, 233,707 records) | 25 s; 228,486 packages, 236,090 advisories; index 28.8 MB, 2.8 MB gzipped |

Lambda has fewer cores than this machine, so the first live numbers (REPORT lines of the scanner function) replace
these: the live end to end test of M5 records them. CI prints the same two numbers in the step summary of the
`Scanner image` job on every run.
