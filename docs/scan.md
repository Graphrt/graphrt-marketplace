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
        reads  publish/uploads/<id>.tar.gz, scan-feeds/*, blobs/tarballs/<baseline>.tar.gz
        writes publish/scans/<sha256>.json          once per sha256 (If-None-Match: *), or
               publish/scans/incomplete/<id>.json   when a layer could not run or a feed was stale
               publish/scans/by-submission/<id>.json   pointer {submission, sha256, record_key}
S3 event on the pointer -> reconcile (API role) -> submission becomes rejected | pending, note and scan on it,
        audit events appended; the same code runs when a publisher reads a submission that is still scanning
feeds (container, internet, role graphrt-marketplace-feeds), every 12 hours:
        freshclam -> scan-feeds/clamav/{main,daily,bytecode}.cvd, OSV npm dump -> scan-feeds/osv-npm.json.gz,
        scan-feeds/manifest.json (sha256 and time of each file; the scanner trusts only what it names)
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
| size of the change | against the published tarball of the last version of the same publisher | rule 6 of the decision |

Baseline of "permissions grew": the last published, not yanked version of the same plugin by the same publisher
(from the signed catalog), read from the tarball we mirror at `blobs/tarballs/<name>-<version>.tar.gz` and scanned
with the same rules. It never comes from anything the publisher sent. When there is a published version whose
tarball cannot be read, the scan says so (`baseline.state = unavailable`) and a human reviews it.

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

## Failure behaviour

- A message that cannot be scanned (S3 error) is retried; on the third receive the scanner stores a failed record
  instead (`failure` set), so the submission goes to a human and does not wait in the dead letter queue. A message
  that does not parse is dropped.
- A submission still `scanning` after 30 minutes with no record is made a review by the next read or reconcile.
- The dead letter queue, the feeds function and the reconcile function have alarms.
- An incomplete record is kept for its submission (`publish/scans/incomplete/<id>.json`), not under the sha256, so a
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
| peak memory of the container for two scans (cgroup `memory.peak`) | 960 MiB |
| `freshclam` of all three databases from nothing | 15 s |
| OSV npm dump to index (`all.zip` 223 MB, 233,707 records) | 25 s; 228,486 packages, 236,090 advisories; index 28.8 MB, 2.8 MB gzipped |

Lambda has fewer cores than this machine, so the first live numbers (REPORT lines of the scanner function) replace
these: the live end to end test of M5 records them. CI prints the same two numbers in the step summary of the
`Scanner image` job on every run.
