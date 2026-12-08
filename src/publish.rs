//! The publisher API (`/v1/publish/...`): third-party publishers sign in with their graphrt collab account and
//! submit plugin versions for review (marketplace plan, M4, with the owner's choices of 2026-12-03).
//!
//! - **Publisher**: any collab account may claim a publisher slug (`acme`) with its first submission. The slug is
//!   `pending` until Graphrt approves it at that submission's review; nobody else can claim it meanwhile.
//! - **Name**: the first account to submit a plugin name owns it; official names are refused.
//! - **Submission**: the API records it and answers with a presigned S3 upload (exact size and sha256) into a
//!   quarantine that is never served. After the upload, `complete` checks size and sha256 and queues it for the
//!   scanner (`scanning`). The scan rejects it (`rejected`, with the findings) or sends it on (`pending`), see
//!   [`crate::reconcile`]. graphrt-plugins' review workflow opens a draft pull request for a pending one
//!   (`in_review`); Graphrt reviews, merges or closes it (`approved` / `rejected`), and the release workflow
//!   re-packs and signs what was reviewed (D12: Graphrt signs, publisher keys are never trusted).
//!
//! Records live under `v1/publish/` of the bucket, the only place the Lambda's role may write:
//! `publishers/<slug>.json`, `names/<name>.json`, `accounts/<sha256 of the account id>.json`,
//! `submissions/<id>.json` (metadata the scanner's role cannot read) and the upload `uploads/<id>.tar.gz` (the one
//! thing it can read, together with `scans/`). Before the scan existed the upload was `submissions/<id>.tar.gz`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{Body, Response};
use crate::audit::{AuditEvent, AuditSink};
use crate::catalog::Snapshot;
use crate::clock::{now_iso, now_unix, unix_from_iso};
use crate::identity::{Account, AuthError, Identity};
use crate::model::{Kind, sha256_hex};
use crate::queue::ScanQueue;
use crate::reconcile::{Reconciled, baseline_for, reconcile_submission};
use crate::scan::decision::{ScanSummary, Thresholds};
use crate::scan::record::ScanMessage;
use crate::store::{PublishStore, WriteCondition, WriteError};

/// Largest upload (a plugin tarball with its npm dependencies).
pub const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;
/// Submissions one account may have waiting (uploading, scanning, pending or in review).
pub const MAX_OPEN_SUBMISSIONS: usize = 10;

/// Limits per account (design 7.1). They are configuration (`RATE_LIMITS`, a JSON object), tuned in shadow mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct RateLimits {
    pub open: usize,
    pub per_day: usize,
    pub per_30_days: usize,
    /// Plugin names an account may claim for the first time per 7 days.
    pub new_names_per_week: usize,
    /// Publisher slugs one account may hold.
    pub publisher_slugs: usize,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            open: MAX_OPEN_SUBMISSIONS,
            per_day: 20,
            per_30_days: 100,
            new_names_per_week: 3,
            publisher_slugs: 2,
        }
    }
}

impl RateLimits {
    /// `RATE_LIMITS` is a JSON object with any of the fields; absent or unreadable gives the defaults.
    pub fn from_env_text(text: Option<&str>) -> Self {
        match text.map(serde_json::from_str::<Self>) {
            Some(Ok(limits)) => limits,
            Some(Err(failure)) => {
                tracing::error!(%failure, "RATE_LIMITS is not readable; the defaults apply");
                Self::default()
            }
            None => Self::default(),
        }
    }
}
/// Asking `complete` again for a submission that is `scanning` queues it again only after this long.
const REQUEUE_AFTER_SECONDS: u64 = 300;
const UPLOAD_ABANDONED_SECONDS: u64 = 3600;
const UPLOAD_EXPIRES: Duration = Duration::from_secs(15 * 60);
const MAX_BODY_BYTES: usize = 16 * 1024;
const RESERVED_SLUGS: &[&str] = &[
    "graphrt",
    "official",
    "admin",
    "administrator",
    "catalyst",
    "catalystlabs",
    "community",
    "root",
    "support",
    "security",
    "marketplace",
    "plugins",
    "staff",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Recorded, the upload is not done yet.
    Uploading,
    /// Uploaded and checked, on the scan queue.
    Scanning,
    /// Scanned (or submitted before the scan existed) and waiting for the review workflow.
    Pending,
    /// A draft pull request is open for it.
    InReview,
    Approved,
    Rejected,
    /// Published automatically (the upload only raised the version number of one a person approved), written by the
    /// release of graphrt-plugins. Not open, never a baseline and never "approved by a person".
    AutoPublished,
    /// A status this version does not know (written by a newer one). The record is read, never decided on: it is not
    /// open, not approved and not a baseline, so one record of the future does not stop the account's other plugins.
    #[serde(other)]
    Unknown,
}

impl Status {
    fn is_open(self) -> bool {
        matches!(
            self,
            Status::Uploading | Status::Scanning | Status::Pending | Status::InReview
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submission {
    pub id: String,
    pub account_id: String,
    pub publisher: String,
    pub name: String,
    pub version: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub status: Status,
    pub created_at: String,
    pub updated_at: String,
    /// The review pull request, once there is one.
    #[serde(default)]
    pub review_url: Option<String>,
    /// Why it was rejected, or what the reviewer said.
    #[serde(default)]
    pub note: Option<String>,
    /// Where the archive is, below `v1/`: `publish/uploads/<id>.tar.gz`. Records of before the scan have none and
    /// their archive is at `publish/submissions/<id>.tar.gz`.
    #[serde(default)]
    pub upload_key: Option<String>,
    /// When it was queued for the scan again (asking `complete` again), apart from `updated_at`.
    #[serde(default)]
    pub requeued_at: Option<String>,
    /// What the scan found and decided (shadow mode), once it ran.
    #[serde(default)]
    pub scan: Option<ScanSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publisher {
    pub slug: String,
    pub display_name: String,
    pub account_id: String,
    /// `pending` until Graphrt approves the publisher at its first review, then `approved`.
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NameClaim {
    name: String,
    publisher: String,
    account_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AccountIndex {
    account_id: String,
    #[serde(default)]
    publishers: Vec<String>,
    #[serde(default)]
    submissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSubmission {
    publisher: String,
    #[serde(default)]
    publisher_name: Option<String>,
    name: String,
    version: String,
    size_bytes: u64,
    sha256: String,
}

/// What a publisher request needs.
pub struct PublishContext<S, I, Q, A> {
    pub store: S,
    pub identity: I,
    /// The scan queue.
    pub queue: Q,
    pub audit: A,
    pub limits: RateLimits,
    pub thresholds: Thresholds,
}

fn error(status: u16, message: impl Into<String>) -> Response {
    Response {
        status,
        max_age: 0,
        body: Body::Json(json!({ "error": message.into() })),
    }
}

fn ok(status: u16, body: Value) -> Response {
    Response {
        status,
        max_age: 0,
        body: Body::Json(body),
    }
}

fn is_slug(text: &str) -> bool {
    let bytes = text.as_bytes();
    (2..=39).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && !text.contains("--")
}

fn is_plugin_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && !text.contains("--")
}

/// The display name rules of community publishers: printable ASCII without markup, and never "official" or
/// "graphrt" (users must not mistake a third party for Graphrt).
fn display_name_problem(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if text.trim() != text || text.is_empty() || text.len() > 60 {
        return Some("1 to 60 characters, without spaces around");
    }
    if !text
        .bytes()
        .all(|byte| (0x20..0x7f).contains(&byte) && !b"<>[]()`".contains(&byte))
    {
        return Some("printable ASCII without < > [ ] ( ) or backticks");
    }
    if lower.contains("official") || lower.contains("graphrt") {
        return Some("it may not contain \"official\" or \"graphrt\"");
    }
    None
}

fn account_key(account: &Account) -> String {
    format!(
        "publish/accounts/{}.json",
        sha256_hex(account.id.as_bytes())
    )
}

pub fn submission_key(id: &str) -> String {
    format!("publish/submissions/{id}.json")
}

/// Where the upload of a submission goes (never served: only `v1/blobs/` is). The scanner's role reads this
/// prefix and cannot read `publish/submissions/`, where the metadata of submissions lives.
pub fn upload_key(id: &str) -> String {
    crate::scan::record::upload_key(id)
}

/// Where uploads were kept before the scan existed, and where the review workflow of graphrt-plugins still reads
/// them.
pub fn legacy_upload_key(id: &str) -> String {
    format!("publish/submissions/{id}.tar.gz")
}

fn new_submission_id(account: &Account, name: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let day = now_iso()
        .get(0..10)
        .unwrap_or("0000-00-00")
        .replace('-', "");
    let digest = sha256_hex(format!("{}:{name}:{nanos}", account.id).as_bytes());
    format!("{day}-{}", digest.get(0..12).unwrap_or("0"))
}

async fn read_json<S: PublishStore, T: serde::de::DeserializeOwned>(
    store: &S,
    key: &str,
) -> Result<Option<(T, String)>, Response> {
    match store.get_tagged(key).await {
        Ok(None) => Ok(None),
        Ok(Some((bytes, etag))) => serde_json::from_slice(&bytes)
            .map(|value| Some((value, etag)))
            .map_err(|parse| error(500, format!("{key} is not readable: {parse}"))),
        Err(read) => Err(error(503, read.to_string())),
    }
}

/// A submission record as it is read when the whole account is looked at (the limits, the baseline).
enum Loaded {
    Absent,
    Record(Box<Submission>),
    /// Bytes that are not a submission (not JSON, a field of the wrong type). Only what can be told without trusting
    /// them: the `name` and `version` when they are strings of a JSON object.
    Corrupt(Option<(String, String)>),
}

/// Reads one record of the account. A record that cannot be parsed is `Corrupt`, with a warning: it must not stop the
/// account's other plugins nor its new submissions. A store that cannot be read is still an error (503).
async fn load_submission<S: PublishStore>(store: &S, key: &str) -> Result<Loaded, Response> {
    match store.get_tagged(key).await {
        Ok(None) => Ok(Loaded::Absent),
        Err(read) => Err(error(503, read.to_string())),
        Ok(Some((bytes, _))) => match serde_json::from_slice::<Submission>(&bytes) {
            Ok(record) => Ok(Loaded::Record(Box::new(record))),
            Err(parse) => {
                tracing::warn!(key, %parse, "a submission record of the account cannot be read and is skipped");
                let named = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|value| {
                        let text = |field: &str| {
                            value
                                .get(field)
                                .and_then(serde_json::Value::as_str)
                                .map(str::to_owned)
                        };
                        Some((text("name")?, text("version")?))
                    });
                Ok(Loaded::Corrupt(named))
            }
        },
    }
}

fn to_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, Response> {
    serde_json::to_vec(value).map_err(|failure| error(500, failure.to_string()))
}

fn write_failed(failure: WriteError) -> Response {
    match failure {
        WriteError::Conflict { .. } => {
            error(409, "someone changed this at the same time; try again")
        }
        WriteError::Failed { .. } => error(503, failure.to_string()),
    }
}

/// Answers `/v1/publish/...`.
pub async fn handle<S: PublishStore, I: Identity, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    snapshot: Option<&Snapshot>,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: &[u8],
) -> Response {
    let token = authorization
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty());
    let account = match token {
        None => return error(401, AuthError::Missing.to_string()),
        Some(token) => match context.identity.account(token).await {
            Ok(account) => account,
            Err(failure @ AuthError::Unavailable(_)) => return error(503, failure.to_string()),
            Err(failure) => return error(401, failure.to_string()),
        },
    };
    let segments: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let rest = segments.get(2..).unwrap_or_default();
    let result = match (method, rest) {
        ("GET", ["me"]) => me(context, &account).await,
        ("GET", ["submissions"]) => list_submissions(context, snapshot, &account).await,
        ("POST", ["submissions"]) => create_submission(context, snapshot, &account, body).await,
        ("GET", ["submissions", id]) => match get_submission(context, &account, id).await {
            Ok(submission) => Ok(ok(
                200,
                json!(refreshed(context, snapshot, submission).await),
            )),
            Err(response) => Err(response),
        },
        ("POST", ["submissions", id, "complete"]) => {
            complete_submission(context, snapshot, &account, id).await
        }
        (_, ["me"] | ["submissions"] | ["submissions", _] | ["submissions", _, "complete"]) => {
            Err(error(405, "method not allowed"))
        }
        _ => Err(error(404, "not found")),
    };
    result.unwrap_or_else(|response| response)
}

async fn account_index<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    account: &Account,
) -> Result<(AccountIndex, Option<String>), Response> {
    Ok(
        match read_json::<S, AccountIndex>(&context.store, &account_key(account)).await? {
            Some((index, etag)) => (index, Some(etag)),
            None => (
                AccountIndex {
                    account_id: account.id.clone(),
                    ..AccountIndex::default()
                },
                None,
            ),
        },
    )
}

async fn me<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    account: &Account,
) -> Result<Response, Response> {
    let (index, _) = account_index(context, account).await?;
    let mut publishers = Vec::new();
    for slug in &index.publishers {
        if let Some((publisher, _)) =
            read_json::<S, Publisher>(&context.store, &format!("publish/publishers/{slug}.json"))
                .await?
        {
            publishers.push(publisher);
        }
    }
    Ok(ok(
        200,
        json!({ "account": { "id": account.id, "name": account.name, "email": account.email }, "publishers": publishers }),
    ))
}

/// A submission that is still `scanning` is decided now if its scan record is there (or has been missing too long),
/// so a publisher does not wait for the event that does the same.
async fn refreshed<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    snapshot: Option<&Snapshot>,
    submission: Submission,
) -> Submission {
    if submission.status != Status::Scanning {
        return submission;
    }
    match reconcile_submission(
        &context.store,
        &context.audit,
        snapshot,
        &context.thresholds,
        &submission.id,
        now_unix(),
    )
    .await
    {
        Ok(Reconciled::Updated(updated)) => *updated,
        Ok(_) => submission,
        Err(failure) => {
            tracing::warn!(%failure, submission = %submission.id, "reconciling a scanning submission failed");
            submission
        }
    }
}

async fn list_submissions<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    snapshot: Option<&Snapshot>,
    account: &Account,
) -> Result<Response, Response> {
    let (index, _) = account_index(context, account).await?;
    let mut submissions = Vec::new();
    for id in index.submissions.iter().rev() {
        if let Some((submission, _)) =
            read_json::<S, Submission>(&context.store, &submission_key(id)).await?
        {
            submissions.push(refreshed(context, snapshot, submission).await);
        }
    }
    Ok(ok(200, json!({ "submissions": submissions })))
}

async fn get_submission<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    account: &Account,
    id: &str,
) -> Result<Submission, Response> {
    let not_found = || error(404, format!("no submission `{id}`"));
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || id.len() > 40
    {
        return Err(not_found());
    }
    match read_json::<S, Submission>(&context.store, &submission_key(id)).await? {
        Some((submission, _)) if submission.account_id == account.id => Ok(submission),
        _ => Err(not_found()),
    }
}

fn is_official(snapshot: Option<&Snapshot>, name: &str) -> bool {
    snapshot
        .and_then(|snapshot| snapshot.listing(Kind::Plugin, name))
        .is_some_and(|listing| {
            listing
                .versions
                .iter()
                .any(|release| release.source.as_deref() == Some("official"))
        })
}

async fn create_submission<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    snapshot: Option<&Snapshot>,
    account: &Account,
    body: &[u8],
) -> Result<Response, Response> {
    if body.len() > MAX_BODY_BYTES {
        return Err(error(413, "the request is too large"));
    }
    let request: NewSubmission = serde_json::from_slice(body)
        .map_err(|parse| error(400, format!("not a submission: {parse}")))?;
    if !is_slug(&request.publisher) || RESERVED_SLUGS.contains(&request.publisher.as_str()) {
        return Err(error(
            400,
            format!(
                "`{}` cannot be a publisher name: 2 to 39 of a to z, 0 to 9 and single -, and not a reserved word",
                request.publisher
            ),
        ));
    }
    if !is_plugin_name(&request.name) {
        return Err(error(
            400,
            format!("`{}` is not a plugin name", request.name),
        ));
    }
    if semver::Version::parse(&request.version).is_err() {
        return Err(error(
            400,
            format!("`{}` is not a semver version", request.version),
        ));
    }
    if request.size_bytes == 0 || request.size_bytes > MAX_UPLOAD_BYTES {
        return Err(error(
            400,
            format!("the tarball must be 1 to {MAX_UPLOAD_BYTES} bytes"),
        ));
    }
    let sha256 = request.sha256.to_ascii_lowercase();
    let digest = match hex::decode(&sha256) {
        Ok(digest) if digest.len() == 32 => digest,
        _ => return Err(error(400, "sha256 must be 64 hex digits")),
    };
    if is_official(snapshot, &request.name) {
        return Err(error(
            409,
            format!("`{}` is an official Graphrt plugin", request.name),
        ));
    }

    let now = now_iso();
    let (mut index, index_etag) = account_index(context, account).await?;
    let (mut open, mut today, mut month) = (0usize, 0usize, 0usize);
    let mut names: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let now_seconds = now_unix();
    // The account's submissions are read together (16 at a time), not one after the other.
    let mut reads: Vec<Result<Loaded, Response>> = Vec::new();
    let keys: Vec<String> = index
        .submissions
        .iter()
        .map(|id| submission_key(id))
        .collect();
    for chunk in keys.chunks(16) {
        let batch =
            futures::future::join_all(chunk.iter().map(|key| load_submission(&context.store, key)))
                .await;
        reads.extend(batch);
    }
    for read in reads {
        if let Loaded::Record(existing) = read? {
            let created = unix_from_iso(&existing.created_at).unwrap_or(0);
            // An upload that was never completed stops counting after an hour (the presigned URL lasts 15 minutes).
            let abandoned = existing.status == Status::Uploading
                && now_seconds.saturating_sub(created) > UPLOAD_ABANDONED_SECONDS;
            if existing.status.is_open() && !abandoned {
                open += 1;
            }
            if existing.name == request.name
                && existing.version == request.version
                && existing.status != Status::Rejected
            {
                return Err(error(
                    409,
                    format!(
                        "{} {} is already submitted ({})",
                        request.name, request.version, existing.id
                    ),
                ));
            }
            if now_seconds.saturating_sub(created) < 86_400 {
                today += 1;
            }
            if now_seconds.saturating_sub(created) < 30 * 86_400 {
                month += 1;
            }
            let first = names.entry(existing.name.clone()).or_insert(created);
            *first = (*first).min(created);
        }
    }
    let limits = context.limits;
    let new_names = names
        .iter()
        .filter(|(_, first)| now_seconds.saturating_sub(**first) < 7 * 86_400)
        .count()
        + usize::from(!names.contains_key(&request.name));
    let refusal = if open >= limits.open {
        Some((
            "open",
            format!(
                "at most {} submissions may wait for review at a time",
                limits.open
            ),
        ))
    } else if today >= limits.per_day {
        Some((
            "per_day",
            format!("at most {} submissions per day", limits.per_day),
        ))
    } else if month >= limits.per_30_days {
        Some((
            "per_30_days",
            format!("at most {} submissions per 30 days", limits.per_30_days),
        ))
    } else if new_names > limits.new_names_per_week && !names.contains_key(&request.name) {
        Some((
            "new_names",
            format!(
                "at most {} new plugin names per week",
                limits.new_names_per_week
            ),
        ))
    } else if !index.publishers.contains(&request.publisher)
        && index.publishers.len() >= limits.publisher_slugs
    {
        Some((
            "publisher_slugs",
            format!(
                "an account may hold at most {} publishers",
                limits.publisher_slugs
            ),
        ))
    } else {
        None
    };
    if let Some((limit, message)) = refusal {
        let mut event = AuditEvent::new("ratelimit.hit", "api");
        event.account_id = Some(account.id.clone());
        event.publisher = Some(request.publisher.clone());
        event.plugin = Some(request.name.clone());
        event.detail = json!({ "limit": limit });
        context.audit.append(event).await;
        return Err(error(429, message));
    }
    claim_publisher(context, account, &request, &now).await?;
    claim_name(context, account, &request).await?;

    let new_id = new_submission_id(account, &request.name);
    let submission = Submission {
        id: new_id.clone(),
        account_id: account.id.clone(),
        publisher: request.publisher.clone(),
        name: request.name.clone(),
        version: request.version.clone(),
        size_bytes: request.size_bytes,
        sha256,
        status: Status::Uploading,
        created_at: now.clone(),
        updated_at: now,
        review_url: None,
        note: None,
        upload_key: Some(upload_key(&new_id)),
        requeued_at: None,
        scan: None,
    };
    context
        .store
        .put(
            &submission_key(&submission.id),
            to_bytes(&submission)?,
            WriteCondition::Absent,
        )
        .await
        .map_err(write_failed)?;
    index.submissions.push(submission.id.clone());
    if !index.publishers.contains(&submission.publisher) {
        index.publishers.push(submission.publisher.clone());
    }
    let condition = index_etag.map_or(WriteCondition::Absent, WriteCondition::Matches);
    context
        .store
        .put(&account_key(account), to_bytes(&index)?, condition)
        .await
        .map_err(write_failed)?;

    let mut created = AuditEvent::new("submission.created", "api");
    created.account_id = Some(account.id.clone());
    created.publisher = Some(submission.publisher.clone());
    created.plugin = Some(submission.name.clone());
    created.version = Some(submission.version.clone());
    created.sha256 = Some(submission.sha256.clone());
    created.submission = Some(submission.id.clone());
    context.audit.append(created).await;

    let checksum = base64::engine::general_purpose::STANDARD.encode(digest);
    let url = context
        .store
        .presign_put(
            &upload_key(&submission.id),
            submission.size_bytes,
            &checksum,
            UPLOAD_EXPIRES,
        )
        .await
        .map_err(|failure| error(503, failure.to_string()))?;
    Ok(ok(
        201,
        json!({
            "submission": submission,
            "upload": {
                "method": "PUT",
                "url": url,
                "headers": {
                    "content-length": submission.size_bytes.to_string(),
                    "content-type": "application/gzip",
                    "x-amz-checksum-sha256": checksum,
                },
                "expires_in": UPLOAD_EXPIRES.as_secs(),
            },
        }),
    ))
}

async fn claim_publisher<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    account: &Account,
    request: &NewSubmission,
    now: &str,
) -> Result<(), Response> {
    let key = format!("publish/publishers/{}.json", request.publisher);
    if let Some((publisher, _)) = read_json::<S, Publisher>(&context.store, &key).await? {
        return if publisher.account_id == account.id {
            Ok(())
        } else {
            Err(error(
                403,
                format!(
                    "the publisher `{}` belongs to another account",
                    request.publisher
                ),
            ))
        };
    }
    let display_name = request.publisher_name.clone().ok_or_else(|| {
        error(
            400,
            "publisher_name is needed the first time a publisher submits",
        )
    })?;
    if let Some(problem) = display_name_problem(&display_name) {
        return Err(error(400, format!("publisher_name: {problem}")));
    }
    let publisher = Publisher {
        slug: request.publisher.clone(),
        display_name,
        account_id: account.id.clone(),
        status: "pending".to_owned(),
        created_at: now.to_owned(),
    };
    match context
        .store
        .put(&key, to_bytes(&publisher)?, WriteCondition::Absent)
        .await
    {
        Ok(()) => Ok(()),
        Err(WriteError::Conflict { .. }) => Err(error(
            403,
            format!(
                "the publisher `{}` was just claimed by another account",
                request.publisher
            ),
        )),
        Err(failure) => Err(write_failed(failure)),
    }
}

async fn claim_name<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    account: &Account,
    request: &NewSubmission,
) -> Result<(), Response> {
    let key = format!("publish/names/{}.json", request.name);
    if let Some((claim, _)) = read_json::<S, NameClaim>(&context.store, &key).await? {
        return if claim.account_id == account.id {
            Ok(())
        } else {
            Err(error(
                409,
                format!(
                    "the plugin name `{}` belongs to another publisher",
                    request.name
                ),
            ))
        };
    }
    let claim = NameClaim {
        name: request.name.clone(),
        publisher: request.publisher.clone(),
        account_id: account.id.clone(),
    };
    match context
        .store
        .put(&key, to_bytes(&claim)?, WriteCondition::Absent)
        .await
    {
        Ok(()) => Ok(()),
        Err(WriteError::Conflict { .. }) => Err(error(
            409,
            format!(
                "the plugin name `{}` was just claimed by another publisher",
                request.name
            ),
        )),
        Err(failure) => Err(write_failed(failure)),
    }
}

async fn complete_submission<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    snapshot: Option<&Snapshot>,
    account: &Account,
    id: &str,
) -> Result<Response, Response> {
    let submission = get_submission(context, account, id).await?;
    let Some((_, etag)) = read_json::<S, Submission>(&context.store, &submission_key(id)).await?
    else {
        return Err(error(404, format!("no submission `{id}`")));
    };
    match submission.status {
        Status::Uploading => {}
        // Asked again while the scan has not started: the queue message may have been lost, send it again.
        Status::Scanning => {
            // The last time it was queued: the first time is `updated_at`, which the 30 minute rule of the sweep
            // also uses, and which asking again does not move.
            let queued_at = [
                &submission.updated_at,
                submission
                    .requeued_at
                    .as_ref()
                    .unwrap_or(&submission.updated_at),
            ]
            .iter()
            .filter_map(|text| unix_from_iso(text))
            .max()
            .unwrap_or(0);
            let waited = now_unix().saturating_sub(queued_at);
            if waited < REQUEUE_AFTER_SECONDS {
                return Ok(ok(
                    200,
                    json!(refreshed(context, snapshot, submission).await),
                ));
            }
            let requeued = Submission {
                requeued_at: Some(now_iso()),
                ..submission
            };
            context
                .store
                .put(
                    &submission_key(id),
                    to_bytes(&requeued)?,
                    WriteCondition::Matches(etag),
                )
                .await
                .map_err(write_failed)?;
            enqueue(context, snapshot, &requeued).await?;
            return Ok(ok(200, json!(refreshed(context, snapshot, requeued).await)));
        }
        _ => return Ok(ok(200, json!(submission))),
    }
    let info = match context
        .store
        .head(&upload_key(id))
        .await
        .map_err(|failure| error(503, failure.to_string()))?
    {
        Some(info) => Some(info),
        // An upload whose presigned URL was issued before the scan existed went to the old place: bring it over.
        None => {
            let copied = context
                .store
                .copy(&legacy_upload_key(id), &upload_key(id))
                .await
                .map_err(|failure| error(503, failure.to_string()))?;
            if copied {
                context
                    .store
                    .head(&upload_key(id))
                    .await
                    .map_err(|failure| error(503, failure.to_string()))?
            } else {
                None
            }
        }
    };
    let expected = hex::decode(&submission.sha256)
        .map(|digest| base64::engine::general_purpose::STANDARD.encode(digest))
        .unwrap_or_default();
    match info {
        None => return Err(error(409, "the tarball is not uploaded yet")),
        Some(info)
            if info.size != submission.size_bytes
                || info.checksum_sha256.as_deref() != Some(expected.as_str()) =>
        {
            return Err(error(
                409,
                "the uploaded tarball does not have the size and sha256 of the submission",
            ));
        }
        Some(_) => {}
    }
    let queued = Submission {
        status: Status::Scanning,
        updated_at: now_iso(),
        upload_key: Some(upload_key(id)),
        ..submission
    };
    context
        .store
        .put(
            &submission_key(id),
            to_bytes(&queued)?,
            WriteCondition::Matches(etag),
        )
        .await
        .map_err(write_failed)?;
    // First on the sweep list, then on the queue: a submission that is `scanning` is always on the list, because
    // when the list cannot be written the submission goes back to `uploading` and the publisher is told to ask
    // again.
    let listed = crate::reconcile::watch(&context.store, &queued.id, now_unix())
        .await
        .map_err(|failure| {
            tracing::error!(%failure, submission = %queued.id, "could not add the submission to the sweep list");
            error(503, "the scan list is busy; ask again in a minute")
        });
    let queued_for_scan = match listed {
        Ok(()) => enqueue(context, snapshot, &queued).await,
        Err(failure) => Err(failure),
    };
    if let Err(failure) = queued_for_scan {
        // Back to `uploading`, so that asking again goes through the whole step instead of waiting for the
        // requeue interval of a message that was never sent.
        if let Ok(Some((_, etag))) =
            read_json::<S, Submission>(&context.store, &submission_key(id)).await
        {
            let restored = Submission {
                status: Status::Uploading,
                updated_at: now_iso(),
                ..queued.clone()
            };
            let _ = context
                .store
                .put(
                    &submission_key(id),
                    to_bytes(&restored)?,
                    WriteCondition::Matches(etag),
                )
                .await;
        }
        return Err(failure);
    }
    let mut event = AuditEvent::new("submission.queued", "api");
    event.account_id = Some(queued.account_id.clone());
    event.publisher = Some(queued.publisher.clone());
    event.plugin = Some(queued.name.clone());
    event.version = Some(queued.version.clone());
    event.sha256 = Some(queued.sha256.clone());
    event.submission = Some(queued.id.clone());
    context.audit.append(event).await;
    Ok(ok(200, json!(queued)))
}

/// Puts the submission on the scan queue, with the last published version of the same publisher as the baseline
/// of "permissions grew" (design D-5).
async fn enqueue<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    snapshot: Option<&Snapshot>,
    submission: &Submission,
) -> Result<(), Response> {
    let message = ScanMessage {
        id: submission.id.clone(),
        sha256: submission.sha256.clone(),
        baseline: approved_baseline(context, snapshot, submission).await,
        enqueued_at: now_iso(),
    };
    context.queue.enqueue(&message).await.map_err(|failure| {
        tracing::error!(%failure, submission = %submission.id, "could not queue the scan");
        error(
            503,
            "the scan queue is not reachable; ask again in a minute",
        )
    })
}

/// The last published version of the plugin by this publisher (from the signed catalog) with the upload a person
/// approved for it: the approved submission of that name and version in the records of the submitter's account. The
/// registry pins that upload's sha256 (`tarball_sha256`), and the review workflow writes `approved` on the record when
/// the pull request is merged; nothing a publisher can do gives a record that status. When there is none (the version
/// was published before uploads were kept, or by another account) `submission` and `upload_sha256` stay empty and
/// the scan has no baseline.
async fn approved_baseline<S: PublishStore, I, Q: ScanQueue, A: AuditSink>(
    context: &PublishContext<S, I, Q, A>,
    snapshot: Option<&Snapshot>,
    submission: &Submission,
) -> Option<crate::scan::record::BaselineRef> {
    let mut base = baseline_for(snapshot, &submission.name, &submission.publisher)?;
    let key = format!(
        "publish/accounts/{}.json",
        sha256_hex(submission.account_id.as_bytes())
    );
    let index = match read_json::<S, AccountIndex>(&context.store, &key).await {
        Ok(Some((index, _))) => index,
        Ok(None) => return Some(base),
        Err(_) => {
            tracing::error!(submission = %submission.id, "the account's submissions cannot be read for the baseline");
            return Some(base);
        }
    };
    let keys: Vec<String> = index
        .submissions
        .iter()
        .map(|id| submission_key(id))
        .collect();
    let mut approved: Vec<Submission> = Vec::new();
    for chunk in keys.chunks(16) {
        let batch =
            futures::future::join_all(chunk.iter().map(|key| load_submission(&context.store, key)))
                .await;
        for loaded in batch {
            match loaded {
                Ok(Loaded::Absent) => {}
                // A status this version does not know, on the very version of the baseline: it could be a second
                // approved upload of it (a newer version wrote it), the same as a record that cannot be parsed.
                Ok(Loaded::Record(record))
                    if record.status == Status::Unknown
                        && record.name == base.name
                        && record.version == base.version =>
                {
                    tracing::error!(submission = %submission.id, "a record of an unknown status names the version of the baseline");
                    base.upload_sha256 = String::new();
                    return Some(base);
                }
                Ok(Loaded::Record(record)) => {
                    if record.status == Status::Approved
                        && record.name == base.name
                        && record.version == base.version
                        && record.publisher == submission.publisher
                    {
                        approved.push(*record);
                    }
                }
                // Skipped (and logged by the reader): the other plugins of the account keep their baseline. But a
                // record that names this very version could be a second approved upload of it: nothing is guessed.
                Ok(Loaded::Corrupt(Some((name, version))))
                    if name == base.name && version == base.version =>
                {
                    tracing::error!(submission = %submission.id, "an unreadable record names the version of the baseline");
                    base.upload_sha256 = String::new();
                    return Some(base);
                }
                Ok(Loaded::Corrupt(_)) => {}
                // The store itself failed: no guessing either.
                Err(_) => {
                    tracing::error!(submission = %submission.id, "the account's submissions cannot be read for the baseline");
                    return Some(base);
                }
            }
        }
    }
    // One approved submission of this version, or several of the same bytes. Anything else is not guessed at.
    let mut shas: Vec<&str> = approved
        .iter()
        .map(|record| record.sha256.as_str())
        .collect();
    shas.sort_unstable();
    shas.dedup();
    if let [sha] = shas.as_slice()
        && (base.upload_sha256.is_empty() || base.upload_sha256 == *sha)
        && let Some(record) = approved.iter().find(|record| record.sha256 == *sha)
    {
        base.upload_sha256 = (*sha).to_owned();
        base.submission = record.id.clone();
    } else {
        base.upload_sha256 = String::new();
    }
    Some(base)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::audit::MemoryAudit;
    use crate::identity::FixedIdentity;
    use crate::queue::MemoryQueue;
    use crate::store::SharedMemoryStore;
    use sha2::{Digest, Sha256};

    type TestContext = PublishContext<SharedMemoryStore, FixedIdentity, MemoryQueue, MemoryAudit>;

    fn context() -> TestContext {
        let mut identity = FixedIdentity::default();
        for (token, id) in [("token-a", "acct-a"), ("token-b", "acct-b")] {
            identity.accounts.insert(
                token.to_owned(),
                Account {
                    id: id.to_owned(),
                    name: Some(id.to_owned()),
                    email: None,
                },
            );
        }
        PublishContext {
            store: SharedMemoryStore::default(),
            identity,
            queue: MemoryQueue::default(),
            audit: MemoryAudit::default(),
            limits: RateLimits::default(),
            thresholds: Thresholds::default(),
        }
    }

    async fn call(
        context: &TestContext,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Value,
    ) -> (u16, Value) {
        let authorization = token.map(|token| format!("Bearer {token}"));
        let response = handle(
            context,
            None,
            method,
            path,
            authorization.as_deref(),
            body.to_string().as_bytes(),
        )
        .await;
        (
            response.status,
            serde_json::from_str(&response.body_text()).unwrap(),
        )
    }

    fn tarball() -> (Vec<u8>, String) {
        let bytes = b"not really a tarball".to_vec();
        let sha = hex::encode(Sha256::digest(&bytes));
        (bytes, sha)
    }

    fn new_submission(publisher: &str, name: &str, version: &str, sha: &str, size: usize) -> Value {
        json!({"publisher": publisher, "publisher_name": "Acme Inc.", "name": name, "version": version, "size_bytes": size, "sha256": sha})
    }

    #[tokio::test]
    async fn a_publisher_submits_uploads_and_queues_a_version() {
        let context = context();
        let (bytes, sha) = tarball();
        let (status, body) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-crm", "1.0.0", &sha, bytes.len()),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        let id = body["submission"]["id"].as_str().unwrap().to_owned();
        assert_eq!(body["submission"]["status"], "uploading");
        assert_eq!(body["upload"]["method"], "PUT");
        assert_eq!(
            body["upload"]["headers"]["x-amz-checksum-sha256"],
            base64::engine::general_purpose::STANDARD.encode(hex::decode(&sha).unwrap())
        );

        let (status, _) = call(
            &context,
            "POST",
            &format!("/v1/publish/submissions/{id}/complete"),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(status, 409, "nothing uploaded yet");
        context.store.insert(&upload_key(&id), bytes);
        let (status, body) = call(
            &context,
            "POST",
            &format!("/v1/publish/submissions/{id}/complete"),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["status"], "scanning");
        assert_eq!(body["upload_key"], format!("publish/uploads/{id}.tar.gz"));
        let sent = context.queue.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].id.as_str(), sent[0].sha256.as_str()),
            (id.as_str(), sha.as_str())
        );
        assert!(
            sent[0].baseline.is_none(),
            "nothing published by this publisher yet"
        );
        assert_eq!(
            context.audit.kinds(),
            ["submission.created", "submission.queued"]
        );

        let (_, me) = call(
            &context,
            "GET",
            "/v1/publish/me",
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(me["publishers"][0]["slug"], "acme");
        assert_eq!(me["publishers"][0]["status"], "pending");
        let (_, list) = call(
            &context,
            "GET",
            "/v1/publish/submissions",
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(list["submissions"][0]["id"], id.as_str());
    }

    #[tokio::test]
    async fn a_wrong_upload_is_not_queued() {
        let context = context();
        let (bytes, sha) = tarball();
        let (_, body) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-crm", "1.0.0", &sha, bytes.len()),
        )
        .await;
        let id = body["submission"]["id"].as_str().unwrap().to_owned();
        context
            .store
            .insert(&upload_key(&id), b"something else here!".to_vec());
        let (status, _) = call(
            &context,
            "POST",
            &format!("/v1/publish/submissions/{id}/complete"),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(status, 409);
    }

    #[tokio::test]
    async fn slugs_and_names_belong_to_the_first_account() {
        let context = context();
        let (bytes, sha) = tarball();
        assert_eq!(
            call(
                &context,
                "POST",
                "/v1/publish/submissions",
                Some("token-a"),
                new_submission("acme", "acme-crm", "1.0.0", &sha, bytes.len())
            )
            .await
            .0,
            201
        );
        let (status, body) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-b"),
            new_submission("acme", "other", "1.0.0", &sha, bytes.len()),
        )
        .await;
        assert_eq!(status, 403, "{body}");
        let (status, body) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-b"),
            new_submission("bravo", "acme-crm", "1.0.0", &sha, bytes.len()),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        let (status, _) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-crm", "1.0.0", &sha, bytes.len()),
        )
        .await;
        assert_eq!(status, 409, "the same version twice");
        // Another account cannot read the submission.
        let (_, list) = call(
            &context,
            "GET",
            "/v1/publish/submissions",
            Some("token-a"),
            json!({}),
        )
        .await;
        let id = list["submissions"][0]["id"].as_str().unwrap();
        assert_eq!(
            call(
                &context,
                "GET",
                &format!("/v1/publish/submissions/{id}"),
                Some("token-b"),
                json!({})
            )
            .await
            .0,
            404
        );
    }

    #[tokio::test]
    async fn bad_requests_and_missing_sign_in_are_refused() {
        let context = context();
        let (_, sha) = tarball();
        assert_eq!(
            call(&context, "GET", "/v1/publish/me", None, json!({}))
                .await
                .0,
            401
        );
        assert_eq!(
            call(&context, "GET", "/v1/publish/me", Some("nope"), json!({}))
                .await
                .0,
            401
        );
        for body in [
            new_submission("graphrt", "x", "1.0.0", &sha, 10),
            new_submission("A", "x", "1.0.0", &sha, 10),
            new_submission("acme", "Bad_Name", "1.0.0", &sha, 10),
            new_submission("acme", "x", "1.0", &sha, 10),
            new_submission("acme", "x", "1.0.0", "abc", 10),
            new_submission("acme", "x", "1.0.0", &sha, 0),
            new_submission(
                "acme",
                "x",
                "1.0.0",
                &sha,
                usize::try_from(MAX_UPLOAD_BYTES).unwrap() + 1,
            ),
            json!({"publisher": "acme", "publisher_name": "Graphrt Team", "name": "x", "version": "1.0.0", "size_bytes": 10, "sha256": sha}),
            json!({"publisher": "acme", "name": "x", "version": "1.0.0", "size_bytes": 10, "sha256": sha}),
        ] {
            assert_eq!(
                call(
                    &context,
                    "POST",
                    "/v1/publish/submissions",
                    Some("token-a"),
                    body.clone()
                )
                .await
                .0,
                400,
                "{body}"
            );
        }
        assert_eq!(
            call(
                &context,
                "DELETE",
                "/v1/publish/me",
                Some("token-a"),
                json!({})
            )
            .await
            .0,
            405
        );
    }

    #[tokio::test]
    async fn too_many_open_submissions_wait() {
        let context = context();
        let (bytes, sha) = tarball();
        for minor in 0..MAX_OPEN_SUBMISSIONS {
            let body = new_submission(
                "acme",
                "acme-crm",
                &format!("1.{minor}.0"),
                &sha,
                bytes.len(),
            );
            assert_eq!(
                call(
                    &context,
                    "POST",
                    "/v1/publish/submissions",
                    Some("token-a"),
                    body
                )
                .await
                .0,
                201
            );
        }
        let body = new_submission("acme", "acme-crm", "9.0.0", &sha, bytes.len());
        assert_eq!(
            call(
                &context,
                "POST",
                "/v1/publish/submissions",
                Some("token-a"),
                body
            )
            .await
            .0,
            429
        );
    }

    async fn submit_and_complete(
        context: &TestContext,
        name: &str,
        version: &str,
    ) -> (String, String) {
        let (bytes, sha) = tarball();
        let (status, body) = call(
            context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", name, version, &sha, bytes.len()),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        let id = body["submission"]["id"].as_str().unwrap().to_owned();
        context.store.insert(&upload_key(&id), bytes);
        (id, sha)
    }

    fn complete_path(id: &str) -> String {
        format!("/v1/publish/submissions/{id}/complete")
    }

    #[tokio::test]
    async fn the_archive_goes_where_the_scanner_can_read_and_not_beside_the_metadata() {
        let context = context();
        let (id, _) = submit_and_complete(&context, "acme-crm", "1.0.0").await;
        assert_eq!(upload_key(&id), format!("publish/uploads/{id}.tar.gz"));
        assert_ne!(upload_key(&id), legacy_upload_key(&id));
        assert!(!upload_key(&id).starts_with("publish/submissions/"));
        let (_, body) = call(
            &context,
            "GET",
            &format!("/v1/publish/submissions/{id}"),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(body["upload_key"], upload_key(&id));
    }

    #[tokio::test]
    async fn an_upload_that_went_to_the_old_place_is_brought_over() {
        let context = context();
        let (bytes, sha) = tarball();
        let (_, body) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-crm", "1.0.0", &sha, bytes.len()),
        )
        .await;
        let id = body["submission"]["id"].as_str().unwrap().to_owned();
        context.store.insert(&legacy_upload_key(&id), bytes.clone());
        let (status, body) = call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["status"], "scanning");
        assert_eq!(context.store.read(&upload_key(&id)).unwrap(), bytes);
    }

    #[tokio::test]
    async fn a_dead_queue_is_an_error_and_asking_again_queues_it() {
        let context = context();
        let (id, _) = submit_and_complete(&context, "acme-crm", "1.0.0").await;
        context
            .queue
            .fail
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (status, _) = call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(status, 503);
        let (_, body) = call(
            &context,
            "GET",
            &format!("/v1/publish/submissions/{id}"),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(
            body["status"], "uploading",
            "back to the step that queues it"
        );
        context
            .queue
            .fail
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let (status, _) = call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(context.queue.sent().len(), 1);
    }

    #[tokio::test]
    async fn asking_about_a_scanned_submission_shows_the_decision() {
        let context = context();
        let (id, sha) = submit_and_complete(&context, "acme-crm", "1.0.0").await;
        call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        let path = format!("/v1/publish/submissions/{id}");
        let get = || async {
            call(&context, "GET", &path, Some("token-a"), json!({}))
                .await
                .1
        };
        assert_eq!(get().await["status"], "scanning", "no scan record yet");

        // What the scanner stores: a record of the bytes and a pointer for the submission.
        use crate::scan::record::{
            BaselineOutcome, Layers, SCAN_SCHEMA, ScanPointer, ScanRecord, pointer_key, scan_key,
        };
        use crate::scan::rules::{Class, Finding, ScanReport, Verdict};
        let mut report = ScanReport::empty(&sha);
        report.complete = true;
        report.verdict = Verdict::Reject;
        report.findings = vec![
            Finding::new(
                "malware.signature",
                Class::Block,
                "ClamAV signature Win.Test.EICAR_HDB-1",
            )
            .at("data.txt", None),
        ];
        let record = ScanRecord {
            schema: SCAN_SCHEMA.to_owned(),
            sha256: sha.clone(),
            submission: id.clone(),
            scanned_at: now_iso(),
            scanner: "test".to_owned(),
            engine: Some(crate::scan::rules::engine_info()),
            feeds: Vec::new(),
            layers: Layers {
                clamav: true,
                yara: true,
                osv: true,
            },
            failure: None,
            baseline: BaselineOutcome::None,
            diff: None,
            compare: None,
            report,
        };
        context
            .store
            .insert(&scan_key(&sha), serde_json::to_vec(&record).unwrap());
        let pointer = ScanPointer {
            submission: id.clone(),
            sha256: sha.clone(),
            record_key: scan_key(&sha),
            scanned_at: now_iso(),
        };
        context
            .store
            .insert(&pointer_key(&id), serde_json::to_vec(&pointer).unwrap());

        let body = get().await;
        assert_eq!(body["status"], "rejected");
        assert_eq!(
            body["note"],
            "Rejected by the automatic scan: malware.signature (data.txt)"
        );
        assert_eq!(body["scan"]["decision"]["outcome"], "rejected");
        assert_eq!(body["scan"]["findings"][0]["code"], "malware.signature");
        assert!(
            context
                .audit
                .kinds()
                .contains(&"decision.rejected".to_owned())
        );
        // A rejected version may be submitted again (the same rule as before the scan).
        let (status, _) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-crm", "1.0.0", &sha, 20),
        )
        .await;
        assert_eq!(status, 201);
    }

    #[tokio::test]
    async fn limits_per_day_name_and_publisher_are_enforced_and_audited() {
        let mut context = context();
        context.limits = RateLimits {
            per_day: 3,
            new_names_per_week: 2,
            publisher_slugs: 2,
            ..RateLimits::default()
        };
        let (_, sha) = tarball();
        let submit = |publisher: &'static str, name: &'static str, version: &'static str| {
            let body = new_submission(publisher, name, version, &sha, 20);
            (publisher, body)
        };
        let post = |body: Value| async {
            call(
                &context,
                "POST",
                "/v1/publish/submissions",
                Some("token-a"),
                body,
            )
            .await
        };
        assert_eq!(post(submit("acme", "one", "1.0.0").1).await.0, 201);
        assert_eq!(post(submit("acme", "one", "1.0.1").1).await.0, 201);
        let (status, body) = post(submit("acme", "two", "1.0.0").1).await;
        assert_eq!(status, 201, "{body}");
        let (status, body) = post(submit("acme", "one", "1.0.2").1).await;
        assert_eq!(status, 429, "the fourth in a day: {body}");
        assert!(context.audit.kinds().contains(&"ratelimit.hit".to_owned()));

        let mut context = self::context();
        context.limits = RateLimits {
            new_names_per_week: 2,
            publisher_slugs: 2,
            ..RateLimits::default()
        };
        for (publisher, name, version, expected) in [
            ("acme", "a", "1.0.0", 201),
            ("acme", "b", "1.0.0", 201),
            ("acme", "c", "1.0.0", 429),
            ("acme-two", "a", "2.0.0", 201),
            ("acme-three", "a", "3.0.0", 429),
        ] {
            let body = new_submission(publisher, name, version, &sha, 20);
            let status = call(
                &context,
                "POST",
                "/v1/publish/submissions",
                Some("token-a"),
                body,
            )
            .await
            .0;
            assert_eq!(status, expected, "{publisher} {name}");
        }
    }

    #[test]
    fn limits_come_from_configuration() {
        assert_eq!(RateLimits::from_env_text(None), RateLimits::default());
        assert_eq!(
            RateLimits::from_env_text(Some("{\"per_day\": 5}")).per_day,
            5
        );
        assert_eq!(
            RateLimits::from_env_text(Some("{\"per_day\": 5}")).per_30_days,
            100
        );
        assert_eq!(
            RateLimits::from_env_text(Some("nonsense")),
            RateLimits::default()
        );
    }

    // ---- Regression tests of the independent review of PR 7 (review-pr7-security.md) ----

    fn backdate(context: &TestContext, id: &str, seconds: u64) {
        let key = submission_key(id);
        let mut record: Submission =
            serde_json::from_slice(&context.store.read(&key).unwrap()).unwrap();
        let then = crate::clock::iso_from_unix(now_unix() - seconds);
        record.created_at = then.clone();
        record.updated_at = then;
        context
            .store
            .insert(&key, serde_json::to_vec(&record).unwrap());
    }

    #[tokio::test]
    async fn finding_8_asking_again_queues_a_scanning_submission_only_now_and_then() {
        let context = context();
        let (id, _) = submit_and_complete(&context, "acme-crm", "1.0.0").await;
        let ask = || async {
            call(
                &context,
                "POST",
                &complete_path(&id),
                Some("token-a"),
                json!({}),
            )
            .await
        };
        assert_eq!(ask().await.0, 200);
        assert_eq!(context.queue.sent().len(), 1);
        for _ in 0..20 {
            assert_eq!(ask().await.0, 200);
        }
        assert_eq!(
            context.queue.sent().len(),
            1,
            "twenty more asks queue nothing"
        );
        backdate(&context, &id, REQUEUE_AFTER_SECONDS + 5);
        assert_eq!(ask().await.0, 200);
        assert_eq!(
            context.queue.sent().len(),
            2,
            "a message that may have been lost is sent again"
        );
        assert_eq!(ask().await.0, 200);
        assert_eq!(context.queue.sent().len(), 2);
    }

    #[tokio::test]
    async fn finding_2_a_queued_submission_is_on_the_sweep_list() {
        let context = context();
        let (id, _) = submit_and_complete(&context, "acme-crm", "1.0.0").await;
        call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        let index: crate::reconcile::SweepIndex =
            serde_json::from_slice(&context.store.read(crate::reconcile::SWEEP_KEY).unwrap())
                .unwrap();
        assert_eq!(
            index
                .entries
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            [id.as_str()]
        );
    }

    #[tokio::test]
    async fn finding_12_an_upload_nobody_completed_stops_counting_as_open() {
        let mut context = context();
        context.limits = RateLimits {
            open: 2,
            ..RateLimits::default()
        };
        let (_, sha) = tarball();
        let post = |version: &'static str| {
            let body = new_submission("acme", "acme-crm", version, &sha, 20);
            let context = &context;
            async move {
                call(
                    context,
                    "POST",
                    "/v1/publish/submissions",
                    Some("token-a"),
                    body,
                )
                .await
            }
        };
        let (_, one) = post("1.0.0").await;
        let (_, two) = post("1.0.1").await;
        assert_eq!(post("1.0.2").await.0, 429, "two uploads are open");
        for body in [&one, &two] {
            backdate(
                &context,
                body["submission"]["id"].as_str().unwrap(),
                UPLOAD_ABANDONED_SECONDS + 60,
            );
        }
        assert_eq!(
            post("1.0.2").await.0,
            201,
            "abandoned uploads are not open any more"
        );
    }

    #[tokio::test]
    async fn round2_a_sweep_list_that_cannot_be_written_means_the_submission_is_not_queued() {
        let context = context();
        // The list is there but is not a list this code can read: watching fails.
        context
            .store
            .insert(crate::reconcile::SWEEP_KEY, b"not json".to_vec());
        let (id, _) = submit_and_complete(&context, "acme-crm", "1.0.0").await;
        let (status, _) = call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(status, 503);
        assert!(
            context.queue.sent().is_empty(),
            "nothing is queued for a submission nobody would sweep"
        );
        let (_, body) = call(
            &context,
            "GET",
            &format!("/v1/publish/submissions/{id}"),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!(
            body["status"], "uploading",
            "so asking again goes through the whole step"
        );
        // Once the list works the same ask succeeds.
        context.store.insert(
            crate::reconcile::SWEEP_KEY,
            serde_json::to_vec(&crate::reconcile::SweepIndex::default()).unwrap(),
        );
        let (status, body) = call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        assert_eq!((status, body["status"].as_str()), (200, Some("scanning")));
        assert_eq!(context.queue.sent().len(), 1);
    }

    #[tokio::test]
    async fn round2_asking_again_does_not_move_the_time_the_sweep_counts_from() {
        let context = context();
        let (id, _) = submit_and_complete(&context, "acme-crm", "1.0.0").await;
        call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        let key = submission_key(&id);
        let read =
            || serde_json::from_slice::<Submission>(&context.store.read(&key).unwrap()).unwrap();
        let queued = read().updated_at;
        backdate(&context, &id, REQUEUE_AFTER_SECONDS + 5);
        let old = read().updated_at;
        call(
            &context,
            "POST",
            &complete_path(&id),
            Some("token-a"),
            json!({}),
        )
        .await;
        let after = read();
        assert_eq!(
            after.updated_at, old,
            "the 30 minute rule of the sweep counts from the first queueing"
        );
        assert!(after.requeued_at.is_some());
        let _ = queued;
    }

    // ---- The upload a person approved, as the baseline of an update ----

    /// A catalog that has published `acme-crm` 1.0.0 by the publisher `acme` (statement entry `extra` added).
    async fn catalog_with(extra: Value) -> crate::catalog::Snapshot {
        use crate::catalog::{fixtures::*, load};
        let mut entry = json!({"source": "community", "publisher_slug": "acme"});
        if let (Some(target), Some(source)) = (entry.as_object_mut(), extra.as_object()) {
            for (key, value) in source {
                target.insert(key.clone(), value.clone());
            }
        }
        let entry = plugin_entry("acme-crm", "1.0.0", entry);
        let versions = [Version {
            kind: Kind::Plugin,
            name: "acme-crm",
            version: "1.0.0",
            entry,
        }];
        load(&store_with(&versions, 1), None)
            .await
            .unwrap()
            .unwrap()
    }

    /// Submits `version` (uploaded), completes it with `snapshot` and returns its id and what was queued for it.
    async fn complete_with(
        context: &TestContext,
        snapshot: Option<&crate::catalog::Snapshot>,
        version: &str,
        sha: &str,
    ) -> (String, Option<crate::scan::record::BaselineRef>) {
        let (_, body) = call(
            context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-crm", version, sha, 20),
        )
        .await;
        let id = body["submission"]["id"].as_str().unwrap().to_owned();
        context.store.insert(&upload_key(&id), tarball().0);
        let authorization = Some("Bearer token-a".to_owned());
        let response = handle(
            context,
            snapshot,
            "POST",
            &complete_path(&id),
            authorization.as_deref(),
            b"{}",
        )
        .await;
        assert_eq!(response.status, 200, "{}", response.body_text());
        let sent = context
            .queue
            .sent()
            .into_iter()
            .rev()
            .find(|message| message.id == id)
            .unwrap();
        (id, sent.baseline)
    }

    fn rewrite(context: &TestContext, id: &str, change: impl Fn(&mut Submission)) {
        let key = submission_key(id);
        let mut record: Submission =
            serde_json::from_slice(&context.store.read(&key).unwrap()).unwrap();
        change(&mut record);
        context
            .store
            .insert(&key, serde_json::to_vec(&record).unwrap());
    }

    #[tokio::test]
    async fn the_baseline_of_an_update_is_the_approved_upload_of_the_published_version() {
        let context = context();
        let snapshot = catalog_with(json!({})).await;
        let (_, sha) = tarball();
        // First submission of the plugin: nothing is published by this publisher yet, so no baseline.
        let (first, baseline) = complete_with(&context, None, "1.0.0", &sha).await;
        assert!(baseline.is_none());
        // The version is in the catalog but no approved submission is known (pending): the names are there, the
        // upload is not, and the scan will say there is no baseline.
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
        let baseline = baseline.unwrap();
        assert_eq!(
            (
                baseline.version.as_str(),
                baseline.submission.as_str(),
                baseline.upload_sha256.as_str()
            ),
            ("1.0.0", "", "")
        );
        // The review workflow approved it (the only thing that writes that status): now it is the baseline.
        rewrite(&context, &first, |record| record.status = Status::Approved);
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.2", &sha).await;
        let baseline = baseline.unwrap();
        assert_eq!(
            (baseline.name.as_str(), baseline.version.as_str()),
            ("acme-crm", "1.0.0")
        );
        assert_eq!((baseline.submission, baseline.upload_sha256), (first, sha));
    }

    #[tokio::test]
    async fn an_automatic_version_is_not_the_baseline_and_its_record_does_not_hide_the_human_one() {
        use crate::catalog::{fixtures::*, load};
        assert!(!Status::AutoPublished.is_open());
        assert_eq!(
            serde_json::to_value(Status::AutoPublished).unwrap(),
            "auto_published"
        );
        let entry = |extra: Value| {
            let mut entry = json!({"source": "community", "publisher_slug": "acme"});
            if let (Some(target), Some(source)) = (entry.as_object_mut(), extra.as_object()) {
                for (key, value) in source {
                    target.insert(key.clone(), value.clone());
                }
            }
            plugin_entry("acme-crm", "x", entry)
        };
        // 1.0.0 approved by a person, 1.0.1 published by the automatic path from it.
        let versions = [
            Version {
                kind: Kind::Plugin,
                name: "acme-crm",
                version: "1.0.0",
                entry: entry(json!({})),
            },
            Version {
                kind: Kind::Plugin,
                name: "acme-crm",
                version: "1.0.1",
                entry: entry(json!({"approval": "auto", "base_version": "1.0.0"})),
            },
        ];
        let snapshot = load(&store_with(&versions, 1), None)
            .await
            .unwrap()
            .unwrap();
        let context = context();
        let (_, sha) = tarball();
        let (human, _) = complete_with(&context, None, "0.8.0", &sha).await;
        let (auto, _) = complete_with(&context, None, "0.8.1", &sha).await;
        rewrite(&context, &human, |record| {
            record.status = Status::Approved;
            record.version = "1.0.0".to_owned();
        });
        rewrite(&context, &auto, |record| {
            record.status = Status::AutoPublished;
            record.version = "1.0.1".to_owned();
        });
        // The record of the automatic version can be read (an unknown status would have made the baseline of the
        // whole account unreadable) and is not what the next update is compared with.
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.2", &sha).await;
        let baseline = baseline.unwrap();
        assert_eq!(
            (baseline.version.as_str(), baseline.submission.as_str()),
            ("1.0.0", human.as_str())
        );
        assert_eq!(baseline.upload_sha256, sha);
        // And an automatic record does not count as an open submission of the account.
        let open = [&auto];
        assert!(open.iter().all(|id| {
            let record: Submission =
                serde_json::from_slice(&context.store.read(&submission_key(id)).unwrap()).unwrap();
            !record.status.is_open()
        }));
    }

    #[tokio::test]
    async fn one_record_of_a_status_from_the_future_stops_neither_new_submissions_nor_the_baseline()
    {
        let (_, sha) = tarball();
        let context = context();
        let snapshot = catalog_with(json!({})).await;
        let (approved, _) = complete_with(&context, None, "0.9.0", &sha).await;
        rewrite(&context, &approved, |record| {
            record.status = Status::Approved;
            record.version = "1.0.0".to_owned();
        });
        // Another submission of the account has a status this version does not know.
        let (_, body) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-other", "1.0.0", &sha, 20),
        )
        .await;
        let future = body["submission"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{body}"))
            .to_owned();
        let key = submission_key(&future);
        let mut record: Value = serde_json::from_slice(&context.store.read(&key).unwrap()).unwrap();
        record["status"] = json!("future_status");
        context
            .store
            .insert(&key, serde_json::to_vec(&record).unwrap());
        let read: Submission = serde_json::from_slice(&context.store.read(&key).unwrap()).unwrap();
        assert_eq!(read.status, Status::Unknown);
        assert!(!read.status.is_open());
        // A record of a status from the future that names this very version of the baseline could be a second approved
        // upload of it: no baseline, as for a record that cannot be parsed.
        {
            let context = self::context();
            let (a, _) = complete_with(&context, None, "0.9.0", &sha).await;
            let (b, _) = complete_with(&context, None, "0.9.1", &sha).await;
            rewrite(&context, &a, |record| {
                record.status = Status::Approved;
                record.version = "1.0.0".to_owned();
            });
            let key = submission_key(&b);
            let mut record: Value =
                serde_json::from_slice(&context.store.read(&key).unwrap()).unwrap();
            record["status"] = json!("future_status");
            record["version"] = json!("1.0.0");
            context
                .store
                .insert(&key, serde_json::to_vec(&record).unwrap());
            let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
            assert_eq!(baseline.unwrap().upload_sha256, "");
        }
        // A new submission of the account is accepted (it was a 500)...
        let (status, body) = call(
            &context,
            "POST",
            "/v1/publish/submissions",
            Some("token-a"),
            new_submission("acme", "acme-third", "1.0.0", &sha, 20),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        // ...and the baseline of the other plugin is still the approved upload (it was none).
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
        let baseline = baseline.unwrap();
        assert_eq!(
            (
                baseline.submission.as_str(),
                baseline.upload_sha256.as_str()
            ),
            (approved.as_str(), sha.as_str())
        );
    }

    #[tokio::test]
    async fn an_ambiguous_or_contradicted_approval_is_no_baseline() {
        let (_, sha) = tarball();
        let other = "c".repeat(64);
        // Two approved submissions of 1.0.0 with different bytes are not guessed at; the same bytes twice are fine.
        let context = context();
        let snapshot = catalog_with(json!({})).await;
        let (a, _) = complete_with(&context, None, "0.9.0", &sha).await;
        let (b, _) = complete_with(&context, None, "0.9.1", &sha).await;
        for id in [&a, &b] {
            rewrite(&context, id, |record| {
                record.status = Status::Approved;
                record.version = "1.0.0".to_owned();
            });
        }
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
        assert_eq!(baseline.unwrap().upload_sha256, sha, "the same bytes twice");
        rewrite(&context, &b, |record| record.sha256 = other.clone());
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.2", &sha).await;
        assert_eq!(
            baseline.unwrap().upload_sha256,
            "",
            "two different uploads approved for one version"
        );

        // The signed statement may carry the upload's sha256: when it does it has to agree.
        let context = self::context();
        let (approved, _) = complete_with(&context, None, "0.9.0", &sha).await;
        rewrite(&context, &approved, |record| {
            record.status = Status::Approved;
            record.version = "1.0.0".to_owned();
        });
        let agreeing = catalog_with(json!({"upload_sha256": sha})).await;
        let (_, baseline) = complete_with(&context, Some(&agreeing), "1.0.1", &sha).await;
        assert_eq!(baseline.unwrap().upload_sha256, sha);
        let contradicting = catalog_with(json!({"upload_sha256": other})).await;
        let (_, baseline) = complete_with(&context, Some(&contradicting), "1.0.2", &sha).await;
        assert_eq!(
            baseline.unwrap().upload_sha256,
            "",
            "the record of the account contradicts the signed statement"
        );

        // Another publisher's submission of that name and version is not this publisher's baseline.
        let context = self::context();
        let (foreign, _) = complete_with(&context, None, "0.9.0", &sha).await;
        rewrite(&context, &foreign, |record| {
            record.status = Status::Approved;
            record.version = "1.0.0".to_owned();
            record.publisher = "someone-else".to_owned();
        });
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
        assert_eq!(baseline.unwrap().submission, "");
    }

    #[tokio::test]
    async fn a_record_that_cannot_be_parsed_is_skipped_and_stops_neither_submissions_nor_other_baselines()
     {
        let (_, sha) = tarball();
        let snapshot = catalog_with(json!({})).await;
        let wrong_type = |name: &str, version: &str| {
            serde_json::to_vec(&json!({"id": "x", "name": name, "version": version, "size_bytes": "big", "status": "approved"}))
                .unwrap()
        };
        // Two forms: not JSON at all, and JSON of the wrong shape (a field of the wrong type). Another plugin's name
        // (or none) is skipped; the baseline of acme-crm stays.
        for (form, bytes) in [
            ("not json", b"not json".to_vec()),
            ("wrong type", wrong_type("acme-other", "1.0.0")),
        ] {
            let context = context();
            let (a, _) = complete_with(&context, None, "0.9.0", &sha).await;
            let (b, _) = complete_with(&context, None, "0.9.1", &sha).await;
            rewrite(&context, &a, |record| {
                record.status = Status::Approved;
                record.version = "1.0.0".to_owned();
            });
            context.store.insert(&submission_key(&b), bytes);
            // A new submission of the account is accepted (it was a 500), and the baseline of the plugin is the one.
            let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
            let baseline = baseline.unwrap();
            assert_eq!(
                (
                    baseline.submission.as_str(),
                    baseline.upload_sha256.as_str()
                ),
                (a.as_str(), sha.as_str()),
                "{form}"
            );
        }
        // The unreadable record is the only candidate (it was the approved one): no baseline, a person reads it all.
        for bytes in [b"not json".to_vec(), wrong_type("acme-crm", "1.0.0")] {
            let context = context();
            let (a, _) = complete_with(&context, None, "0.9.0", &sha).await;
            context.store.insert(&submission_key(&a), bytes);
            let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
            let baseline = baseline.unwrap();
            assert_eq!(
                (
                    baseline.submission.as_str(),
                    baseline.upload_sha256.as_str()
                ),
                ("", "")
            );
        }
        // A record that cannot be parsed but names this very version could be a second approved upload of it: no
        // guessing from the readable one.
        let context = context();
        let (a, _) = complete_with(&context, None, "0.9.0", &sha).await;
        let (b, _) = complete_with(&context, None, "0.9.1", &sha).await;
        rewrite(&context, &a, |record| {
            record.status = Status::Approved;
            record.version = "1.0.0".to_owned();
        });
        context
            .store
            .insert(&submission_key(&b), wrong_type("acme-crm", "1.0.0"));
        let (_, baseline) = complete_with(&context, Some(&snapshot), "1.0.1", &sha).await;
        assert_eq!(baseline.unwrap().upload_sha256, "");
    }
}
