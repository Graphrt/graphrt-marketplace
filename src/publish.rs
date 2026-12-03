//! The publisher API (`/v1/publish/...`): third-party publishers sign in with their graphrt collab account and
//! submit plugin versions for review (marketplace plan, M4, with the owner's choices of 2026-12-03).
//!
//! - **Publisher**: any collab account may claim a publisher slug (`acme`) with its first submission. The slug is
//!   `pending` until Graphrt approves it at that submission's review; nobody else can claim it meanwhile.
//! - **Name**: the first account to submit a plugin name owns it; official names are refused.
//! - **Submission**: the API records it and answers with a presigned S3 upload (exact size and sha256) into a
//!   quarantine that is never served. After the upload, `complete` checks size and sha256 and queues it
//!   (`pending`). graphrt-plugins' review workflow opens a draft pull request for it (`in_review`); Graphrt
//!   reviews, merges or closes it (`approved` / `rejected`), and the release workflow re-packs and signs what
//!   was reviewed (D12: Graphrt signs, publisher keys are never trusted).
//!
//! Records live under `v1/publish/` of the bucket, the only place the Lambda's role may write:
//! `publishers/<slug>.json`, `names/<name>.json`, `accounts/<sha256 of the account id>.json`,
//! `submissions/<id>.json` and the upload `submissions/<id>.tar.gz`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::{Body, Response};
use crate::catalog::Snapshot;
use crate::identity::{Account, AuthError, Identity};
use crate::model::{Kind, sha256_hex};
use crate::store::{PublishStore, WriteCondition, WriteError};

/// Largest upload (a plugin tarball with its npm dependencies).
pub const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;
/// Submissions one account may have waiting (uploading, pending or in review).
pub const MAX_OPEN_SUBMISSIONS: usize = 10;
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
    /// Uploaded and checked, waiting for the review workflow.
    Pending,
    /// A draft pull request is open for it.
    InReview,
    Approved,
    Rejected,
}

impl Status {
    fn is_open(self) -> bool {
        matches!(self, Status::Uploading | Status::Pending | Status::InReview)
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
pub struct PublishContext<S, I> {
    pub store: S,
    pub identity: I,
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

fn now_iso() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    iso_from_unix(seconds)
}

/// `YYYY-MM-DDTHH:MM:SSZ` (civil from days, Howard Hinnant).
fn iso_from_unix(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let rest = seconds % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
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

fn submission_key(id: &str) -> String {
    format!("publish/submissions/{id}.json")
}

/// Where the upload of a submission goes (never served: only `v1/blobs/` is).
pub fn upload_key(id: &str) -> String {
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
pub async fn handle<S: PublishStore, I: Identity>(
    context: &PublishContext<S, I>,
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
        ("GET", ["submissions"]) => list_submissions(context, &account).await,
        ("POST", ["submissions"]) => create_submission(context, snapshot, &account, body).await,
        ("GET", ["submissions", id]) => get_submission(context, &account, id)
            .await
            .map(|submission| ok(200, json!(submission))),
        ("POST", ["submissions", id, "complete"]) => {
            complete_submission(context, &account, id).await
        }
        (_, ["me"] | ["submissions"] | ["submissions", _] | ["submissions", _, "complete"]) => {
            Err(error(405, "method not allowed"))
        }
        _ => Err(error(404, "not found")),
    };
    result.unwrap_or_else(|response| response)
}

async fn account_index<S: PublishStore, I>(
    context: &PublishContext<S, I>,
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

async fn me<S: PublishStore, I>(
    context: &PublishContext<S, I>,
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

async fn list_submissions<S: PublishStore, I>(
    context: &PublishContext<S, I>,
    account: &Account,
) -> Result<Response, Response> {
    let (index, _) = account_index(context, account).await?;
    let mut submissions = Vec::new();
    for id in index.submissions.iter().rev() {
        if let Some((submission, _)) =
            read_json::<S, Submission>(&context.store, &submission_key(id)).await?
        {
            submissions.push(submission);
        }
    }
    Ok(ok(200, json!({ "submissions": submissions })))
}

async fn get_submission<S: PublishStore, I>(
    context: &PublishContext<S, I>,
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

async fn create_submission<S: PublishStore, I>(
    context: &PublishContext<S, I>,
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
    claim_publisher(context, account, &request, &now).await?;
    claim_name(context, account, &request).await?;

    let (mut index, index_etag) = account_index(context, account).await?;
    let mut open = 0;
    for id in &index.submissions {
        if let Some((existing, _)) =
            read_json::<S, Submission>(&context.store, &submission_key(id)).await?
        {
            if existing.status.is_open() {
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
        }
    }
    if open >= MAX_OPEN_SUBMISSIONS {
        return Err(error(
            429,
            format!("at most {MAX_OPEN_SUBMISSIONS} submissions may wait for review at a time"),
        ));
    }

    let submission = Submission {
        id: new_submission_id(account, &request.name),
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

async fn claim_publisher<S: PublishStore, I>(
    context: &PublishContext<S, I>,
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

async fn claim_name<S: PublishStore, I>(
    context: &PublishContext<S, I>,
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

async fn complete_submission<S: PublishStore, I>(
    context: &PublishContext<S, I>,
    account: &Account,
    id: &str,
) -> Result<Response, Response> {
    let submission = get_submission(context, account, id).await?;
    let Some((_, etag)) = read_json::<S, Submission>(&context.store, &submission_key(id)).await?
    else {
        return Err(error(404, format!("no submission `{id}`")));
    };
    if submission.status != Status::Uploading {
        return Ok(ok(200, json!(submission)));
    }
    let info = context
        .store
        .head(&upload_key(id))
        .await
        .map_err(|failure| error(503, failure.to_string()))?;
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
        status: Status::Pending,
        updated_at: now_iso(),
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
    Ok(ok(200, json!(queued)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::identity::FixedIdentity;
    use crate::store::SharedMemoryStore;
    use sha2::{Digest, Sha256};

    fn context() -> PublishContext<SharedMemoryStore, FixedIdentity> {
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
        }
    }

    async fn call(
        context: &PublishContext<SharedMemoryStore, FixedIdentity>,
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
        assert_eq!(body["status"], "pending");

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

    #[test]
    fn times_are_utc() {
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_from_unix(1_796_169_600), "2026-12-02T00:00:00Z");
        assert_eq!(iso_from_unix(951_868_801), "2000-03-01T00:00:01Z");
    }
}
