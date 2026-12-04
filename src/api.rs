//! The public read-only API (`/v1/...`), as a pure function of the loaded catalog. See docs/api.md.
//!
//! Every signed document goes out as the exact signed text plus its signature; anything outside them (`total`,
//! ordering, `next_cursor`) is unverified data that clients must never use to decide what to install.

use std::collections::HashMap;

use serde_json::{Value, json};

use crate::catalog::{Listing, Release, Snapshot};
use crate::model::{Channel, Kind};

pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 200;
const MAX_QUERY_CHARS: usize = 200;

/// Cache lifetimes sent as `Cache-Control: public, max-age=<n>` (CloudFront honours them).
pub const HEAD_MAX_AGE: u32 = 60;
pub const LIST_MAX_AGE: u32 = 300;
pub const VERSION_MAX_AGE: u32 = 3600;
pub const ERROR_MAX_AGE: u32 = 10;

#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub status: u16,
    pub max_age: u32,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    Json(Value),
    /// Already serialised JSON (the stored signed head, served byte for byte).
    Raw(String),
}

impl Response {
    fn json(status: u16, max_age: u32, body: Value) -> Self {
        Self {
            status,
            max_age,
            body: Body::Json(body),
        }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, ERROR_MAX_AGE, json!({"error": message.into()}))
    }

    pub fn body_text(&self) -> String {
        match &self.body {
            Body::Json(value) => value.to_string(),
            Body::Raw(text) => text.clone(),
        }
    }
}

/// Answers one request. `snapshot` is `None` until the first head is published.
pub fn handle(
    snapshot: Option<&Snapshot>,
    method: &str,
    path: &str,
    query: &HashMap<String, String>,
) -> Response {
    if method != "GET" && method != "HEAD" {
        return Response::error(405, "the marketplace API is read only");
    }
    let segments: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.first() != Some(&"v1") {
        return Response::error(404, "not found; the API is under /v1");
    }
    let rest = &segments[1..];
    if rest == ["healthz"] {
        return health(snapshot);
    }
    if rest == ["search"] {
        return Response::error(405, "search takes a POST with a JSON body, see docs/api.md");
    }
    let Some(snapshot) = snapshot else {
        return Response::error(503, "no marketplace head is published yet");
    };
    match rest {
        ["head"] => match serde_json::to_string(&snapshot.signed_head) {
            Ok(text) => Response {
                status: 200,
                max_age: HEAD_MAX_AGE,
                body: Body::Raw(text),
            },
            Err(error) => Response::error(500, error.to_string()),
        },
        ["stats"] => stats_overview(snapshot),
        ["publishers", slug] => publisher_page(snapshot, slug),
        [section] => match kind_of(section) {
            Some(kind) => list(snapshot, kind, query),
            None => Response::error(404, "not found"),
        },
        [section, name, "stats"] => match kind_of(section) {
            Some(kind) => stats_of(snapshot, kind, name),
            None => Response::error(404, "not found"),
        },
        [section, name] => match kind_of(section) {
            Some(kind) => versions(snapshot, kind, name),
            None => Response::error(404, "not found"),
        },
        [section, name, version] => match kind_of(section) {
            Some(kind) => one_version(snapshot, kind, name, version),
            None => Response::error(404, "not found"),
        },
        _ => Response::error(404, "not found"),
    }
}

fn kind_of(section: &str) -> Option<Kind> {
    match section {
        "plugins" => Some(Kind::Plugin),
        "skills" => Some(Kind::Skill),
        _ => None,
    }
}

fn health(snapshot: Option<&Snapshot>) -> Response {
    let body = match snapshot {
        None => json!({"ok": true, "version": env!("CARGO_PKG_VERSION"), "seq": null}),
        Some(snapshot) => json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "seq": snapshot.head.seq,
            "generated_at": snapshot.head.generated_at,
            "expires_at": snapshot.head.expires_at,
            "plugins": snapshot.listings_of(Kind::Plugin).count(),
            "skills": snapshot.listings_of(Kind::Skill).count(),
            "dropped": snapshot.dropped.len(),
        }),
    };
    Response::json(200, ERROR_MAX_AGE, body)
}

pub(crate) fn release_json(release: &Release) -> Value {
    json!({
        "kind": release.kind.as_str(),
        "name": release.name,
        "version": release.version,
        "channel": release.channel,
        "yanked": release.yanked,
        "statement": release.signed.statement,
        "signature": release.signed.signature,
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Sort {
    Relevance,
    Name,
    Published,
    Downloads,
}

pub(crate) struct Filters {
    query: Option<String>,
    pub(crate) channel: Channel,
    status: Option<String>,
    source: Option<String>,
    tos_risk: Option<String>,
    permission: Option<String>,
    platform: Option<String>,
    app_version: Option<semver::Version>,
    include_yanked: bool,
    sort: Sort,
    limit: usize,
    offset: usize,
}

pub(crate) fn parse_filters(query: &HashMap<String, String>) -> Result<Filters, String> {
    let text = |key: &str| {
        query
            .get(key)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let search = text("q").map(|value| value.to_lowercase());
    if search
        .as_ref()
        .is_some_and(|value| value.chars().count() > MAX_QUERY_CHARS)
    {
        return Err(format!("q is longer than {MAX_QUERY_CHARS} characters"));
    }
    let channel = match text("channel") {
        None => Channel::Stable,
        Some(value) => Channel::parse(&value)
            .ok_or_else(|| format!("unknown channel `{value}` (stable, beta)"))?,
    };
    let sort = match text("sort").as_deref() {
        None if search.is_some() => Sort::Relevance,
        None | Some("name") => Sort::Name,
        Some("relevance") => Sort::Relevance,
        Some("published") => Sort::Published,
        Some("downloads") => Sort::Downloads,
        Some(other) => {
            return Err(format!(
                "unknown sort `{other}` (relevance, name, published, downloads)"
            ));
        }
    };
    let limit = match text("limit") {
        None => DEFAULT_LIMIT,
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=MAX_LIMIT).contains(limit))
            .ok_or_else(|| format!("limit must be 1 to {MAX_LIMIT}"))?,
    };
    let offset = match text("cursor") {
        None => 0,
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| "cursor is not one this API returned".to_owned())?,
    };
    let app_version = match text("app_version") {
        None => None,
        Some(value) => Some(
            semver::Version::parse(&value)
                .map_err(|_| format!("app_version `{value}` is not semver"))?,
        ),
    };
    Ok(Filters {
        query: search,
        channel,
        status: text("status"),
        source: text("source"),
        tos_risk: text("tos_risk"),
        permission: text("permission"),
        platform: text("platform"),
        app_version,
        include_yanked: text("include_yanked").as_deref() == Some("true"),
        sort,
        limit,
        offset,
    })
}

/// 0 = no match; higher is better.
fn relevance(release: &Release, query: &str) -> u32 {
    let name = release.name.to_lowercase();
    let display_name = release.display_name.to_lowercase();
    if name == query || display_name == query {
        return 100;
    }
    if name.starts_with(query) || display_name.starts_with(query) {
        return 80;
    }
    if name.contains(query) || display_name.contains(query) {
        return 60;
    }
    let description = release.description.to_lowercase();
    if description.contains(query) {
        return 40;
    }
    let words: Vec<&str> = query.split_whitespace().collect();
    if words.len() > 1
        && words.iter().all(|word| {
            name.contains(word) || display_name.contains(word) || description.contains(word)
        })
    {
        return 20;
    }
    0
}

pub(crate) fn matches(release: &Release, filters: &Filters) -> bool {
    let same = |wanted: &Option<String>, actual: &Option<String>| {
        wanted
            .as_ref()
            .is_none_or(|wanted| actual.as_deref() == Some(wanted.as_str()))
    };
    same(&filters.status, &release.status)
        && same(&filters.source, &release.source)
        && same(&filters.tos_risk, &release.tos_risk)
        && filters
            .permission
            .as_ref()
            .is_none_or(|permission| release.permissions.iter().any(|held| held == permission))
        && filters.platform.as_ref().is_none_or(|platform| {
            release.platforms.is_empty() || release.platforms.iter().any(|built| built == platform)
        })
        && filters.app_version.as_ref().is_none_or(|app| {
            release
                .min_app_version
                .as_ref()
                .is_none_or(|needed| needed <= app)
        })
        && (filters.include_yanked || release.yanked.is_none())
}

fn stats_section(kind: Kind) -> &'static str {
    match kind {
        Kind::Plugin => "plugins",
        Kind::Skill => "skills",
    }
}

fn stats_entry<'a>(snapshot: &'a Snapshot, kind: Kind, name: &str) -> Option<&'a Value> {
    snapshot.stats.as_ref()?.get(stats_section(kind))?.get(name)
}

/// `(last_30_days, total)`, for sorting by downloads.
fn download_counts(snapshot: &Snapshot, kind: Kind, name: &str) -> (u64, u64) {
    let entry = stats_entry(snapshot, kind, name);
    let number = |field: &str| {
        entry
            .and_then(|entry| entry.get(field))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    (number("last_30_days"), number("total"))
}

/// The download counts a list item carries (unsigned display data), or null without statistics.
pub(crate) fn downloads_json(snapshot: &Snapshot, kind: Kind, name: &str) -> Value {
    match stats_entry(snapshot, kind, name) {
        None => Value::Null,
        Some(entry) => json!({
            "total": entry.get("total").cloned().unwrap_or(Value::Null),
            "last_7_days": entry.get("last_7_days").cloned().unwrap_or(Value::Null),
            "last_30_days": entry.get("last_30_days").cloned().unwrap_or(Value::Null),
        }),
    }
}

/// `GET /v1/stats`: the download counts of every plugin and skill, without versions or days.
fn stats_overview(snapshot: &Snapshot) -> Response {
    let Some(stats) = &snapshot.stats else {
        return Response::error(404, "no download statistics are published yet");
    };
    let section = |kind: Kind| -> Value {
        let names = stats.get(stats_section(kind)).and_then(Value::as_object);
        Value::Object(
            names
                .map(|names| {
                    names
                        .keys()
                        .map(|name| (name.clone(), downloads_json(snapshot, kind, name)))
                        .collect()
                })
                .unwrap_or_default(),
        )
    };
    Response::json(
        200,
        LIST_MAX_AGE,
        json!({
            "generated_at": stats.get("generated_at").cloned().unwrap_or(Value::Null),
            "since": stats.get("since").cloned().unwrap_or(Value::Null),
            "plugins": section(Kind::Plugin),
            "skills": section(Kind::Skill),
        }),
    )
}

/// `GET /v1/plugins/<name>/stats`: total, last 7 and 30 days, versions with platforms, and days.
fn stats_of(snapshot: &Snapshot, kind: Kind, name: &str) -> Response {
    if snapshot.listing(kind, name).is_none() {
        return Response::error(404, format!("no {} named `{name}`", kind.as_str()));
    }
    let Some(stats) = &snapshot.stats else {
        return Response::error(404, "no download statistics are published yet");
    };
    let entry = stats_entry(snapshot, kind, name).cloned().unwrap_or_else(
        || json!({"total": 0, "last_7_days": 0, "last_30_days": 0, "versions": {}, "daily": []}),
    );
    Response::json(
        200,
        LIST_MAX_AGE,
        json!({
            "kind": kind.as_str(),
            "name": name,
            "generated_at": stats.get("generated_at").cloned().unwrap_or(Value::Null),
            "since": stats.get("since").cloned().unwrap_or(Value::Null),
            "downloads": entry,
        }),
    )
}

/// `GET /v1/publishers/<slug>`: a publisher's name and the current stable version of each of its plugins, with
/// download counts. Built from the signed statements (`publisher_slug`, `publisher`); official plugins are `graphrt`.
fn publisher_page(snapshot: &Snapshot, slug: &str) -> Response {
    let releases: Vec<(&Listing, &Release)> = snapshot
        .listings_of(Kind::Plugin)
        .filter_map(|listing| {
            listing
                .current(Channel::Stable)
                .map(|release| (listing, release.as_ref()))
        })
        .filter(|(_, release)| {
            release.publisher_slug.as_deref() == Some(slug) && release.yanked.is_none()
        })
        .collect();
    if releases.is_empty() {
        return Response::error(404, format!("no publisher `{slug}` with listed plugins"));
    }
    let display_name = releases
        .iter()
        .find_map(|(_, release)| release.publisher.clone())
        .unwrap_or_else(|| slug.to_owned());
    let total: u64 = releases
        .iter()
        .map(|(listing, _)| download_counts(snapshot, Kind::Plugin, &listing.name).1)
        .sum();
    let items: Vec<Value> = releases
        .iter()
        .map(|(listing, release)| {
            let mut item = release_json(release);
            item["deprecated"] = listing.deprecated.clone().unwrap_or(Value::Null);
            item["downloads"] = downloads_json(snapshot, Kind::Plugin, &listing.name);
            item
        })
        .collect();
    Response::json(
        200,
        LIST_MAX_AGE,
        json!({"seq": snapshot.head.seq, "slug": slug, "display_name": display_name, "plugins": items.len(), "downloads": total, "items": items}),
    )
}

fn list(snapshot: &Snapshot, kind: Kind, query: &HashMap<String, String>) -> Response {
    let filters = match parse_filters(query) {
        Ok(filters) => filters,
        Err(message) => return Response::error(400, message),
    };
    let mut hits: Vec<(u32, &Listing, &Release)> = snapshot
        .listings_of(kind)
        .filter_map(|listing| {
            listing
                .current(filters.channel)
                .map(|release| (listing, release.as_ref()))
        })
        .filter(|(_, release)| matches(release, &filters))
        .filter_map(|(listing, release)| match &filters.query {
            None => Some((0, listing, release)),
            Some(query) => Some(relevance(release, query))
                .filter(|score| *score > 0)
                .map(|score| (score, listing, release)),
        })
        .collect();
    match filters.sort {
        Sort::Name => hits.sort_by(|left, right| left.2.name.cmp(&right.2.name)),
        Sort::Published => hits.sort_by(|left, right| {
            right
                .2
                .published_at
                .cmp(&left.2.published_at)
                .then_with(|| left.2.name.cmp(&right.2.name))
        }),
        Sort::Downloads => hits.sort_by(|left, right| {
            let key = |release: &Release| download_counts(snapshot, kind, &release.name);
            let (left_counts, right_counts) = (key(left.2), key(right.2));
            right_counts
                .cmp(&left_counts)
                .then_with(|| left.2.name.cmp(&right.2.name))
        }),
        Sort::Relevance => hits.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| left.2.name.cmp(&right.2.name))
        }),
    }
    let total = hits.len();
    let page: Vec<Value> = hits
        .iter()
        .skip(filters.offset)
        .take(filters.limit)
        .map(|(_, listing, release)| {
            let mut item = release_json(release);
            item["deprecated"] = listing.deprecated.clone().unwrap_or(Value::Null);
            item["downloads"] = downloads_json(snapshot, kind, &listing.name);
            item
        })
        .collect();
    let next = filters.offset.saturating_add(filters.limit);
    Response::json(
        200,
        LIST_MAX_AGE,
        json!({"seq": snapshot.head.seq, "total": total, "items": page, "next_cursor": (next < total).then(|| next.to_string())}),
    )
}

fn versions(snapshot: &Snapshot, kind: Kind, name: &str) -> Response {
    let Some(listing) = snapshot.listing(kind, name) else {
        return Response::error(404, format!("no {} named `{name}`", kind.as_str()));
    };
    Response::json(
        200,
        LIST_MAX_AGE,
        json!({
            "seq": snapshot.head.seq,
            "kind": kind.as_str(),
            "name": listing.name,
            "stable": listing.stable,
            "beta": listing.beta,
            "deprecated": listing.deprecated,
            "versions": listing.versions.iter().map(|release| release_json(release)).collect::<Vec<_>>(),
        }),
    )
}

fn one_version(snapshot: &Snapshot, kind: Kind, name: &str, version: &str) -> Response {
    let found = snapshot.listing(kind, name).and_then(|listing| {
        listing
            .versions
            .iter()
            .find(|release| release.version == version)
    });
    match found {
        Some(release) => Response::json(200, VERSION_MAX_AGE, release_json(release)),
        None => Response::error(404, format!("no {} `{name}@{version}`", kind.as_str())),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::catalog::fixtures::*;
    use crate::catalog::load;

    async fn snapshot() -> Snapshot {
        let store = store_with(
            &[
                Version {
                    kind: Kind::Plugin,
                    name: "duckdb",
                    version: "0.1.0",
                    entry: plugin_entry(
                        "duckdb",
                        "0.1.0",
                        json!({"platforms": {"linux-x64": {}, "darwin-arm64": {}}}),
                    ),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "duckdb",
                    version: "0.1.1",
                    entry: plugin_entry(
                        "duckdb",
                        "0.1.1",
                        json!({"platforms": {"linux-x64": {}, "darwin-arm64": {}}}),
                    ),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "duckdb",
                    version: "0.2.0-beta.1",
                    entry: plugin_entry("duckdb", "0.2.0-beta.1", json!({})),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "slack",
                    version: "0.2.0",
                    entry: plugin_entry(
                        "slack",
                        "0.2.0",
                        json!({"description": "Send messages to channels", "permissions": {"network": [], "secrets": []}, "status": "stable"}),
                    ),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "web-browser",
                    version: "0.2.2",
                    entry: plugin_entry(
                        "web-browser",
                        "0.2.2",
                        json!({"tos_risk": "high", "min_app_version": "0.9.0", "source": "community"}),
                    ),
                },
                Version {
                    kind: Kind::Skill,
                    name: "writer",
                    version: "0.1.0",
                    entry: json!({"name": "writer", "version": "0.1.0", "description": "Writes"}),
                },
            ],
            42,
        );
        load(&store, None).await.unwrap().unwrap()
    }

    fn get(snapshot: &Snapshot, path: &str, query: &[(&str, &str)]) -> (u16, Value) {
        let query = query
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        let response = handle(Some(snapshot), "GET", path, &query);
        (
            response.status,
            serde_json::from_str(&response.body_text()).unwrap(),
        )
    }

    fn names(body: &Value) -> Vec<String> {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                format!(
                    "{}@{}",
                    item["name"].as_str().unwrap(),
                    item["version"].as_str().unwrap()
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn head_is_served_byte_for_byte() {
        let snapshot = snapshot().await;
        let response = handle(Some(&snapshot), "GET", "/v1/head", &HashMap::new());
        assert_eq!(response.status, 200);
        assert_eq!(response.max_age, HEAD_MAX_AGE);
        let served: crate::model::SignedHead = serde_json::from_str(&response.body_text()).unwrap();
        assert_eq!(served, snapshot.signed_head);
    }

    #[test]
    fn before_the_first_publish_only_health_answers() {
        assert_eq!(handle(None, "GET", "/v1/head", &HashMap::new()).status, 503);
        assert_eq!(
            handle(None, "GET", "/v1/healthz", &HashMap::new()).status,
            200
        );
    }

    #[tokio::test]
    async fn lists_the_stable_pointer_of_each_plugin_by_name() {
        let snapshot = snapshot().await;
        let (status, body) = get(&snapshot, "/v1/plugins", &[]);
        assert_eq!(status, 200);
        assert_eq!(
            names(&body),
            ["duckdb@0.1.1", "slack@0.2.0", "web-browser@0.2.2"]
        );
        assert_eq!(body["seq"], 42);
        assert!(
            body["items"][0]["statement"]
                .as_str()
                .unwrap()
                .contains("graphrt.release/1")
        );
    }

    #[tokio::test]
    async fn the_beta_channel_shows_betas_and_falls_back_to_stable() {
        let snapshot = snapshot().await;
        let (_, body) = get(&snapshot, "/v1/plugins", &[("channel", "beta")]);
        assert_eq!(
            names(&body),
            ["duckdb@0.2.0-beta.1", "slack@0.2.0", "web-browser@0.2.2"]
        );
    }

    #[tokio::test]
    async fn search_ranks_name_matches_before_description_matches() {
        let snapshot = snapshot().await;
        let (_, body) = get(&snapshot, "/v1/plugins", &[("q", "Slack")]);
        assert_eq!(names(&body), ["slack@0.2.0"]);
        let (_, body) = get(&snapshot, "/v1/plugins", &[("q", "messages")]);
        assert_eq!(names(&body), ["slack@0.2.0"]);
        let (_, body) = get(&snapshot, "/v1/plugins", &[("q", "nothing like this")]);
        assert_eq!(body["total"], 0);
    }

    #[tokio::test]
    async fn filters_combine() {
        let snapshot = snapshot().await;
        assert_eq!(
            names(&get(&snapshot, "/v1/plugins", &[("tos_risk", "high")]).1),
            ["web-browser@0.2.2"]
        );
        assert_eq!(
            names(&get(&snapshot, "/v1/plugins", &[("permission", "secrets")]).1),
            ["slack@0.2.0"]
        );
        assert_eq!(
            names(&get(&snapshot, "/v1/plugins", &[("app_version", "0.5.0")]).1),
            ["duckdb@0.1.1", "slack@0.2.0"]
        );
        // A plugin with per-platform builds is listed only for those platforms; one without lists everywhere.
        assert_eq!(
            names(&get(&snapshot, "/v1/plugins", &[("platform", "win32-x64")]).1),
            ["slack@0.2.0", "web-browser@0.2.2"]
        );
        assert_eq!(
            names(
                &get(
                    &snapshot,
                    "/v1/plugins",
                    &[("source", "community"), ("status", "beta")]
                )
                .1
            ),
            ["web-browser@0.2.2"]
        );
    }

    #[tokio::test]
    async fn pages_with_a_cursor() {
        let snapshot = snapshot().await;
        let (_, first) = get(&snapshot, "/v1/plugins", &[("limit", "2")]);
        assert_eq!(names(&first), ["duckdb@0.1.1", "slack@0.2.0"]);
        assert_eq!(first["total"], 3);
        let cursor = first["next_cursor"].as_str().unwrap().to_owned();
        let (_, second) = get(
            &snapshot,
            "/v1/plugins",
            &[("limit", "2"), ("cursor", &cursor)],
        );
        assert_eq!(names(&second), ["web-browser@0.2.2"]);
        assert!(second["next_cursor"].is_null());
    }

    #[tokio::test]
    async fn bad_parameters_are_400() {
        let snapshot = snapshot().await;
        for query in [
            [("limit", "0")],
            [("limit", "1000")],
            [("channel", "nightly")],
            [("sort", "random")],
            [("app_version", "x")],
            [("cursor", "-1")],
        ] {
            assert_eq!(get(&snapshot, "/v1/plugins", &query).0, 400, "{query:?}");
        }
    }

    #[tokio::test]
    async fn every_version_of_a_plugin_and_one_version() {
        let snapshot = snapshot().await;
        let (status, body) = get(&snapshot, "/v1/plugins/duckdb", &[]);
        assert_eq!(status, 200);
        let versions: Vec<&str> = body["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["version"].as_str().unwrap())
            .collect();
        assert_eq!(versions, ["0.2.0-beta.1", "0.1.1", "0.1.0"]);
        assert_eq!(body["stable"], "0.1.1");
        let (status, body) = get(&snapshot, "/v1/plugins/duckdb/0.1.0", &[]);
        assert_eq!(status, 200);
        assert_eq!(body["version"], "0.1.0");
        assert_eq!(get(&snapshot, "/v1/plugins/duckdb/9.9.9", &[]).0, 404);
        assert_eq!(get(&snapshot, "/v1/plugins/nope", &[]).0, 404);
    }

    #[tokio::test]
    async fn skills_are_their_own_section() {
        let snapshot = snapshot().await;
        assert_eq!(
            names(&get(&snapshot, "/v1/skills", &[]).1),
            ["writer@0.1.0"]
        );
        assert_eq!(get(&snapshot, "/v1/skills/duckdb", &[]).0, 404);
    }

    #[tokio::test]
    async fn writes_and_unknown_paths_are_refused() {
        let snapshot = snapshot().await;
        assert_eq!(
            handle(Some(&snapshot), "POST", "/v1/plugins", &HashMap::new()).status,
            405
        );
        assert_eq!(
            handle(Some(&snapshot), "GET", "/v2/plugins", &HashMap::new()).status,
            404
        );
        assert_eq!(
            handle(Some(&snapshot), "GET", "/v1/themes", &HashMap::new()).status,
            404
        );
    }

    async fn snapshot_with_stats() -> Snapshot {
        let mut store = store_with(
            &[
                Version {
                    kind: Kind::Plugin,
                    name: "duckdb",
                    version: "0.1.1",
                    entry: plugin_entry("duckdb", "0.1.1", json!({})),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "slack",
                    version: "0.2.0",
                    entry: plugin_entry("slack", "0.2.0", json!({})),
                },
            ],
            3,
        );
        let stats = json!({"schema": "graphrt.stats/1", "generated_at": "2026-12-03T00:40:00Z", "since": "2026-12-02",
            "plugins": {"slack": {"total": 90, "last_7_days": 9, "last_30_days": 40, "versions": {"0.2.0": {"total": 90, "platforms": {"any": 90}}},
                                  "daily": [{"date": "2026-12-03", "count": 9}]},
                        "duckdb": {"total": 120, "last_7_days": 1, "last_30_days": 5, "versions": {}, "daily": []}},
            "skills": {}});
        store.insert(
            crate::catalog::STATS_KEY,
            serde_json::to_vec(&stats).unwrap(),
        );
        load(&store, None).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn lists_carry_download_counts_and_sort_by_them() {
        let snapshot = snapshot_with_stats().await;
        let (_, body) = get(&snapshot, "/v1/plugins", &[("sort", "downloads")]);
        assert_eq!(
            names(&body),
            ["slack@0.2.0", "duckdb@0.1.1"],
            "the last 30 days decide, then the total"
        );
        assert_eq!(
            body["items"][0]["downloads"],
            json!({"total": 90, "last_7_days": 9, "last_30_days": 40})
        );
    }

    #[tokio::test]
    async fn stats_routes_answer_per_plugin_and_overall() {
        let snapshot = snapshot_with_stats().await;
        let (status, body) = get(&snapshot, "/v1/plugins/slack/stats", &[]);
        assert_eq!(status, 200);
        assert_eq!(
            body["downloads"]["versions"]["0.2.0"]["platforms"]["any"],
            90
        );
        assert_eq!(body["downloads"]["daily"][0]["count"], 9);
        let (status, body) = get(&snapshot, "/v1/stats", &[]);
        assert_eq!(status, 200);
        assert_eq!(body["plugins"]["duckdb"]["total"], 120);
        assert_eq!(get(&snapshot, "/v1/plugins/nope/stats", &[]).0, 404);
    }

    #[tokio::test]
    async fn without_statistics_lists_still_work() {
        let snapshot = snapshot().await;
        let (status, body) = get(&snapshot, "/v1/plugins", &[("sort", "downloads")]);
        assert_eq!(status, 200);
        assert!(body["items"][0]["downloads"].is_null());
        assert_eq!(get(&snapshot, "/v1/stats", &[]).0, 404);
        assert_eq!(get(&snapshot, "/v1/plugins/duckdb/stats", &[]).0, 404);
    }

    #[tokio::test]
    async fn publisher_pages_list_a_publishers_plugins() {
        let store = store_with(
            &[
                Version {
                    kind: Kind::Plugin,
                    name: "acme-crm",
                    version: "1.0.0",
                    entry: plugin_entry(
                        "acme-crm",
                        "1.0.0",
                        json!({"source": "community", "publisher": "Acme Inc.", "publisher_slug": "acme"}),
                    ),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "acme-mail",
                    version: "0.1.0",
                    entry: plugin_entry(
                        "acme-mail",
                        "0.1.0",
                        json!({"source": "community", "publisher": "Acme Inc.", "publisher_slug": "acme"}),
                    ),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "slack",
                    version: "0.2.0",
                    entry: plugin_entry("slack", "0.2.0", json!({})),
                },
            ],
            4,
        );
        let snapshot = load(&store, None).await.unwrap().unwrap();
        let (status, body) = get(&snapshot, "/v1/publishers/acme", &[]);
        assert_eq!(status, 200);
        assert_eq!(body["display_name"], "Acme Inc.");
        assert_eq!(names(&body), ["acme-crm@1.0.0", "acme-mail@0.1.0"]);
        let (_, official) = get(&snapshot, "/v1/publishers/graphrt", &[]);
        assert_eq!(names(&official), ["slack@0.2.0"]);
        assert_eq!(get(&snapshot, "/v1/publishers/nobody", &[]).0, 404);
    }
}
