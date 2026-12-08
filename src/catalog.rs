//! The in-memory catalog: the current head and every statement it pins, indexed for search.
//!
//! Loaded from the store and refreshed when the head changes. A statement is kept only when its bytes hash to the
//! sha256 the head pins and it names the kind, name and version it is pinned under; anything else is logged and
//! left out. That is a sanity check, not the security boundary: clients verify every signature themselves.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use futures::stream::{self, StreamExt};

use crate::model::{
    Channel, HEAD_SCHEMA, Head, Kind, RELEASE_STATEMENT_SCHEMA, SignedHead, SignedStatement,
    Statement, sha256_hex,
};
use crate::store::{ObjectStore, StoreError};

pub const HEAD_KEY: &str = "head.json";
const FETCH_CONCURRENCY: usize = 32;

pub fn statement_key(sha256: &str) -> String {
    format!("statements/{sha256}.json")
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{HEAD_KEY} is not a signed head: {0}")]
    BadHead(String),
}

/// Who approved a published version, as its signed statement says (`entry.approval`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// A person reviewed it. Every statement written before the automatic path has no `approval` field and is this.
    Human,
    /// Published automatically from a version a person approved (`entry.base_version`): the upload only raised the
    /// version number. It is never what an update is compared with.
    Auto,
    /// A value this code does not know. Not a person's approval: fail closed, as `Auto` is.
    Unrecognized(String),
}

impl Approval {
    pub fn is_human(&self) -> bool {
        matches!(self, Approval::Human)
    }
}

/// One plugin or skill version, with the fields search and filters use.
#[derive(Debug, Clone)]
pub struct Release {
    pub kind: Kind,
    pub name: String,
    pub version: String,
    pub parsed_version: semver::Version,
    pub channel: Channel,
    pub published_at: String,
    pub sha256: String,
    pub signed: SignedStatement,
    pub display_name: String,
    pub description: String,
    pub status: Option<String>,
    pub source: Option<String>,
    /// The publisher's slug: `publisher_slug` of the entry, `graphrt` for official plugins.
    pub publisher_slug: Option<String>,
    /// The publisher's display name.
    pub publisher: Option<String>,
    pub tos_risk: Option<String>,
    pub permissions: Vec<String>,
    /// Platforms with a build; empty means one build for every platform.
    pub platforms: Vec<String>,
    pub min_app_version: Option<semver::Version>,
    pub yanked: Option<String>,
    /// Who approved it (`entry.approval`; no field means a person did).
    pub approval: Approval,
    /// For an automatic version, the version a person approved that it was derived from (`entry.base_version`).
    pub base_version: Option<String>,
}

/// Everything about one name: its head entry's pointers and every pinned version, newest first.
#[derive(Debug, Clone)]
pub struct Listing {
    pub kind: Kind,
    pub name: String,
    pub stable: Option<String>,
    pub beta: Option<String>,
    pub deprecated: Option<serde_json::Value>,
    pub versions: Vec<Arc<Release>>,
}

impl Listing {
    /// The version a channel points at; `beta` falls back to `stable` when it has no beta of its own.
    pub fn current(&self, channel: Channel) -> Option<&Arc<Release>> {
        let pointer = match channel {
            Channel::Stable => self.stable.as_deref(),
            Channel::Beta => self.beta.as_deref().or(self.stable.as_deref()),
        }?;
        self.versions
            .iter()
            .find(|release| release.version == pointer)
    }
}

#[derive(Debug)]
pub struct Snapshot {
    pub signed_head: SignedHead,
    pub head: Head,
    pub listings: BTreeMap<(Kind, String), Listing>,
    /// Statements left out, as `kind name@version: reason`.
    pub dropped: Vec<String>,
    /// `stats/summary.json` (download counts, unsigned display data), when published.
    pub stats: Option<serde_json::Value>,
}

impl Snapshot {
    pub fn listing(&self, kind: Kind, name: &str) -> Option<&Listing> {
        self.listings.get(&(kind, name.to_owned()))
    }

    pub fn listings_of(&self, kind: Kind) -> impl Iterator<Item = &Listing> {
        self.listings
            .values()
            .filter(move |listing| listing.kind == kind)
    }

    fn release_by_sha(&self) -> HashMap<&str, &Arc<Release>> {
        self.listings
            .values()
            .flat_map(|listing| listing.versions.iter())
            .map(|release| (release.sha256.as_str(), release))
            .collect()
    }
}

/// Loads the catalog. Returns `Ok(None)` when no head is published yet. Statements already in `previous` (same
/// sha256) are reused, so a refresh after a publish fetches only the new ones.
pub async fn load(
    store: &impl ObjectStore,
    previous: Option<&Snapshot>,
) -> Result<Option<Snapshot>, LoadError> {
    let Some(head_bytes) = store.get(HEAD_KEY).await? else {
        return Ok(None);
    };
    let signed_head: SignedHead = serde_json::from_slice(&head_bytes)
        .map_err(|error| LoadError::BadHead(error.to_string()))?;
    let head: Head = serde_json::from_str(&signed_head.head)
        .map_err(|error| LoadError::BadHead(error.to_string()))?;
    if head.schema != HEAD_SCHEMA {
        return Err(LoadError::BadHead(format!("schema `{}`", head.schema)));
    }

    let reusable = previous.map(Snapshot::release_by_sha).unwrap_or_default();
    let mut pinned = Vec::new();
    for kind in [Kind::Plugin, Kind::Skill] {
        for (name, entry) in head.section(kind) {
            for (version, sha256) in &entry.statements {
                pinned.push((
                    kind,
                    name.clone(),
                    version.clone(),
                    sha256.to_ascii_lowercase(),
                    entry.yanked.get(version).cloned(),
                ));
            }
        }
    }

    let fetched: Vec<Result<Release, String>> = stream::iter(pinned)
        .map(|(kind, name, version, sha256, yanked)| {
            let reused = reusable.get(sha256.as_str()).map(|release| Release {
                yanked: yanked.clone(),
                ..(***release).clone()
            });
            async move {
                let label = format!("{} {name}@{version}", kind.as_str());
                if let Some(release) = reused {
                    return Ok(release);
                }
                let bytes = store
                    .get(&statement_key(&sha256))
                    .await
                    .map_err(|error| format!("{label}: {error}"))?
                    .ok_or_else(|| format!("{label}: statement {sha256} is not stored"))?;
                let signed: SignedStatement =
                    serde_json::from_slice(&bytes).map_err(|error| format!("{label}: {error}"))?;
                release_from_signed(kind, &name, &version, &sha256, signed, yanked)
                    .map_err(|reason| format!("{label}: {reason}"))
            }
        })
        .buffer_unordered(FETCH_CONCURRENCY)
        .collect()
        .await;

    let mut releases: BTreeMap<(Kind, String), Vec<Arc<Release>>> = BTreeMap::new();
    let mut dropped = Vec::new();
    for result in fetched {
        match result {
            Ok(release) => releases
                .entry((release.kind, release.name.clone()))
                .or_default()
                .push(Arc::new(release)),
            Err(reason) => {
                tracing::warn!(%reason, "statement left out");
                dropped.push(reason);
            }
        }
    }

    let mut listings = BTreeMap::new();
    for kind in [Kind::Plugin, Kind::Skill] {
        for (name, entry) in head.section(kind) {
            let mut versions = releases.remove(&(kind, name.clone())).unwrap_or_default();
            if versions.is_empty() {
                continue;
            }
            versions.sort_by(|left, right| right.parsed_version.cmp(&left.parsed_version));
            listings.insert(
                (kind, name.clone()),
                Listing {
                    kind,
                    name: name.clone(),
                    stable: entry.stable.clone(),
                    beta: entry.beta.clone(),
                    deprecated: entry.deprecated.clone(),
                    versions,
                },
            );
        }
    }
    dropped.sort();
    let stats = load_stats(store).await;
    Ok(Some(Snapshot {
        signed_head,
        head,
        listings,
        dropped,
        stats,
    }))
}

pub const STATS_KEY: &str = "stats/summary.json";
const STATS_SCHEMA: &str = "graphrt.stats/1";

/// The download statistics, or `None` when there are none yet or they cannot be read (logged):
/// statistics never stop the catalog from being served.
async fn load_stats(store: &impl ObjectStore) -> Option<serde_json::Value> {
    let bytes = match store.get(STATS_KEY).await {
        Ok(bytes) => bytes?,
        Err(error) => {
            tracing::warn!(%error, "download statistics not read");
            return None;
        }
    };
    match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(stats)
            if stats.get("schema").and_then(serde_json::Value::as_str) == Some(STATS_SCHEMA) =>
        {
            Some(stats)
        }
        Ok(_) => {
            tracing::warn!("download statistics have another schema");
            None
        }
        Err(error) => {
            tracing::warn!(%error, "download statistics are not JSON");
            None
        }
    }
}

/// Checks a stored statement against its pin and builds its index fields.
pub fn release_from_signed(
    kind: Kind,
    name: &str,
    version: &str,
    pinned_sha256: &str,
    signed: SignedStatement,
    yanked: Option<String>,
) -> Result<Release, String> {
    let actual = sha256_hex(signed.statement.as_bytes());
    if actual != pinned_sha256 {
        return Err(format!("sha256 {actual}, the head pins {pinned_sha256}"));
    }
    let statement: Statement =
        serde_json::from_str(&signed.statement).map_err(|error| error.to_string())?;
    if statement.schema != RELEASE_STATEMENT_SCHEMA {
        return Err(format!("schema `{}`", statement.schema));
    }
    if statement.kind != kind || statement.name != name || statement.version != version {
        return Err(format!(
            "the statement is for {} {}@{}",
            statement.kind.as_str(),
            statement.name,
            statement.version
        ));
    }
    let parsed_version =
        semver::Version::parse(version).map_err(|error| format!("version: {error}"))?;
    let entry = &statement.entry;
    let text = |field: &str| {
        entry
            .get(field)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let keys = |field: &str| {
        entry
            .get(field)
            .and_then(serde_json::Value::as_object)
            .map(|object| object.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default()
    };
    // `null` is the same as no field (a statement written before the field existed): a person approved it.
    let approval = match entry.get("approval") {
        None | Some(serde_json::Value::Null) => Approval::Human,
        Some(serde_json::Value::String(value)) if value == "human" => Approval::Human,
        Some(serde_json::Value::String(value)) if value == "auto" => Approval::Auto,
        Some(other) => Approval::Unrecognized(other.to_string()),
    };
    // `base_version` belongs to an automatic version. On one that reads as a person's approval it is an unexpected
    // shape (the release forgot `approval`, or wrote `null`): it stays a person's approval, as every statement
    // before the field is, and it is logged so that it is seen.
    if approval.is_human() && entry.get("base_version").is_some() {
        tracing::warn!(
            name = %statement.name,
            version = %statement.version,
            "a statement has base_version but no approval of `auto`: read as approved by a person"
        );
    }
    Ok(Release {
        kind,
        name: statement.name.clone(),
        version: statement.version.clone(),
        parsed_version,
        channel: statement.channel,
        published_at: statement.published_at.clone(),
        sha256: actual,
        display_name: text("display_name").unwrap_or_else(|| statement.name.clone()),
        description: text("description").unwrap_or_default(),
        status: text("status"),
        source: text("source"),
        publisher_slug: text("publisher_slug").or_else(|| {
            (text("source").as_deref() == Some("official")).then(|| "graphrt".to_owned())
        }),
        publisher: text("publisher"),
        tos_risk: text("tos_risk"),
        permissions: keys("permissions"),
        platforms: keys("platforms"),
        min_app_version: text("min_app_version")
            .and_then(|value| semver::Version::parse(&value).ok()),
        yanked,
        approval,
        base_version: text("base_version"),
        signed,
    })
}

#[cfg(test)]
pub mod fixtures {
    //! Builds stores the way graphrt-plugins' publish does (signatures are placeholders: the service never checks
    //! them).
    use super::*;
    use crate::store::MemoryStore;
    use serde_json::json;

    pub struct Version<'a> {
        pub kind: Kind,
        pub name: &'a str,
        pub version: &'a str,
        pub entry: serde_json::Value,
    }

    pub fn statement_text(
        kind: Kind,
        name: &str,
        version: &str,
        entry: &serde_json::Value,
    ) -> String {
        let channel = if version.contains('-') {
            "beta"
        } else {
            "stable"
        };
        format!(
            "{}\n",
            json!({"schema": RELEASE_STATEMENT_SCHEMA, "kind": kind.as_str(), "name": name, "version": version,
                   "channel": channel, "published_at": "2026-12-02T00:00:00Z", "entry": entry})
        )
    }

    pub fn store_with(versions: &[Version<'_>], seq: u64) -> MemoryStore {
        let mut store = MemoryStore::default();
        let mut sections: BTreeMap<&str, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
        for version in versions {
            let text = statement_text(version.kind, version.name, version.version, &version.entry);
            let sha = sha256_hex(text.as_bytes());
            store.insert(
                statement_key(&sha),
                serde_json::to_vec(&json!({"statement": text, "signature": "sig"}))
                    .unwrap_or_default(),
            );
            let section = sections
                .entry(if version.kind == Kind::Plugin {
                    "plugins"
                } else {
                    "skills"
                })
                .or_default();
            let head_entry = section
                .entry(version.name.to_owned())
                .or_insert_with(|| json!({"stable": null, "beta": null, "statements": {}, "yanked": {}, "deprecated": null}));
            let channel = if version.version.contains('-') {
                "beta"
            } else {
                "stable"
            };
            head_entry[channel] = json!(version.version);
            head_entry["statements"][version.version] = json!(sha);
        }
        let head = json!({"schema": HEAD_SCHEMA, "seq": seq, "generated_at": "2026-12-02T00:00:00Z", "expires_at": "2026-12-16T00:00:00Z",
                          "plugins": sections.remove("plugins").unwrap_or_default(), "skills": sections.remove("skills").unwrap_or_default()});
        let head_text = format!("{head}\n");
        store.insert(
            HEAD_KEY,
            serde_json::to_vec(&json!({"head": head_text, "signature": "headsig"}))
                .unwrap_or_default(),
        );
        store
    }

    pub fn plugin_entry(name: &str, version: &str, extra: serde_json::Value) -> serde_json::Value {
        let mut entry = json!({"name": name, "display_name": name.to_uppercase(), "version": version, "description": format!("The {name} plugin"),
                               "status": "beta", "source": "official", "tos_risk": "none", "permissions": {"network": []}, "min_app_version": "0.3.0"});
        if let (Some(target), Some(source)) = (entry.as_object_mut(), extra.as_object()) {
            for (key, value) in source {
                target.insert(key.clone(), value.clone());
            }
        }
        entry
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::fixtures::*;
    use super::*;
    use crate::store::MemoryStore;
    use serde_json::json;

    #[tokio::test]
    async fn no_head_means_nothing_published() {
        assert!(load(&MemoryStore::default(), None).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn loads_every_pinned_version_newest_first() {
        let store = store_with(
            &[
                Version {
                    kind: Kind::Plugin,
                    name: "duckdb",
                    version: "0.1.0",
                    entry: plugin_entry("duckdb", "0.1.0", json!({})),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "duckdb",
                    version: "0.1.1",
                    entry: plugin_entry("duckdb", "0.1.1", json!({})),
                },
                Version {
                    kind: Kind::Plugin,
                    name: "duckdb",
                    version: "0.2.0-beta.1",
                    entry: plugin_entry("duckdb", "0.2.0-beta.1", json!({})),
                },
                Version {
                    kind: Kind::Skill,
                    name: "writer",
                    version: "0.1.0",
                    entry: json!({"name": "writer", "version": "0.1.0"}),
                },
            ],
            7,
        );
        let snapshot = load(&store, None).await.unwrap().unwrap();
        assert_eq!(snapshot.head.seq, 7);
        let duckdb = snapshot.listing(Kind::Plugin, "duckdb").unwrap();
        let versions: Vec<&str> = duckdb
            .versions
            .iter()
            .map(|release| release.version.as_str())
            .collect();
        assert_eq!(versions, ["0.2.0-beta.1", "0.1.1", "0.1.0"]);
        assert_eq!(duckdb.current(Channel::Stable).unwrap().version, "0.1.1");
        assert_eq!(
            duckdb.current(Channel::Beta).unwrap().version,
            "0.2.0-beta.1"
        );
        assert!(snapshot.listing(Kind::Skill, "writer").is_some());
        assert!(snapshot.dropped.is_empty());
    }

    #[tokio::test]
    async fn a_statement_that_does_not_match_its_pin_is_left_out() {
        let mut store = store_with(
            &[Version {
                kind: Kind::Plugin,
                name: "a",
                version: "1.0.0",
                entry: plugin_entry("a", "1.0.0", json!({})),
            }],
            1,
        );
        let key = store
            .objects
            .keys()
            .find(|key| key.starts_with("statements/"))
            .cloned()
            .unwrap();
        let tampered = statement_text(
            Kind::Plugin,
            "a",
            "1.0.0",
            &plugin_entry("a", "1.0.0", json!({"description": "changed"})),
        );
        store.insert(
            key,
            serde_json::to_vec(&json!({"statement": tampered, "signature": "sig"})).unwrap(),
        );
        let snapshot = load(&store, None).await.unwrap().unwrap();
        assert!(snapshot.listing(Kind::Plugin, "a").is_none());
        assert_eq!(snapshot.dropped.len(), 1);
        assert!(snapshot.dropped[0].contains("the head pins"));
    }

    #[test]
    fn a_statement_pinned_under_another_name_is_refused() {
        let text = statement_text(
            Kind::Plugin,
            "evil",
            "1.0.0",
            &plugin_entry("evil", "1.0.0", json!({})),
        );
        let sha = sha256_hex(text.as_bytes());
        let error = release_from_signed(
            Kind::Plugin,
            "good",
            "1.0.0",
            &sha,
            SignedStatement {
                statement: text,
                signature: String::new(),
            },
            None,
        )
        .unwrap_err();
        assert!(error.contains("evil"));
    }

    #[tokio::test]
    async fn a_refresh_reuses_statements_it_already_has() {
        let versions = [Version {
            kind: Kind::Plugin,
            name: "a",
            version: "1.0.0",
            entry: plugin_entry("a", "1.0.0", json!({})),
        }];
        let first = load(&store_with(&versions, 1), None)
            .await
            .unwrap()
            .unwrap();
        // Same head, but the statement objects are gone: a refresh must not need them.
        let mut head_only = MemoryStore::default();
        head_only.insert(
            HEAD_KEY,
            store_with(&versions, 1)
                .objects
                .get(HEAD_KEY)
                .cloned()
                .unwrap(),
        );
        let second = load(&head_only, Some(&first)).await.unwrap().unwrap();
        assert!(second.listing(Kind::Plugin, "a").is_some());
    }

    #[tokio::test]
    async fn a_head_with_another_schema_is_an_error() {
        let mut store = MemoryStore::default();
        store.insert(HEAD_KEY, serde_json::to_vec(&json!({"head": "{\"schema\":\"x\",\"seq\":1,\"generated_at\":\"\",\"expires_at\":\"\"}", "signature": ""})).unwrap());
        assert!(matches!(
            load(&store, None).await,
            Err(LoadError::BadHead(_))
        ));
    }
}
