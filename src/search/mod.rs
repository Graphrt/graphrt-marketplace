//! `POST /v1/search`: which plugins fit a sentence. See docs/api.md and, in Graphrt/graphrt-plugins,
//! `docs/plans/marketplace-plugin-search.md` (appendix A, B, E, F).
//!
//! Semantic mode embeds the sentence with the model the vector index names and ranks by cosine plus a little
//! BM25; lexical mode (BM25 over names, descriptions and the indexed texts) answers when the embedding service
//! fails or there is no valid vector index yet. Answers carry the signed statement of every hit, exactly as the
//! listing does, so clients verify them; `score` and `reason` are unsigned display data.
//!
//! The sentence is never stored or logged: it lives in the request, in the embedding call and, hashed together
//! with the model, in the memory of one Lambda environment as a key of the query cache.

mod bm25;
mod text;
mod vectors;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::api::{self, Body, Filters, Response};
use crate::catalog::{Listing, Release, Snapshot};
use crate::model::Kind;
use crate::store::ObjectStore;

use bm25::{Bm25, squash};
use vectors::{EntryVectors, IndexError, MANIFEST_KEY, VectorSet, field_weight, unit};

pub use vectors::bin_key;

pub const MAX_BODY_BYTES: usize = 2048;
const MAX_QUERY_BYTES: usize = 512;
const DEFAULT_K: usize = 8;
const MAX_K: usize = 20;
/// Weight of the BM25 part next to the cosine (plan, appendix B).
const LEXICAL_WEIGHT: f32 = 0.2;
/// Lowest final score a hit may have. The plan guessed 0.25; Cohere v3 cosines of unrelated plugins are 0.4 to
/// 0.6, so the floor is set where the fixture set loses no expected plugin (see `eval_tests`).
const SEMANTIC_FLOOR: f32 = 0.5;
const LEXICAL_FLOOR: f32 = 0.5;
/// A plugin whose name the sentence says gets this much extra, at least `NAME_MINIMUM`, and skips the floor: a
/// brand name wins ("xendit", "slack"), where embedding models are weakest.
const NAME_BOOST: f32 = 0.3;
const NAME_MINIMUM: f32 = 0.75;
const QUERY_CACHE_ENTRIES: usize = 1000;
const EMBED_TIMEOUT: Duration = Duration::from_millis(2500);

#[derive(Debug, thiserror::Error)]
pub enum EmbedError {
    #[error("the embedding call timed out")]
    Timeout,
    /// The service answered with an error; `code` is its error code (never a message that could echo the input).
    #[error("the embedding service refused: {code}")]
    Service { code: String },
    #[error("the embedding answer is not usable")]
    BadAnswer,
}

/// Turns the sentence into a vector with the named model (Bedrock in production, a stand-in in tests).
pub trait QueryEmbedder: Send + Sync {
    fn embed(
        &self,
        model: &str,
        text: &str,
    ) -> impl Future<Output = Result<Vec<f32>, EmbedError>> + Send;
}

pub struct SearchEngine<S, E> {
    store: S,
    embedder: E,
    refresh_after: Duration,
    state: Mutex<IndexState>,
    queries: std::sync::Mutex<QueryCache>,
}

#[derive(Default)]
struct IndexState {
    built: Option<Arc<Built>>,
    loaded_at: Option<Instant>,
    /// The vector index in use, and the manifest file's hash it came from. A refused manifest is remembered by
    /// its hash too, so a bad file is read once, not every refresh.
    vectors: Option<Arc<VectorSet>>,
    manifest_sha256: Option<String>,
}

/// Query embeddings by sha256(model, normalised sentence), memory only, oldest out first.
#[derive(Default)]
struct QueryCache {
    map: HashMap<[u8; 32], Arc<Vec<f32>>>,
    order: VecDeque<[u8; 32]>,
}

impl QueryCache {
    fn get(&self, key: &[u8; 32]) -> Option<Arc<Vec<f32>>> {
        self.map.get(key).cloned()
    }

    fn put(&mut self, key: [u8; 32], vector: Arc<Vec<f32>>) {
        if self.map.insert(key, vector).is_none() {
            self.order.push_back(key);
        }
        while self.order.len() > QUERY_CACHE_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
    }
}

/// The catalog joined with the vectors: what a query runs against.
struct Built {
    snapshot: Arc<Snapshot>,
    vectors: Option<Arc<VectorSet>>,
    plugins: Corpus,
    skills: Corpus,
}

struct Corpus {
    docs: Vec<Doc>,
    bm25: Bm25,
}

struct Doc {
    name: String,
    display_name: String,
    description: String,
    entry: Option<EntryVectors>,
}

impl Doc {
    /// Everything this plugin can be found by, as text.
    fn texts(&self) -> impl Iterator<Item = &str> {
        [
            self.name.as_str(),
            self.display_name.as_str(),
            self.description.as_str(),
        ]
        .into_iter()
        .chain(
            self.entry
                .iter()
                .flat_map(|entry| entry.fields.iter())
                .filter_map(|field| field.text.as_deref()),
        )
    }
}

impl Built {
    fn new(snapshot: Arc<Snapshot>, vectors: Option<Arc<VectorSet>>) -> Self {
        let plugins = corpus(&snapshot, vectors.as_deref(), Kind::Plugin);
        let skills = corpus(&snapshot, vectors.as_deref(), Kind::Skill);
        Self {
            snapshot,
            vectors,
            plugins,
            skills,
        }
    }

    fn corpus(&self, kind: Kind) -> &Corpus {
        match kind {
            Kind::Plugin => &self.plugins,
            Kind::Skill => &self.skills,
        }
    }
}

/// The release a listing is indexed by: the version `stable` points at, else beta, else the newest.
fn representative(listing: &Listing) -> Option<&Arc<Release>> {
    listing
        .current(crate::model::Channel::Stable)
        .or_else(|| listing.current(crate::model::Channel::Beta))
        .or_else(|| listing.versions.first())
}

fn corpus(snapshot: &Snapshot, vectors: Option<&VectorSet>, kind: Kind) -> Corpus {
    let docs: Vec<Doc> = snapshot
        .listings_of(kind)
        .filter_map(|listing| {
            let release = representative(listing)?;
            Some(Doc {
                name: listing.name.clone(),
                display_name: release.display_name.clone(),
                description: release.description.clone(),
                entry: vectors.and_then(|set| entry_for(set, listing, release)),
            })
        })
        .collect();
    let texts: Vec<String> = docs
        .iter()
        .map(|doc| doc.texts().collect::<Vec<_>>().join(" "))
        .collect();
    Corpus {
        bm25: Bm25::new(&texts),
        docs,
    }
}

/// The vectors of a listing: the entry of its own statement, else of the newest indexed version the head pins
/// (a beta or a newer stable that the index has not caught up with changes little in what a plugin is about).
fn entry_for(set: &VectorSet, listing: &Listing, release: &Release) -> Option<EntryVectors> {
    let entries = set.entries.get(&listing.name)?;
    entries
        .iter()
        .find(|entry| entry.statement_sha256 == release.sha256)
        .or_else(|| {
            entries
                .iter()
                .filter(|entry| {
                    listing
                        .versions
                        .iter()
                        .any(|version| version.sha256 == entry.statement_sha256)
                })
                .max_by_key(|entry| semver::Version::parse(&entry.version).ok())
        })
        .filter(|entry| !entry.fields.is_empty())
        .cloned()
}

#[derive(Deserialize)]
struct Request {
    q: String,
    #[serde(default)]
    k: Option<i64>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    app_version: Option<String>,
}

/// Search answers are per request and never cached, errors included.
fn answer(status: u16, body: Value) -> Response {
    Response {
        status,
        max_age: 0,
        body: Body::Json(body),
    }
}

fn refuse(status: u16, message: &str) -> Response {
    answer(status, json!({"error": message}))
}

struct Parsed {
    query: String,
    k: usize,
    kind: Kind,
    filters: Filters,
}

fn parse(body: &[u8]) -> Result<Parsed, Response> {
    if body.len() > MAX_BODY_BYTES {
        return Err(refuse(
            413,
            &format!("the body is larger than {MAX_BODY_BYTES} bytes"),
        ));
    }
    // The message never repeats what was sent: it could be the sentence.
    let request: Request = serde_json::from_slice(body).map_err(|_| {
        refuse(
            400,
            "the body must be JSON: {\"q\": \"...\", \"k\": 8, \"kind\": \"plugin\", \"channel\", \"platform\", \"app_version\"}",
        )
    })?;
    let query = request.q.trim().to_owned();
    if query.is_empty() || query.len() > MAX_QUERY_BYTES {
        return Err(refuse(
            400,
            &format!("q must be 1 to {MAX_QUERY_BYTES} bytes"),
        ));
    }
    let k = match request.k {
        None => DEFAULT_K,
        Some(k) => usize::try_from(k)
            .ok()
            .filter(|k| (1..=MAX_K).contains(k))
            .ok_or_else(|| refuse(400, &format!("k must be 1 to {MAX_K}")))?,
    };
    let kind = match request.kind.as_deref() {
        None | Some("plugin") => Kind::Plugin,
        Some("skill") => Kind::Skill,
        Some(_) => return Err(refuse(400, "kind is plugin or skill")),
    };
    let mut parameters = HashMap::new();
    for (key, value) in [
        ("channel", request.channel),
        ("platform", request.platform),
        ("app_version", request.app_version),
    ] {
        if let Some(value) = value {
            parameters.insert(key.to_owned(), value);
        }
    }
    let filters = api::parse_filters(&parameters).map_err(|message| refuse(400, &message))?;
    Ok(Parsed {
        query,
        k,
        kind,
        filters,
    })
}

impl<S: ObjectStore, E: QueryEmbedder> SearchEngine<S, E> {
    pub fn new(store: S, embedder: E, refresh_after: Duration) -> Self {
        Self {
            store,
            embedder,
            refresh_after,
            state: Mutex::new(IndexState::default()),
            queries: std::sync::Mutex::new(QueryCache::default()),
        }
    }

    /// Answers one `POST /v1/search`. `snapshot` is `None` until the first head is published.
    pub async fn handle(&self, snapshot: Option<&Arc<Snapshot>>, body: &[u8]) -> Response {
        let started = Instant::now();
        let parsed = match parse(body) {
            Ok(parsed) => parsed,
            Err(response) => return response,
        };
        let Some(snapshot) = snapshot else {
            return refuse(503, "no marketplace head is published yet");
        };
        let built = self.built(snapshot).await;

        let normalized = text::normalize(&parsed.query);
        let dense = match &built.vectors {
            Some(set) => self.embed(set, &normalized).await,
            None => None,
        };
        let hits = rank(&built, &parsed, &normalized, dense.as_deref());
        let semantic = dense.is_some();
        let items: Vec<Value> = hits
            .iter()
            .take(parsed.k)
            .map(|hit| item(&built.snapshot, parsed.kind, hit))
            .collect();
        let took_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Only these three facts are logged, never the sentence.
        tracing::info!(
            mode = if semantic { "semantic" } else { "lexical" },
            took_ms,
            results = items.len(),
            "search"
        );
        answer(
            200,
            json!({
                "seq": built.snapshot.head.seq,
                "mode": if semantic { "semantic" } else { "lexical" },
                "model": built.vectors.as_ref().filter(|_| semantic).map(|set| set.model.clone()),
                "took_ms": took_ms,
                "items": items,
            }),
        )
    }

    /// The query's unit vector, from the memory cache or the embedding service; `None` on any failure (the
    /// caller then answers in lexical mode).
    async fn embed(&self, set: &VectorSet, normalized: &str) -> Option<Vec<f32>> {
        let mut hasher = Sha256::new();
        hasher.update(set.model.as_bytes());
        hasher.update([0]);
        hasher.update(normalized.as_bytes());
        let key: [u8; 32] = hasher.finalize().into();
        if let Some(vector) = self.queries.lock().ok().and_then(|cache| cache.get(&key)) {
            return Some(vector.as_ref().clone());
        }
        let result =
            tokio::time::timeout(EMBED_TIMEOUT, self.embedder.embed(&set.model, normalized))
                .await
                .unwrap_or(Err(EmbedError::Timeout));
        let vector = match result {
            Ok(vector) if vector.len() == set.dim => unit(&vector),
            Ok(_) => None,
            Err(error) => {
                tracing::warn!(%error, "embedding failed; answering in lexical mode");
                None
            }
        };
        if let Some(vector) = &vector
            && let Ok(mut cache) = self.queries.lock()
        {
            cache.put(key, Arc::new(vector.clone()));
        }
        vector
    }

    /// The catalog joined with the vector index, rebuilt when the catalog snapshot changes and at most every
    /// `refresh_after` re-checking the index manifest.
    async fn built(&self, snapshot: &Arc<Snapshot>) -> Arc<Built> {
        let mut state = self.state.lock().await;
        let same_snapshot = state
            .built
            .as_ref()
            .is_some_and(|built| Arc::ptr_eq(&built.snapshot, snapshot));
        let fresh = state
            .loaded_at
            .is_some_and(|loaded_at| loaded_at.elapsed() < self.refresh_after);
        if let (true, true, Some(built)) = (same_snapshot, fresh, &state.built) {
            return Arc::clone(built);
        }
        self.refresh_vectors(&mut state).await;
        state.loaded_at = Some(Instant::now());
        let unchanged = state.built.as_ref().is_some_and(|built| {
            Arc::ptr_eq(&built.snapshot, snapshot)
                && match (&built.vectors, &state.vectors) {
                    (None, None) => true,
                    (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                    _ => false,
                }
        });
        if !unchanged {
            state.built = Some(Arc::new(Built::new(
                Arc::clone(snapshot),
                state.vectors.clone(),
            )));
        }
        match &state.built {
            Some(built) => Arc::clone(built),
            None => Arc::new(Built::new(Arc::clone(snapshot), None)),
        }
    }

    /// Re-reads `search/current.json` and, when it changed, the vectors it names. A manifest that is missing or
    /// refused means no vectors (lexical mode); a read that fails keeps what is loaded.
    async fn refresh_vectors(&self, state: &mut IndexState) {
        let manifest = match self.store.get(MANIFEST_KEY).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                state.vectors = None;
                state.manifest_sha256 = None;
                return;
            }
            Err(error) => {
                tracing::warn!(%error, "search index manifest not read; keeping the loaded index");
                return;
            }
        };
        let sha256 = crate::model::sha256_hex(&manifest);
        if state.manifest_sha256.as_deref() == Some(sha256.as_str()) {
            return;
        }
        match VectorSet::load(&self.store, &manifest).await {
            Ok(set) => {
                tracing::info!(model = %set.model, head_seq = set.head_seq, "search index loaded");
                state.vectors = Some(Arc::new(set));
                state.manifest_sha256 = Some(sha256);
            }
            Err(IndexError::Unavailable(reason)) => {
                tracing::warn!(%reason, "search index not loaded; will retry");
            }
            Err(IndexError::Invalid(reason)) => {
                tracing::error!(%reason, "search index refused; answering in lexical mode");
                state.vectors = None;
                state.manifest_sha256 = Some(sha256);
            }
        }
    }
}

struct Hit<'a> {
    score: f32,
    listing: &'a Listing,
    release: &'a Arc<Release>,
    field: String,
    snippet: String,
}

fn rank<'a>(
    built: &'a Built,
    request: &Parsed,
    normalized: &str,
    dense: Option<&[f32]>,
) -> Vec<Hit<'a>> {
    let query_tokens: HashSet<String> = text::tokens(normalized).into_iter().collect();
    let corpus = built.corpus(request.kind);
    let lexical = corpus.bm25.scores(&query_tokens);
    let mut hits: Vec<Hit<'a>> = Vec::new();
    for (doc, raw) in corpus.docs.iter().zip(lexical) {
        let Some(listing) = built.snapshot.listing(request.kind, &doc.name) else {
            continue;
        };
        let Some(release) = listing.current(request.filters.channel) else {
            continue;
        };
        if !api::matches(release, &request.filters) {
            continue;
        }
        let lex = squash(raw);
        let named =
            text::names_in(normalized, &doc.name) || text::names_in(normalized, &doc.display_name);
        let semantic = dense.zip(doc.entry.as_ref()).and_then(|(query, entry)| {
            let set = built.vectors.as_ref()?;
            entry
                .fields
                .iter()
                .map(|field| (field_weight(&field.field) * set.cosine(query, field), field))
                .max_by(|left, right| left.0.total_cmp(&right.0))
        });
        let (mut score, floor) = match &semantic {
            Some((cosine, _)) => (cosine.max(0.0) + LEXICAL_WEIGHT * lex, SEMANTIC_FLOOR),
            None => (lex, LEXICAL_FLOOR),
        };
        if named {
            score = (score + NAME_BOOST).max(NAME_MINIMUM);
        } else if score < floor {
            continue;
        }
        let (field, snippet) = reason(
            doc,
            release,
            semantic.map(|(_, field)| field),
            named,
            &query_tokens,
        );
        hits.push(Hit {
            score: score.clamp(0.0, 1.0),
            listing,
            release,
            field,
            snippet,
        });
    }
    hits.sort_by(|left, right| {
        right
            .score
            .total_cmp(&left.score)
            .then_with(|| left.listing.name.cmp(&right.listing.name))
    });
    hits
}

/// Which part of the entry fits best, and the stretch of it to quote.
fn reason(
    doc: &Doc,
    release: &Release,
    best_field: Option<&vectors::FieldVector>,
    named: bool,
    query_tokens: &HashSet<String>,
) -> (String, String) {
    if named {
        return (
            "name".to_owned(),
            text::snippet(&doc.display_name, query_tokens),
        );
    }
    // The embedded text of the field that scored best, when the index carries it.
    if let Some(field) = best_field
        && let Some(text) = &field.text
    {
        return (field.field.clone(), text::snippet(text, query_tokens));
    }
    let mut candidates: Vec<(&str, &str)> = vec![
        ("name", release.display_name.as_str()),
        ("description", release.description.as_str()),
    ];
    if let Some(entry) = &doc.entry {
        candidates.extend(entry.fields.iter().filter_map(|field| {
            field
                .text
                .as_deref()
                .map(|text| (field.field.as_str(), text))
        }));
    }
    let (field, text) = candidates
        .iter()
        .rev()
        .max_by_key(|(_, text)| text::overlap(text, query_tokens))
        .copied()
        .unwrap_or(("description", release.description.as_str()));
    // With no word in common the description is the honest thing to quote.
    if text::overlap(text, query_tokens) == 0 {
        return (
            "description".to_owned(),
            text::snippet(&release.description, query_tokens),
        );
    }
    (field.to_owned(), text::snippet(text, query_tokens))
}

fn item(snapshot: &Snapshot, kind: Kind, hit: &Hit<'_>) -> Value {
    let mut item = api::release_json(hit.release);
    item["deprecated"] = hit.listing.deprecated.clone().unwrap_or(Value::Null);
    item["downloads"] = api::downloads_json(snapshot, kind, &hit.listing.name);
    item["score"] = json!((f64::from(hit.score) * 1000.0).round() / 1000.0);
    item["reason"] = json!({"field": hit.field, "text": hit.snippet});
    item
}

#[cfg(test)]
mod eval_tests;
#[cfg(test)]
mod tests;
