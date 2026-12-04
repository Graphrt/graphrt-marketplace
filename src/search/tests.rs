#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Contract tests of `POST /v1/search` on a tiny catalog, with a stand-in for Bedrock (no AWS call is made).

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

use super::vectors::bin_key;
use super::vectors::fixtures::{PluginVectors, manifest_and_bin};
use super::*;
use crate::catalog::fixtures::*;
use crate::catalog::{load, statement_key};
use crate::model::sha256_hex;
use crate::store::MemoryStore;

pub const MODEL: &str = "cohere.embed-multilingual-v3";

pub struct Fake {
    pub answer: Result<Vec<f32>, String>,
    pub calls: AtomicUsize,
}

impl Fake {
    pub fn new(vector: &[f32]) -> Self {
        Self {
            answer: Ok(vector.to_vec()),
            calls: AtomicUsize::new(0),
        }
    }
}

impl QueryEmbedder for Fake {
    async fn embed(&self, _model: &str, _text: &str) -> Result<Vec<f32>, EmbedError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.answer
            .clone()
            .map_err(|code| EmbedError::Service { code })
    }
}

fn version(name: &'static str, version: &'static str, extra: Value) -> Version<'static> {
    Version {
        kind: Kind::Plugin,
        name,
        version,
        entry: plugin_entry(name, version, extra),
    }
}

fn versions() -> Vec<Version<'static>> {
    vec![
        version(
            "slack",
            "0.2.0",
            json!({"description": "Send messages to Slack channels"}),
        ),
        version(
            "bmkg",
            "0.1.0",
            json!({"description": "Earthquake and weather data from the Indonesian agency"}),
        ),
        version(
            "pdf-reader",
            "0.3.0",
            json!({"description": "Read text from PDF files", "platforms": {"linux-x64": {}}, "min_app_version": "0.5.0"}),
        ),
        version(
            "old-thing",
            "0.1.0",
            json!({"description": "Reads things nobody needs"}),
        ),
        version(
            "slack",
            "0.3.0-beta.1",
            json!({"description": "Send messages to Slack channels, beta"}),
        ),
    ]
}

fn statement_sha(version: &Version<'_>) -> String {
    sha256_hex(
        statement_text(version.kind, version.name, version.version, &version.entry).as_bytes(),
    )
}

fn unit_vector(axis: usize) -> Vec<i8> {
    let mut vector = vec![0i8; 4];
    vector[axis] = 100;
    vector
}

/// A store with the catalog, and, when `index`, a vector index where slack is axis 0, bmkg axis 1 and pdf-reader
/// axis 2 (old-thing has no vectors).
pub fn store(index: bool) -> MemoryStore {
    let all = versions();
    let mut store = store_with(&all, 9);
    if index {
        let texts = |name: &str| match name {
            "bmkg" => Some("gempa bumi dan cuaca; earthquake alerts".to_owned()),
            _ => None,
        };
        let plugins: Vec<PluginVectors> = ["slack", "bmkg", "pdf-reader"]
            .iter()
            .enumerate()
            .map(|(axis, name)| {
                let held = all.iter().find(|version| version.name == *name).unwrap();
                PluginVectors {
                    name: (*name).to_owned(),
                    version: held.version.to_owned(),
                    statement_sha256: statement_sha(held),
                    fields: vec![("overview".to_owned(), texts(name), unit_vector(axis))],
                }
            })
            .collect();
        let (manifest, bin) = manifest_and_bin(MODEL, 9, &plugins);
        store.insert("search/current.json", manifest);
        store.insert(bin_key(MODEL, 9), bin);
    }
    store
}

async fn engine(
    store: MemoryStore,
    fake: Fake,
) -> (SearchEngine<MemoryStore, Fake>, Arc<Snapshot>) {
    captured();
    let snapshot = Arc::new(load(&store, None).await.unwrap().unwrap());
    (SearchEngine::new(store, fake, Duration::ZERO), snapshot)
}

async fn post(
    engine: &SearchEngine<MemoryStore, Fake>,
    snapshot: &Arc<Snapshot>,
    body: Value,
) -> (u16, Value) {
    let response = engine
        .handle(Some(snapshot), body.to_string().as_bytes())
        .await;
    assert_eq!(response.max_age, 0, "search answers are never cached");
    (
        response.status,
        serde_json::from_str(&response.body_text()).unwrap(),
    )
}

fn names(body: &Value) -> Vec<&str> {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn semantic_answers_carry_the_listing_item_score_and_reason() {
    let (engine, snapshot) = engine(store(true), Fake::new(&[0.0, 1.0, 0.0, 0.0])).await;
    let (status, body) = post(
        &engine,
        &snapshot,
        json!({"q": "kabari saya kalau ada gempa"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "semantic");
    assert_eq!(body["model"], MODEL);
    assert_eq!(body["seq"], 9);
    assert_eq!(names(&body)[0], "bmkg");
    let first = &body["items"][0];
    let listed = crate::api::handle(
        Some(&snapshot),
        "GET",
        "/v1/plugins/bmkg/0.1.0",
        &HashMap::new(),
    );
    let listed: Value = serde_json::from_str(&listed.body_text()).unwrap();
    // The signed parts are the listing's, byte for byte.
    for key in [
        "kind",
        "name",
        "version",
        "channel",
        "yanked",
        "statement",
        "signature",
    ] {
        assert_eq!(first[key], listed[key], "{key}");
    }
    assert!(first["deprecated"].is_null());
    assert!(first["score"].as_f64().unwrap() > 0.9);
    assert_eq!(first["reason"]["field"], "overview");
    assert_eq!(first["reason"]["text"], "gempa bumi dan cuaca");
    assert!(first["reason"]["text"].as_str().unwrap().chars().count() <= 80);
}

#[tokio::test]
async fn a_floor_keeps_unrelated_plugins_out() {
    // The query vector is orthogonal to every plugin and no word is shared.
    let (engine, snapshot) = engine(store(true), Fake::new(&[0.0, 0.0, 0.0, 1.0])).await;
    let (_, body) = post(
        &engine,
        &snapshot,
        json!({"q": "write a poem about autumn"}),
    )
    .await;
    assert_eq!(body["mode"], "semantic");
    assert_eq!(body["items"], json!([]));
}

#[tokio::test]
async fn a_name_in_the_sentence_wins_over_meaning() {
    // Meaning points at bmkg (cosine 0.6), the sentence names slack.
    let (engine, snapshot) = engine(store(true), Fake::new(&[0.0, 0.6, 0.0, 0.8])).await;
    let (_, body) = post(&engine, &snapshot, json!({"q": "kirim ke Slack"})).await;
    assert_eq!(names(&body)[0], "slack");
    assert_eq!(body["items"][0]["reason"]["field"], "name");
}

#[tokio::test]
async fn without_an_index_it_answers_in_lexical_mode() {
    let fake = Fake::new(&[1.0, 0.0, 0.0, 0.0]);
    let (engine, snapshot) = engine(store(false), fake).await;
    let (status, body) = post(
        &engine,
        &snapshot,
        json!({"q": "send messages to slack channels"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "lexical");
    assert!(body["model"].is_null());
    assert_eq!(names(&body)[0], "slack");
    assert!(body["items"][0]["statement"].is_string());
    // No vectors, so Bedrock is not asked.
    assert_eq!(engine.embedder.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_failing_embedding_service_falls_back_to_words() {
    let fake = Fake {
        answer: Err("ThrottlingException".to_owned()),
        calls: AtomicUsize::new(0),
    };
    let (engine, snapshot) = engine(store(true), fake).await;
    let (status, body) = post(
        &engine,
        &snapshot,
        json!({"q": "bmkg earthquake alerts for my city"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["mode"], "lexical");
    assert_eq!(names(&body), vec!["bmkg"]);
    assert_eq!(body["items"][0]["reason"]["field"], "name");
}

#[tokio::test]
async fn a_vector_of_the_wrong_size_is_not_used() {
    let (engine, snapshot) = engine(store(true), Fake::new(&[1.0, 0.0])).await;
    let (_, body) = post(&engine, &snapshot, json!({"q": "slack"})).await;
    assert_eq!(body["mode"], "lexical");
    assert_eq!(names(&body), vec!["slack"]);
}

#[tokio::test]
async fn a_refused_index_means_lexical_mode_and_is_read_once() {
    let mut broken = store(true);
    broken.insert(bin_key(MODEL, 9), vec![1, 2, 3]);
    let (engine, snapshot) = engine(broken, Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    for _ in 0..2 {
        let (status, body) = post(&engine, &snapshot, json!({"q": "slack"})).await;
        assert_eq!((status, body["mode"].as_str()), (200, Some("lexical")));
    }
    assert_eq!(engine.embedder.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_same_sentence_is_embedded_once() {
    let (engine, snapshot) = engine(store(true), Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    post(&engine, &snapshot, json!({"q": "Send a message!"})).await;
    post(&engine, &snapshot, json!({"q": "send a  message"})).await;
    assert_eq!(engine.embedder.calls.load(Ordering::SeqCst), 1);
    post(&engine, &snapshot, json!({"q": "something else"})).await;
    assert_eq!(engine.embedder.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_new_index_is_picked_up_without_a_restart() {
    let (engine, snapshot) = engine(store(false), Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    let (_, before) = post(&engine, &snapshot, json!({"q": "zzz"})).await;
    assert_eq!(before["mode"], "lexical");
    // CI uploads the index; the engine reads the same bucket.
    let indexed = store(true);
    let engine2 = SearchEngine::new(indexed, Fake::new(&[1.0, 0.0, 0.0, 0.0]), Duration::ZERO);
    let (_, after) = post(&engine2, &snapshot, json!({"q": "zzz"})).await;
    assert_eq!(after["mode"], "semantic");
}

#[tokio::test]
async fn filters_work_like_the_listing() {
    let (engine, snapshot) = engine(store(true), Fake::new(&[0.0, 0.0, 1.0, 0.0])).await;
    // pdf-reader needs app 0.5.0 and has a linux-x64 build only.
    let all = post(&engine, &snapshot, json!({"q": "read a pdf"})).await.1;
    assert_eq!(names(&all)[0], "pdf-reader");
    let old_app = post(
        &engine,
        &snapshot,
        json!({"q": "read a pdf", "app_version": "0.4.0"}),
    )
    .await
    .1;
    assert!(!names(&old_app).contains(&"pdf-reader"));
    let mac = post(
        &engine,
        &snapshot,
        json!({"q": "read a pdf", "platform": "darwin-arm64"}),
    )
    .await
    .1;
    assert!(!names(&mac).contains(&"pdf-reader"));
    let linux = post(
        &engine,
        &snapshot,
        json!({"q": "read a pdf", "platform": "linux-x64", "app_version": "0.5.0"}),
    )
    .await
    .1;
    assert_eq!(names(&linux)[0], "pdf-reader");
    // The beta channel shows slack's beta version.
    let (engine, snapshot) = self::engine(store(true), Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    let beta = post(&engine, &snapshot, json!({"q": "slack", "channel": "beta"}))
        .await
        .1;
    assert_eq!(beta["items"][0]["version"], "0.3.0-beta.1");
    let stable = post(&engine, &snapshot, json!({"q": "slack"})).await.1;
    assert_eq!(stable["items"][0]["version"], "0.2.0");
}

#[tokio::test]
async fn k_limits_the_answer() {
    let (engine, snapshot) = engine(store(false), Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    let (_, body) = post(
        &engine,
        &snapshot,
        json!({"q": "slack bmkg pdf reader", "k": 1}),
    )
    .await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let (engine, snapshot) = engine(store(true), Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    let long = "x".repeat(513);
    for body in [
        json!({"q": ""}),
        json!({"q": "   "}),
        json!({"q": long}),
        json!({"q": "ok", "k": 0}),
        json!({"q": "ok", "k": 21}),
        json!({"q": "ok", "k": "many"}),
        json!({"q": "ok", "kind": "movie"}),
        json!({"q": "ok", "channel": "nightly"}),
        json!({"q": "ok", "app_version": "new"}),
        json!({"k": 3}),
        json!({"q": 5}),
    ] {
        let (status, answer) = post(&engine, &snapshot, body.clone()).await;
        assert_eq!(status, 400, "{body}");
        assert!(answer["error"].is_string());
    }
    for raw in [&b"not json"[..], b"", b"[]"] {
        let response = engine.handle(Some(&snapshot), raw).await;
        assert_eq!(response.status, 400);
    }
    // 512 bytes is the longest sentence; two kilobytes the largest body.
    let exact = post(&engine, &snapshot, json!({"q": "x".repeat(512)})).await;
    assert_eq!(exact.0, 200);
    let huge = engine
        .handle(Some(&snapshot), &vec![b' '; MAX_BODY_BYTES + 1])
        .await;
    assert_eq!(huge.status, 413);
    assert_eq!(huge.max_age, 0);
    let before_head = engine.handle(None, br#"{"q": "ok"}"#).await;
    assert_eq!((before_head.status, before_head.max_age), (503, 0));
}

#[tokio::test]
async fn skills_are_searched_on_request() {
    let mut all = versions();
    all.push(Version {
        kind: Kind::Skill,
        name: "writer",
        version: "0.1.0",
        entry: json!({"name": "writer", "version": "0.1.0", "description": "Writes polite replies"}),
    });
    let store = store_with(&all, 3);
    let (engine, snapshot) = engine(store, Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    let (_, body) = post(
        &engine,
        &snapshot,
        json!({"q": "writer polite replies", "kind": "skill"}),
    )
    .await;
    assert_eq!(names(&body), vec!["writer"]);
    assert_eq!(body["items"][0]["kind"], "skill");
    let (_, plugins) = post(&engine, &snapshot, json!({"q": "writer polite replies"})).await;
    assert!(!names(&plugins).contains(&"writer"));
}

#[tokio::test]
async fn a_yanked_version_is_never_returned() {
    let all = versions();
    let mut store = store_with(&all, 9);
    // Re-pin: slack 0.2.0 yanked.
    let head: Value = serde_json::from_slice(&store.objects["head.json"]).unwrap();
    let mut text: Value = serde_json::from_str(head["head"].as_str().unwrap()).unwrap();
    text["plugins"]["slack"]["yanked"] = json!({"0.2.0": "broken"});
    store.insert(
        "head.json",
        serde_json::to_vec(&json!({"head": format!("{text}\n"), "signature": "s"})).unwrap(),
    );
    let (engine, snapshot) = engine(store, Fake::new(&[1.0, 0.0, 0.0, 0.0])).await;
    let (_, body) = post(&engine, &snapshot, json!({"q": "send messages to slack"})).await;
    assert!(!names(&body).contains(&"slack"));
    let _ = statement_key("");
}

// ---- the sentence is never logged ----

#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

/// One subscriber for the whole test process, installed before any test logs, so no call site is cached as
/// "nobody listens" and every test's log lines land here.
fn captured() -> &'static Captured {
    static CAPTURED: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
    CAPTURED.get_or_init(|| {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(captured.clone())
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        captured
    })
}

#[tokio::test]
async fn the_sentence_never_reaches_a_log() {
    let secret = "rahasia-klien-pt-xyz";
    for fake in [
        Fake::new(&[0.0, 1.0, 0.0, 0.0]),
        Fake {
            answer: Err("ThrottlingException".to_owned()),
            calls: AtomicUsize::new(0),
        },
    ] {
        let (engine, snapshot) = engine(store(true), fake).await;
        let sentence = format!("kirim {secret} ke slack");
        post(&engine, &snapshot, json!({"q": sentence})).await;
        post(&engine, &snapshot, json!({"q": sentence, "k": 0})).await;
        engine
            .handle(Some(&snapshot), format!("{{\"q\": \"{secret}\"").as_bytes())
            .await;
    }
    let log = String::from_utf8(captured().0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("took_ms"), "something is logged: {log}");
    assert!(log.contains("ThrottlingException"), "{log}");
    assert!(!log.contains(secret), "{log}");
    assert!(!log.contains("slack ke"), "{log}");
}
