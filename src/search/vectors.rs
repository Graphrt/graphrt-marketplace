//! The vector index graphrt-plugins' CI writes next to the signed catalog, and its checks.
//!
//! ```text
//! v1/search/current.json                {"search": "<manifest text>", "signature": "<minisign>"}
//! v1/search/<model-id>/<head-seq>.bin   int8 vectors, `dim` bytes each
//! ```
//!
//! The manifest text is JSON: `model`, `dim`, `head_seq`, `bin_sha256` and per plugin `name`, `version`,
//! `statement_sha256` and `fields` (`field`, `text_sha256`, `offset` in bytes into the .bin file, and the
//! optional `text` that was embedded). The signature's trusted comment is
//! `graphrt search model=<id> head_seq=<n> sha256=<sha256 of the manifest text>`.
//!
//! The service holds no key, so these are consistency checks (the trusted comment names this very text, the
//! .bin is the file the manifest hashes, every offset is inside it), not the security boundary: clients verify
//! every statement they get, and a wrong index can only reorder results.

use std::collections::HashMap;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::model::sha256_hex;
use crate::store::{ObjectStore, StoreError};

pub const MANIFEST_KEY: &str = "search/current.json";
const MAX_DIM: usize = 4096;

pub fn bin_key(model: &str, head_seq: u64) -> String {
    format!("search/{model}/{head_seq}.bin")
}

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    /// The index cannot be used and will not get better until CI writes another one.
    #[error("invalid search index: {0}")]
    Invalid(String),
    /// Reading failed or the file is not there (yet): try again later.
    #[error("search index not readable: {0}")]
    Unavailable(String),
}

impl From<StoreError> for IndexError {
    fn from(error: StoreError) -> Self {
        IndexError::Unavailable(error.to_string())
    }
}

#[derive(Deserialize)]
struct SignedManifest {
    search: String,
    signature: String,
}

#[derive(Deserialize)]
struct Manifest {
    model: String,
    dim: usize,
    head_seq: u64,
    bin_sha256: String,
    #[serde(default)]
    plugins: Vec<ManifestPlugin>,
}

#[derive(Deserialize)]
struct ManifestPlugin {
    name: String,
    version: String,
    statement_sha256: String,
    #[serde(default)]
    fields: Vec<ManifestField>,
}

#[derive(Deserialize)]
struct ManifestField {
    field: String,
    offset: usize,
    #[serde(default)]
    text: Option<String>,
}

/// One embedded text of a plugin.
#[derive(Debug, Clone)]
pub struct FieldVector {
    pub field: String,
    pub text: Option<String>,
    /// Index into [`VectorSet`]'s vectors.
    slot: usize,
}

#[derive(Debug, Clone)]
pub struct EntryVectors {
    pub version: String,
    pub statement_sha256: String,
    pub fields: Vec<FieldVector>,
}

#[derive(Debug)]
pub struct VectorSet {
    pub model: String,
    pub dim: usize,
    pub head_seq: u64,
    bin: Vec<u8>,
    /// Offset of every vector in `bin`, and its length.
    offsets: Vec<usize>,
    norms: Vec<f32>,
    /// Plugin name -> its entries (one per indexed version).
    pub entries: HashMap<String, Vec<EntryVectors>>,
}

/// Weight of a field in a plugin's score: the best weighted field counts.
pub fn field_weight(field: &str) -> f32 {
    match field {
        "overview" | "terms" => 1.0,
        _ => 0.9,
    }
}

impl VectorSet {
    /// Checks the manifest file and reads the .bin it names from `store`.
    pub async fn load(store: &impl ObjectStore, manifest_file: &[u8]) -> Result<Self, IndexError> {
        let signed: SignedManifest = serde_json::from_slice(manifest_file)
            .map_err(|error| IndexError::Invalid(format!("current.json: {error}")))?;
        let manifest: Manifest = serde_json::from_str(&signed.search)
            .map_err(|error| IndexError::Invalid(format!("manifest: {error}")))?;
        check_trusted_comment(&signed, &manifest)?;
        if manifest.dim == 0 || manifest.dim > MAX_DIM {
            return Err(IndexError::Invalid(format!("dim {}", manifest.dim)));
        }
        if !manifest.model.starts_with("cohere.embed-") {
            return Err(IndexError::Invalid(format!(
                "model `{}` is not one the service can ask",
                manifest.model
            )));
        }
        let bin = store
            .get(&bin_key(&manifest.model, manifest.head_seq))
            .await?
            .ok_or_else(|| IndexError::Unavailable("the vector file is not stored".to_owned()))?;
        if sha256_hex(&bin) != manifest.bin_sha256.to_ascii_lowercase() {
            return Err(IndexError::Invalid(
                "the vector file does not match bin_sha256".to_owned(),
            ));
        }
        Self::build(manifest, bin)
    }

    fn build(manifest: Manifest, bin: Vec<u8>) -> Result<Self, IndexError> {
        let dim = manifest.dim;
        let mut offsets = Vec::new();
        let mut norms = Vec::new();
        let mut entries: HashMap<String, Vec<EntryVectors>> = HashMap::new();
        for plugin in manifest.plugins {
            let mut fields = Vec::new();
            for field in plugin.fields {
                let end = field
                    .offset
                    .checked_add(dim)
                    .filter(|end| *end <= bin.len());
                let Some(end) = end else {
                    return Err(IndexError::Invalid(format!(
                        "{}: offset {} is outside the vector file",
                        plugin.name, field.offset
                    )));
                };
                let norm = bin[field.offset..end]
                    .iter()
                    .map(|byte| {
                        let value = f32::from(*byte as i8);
                        value * value
                    })
                    .sum::<f32>()
                    .sqrt();
                if norm == 0.0 {
                    continue;
                }
                fields.push(FieldVector {
                    field: field.field,
                    text: field.text,
                    slot: offsets.len(),
                });
                offsets.push(field.offset);
                norms.push(norm);
            }
            entries.entry(plugin.name).or_default().push(EntryVectors {
                version: plugin.version,
                statement_sha256: plugin.statement_sha256.to_ascii_lowercase(),
                fields,
            });
        }
        Ok(Self {
            model: manifest.model,
            dim,
            head_seq: manifest.head_seq,
            bin,
            offsets,
            norms,
            entries,
        })
    }

    /// Cosine of a unit query vector with one stored vector.
    pub fn cosine(&self, query: &[f32], field: &FieldVector) -> f32 {
        let start = self.offsets[field.slot];
        let vector = &self.bin[start..start + self.dim];
        let dot: f32 = query
            .iter()
            .zip(vector)
            .map(|(q, v)| q * f32::from(*v as i8))
            .sum();
        dot / self.norms[field.slot]
    }
}

/// The signature's `trusted comment:` line must name this manifest: model, head_seq and the sha256 of its text.
fn check_trusted_comment(signed: &SignedManifest, manifest: &Manifest) -> Result<(), IndexError> {
    let comment = signed
        .signature
        .lines()
        .find_map(|line| line.strip_prefix("trusted comment: "))
        .ok_or_else(|| IndexError::Invalid("the signature has no trusted comment".to_owned()))?;
    let expected = format!(
        "graphrt search model={} head_seq={} sha256={}",
        manifest.model,
        manifest.head_seq,
        hex::encode(Sha256::digest(signed.search.as_bytes()))
    );
    if comment.trim() != expected {
        return Err(IndexError::Invalid(
            "the trusted comment does not name this manifest".to_owned(),
        ));
    }
    Ok(())
}

/// Scales a vector to length 1 (`None` for a zero vector).
pub fn unit(vector: &[f32]) -> Option<Vec<f32>> {
    let norm = vector.iter().map(|x| x * x).sum::<f32>().sqrt();
    (norm > 0.0 && norm.is_finite()).then(|| vector.iter().map(|x| x / norm).collect())
}

#[cfg(test)]
pub mod fixtures {
    //! Builds a manifest file the way PR 3's CI writes it, for tests.
    use super::*;
    use serde_json::json;

    pub struct PluginVectors {
        pub name: String,
        pub version: String,
        pub statement_sha256: String,
        /// (field, text, int8 vector)
        pub fields: Vec<(String, Option<String>, Vec<i8>)>,
    }

    /// `(current.json bytes, .bin bytes)`; `dim` is taken from the first vector.
    pub fn manifest_and_bin(
        model: &str,
        head_seq: u64,
        plugins: &[PluginVectors],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut bin: Vec<u8> = Vec::new();
        let mut dim = 0;
        let listed: Vec<_> = plugins
            .iter()
            .map(|plugin| {
                let fields: Vec<_> = plugin
                    .fields
                    .iter()
                    .map(|(field, text, vector)| {
                        dim = vector.len();
                        let offset = bin.len();
                        bin.extend(vector.iter().map(|value| *value as u8));
                        json!({"field": field, "text_sha256": sha256_hex(field.as_bytes()), "offset": offset, "text": text})
                    })
                    .collect();
                json!({"name": plugin.name, "version": plugin.version, "statement_sha256": plugin.statement_sha256, "fields": fields})
            })
            .collect();
        let text = json!({"model": model, "dim": dim, "head_seq": head_seq, "bin_sha256": sha256_hex(&bin), "plugins": listed})
            .to_string();
        let signature = format!(
            "untrusted comment: test\nsig\ntrusted comment: graphrt search model={model} head_seq={head_seq} sha256={}\nsig2\n",
            sha256_hex(text.as_bytes())
        );
        (
            json!({"search": text, "signature": signature})
                .to_string()
                .into_bytes(),
            bin,
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::fixtures::*;
    use super::*;
    use crate::store::MemoryStore;

    const MODEL: &str = "cohere.embed-multilingual-v3";

    fn plugins() -> Vec<PluginVectors> {
        vec![PluginVectors {
            name: "a".to_owned(),
            version: "1.0.0".to_owned(),
            statement_sha256: "AB".repeat(32),
            fields: vec![("overview".to_owned(), None, vec![3, 4, 0, 0])],
        }]
    }

    fn store(manifest_and_bin: &(Vec<u8>, Vec<u8>)) -> MemoryStore {
        let mut store = MemoryStore::default();
        store.insert(bin_key(MODEL, 7), manifest_and_bin.1.clone());
        store
    }

    #[tokio::test]
    async fn loads_and_scores_by_cosine() {
        let files = manifest_and_bin(MODEL, 7, &plugins());
        let set = VectorSet::load(&store(&files), &files.0).await.unwrap();
        assert_eq!((set.dim, set.head_seq), (4, 7));
        let entry = &set.entries["a"][0];
        assert_eq!(entry.statement_sha256, "ab".repeat(32));
        let same = set.cosine(&unit(&[3.0, 4.0, 0.0, 0.0]).unwrap(), &entry.fields[0]);
        let orthogonal = set.cosine(&unit(&[0.0, 0.0, 1.0, 0.0]).unwrap(), &entry.fields[0]);
        assert!((same - 1.0).abs() < 1e-5 && orthogonal.abs() < 1e-5);
    }

    #[tokio::test]
    async fn a_changed_vector_file_is_refused() {
        let files = manifest_and_bin(MODEL, 7, &plugins());
        let mut tampered = store(&files);
        tampered.insert(bin_key(MODEL, 7), vec![1, 2, 3, 4]);
        assert!(matches!(
            VectorSet::load(&tampered, &files.0).await,
            Err(IndexError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn a_missing_vector_file_is_retried_later() {
        let files = manifest_and_bin(MODEL, 7, &plugins());
        assert!(matches!(
            VectorSet::load(&MemoryStore::default(), &files.0).await,
            Err(IndexError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn a_trusted_comment_for_another_text_is_refused() {
        let files = manifest_and_bin(MODEL, 7, &plugins());
        let mut value: serde_json::Value = serde_json::from_slice(&files.0).unwrap();
        value["signature"] = "untrusted comment: x\nsig\ntrusted comment: graphrt search model=m head_seq=7 sha256=00\nsig2\n".into();
        let forged = serde_json::to_vec(&value).unwrap();
        assert!(matches!(
            VectorSet::load(&store(&files), &forged).await,
            Err(IndexError::Invalid(_))
        ));
        value["signature"] = "sig".into();
        assert!(matches!(
            VectorSet::load(&store(&files), &serde_json::to_vec(&value).unwrap()).await,
            Err(IndexError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn an_offset_outside_the_file_and_a_foreign_model_are_refused() {
        let mut broken = plugins();
        broken[0].fields[0].2 = vec![1, 2, 3, 4];
        let files = manifest_and_bin(MODEL, 7, &broken);
        // The manifest claims a vector beyond the end of a shorter file.
        let mut value: serde_json::Value = serde_json::from_slice(&files.0).unwrap();
        let mut text: serde_json::Value =
            serde_json::from_str(value["search"].as_str().unwrap()).unwrap();
        text["plugins"][0]["fields"][0]["offset"] = 100.into();
        let text = text.to_string();
        value["signature"] = format!(
            "x\ntrusted comment: graphrt search model={MODEL} head_seq=7 sha256={}\n",
            sha256_hex(text.as_bytes())
        )
        .into();
        value["search"] = text.into();
        assert!(matches!(
            VectorSet::load(&store(&files), &serde_json::to_vec(&value).unwrap()).await,
            Err(IndexError::Invalid(_))
        ));

        let foreign = manifest_and_bin("amazon.titan-embed-text-v2:0", 7, &plugins());
        let mut other = MemoryStore::default();
        other.insert(
            bin_key("amazon.titan-embed-text-v2:0", 7),
            foreign.1.clone(),
        );
        assert!(matches!(
            VectorSet::load(&other, &foreign.0).await,
            Err(IndexError::Invalid(_))
        ));
    }
}
