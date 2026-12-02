//! The signed documents the marketplace stores, as graphrt-plugins' release workflow writes them
//! (`scripts/lib/marketplace.mjs` there):
//!
//! - `v1/head.json`: `{"head": "<exact signed bytes>", "signature": "<minisign signature>"}`
//! - `v1/statements/<sha256 of the statement bytes>.json`: `{"statement": "...", "signature": "..."}`
//!
//! The service never re-serialises a signed document: clients get the exact bytes and verify them with the
//! Graphrt release key. Parsing here only builds the search index.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const HEAD_SCHEMA: &str = "graphrt.head/1";
pub const RELEASE_STATEMENT_SCHEMA: &str = "graphrt.release/1";

/// A signed document as stored: the exact signed text and its detached minisign signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHead {
    pub head: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedStatement {
    pub statement: String,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Plugin,
    Skill,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Plugin => "plugin",
            Kind::Skill => "skill",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Stable,
    Beta,
}

impl Channel {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "stable" => Some(Channel::Stable),
            "beta" => Some(Channel::Beta),
            _ => None,
        }
    }
}

/// `graphrt.head/1`: what is valid and what each channel points at.
#[derive(Debug, Clone, Deserialize)]
pub struct Head {
    pub schema: String,
    pub seq: u64,
    pub generated_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub plugins: BTreeMap<String, HeadEntry>,
    #[serde(default)]
    pub skills: BTreeMap<String, HeadEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HeadEntry {
    pub stable: Option<String>,
    pub beta: Option<String>,
    /// version -> sha256 (hex) of its statement bytes
    #[serde(default)]
    pub statements: BTreeMap<String, String>,
    /// version -> reason
    #[serde(default)]
    pub yanked: BTreeMap<String, String>,
    #[serde(default)]
    pub deprecated: Option<serde_json::Value>,
}

impl Head {
    pub fn section(&self, kind: Kind) -> &BTreeMap<String, HeadEntry> {
        match kind {
            Kind::Plugin => &self.plugins,
            Kind::Skill => &self.skills,
        }
    }
}

/// `graphrt.release/1`: one plugin or skill version. `entry` is that version's `index-v2.json` entry.
#[derive(Debug, Clone, Deserialize)]
pub struct Statement {
    pub schema: String,
    pub kind: Kind,
    pub name: String,
    pub version: String,
    pub channel: Channel,
    pub published_at: String,
    pub entry: serde_json::Value,
}

/// Lower-case hex sha256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_is_lower_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn channel_parses_known_names_only() {
        assert_eq!(Channel::parse("beta"), Some(Channel::Beta));
        assert_eq!(Channel::parse("nightly"), None);
    }
}
