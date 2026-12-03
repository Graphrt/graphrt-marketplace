//! Who calls the publisher API: a graphrt collab account (collab.graphrt.com, Google sign in), proven by the
//! caller's collab access token. The marketplace never stores the token: it asks collab `GET /v1/me` once and
//! remembers the answer for a few minutes, keyed by the token's sha256.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::model::sha256_hex;

/// A collab account.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Account {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("sign in with your graphrt collab account (graphrt plugin publish signs you in)")]
    Missing,
    #[error("the collab sign in is not valid any more; sign in again")]
    Rejected,
    #[error("collab could not be asked who you are: {0}")]
    Unavailable(String),
}

pub trait Identity: Send + Sync {
    /// The account of a bearer token.
    fn account(&self, token: &str) -> impl Future<Output = Result<Account, AuthError>> + Send;
}

#[derive(Debug, Deserialize)]
struct Me {
    account: Account,
}

const CACHE_FOR: Duration = Duration::from_secs(300);
const MAX_CACHED: usize = 10_000;

/// Asks the collab server (`<base>/v1/me`).
pub struct CollabIdentity {
    base_url: String,
    client: reqwest::Client,
    cache: Mutex<HashMap<String, (Account, Instant)>>,
}

impl CollabIdentity {
    /// # Errors
    /// When the HTTP client cannot be built.
    pub fn new(base_url: &str) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            client,
            cache: Mutex::new(HashMap::new()),
        })
    }
}

impl Identity for CollabIdentity {
    async fn account(&self, token: &str) -> Result<Account, AuthError> {
        let key = sha256_hex(token.as_bytes());
        if let Some(account) = self.cache.lock().ok().and_then(|cache| {
            cache
                .get(&key)
                .filter(|(_, at)| at.elapsed() < CACHE_FOR)
                .map(|(account, _)| account.clone())
        }) {
            return Ok(account);
        }
        let response = self
            .client
            .get(format!("{}/v1/me", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|error| AuthError::Unavailable(error.to_string()))?;
        match response.status().as_u16() {
            200 => {}
            401 | 403 => return Err(AuthError::Rejected),
            other => return Err(AuthError::Unavailable(format!("collab answered {other}"))),
        }
        let me: Me = response
            .json()
            .await
            .map_err(|error| AuthError::Unavailable(error.to_string()))?;
        if me.account.id.trim().is_empty() {
            return Err(AuthError::Rejected);
        }
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= MAX_CACHED {
                cache.retain(|_, (_, at)| at.elapsed() < CACHE_FOR);
            }
            cache.insert(key, (me.account.clone(), Instant::now()));
        }
        Ok(me.account)
    }
}

/// Tokens to accounts, for tests.
#[derive(Default)]
pub struct FixedIdentity {
    pub accounts: HashMap<String, Account>,
}

impl Identity for FixedIdentity {
    async fn account(&self, token: &str) -> Result<Account, AuthError> {
        self.accounts.get(token).cloned().ok_or(AuthError::Rejected)
    }
}
