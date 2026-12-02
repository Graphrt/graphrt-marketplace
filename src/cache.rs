//! Keeps the loaded catalog for the life of a Lambda execution environment and refreshes it at most every
//! `refresh_after`: the head is re-read, and only statements the snapshot does not have yet are fetched.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::catalog::{LoadError, Snapshot, load};
use crate::store::ObjectStore;

pub struct CatalogCache<S> {
    store: S,
    refresh_after: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    loaded_at: Option<Instant>,
    snapshot: Option<Arc<Snapshot>>,
}

impl<S: ObjectStore> CatalogCache<S> {
    pub fn new(store: S, refresh_after: Duration) -> Self {
        Self {
            store,
            refresh_after,
            state: Mutex::new(State::default()),
        }
    }

    /// The current snapshot (`None` before the first publish). When a refresh fails, the previous snapshot keeps
    /// being served and the error is logged; only a first load that fails is an error.
    pub async fn current(&self) -> Result<Option<Arc<Snapshot>>, LoadError> {
        let mut state = self.state.lock().await;
        let fresh = state
            .loaded_at
            .is_some_and(|loaded_at| loaded_at.elapsed() < self.refresh_after);
        if fresh {
            return Ok(state.snapshot.clone());
        }
        match load(&self.store, state.snapshot.as_deref()).await {
            Ok(snapshot) => {
                state.snapshot = snapshot.map(Arc::new);
                state.loaded_at = Some(Instant::now());
                Ok(state.snapshot.clone())
            }
            Err(error) if state.snapshot.is_some() => {
                tracing::error!(%error, "catalog refresh failed; serving the previous snapshot");
                state.loaded_at = Some(Instant::now());
                Ok(state.snapshot.clone())
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::catalog::HEAD_KEY;
    use crate::catalog::fixtures::*;
    use crate::model::Kind;
    use serde_json::json;

    #[tokio::test]
    async fn serves_the_cached_snapshot_until_it_is_stale() {
        let store = store_with(
            &[Version {
                kind: Kind::Plugin,
                name: "a",
                version: "1.0.0",
                entry: plugin_entry("a", "1.0.0", json!({})),
            }],
            1,
        );
        let cache = CatalogCache::new(store, Duration::from_secs(3600));
        let first = cache.current().await.unwrap().unwrap();
        let second = cache.current().await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }

    /// A store whose objects a test can change while a cache reads it.
    #[derive(Clone)]
    struct SharedStore(Arc<std::sync::Mutex<crate::store::MemoryStore>>);

    impl ObjectStore for SharedStore {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, crate::store::StoreError> {
            Ok(self
                .0
                .lock()
                .map(|store| store.objects.get(key).cloned())
                .unwrap_or(None))
        }
    }

    #[tokio::test]
    async fn a_failed_refresh_keeps_the_previous_snapshot() {
        let versions = [Version {
            kind: Kind::Plugin,
            name: "a",
            version: "1.0.0",
            entry: plugin_entry("a", "1.0.0", json!({})),
        }];
        let shared = SharedStore(Arc::new(std::sync::Mutex::new(store_with(&versions, 1))));
        let cache = CatalogCache::new(shared.clone(), Duration::ZERO);
        assert_eq!(cache.current().await.unwrap().unwrap().head.seq, 1);
        shared
            .0
            .lock()
            .unwrap()
            .insert(HEAD_KEY, b"not json".to_vec());
        assert_eq!(cache.current().await.unwrap().unwrap().head.seq, 1);
        // A cache that never loaded has nothing to fall back on.
        assert!(
            CatalogCache::new(shared, Duration::ZERO)
                .current()
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_new_head_is_picked_up_on_refresh() {
        let one = [Version {
            kind: Kind::Plugin,
            name: "a",
            version: "1.0.0",
            entry: plugin_entry("a", "1.0.0", json!({})),
        }];
        let shared = SharedStore(Arc::new(std::sync::Mutex::new(store_with(&one, 1))));
        let cache = CatalogCache::new(shared.clone(), Duration::ZERO);
        assert_eq!(cache.current().await.unwrap().unwrap().head.seq, 1);
        let two = [
            Version {
                kind: Kind::Plugin,
                name: "a",
                version: "1.0.0",
                entry: plugin_entry("a", "1.0.0", json!({})),
            },
            Version {
                kind: Kind::Plugin,
                name: "a",
                version: "1.1.0",
                entry: plugin_entry("a", "1.1.0", json!({})),
            },
        ];
        *shared.0.lock().unwrap() = store_with(&two, 2);
        let snapshot = cache.current().await.unwrap().unwrap();
        assert_eq!(snapshot.head.seq, 2);
        assert_eq!(
            snapshot.listing(Kind::Plugin, "a").unwrap().versions.len(),
            2
        );
    }
}
