//! The reconcile function. Two triggers, one code path (`graphrt_marketplace::reconcile`):
//! - S3 tells it that the scanner stored `publish/scans/by-submission/<id>.json`: the submission becomes `rejected`
//!   or `pending` (the scanner's own role cannot write submissions);
//! - a schedule (every 10 minutes) sweeps the submissions still waiting for a scan, so a scanner that died, a
//!   message in the dead letter queue or a late result reaches a decision without the publisher asking.

use std::sync::Arc;
use std::time::Duration;

use graphrt_marketplace::audit::{AuditSink, NoAudit, S3Audit};
use graphrt_marketplace::cache::CatalogCache;
use graphrt_marketplace::clock::now_unix;
use graphrt_marketplace::reconcile::handle_event;
use graphrt_marketplace::scan::decision::Thresholds;
use graphrt_marketplace::store::S3Store;
use lambda_runtime::{Error, LambdaEvent, service_fn};
use serde_json::Value;

struct App<A> {
    store: S3Store,
    cache: CatalogCache<S3Store>,
    audit: A,
    prefix: String,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_current_span(false)
        .without_time()
        .init();
    let bucket =
        std::env::var("MARKETPLACE_BUCKET").map_err(|_| "MARKETPLACE_BUCKET is not set")?;
    let prefix = std::env::var("MARKETPLACE_PREFIX").unwrap_or_else(|_| "v1/".to_owned());
    let config = aws_config::load_from_env().await;
    let client = aws_sdk_s3::Client::new(&config);
    let store = S3Store::new(client.clone(), bucket.clone(), prefix.clone());
    let cache = CatalogCache::new(
        S3Store::new(client.clone(), bucket, prefix.clone()),
        Duration::from_secs(30),
    );
    match std::env::var("AUDIT_BUCKET") {
        Ok(audit_bucket) => {
            run(App {
                store,
                cache,
                audit: S3Audit::new(client, audit_bucket),
                prefix,
            })
            .await
        }
        Err(_) => {
            run(App {
                store,
                cache,
                audit: NoAudit,
                prefix,
            })
            .await
        }
    }
}

async fn run<A: AuditSink + 'static>(app: App<A>) -> Result<(), Error> {
    let app = Arc::new(app);
    lambda_runtime::run(service_fn(move |event: LambdaEvent<Value>| {
        let app = Arc::clone(&app);
        async move {
            let snapshot = app
                .cache
                .current()
                .await
                .map_err(|failure| format!("the catalog could not be loaded: {failure}"))?;
            handle_event(
                &app.store,
                &app.audit,
                snapshot.as_deref(),
                &Thresholds::default(),
                &app.prefix,
                &event.payload,
                now_unix(),
            )
            .await
            .map_err(Error::from)
        }
    }))
    .await
}
