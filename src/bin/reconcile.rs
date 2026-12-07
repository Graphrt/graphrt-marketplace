//! The reconcile function: when the scanner writes `publish/scans/by-submission/<id>.json`, S3 invokes this with
//! the API's role (the scanner's own role cannot write submissions) and the submission becomes `rejected` or
//! `pending` with the scan on it. See `graphrt_marketplace::reconcile`.

use std::sync::Arc;
use std::time::Duration;

use aws_lambda_events::event::s3::S3Event;
use graphrt_marketplace::audit::{AuditSink, NoAudit, S3Audit};
use graphrt_marketplace::cache::CatalogCache;
use graphrt_marketplace::clock::now_unix;
use graphrt_marketplace::reconcile::{ReconcileError, reconcile_submission};
use graphrt_marketplace::scan::decision::Thresholds;
use graphrt_marketplace::store::S3Store;
use lambda_runtime::{Error, LambdaEvent, service_fn};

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
    lambda_runtime::run(service_fn(move |event: LambdaEvent<S3Event>| {
        let app = Arc::clone(&app);
        async move { handle(&app, event.payload).await }
    }))
    .await
}

/// `v1/publish/scans/by-submission/<id>.json` to `<id>`; anything else is not ours.
fn submission_id<'a>(prefix: &str, key: &'a str) -> Option<&'a str> {
    let id = key
        .strip_prefix(prefix)?
        .strip_prefix("publish/scans/by-submission/")?
        .strip_suffix(".json")?;
    (!id.is_empty()
        && id.len() <= 40
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    .then_some(id)
}

async fn handle<A: AuditSink>(app: &App<A>, event: S3Event) -> Result<(), Error> {
    let snapshot = match app.cache.current().await {
        Ok(snapshot) => snapshot,
        Err(failure) => return Err(format!("the catalog could not be loaded: {failure}").into()),
    };
    let mut retry = Vec::new();
    for record in event.records {
        let Some(key) = record.s3.object.key.as_deref() else {
            continue;
        };
        let Some(id) = submission_id(&app.prefix, key) else {
            tracing::warn!(%key, "not a scan pointer; ignored");
            continue;
        };
        match reconcile_submission(
            &app.store,
            &app.audit,
            snapshot.as_deref(),
            &Thresholds::default(),
            id,
            now_unix(),
        )
        .await
        {
            Ok(done) => tracing::info!(submission = id, result = ?done, "reconciled"),
            Err(ReconcileError::Conflict) => retry.push(format!("{id}: changed at the same time")),
            Err(failure) => retry.push(format!("{id}: {failure}")),
        }
    }
    if retry.is_empty() {
        Ok(())
    } else {
        Err(retry.join("; ").into())
    }
}
