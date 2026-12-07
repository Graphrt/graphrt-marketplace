//! The feeds function (container image, has internet, sees no upload): refreshes the ClamAV databases and the
//! advisory index in `scan-feeds/`, every 12 hours. It fails (and the alarm fires) when a source could not be refreshed;
//! what it did store stays, and the scanner treats an old feed as stale.

use std::path::PathBuf;

use graphrt_marketplace::scan::engine::feeds::{FeedLimits, FeedsJob, OSV_NPM_URL};
use graphrt_marketplace::store::S3Store;
use lambda_runtime::{Error, LambdaEvent, service_fn};
use serde_json::Value;

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_current_span(false)
        .without_time()
        .with_writer(std::io::stderr)
        .init();
    let bucket =
        std::env::var("MARKETPLACE_BUCKET").map_err(|_| "MARKETPLACE_BUCKET is not set")?;
    let prefix = std::env::var("MARKETPLACE_PREFIX").unwrap_or_else(|_| "v1/".to_owned());
    let config = aws_config::load_from_env().await;
    let store = S3Store::new(aws_sdk_s3::Client::new(&config), bucket, prefix);
    let job = std::sync::Arc::new(FeedsJob {
        store,
        work_dir: PathBuf::from("/tmp/feeds"),
        freshclam: std::env::var("FRESHCLAM")
            .map_or_else(|_| PathBuf::from("/usr/bin/freshclam"), PathBuf::from),
        osv_url: std::env::var("OSV_NPM_URL").unwrap_or_else(|_| OSV_NPM_URL.to_owned()),
        limits: FeedLimits::default(),
    });
    lambda_runtime::run(service_fn(move |_: LambdaEvent<Value>| {
        let job = std::sync::Arc::clone(&job);
        async move {
            let report = job.run().await;
            tracing::info!(updated = ?report.updated, confirmed = ?report.confirmed, errors = ?report.errors, "feeds refreshed");
            if report.errors.is_empty() {
                Ok(serde_json::json!({"updated": report.updated, "confirmed": report.confirmed}))
            } else {
                Err(Error::from(report.errors.join("; ")))
            }
        }
    }))
    .await
}
