//! The scanner function (container image, VPC without internet): one SQS message, one submission, one record.
//!
//! `scanner --local <tarball> [--db-dir <clamav databases>] [--osv-index <osv-npm.json.gz>]` runs the same
//! pipeline on a file for the image smoke test and for measuring time and memory (no AWS, no queue). It goes
//! through the production path for the databases too: they are put in an in-memory store with the sha256 of a feed
//! manifest and `ClamScanner::prepare` checks and installs them.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aws_lambda_events::event::sqs::SqsEvent;
use graphrt_marketplace::scan::engine::clam::ClamScanner;
use graphrt_marketplace::scan::engine::handler::handle_sqs;
use graphrt_marketplace::scan::engine::pipeline::Pipeline;
use graphrt_marketplace::scan::engine::yara::YaraEngine;
use graphrt_marketplace::scan::record::{
    CLAMAV_FILES, FEED_OSV, FEEDS_SCHEMA, FeedEntry, FeedsManifest, ScanMessage,
};
use graphrt_marketplace::store::{S3Store, SharedMemoryStore};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use sha2::{Digest, Sha256};

const SCANNER_VERSION: &str = concat!("graphrt-marketplace-scanner/", env!("CARGO_PKG_VERSION"));

/// The version recorded with a scan: the crate and the digest of the YARA rules.
fn scanner_version() -> String {
    format!(
        "{SCANNER_VERSION}+rules.{}",
        graphrt_marketplace::scan::engine::yara::rules_digest()
    )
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
        // stdout of `--local` is the record.
        .with_writer(std::io::stderr)
        .init();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().map(String::as_str) == Some("--local") {
        return local(&arguments).await;
    }

    let bucket =
        std::env::var("MARKETPLACE_BUCKET").map_err(|_| "MARKETPLACE_BUCKET is not set")?;
    let prefix = std::env::var("MARKETPLACE_PREFIX").unwrap_or_else(|_| "v1/".to_owned());
    // Only the Lambda environment: this VPC resolves no other name than the regional S3 endpoints.
    let config = graphrt_marketplace::store::scanner_sdk_config().await?;
    let store = S3Store::new(aws_sdk_s3::Client::new(&config), bucket, prefix);
    let malware = ClamScanner {
        binary: std::env::var("CLAMSCAN")
            .map_or_else(|_| PathBuf::from("/usr/bin/clamscan"), PathBuf::from),
        database_dir: PathBuf::from("/tmp/clamav"),
    };
    let pipeline = Arc::new(Pipeline::new(
        store,
        malware,
        YaraEngine::new()?,
        PathBuf::from("/tmp"),
        scanner_version(),
    ));
    lambda_runtime::run(service_fn(move |event: LambdaEvent<SqsEvent>| {
        let pipeline = Arc::clone(&pipeline);
        async move {
            let time_left = event
                .context
                .deadline()
                .duration_since(std::time::SystemTime::now())
                .unwrap_or(Duration::from_secs(60));
            handle_sqs(&pipeline, event.payload, time_left)
                .await
                .map_err(Error::from)
        }
    }))
    .await
}

/// Same pipeline over a file, with ClamAV databases from a directory.
async fn local(arguments: &[String]) -> Result<(), Error> {
    let option = |name: &str| {
        arguments
            .iter()
            .position(|argument| argument == name)
            .and_then(|at| arguments.get(at + 1))
            .cloned()
    };
    let tarball = option("--local").ok_or("--local needs a tarball")?;
    let db_dir = PathBuf::from(option("--db-dir").unwrap_or_else(|| "/tmp/clamav".to_owned()));
    let bytes = std::fs::read(&tarball)?;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let store = SharedMemoryStore::default();
    store.insert("publish/uploads/local.tar.gz", bytes);

    // The feeds as the feeds function would have stored them: the databases of `--db-dir` and an advisory index.
    let compressed = match option("--osv-index") {
        Some(index) => std::fs::read(&index)?,
        None => {
            use std::io::Write;
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(&serde_json::to_vec(
                &graphrt_marketplace::scan::osv::OsvIndex::default(),
            )?)?;
            encoder.finish()?
        }
    };
    let now = graphrt_marketplace::clock::now_iso();
    let mut feeds = Vec::new();
    for file in CLAMAV_FILES {
        let data = std::fs::read(db_dir.join(file))?;
        let key = format!("scan-feeds/clamav/local/{file}");
        feeds.push(FeedEntry {
            name: file.to_owned(),
            key: key.clone(),
            sha256: hex::encode(Sha256::digest(&data)),
            bytes: data.len() as u64,
            version: None,
            count: None,
            malicious: None,
            fetched_at: now.clone(),
        });
        store.insert(&key, data);
    }
    let osv_key = "scan-feeds/osv/local-npm.json.gz";
    feeds.push(FeedEntry {
        name: FEED_OSV.to_owned(),
        key: osv_key.to_owned(),
        sha256: hex::encode(Sha256::digest(&compressed)),
        bytes: compressed.len() as u64,
        version: None,
        count: None,
        malicious: None,
        fetched_at: now.clone(),
    });
    store.insert(osv_key, compressed);
    let manifest = FeedsManifest {
        schema: FEEDS_SCHEMA.to_owned(),
        updated_at: now,
        feeds,
    };
    store.insert("scan-feeds/manifest.json", serde_json::to_vec(&manifest)?);

    let prepared = std::env::temp_dir().join("clamav-prepared");
    let pipeline = Pipeline::new(
        store,
        ClamScanner {
            binary: PathBuf::from(
                std::env::var("CLAMSCAN").unwrap_or_else(|_| "clamscan".to_owned()),
            ),
            database_dir: prepared,
        },
        YaraEngine::new()?,
        std::env::temp_dir(),
        scanner_version(),
    );
    let started = std::time::Instant::now();
    let message = ScanMessage {
        id: "local".to_owned(),
        sha256,
        baseline: None,
        enqueued_at: graphrt_marketplace::clock::now_iso(),
    };
    let record = pipeline
        .process(&message)
        .await
        .map_err(|failure| failure.to_string())?;
    println!("{}", serde_json::to_string_pretty(&record)?);
    eprintln!("scan took {:.1}s", started.elapsed().as_secs_f64());
    Ok(())
}
