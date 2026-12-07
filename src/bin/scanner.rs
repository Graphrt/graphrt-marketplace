//! The scanner function (container image, VPC without internet): one SQS message, one submission, one record.
//!
//! `scanner --local <tarball> [--db-dir <clamav databases>] [--osv-index <osv-npm.json.gz>]` runs the same
//! pipeline on a file for the image smoke test and for measuring time and memory (no AWS, no queue).

use std::path::PathBuf;
use std::sync::Arc;

use aws_lambda_events::event::sqs::SqsEvent;
use graphrt_marketplace::scan::engine::clam::{ClamOutcome, ClamScanner, MalwareEngine};
use graphrt_marketplace::scan::engine::pipeline::{Pipeline, ScanError};
use graphrt_marketplace::scan::engine::yara::YaraEngine;
use graphrt_marketplace::scan::record::{
    FEEDS_SCHEMA, FeedEntry, FeedsManifest, OSV_INDEX_KEY, ScanMessage,
};
use graphrt_marketplace::store::{ObjectStore, S3Store, SharedMemoryStore};
use lambda_runtime::{Error, LambdaEvent, service_fn};
use sha2::{Digest, Sha256};

/// The last receive: when this one fails too, the submission goes to a human instead of the dead letter queue.
const LAST_ATTEMPT: u32 = 3;
const SCANNER_VERSION: &str = concat!("graphrt-marketplace-scanner/", env!("CARGO_PKG_VERSION"));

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
    let config = aws_config::load_from_env().await;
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
        SCANNER_VERSION.to_owned(),
    ));
    lambda_runtime::run(service_fn(move |event: LambdaEvent<SqsEvent>| {
        let pipeline = Arc::clone(&pipeline);
        async move { handle(&pipeline, event.payload).await }
    }))
    .await
}

async fn handle<S, M>(pipeline: &Pipeline<S, M>, event: SqsEvent) -> Result<(), Error>
where
    S: ObjectStore + graphrt_marketplace::store::PublishStore,
    M: MalwareEngine,
{
    for record in event.records {
        let Some(body) = record.body.as_deref() else {
            continue;
        };
        let attempt: u32 = record
            .attributes
            .get("ApproximateReceiveCount")
            .and_then(|count| count.parse().ok())
            .unwrap_or(1);
        let message: ScanMessage = match serde_json::from_str(body) {
            Ok(message) => message,
            Err(failure) => {
                // Nobody can say which submission it was for; it is dropped, and the stuck-scan rule of the
                // reconcile function sends that submission to a human.
                tracing::error!(%failure, "a scan message is not readable; dropped");
                continue;
            }
        };
        match pipeline.process(&message).await {
            Ok(done) => tracing::info!(
                submission = %message.id,
                verdict = ?done.report.verdict,
                stable = done.is_stable(),
                findings = done.report.findings.len(),
                "scan stored"
            ),
            Err(ScanError::BadMessage(why)) => {
                tracing::error!(%why, submission = %message.id, "a scan message is invalid; dropped")
            }
            Err(ScanError::Storage(why)) if attempt >= LAST_ATTEMPT => {
                tracing::error!(%why, submission = %message.id, attempt, "last attempt failed; the submission goes to a human");
                pipeline
                    .fail(&message, &format!("the scan failed {attempt} times: {why}"))
                    .await
                    .map_err(|failure| failure.to_string())?;
            }
            Err(failure) => return Err(failure.to_string().into()),
        }
    }
    Ok(())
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
    // The feeds of a local run: fresh entries for what is on disk (the ClamAV databases are read from `--db-dir`)
    // and the advisory index given, or an empty one.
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
    let feed = |name: &str, key: &str, sha256: String, bytes: u64| FeedEntry {
        name: name.to_owned(),
        key: key.to_owned(),
        sha256,
        bytes,
        version: None,
        fetched_at: now.clone(),
    };
    let mut feeds = vec![feed(
        "osv-npm",
        OSV_INDEX_KEY,
        hex::encode(Sha256::digest(&compressed)),
        compressed.len() as u64,
    )];
    for file in graphrt_marketplace::scan::record::CLAMAV_FILES {
        feeds.push(feed(
            file,
            &format!("{}{file}", graphrt_marketplace::scan::record::CLAMAV_PREFIX),
            "0".repeat(64),
            0,
        ));
    }
    store.insert(OSV_INDEX_KEY, compressed);
    let manifest = FeedsManifest {
        schema: FEEDS_SCHEMA.to_owned(),
        updated_at: now,
        feeds,
    };
    store.insert("scan-feeds/manifest.json", serde_json::to_vec(&manifest)?);
    struct Local(ClamScanner);
    impl MalwareEngine for Local {
        async fn prepare<S: ObjectStore>(&self, _: &S, _: &FeedsManifest) -> Result<(), String> {
            Ok(())
        }
        async fn scan(
            &self,
            work_dir: &std::path::Path,
            files: &[(String, Vec<u8>)],
        ) -> Result<ClamOutcome, String> {
            MalwareEngine::scan(&self.0, work_dir, files).await
        }
    }
    let pipeline = Pipeline::new(
        store,
        Local(ClamScanner {
            binary: PathBuf::from(
                std::env::var("CLAMSCAN").unwrap_or_else(|_| "clamscan".to_owned()),
            ),
            database_dir: db_dir,
        }),
        YaraEngine::new()?,
        std::env::temp_dir(),
        SCANNER_VERSION.to_owned(),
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
