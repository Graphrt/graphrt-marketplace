//! Lambda entry point: HTTP API (payload 2.0) -> api::handle (read only) or publish::handle (`/v1/publish/...`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use graphrt_marketplace::api::{self, Body};
use graphrt_marketplace::audit::S3Audit;
use graphrt_marketplace::bedrock::BedrockEmbedder;
use graphrt_marketplace::cache::CatalogCache;
use graphrt_marketplace::identity::CollabIdentity;
use graphrt_marketplace::publish::{self, PublishContext, RateLimits};
use graphrt_marketplace::queue::SqsQueue;
use graphrt_marketplace::scan::decision::Thresholds;
use graphrt_marketplace::search::SearchEngine;
use graphrt_marketplace::store::S3Store;
use lambda_http::{Body as LambdaBody, Error, Request, RequestExt, Response, run, service_fn};

const DEFAULT_REFRESH_SECONDS: u64 = 30;
const DEFAULT_COLLAB_URL: &str = "https://collab.graphrt.com";
/// The vector index and the model it names live in this region (Cohere Embed Multilingual v3).
const DEFAULT_BEDROCK_REGION: &str = "ap-southeast-1";

struct App {
    cache: CatalogCache<S3Store>,
    publish: PublishContext<S3Store, CollabIdentity, SqsQueue, S3Audit>,
    search: SearchEngine<S3Store, BedrockEmbedder>,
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
    let refresh_seconds = std::env::var("MARKETPLACE_REFRESH_SECONDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_REFRESH_SECONDS);
    let collab_url = std::env::var("COLLAB_URL").unwrap_or_else(|_| DEFAULT_COLLAB_URL.to_owned());

    let queue_url = std::env::var("SCAN_QUEUE_URL").map_err(|_| "SCAN_QUEUE_URL is not set")?;
    let audit_bucket = std::env::var("AUDIT_BUCKET").map_err(|_| "AUDIT_BUCKET is not set")?;
    let limits = RateLimits::from_env_text(std::env::var("RATE_LIMITS").ok().as_deref());

    let bedrock_region =
        std::env::var("BEDROCK_REGION").unwrap_or_else(|_| DEFAULT_BEDROCK_REGION.to_owned());

    let config = aws_config::load_from_env().await;
    let client = aws_sdk_s3::Client::new(&config);
    let bedrock = aws_sdk_bedrockruntime::Client::from_conf(
        aws_sdk_bedrockruntime::config::Builder::from(&config)
            .region(aws_sdk_bedrockruntime::config::Region::new(bedrock_region))
            .build(),
    );
    let app = Arc::new(App {
        cache: CatalogCache::new(
            S3Store::new(client.clone(), bucket.clone(), prefix.clone()),
            Duration::from_secs(refresh_seconds),
        ),
        search: SearchEngine::new(
            S3Store::new(client.clone(), bucket.clone(), prefix.clone()),
            BedrockEmbedder::new(bedrock),
            Duration::from_secs(refresh_seconds),
        ),
        publish: PublishContext {
            store: S3Store::new(client.clone(), bucket, prefix),
            identity: CollabIdentity::new(&collab_url)?,
            queue: SqsQueue::new(aws_sdk_sqs::Client::new(&config), queue_url),
            audit: S3Audit::new(client, audit_bucket),
            limits,
            thresholds: Thresholds::default(),
        },
    });

    run(service_fn(move |request: Request| {
        let app = Arc::clone(&app);
        async move { respond(&app, request).await }
    }))
    .await
}

async fn respond(app: &App, request: Request) -> Result<Response<LambdaBody>, Error> {
    let query: HashMap<String, String> = request
        .query_string_parameters()
        .iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let snapshot = match app.cache.current().await {
        Ok(snapshot) => Ok(snapshot),
        Err(error) => {
            tracing::error!(%error, "catalog could not be loaded");
            Err(api::Response {
                status: 503,
                max_age: api::ERROR_MAX_AGE,
                body: Body::Json(serde_json::json!({"error": "the catalog is unavailable"})),
            })
        }
    };
    let answer = if method == "POST" && path == "/v1/search" {
        match &snapshot {
            Ok(snapshot) => {
                let body: &[u8] = request.body().as_ref();
                app.search.handle(snapshot.as_ref(), body).await
            }
            // Search answers are never cached, not even this error.
            Err(response) => api::Response {
                max_age: 0,
                ..response.clone()
            },
        }
    } else if path.starts_with("/v1/publish/") {
        let authorization = request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok());
        let body: &[u8] = request.body().as_ref();
        let snapshot = snapshot
            .as_ref()
            .ok()
            .and_then(|snapshot| snapshot.as_deref());
        publish::handle(&app.publish, snapshot, &method, &path, authorization, body).await
    } else {
        match snapshot {
            Ok(snapshot) => api::handle(snapshot.as_deref(), &method, &path, &query),
            Err(response) => response,
        }
    };
    let body = if method == "HEAD" {
        String::new()
    } else {
        answer.body_text()
    };
    // Publisher answers are per account: never cached anywhere.
    let cache_control = if answer.max_age == 0 {
        "no-store".to_owned()
    } else {
        format!("public, max-age={}", answer.max_age)
    };
    Ok(Response::builder()
        .status(answer.status)
        .header("content-type", "application/json")
        .header("cache-control", cache_control)
        .header("x-content-type-options", "nosniff")
        .body(LambdaBody::Text(body))?)
}
