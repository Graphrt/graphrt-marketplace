//! Lambda entry point: HTTP API (payload 2.0) -> api::handle.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use graphrt_marketplace::api::{self, Body};
use graphrt_marketplace::cache::CatalogCache;
use graphrt_marketplace::store::S3Store;
use lambda_http::{Body as LambdaBody, Error, Request, RequestExt, Response, run, service_fn};

const DEFAULT_REFRESH_SECONDS: u64 = 30;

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

    let config = aws_config::load_from_env().await;
    let store = S3Store::new(aws_sdk_s3::Client::new(&config), bucket, prefix);
    let cache = Arc::new(CatalogCache::new(
        store,
        Duration::from_secs(refresh_seconds),
    ));

    run(service_fn(move |request: Request| {
        let cache = Arc::clone(&cache);
        async move { respond(&cache, request).await }
    }))
    .await
}

async fn respond(
    cache: &CatalogCache<S3Store>,
    request: Request,
) -> Result<Response<LambdaBody>, Error> {
    let query: HashMap<String, String> = request
        .query_string_parameters()
        .iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let answer = match cache.current().await {
        Ok(snapshot) => api::handle(snapshot.as_deref(), &method, &path, &query),
        Err(error) => {
            tracing::error!(%error, "catalog could not be loaded");
            api::Response {
                status: 503,
                max_age: api::ERROR_MAX_AGE,
                body: Body::Json(serde_json::json!({"error": "the catalog is unavailable"})),
            }
        }
    };
    let body = if method == "HEAD" {
        String::new()
    } else {
        answer.body_text()
    };
    Ok(Response::builder()
        .status(answer.status)
        .header("content-type", "application/json")
        .header(
            "cache-control",
            format!("public, max-age={}", answer.max_age),
        )
        .header("x-content-type-options", "nosniff")
        .body(LambdaBody::Text(body))?)
}
