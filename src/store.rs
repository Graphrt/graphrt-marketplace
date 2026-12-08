//! Where the signed documents are read from: S3 in production, a map in tests.

use std::collections::HashMap;
use std::future::Future;

use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::operation::get_object::GetObjectError;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("reading {key}: {message}")]
    Read { key: String, message: String },
}

/// Read-only object storage. `Ok(None)` means the object does not exist.
pub trait ObjectStore: Send + Sync {
    fn get(&self, key: &str) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send;
}

/// The marketplace bucket; keys are relative to `prefix` (`v1/`).
pub struct S3Store {
    client: aws_sdk_s3::Client,
    bucket: String,
    prefix: String,
}

impl S3Store {
    pub fn new(client: aws_sdk_s3::Client, bucket: String, prefix: String) -> Self {
        Self {
            client,
            bucket,
            prefix,
        }
    }
}

impl ObjectStore for S3Store {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let full_key = format!("{}{}", self.prefix, key);
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .send()
            .await
        {
            Ok(output) => {
                let bytes = output
                    .body
                    .collect()
                    .await
                    .map_err(|error| StoreError::Read {
                        key: full_key.clone(),
                        message: error.to_string(),
                    })?;
                Ok(Some(bytes.into_bytes().to_vec()))
            }
            Err(SdkError::ServiceError(service_error))
                if matches!(service_error.err(), GetObjectError::NoSuchKey(_)) =>
            {
                Ok(None)
            }
            // Without s3:ListBucket a missing key is reported as 403; the Lambda's role has no ListBucket.
            Err(SdkError::ServiceError(service_error))
                if service_error.raw().status().as_u16() == 403 =>
            {
                tracing::warn!(key = %full_key, "access denied, treated as missing (no s3:ListBucket)");
                Ok(None)
            }
            Err(error) => Err(StoreError::Read {
                key: full_key,
                message: aws_sdk_s3::error::DisplayErrorContext(&error).to_string(),
            }),
        }
    }
}

/// In-memory store for tests and local runs.
#[derive(Default, Clone)]
pub struct MemoryStore {
    pub objects: HashMap<String, Vec<u8>>,
}

impl MemoryStore {
    pub fn insert(&mut self, key: impl Into<String>, bytes: impl Into<Vec<u8>>) {
        self.objects.insert(key.into(), bytes.into());
    }
}

impl ObjectStore for MemoryStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.objects.get(key).cloned())
    }
}

/// Large files for the feeds function (the ClamAV databases): streamed from disk, overwriting what is there.
pub trait FileStore: ObjectStore {
    fn put_file(
        &self,
        key: &str,
        path: &std::path::Path,
    ) -> impl Future<Output = Result<(), WriteError>> + Send;
    /// Small objects, overwriting what is there.
    fn put_bytes(
        &self,
        key: &str,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<(), WriteError>> + Send;
}

impl FileStore for S3Store {
    async fn put_file(&self, key: &str, path: &std::path::Path) -> Result<(), WriteError> {
        let full_key = format!("{}{}", self.prefix, key);
        let failed = |message: String| WriteError::Failed {
            key: full_key.clone(),
            message,
        };
        let body = aws_sdk_s3::primitives::ByteStream::from_path(path)
            .await
            .map_err(|error| failed(error.to_string()))?;
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .body(body)
            .send()
            .await
            .map(|_| ())
            .map_err(|error| failed(aws_sdk_s3::error::DisplayErrorContext(&error).to_string()))
    }

    async fn put_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<(), WriteError> {
        self.put(key, bytes, WriteCondition::Any).await
    }
}

impl FileStore for SharedMemoryStore {
    async fn put_file(&self, key: &str, path: &std::path::Path) -> Result<(), WriteError> {
        let bytes = std::fs::read(path).map_err(|error| WriteError::Failed {
            key: key.to_owned(),
            message: error.to_string(),
        })?;
        self.insert(key, bytes);
        Ok(())
    }

    async fn put_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<(), WriteError> {
        self.insert(key, bytes);
        Ok(())
    }
}

/// How a write may replace what is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteCondition {
    /// Whatever is there.
    Any,
    /// Only when nothing is there (a claim).
    Absent,
    /// Only when the object still has this ETag (read, change, write).
    Matches(String),
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("{key} changed or exists already")]
    Conflict { key: String },
    #[error("writing {key}: {message}")]
    Failed { key: String, message: String },
}

/// What an uploaded object is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    pub size: u64,
    /// Base64 sha256 S3 checked on upload, when the upload sent one.
    pub checksum_sha256: Option<String>,
}

/// The writes of the publisher API, all under `publish/` of the bucket prefix (`v1/publish/*`, the
/// only place the Lambda's role may write).
pub trait PublishStore: Send + Sync {
    /// The object and its ETag, `None` when missing.
    fn get_tagged(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Option<(Vec<u8>, String)>, StoreError>> + Send;
    fn put(
        &self,
        key: &str,
        bytes: Vec<u8>,
        condition: WriteCondition,
    ) -> impl Future<Output = Result<(), WriteError>> + Send;
    /// Size and checksum of an object, `None` when missing.
    fn head(
        &self,
        key: &str,
    ) -> impl Future<Output = Result<Option<ObjectInfo>, StoreError>> + Send;
    /// Copies an object inside the bucket (the role may read `v1/*` and write `v1/publish/*`). `Ok(false)` when
    /// the source is missing.
    fn copy(&self, from: &str, to: &str) -> impl Future<Output = Result<bool, StoreError>> + Send;
    /// Deletes an object (the role may delete only where it was given leave to). `Ok(false)` when this store cannot.
    fn delete(&self, _key: &str) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async { Ok(false) }
    }
    /// A URL that accepts one `PUT` of exactly `size` bytes with this base64 sha256, for `expires`.
    fn presign_put(
        &self,
        key: &str,
        size: u64,
        sha256_base64: &str,
        expires: std::time::Duration,
    ) -> impl Future<Output = Result<String, StoreError>> + Send;
}

impl PublishStore for S3Store {
    async fn get_tagged(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, StoreError> {
        let full_key = format!("{}{}", self.prefix, key);
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .send()
            .await
        {
            Ok(output) => {
                let etag = output.e_tag().unwrap_or_default().to_owned();
                let bytes = output
                    .body
                    .collect()
                    .await
                    .map_err(|error| StoreError::Read {
                        key: full_key.clone(),
                        message: error.to_string(),
                    })?;
                Ok(Some((bytes.into_bytes().to_vec(), etag)))
            }
            Err(SdkError::ServiceError(service_error))
                if matches!(service_error.err(), GetObjectError::NoSuchKey(_))
                    || service_error.raw().status().as_u16() == 403 =>
            {
                Ok(None)
            }
            Err(error) => Err(StoreError::Read {
                key: full_key,
                message: aws_sdk_s3::error::DisplayErrorContext(&error).to_string(),
            }),
        }
    }

    async fn put(
        &self,
        key: &str,
        bytes: Vec<u8>,
        condition: WriteCondition,
    ) -> Result<(), WriteError> {
        let full_key = format!("{}{}", self.prefix, key);
        let mut request = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .content_type("application/json")
            .body(bytes.into());
        request = match &condition {
            WriteCondition::Any => request,
            WriteCondition::Absent => request.if_none_match("*"),
            WriteCondition::Matches(etag) => request.if_match(etag),
        };
        match request.send().await {
            Ok(_) => Ok(()),
            Err(SdkError::ServiceError(service_error))
                if matches!(service_error.raw().status().as_u16(), 409 | 412) =>
            {
                Err(WriteError::Conflict { key: full_key })
            }
            Err(error) => Err(WriteError::Failed {
                key: full_key,
                message: aws_sdk_s3::error::DisplayErrorContext(&error).to_string(),
            }),
        }
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectInfo>, StoreError> {
        let full_key = format!("{}{}", self.prefix, key);
        match self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .checksum_mode(aws_sdk_s3::types::ChecksumMode::Enabled)
            .send()
            .await
        {
            Ok(output) => Ok(Some(ObjectInfo {
                size: u64::try_from(output.content_length().unwrap_or(0)).unwrap_or(0),
                checksum_sha256: output.checksum_sha256().map(str::to_owned),
            })),
            Err(SdkError::ServiceError(service_error))
                if matches!(service_error.raw().status().as_u16(), 403 | 404) =>
            {
                Ok(None)
            }
            Err(error) => Err(StoreError::Read {
                key: full_key,
                message: aws_sdk_s3::error::DisplayErrorContext(&error).to_string(),
            }),
        }
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        let full_key = format!("{}{}", self.prefix, key);
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .send()
            .await
            .map(|_| true)
            .map_err(|error| StoreError::Read {
                key: full_key,
                message: aws_sdk_s3::error::DisplayErrorContext(&error).to_string(),
            })
    }

    async fn copy(&self, from: &str, to: &str) -> Result<bool, StoreError> {
        let (source, target) = (
            format!("{}{}", self.prefix, from),
            format!("{}{}", self.prefix, to),
        );
        match self
            .client
            .copy_object()
            .bucket(&self.bucket)
            .copy_source(format!("{}/{}", self.bucket, source))
            .key(&target)
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(SdkError::ServiceError(service_error))
                if matches!(service_error.raw().status().as_u16(), 403 | 404) =>
            {
                Ok(false)
            }
            Err(error) => Err(StoreError::Read {
                key: source,
                message: aws_sdk_s3::error::DisplayErrorContext(&error).to_string(),
            }),
        }
    }

    async fn presign_put(
        &self,
        key: &str,
        size: u64,
        sha256_base64: &str,
        expires: std::time::Duration,
    ) -> Result<String, StoreError> {
        let full_key = format!("{}{}", self.prefix, key);
        let failed = |message: String| StoreError::Read {
            key: full_key.clone(),
            message,
        };
        let config = aws_sdk_s3::presigning::PresigningConfig::expires_in(expires)
            .map_err(|error| failed(error.to_string()))?;
        let request = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(&full_key)
            .content_length(i64::try_from(size).map_err(|error| failed(error.to_string()))?)
            .content_type("application/gzip")
            .checksum_sha256(sha256_base64)
            .presigned(config)
            .await
            .map_err(|error| failed(aws_sdk_s3::error::DisplayErrorContext(&error).to_string()))?;
        Ok(request.uri().to_owned())
    }
}

/// Key -> (bytes, write number).
type SharedObjects = std::sync::Arc<std::sync::Mutex<HashMap<String, (Vec<u8>, u64)>>>;

/// A store tests can share and change (reads, conditional writes, fake presigned uploads).
#[derive(Default, Clone)]
pub struct SharedMemoryStore {
    objects: SharedObjects,
    writes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl SharedMemoryStore {
    /// Stores bytes as an upload would (also used for the presigned upload in tests).
    pub fn insert(&self, key: &str, bytes: Vec<u8>) {
        let version = self
            .writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if let Ok(mut objects) = self.objects.lock() {
            objects.insert(key.to_owned(), (bytes, version));
        }
    }

    pub fn read(&self, key: &str) -> Option<Vec<u8>> {
        self.objects
            .lock()
            .ok()?
            .get(key)
            .map(|(bytes, _)| bytes.clone())
    }
}

impl ObjectStore for SharedMemoryStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.read(key))
    }
}

impl PublishStore for SharedMemoryStore {
    async fn get_tagged(&self, key: &str) -> Result<Option<(Vec<u8>, String)>, StoreError> {
        Ok(self.objects.lock().ok().and_then(|objects| {
            objects
                .get(key)
                .map(|(bytes, version)| (bytes.clone(), format!("\"{version}\"")))
        }))
    }

    async fn put(
        &self,
        key: &str,
        bytes: Vec<u8>,
        condition: WriteCondition,
    ) -> Result<(), WriteError> {
        let conflict = || WriteError::Conflict {
            key: key.to_owned(),
        };
        let current = self.objects.lock().ok().and_then(|objects| {
            objects
                .get(key)
                .map(|(_, version)| format!("\"{version}\""))
        });
        match (&condition, &current) {
            (WriteCondition::Absent, Some(_)) => return Err(conflict()),
            (WriteCondition::Matches(etag), Some(now)) if etag != now => return Err(conflict()),
            (WriteCondition::Matches(_), None) => return Err(conflict()),
            _ => {}
        }
        self.insert(key, bytes);
        Ok(())
    }

    async fn head(&self, key: &str) -> Result<Option<ObjectInfo>, StoreError> {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        Ok(self.read(key).map(|bytes| ObjectInfo {
            size: bytes.len() as u64,
            checksum_sha256: Some(
                base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&bytes)),
            ),
        }))
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        Ok(self
            .objects
            .lock()
            .ok()
            .and_then(|mut objects| objects.remove(key))
            .is_some())
    }

    async fn copy(&self, from: &str, to: &str) -> Result<bool, StoreError> {
        match self.read(from) {
            Some(bytes) => {
                self.insert(to, bytes);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn presign_put(
        &self,
        key: &str,
        size: u64,
        _sha256_base64: &str,
        _expires: std::time::Duration,
    ) -> Result<String, StoreError> {
        Ok(format!("https://upload.test/{key}?size={size}"))
    }
}

/// The AWS configuration of the scanner, which runs where DNS answers only `s3.<region>.amazonaws.com` and
/// `<bucket>.s3.<region>.amazonaws.com` and the only route is S3: the region is the function's own (`AWS_REGION`),
/// the credentials are the ones Lambda puts in the environment, and nothing else is consulted, so there is no
/// instance metadata call, no STS and no endpoint of another name. A missing variable is an error at start, not
/// a fallback to something that would need the network.
pub async fn scanner_sdk_config() -> Result<aws_config::SdkConfig, String> {
    let region = std::env::var("AWS_REGION").map_err(|_| "AWS_REGION is not set".to_owned())?;
    Ok(aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new(region))
        .credentials_provider(
            aws_config::environment::EnvironmentVariableCredentialsProvider::new(),
        )
        .load()
        .await)
}

#[cfg(test)]
mod endpoint_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use aws_sdk_s3::config::Credentials;
    use aws_sdk_s3::presigning::PresigningConfig;

    /// The host a request for this bucket goes to, from the presigned URL the SDK builds offline.
    async fn host_of(config: &aws_config::SdkConfig, bucket: &str, key: &str) -> String {
        let client = aws_sdk_s3::Client::new(config);
        let request = client
            .get_object()
            .bucket(bucket)
            .key(key)
            .presigned(PresigningConfig::expires_in(std::time::Duration::from_secs(60)).unwrap())
            .await
            .unwrap();
        let uri = request.uri().to_owned();
        uri.strip_prefix("https://")
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn the_scanner_s3_client_goes_to_the_regional_virtual_host_endpoint_only() {
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new("ap-southeast-1"))
            .credentials_provider(Credentials::new(
                "AKIDEXAMPLE",
                "secret",
                None,
                None,
                "test",
            ))
            .load()
            .await;
        // The two names the DNS firewall of the scanner's VPC resolves (graphrt-landing-page PR 63).
        let host = host_of(
            &config,
            "graphrt-marketplace-389831884942",
            "v1/publish/uploads/x.tar.gz",
        )
        .await;
        assert_eq!(
            host,
            "graphrt-marketplace-389831884942.s3.ap-southeast-1.amazonaws.com"
        );
        assert_eq!(
            host_of(
                &config,
                "graphrt-marketplace-389831884942",
                "v1/scan-feeds/manifest.json"
            )
            .await,
            host,
            "every key goes to that one host"
        );
    }

    #[tokio::test]
    async fn the_scanner_config_needs_nothing_but_the_lambda_environment() {
        // Not Lambda: no region, an error at start instead of a search that would need IMDS.
        // SAFETY: tests of this module are the only ones that touch these variables and none runs concurrently
        // with another that reads them.
        let had_region = std::env::var("AWS_REGION").ok();
        unsafe { std::env::remove_var("AWS_REGION") };
        assert!(scanner_sdk_config().await.is_err());
        unsafe {
            std::env::set_var("AWS_REGION", "ap-southeast-1");
            std::env::set_var("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE");
            std::env::set_var("AWS_SECRET_ACCESS_KEY", "secret");
            std::env::set_var("AWS_SESSION_TOKEN", "token");
        }
        let config = scanner_sdk_config().await.unwrap();
        assert_eq!(
            config
                .region()
                .map(|region| region.as_ref().to_owned())
                .as_deref(),
            Some("ap-southeast-1")
        );
        assert_eq!(
            host_of(&config, "graphrt-marketplace-389831884942", "k").await,
            "graphrt-marketplace-389831884942.s3.ap-southeast-1.amazonaws.com"
        );
        unsafe {
            std::env::remove_var("AWS_ACCESS_KEY_ID");
            std::env::remove_var("AWS_SECRET_ACCESS_KEY");
            std::env::remove_var("AWS_SESSION_TOKEN");
            match had_region {
                Some(value) => std::env::set_var("AWS_REGION", value),
                None => std::env::remove_var("AWS_REGION"),
            }
        }
    }
}
