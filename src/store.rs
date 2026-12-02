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
