//! Embeds search sentences with a Cohere Embed model on Amazon Bedrock Runtime (ap-southeast-1, the region of
//! the vector index). The Lambda role may invoke only that model; nothing here writes the sentence anywhere.

use aws_sdk_bedrockruntime::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_bedrockruntime::primitives::Blob;
use serde_json::{Value, json};

use crate::search::{EmbedError, QueryEmbedder};

pub struct BedrockEmbedder {
    client: aws_sdk_bedrockruntime::Client,
}

impl BedrockEmbedder {
    pub fn new(client: aws_sdk_bedrockruntime::Client) -> Self {
        Self { client }
    }
}

impl QueryEmbedder for BedrockEmbedder {
    async fn embed(&self, model: &str, text: &str) -> Result<Vec<f32>, EmbedError> {
        let body = json!({
            "texts": [text],
            "input_type": "search_query",
            "embedding_types": ["float"],
            "truncate": "END",
        });
        let response = self
            .client
            .invoke_model()
            .model_id(model)
            .content_type("application/json")
            .accept("application/json")
            .body(Blob::new(body.to_string().into_bytes()))
            .send()
            .await
            .map_err(|error| EmbedError::Service {
                code: match &error {
                    SdkError::ServiceError(service) => {
                        service.err().code().unwrap_or("unknown").to_owned()
                    }
                    SdkError::TimeoutError(_) => "timeout".to_owned(),
                    SdkError::DispatchFailure(_) => "dispatch".to_owned(),
                    _ => "sdk".to_owned(),
                },
            })?;
        parse_embedding(response.body().as_ref())
    }
}

/// The one vector of a Cohere Embed answer: `{"embeddings": {"float": [[...]]}}`, or `{"embeddings": [[...]]}`
/// from a request without `embedding_types`.
pub fn parse_embedding(body: &[u8]) -> Result<Vec<f32>, EmbedError> {
    let answer: Value = serde_json::from_slice(body).map_err(|_| EmbedError::BadAnswer)?;
    let embeddings = answer.get("embeddings").ok_or(EmbedError::BadAnswer)?;
    let rows = embeddings.get("float").unwrap_or(embeddings);
    let row = rows
        .as_array()
        .and_then(|rows| rows.first())
        .and_then(Value::as_array)
        .ok_or(EmbedError::BadAnswer)?;
    row.iter()
        .map(|number| {
            number
                .as_f64()
                .map(|number| number as f32)
                .ok_or(EmbedError::BadAnswer)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn reads_both_answer_shapes() {
        let typed = br#"{"id":"x","embeddings":{"float":[[0.5,-1.0]]},"texts":["a"]}"#;
        assert_eq!(parse_embedding(typed).unwrap(), vec![0.5, -1.0]);
        assert_eq!(
            parse_embedding(br#"{"embeddings":[[1.0,2.0]]}"#).unwrap(),
            vec![1.0, 2.0]
        );
    }

    #[test]
    fn anything_else_is_a_bad_answer() {
        for body in [
            &br#"{"embeddings":{"int8":[[1]]}}"#[..],
            br#"{"embeddings":[]}"#,
            br#"{"embeddings":[["a"]]}"#,
            b"not json",
        ] {
            assert!(matches!(parse_embedding(body), Err(EmbedError::BadAnswer)));
        }
    }
}
