//! A small BM25 over the plugin texts: the lexical half of the search. It keeps brand names ("xendit", "slack")
//! winning, and it is the whole search when the embedding service or the vector index is not there.

use std::collections::{HashMap, HashSet};

use super::text::tokens;

const K1: f32 = 1.2;
const B: f32 = 0.75;

pub struct Bm25 {
    docs: Vec<Doc>,
    document_frequency: HashMap<String, usize>,
    average_length: f32,
}

struct Doc {
    frequency: HashMap<String, u32>,
    length: f32,
}

impl Bm25 {
    pub fn new(texts: &[String]) -> Self {
        let mut document_frequency: HashMap<String, usize> = HashMap::new();
        let docs: Vec<Doc> = texts
            .iter()
            .map(|text| {
                let mut frequency: HashMap<String, u32> = HashMap::new();
                let words = tokens(text);
                let length = words.len() as f32;
                for word in words {
                    *frequency.entry(word).or_default() += 1;
                }
                for word in frequency.keys() {
                    *document_frequency.entry(word.clone()).or_default() += 1;
                }
                Doc { frequency, length }
            })
            .collect();
        let average_length = if docs.is_empty() {
            1.0
        } else {
            (docs.iter().map(|doc| doc.length).sum::<f32>() / docs.len() as f32).max(1.0)
        };
        Self {
            docs,
            document_frequency,
            average_length,
        }
    }

    /// One raw score per document, in the order the texts were given. 0 means no word in common.
    pub fn scores(&self, query: &HashSet<String>) -> Vec<f32> {
        let count = self.docs.len() as f32;
        self.docs
            .iter()
            .map(|doc| {
                query
                    .iter()
                    .filter_map(|word| {
                        let frequency = *doc.frequency.get(word)? as f32;
                        let containing = *self.document_frequency.get(word)? as f32;
                        let idf = (1.0 + (count - containing + 0.5) / (containing + 0.5)).ln();
                        let length = K1 * (1.0 - B + B * doc.length / self.average_length);
                        Some(idf * frequency * (K1 + 1.0) / (frequency + length))
                    })
                    .sum()
            })
            .collect()
    }
}

/// Raw BM25 -> 0..1, so a lexical score can sit next to a cosine.
pub fn squash(raw: f32) -> f32 {
    raw / (raw + 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(text: &str) -> HashSet<String> {
        tokens(text).into_iter().collect()
    }

    #[test]
    fn a_rare_word_beats_a_common_one() {
        let texts: Vec<String> = [
            "send a message to a channel",
            "send a payment with xendit",
            "send a file to a folder",
        ]
        .map(str::to_owned)
        .to_vec();
        let index = Bm25::new(&texts);
        let scores = index.scores(&set("xendit send"));
        assert!(scores[1] > scores[0] && scores[1] > scores[2]);
        assert_eq!(index.scores(&set("unrelated"))[0], 0.0);
    }

    #[test]
    fn squash_stays_in_range() {
        assert_eq!(squash(0.0), 0.0);
        assert!(squash(1e6) < 1.0);
    }
}
