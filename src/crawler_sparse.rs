//! Deterministic, bounded conversion of structured crawler observations to CSR.
//!
//! This module consumes an explicit numeric-observation stream. It never sees
//! page HTML, performs no network or broker operations, and is not called by
//! the crawler's per-URL path. Each observation is a sparse feature vector;
//! the adapter builds the symmetric Gram matrix X^T X in canonical CSR form.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub const CRAWLER_SPARSE_SCHEMA_VERSION: u32 = 1;
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OBSERVATIONS: usize = 100_000;
pub const MAX_FEATURES: usize = 4_096;
pub const MAX_FEATURES_PER_OBSERVATION: usize = 32;
pub const MAX_NONZERO_ENTRIES: usize = 1_000_000;
pub const MAX_PAIR_UPDATES: usize = 8_000_000;

#[derive(Debug, Error, PartialEq)]
pub enum CrawlerSparseError {
    #[error("input is empty or exceeds the adapter byte limit")]
    InputSize,
    #[error("observation count exceeds the adapter limit")]
    ObservationLimit,
    #[error("invalid observation on line {line}: {reason}")]
    InvalidObservation { line: usize, reason: &'static str },
    #[error("feature index exceeds the supported dimension")]
    FeatureLimit,
    #[error("feature count per observation exceeds the supported limit")]
    RowFeatureLimit,
    #[error("sparse pair-update budget exceeded")]
    PairUpdateLimit,
    #[error("CSR nonzero budget exceeded")]
    NonzeroLimit,
    #[error("numeric accumulation overflowed or produced a non-finite value")]
    NumericOverflow,
    #[error("CSR dimension or allocation arithmetic overflow")]
    DimensionOverflow,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema_version: u32,
    source_id: String,
    #[serde(rename = "timestamp_ms")]
    _timestamp_ms: u64,
    features: Vec<Feature>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Feature {
    id: u32,
    value: f64,
}

/// Immutable provenance and solver-facing data produced by the adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct CrawlerSparseWorkload {
    pub schema_version: u32,
    pub source_digest_sha256: String,
    pub observation_count: usize,
    pub dimension: usize,
    pub row_offsets: Vec<u64>,
    pub column_indices: Vec<u32>,
    pub values: Vec<f64>,
    /// X^T X is symmetric positive semidefinite by construction.
    pub symmetric: bool,
    pub positive_semidefinite_by_construction: bool,
}

impl CrawlerSparseWorkload {
    pub fn nnz(&self) -> usize {
        self.values.len()
    }
}

/// Convert newline-delimited schema-v1 numeric observations into canonical CSR.
///
/// Feature IDs are zero-based column coordinates. Within each observation,
/// feature IDs must be unique; the adapter sorts them before accumulation.
/// Observations are accumulated in input order and CSR entries are emitted in
/// row/column order. This makes the output deterministic for identical bytes.
pub fn build_gram_csr(input: &[u8]) -> Result<CrawlerSparseWorkload, CrawlerSparseError> {
    if input.is_empty() || input.len() > MAX_INPUT_BYTES {
        return Err(CrawlerSparseError::InputSize);
    }

    let source_digest_sha256 = digest_hex(input);
    let mut gram: BTreeMap<(u32, u32), f64> = BTreeMap::new();
    let mut observation_count = 0usize;
    let mut max_feature = None::<u32>;
    let mut pair_updates = 0usize;

    for (index, raw_line) in input.split(|byte| *byte == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        observation_count = observation_count
            .checked_add(1)
            .ok_or(CrawlerSparseError::ObservationLimit)?;
        if observation_count > MAX_OBSERVATIONS {
            return Err(CrawlerSparseError::ObservationLimit);
        }

        let mut observation: Observation =
            serde_json::from_slice(line).map_err(|_| CrawlerSparseError::InvalidObservation {
                line: index + 1,
                reason: "invalid JSON or unsupported fields",
            })?;
        if observation.schema_version != CRAWLER_SPARSE_SCHEMA_VERSION
            || observation.source_id.is_empty()
            || observation.source_id.len() > 256
        {
            return Err(CrawlerSparseError::InvalidObservation {
                line: index + 1,
                reason: "schema, source identity, or timestamp is invalid",
            });
        }
        if observation.features.is_empty()
            || observation.features.len() > MAX_FEATURES_PER_OBSERVATION
        {
            return Err(CrawlerSparseError::RowFeatureLimit);
        }

        observation.features.sort_by_key(|feature| feature.id);
        for (position, feature) in observation.features.iter().enumerate() {
            if feature.id as usize >= MAX_FEATURES {
                return Err(CrawlerSparseError::FeatureLimit);
            }
            if position > 0 && observation.features[position - 1].id == feature.id {
                return Err(CrawlerSparseError::InvalidObservation {
                    line: index + 1,
                    reason: "duplicate feature identifier",
                });
            }
            if !feature.value.is_finite() {
                return Err(CrawlerSparseError::InvalidObservation {
                    line: index + 1,
                    reason: "feature value is not finite",
                });
            }
            max_feature = Some(max_feature.map_or(feature.id, |current| current.max(feature.id)));
        }

        for left in &observation.features {
            for right in &observation.features {
                pair_updates = pair_updates
                    .checked_add(1)
                    .ok_or(CrawlerSparseError::PairUpdateLimit)?;
                if pair_updates > MAX_PAIR_UPDATES {
                    return Err(CrawlerSparseError::PairUpdateLimit);
                }
                let contribution = left.value * right.value;
                if !contribution.is_finite() {
                    return Err(CrawlerSparseError::NumericOverflow);
                }
                let entry = gram.entry((left.id, right.id)).or_insert(0.0);
                *entry += contribution;
                if !entry.is_finite() {
                    return Err(CrawlerSparseError::NumericOverflow);
                }
                if gram.len() > MAX_NONZERO_ENTRIES {
                    return Err(CrawlerSparseError::NonzeroLimit);
                }
            }
        }
    }

    if observation_count == 0 {
        return Err(CrawlerSparseError::InputSize);
    }
    let dimension = max_feature
        .map(|value| value as usize + 1)
        .ok_or(CrawlerSparseError::DimensionOverflow)?;
    let offset_count = dimension
        .checked_add(1)
        .ok_or(CrawlerSparseError::DimensionOverflow)?;
    let mut row_offsets = vec![0u64; offset_count];
    let mut column_indices = Vec::with_capacity(gram.len());
    let mut values = Vec::with_capacity(gram.len());

    for ((row, column), value) in gram {
        let row_index = row as usize;
        row_offsets[row_index + 1] = row_offsets[row_index + 1]
            .checked_add(1)
            .ok_or(CrawlerSparseError::DimensionOverflow)?;
        column_indices.push(column);
        values.push(value);
    }
    for row in 0..dimension {
        row_offsets[row + 1] = row_offsets[row + 1]
            .checked_add(row_offsets[row])
            .ok_or(CrawlerSparseError::DimensionOverflow)?;
    }

    Ok(CrawlerSparseWorkload {
        schema_version: CRAWLER_SPARSE_SCHEMA_VERSION,
        source_digest_sha256,
        observation_count,
        dimension,
        row_offsets,
        column_indices,
        values,
        symmetric: true,
        positive_semidefinite_by_construction: true,
    })
}

fn digest_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const CORPUS: &[u8] = br#"{"schema_version":1,"source_id":"feed-a","timestamp_ms":1,"features":[{"id":1,"value":2.0},{"id":0,"value":1.0}]}
{"schema_version":1,"source_id":"feed-a","timestamp_ms":2,"features":[{"id":0,"value":3.0},{"id":1,"value":4.0}]}
"#;

    #[test]
    fn builds_canonical_symmetric_gram_csr() {
        let matrix = build_gram_csr(CORPUS).unwrap();
        assert_eq!(matrix.dimension, 2);
        assert_eq!(matrix.observation_count, 2);
        assert_eq!(matrix.row_offsets, vec![0, 2, 4]);
        assert_eq!(matrix.column_indices, vec![0, 1, 0, 1]);
        assert_eq!(matrix.values, vec![10.0, 14.0, 14.0, 20.0]);
        assert!(matrix.symmetric && matrix.positive_semidefinite_by_construction);
    }

    #[test]
    fn output_and_digest_are_repeatable() {
        assert_eq!(
            build_gram_csr(CORPUS).unwrap(),
            build_gram_csr(CORPUS).unwrap()
        );
    }

    #[test]
    fn rejects_duplicate_and_non_finite_features() {
        let duplicate = br#"{"schema_version":1,"source_id":"s","timestamp_ms":1,"features":[{"id":0,"value":1.0},{"id":0,"value":2.0}]}"#;
        assert!(matches!(
            build_gram_csr(duplicate),
            Err(CrawlerSparseError::InvalidObservation { .. })
        ));
        let non_finite = br#"{"schema_version":1,"source_id":"s","timestamp_ms":1,"features":[{"id":0,"value":1e999}]}"#;
        assert!(build_gram_csr(non_finite).is_err());
    }

    #[test]
    fn rejects_out_of_range_features_and_oversized_input() {
        let out_of_range = br#"{"schema_version":1,"source_id":"s","timestamp_ms":1,"features":[{"id":4096,"value":1.0}]}"#;
        assert_eq!(
            build_gram_csr(out_of_range),
            Err(CrawlerSparseError::FeatureLimit)
        );
        let oversized = vec![b'x'; MAX_INPUT_BYTES + 1];
        assert_eq!(
            build_gram_csr(&oversized),
            Err(CrawlerSparseError::InputSize)
        );
    }

    #[test]
    fn rejects_unknown_schema_and_empty_corpus() {
        let wrong_version = br#"{"schema_version":2,"source_id":"s","timestamp_ms":1,"features":[{"id":0,"value":1.0}]}"#;
        assert!(matches!(
            build_gram_csr(wrong_version),
            Err(CrawlerSparseError::InvalidObservation { .. })
        ));
        assert_eq!(build_gram_csr(b"\n \n"), Err(CrawlerSparseError::InputSize));
    }
}
