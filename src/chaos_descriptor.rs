//! Bounded, advisory workload descriptors for the Chaos scheduling ecosystem.
//!
//! Descriptors are parsed off the scheduling hot path. Their derived profile
//! expresses preferences only; it does not select workers or override policy,
//! measured load, capacity, deadlines, affinity, or backend eligibility.

use serde::{Deserialize, Serialize};

/// Maximum encoded descriptor size, in bytes.
pub const CHAOS_DESCRIPTOR_MAX_BYTES: usize = 2_048;
/// Maximum number of query fields, including unknown extension fields.
pub const CHAOS_DESCRIPTOR_MAX_FIELDS: usize = 16;
/// Maximum workload identifier length, in bytes.
pub const CHAOS_DESCRIPTOR_MAX_WORKLOAD_BYTES: usize = 64;
/// Maximum key or value length, in bytes.
pub const CHAOS_DESCRIPTOR_MAX_COMPONENT_BYTES: usize = 64;

/// Matrix shape supplied by the workload author.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MatrixShape {
    Sparse,
    Dense,
    #[default]
    Unspecified,
}

/// Coarse workload size class. This is a hint, not a measured size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadSize {
    Small,
    Medium,
    Large,
    #[default]
    Unspecified,
}

/// Locality preference. A preference is never a placement guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LocalityPreference {
    #[default]
    Any,
    PreferLocal,
}

/// Requested accelerator policy. Actual eligibility remains runtime-owned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AcceleratorPreference {
    #[default]
    Auto,
    Cpu,
    Gpu,
    Npu,
    None,
}

/// Workload optimization objective.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LatencyObjective {
    Throughput,
    #[default]
    Balanced,
    LowLatency,
}

/// Parsed, versioned workload descriptor.
///
/// Unknown extension keys are ignored after their syntax and size are checked.
/// Known keys may appear at most once. The original encoded string is not
/// retained, avoiding a second copy of untrusted input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosDescriptor {
    pub workload: String,
    pub matrix: MatrixShape,
    pub size: WorkloadSize,
    pub locality: LocalityPreference,
    pub accelerator: AcceleratorPreference,
    pub latency: LatencyObjective,
    pub confidence: f64,
    /// Number of syntactically valid extension fields ignored by this version.
    pub ignored_extension_fields: usize,
}

/// Typed scheduling hints derived from a descriptor.
///
/// Every field is advisory. Consumers must intersect these preferences with
/// authoritative resource eligibility and live telemetry before placement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosHeuristicProfile {
    pub workload: String,
    pub memory_bandwidth_sensitive: bool,
    pub parallel_candidate: bool,
    pub prefer_numa_locality: bool,
    pub accelerator: AcceleratorPreference,
    pub latency: LatencyObjective,
    /// Confidence supplied by the descriptor author, not a calibrated model.
    pub confidence: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosDescriptorError {
    TooLong,
    InvalidScheme,
    InvalidWorkload,
    TooManyFields,
    InvalidField,
    DuplicateField,
    InvalidValue,
    InvalidConfidence,
}

impl std::fmt::Display for ChaosDescriptorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::TooLong => "Chaos descriptor exceeds the byte limit",
            Self::InvalidScheme => "unsupported Chaos descriptor scheme or version",
            Self::InvalidWorkload => "invalid Chaos descriptor workload identifier",
            Self::TooManyFields => "Chaos descriptor field limit exceeded",
            Self::InvalidField => "invalid Chaos descriptor field syntax",
            Self::DuplicateField => "duplicate Chaos descriptor field",
            Self::InvalidValue => "invalid Chaos descriptor field value",
            Self::InvalidConfidence => "confidence must be finite and between 0 and 1",
        })
    }
}

impl std::error::Error for ChaosDescriptorError {}

impl ChaosDescriptor {
    /// Parse a bounded descriptor such as:
    ///
    /// `chaos://v1/eigensolver?matrix=sparse&size=large&locality=prefer-local&accelerator=auto&latency=balanced&confidence=0.92`
    ///
    /// The parser performs no I/O and has no allocation proportional to an
    /// unbounded input. The encoded input is capped at 2 KiB and 16 fields.
    pub fn parse(encoded: &str) -> Result<Self, ChaosDescriptorError> {
        if encoded.len() > CHAOS_DESCRIPTOR_MAX_BYTES {
            return Err(ChaosDescriptorError::TooLong);
        }
        let body = encoded
            .strip_prefix("chaos://v1/")
            .ok_or(ChaosDescriptorError::InvalidScheme)?;
        let (workload, query) = match body.split_once('?') {
            Some((workload, query)) => (workload, Some(query)),
            None => (body, None),
        };
        if workload.is_empty()
            || workload.len() > CHAOS_DESCRIPTOR_MAX_WORKLOAD_BYTES
            || !workload.bytes().all(is_identifier_byte)
        {
            return Err(ChaosDescriptorError::InvalidWorkload);
        }

        let mut descriptor = Self {
            workload: workload.to_owned(),
            matrix: MatrixShape::Unspecified,
            size: WorkloadSize::Unspecified,
            locality: LocalityPreference::Any,
            accelerator: AcceleratorPreference::Auto,
            latency: LatencyObjective::Balanced,
            confidence: 1.0,
            ignored_extension_fields: 0,
        };
        let Some(query) = query else {
            return Ok(descriptor);
        };
        if query.is_empty() {
            return Err(ChaosDescriptorError::InvalidField);
        }

        let mut seen = Vec::with_capacity(CHAOS_DESCRIPTOR_MAX_FIELDS);
        for (index, field) in query.split('&').enumerate() {
            if index >= CHAOS_DESCRIPTOR_MAX_FIELDS {
                return Err(ChaosDescriptorError::TooManyFields);
            }
            let (key, value) = field
                .split_once('=')
                .ok_or(ChaosDescriptorError::InvalidField)?;
            if key.is_empty()
                || value.is_empty()
                || key.len() > CHAOS_DESCRIPTOR_MAX_COMPONENT_BYTES
                || value.len() > CHAOS_DESCRIPTOR_MAX_COMPONENT_BYTES
                || !key.bytes().all(is_key_byte)
                || !value.bytes().all(is_value_byte)
            {
                return Err(ChaosDescriptorError::InvalidField);
            }
            if seen.contains(&key) {
                return Err(ChaosDescriptorError::DuplicateField);
            }
            seen.push(key);

            match key {
                "matrix" => {
                    descriptor.matrix = match value {
                        "sparse" => MatrixShape::Sparse,
                        "dense" => MatrixShape::Dense,
                        _ => return Err(ChaosDescriptorError::InvalidValue),
                    };
                }
                "size" => {
                    descriptor.size = match value {
                        "small" => WorkloadSize::Small,
                        "medium" => WorkloadSize::Medium,
                        "large" => WorkloadSize::Large,
                        _ => return Err(ChaosDescriptorError::InvalidValue),
                    };
                }
                "locality" => {
                    descriptor.locality = match value {
                        "any" => LocalityPreference::Any,
                        "prefer-local" => LocalityPreference::PreferLocal,
                        _ => return Err(ChaosDescriptorError::InvalidValue),
                    };
                }
                "accelerator" => {
                    descriptor.accelerator = match value {
                        "auto" => AcceleratorPreference::Auto,
                        "cpu" => AcceleratorPreference::Cpu,
                        "gpu" => AcceleratorPreference::Gpu,
                        "npu" => AcceleratorPreference::Npu,
                        "none" => AcceleratorPreference::None,
                        _ => return Err(ChaosDescriptorError::InvalidValue),
                    };
                }
                "latency" => {
                    descriptor.latency = match value {
                        "throughput" => LatencyObjective::Throughput,
                        "balanced" => LatencyObjective::Balanced,
                        "low-latency" => LatencyObjective::LowLatency,
                        _ => return Err(ChaosDescriptorError::InvalidValue),
                    };
                }
                "confidence" => {
                    let confidence = value
                        .parse::<f64>()
                        .map_err(|_| ChaosDescriptorError::InvalidConfidence)?;
                    if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
                        return Err(ChaosDescriptorError::InvalidConfidence);
                    }
                    descriptor.confidence = confidence;
                }
                _ => descriptor.ignored_extension_fields += 1,
            }
        }
        Ok(descriptor)
    }

    /// Derive advisory features without consulting runtime state or changing
    /// the Chaos Engine's existing tie-breaking sequence.
    pub fn heuristic_profile(&self) -> ChaosHeuristicProfile {
        ChaosHeuristicProfile {
            workload: self.workload.clone(),
            memory_bandwidth_sensitive: self.matrix == MatrixShape::Sparse,
            parallel_candidate: self.size == WorkloadSize::Large,
            prefer_numa_locality: self.locality == LocalityPreference::PreferLocal,
            accelerator: self.accelerator,
            latency: self.latency,
            confidence: self.confidence,
        }
    }
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
}

fn is_value_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "chaos://v1/eigensolver?matrix=sparse&size=large&locality=prefer-local&accelerator=auto&latency=balanced&confidence=0.92";

    #[test]
    fn parses_descriptor_and_derives_advisory_profile() {
        let descriptor = ChaosDescriptor::parse(EXAMPLE).unwrap();
        assert_eq!(descriptor.workload, "eigensolver");
        assert_eq!(descriptor.matrix, MatrixShape::Sparse);
        assert_eq!(descriptor.size, WorkloadSize::Large);
        assert_eq!(descriptor.locality, LocalityPreference::PreferLocal);
        assert_eq!(descriptor.confidence, 0.92);

        let profile = descriptor.heuristic_profile();
        assert!(profile.memory_bandwidth_sensitive);
        assert!(profile.parallel_candidate);
        assert!(profile.prefer_numa_locality);
        assert_eq!(profile.accelerator, AcceleratorPreference::Auto);
        assert_eq!(profile.latency, LatencyObjective::Balanced);
    }

    #[test]
    fn equivalent_field_order_produces_equivalent_profiles() {
        let left = ChaosDescriptor::parse(
            "chaos://v1/eigensolver?matrix=sparse&size=large&confidence=0.8",
        )
        .unwrap();
        let right = ChaosDescriptor::parse(
            "chaos://v1/eigensolver?confidence=0.8&size=large&matrix=sparse",
        )
        .unwrap();
        assert_eq!(left.heuristic_profile(), right.heuristic_profile());
    }

    #[test]
    fn defaults_are_neutral_and_unknown_extensions_are_ignored() {
        let descriptor =
            ChaosDescriptor::parse("chaos://v1/task-x?future-hint=experimental").unwrap();
        assert_eq!(descriptor.matrix, MatrixShape::Unspecified);
        assert_eq!(descriptor.locality, LocalityPreference::Any);
        assert_eq!(descriptor.accelerator, AcceleratorPreference::Auto);
        assert_eq!(descriptor.ignored_extension_fields, 1);
    }

    #[test]
    fn rejects_malformed_duplicate_and_oversized_inputs() {
        assert_eq!(
            ChaosDescriptor::parse("https://v1/task").unwrap_err(),
            ChaosDescriptorError::InvalidScheme
        );
        assert_eq!(
            ChaosDescriptor::parse("chaos://v1/BadName").unwrap_err(),
            ChaosDescriptorError::InvalidWorkload
        );
        assert_eq!(
            ChaosDescriptor::parse("chaos://v1/task?size=large&size=small").unwrap_err(),
            ChaosDescriptorError::DuplicateField
        );
        assert_eq!(
            ChaosDescriptor::parse("chaos://v1/task?confidence=NaN").unwrap_err(),
            ChaosDescriptorError::InvalidConfidence
        );
        assert_eq!(
            ChaosDescriptor::parse(&format!(
                "chaos://v1/{}",
                "x".repeat(CHAOS_DESCRIPTOR_MAX_BYTES)
            ))
            .unwrap_err(),
            ChaosDescriptorError::TooLong
        );
    }

    #[test]
    fn rejects_invalid_values_and_empty_query_segments() {
        assert_eq!(
            ChaosDescriptor::parse("chaos://v1/task?matrix=unknown").unwrap_err(),
            ChaosDescriptorError::InvalidValue
        );
        assert_eq!(
            ChaosDescriptor::parse("chaos://v1/task?size=large&&latency=balanced").unwrap_err(),
            ChaosDescriptorError::InvalidField
        );
        assert_eq!(
            ChaosDescriptor::parse("chaos://v1/task?confidence=1.01").unwrap_err(),
            ChaosDescriptorError::InvalidConfidence
        );
    }

    #[test]
    fn enforces_field_count_limit() {
        let fields = (0..=CHAOS_DESCRIPTOR_MAX_FIELDS)
            .map(|index| format!("x{index}=v"))
            .collect::<Vec<_>>()
            .join("&");
        let encoded = format!("chaos://v1/task?{fields}");
        assert_eq!(
            ChaosDescriptor::parse(&encoded).unwrap_err(),
            ChaosDescriptorError::TooManyFields
        );
    }
}
