//! Validated interchange model for runtime observations supplied by Overhauled.
//!
//! Telemetry is evidence, not policy: caller-owned hard eligibility is passed
//! separately and cannot be granted by an external JSON document. Only a
//! verified worker-affinity result is promoted to a NUMA placement hint.

use crate::chaos_heuristic_adapter::{CandidateBackend, ChaosPlacementCandidate};
use serde::{Deserialize, Serialize};

pub const CHAOS_RUNTIME_TELEMETRY_SCHEMA: &str = "chaos-runtime-observation/v1";
pub const CHAOS_RUNTIME_TELEMETRY_MAX_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReportedBackend {
    Cpu,
    Gpu,
    Npu,
}

impl From<ReportedBackend> for CandidateBackend {
    fn from(value: ReportedBackend) -> Self {
        match value {
            ReportedBackend::Cpu => Self::Cpu,
            ReportedBackend::Gpu => Self::Gpu,
            ReportedBackend::Npu => Self::Npu,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementEvidence {
    Unknown,
    WorkerAffinityApplied,
    PageResidencyVerified,
    ResidencyOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    Completed,
    Failed,
    Fallback,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCapabilities {
    pub memory_bandwidth: bool,
    pub parallel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimePlacement {
    pub numa_node: Option<u32>,
    pub evidence: PlacementEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCosts {
    pub baseline: f64,
    pub latency: f64,
    pub throughput: f64,
}

/// One bounded observation from an actual Overhauled execution attempt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosRuntimeObservation {
    pub schema: String,
    pub candidate_id: u64,
    pub outcome: ExecutionOutcome,
    pub backend: ReportedBackend,
    pub capabilities: RuntimeCapabilities,
    pub placement: RuntimePlacement,
    pub costs: RuntimeCosts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeTelemetryError {
    TooLarge,
    InvalidJson,
    UnsupportedSchema,
    InvalidPlacementEvidence,
    InvalidCost,
    ExecutionNotSuccessful,
}

impl std::fmt::Display for RuntimeTelemetryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "Chaos runtime telemetry exceeds the byte limit",
            Self::InvalidJson => "Chaos runtime telemetry is malformed",
            Self::UnsupportedSchema => "unsupported Chaos runtime telemetry schema",
            Self::InvalidPlacementEvidence => {
                "NUMA node requires verified worker-affinity evidence"
            }
            Self::InvalidCost => "runtime costs must be finite and normalized to [0, 1]",
            Self::ExecutionNotSuccessful => {
                "only completed executions can produce ranking candidates"
            }
        })
    }
}

impl std::error::Error for RuntimeTelemetryError {}

impl ChaosRuntimeObservation {
    pub fn parse_json(input: &[u8]) -> Result<Self, RuntimeTelemetryError> {
        if input.len() > CHAOS_RUNTIME_TELEMETRY_MAX_BYTES {
            return Err(RuntimeTelemetryError::TooLarge);
        }
        let observation: Self =
            serde_json::from_slice(input).map_err(|_| RuntimeTelemetryError::InvalidJson)?;
        observation.validate()?;
        Ok(observation)
    }

    pub fn validate(&self) -> Result<(), RuntimeTelemetryError> {
        if self.schema != CHAOS_RUNTIME_TELEMETRY_SCHEMA {
            return Err(RuntimeTelemetryError::UnsupportedSchema);
        }
        if self.outcome != ExecutionOutcome::Completed {
            return Err(RuntimeTelemetryError::ExecutionNotSuccessful);
        }
        if self.placement.numa_node.is_some()
            && self.placement.evidence != PlacementEvidence::WorkerAffinityApplied
        {
            return Err(RuntimeTelemetryError::InvalidPlacementEvidence);
        }
        for value in [
            self.costs.baseline,
            self.costs.latency,
            self.costs.throughput,
        ] {
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return Err(RuntimeTelemetryError::InvalidCost);
            }
        }
        Ok(())
    }

    /// Convert verified telemetry into the heuristic adapter's input.
    /// Eligibility is supplied by YuKKi-OS after its own hard policy checks.
    pub fn into_candidate(
        self,
        eligible: bool,
    ) -> Result<ChaosPlacementCandidate, RuntimeTelemetryError> {
        self.validate()?;
        Ok(ChaosPlacementCandidate {
            candidate_id: self.candidate_id,
            eligible,
            baseline_cost: self.costs.baseline,
            numa_node: (self.placement.evidence == PlacementEvidence::WorkerAffinityApplied)
                .then_some(self.placement.numa_node)
                .flatten(),
            backend: self.backend.into(),
            memory_bandwidth_capable: self.capabilities.memory_bandwidth,
            parallel_capable: self.capabilities.parallel,
            latency_cost: self.costs.latency,
            throughput_cost: self.costs.throughput,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> ChaosRuntimeObservation {
        ChaosRuntimeObservation {
            schema: CHAOS_RUNTIME_TELEMETRY_SCHEMA.to_owned(),
            candidate_id: 17,
            outcome: ExecutionOutcome::Completed,
            backend: ReportedBackend::Gpu,
            capabilities: RuntimeCapabilities {
                memory_bandwidth: true,
                parallel: true,
            },
            placement: RuntimePlacement {
                numa_node: Some(2),
                evidence: PlacementEvidence::WorkerAffinityApplied,
            },
            costs: RuntimeCosts {
                baseline: 0.2,
                latency: 0.3,
                throughput: 0.4,
            },
        }
    }

    #[test]
    fn converts_actual_backend_and_verified_worker_affinity() {
        let candidate = observation().into_candidate(true).unwrap();
        assert!(candidate.eligible);
        assert_eq!(candidate.backend, CandidateBackend::Gpu);
        assert_eq!(candidate.numa_node, Some(2));
    }

    #[test]
    fn external_telemetry_cannot_grant_eligibility() {
        let candidate = observation().into_candidate(false).unwrap();
        assert!(!candidate.eligible);
    }

    #[test]
    fn page_residency_does_not_claim_worker_numa_placement() {
        let mut value = observation();
        value.placement.evidence = PlacementEvidence::PageResidencyVerified;
        value.placement.numa_node = None;
        let candidate = value.into_candidate(true).unwrap();
        assert_eq!(candidate.numa_node, None);
    }

    #[test]
    fn rejects_unverified_numa_node_and_invalid_costs() {
        let mut value = observation();
        value.placement.evidence = PlacementEvidence::ResidencyOnly;
        assert_eq!(
            value.validate().unwrap_err(),
            RuntimeTelemetryError::InvalidPlacementEvidence
        );
        let mut value = observation();
        value.costs.baseline = f64::NAN;
        assert_eq!(
            value.validate().unwrap_err(),
            RuntimeTelemetryError::InvalidCost
        );
    }

    #[test]
    fn rejects_failed_or_fallback_execution() {
        let mut value = observation();
        value.outcome = ExecutionOutcome::Fallback;
        assert_eq!(
            value.validate().unwrap_err(),
            RuntimeTelemetryError::ExecutionNotSuccessful
        );
    }

    #[test]
    fn parses_shared_overhauled_conformance_fixture() {
        let fixture = include_bytes!("../tests/fixtures/interop/chaos-runtime-observation-v1.json");
        let observation = ChaosRuntimeObservation::parse_json(fixture).unwrap();
        let candidate = observation.into_candidate(true).unwrap();
        assert_eq!(candidate.candidate_id, 17);
        assert_eq!(candidate.backend, CandidateBackend::Gpu);
        assert_eq!(candidate.numa_node, Some(2));
    }

    #[test]
    fn parses_bounded_versioned_json() {
        let value = observation();
        let encoded = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            ChaosRuntimeObservation::parse_json(&encoded).unwrap(),
            value
        );
        assert_eq!(
            ChaosRuntimeObservation::parse_json(&vec![b' '; CHAOS_RUNTIME_TELEMETRY_MAX_BYTES + 1])
                .unwrap_err(),
            RuntimeTelemetryError::TooLarge
        );
    }
}
