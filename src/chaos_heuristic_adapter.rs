//! Opt-in adapter from typed Chaos heuristic profiles to candidate preferences.
//!
//! This module is deliberately pure: callers provide authoritative candidate
//! eligibility and normalized baseline/runtime observations. Ineligible
//! candidates are never returned. The adapter cannot discover hardware,
//! override hard constraints, or mutate the Chaos Engine's tie-break state.

use crate::chaos_descriptor::{AcceleratorPreference, ChaosHeuristicProfile, LatencyObjective};
use serde::{Deserialize, Serialize};

/// Maximum candidates accepted by one adapter invocation.
pub const CHAOS_HEURISTIC_MAX_CANDIDATES: usize = 256;
/// Maximum additive heuristic penalty. Baseline cost is normalized to [0, 1].
pub const CHAOS_HEURISTIC_MAX_PENALTY: f64 = 0.25;

const MEMORY_BANDWIDTH_WEIGHT: f64 = 0.04;
const PARALLEL_WEIGHT: f64 = 0.04;
const LOCALITY_WEIGHT: f64 = 0.06;
const ACCELERATOR_WEIGHT: f64 = 0.06;
const LATENCY_WEIGHT: f64 = 0.05;

/// Runtime-reported execution backend for a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CandidateBackend {
    Cpu,
    Gpu,
    Npu,
}

/// A candidate and its authoritative, already-evaluated runtime observations.
///
/// All cost fields are normalized to [0, 1], with lower values being better.
/// The caller must set `eligible` only after enforcing hard constraints such
/// as capacity, affinity, deadlines, sandbox policy and backend availability.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosPlacementCandidate {
    pub candidate_id: u64,
    pub eligible: bool,
    pub baseline_cost: f64,
    pub numa_node: Option<u32>,
    pub backend: CandidateBackend,
    pub memory_bandwidth_capable: bool,
    pub parallel_capable: bool,
    pub latency_cost: f64,
    pub throughput_cost: f64,
}

/// Candidate ranking after advisory preference adjustment.
///
/// `adjusted_cost` is the baseline cost plus a confidence-scaled penalty.
/// Lower is preferred. `candidate_index` preserves the source index and makes
/// stable ordering explicit to callers.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoredChaosCandidate {
    pub candidate_id: u64,
    pub candidate_index: usize,
    pub baseline_cost: f64,
    pub heuristic_penalty: f64,
    pub adjusted_cost: f64,
}

/// Errors from bounded candidate scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosHeuristicAdapterError {
    TooManyCandidates,
    InvalidProfileConfidence,
    InvalidCandidateCost,
    AllocationFailed,
}

impl std::fmt::Display for ChaosHeuristicAdapterError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::TooManyCandidates => "Chaos heuristic candidate limit exceeded",
            Self::InvalidProfileConfidence => {
                "Chaos heuristic confidence must be finite and in [0, 1]"
            }
            Self::InvalidCandidateCost => "candidate costs must be finite and normalized to [0, 1]",
            Self::AllocationFailed => "unable to allocate Chaos heuristic ranking output",
        })
    }
}

impl std::error::Error for ChaosHeuristicAdapterError {}

/// Score and stably rank eligible candidates using an advisory profile.
///
/// `baseline_cost`, `latency_cost` and `throughput_cost` must be normalized
/// to [0, 1]. The baseline cost is supplied by the existing scheduler; the
/// adapter never recomputes or discards it. The preferred NUMA node is runtime
/// context, not descriptor-controlled input.
///
/// The total added penalty is bounded by 0.25 and scaled by descriptor
/// confidence. At confidence zero, output order is exactly baseline order.
/// Ineligible candidates are filtered before scoring. Equal adjusted costs
/// retain input order, leaving any subsequent Chaos tie-break to the caller.
pub fn rank_candidates(
    profile: &ChaosHeuristicProfile,
    candidates: &[ChaosPlacementCandidate],
    preferred_numa_node: Option<u32>,
) -> Result<Vec<ScoredChaosCandidate>, ChaosHeuristicAdapterError> {
    if candidates.len() > CHAOS_HEURISTIC_MAX_CANDIDATES {
        return Err(ChaosHeuristicAdapterError::TooManyCandidates);
    }
    if !profile.confidence.is_finite() || !(0.0..=1.0).contains(&profile.confidence) {
        return Err(ChaosHeuristicAdapterError::InvalidProfileConfidence);
    }

    let eligible_count = candidates
        .iter()
        .filter(|candidate| candidate.eligible)
        .count();
    let mut ranked = Vec::new();
    ranked
        .try_reserve_exact(eligible_count)
        .map_err(|_| ChaosHeuristicAdapterError::AllocationFailed)?;

    for (candidate_index, candidate) in candidates.iter().enumerate() {
        if !candidate.eligible {
            continue;
        }
        if !normalized(candidate.baseline_cost)
            || !normalized(candidate.latency_cost)
            || !normalized(candidate.throughput_cost)
        {
            return Err(ChaosHeuristicAdapterError::InvalidCandidateCost);
        }

        let mut penalty = 0.0;
        if profile.memory_bandwidth_sensitive && !candidate.memory_bandwidth_capable {
            penalty += MEMORY_BANDWIDTH_WEIGHT;
        }
        if profile.parallel_candidate && !candidate.parallel_capable {
            penalty += PARALLEL_WEIGHT;
        }
        if profile.prefer_numa_locality
            && preferred_numa_node.is_some()
            && candidate.numa_node != preferred_numa_node
        {
            penalty += LOCALITY_WEIGHT;
        }
        if accelerator_mismatch(profile.accelerator, candidate.backend) {
            penalty += ACCELERATOR_WEIGHT;
        }
        penalty += match profile.latency {
            LatencyObjective::Throughput => candidate.throughput_cost * LATENCY_WEIGHT,
            LatencyObjective::LowLatency => candidate.latency_cost * LATENCY_WEIGHT,
            LatencyObjective::Balanced => {
                (candidate.latency_cost + candidate.throughput_cost) * 0.5 * LATENCY_WEIGHT
            }
        };

        // The component weights sum to 0.25; clamp defensively so future
        // additions cannot silently exceed the documented maximum.
        penalty = penalty.min(CHAOS_HEURISTIC_MAX_PENALTY) * profile.confidence;
        ranked.push(ScoredChaosCandidate {
            candidate_id: candidate.candidate_id,
            candidate_index,
            baseline_cost: candidate.baseline_cost,
            heuristic_penalty: penalty,
            adjusted_cost: candidate.baseline_cost + penalty,
        });
    }

    // slice::sort_by is stable: exact ties preserve caller-provided candidate
    // order and do not consume or perturb Chaos Engine tie-break state.
    ranked.sort_by(|left, right| left.adjusted_cost.total_cmp(&right.adjusted_cost));
    Ok(ranked)
}

fn normalized(value: f64) -> bool {
    value.is_finite() && (0.0..=1.0).contains(&value)
}

fn accelerator_mismatch(preference: AcceleratorPreference, backend: CandidateBackend) -> bool {
    match preference {
        AcceleratorPreference::Auto => false,
        AcceleratorPreference::Cpu => backend != CandidateBackend::Cpu,
        AcceleratorPreference::Gpu => backend != CandidateBackend::Gpu,
        AcceleratorPreference::Npu => backend != CandidateBackend::Npu,
        AcceleratorPreference::None => backend != CandidateBackend::Cpu,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos_descriptor::ChaosDescriptor;

    fn profile(encoded: &str) -> ChaosHeuristicProfile {
        ChaosDescriptor::parse(encoded).unwrap().heuristic_profile()
    }

    fn candidate(
        id: u64,
        baseline_cost: f64,
        backend: CandidateBackend,
        numa_node: Option<u32>,
    ) -> ChaosPlacementCandidate {
        ChaosPlacementCandidate {
            candidate_id: id,
            eligible: true,
            baseline_cost,
            numa_node,
            backend,
            memory_bandwidth_capable: true,
            parallel_capable: true,
            latency_cost: 0.5,
            throughput_cost: 0.5,
        }
    }

    #[test]
    fn baseline_wins_when_confidence_is_zero() {
        let profile = profile("chaos://v1/task?confidence=0");
        let candidates = [
            candidate(1, 0.4, CandidateBackend::Cpu, Some(0)),
            candidate(2, 0.2, CandidateBackend::Gpu, Some(1)),
            candidate(3, 0.3, CandidateBackend::Npu, Some(2)),
        ];
        let ranked = rank_candidates(&profile, &candidates, Some(0)).unwrap();
        assert_eq!(
            ranked
                .iter()
                .map(|item| item.candidate_id)
                .collect::<Vec<_>>(),
            vec![2, 3, 1]
        );
        assert!(ranked.iter().all(|item| item.heuristic_penalty == 0.0));
    }

    #[test]
    fn preferences_can_reorder_but_cannot_admit_ineligible_candidates() {
        let profile = profile(
            "chaos://v1/eigensolver?matrix=sparse&size=large&locality=prefer-local&accelerator=gpu&latency=balanced&confidence=1",
        );
        let mut cpu = candidate(1, 0.10, CandidateBackend::Cpu, Some(0));
        cpu.memory_bandwidth_capable = false;
        cpu.parallel_capable = false;
        let gpu = candidate(2, 0.15, CandidateBackend::Gpu, Some(0));
        let mut unavailable_npu = candidate(3, 0.0, CandidateBackend::Npu, Some(0));
        unavailable_npu.eligible = false;

        let ranked = rank_candidates(&profile, &[cpu, gpu, unavailable_npu], Some(0)).unwrap();
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].candidate_id, 2);
        assert!(!ranked.iter().any(|item| item.candidate_id == 3));
    }

    #[test]
    fn exact_score_ties_preserve_input_order() {
        let profile = profile("chaos://v1/task?confidence=0");
        let candidates = [
            candidate(9, 0.25, CandidateBackend::Cpu, Some(0)),
            candidate(3, 0.25, CandidateBackend::Gpu, Some(0)),
            candidate(7, 0.25, CandidateBackend::Npu, Some(0)),
        ];
        let ranked = rank_candidates(&profile, &candidates, None).unwrap();
        assert_eq!(
            ranked
                .iter()
                .map(|item| item.candidate_id)
                .collect::<Vec<_>>(),
            vec![9, 3, 7]
        );
    }

    #[test]
    fn missing_preferred_numa_node_does_not_penalize_locality() {
        let profile = profile("chaos://v1/task?locality=prefer-local&confidence=1");
        let candidates = [
            candidate(1, 0.2, CandidateBackend::Cpu, Some(0)),
            candidate(2, 0.2, CandidateBackend::Cpu, Some(1)),
        ];
        let ranked = rank_candidates(&profile, &candidates, None).unwrap();
        assert!(ranked.iter().all(|item| item.heuristic_penalty == 0.025));
    }

    #[test]
    fn explicit_accelerator_is_a_preference_not_a_hard_requirement() {
        let profile = profile("chaos://v1/task?accelerator=npu&confidence=1");
        let candidates = [
            candidate(1, 0.1, CandidateBackend::Cpu, None),
            candidate(2, 0.1, CandidateBackend::Npu, None),
        ];
        let ranked = rank_candidates(&profile, &candidates, None).unwrap();
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].candidate_id, 2);
    }

    #[test]
    fn rejects_non_finite_or_out_of_range_costs_and_confidence() {
        let mut invalid_profile = profile("chaos://v1/task");
        invalid_profile.confidence = f64::NAN;
        assert_eq!(
            rank_candidates(&invalid_profile, &[], None).unwrap_err(),
            ChaosHeuristicAdapterError::InvalidProfileConfidence
        );

        let valid_profile = profile("chaos://v1/task");
        let mut invalid_candidate = candidate(1, 0.2, CandidateBackend::Cpu, None);
        invalid_candidate.latency_cost = f64::INFINITY;
        assert_eq!(
            rank_candidates(&valid_profile, &[invalid_candidate], None).unwrap_err(),
            ChaosHeuristicAdapterError::InvalidCandidateCost
        );
    }

    #[test]
    fn filters_ineligible_candidates_before_cost_validation() {
        let profile = profile("chaos://v1/task");
        let mut ineligible = candidate(1, f64::NAN, CandidateBackend::Cpu, None);
        ineligible.eligible = false;
        assert!(rank_candidates(&profile, &[ineligible], None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn latency_objective_changes_only_advisory_penalty() {
        let throughput = profile("chaos://v1/task?latency=throughput");
        let low_latency = profile("chaos://v1/task?latency=low-latency");
        let mut candidate = candidate(1, 0.1, CandidateBackend::Cpu, None);
        candidate.latency_cost = 0.9;
        candidate.throughput_cost = 0.1;
        let throughput_score = rank_candidates(&throughput, &[candidate], None).unwrap()[0];
        let latency_score = rank_candidates(&low_latency, &[candidate], None).unwrap()[0];
        assert!(throughput_score.adjusted_cost < latency_score.adjusted_cost);
    }

    #[test]
    fn rejects_candidate_count_above_bound() {
        let profile = profile("chaos://v1/task");
        let candidates = vec![
            candidate(1, 0.1, CandidateBackend::Cpu, None);
            CHAOS_HEURISTIC_MAX_CANDIDATES + 1
        ];
        assert_eq!(
            rank_candidates(&profile, &candidates, None).unwrap_err(),
            ChaosHeuristicAdapterError::TooManyCandidates
        );
    }

    #[test]
    fn all_ineligible_returns_empty_ranking() {
        let profile = profile("chaos://v1/task");
        let mut candidate = candidate(1, 0.1, CandidateBackend::Cpu, None);
        candidate.eligible = false;
        assert!(rank_candidates(&profile, &[candidate], None)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn descriptor_latency_defaults_remain_balanced() {
        let profile = profile("chaos://v1/task");
        assert_eq!(profile.latency, LatencyObjective::Balanced);
        assert_eq!(profile.accelerator, AcceleratorPreference::Auto);
    }
}
