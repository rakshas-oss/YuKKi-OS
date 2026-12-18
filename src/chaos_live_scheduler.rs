//! Opt-in live bridge from validated Overhauled runtime observations to Chaos ranking.
//!
//! The caller remains responsible for hard admission policy. This module only
//! filters unsuccessful execution samples, applies the pure heuristic adapter,
//! and uses caller-owned Chaos Engine state to resolve exact score ties.
//! It never dispatches work or changes broker protocols.

use std::collections::HashSet;

use crate::{
    chaos_descriptor::{ChaosDescriptor, ChaosDescriptorError},
    chaos_heuristic_adapter::{
        rank_candidates, ChaosHeuristicAdapterError, ScoredChaosCandidate,
        CHAOS_HEURISTIC_MAX_CANDIDATES,
    },
    chaos_runtime_telemetry::{ChaosRuntimeObservation, ExecutionOutcome, RuntimeTelemetryError},
    chaos_scheduler::ChaosSchedulerContext,
};

/// One runtime observation paired with independently computed scheduler eligibility.
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeCandidate {
    pub observation: ChaosRuntimeObservation,
    /// Must be computed by YuKKi-OS from current hard constraints, never telemetry.
    pub eligible: bool,
}

/// Errors returned by the live Chaos ranking bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveChaosSchedulerError {
    TooManyCandidates,
    DuplicateCandidateId,
    InvalidDescriptor(ChaosDescriptorError),
    InvalidObservation(RuntimeTelemetryError),
    Ranking(ChaosHeuristicAdapterError),
}

impl std::fmt::Display for LiveChaosSchedulerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyCandidates => formatter.write_str("live Chaos candidate limit exceeded"),
            Self::DuplicateCandidateId => formatter.write_str("duplicate live Chaos candidate ID"),
            Self::InvalidDescriptor(error) => {
                write!(formatter, "invalid Chaos descriptor: {error}")
            }
            Self::InvalidObservation(error) => {
                write!(formatter, "invalid runtime observation: {error}")
            }
            Self::Ranking(error) => write!(formatter, "Chaos ranking failed: {error}"),
        }
    }
}

impl std::error::Error for LiveChaosSchedulerError {}

/// Stateful, opt-in live ranking bridge. Keep one instance per scheduling stream.
pub struct LiveChaosScheduler {
    chaos: ChaosSchedulerContext,
}

impl LiveChaosScheduler {
    /// Create an independent deterministic Chaos stream with a caller-owned seed.
    pub fn new(rotation_seed: u64) -> Self {
        Self {
            chaos: ChaosSchedulerContext::new(rotation_seed),
        }
    }

    /// Rank one bounded snapshot of actual runtime observations.
    ///
    /// preferred_numa_node must come from current authoritative YuKKi-OS
    /// topology/placement context, not from a workload descriptor. Candidate
    /// eligibility is supplied separately and is never inferred from telemetry.
    /// Failed, fallback, and rejected execution attempts are excluded. Exact
    /// adjusted-cost ties are resolved by this scheduler's Chaos state; all
    /// non-tied ordering remains the heuristic adapter's stable ranking.
    pub fn rank(
        &mut self,
        descriptor: &str,
        candidates: &[RuntimeCandidate],
        preferred_numa_node: Option<u32>,
    ) -> Result<Vec<ScoredChaosCandidate>, LiveChaosSchedulerError> {
        if candidates.len() > CHAOS_HEURISTIC_MAX_CANDIDATES {
            return Err(LiveChaosSchedulerError::TooManyCandidates);
        }

        let descriptor = ChaosDescriptor::parse(descriptor)
            .map_err(LiveChaosSchedulerError::InvalidDescriptor)?;
        let profile = descriptor.heuristic_profile();

        let mut seen = HashSet::new();
        seen.try_reserve(candidates.len()).map_err(|_| {
            LiveChaosSchedulerError::Ranking(ChaosHeuristicAdapterError::AllocationFailed)
        })?;
        let mut eligible = Vec::new();
        eligible
            .try_reserve_exact(candidates.len())
            .map_err(|_| {
                LiveChaosSchedulerError::Ranking(ChaosHeuristicAdapterError::AllocationFailed)
            })?;

        for candidate in candidates {
            if !seen.insert(candidate.observation.candidate_id) {
                return Err(LiveChaosSchedulerError::DuplicateCandidateId);
            }
            if candidate.observation.outcome != ExecutionOutcome::Completed {
                continue;
            }
            candidate
                .observation
                .validate()
                .map_err(LiveChaosSchedulerError::InvalidObservation)?;
            eligible.push(
                candidate
                    .observation
                    .clone()
                    .into_candidate(candidate.eligible)
                    .map_err(LiveChaosSchedulerError::InvalidObservation)?,
            );
        }

        let mut ranked = rank_candidates(&profile, &eligible, preferred_numa_node)
            .map_err(LiveChaosSchedulerError::Ranking)?;

        // The adapter intentionally preserves input order for exact ties.
        // The live scheduler applies Chaos only at that final tie boundary.
        let mut start = 0;
        while start < ranked.len() {
            let mut end = start + 1;
            while end < ranked.len()
                && ranked[start]
                    .adjusted_cost
                    .total_cmp(&ranked[end].adjusted_cost)
                    .is_eq()
            {
                end += 1;
            }
            let tie_count = end - start;
            if tie_count > 1 {
                let offset = self.chaos.next_tie_index(tie_count);
                ranked[start..end].rotate_left(offset);
            }
            start = end;
        }

        Ok(ranked)
    }

    /// Snapshot the deterministic Chaos state for explicit checkpoint/replay.
    pub fn checkpoint(&self) -> crate::chaos_scheduler::ChaosSchedulerCheckpoint {
        self.chaos.checkpoint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos_runtime_telemetry::{
        PlacementEvidence, ReportedBackend, RuntimeCapabilities, RuntimeCosts, RuntimePlacement,
        CHAOS_RUNTIME_TELEMETRY_SCHEMA,
    };

    fn observation(id: u64, cost: f64) -> ChaosRuntimeObservation {
        ChaosRuntimeObservation {
            schema: CHAOS_RUNTIME_TELEMETRY_SCHEMA.to_owned(),
            candidate_id: id,
            outcome: ExecutionOutcome::Completed,
            backend: ReportedBackend::Cpu,
            capabilities: RuntimeCapabilities {
                memory_bandwidth: true,
                parallel: true,
            },
            placement: RuntimePlacement {
                numa_node: None,
                evidence: PlacementEvidence::Unknown,
            },
            costs: RuntimeCosts {
                baseline: cost,
                latency: 0.5,
                throughput: 0.5,
            },
        }
    }

    fn candidate(id: u64, cost: f64, eligible: bool) -> RuntimeCandidate {
        RuntimeCandidate {
            observation: observation(id, cost),
            eligible,
        }
    }

    #[test]
    fn hard_ineligibility_is_preserved_and_failed_attempts_are_excluded() {
        let mut failed = observation(3, 0.0);
        failed.outcome = ExecutionOutcome::Fallback;
        let candidates = [
            candidate(1, 0.4, true),
            candidate(2, 0.1, false),
            RuntimeCandidate {
                observation: failed,
                eligible: true,
            },
        ];
        let mut scheduler = LiveChaosScheduler::new(7);
        let ranked = scheduler
            .rank("chaos://v1/task?confidence=0", &candidates, None)
            .unwrap();
        assert_eq!(
            ranked.iter().map(|item| item.candidate_id).collect::<Vec<_>>(),
            vec![1]
        );
    }

    #[test]
    fn baseline_cost_precedes_chaos_tie_breaking() {
        let candidates = [candidate(1, 0.4, true), candidate(2, 0.1, true)];
        let mut scheduler = LiveChaosScheduler::new(7);
        let ranked = scheduler
            .rank("chaos://v1/task?confidence=0", &candidates, None)
            .unwrap();
        assert_eq!(ranked[0].candidate_id, 2);
        assert_eq!(ranked[1].candidate_id, 1);
    }

    #[test]
    fn exact_ties_use_reproducible_caller_owned_chaos_state() {
        let candidates = [
            candidate(1, 0.2, true),
            candidate(2, 0.2, true),
            candidate(3, 0.2, true),
        ];
        let mut left = LiveChaosScheduler::new(0xC0FFEE);
        let mut right = LiveChaosScheduler::new(0xC0FFEE);
        for _ in 0..32 {
            let a = left
                .rank("chaos://v1/task?confidence=0", &candidates, None)
                .unwrap();
            let b = right
                .rank("chaos://v1/task?confidence=0", &candidates, None)
                .unwrap();
            assert_eq!(
                a.iter().map(|item| item.candidate_id).collect::<Vec<_>>(),
                b.iter().map(|item| item.candidate_id).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let candidates = [candidate(1, 0.2, true), candidate(1, 0.3, true)];
        let mut scheduler = LiveChaosScheduler::new(1);
        assert_eq!(
            scheduler
                .rank("chaos://v1/task", &candidates, None)
                .unwrap_err(),
            LiveChaosSchedulerError::DuplicateCandidateId
        );
    }

    #[test]
    fn malformed_completed_observations_fail_closed() {
        let mut invalid = observation(1, 0.2);
        invalid.costs.baseline = f64::NAN;
        let candidates = [RuntimeCandidate {
            observation: invalid,
            eligible: true,
        }];
        let mut scheduler = LiveChaosScheduler::new(1);
        assert!(matches!(
            scheduler.rank("chaos://v1/task", &candidates, None),
            Err(LiveChaosSchedulerError::InvalidObservation(
                RuntimeTelemetryError::InvalidCost
            ))
        ));
    }
}
