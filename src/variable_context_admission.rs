//! Explicit resource admission reconciliation for prepared or rehydrated VCF
//! plans. Caller observations are not reservations, discovery or authorization.
//! No crawler or existing scheduler calls this module.
use crate::chaos_heuristic_adapter::{
    CandidateBackend, ChaosPlacementCandidate, CHAOS_HEURISTIC_MAX_CANDIDATES,
};
use crate::chaos_scheduler::ChaosSchedulerContext;
use crate::exec_policy::{BackendAvailability, BackendPolicy, ExecutionBackend, TaskProfile};
use crate::variable_context::VariableContextRegistry;
use crate::variable_context_scheduling::{ContextSchedulingError, ContextSchedulingPlan};
use crate::worker_policy::WorkerClass;
use std::num::NonZeroU32;

/// Current caller-observed backend admission tier. Backpressure means the
/// backend is present but must not admit new work. Retry intervals are
/// advisory, nonzero and bounded by the u32 representation; no timer is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendGate {
    Unavailable,
    Ready,
    SoftBackpressure { retry_after_ms: NonZeroU32 },
    HardBackpressure { retry_after_ms: NonZeroU32 },
}

impl BackendGate {
    fn present(self) -> bool {
        self != Self::Unavailable
    }
}

/// Explicit local CPU/GPU/NPU observations; CPU is the policy baseline but
/// even CPU admission can be unavailable or full. No remote route is inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendGates {
    pub cpu: BackendGate,
    pub gpu: BackendGate,
    pub npu: BackendGate,
}

impl BackendGates {
    fn availability(self) -> BackendAvailability {
        BackendAvailability {
            gpu: self.gpu.present(),
            npu: self.npu.present(),
            remote: false,
        }
    }

    fn for_backend(self, backend: CandidateBackend) -> BackendGate {
        match backend {
            CandidateBackend::Cpu => self.cpu,
            CandidateBackend::Gpu => self.gpu,
            CandidateBackend::Npu => self.npu,
        }
    }
}

/// All fields are caller-authorized and fresh for this admission attempt.
/// Candidate eligibility must already enforce capacity, compatibility,
/// deadline, affinity, authorization and sandbox constraints. The extra
/// backend gate can only further restrict those candidates.
pub struct ContextAdmission<'a> {
    pub candidates: &'a [ChaosPlacementCandidate],
    pub profile: &'a TaskProfile,
    pub policy: &'a BackendPolicy,
    pub gates: BackendGates,
    pub chaos: Option<&'a mut ChaosSchedulerContext>,
}

/// Fresh admission observations without a Chaos draw. Used to revalidate
/// a reserved candidate before starting work.
#[derive(Clone, Copy)]
pub struct AdmissionObservations<'a> {
    pub candidates: &'a [ChaosPlacementCandidate],
    pub profile: &'a TaskProfile,
    pub policy: &'a BackendPolicy,
    pub gates: BackendGates,
}

impl ContextAdmission<'_> {
    pub fn observations(&self) -> AdmissionObservations<'_> {
        AdmissionObservations {
            candidates: self.candidates,
            profile: self.profile,
            policy: self.policy,
            gates: self.gates,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackpressureTier {
    Soft,
    Hard,
}

/// Local decision only; a candidate index belongs to the supplied slice.
/// CPU readiness is for the authoritative local CPU path, not a broker
/// device preference. No decision executes work or reserves capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextAdmissionDecision {
    Ready {
        backend: CandidateBackend,
        candidate_index: usize,
        candidate_id: u64,
    },
    Deferred {
        backend: CandidateBackend,
        tier: BackpressureTier,
        retry_after_ms: NonZeroU32,
    },
    Unavailable {
        backend: CandidateBackend,
    },
    NoEligibleCandidate {
        backend: CandidateBackend,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ContextAdmissionError {
    #[error("context scheduling: {0}")]
    Scheduling(#[from] ContextSchedulingError),
    #[error("execution policy selected an unsupported remote backend")]
    UnsupportedBackend,
}

/// Revalidate dependency generations, apply existing primary backend policy,
/// then existing exact-cost/context/Chaos tie rules within that backend.
/// Backpressure is not absence: a busy primary is deferred, not silently
/// rerouted or retried. To attempt a different route, the caller must supply
/// freshly authorized inputs and reconcile again. No allocation occurs.
pub fn reconcile(
    plan: &ContextSchedulingPlan,
    registry: &VariableContextRegistry,
    admission: ContextAdmission<'_>,
) -> Result<ContextAdmissionDecision, ContextAdmissionError> {
    let backend = match check_gate(plan, registry, admission.observations())? {
        AdmissionGate::Ready(backend) => backend,
        AdmissionGate::Denied(decision) => return Ok(decision),
    };
    let ties = plan.ties_for_backend(admission.candidates, admission.policy, backend)?;
    let Some(candidate_index) = ties.select(admission.chaos) else {
        return Ok(ContextAdmissionDecision::NoEligibleCandidate { backend });
    };
    Ok(ContextAdmissionDecision::Ready {
        backend,
        candidate_index,
        candidate_id: admission.candidates[candidate_index].candidate_id,
    })
}

pub(crate) enum AdmissionGate {
    Ready(CandidateBackend),
    Denied(ContextAdmissionDecision),
}

/// Share Phase 8 policy and pressure checks with the reservation path,
/// without consuming Chaos state or creating a resource claim.
pub(crate) fn check_gate(
    plan: &ContextSchedulingPlan,
    registry: &VariableContextRegistry,
    admission: AdmissionObservations<'_>,
) -> Result<AdmissionGate, ContextAdmissionError> {
    if admission.candidates.len() > CHAOS_HEURISTIC_MAX_CANDIDATES {
        return Err(ContextSchedulingError::TooManyCandidates.into());
    }
    plan.check_current(registry)?;
    let backend = if plan.directive().worker_class == WorkerClass::ExactCpu {
        CandidateBackend::Cpu
    } else {
        match admission
            .policy
            .select(admission.profile, admission.gates.availability())
        {
            ExecutionBackend::Cpu => CandidateBackend::Cpu,
            ExecutionBackend::Gpu => CandidateBackend::Gpu,
            ExecutionBackend::Npu => CandidateBackend::Npu,
            ExecutionBackend::Remote => return Err(ContextAdmissionError::UnsupportedBackend),
        }
    };
    match admission.gates.for_backend(backend) {
        BackendGate::Unavailable => {
            return Ok(AdmissionGate::Denied(
                ContextAdmissionDecision::Unavailable { backend },
            ));
        }
        BackendGate::SoftBackpressure { retry_after_ms } => {
            return Ok(AdmissionGate::Denied(ContextAdmissionDecision::Deferred {
                backend,
                tier: BackpressureTier::Soft,
                retry_after_ms,
            }));
        }
        BackendGate::HardBackpressure { retry_after_ms } => {
            return Ok(AdmissionGate::Denied(ContextAdmissionDecision::Deferred {
                backend,
                tier: BackpressureTier::Hard,
                retry_after_ms,
            }));
        }
        BackendGate::Ready => {}
    }
    Ok(AdmissionGate::Ready(backend))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos_descriptor::AcceleratorPreference;
    use crate::numa::{NumaTopology, TopologySource};
    use crate::variable_context::{ContextMask, ContextMetadata, ContextOverrides};
    use crate::variable_context_index::ContextPlanIndex;
    use crate::worker_policy::WorkerDirective;

    fn metadata() -> ContextMetadata {
        ContextMetadata {
            type_id: 1,
            lineage_id: None,
            mask: ContextMask::SENSITIVE,
            worker_class: WorkerClass::Inference,
            accelerator: AcceleratorPreference::Gpu,
            preferred_numa_node: None,
        }
    }

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: Vec::new(),
            source: TopologySource::PortableFallback,
            numa_enabled: false,
        }
    }

    fn candidate(id: u64, backend: CandidateBackend, cost: f64) -> ChaosPlacementCandidate {
        ChaosPlacementCandidate {
            candidate_id: id,
            eligible: true,
            baseline_cost: cost,
            numa_node: None,
            backend,
            memory_bandwidth_capable: true,
            parallel_capable: true,
            latency_cost: 0.5,
            throughput_cost: 0.5,
        }
    }

    fn profile() -> TaskProfile {
        TaskProfile {
            is_inference: true,
            is_data_parallel: true,
            estimated_bytes: 1 << 20,
            cpu_retry_safe: false,
            ..TaskProfile::default()
        }
    }

    fn ready() -> BackendGates {
        BackendGates {
            cpu: BackendGate::Ready,
            gpu: BackendGate::Ready,
            npu: BackendGate::Ready,
        }
    }

    fn inputs<'a>(
        candidates: &'a [ChaosPlacementCandidate],
        profile: &'a TaskProfile,
        policy: &'a BackendPolicy,
        gates: BackendGates,
    ) -> ContextAdmission<'a> {
        ContextAdmission {
            candidates,
            profile,
            policy,
            gates,
            chaos: None,
        }
    }

    #[test]
    fn authoritative_backend_policy_precedes_context_and_cost() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Gpu, 0.0),
            candidate(2, CandidateBackend::Npu, 0.8),
            candidate(3, CandidateBackend::Npu, 0.5),
            candidate(4, CandidateBackend::Cpu, 0.0),
        ];
        let policy = BackendPolicy::default();
        let task = profile();
        assert_eq!(
            reconcile(
                &plan,
                &registry,
                inputs(&candidates, &task, &policy, ready())
            ),
            Ok(ContextAdmissionDecision::Ready {
                backend: CandidateBackend::Npu,
                candidate_index: 2,
                candidate_id: 3,
            })
        );
        let unavailable = BackendGates {
            npu: BackendGate::Unavailable,
            ..ready()
        };
        assert_eq!(
            reconcile(
                &plan,
                &registry,
                inputs(&candidates, &task, &policy, unavailable)
            ),
            Ok(ContextAdmissionDecision::Ready {
                backend: CandidateBackend::Gpu,
                candidate_index: 0,
                candidate_id: 1,
            })
        );
    }

    #[test]
    fn soft_and_hard_backpressure_do_not_reroute() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Npu, 0.5),
            candidate(2, CandidateBackend::Cpu, 0.0),
        ];
        let interval = NonZeroU32::new(50).unwrap();
        for (gate, tier) in [
            (
                BackendGate::SoftBackpressure {
                    retry_after_ms: interval,
                },
                BackpressureTier::Soft,
            ),
            (
                BackendGate::HardBackpressure {
                    retry_after_ms: interval,
                },
                BackpressureTier::Hard,
            ),
        ] {
            let gates = BackendGates {
                npu: gate,
                ..ready()
            };
            assert_eq!(
                reconcile(
                    &plan,
                    &registry,
                    inputs(&candidates, &profile(), &BackendPolicy::default(), gates)
                ),
                Ok(ContextAdmissionDecision::Deferred {
                    backend: CandidateBackend::Npu,
                    tier,
                    retry_after_ms: interval,
                })
            );
        }
    }

    #[test]
    fn exact_and_cpu_only_paths_never_escalate() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Npu, 0.0),
            candidate(2, CandidateBackend::Cpu, 0.5),
        ];
        for (directive, task, policy) in [
            (
                WorkerDirective::exact_cpu(),
                profile(),
                BackendPolicy::default(),
            ),
            (
                WorkerDirective::inference(),
                TaskProfile {
                    requires_exact_precision: true,
                    ..profile()
                },
                BackendPolicy::default(),
            ),
            (
                WorkerDirective::inference(),
                profile(),
                BackendPolicy::cpu_only(),
            ),
        ] {
            let plan =
                ContextSchedulingPlan::prepare(&registry, handle, &directive, &topology()).unwrap();
            assert_eq!(
                reconcile(
                    &plan,
                    &registry,
                    inputs(&candidates, &task, &policy, ready())
                ),
                Ok(ContextAdmissionDecision::Ready {
                    backend: CandidateBackend::Cpu,
                    candidate_index: 1,
                    candidate_id: 2,
                })
            );
            let unavailable = BackendGates {
                cpu: BackendGate::Unavailable,
                ..ready()
            };
            assert_eq!(
                reconcile(
                    &plan,
                    &registry,
                    inputs(&candidates, &task, &policy, unavailable)
                ),
                Ok(ContextAdmissionDecision::Unavailable {
                    backend: CandidateBackend::Cpu
                })
            );
        }
    }

    #[test]
    fn candidate_denial_and_thresholds_are_not_overridden() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::throughput(),
            &topology(),
        )
        .unwrap();
        let mut denied = candidate(1, CandidateBackend::Npu, 0.0);
        denied.eligible = false;
        let candidates = [denied, candidate(2, CandidateBackend::Gpu, 0.1)];
        assert_eq!(
            reconcile(
                &plan,
                &registry,
                inputs(&candidates, &profile(), &BackendPolicy::default(), ready())
            ),
            Ok(ContextAdmissionDecision::NoEligibleCandidate {
                backend: CandidateBackend::Npu
            })
        );
        let small = TaskProfile {
            is_data_parallel: true,
            estimated_bytes: 1,
            ..TaskProfile::default()
        };
        assert_eq!(
            reconcile(
                &plan,
                &registry,
                inputs(&candidates, &small, &BackendPolicy::default(), ready())
            ),
            Ok(ContextAdmissionDecision::NoEligibleCandidate {
                backend: CandidateBackend::Cpu
            })
        );
    }

    #[test]
    fn stale_and_rehydrated_plans_reconcile_against_current_observations() {
        let registry = VariableContextRegistry::new_with_changes(2, 1, 1, 8).unwrap();
        let root = registry.register(metadata()).unwrap();
        let leaf = registry.derive(root, ContextOverrides::default()).unwrap();
        let mut index = ContextPlanIndex::new(&registry, 1, 2).unwrap();
        let topo = topology();
        let plan =
            ContextSchedulingPlan::prepare(&registry, leaf, &WorkerDirective::inference(), &topo)
                .unwrap();
        index.track(1, plan.resolved()).unwrap();
        registry.update(root, metadata()).unwrap();
        let candidates = [candidate(5, CandidateBackend::Npu, 0.1)];
        let task = profile();
        let policy = BackendPolicy::default();
        assert_eq!(
            reconcile(
                &plan,
                &registry,
                inputs(&candidates, &task, &policy, ready())
            ),
            Err(ContextAdmissionError::Scheduling(
                ContextSchedulingError::StalePlan
            ))
        );
        index.poll().unwrap();
        let refreshed = index
            .rehydrate_scheduling(1, &WorkerDirective::inference(), &topo)
            .unwrap();
        assert_eq!(
            reconcile(
                &refreshed,
                &registry,
                inputs(&candidates, &task, &policy, ready())
            ),
            Ok(ContextAdmissionDecision::Ready {
                backend: CandidateBackend::Npu,
                candidate_index: 0,
                candidate_id: 5,
            })
        );
    }

    #[test]
    fn chaos_advances_only_for_remaining_ties_on_the_selected_backend() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Gpu, 0.0),
            candidate(2, CandidateBackend::Npu, 0.1),
            candidate(3, CandidateBackend::Npu, 0.1),
        ];
        let task = profile();
        let policy = BackendPolicy::default();
        let mut actual = ChaosSchedulerContext::new(91);
        let mut expected = ChaosSchedulerContext::new(91);
        let checkpoint = actual.checkpoint();
        let deferred = BackendGates {
            npu: BackendGate::HardBackpressure {
                retry_after_ms: NonZeroU32::new(10).unwrap(),
            },
            ..ready()
        };
        let mut admission = inputs(&candidates, &task, &policy, deferred);
        admission.chaos = Some(&mut actual);
        assert!(matches!(
            reconcile(&plan, &registry, admission),
            Ok(ContextAdmissionDecision::Deferred { .. })
        ));
        assert_eq!(actual.checkpoint(), checkpoint);
        let mut admission = inputs(&candidates[..2], &task, &policy, ready());
        admission.chaos = Some(&mut actual);
        assert!(matches!(
            reconcile(&plan, &registry, admission),
            Ok(ContextAdmissionDecision::Ready {
                candidate_index: 1,
                ..
            })
        ));
        assert_eq!(actual.checkpoint(), checkpoint);
        let mut admission = inputs(&candidates, &task, &policy, ready());
        admission.chaos = Some(&mut actual);
        let expected_index = 1 + expected.next_tie_index(2);
        assert_eq!(
            reconcile(&plan, &registry, admission),
            Ok(ContextAdmissionDecision::Ready {
                backend: CandidateBackend::Npu,
                candidate_index: expected_index,
                candidate_id: candidates[expected_index].candidate_id,
            })
        );
        assert_eq!(actual.checkpoint(), expected.checkpoint());
    }

    #[test]
    fn bounded_candidates_and_invalid_selected_cost_fail_closed() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let invalid = candidate(1, CandidateBackend::Npu, f64::NAN);
        let candidates = [invalid; CHAOS_HEURISTIC_MAX_CANDIDATES + 1];
        assert_eq!(
            reconcile(
                &plan,
                &registry,
                inputs(&candidates, &profile(), &BackendPolicy::default(), ready())
            ),
            Err(ContextAdmissionError::Scheduling(
                ContextSchedulingError::TooManyCandidates
            ))
        );
        assert_eq!(
            reconcile(
                &plan,
                &registry,
                inputs(&[invalid], &profile(), &BackendPolicy::default(), ready())
            ),
            Err(ContextAdmissionError::Scheduling(
                ContextSchedulingError::InvalidCandidateCost
            ))
        );
    }
}
