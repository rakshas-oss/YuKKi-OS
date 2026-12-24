//! Explicit bounded local admission reservations for VCF plans.
//! Owned semaphore permits bound caller-managed admission, not remote capacity.
//! No existing scheduler or crawler calls this module.
use crate::chaos_heuristic_adapter::CandidateBackend;
use crate::variable_context::{ResolvedContext, VariableContextRegistry};
use crate::variable_context_admission::{
    check_gate, AdmissionGate, AdmissionObservations, ContextAdmission, ContextAdmissionDecision,
    ContextAdmissionError,
};
use crate::variable_context_scheduling::{ContextSchedulingError, ContextSchedulingPlan};
use crate::worker_policy::WorkerDirective;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const CONTEXT_MAX_ADMISSION_PERMITS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextPermitLimits {
    pub cpu: usize,
    pub gpu: usize,
    pub npu: usize,
}

impl ContextPermitLimits {
    fn total(self) -> Option<usize> {
        self.cpu.checked_add(self.gpu)?.checked_add(self.npu)
    }

    fn for_backend(self, backend: CandidateBackend) -> usize {
        match backend {
            CandidateBackend::Cpu => self.cpu,
            CandidateBackend::Gpu => self.gpu,
            CandidateBackend::Npu => self.npu,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservedCandidate {
    pub backend: CandidateBackend,
    pub candidate_index: usize,
    pub candidate_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ContextReservationError {
    #[error("invalid context admission permit limits")]
    InvalidLimits,
    #[error("context admission: {0}")]
    Admission(#[from] ContextAdmissionError),
    #[error("context scheduling: {0}")]
    Scheduling(#[from] ContextSchedulingError),
    #[error("reservation context or authoritative directive changed")]
    PlanChanged,
    #[error("reservation candidate or backend no longer wins admission")]
    SelectionChanged,
    #[error("reservation no longer admissible: {0:?}")]
    AdmissionChanged(ContextAdmissionDecision),
    #[error("admission denied: {0:?}")]
    Denied(ContextAdmissionDecision),
    #[error("local admission permits exhausted for {backend:?}")]
    PoolExhausted { backend: CandidateBackend },
}

/// Caller-owned bounded local pool tied to a single trusted registry. Create
/// one pool for the resource domain being bounded, not one per request.
/// No waiter queues, timers, background tasks, or automatic retries.
pub struct ContextPermitPool<'a> {
    registry: &'a VariableContextRegistry,
    limits: ContextPermitLimits,
    cpu: Arc<Semaphore>,
    gpu: Arc<Semaphore>,
    npu: Arc<Semaphore>,
}

impl<'a> ContextPermitPool<'a> {
    pub fn new(
        registry: &'a VariableContextRegistry,
        limits: ContextPermitLimits,
    ) -> Result<Self, ContextReservationError> {
        if !matches!(limits.total(), Some(1..=CONTEXT_MAX_ADMISSION_PERMITS)) {
            return Err(ContextReservationError::InvalidLimits);
        }
        Ok(Self {
            registry,
            limits,
            cpu: Arc::new(Semaphore::new(limits.cpu)),
            gpu: Arc::new(Semaphore::new(limits.gpu)),
            npu: Arc::new(Semaphore::new(limits.npu)),
        })
    }

    fn semaphore(&self, backend: CandidateBackend) -> &Arc<Semaphore> {
        match backend {
            CandidateBackend::Cpu => &self.cpu,
            CandidateBackend::Gpu => &self.gpu,
            CandidateBackend::Npu => &self.npu,
        }
    }

    /// Instantaneous local observation, not a reservation.
    pub fn available(&self, backend: CandidateBackend) -> usize {
        self.semaphore(backend).available_permits()
    }

    /// Instantaneous held count for this backend, including reserved work.
    pub fn in_use(&self, backend: CandidateBackend) -> usize {
        self.limits.for_backend(backend) - self.available(backend)
    }

    /// Check existing policy, gates and candidate ties before acquisition.
    /// Acquire nonblocking and validate context again before drawing Chaos.
    /// Failure/exhaustion never advances Chaos state or queues a request.
    pub fn try_reserve(
        &self,
        plan: &ContextSchedulingPlan,
        admission: ContextAdmission<'_>,
    ) -> Result<ContextReservation<'a>, ContextReservationError> {
        let backend = match check_gate(plan, self.registry, admission.observations())? {
            AdmissionGate::Ready(backend) => backend,
            AdmissionGate::Denied(decision) => {
                return Err(ContextReservationError::Denied(decision));
            }
        };
        let ties = plan.ties_for_backend(admission.candidates, admission.policy, backend)?;
        if ties.indices().is_empty() {
            return Err(ContextReservationError::Denied(
                ContextAdmissionDecision::NoEligibleCandidate { backend },
            ));
        }
        let Ok(permit) = Arc::clone(self.semaphore(backend)).try_acquire_owned() else {
            return Err(ContextReservationError::PoolExhausted { backend });
        };
        // A concurrent registry mutation during acquisition must not leave a
        // stale claim or consume the caller's Chaos signal.
        plan.check_current(self.registry)?;
        let Some(candidate_index) = ties.select(admission.chaos) else {
            return Err(ContextReservationError::Denied(
                ContextAdmissionDecision::NoEligibleCandidate { backend },
            ));
        };
        let selected = ReservedCandidate {
            backend,
            candidate_index,
            candidate_id: admission.candidates[candidate_index].candidate_id,
        };
        Ok(ContextReservation {
            registry: self.registry,
            selected,
            resolved: *plan.resolved(),
            directive: plan.directive().clone(),
            permit,
        })
    }
}

/// Reserved local capacity, before start. Non-cloneable; drop or cancellation
/// releases exactly one permit. It is not a payload, backend or dispatch lease.
#[must_use]
pub struct ContextReservation<'a> {
    registry: &'a VariableContextRegistry,
    selected: ReservedCandidate,
    resolved: ResolvedContext,
    directive: WorkerDirective,
    permit: OwnedSemaphorePermit,
}

impl<'a> ContextReservation<'a> {
    pub fn selection(&self) -> ReservedCandidate {
        self.selected
    }

    /// Consume the reservation to start work. Re-evaluate with fresh caller
    /// observations and a current plan. Preserve the original winning index
    /// and candidate identity; if it is no longer an eligible minimum tie,
    /// release and require a new reservation. No additional Chaos draw.
    pub fn begin(
        self,
        plan: &ContextSchedulingPlan,
        current: AdmissionObservations<'_>,
    ) -> Result<ActiveContextReservation, ContextReservationError> {
        if self.resolved.path() != plan.resolved().path() || &self.directive != plan.directive() {
            return Err(ContextReservationError::PlanChanged);
        }
        let backend = match check_gate(plan, self.registry, current)? {
            AdmissionGate::Ready(backend) => backend,
            AdmissionGate::Denied(decision) => {
                return Err(ContextReservationError::AdmissionChanged(decision));
            }
        };
        if backend != self.selected.backend {
            return Err(ContextReservationError::SelectionChanged);
        }
        let ties = plan.ties_for_backend(current.candidates, current.policy, backend)?;
        let selected = self.selected;
        if !ties.indices().contains(&selected.candidate_index)
            || current.candidates[selected.candidate_index].candidate_id != selected.candidate_id
        {
            return Err(ContextReservationError::SelectionChanged);
        }
        Ok(ActiveContextReservation {
            selected,
            _permit: self.permit,
        })
    }
}

/// Local in-flight admission guard. Hold until local work completes or stops.
/// Dropping the guard does not cancel or attest completion of remote work.
/// Remote broker or sandbox admission remains independently authoritative.
#[must_use]
pub struct ActiveContextReservation {
    selected: ReservedCandidate,
    _permit: OwnedSemaphorePermit,
}

impl ActiveContextReservation {
    pub fn selection(&self) -> ReservedCandidate {
        self.selected
    }

    /// Explicit local completion; dropping has the same permit-release effect.
    pub fn finish(self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos_descriptor::AcceleratorPreference;
    use crate::chaos_heuristic_adapter::ChaosPlacementCandidate;
    use crate::chaos_scheduler::ChaosSchedulerContext;
    use crate::exec_policy::{BackendPolicy, TaskProfile};
    use crate::numa::{NumaTopology, TopologySource};
    use crate::variable_context::{ContextMask, ContextMetadata, ContextOverrides};
    use crate::variable_context_admission::{BackendGate, BackendGates};
    use crate::worker_policy::WorkerClass;

    fn metadata() -> ContextMetadata {
        ContextMetadata {
            type_id: 1,
            lineage_id: None,
            mask: ContextMask::SENSITIVE,
            worker_class: WorkerClass::Inference,
            accelerator: AcceleratorPreference::Npu,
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

    fn limits() -> ContextPermitLimits {
        ContextPermitLimits {
            cpu: 1,
            gpu: 1,
            npu: 1,
        }
    }

    fn gates() -> BackendGates {
        BackendGates {
            cpu: BackendGate::Ready,
            gpu: BackendGate::Ready,
            npu: BackendGate::Ready,
        }
    }

    fn candidate(id: u64, backend: CandidateBackend) -> ChaosPlacementCandidate {
        ChaosPlacementCandidate {
            candidate_id: id,
            eligible: true,
            baseline_cost: 0.2,
            numa_node: None,
            backend,
            memory_bandwidth_capable: true,
            parallel_capable: true,
            latency_cost: 0.5,
            throughput_cost: 0.5,
        }
    }

    fn inputs<'a>(
        candidates: &'a [ChaosPlacementCandidate],
        profile: &'a TaskProfile,
        policy: &'a BackendPolicy,
    ) -> ContextAdmission<'a> {
        ContextAdmission {
            candidates,
            profile,
            policy,
            gates: gates(),
            chaos: None,
        }
    }

    fn npu_profile() -> TaskProfile {
        TaskProfile {
            is_inference: true,
            ..TaskProfile::default()
        }
    }

    fn reserve<'a>(
        pool: &ContextPermitPool<'a>,
        plan: &ContextSchedulingPlan,
        admission: ContextAdmission<'_>,
    ) -> ContextReservation<'a> {
        pool.try_reserve(plan, admission).unwrap()
    }

    #[test]
    fn hard_limits_and_overflow_rejected() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        for capacity in [0, CONTEXT_MAX_ADMISSION_PERMITS + 1, usize::MAX] {
            assert!(matches!(
                ContextPermitPool::new(
                    &registry,
                    ContextPermitLimits {
                        cpu: capacity,
                        gpu: 0,
                        npu: 0,
                    }
                ),
                Err(ContextReservationError::InvalidLimits)
            ));
        }
        assert!(matches!(
            ContextPermitPool::new(
                &registry,
                ContextPermitLimits {
                    cpu: usize::MAX,
                    gpu: 1,
                    npu: 1,
                }
            ),
            Err(ContextReservationError::InvalidLimits)
        ));
    }

    #[test]
    fn exhaustion_is_backend_local_and_drop_releases() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let pool = ContextPermitPool::new(&registry, limits()).unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Npu),
            candidate(2, CandidateBackend::Cpu),
            candidate(3, CandidateBackend::Gpu),
        ];
        let policy = BackendPolicy::default();
        let task = npu_profile();
        let reservation = reserve(&pool, &plan, inputs(&candidates, &task, &policy));
        assert_eq!(pool.in_use(CandidateBackend::Npu), 1);
        assert!(matches!(
            pool.try_reserve(&plan, inputs(&candidates, &task, &policy)),
            Err(ContextReservationError::PoolExhausted {
                backend: CandidateBackend::Npu
            })
        ));
        let cpu = reserve(
            &pool,
            &plan,
            inputs(&candidates, &TaskProfile::default(), &policy),
        );
        let parallel = TaskProfile {
            is_data_parallel: true,
            estimated_bytes: 1 << 20,
            ..TaskProfile::default()
        };
        let gpu = reserve(&pool, &plan, inputs(&candidates, &parallel, &policy));
        assert_eq!(gpu.selection().backend, CandidateBackend::Gpu);
        assert_eq!(pool.in_use(CandidateBackend::Gpu), 1);
        assert_eq!(cpu.selection().backend, CandidateBackend::Cpu);
        assert_eq!(pool.in_use(CandidateBackend::Cpu), 1);
        drop(reservation);
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
        assert_eq!(pool.available(CandidateBackend::Cpu), 0);
        drop(cpu);
        assert_eq!(pool.available(CandidateBackend::Cpu), 1);
        drop(gpu);
        assert_eq!(pool.available(CandidateBackend::Gpu), 1);
    }

    #[test]
    fn start_rechecks_policy_pressure_and_winning_candidate() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let pool = ContextPermitPool::new(&registry, limits()).unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Npu),
            candidate(2, CandidateBackend::Npu),
        ];
        let policy = BackendPolicy::default();
        let task = npu_profile();
        let reservation = reserve(&pool, &plan, inputs(&candidates, &task, &policy));
        let mut denied = candidates;
        denied[0].eligible = false;
        assert!(matches!(
            reservation.begin(&plan, inputs(&denied, &task, &policy).observations()),
            Err(ContextReservationError::SelectionChanged)
        ));
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
        let reservation = reserve(&pool, &plan, inputs(&candidates, &task, &policy));
        let mut blocked = inputs(&candidates, &task, &policy);
        blocked.gates.npu = BackendGate::HardBackpressure {
            retry_after_ms: std::num::NonZeroU32::new(10).unwrap(),
        };
        assert!(matches!(
            reservation.begin(&plan, blocked.observations()),
            Err(ContextReservationError::AdmissionChanged(
                ContextAdmissionDecision::Deferred { .. }
            ))
        ));
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
        let reservation = reserve(&pool, &plan, inputs(&candidates, &task, &policy));
        let cpu_only = BackendPolicy::cpu_only();
        assert!(matches!(
            reservation.begin(&plan, inputs(&candidates, &task, &cpu_only).observations()),
            Err(ContextReservationError::SelectionChanged)
        ));
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
    }

    #[test]
    fn stale_or_foreign_context_cannot_start_or_claim_capacity() {
        let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
        let root = registry.register(metadata()).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            child,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let pool = ContextPermitPool::new(&registry, limits()).unwrap();
        let candidates = [candidate(1, CandidateBackend::Npu)];
        let policy = BackendPolicy::default();
        let task = npu_profile();
        let reservation = reserve(&pool, &plan, inputs(&candidates, &task, &policy));
        registry.update(root, metadata()).unwrap();
        assert!(reservation
            .begin(&plan, inputs(&candidates, &task, &policy).observations())
            .is_err());
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
        assert!(pool
            .try_reserve(&plan, inputs(&candidates, &task, &policy))
            .is_err());
        let foreign = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = foreign.register(metadata()).unwrap();
        let other = ContextSchedulingPlan::prepare(
            &foreign,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        assert!(pool
            .try_reserve(&other, inputs(&candidates, &task, &policy))
            .is_err());
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
    }

    #[test]
    fn exhaustion_does_not_consume_chaos_and_start_never_draws_again() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let pool = ContextPermitPool::new(&registry, limits()).unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Npu),
            candidate(2, CandidateBackend::Npu),
        ];
        let policy = BackendPolicy::default();
        let task = npu_profile();
        let mut actual = ChaosSchedulerContext::new(91);
        let mut expected = ChaosSchedulerContext::new(91);
        let mut admission = inputs(&candidates, &task, &policy);
        admission.chaos = Some(&mut actual);
        let reserved = reserve(&pool, &plan, admission);
        assert_eq!(
            reserved.selection().candidate_index,
            expected.next_tie_index(2)
        );
        let checkpoint = actual.checkpoint();
        let mut admission = inputs(&candidates, &task, &policy);
        admission.chaos = Some(&mut actual);
        assert!(matches!(
            pool.try_reserve(&plan, admission),
            Err(ContextReservationError::PoolExhausted { .. })
        ));
        assert_eq!(actual.checkpoint(), checkpoint);
        let active = reserved
            .begin(&plan, inputs(&candidates, &task, &policy).observations())
            .unwrap();
        assert_eq!(pool.available(CandidateBackend::Npu), 0);
        assert_eq!(actual.checkpoint(), expected.checkpoint());
        active.finish();
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
    }

    #[test]
    fn pressure_and_candidate_denial_do_not_claim_or_draw() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let pool = ContextPermitPool::new(&registry, limits()).unwrap();
        let candidates = [
            candidate(1, CandidateBackend::Npu),
            candidate(2, CandidateBackend::Npu),
        ];
        let policy = BackendPolicy::default();
        let task = npu_profile();
        let mut chaos = ChaosSchedulerContext::new(91);
        let checkpoint = chaos.checkpoint();
        let mut admission = inputs(&candidates, &task, &policy);
        admission.chaos = Some(&mut chaos);
        admission.gates.npu = BackendGate::SoftBackpressure {
            retry_after_ms: std::num::NonZeroU32::new(10).unwrap(),
        };
        assert!(matches!(
            pool.try_reserve(&plan, admission),
            Err(ContextReservationError::Denied(
                ContextAdmissionDecision::Deferred { .. }
            ))
        ));
        let mut denied = candidates;
        for candidate in &mut denied {
            candidate.eligible = false;
        }
        let mut admission = inputs(&denied, &task, &policy);
        admission.chaos = Some(&mut chaos);
        assert!(matches!(
            pool.try_reserve(&plan, admission),
            Err(ContextReservationError::Denied(
                ContextAdmissionDecision::NoEligibleCandidate { .. }
            ))
        ));
        assert_eq!(chaos.checkpoint(), checkpoint);
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
    }

    #[test]
    fn concurrent_claims_never_exceed_capacity() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let pool = ContextPermitPool::new(&registry, limits()).unwrap();
        let candidates = [candidate(1, CandidateBackend::Npu)];
        let policy = BackendPolicy::default();
        let task = npu_profile();
        let barrier = std::sync::Barrier::new(8);
        let observed = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    let outcome = pool.try_reserve(&plan, inputs(&candidates, &task, &policy));
                    if outcome.is_ok() {
                        observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    // Hold the winner until every concurrent attempt has run.
                    barrier.wait();
                    assert!(matches!(
                        &outcome,
                        Ok(_) | Err(ContextReservationError::PoolExhausted { .. })
                    ));
                    drop(outcome);
                });
            }
        });
        assert_eq!(observed.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
    }

    #[tokio::test]
    async fn aborting_a_local_task_releases_the_active_permit() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextSchedulingPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            &topology(),
        )
        .unwrap();
        let pool = ContextPermitPool::new(&registry, limits()).unwrap();
        let candidates = [candidate(1, CandidateBackend::Npu)];
        let policy = BackendPolicy::default();
        let task = npu_profile();
        let active = reserve(&pool, &plan, inputs(&candidates, &task, &policy))
            .begin(&plan, inputs(&candidates, &task, &policy).observations())
            .unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let _active = active;
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        assert_eq!(pool.available(CandidateBackend::Npu), 0);
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
    }
}
