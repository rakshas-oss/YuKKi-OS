//! Bounded local execution lifecycle evidence. No crawler or existing broker
//! path calls this ledger unless the caller explicitly opts in.
use crate::chaos_heuristic_adapter::CandidateBackend;
use crate::variable_context_reservation::{ActiveContextReservation, ReservedCandidate};
use std::collections::VecDeque;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

pub const CONTEXT_EXECUTION_MAX_RECORDS: usize = 4_096;
static NEXT_LEDGER_ID: AtomicU64 = AtomicU64::new(1);

/// Opaque, process-local record identity. Never sent to a broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionTicket {
    ledger: u64,
    slot: usize,
    sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedBackend {
    Missing,
    Known(CandidateBackend),
    Unrecognized,
}

impl ReportedBackend {
    pub(crate) fn from_report(value: Option<&str>) -> Self {
        match value {
            None => Self::Missing,
            Some("cpu") => Self::Known(CandidateBackend::Cpu),
            Some("gpu") => Self::Known(CandidateBackend::Gpu),
            Some("npu") => Self::Known(CandidateBackend::Npu),
            Some(_) => Self::Unrecognized,
        }
    }
}

/// Local observations only. Attempted does not prove a request was sent;
/// OutcomeUnknown does not prove remote cancellation, failure or completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStage {
    Admitted,
    Attempted,
    AbandonedBeforeAttempt,
    OutcomeUnknown,
    LocalCompletion,
    BrokerResponse {
        backend: ReportedBackend,
        worker_telemetry_present: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionRecord {
    pub ticket: ExecutionTicket,
    pub requested: ReservedCandidate,
    pub stage: ExecutionStage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExecutionLedgerError {
    #[error("invalid execution ledger capacity")]
    InvalidCapacity,
    #[error("execution ledger allocation failed")]
    AllocationFailed,
    #[error("execution ledger identities exhausted")]
    IdentityExhausted,
    #[error("execution ledger sequence exhausted")]
    SequenceExhausted,
    #[error("execution ledger full; drain terminal records before admitting more work")]
    Full,
    #[error("execution ledger lock poisoned")]
    Poisoned,
    #[error("foreign execution ticket")]
    ForeignTicket,
    #[error("execution ticket no longer exists")]
    UnknownTicket,
    #[error("invalid execution lifecycle transition")]
    InvalidTransition,
}

struct LedgerState {
    slots: Vec<Option<ExecutionRecord>>,
    free: Vec<usize>,
    terminal: VecDeque<usize>,
    next_sequence: u64,
}

impl LedgerState {
    fn record_mut(
        &mut self,
        ticket: ExecutionTicket,
    ) -> Result<&mut ExecutionRecord, ExecutionLedgerError> {
        self.slots
            .get_mut(ticket.slot)
            .and_then(Option::as_mut)
            .filter(|record| record.ticket == ticket)
            .ok_or(ExecutionLedgerError::UnknownTicket)
    }

    fn terminalize(
        &mut self,
        ticket: ExecutionTicket,
        expected: ExecutionStage,
        stage: ExecutionStage,
    ) -> Result<(), ExecutionLedgerError> {
        let record = self.record_mut(ticket)?;
        if record.stage != expected {
            return Err(ExecutionLedgerError::InvalidTransition);
        }
        record.stage = stage;
        self.terminal.push_back(ticket.slot);
        Ok(())
    }
}

/// Caller-owned ledger with fixed capacity, including active and retained
/// terminal records. Full capacity rejects tracking rather than overwriting
/// evidence or blocking for a reader. Drain terminal records to recycle slots.
/// No payload, task ID, context handle, lineage, or remote worker ID is stored.
pub struct ContextExecutionLedger {
    id: u64,
    state: Arc<Mutex<LedgerState>>,
}

impl ContextExecutionLedger {
    pub fn new(capacity: usize) -> Result<Self, ExecutionLedgerError> {
        if capacity == 0 || capacity > CONTEXT_EXECUTION_MAX_RECORDS {
            return Err(ExecutionLedgerError::InvalidCapacity);
        }
        let mut slots = Vec::new();
        let mut free = Vec::new();
        let mut terminal = VecDeque::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| ExecutionLedgerError::AllocationFailed)?;
        free.try_reserve_exact(capacity)
            .map_err(|_| ExecutionLedgerError::AllocationFailed)?;
        terminal
            .try_reserve_exact(capacity)
            .map_err(|_| ExecutionLedgerError::AllocationFailed)?;
        slots.resize(capacity, None);
        free.extend((0..capacity).rev());
        let id = NEXT_LEDGER_ID
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| ExecutionLedgerError::IdentityExhausted)?;
        Ok(Self {
            id,
            state: Arc::new(Mutex::new(LedgerState {
                slots,
                free,
                terminal,
                next_sequence: 1,
            })),
        })
    }

    /// Transfer ownership of an already-started local admission guard.
    /// Failure drops the supplied guard and releases local capacity.
    pub fn track(
        &self,
        active: ActiveContextReservation,
    ) -> Result<TrackedExecution, ExecutionLedgerError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| ExecutionLedgerError::Poisoned)?;
        let slot = *state.free.last().ok_or(ExecutionLedgerError::Full)?;
        let sequence = state.next_sequence;
        state.next_sequence = sequence
            .checked_add(1)
            .ok_or(ExecutionLedgerError::SequenceExhausted)?;
        let ticket = ExecutionTicket {
            ledger: self.id,
            slot,
            sequence,
        };
        let _ = state.free.pop();
        state.slots[slot] = Some(ExecutionRecord {
            ticket,
            requested: active.selection(),
            stage: ExecutionStage::Admitted,
        });
        Ok(TrackedExecution {
            ticket,
            state: Arc::clone(&self.state),
            active,
            attempted: false,
            finished: false,
        })
    }

    pub fn snapshot(
        &self,
        ticket: ExecutionTicket,
    ) -> Result<ExecutionRecord, ExecutionLedgerError> {
        if ticket.ledger != self.id {
            return Err(ExecutionLedgerError::ForeignTicket);
        }
        let state = self
            .state
            .lock()
            .map_err(|_| ExecutionLedgerError::Poisoned)?;
        state
            .slots
            .get(ticket.slot)
            .and_then(|record| *record)
            .filter(|record| record.ticket == ticket)
            .ok_or(ExecutionLedgerError::UnknownTicket)
    }

    /// Drain a bounded prefix in terminal transition order. Active entries
    /// are never reclaimed. Only the returned prefix of output is modified.
    pub fn drain_terminal(
        &self,
        output: &mut [Option<ExecutionRecord>],
    ) -> Result<usize, ExecutionLedgerError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| ExecutionLedgerError::Poisoned)?;
        let count = output.len().min(state.terminal.len());
        for destination in output.iter_mut().take(count) {
            let slot = state
                .terminal
                .pop_front()
                .ok_or(ExecutionLedgerError::InvalidTransition)?;
            *destination = state.slots[slot].take();
            state.free.push(slot);
        }
        Ok(count)
    }
}

/// Owns the local admission guard until the operation ends. Dropping after
/// entering an execution path records unknown outcome, not remote termination.
#[must_use]
pub struct TrackedExecution {
    ticket: ExecutionTicket,
    state: Arc<Mutex<LedgerState>>,
    active: ActiveContextReservation,
    attempted: bool,
    finished: bool,
}

impl TrackedExecution {
    pub fn ticket(&self) -> ExecutionTicket {
        self.ticket
    }

    pub fn selection(&self) -> ReservedCandidate {
        self.active.selection()
    }

    /// Call immediately before entering the actual local or broker path.
    /// The transition is a local intent observation and makes no I/O claim.
    pub fn mark_attempted(&mut self) -> Result<(), ExecutionLedgerError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| ExecutionLedgerError::Poisoned)?;
        let record = state.record_mut(self.ticket)?;
        if record.stage != ExecutionStage::Admitted {
            return Err(ExecutionLedgerError::InvalidTransition);
        }
        record.stage = ExecutionStage::Attempted;
        self.attempted = true;
        Ok(())
    }

    /// Caller-reported local operation completion; not backend attestation.
    pub fn finish_local(self) -> Result<(), ExecutionLedgerError> {
        self.finish(ExecutionStage::LocalCompletion)
    }

    pub(crate) fn finish_broker(
        self,
        backend: Option<&str>,
        worker_telemetry_present: bool,
    ) -> Result<(), ExecutionLedgerError> {
        self.finish(ExecutionStage::BrokerResponse {
            backend: ReportedBackend::from_report(backend),
            worker_telemetry_present,
        })
    }

    fn finish(mut self, stage: ExecutionStage) -> Result<(), ExecutionLedgerError> {
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| ExecutionLedgerError::Poisoned)?;
            state.terminalize(self.ticket, ExecutionStage::Attempted, stage)?;
        }
        self.finished = true;
        Ok(())
    }
}

impl Drop for TrackedExecution {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let (expected, terminal) = if self.attempted {
            (ExecutionStage::Attempted, ExecutionStage::OutcomeUnknown)
        } else {
            (
                ExecutionStage::Admitted,
                ExecutionStage::AbandonedBeforeAttempt,
            )
        };
        // Never panic in Drop. If the lock is poisoned, all ledger APIs fail
        // closed; the independent owned semaphore guard still releases.
        if let Ok(mut state) = self.state.lock() {
            let _ = state.terminalize(self.ticket, expected, terminal);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos_descriptor::AcceleratorPreference;
    use crate::chaos_heuristic_adapter::ChaosPlacementCandidate;
    use crate::exec_policy::{BackendPolicy, TaskProfile};
    use crate::numa::{NumaTopology, TopologySource};
    use crate::variable_context::{ContextMask, ContextMetadata, VariableContextRegistry};
    use crate::variable_context_admission::{BackendGate, BackendGates, ContextAdmission};
    use crate::variable_context_reservation::{ContextPermitLimits, ContextPermitPool};
    use crate::variable_context_scheduling::ContextSchedulingPlan;
    use crate::worker_policy::{WorkerClass, WorkerDirective};

    fn plan(registry: &VariableContextRegistry) -> ContextSchedulingPlan {
        let handle = registry
            .register(ContextMetadata {
                type_id: 1,
                lineage_id: None,
                mask: ContextMask::SENSITIVE,
                worker_class: WorkerClass::ExactCpu,
                accelerator: AcceleratorPreference::Cpu,
                preferred_numa_node: None,
            })
            .unwrap();
        ContextSchedulingPlan::prepare(
            registry,
            handle,
            &WorkerDirective::exact_cpu(),
            &NumaTopology {
                nodes: Vec::new(),
                source: TopologySource::PortableFallback,
                numa_enabled: false,
            },
        )
        .unwrap()
    }

    fn active(
        pool: &ContextPermitPool<'_>,
        plan: &ContextSchedulingPlan,
    ) -> ActiveContextReservation {
        let candidates = [ChaosPlacementCandidate {
            candidate_id: 1,
            eligible: true,
            baseline_cost: 0.1,
            numa_node: None,
            backend: CandidateBackend::Cpu,
            memory_bandwidth_capable: true,
            parallel_capable: true,
            latency_cost: 0.1,
            throughput_cost: 0.1,
        }];
        let profile = TaskProfile::default();
        let policy = BackendPolicy::cpu_only();
        let gates = BackendGates {
            cpu: BackendGate::Ready,
            gpu: BackendGate::Unavailable,
            npu: BackendGate::Unavailable,
        };
        let admission = ContextAdmission {
            candidates: &candidates,
            profile: &profile,
            policy: &policy,
            gates,
            chaos: None,
        };
        let observations = admission.observations();
        let fresh = ContextAdmission {
            candidates: observations.candidates,
            profile: observations.profile,
            policy: observations.policy,
            gates: observations.gates,
            chaos: None,
        };
        pool.try_reserve(plan, fresh)
            .unwrap()
            .begin(plan, observations)
            .unwrap()
    }

    fn pool(registry: &VariableContextRegistry) -> ContextPermitPool<'_> {
        ContextPermitPool::new(
            registry,
            ContextPermitLimits {
                cpu: 2,
                gpu: 0,
                npu: 0,
            },
        )
        .unwrap()
    }

    #[test]
    fn ledger_capacity_rejects_without_leaking_permits_and_recycles_safely() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let plan = plan(&registry);
        let pool = pool(&registry);
        let ledger = ContextExecutionLedger::new(1).unwrap();
        let mut tracked = ledger.track(active(&pool, &plan)).unwrap();
        let ticket = tracked.ticket();
        assert!(matches!(
            ledger.track(active(&pool, &plan)),
            Err(ExecutionLedgerError::Full)
        ));
        assert_eq!(pool.available(CandidateBackend::Cpu), 1);
        assert_eq!(ledger.drain_terminal(&mut [None; 1]), Ok(0));
        tracked.mark_attempted().unwrap();
        tracked.finish_local().unwrap();
        assert_eq!(pool.available(CandidateBackend::Cpu), 2);
        assert_eq!(
            ledger.snapshot(ticket).unwrap().stage,
            ExecutionStage::LocalCompletion
        );
        assert!(matches!(
            ledger.track(active(&pool, &plan)),
            Err(ExecutionLedgerError::Full)
        ));
        let mut output = [None; 1];
        assert_eq!(ledger.drain_terminal(&mut output), Ok(1));
        assert_eq!(output[0].unwrap().ticket, ticket);
        let replacement = ledger.track(active(&pool, &plan)).unwrap();
        assert_ne!(replacement.ticket(), ticket);
        assert_eq!(
            ledger.snapshot(ticket),
            Err(ExecutionLedgerError::UnknownTicket)
        );
        let other = ContextExecutionLedger::new(1).unwrap();
        assert_eq!(
            other.snapshot(replacement.ticket()),
            Err(ExecutionLedgerError::ForeignTicket)
        );
    }

    #[test]
    fn transition_order_and_evidence_are_conservative() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let plan = plan(&registry);
        let pool = pool(&registry);
        let ledger = ContextExecutionLedger::new(4).unwrap();
        let abandoned = ledger.track(active(&pool, &plan)).unwrap();
        let abandoned_ticket = abandoned.ticket();
        assert_eq!(
            abandoned.finish_local(),
            Err(ExecutionLedgerError::InvalidTransition)
        );
        assert_eq!(
            ledger.snapshot(abandoned_ticket).unwrap().stage,
            ExecutionStage::AbandonedBeforeAttempt
        );
        let mut unknown = ledger.track(active(&pool, &plan)).unwrap();
        let unknown_ticket = unknown.ticket();
        unknown.mark_attempted().unwrap();
        assert_eq!(
            unknown.mark_attempted(),
            Err(ExecutionLedgerError::InvalidTransition)
        );
        drop(unknown);
        assert_eq!(
            ledger.snapshot(unknown_ticket).unwrap().stage,
            ExecutionStage::OutcomeUnknown
        );
        let mut response = ledger.track(active(&pool, &plan)).unwrap();
        let response_ticket = response.ticket();
        response.mark_attempted().unwrap();
        response.finish_broker(Some("gpu"), true).unwrap();
        assert_eq!(
            ledger.snapshot(response_ticket).unwrap().stage,
            ExecutionStage::BrokerResponse {
                backend: ReportedBackend::Known(CandidateBackend::Gpu),
                worker_telemetry_present: true,
            }
        );
        assert_eq!(
            ledger.snapshot(response_ticket).unwrap().requested.backend,
            CandidateBackend::Cpu
        );
        assert_eq!(ReportedBackend::from_report(None), ReportedBackend::Missing);
        assert_eq!(
            ReportedBackend::from_report(Some("unknown")),
            ReportedBackend::Unrecognized
        );
        let mut output = [None; 4];
        assert_eq!(ledger.drain_terminal(&mut output), Ok(3));
        assert_eq!(output[0].unwrap().ticket, abandoned_ticket);
        assert_eq!(output[1].unwrap().ticket, unknown_ticket);
        assert_eq!(output[2].unwrap().ticket, response_ticket);
    }

    #[test]
    fn hard_bounds_and_sequence_exhaustion_fail_closed() {
        for capacity in [0, CONTEXT_EXECUTION_MAX_RECORDS + 1, usize::MAX] {
            assert!(matches!(
                ContextExecutionLedger::new(capacity),
                Err(ExecutionLedgerError::InvalidCapacity)
            ));
        }
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let plan = plan(&registry);
        let pool = pool(&registry);
        let ledger = ContextExecutionLedger::new(1).unwrap();
        ledger.state.lock().unwrap().next_sequence = u64::MAX;
        assert!(matches!(
            ledger.track(active(&pool, &plan)),
            Err(ExecutionLedgerError::SequenceExhausted)
        ));
        assert_eq!(pool.available(CandidateBackend::Cpu), 2);
    }

    #[tokio::test]
    async fn cancellation_records_unknown_and_releases_local_capacity() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let plan = plan(&registry);
        let pool = pool(&registry);
        let ledger = ContextExecutionLedger::new(1).unwrap();
        let mut tracked = ledger.track(active(&pool, &plan)).unwrap();
        let ticket = tracked.ticket();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            tracked.mark_attempted().unwrap();
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        assert_eq!(
            ledger.snapshot(ticket).unwrap().stage,
            ExecutionStage::Attempted
        );
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            ledger.snapshot(ticket).unwrap().stage,
            ExecutionStage::OutcomeUnknown
        );
        assert_eq!(pool.available(CandidateBackend::Cpu), 2);
    }
}
