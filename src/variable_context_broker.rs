//! Explicit VCF-to-BRK2 dispatch adapter. Local context identities and
//! dependency stamps never leave the registry. The broker receives only
//! existing advisory worker/device fields and the caller's original payload.

use crate::chaos_heuristic_adapter::{CandidateBackend, ChaosPlacementCandidate};
use crate::chaos_scheduler::ChaosSchedulerContext;
use crate::exec_policy::BackendPolicy;
use crate::gpu_adapter::{
    BrokerTaskExecution, GpuAdapterError, LifecycleClient, LifecycleWireMode, WasmTaskExecution,
    WasmTaskRequest,
};
use crate::numa::{NumaTopology, TopologySource};
use crate::variable_context::{
    ContextChange, ContextHandle, ResolvedContext, VariableContextRegistry,
};
use crate::variable_context_admission::{
    self, AdmissionObservations, ContextAdmission, ContextAdmissionDecision, ContextAdmissionError,
};
use crate::variable_context_execution::{
    ContextExecutionLedger, ExecutionLedgerError, ExecutionTicket,
};
use crate::variable_context_reservation::{
    ActiveContextReservation, ContextPermitPool, ContextReservation, ContextReservationError,
};
use crate::variable_context_scheduling::{ContextSchedulingError, ContextSchedulingPlan};
use crate::worker_policy::{WorkerClass, WorkerDirective};
use std::net::SocketAddr;

#[derive(Debug, thiserror::Error)]
pub enum ContextBrokerError {
    #[error("context scheduling: {0}")]
    Scheduling(#[from] ContextSchedulingError),
    #[error("broker execution: {0}")]
    Broker(#[from] GpuAdapterError),
    #[error("no eligible context-aware broker candidate")]
    NoCandidate,
    #[error("CPU-only workloads must remain on the caller's authoritative CPU path")]
    LocalCpuRequired,
    #[error("context broker dispatch requires explicit BRK2 and a numeric loopback endpoint")]
    UntrustedBoundary,
    #[error("context WSM1 dispatch requires max_retries = 0; prepare again before retrying")]
    RetryRequiresRefresh,
    #[error("NPU inference is a distinct BRK2 task kind, not a WSM1 accelerator")]
    UnsupportedWsmBackend,
    #[error("invalid inference task identity or timeout")]
    InvalidInferenceRequest,
    #[error("inference request exceeds the configured broker payload/frame bound")]
    PayloadTooLarge,
}

/// Local admission observations; the caller is responsible for authoritative
/// eligibility, live availability, privilege, admission and fallback safety.
pub struct BrokerAdmission<'a> {
    pub candidates: &'a [ChaosPlacementCandidate],
    pub policy: &'a BackendPolicy,
    pub chaos: Option<&'a mut ChaosSchedulerContext>,
}

/// Caller-supplied BRK2 inference inputs, unchanged by context projection.
pub struct ContextInferenceRequest<'a> {
    pub task_id: &'a str,
    pub payload: &'a [u8],
    pub priority: u8,
    pub timeout_ms: u32,
}

/// Local audit information only. The candidate ID is not a broker worker
/// selector and does not travel on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextBrokerHints {
    pub directive: WorkerDirective,
    pub candidate_id: u64,
    pub requested_backend: CandidateBackend,
}

impl ContextBrokerHints {
    pub fn device_preference(&self) -> &'static str {
        match self.requested_backend {
            CandidateBackend::Cpu => "cpu",
            CandidateBackend::Gpu => "gpu",
            CandidateBackend::Npu => "npu",
        }
    }
}

/// Returned broker evidence stays distinct from requested placement. An
/// absent backend/worker telemetry is unknown, not proof of placement.
#[derive(Debug)]
pub struct ContextBrokerExecution<T> {
    pub requested: ContextBrokerHints,
    pub execution: T,
}

/// A response and independent local ledger recording result. Even if
/// recording fails, an actual broker response is not discarded.
#[derive(Debug)]
pub struct ContextTrackedBrokerExecution<T> {
    pub ticket: ExecutionTicket,
    pub execution: ContextBrokerExecution<T>,
    pub recorded: Result<(), ExecutionLedgerError>,
}

#[derive(Debug, thiserror::Error)]
pub enum ContextTrackedBrokerError {
    #[error("broker validation: {0}")]
    Broker(#[from] ContextBrokerError),
    #[error("local reservation: {0}")]
    Reservation(#[from] ContextReservationError),
    #[error("local execution ledger: {0}")]
    Ledger(#[from] ExecutionLedgerError),
    #[error("broker attempt {ticket:?}: {error}")]
    AttemptFailed {
        ticket: ExecutionTicket,
        #[source]
        error: ContextBrokerError,
    },
}

/// Admission-time context prepared for an explicitly opted-in broker task.
#[derive(Debug, Clone)]
pub struct ContextBrokerPlan {
    plan: ContextSchedulingPlan,
}

impl ContextBrokerPlan {
    /// Pass a topology only when the caller has established that the variable
    /// and broker share the same NUMA numbering domain. In a distinct or
    /// unknown domain, pass None: inherited locality is not exported. A
    /// baseline directive already authored for the broker is preserved.
    pub fn prepare(
        registry: &VariableContextRegistry,
        handle: ContextHandle,
        baseline: &WorkerDirective,
        shared_topology: Option<&NumaTopology>,
    ) -> Result<Self, ContextBrokerError> {
        let unknown = NumaTopology {
            nodes: Vec::new(),
            source: TopologySource::PortableFallback,
            numa_enabled: false,
        };
        let plan = ContextSchedulingPlan::prepare(
            registry,
            handle,
            baseline,
            shared_topology.unwrap_or(&unknown),
        )?;
        Ok(Self { plan })
    }

    /// Reuse the current local dependency snapshot, never an old broker hint.
    pub(crate) fn from_resolved(
        resolved: ResolvedContext,
        baseline: &WorkerDirective,
        shared_topology: Option<&NumaTopology>,
    ) -> Result<Self, ContextSchedulingError> {
        let unknown = NumaTopology {
            nodes: Vec::new(),
            source: TopologySource::PortableFallback,
            numa_enabled: false,
        };
        let plan = ContextSchedulingPlan::from_resolved(
            resolved,
            baseline,
            shared_topology.unwrap_or(&unknown),
        )?;
        Ok(Self { plan })
    }

    /// Local dependency evidence for the optional consumer-side index.
    pub fn resolved(&self) -> &ResolvedContext {
        self.plan.resolved()
    }

    /// Selective early invalidation from the optional registry journal.
    /// Dispatch still performs its authoritative live dependency check.
    pub fn invalidated_by(&self, change: ContextChange) -> bool {
        change.invalidates(self.plan.resolved())
    }

    /// Reconcile a prepared or rehydrated broker plan with current admission
    /// inputs. A ready CPU decision stays local; a ready accelerator decision
    /// remains advisory, with existing broker admission and trust checks
    /// still required. No I/O or automatic retry is performed.
    pub fn reconcile_admission(
        &self,
        registry: &VariableContextRegistry,
        admission: ContextAdmission<'_>,
    ) -> Result<ContextAdmissionDecision, ContextAdmissionError> {
        variable_context_admission::reconcile(&self.plan, registry, admission)
    }

    /// Reserve one local admission permit for a broker plan. This is not
    /// a remote worker slot or an authorization to transmit the payload.
    pub fn reserve_admission<'a>(
        &self,
        pool: &ContextPermitPool<'a>,
        admission: ContextAdmission<'_>,
    ) -> Result<ContextReservation<'a>, ContextReservationError> {
        pool.try_reserve(&self.plan, admission)
    }

    /// Start the local admission guard using fresh observations. The caller
    /// retains the guard for the local operation and uses the existing broker
    /// trust, payload, generation and admission checks before any I/O.
    pub fn begin_admission(
        &self,
        reservation: ContextReservation<'_>,
        current: AdmissionObservations<'_>,
    ) -> Result<ActiveContextReservation, ContextReservationError> {
        reservation.begin(&self.plan, current)
    }

    /// Revalidate context and select only among current caller-eligible
    /// candidates. Device preferences are not hard backend restrictions.
    /// CPU-only/exact work stays on the authoritative local CPU route.
    pub fn project(
        &self,
        registry: &VariableContextRegistry,
        admission: BrokerAdmission<'_>,
    ) -> Result<ContextBrokerHints, ContextBrokerError> {
        if !admission.policy.accelerators_allowed
            || self.plan.directive().worker_class == WorkerClass::ExactCpu
        {
            return Err(ContextBrokerError::LocalCpuRequired);
        }
        self.plan.check_current(registry)?;
        let ties = self.plan.ties(admission.candidates, admission.policy)?;
        let index = ties
            .select(admission.chaos)
            .ok_or(ContextBrokerError::NoCandidate)?;
        let candidate = &admission.candidates[index];
        Ok(ContextBrokerHints {
            directive: self.plan.directive().clone(),
            candidate_id: candidate.candidate_id,
            requested_backend: candidate.backend,
        })
    }

    /// Submit via the existing BRK2 inference path. No automatic retry or
    /// fallback is introduced. Context is checked before the async call, not
    /// held across I/O; broker admission remains authoritative.
    pub async fn submit_inference(
        &self,
        client: &LifecycleClient,
        registry: &VariableContextRegistry,
        admission: BrokerAdmission<'_>,
        request: ContextInferenceRequest<'_>,
    ) -> Result<ContextBrokerExecution<BrokerTaskExecution>, ContextBrokerError> {
        validate_boundary(client)?;
        validate_inference_request(client, &request)?;
        let requested = self.project(registry, admission)?;
        let execution = client
            .submit_inference_task_with_directive(
                request.task_id,
                request.payload,
                request.priority,
                request.timeout_ms,
                requested.device_preference(),
                &requested.directive,
            )
            .await?;
        Ok(ContextBrokerExecution {
            requested,
            execution,
        })
    }

    /// Consume a Phase 9 reservation and journal a single explicit BRK2
    /// inference attempt. Existing transport/payload and generation checks
    /// still run. The active guard is held across I/O; cancellation records
    /// outcome unknown and releases local admission only.
    pub async fn submit_reserved_inference(
        &self,
        client: &LifecycleClient,
        registry: &VariableContextRegistry,
        ledger: &ContextExecutionLedger,
        reservation: ContextReservation<'_>,
        current: AdmissionObservations<'_>,
        request: ContextInferenceRequest<'_>,
    ) -> Result<ContextTrackedBrokerExecution<BrokerTaskExecution>, ContextTrackedBrokerError> {
        validate_boundary(client)?;
        validate_inference_request(client, &request)?;
        if reservation.selection().backend == CandidateBackend::Cpu {
            return Err(ContextBrokerError::LocalCpuRequired.into());
        }
        self.plan
            .check_current(registry)
            .map_err(ContextBrokerError::from)?;
        let active = self.begin_admission(reservation, current)?;
        let mut tracked = ledger.track(active)?;
        let ticket = tracked.ticket();
        let selected =
            std::slice::from_ref(&current.candidates[tracked.selection().candidate_index]);
        tracked.mark_attempted()?;
        let result = self
            .submit_inference(
                client,
                registry,
                BrokerAdmission {
                    candidates: selected,
                    policy: current.policy,
                    chaos: None,
                },
                request,
            )
            .await;
        match result {
            Ok(execution) => {
                let recorded = tracked.finish_broker(
                    execution.execution.backend.as_deref(),
                    execution.execution.worker_telemetry.is_some(),
                );
                Ok(ContextTrackedBrokerExecution {
                    ticket,
                    execution,
                    recorded,
                })
            }
            Err(error) => {
                drop(tracked);
                Err(ContextTrackedBrokerError::AttemptFailed { ticket, error })
            }
        }
    }

    /// Use the existing WSM1-over-BRK2 path for compatible CPU/GPU modules.
    /// The caller must ensure module/guest authorization and compatibility.
    /// NPU inference requires the distinct inference route above.
    pub async fn submit_wsm1(
        &self,
        client: &LifecycleClient,
        registry: &VariableContextRegistry,
        admission: BrokerAdmission<'_>,
        task: &WasmTaskRequest,
    ) -> Result<ContextBrokerExecution<WasmTaskExecution>, ContextBrokerError> {
        validate_boundary(client)?;
        if client.broker_client().config().max_retries != 0 {
            return Err(ContextBrokerError::RetryRequiresRefresh);
        }
        let requested = self.project(registry, admission)?;
        if requested.requested_backend == CandidateBackend::Npu {
            return Err(ContextBrokerError::UnsupportedWsmBackend);
        }
        let execution = client
            .submit_wsm1_task_with_device_preference(
                task,
                &requested.directive,
                requested.device_preference(),
            )
            .await?;
        Ok(ContextBrokerExecution {
            requested,
            execution,
        })
    }
    /// Reserved WSM1-over-BRK2 path. CPU remains local, NPU inference is
    /// separate, and the existing no-automatic-retry rule remains mandatory.
    pub async fn submit_reserved_wsm1(
        &self,
        client: &LifecycleClient,
        registry: &VariableContextRegistry,
        ledger: &ContextExecutionLedger,
        reservation: ContextReservation<'_>,
        current: AdmissionObservations<'_>,
        task: &WasmTaskRequest,
    ) -> Result<ContextTrackedBrokerExecution<WasmTaskExecution>, ContextTrackedBrokerError> {
        validate_boundary(client)?;
        if client.broker_client().config().max_retries != 0 {
            return Err(ContextBrokerError::RetryRequiresRefresh.into());
        }
        match reservation.selection().backend {
            CandidateBackend::Cpu => return Err(ContextBrokerError::LocalCpuRequired.into()),
            CandidateBackend::Npu => return Err(ContextBrokerError::UnsupportedWsmBackend.into()),
            CandidateBackend::Gpu => {}
        }
        self.plan
            .check_current(registry)
            .map_err(ContextBrokerError::from)?;
        let active = self.begin_admission(reservation, current)?;
        let mut tracked = ledger.track(active)?;
        let ticket = tracked.ticket();
        let selected =
            std::slice::from_ref(&current.candidates[tracked.selection().candidate_index]);
        tracked.mark_attempted()?;
        let result = self
            .submit_wsm1(
                client,
                registry,
                BrokerAdmission {
                    candidates: selected,
                    policy: current.policy,
                    chaos: None,
                },
                task,
            )
            .await;
        match result {
            Ok(execution) => {
                let recorded = tracked.finish_broker(
                    execution.execution.backend.as_deref(),
                    execution.execution.worker_telemetry.is_some(),
                );
                Ok(ContextTrackedBrokerExecution {
                    ticket,
                    execution,
                    recorded,
                })
            }
            Err(error) => {
                drop(tracked);
                Err(ContextTrackedBrokerError::AttemptFailed { ticket, error })
            }
        }
    }
}

fn validate_inference_request(
    client: &LifecycleClient,
    request: &ContextInferenceRequest<'_>,
) -> Result<(), ContextBrokerError> {
    if request.task_id.trim().is_empty()
        || !(crate::broker_client::MIN_TASK_TIMEOUT_MS
            ..=crate::broker_client::MAX_TASK_TIMEOUT_MS)
            .contains(&request.timeout_ms)
    {
        return Err(ContextBrokerError::InvalidInferenceRequest);
    }
    let config = client.broker_client().config();
    let input_bytes = request.task_id.len().saturating_add(request.payload.len());
    if input_bytes > config.max_frame_size || input_bytes > crate::brk2::DEFAULT_MAX_PAYLOAD {
        return Err(ContextBrokerError::PayloadTooLarge);
    }
    Ok(())
}

fn validate_boundary(client: &LifecycleClient) -> Result<(), ContextBrokerError> {
    let config = client.broker_client().config();
    config.validate()?;
    if !config.enabled {
        return Err(GpuAdapterError::Disabled.into());
    }
    // Numeric loopback confines the client hop, but does NOT authenticate
    // the listener. The operator must establish trust or a local mTLS proxy.
    if client.wire_mode() != LifecycleWireMode::Brk2
        || !config
            .endpoint
            .parse::<SocketAddr>()
            .is_ok_and(|endpoint| endpoint.ip().is_loopback())
    {
        return Err(ContextBrokerError::UntrustedBoundary);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos_descriptor::AcceleratorPreference;
    use crate::gpu_adapter::GpuAdapterConfig;
    use crate::numa::NumaNode;
    use crate::variable_context::{ContextMask, ContextMetadata, ContextOverrides};

    fn metadata() -> ContextMetadata {
        ContextMetadata {
            type_id: 42,
            lineage_id: Some(17),
            mask: ContextMask::SENSITIVE,
            worker_class: WorkerClass::Inference,
            accelerator: AcceleratorPreference::Npu,
            preferred_numa_node: Some(2),
        }
    }

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![NumaNode {
                id: 2,
                cpus: vec![0],
                memory_bytes: None,
            }],
            source: TopologySource::LinuxSysfs,
            numa_enabled: true,
        }
    }

    fn candidate(backend: CandidateBackend) -> ChaosPlacementCandidate {
        ChaosPlacementCandidate {
            candidate_id: 4,
            eligible: true,
            baseline_cost: 0.25,
            numa_node: Some(2),
            backend,
            memory_bandwidth_capable: true,
            parallel_capable: true,
            latency_cost: 0.5,
            throughput_cost: 0.5,
        }
    }

    fn admission<'a>(
        candidates: &'a [ChaosPlacementCandidate],
        policy: &'a BackendPolicy,
    ) -> BrokerAdmission<'a> {
        BrokerAdmission {
            candidates,
            policy,
            chaos: None,
        }
    }

    #[test]
    fn projected_hints_preserve_directive_and_locality_namespace() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let baseline = WorkerDirective::realtime_spatial(12, None, Some(100));
        let candidates = [
            candidate(CandidateBackend::Cpu),
            candidate(CandidateBackend::Npu),
        ];
        let policy = BackendPolicy::default();
        for shared in [false, true] {
            let topology = topology();
            let plan = ContextBrokerPlan::prepare(
                &registry,
                handle,
                &baseline,
                shared.then_some(&topology),
            )
            .unwrap();
            let hints = plan
                .project(&registry, admission(&candidates, &policy))
                .unwrap();
            assert_eq!(hints.device_preference(), "npu");
            assert_eq!(hints.directive.worker_class, baseline.worker_class);
            assert_eq!(hints.directive.spatial_affinity_key, Some(12));
            assert_eq!(hints.directive.deadline_unix_ns, Some(100));
            assert_eq!(hints.directive.preferred_numa_node, shared.then_some(2));
        }
        let broker_baseline = WorkerDirective::realtime_spatial(12, Some(9), Some(100));
        let plan = ContextBrokerPlan::prepare(&registry, handle, &broker_baseline, None).unwrap();
        let hints = plan
            .project(&registry, admission(&candidates, &policy))
            .unwrap();
        assert_eq!(hints.directive, broker_baseline);
    }

    #[test]
    fn stale_dependencies_and_ineligible_candidates_fail_closed() {
        let registry = VariableContextRegistry::new_with_changes(2, 1, 1, 4).unwrap();
        let root = registry.register(metadata()).unwrap();
        let child = registry.derive(root, ContextOverrides::default()).unwrap();
        let mut cursor = registry.change_cursor().unwrap();
        let plan =
            ContextBrokerPlan::prepare(&registry, child, &WorkerDirective::inference(), None)
                .unwrap();
        let policy = BackendPolicy::default();
        let mut denied = candidate(CandidateBackend::Npu);
        denied.eligible = false;
        assert!(matches!(
            plan.project(&registry, admission(&[denied], &policy)),
            Err(ContextBrokerError::NoCandidate)
        ));
        registry.update(root, metadata()).unwrap();
        let mut changes = [None; 1];
        assert_eq!(registry.read_changes(&mut cursor, &mut changes), Ok(1));
        assert!(plan.invalidated_by(changes[0].unwrap()));
        assert!(matches!(
            plan.project(
                &registry,
                admission(&[candidate(CandidateBackend::Cpu)], &policy)
            ),
            Err(ContextBrokerError::Scheduling(
                ContextSchedulingError::StalePlan
            ))
        ));
    }

    #[test]
    fn cpu_only_policy_does_not_delegate_advisory_device_preference() {
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let candidates = [candidate(CandidateBackend::Cpu)];
        for (directive, policy) in [
            (WorkerDirective::exact_cpu(), BackendPolicy::default()),
            (WorkerDirective::inference(), BackendPolicy::cpu_only()),
        ] {
            let plan = ContextBrokerPlan::prepare(&registry, handle, &directive, None).unwrap();
            assert!(matches!(
                plan.project(&registry, admission(&candidates, &policy)),
                Err(ContextBrokerError::LocalCpuRequired)
            ));
        }
    }

    #[test]
    fn legacy_wire_modes_are_not_used_by_context_dispatch() {
        let config = GpuAdapterConfig::new("127.0.0.1:9000");
        let client = LifecycleClient::new(config.clone())
            .unwrap()
            .with_wire_mode(LifecycleWireMode::Brk1);
        assert!(matches!(
            validate_boundary(&client),
            Err(ContextBrokerError::UntrustedBoundary)
        ));
        let client = LifecycleClient::new(config)
            .unwrap()
            .with_wire_mode(LifecycleWireMode::Brk2);
        assert!(validate_boundary(&client).is_ok());
    }

    #[tokio::test]
    async fn tracked_reservation_rejects_legacy_and_records_unknown_on_disconnect() {
        use crate::exec_policy::TaskProfile;
        use crate::variable_context_admission::{BackendGate, BackendGates};
        use crate::variable_context_execution::ExecutionStage;
        use crate::variable_context_reservation::ContextPermitLimits;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextBrokerPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            None,
        )
        .unwrap();
        let pool = ContextPermitPool::new(
            &registry,
            ContextPermitLimits {
                cpu: 0,
                gpu: 0,
                npu: 1,
            },
        )
        .unwrap();
        let ledger = ContextExecutionLedger::new(1).unwrap();
        let candidates = [candidate(CandidateBackend::Npu)];
        let profile = TaskProfile {
            is_inference: true,
            ..TaskProfile::default()
        };
        let policy = BackendPolicy::default();
        let observations = AdmissionObservations {
            candidates: &candidates,
            profile: &profile,
            policy: &policy,
            gates: BackendGates {
                cpu: BackendGate::Unavailable,
                gpu: BackendGate::Unavailable,
                npu: BackendGate::Ready,
            },
        };
        let reserve = || {
            plan.reserve_admission(
                &pool,
                ContextAdmission {
                    candidates: observations.candidates,
                    profile: observations.profile,
                    policy: observations.policy,
                    gates: observations.gates,
                    chaos: None,
                },
            )
            .unwrap()
        };
        let request = || ContextInferenceRequest {
            task_id: "context-disconnect",
            payload: &[1],
            priority: 1,
            timeout_ms: 1000,
        };
        let legacy = LifecycleClient::new(GpuAdapterConfig::new(endpoint.clone()))
            .unwrap()
            .with_wire_mode(LifecycleWireMode::Brk1);
        assert!(matches!(
            plan.submit_reserved_inference(
                &legacy,
                &registry,
                &ledger,
                reserve(),
                observations,
                request()
            )
            .await,
            Err(ContextTrackedBrokerError::Broker(
                ContextBrokerError::UntrustedBoundary
            ))
        ));
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
        assert_eq!(ledger.drain_terminal(&mut [None; 1]), Ok(0));
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).await.unwrap();
            // Close without a response. The local caller cannot know whether
            // a real remote worker started or completed after disconnect.
        });
        let brk2 = LifecycleClient::new(GpuAdapterConfig::new(endpoint))
            .unwrap()
            .with_wire_mode(LifecycleWireMode::Brk2);
        let error = plan
            .submit_reserved_inference(
                &brk2,
                &registry,
                &ledger,
                reserve(),
                observations,
                request(),
            )
            .await
            .unwrap_err();
        let ContextTrackedBrokerError::AttemptFailed { ticket, .. } = error else {
            panic!("expected unknown broker outcome");
        };
        assert_eq!(
            ledger.snapshot(ticket).unwrap().stage,
            ExecutionStage::OutcomeUnknown
        );
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn inference_uses_existing_brk2_fields_and_returns_reported_backend() {
        use crate::brk2::{self, Field, Header, Limits, Message, WireType};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).await.unwrap();
            let length = u32::from_be_bytes(length) as usize;
            assert!(length <= brk2::DEFAULT_MAX_FRAME);
            let mut frame = Vec::with_capacity(length + 4);
            frame.extend_from_slice(&(length as u32).to_be_bytes());
            frame.resize(length + 4, 0);
            stream.read_exact(&mut frame[4..]).await.unwrap();
            let message = brk2::decode(&frame, Limits::default()).unwrap();
            let request = brk2::BrokerRequest::from_message(&message).unwrap();
            assert_eq!(request.task_id, "context-inference");
            assert_eq!(request.kind, "inference");
            assert_eq!(request.payload, vec![1, 2, 3]);
            assert_eq!(request.device_preference.as_deref(), Some("npu"));
            assert_eq!(request.worker_class.as_deref(), Some("inference"));
            assert_eq!(request.preferred_numa_node, Some(2));
            assert_eq!(request.timeout_ms, 1000);
            assert!(message.fields.iter().all(|field| field.id <= 13));

            let mut response = Message::new(Header::new(
                brk2::MSG_RESPONSE,
                message.header.request_id,
                brk2::SCHEMA_BROKER_RESPONSE,
                1,
            ));
            response.push(Field::utf8(1, "context-inference"));
            response.push(Field::u8(2, 0));
            response.push(Field::new(
                3,
                WireType::I64,
                (-1_i64).to_be_bytes().to_vec(),
            ));
            response.push(Field::u64(4, 10));
            response.push(Field::bytes(5, &[9]));
            response.push(Field::utf8(6, ""));
            // Simulate an independently reported fallback.
            response.push(Field::utf8(7, "cpu"));
            stream
                .write_all(&brk2::encode(&response, Limits::default()).unwrap())
                .await
                .unwrap();
        });

        let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
        let handle = registry.register(metadata()).unwrap();
        let plan = ContextBrokerPlan::prepare(
            &registry,
            handle,
            &WorkerDirective::inference(),
            Some(&topology()),
        )
        .unwrap();
        let client = LifecycleClient::new(GpuAdapterConfig::new(endpoint))
            .unwrap()
            .with_wire_mode(LifecycleWireMode::Brk2);
        let candidates = [candidate(CandidateBackend::Npu)];
        use crate::exec_policy::TaskProfile;
        use crate::variable_context_admission::{BackendGate, BackendGates};
        let policy = BackendPolicy::default();
        let task_profile = TaskProfile {
            is_inference: true,
            ..TaskProfile::default()
        };
        use crate::variable_context_reservation::ContextPermitLimits;
        let pool = ContextPermitPool::new(
            &registry,
            ContextPermitLimits {
                cpu: 1,
                gpu: 0,
                npu: 1,
            },
        )
        .unwrap();
        let inputs = ContextAdmission {
            candidates: &candidates,
            profile: &task_profile,
            policy: &policy,
            gates: BackendGates {
                cpu: BackendGate::Ready,
                gpu: BackendGate::Unavailable,
                npu: BackendGate::Ready,
            },
            chaos: None,
        };
        let reservation = plan.reserve_admission(&pool, inputs).unwrap();
        use crate::variable_context_execution::{ExecutionStage, ReportedBackend};
        let ledger = ContextExecutionLedger::new(1).unwrap();
        let result = plan
            .submit_reserved_inference(
                &client,
                &registry,
                &ledger,
                reservation,
                AdmissionObservations {
                    candidates: &candidates,
                    profile: &task_profile,
                    policy: &policy,
                    gates: BackendGates {
                        cpu: BackendGate::Ready,
                        gpu: BackendGate::Unavailable,
                        npu: BackendGate::Ready,
                    },
                },
                ContextInferenceRequest {
                    task_id: "context-inference",
                    payload: &[1, 2, 3],
                    priority: 4,
                    timeout_ms: 1000,
                },
            )
            .await
            .unwrap();
        assert_eq!(result.recorded, Ok(()));
        assert_eq!(result.execution.requested.device_preference(), "npu");
        assert_eq!(result.execution.execution.backend.as_deref(), Some("cpu"));
        assert_eq!(result.execution.execution.result, vec![9]);
        assert!(result.execution.execution.worker_telemetry.is_none());
        let record = ledger.snapshot(result.ticket).unwrap();
        assert_eq!(record.requested.backend, CandidateBackend::Npu);
        assert_eq!(
            record.stage,
            ExecutionStage::BrokerResponse {
                backend: ReportedBackend::Known(CandidateBackend::Cpu),
                worker_telemetry_present: false,
            }
        );
        assert_eq!(pool.available(CandidateBackend::Npu), 1);
        server.await.unwrap();
    }
}
