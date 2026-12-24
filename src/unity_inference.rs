//! Optional Unity simulation inference boundary. Requests are data, not
//! capabilities, placement authority, or serialized local context handles.
use crate::chaos_descriptor::AcceleratorPreference;
use crate::gpu_adapter::{BrokerTaskExecution, LifecycleClient};
use crate::variable_context::{
    ContextDependencyError, ContextError, ContextHandle, ContextMask, ContextMetadata,
    ContextOverrides, VariableContextRegistry,
};
use crate::variable_context_admission::{AdmissionObservations, ContextAdmission};
use crate::variable_context_broker::{
    ContextBrokerError, ContextBrokerPlan, ContextInferenceRequest, ContextTrackedBrokerError,
    ContextTrackedBrokerExecution,
};
use crate::variable_context_execution::ContextExecutionLedger;
use crate::variable_context_reservation::{ContextPermitPool, ContextReservationError};
use crate::worker_policy::{WorkerClass, WorkerDirective};
use serde::Deserialize;

pub const UNITY_INFERENCE_MAX_VALUES: usize = 4_096;
pub const UNITY_INFERENCE_MAX_BYTES: usize = 128 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum UnityInferenceError {
    #[error("invalid or oversized Unity inference intent")]
    InvalidIntent,
    #[error("authorized inference context does not match intent")]
    InvalidContext,
    #[error("host inference profile must match payload size and permit CPU fallback")]
    InvalidProfile,
    #[error("invalid or oversized broker result")]
    InvalidResult,
    #[error("context: {0}")]
    Context(#[from] ContextBrokerError),
    #[error("reservation: {0}")]
    Reservation(#[from] ContextReservationError),
    #[error("execution: {0}")]
    Execution(#[from] ContextTrackedBrokerError),
}

pub struct UnityInferenceIntent {
    wire: WireIntent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireIntent {
    schema_version: u16,
    task_id: String,
    type_id: u32,
    accelerator: AcceleratorPreference,
    values: Vec<f64>,
}

impl UnityInferenceIntent {
    /// Decode a single bounded JSON intent. The host must authenticate the
    /// producer, authorize its model/workload and inspect data sensitivity.
    pub fn parse(bytes: &[u8]) -> Result<Self, UnityInferenceError> {
        if bytes.len() > UNITY_INFERENCE_MAX_BYTES {
            return Err(UnityInferenceError::InvalidIntent);
        }
        let intent: WireIntent =
            serde_json::from_slice(bytes).map_err(|_| UnityInferenceError::InvalidIntent)?;
        if intent.schema_version != 1
            || intent.type_id == 0
            || intent.task_id.is_empty()
            || intent.task_id.len() > 128
            || !intent
                .task_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || intent.values.is_empty()
            || intent.values.len() > UNITY_INFERENCE_MAX_VALUES
            || intent.values.iter().any(|value| !value.is_finite())
        {
            return Err(UnityInferenceError::InvalidIntent);
        }
        Ok(Self { wire: intent })
    }

    pub fn task_id(&self) -> &str {
        &self.wire.task_id
    }

    pub fn type_id(&self) -> u32 {
        self.wire.type_id
    }

    pub fn values(&self) -> &[f64] {
        &self.wire.values
    }

    pub fn accelerator_hint(&self) -> AcceleratorPreference {
        self.wire.accelerator
    }

    /// Only an authenticated host may register a context, with its own mask.
    /// No Unity request can assign owner, scope, locality or eligibility.
    pub fn register_context(
        &self,
        registry: &VariableContextRegistry,
        mask: ContextMask,
    ) -> Result<ContextHandle, ContextError> {
        registry.register(ContextMetadata {
            type_id: self.wire.type_id,
            lineage_id: None,
            mask,
            worker_class: WorkerClass::Inference,
            accelerator: self.wire.accelerator,
            preferred_numa_node: None,
        })
    }

    /// Inherit live dependencies, worker class and sensitivity from a
    /// host-owned parent. Local handles must never be accepted from the wire.
    pub fn derive_context(
        &self,
        registry: &VariableContextRegistry,
        parent: ContextHandle,
    ) -> Result<ContextHandle, ContextDependencyError> {
        registry.derive(
            parent,
            ContextOverrides {
                type_id: Some(self.wire.type_id),
                accelerator: Some(self.wire.accelerator),
                ..ContextOverrides::default()
            },
        )
    }

    /// Prepare the existing context broker plan; no shared NUMA domain is
    /// presumed. The authoritative baseline and handle come from the host.
    pub fn prepare(
        &self,
        registry: &VariableContextRegistry,
        handle: ContextHandle,
        baseline: &WorkerDirective,
    ) -> Result<PreparedUnityInference<'_>, UnityInferenceError> {
        let plan = ContextBrokerPlan::prepare(registry, handle, baseline, None)?;
        let metadata = plan.resolved().context.metadata;
        if metadata.type_id != self.wire.type_id
            || metadata.worker_class != WorkerClass::Inference
            || baseline.worker_class != WorkerClass::Inference
        {
            return Err(UnityInferenceError::InvalidContext);
        }
        // Existing Overhauled BRK2 inference payload: packed big-endian f64.
        let mut payload = Vec::with_capacity(self.wire.values.len() * 8);
        for value in &self.wire.values {
            payload.extend_from_slice(&value.to_be_bytes());
        }
        Ok(PreparedUnityInference {
            plan,
            task_id: &self.wire.task_id,
            payload,
        })
    }
}

/// Explicit caller-owned admission inputs. The Unity descriptor cannot
/// populate any of these authoritative fields.
pub struct UnityInferenceDispatch<'a, 'r> {
    pub client: &'a LifecycleClient,
    pub registry: &'r VariableContextRegistry,
    pub pool: &'a ContextPermitPool<'r>,
    pub ledger: &'a ContextExecutionLedger,
    pub admission: ContextAdmission<'a>,
    pub priority: u8,
    pub timeout_ms: u32,
}

pub struct PreparedUnityInference<'a> {
    plan: ContextBrokerPlan,
    task_id: &'a str,
    payload: Vec<u8>,
}

impl PreparedUnityInference<'_> {
    pub fn payload_bytes(&self) -> usize {
        self.payload.len()
    }

    /// Reserve and submit once through the existing BRK2 adapter. CPU-only
    /// admission is rejected by the adapter and must stay on the authoritative
    /// local route. No gateway endpoint, hidden retry, or discovery is added.
    pub async fn submit(
        &self,
        dispatch: UnityInferenceDispatch<'_, '_>,
    ) -> Result<ContextTrackedBrokerExecution<BrokerTaskExecution>, UnityInferenceError> {
        let profile = dispatch.admission.profile;
        // The existing broker may fall back to CPU for explicit accelerator
        // preferences. Never submit a workload whose host disallows fallback.
        if !profile.is_inference
            || !profile.cpu_retry_safe
            || profile.estimated_bytes != self.payload.len()
        {
            return Err(UnityInferenceError::InvalidProfile);
        }
        let current = AdmissionObservations {
            candidates: dispatch.admission.candidates,
            profile,
            policy: dispatch.admission.policy,
            gates: dispatch.admission.gates,
        };
        let reservation = self
            .plan
            .reserve_admission(dispatch.pool, dispatch.admission)?;
        Ok(self
            .plan
            .submit_reserved_inference(
                dispatch.client,
                dispatch.registry,
                dispatch.ledger,
                reservation,
                current,
                ContextInferenceRequest {
                    task_id: self.task_id,
                    payload: &self.payload,
                    priority: dispatch.priority,
                    timeout_ms: dispatch.timeout_ms,
                },
            )
            .await?)
    }
}

/// Decode bounded, finite model output. A decoding failure does not negate
/// the broker response or authorize retry; retain its execution evidence.
pub fn decode_unity_inference_result(bytes: &[u8]) -> Result<Vec<f64>, UnityInferenceError> {
    if bytes.is_empty()
        || bytes.len() > UNITY_INFERENCE_MAX_VALUES * 8
        || !bytes.len().is_multiple_of(8)
    {
        return Err(UnityInferenceError::InvalidResult);
    }
    let mut values = Vec::with_capacity(bytes.len() / 8);
    for chunk in bytes.chunks_exact(8) {
        let mut packed = [0; 8];
        packed.copy_from_slice(chunk);
        let value = f64::from_be_bytes(packed);
        if !value.is_finite() {
            return Err(UnityInferenceError::InvalidResult);
        }
        values.push(value);
    }
    Ok(values)
}
