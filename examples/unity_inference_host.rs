//! One-shot, operator-reviewed local ingress for Unity inference intents.
#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use yukkios::chaos_heuristic_adapter::{CandidateBackend, ChaosPlacementCandidate};
    use yukkios::exec_policy::{BackendPolicy, TaskProfile};
    use yukkios::gpu_adapter::{GpuAdapterConfig, LifecycleClient, LifecycleWireMode};
    use yukkios::unity_inference::{
        decode_unity_inference_result, UnityInferenceDispatch, UnityInferenceIntent,
        UNITY_INFERENCE_MAX_BYTES,
    };
    use yukkios::variable_context::{ContextMask, VariableContextRegistry};
    use yukkios::variable_context_admission::{BackendGate, BackendGates, ContextAdmission};
    use yukkios::variable_context_execution::ContextExecutionLedger;
    use yukkios::variable_context_reservation::{ContextPermitLimits, ContextPermitPool};
    use yukkios::worker_policy::WorkerDirective;

    pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.len() != 4 || args[3] != "--operator-verified" {
            return Err(
                "usage: unity_inference_host LOOPBACK:PORT TYPE_ID gpu|npu --operator-verified"
                    .into(),
            );
        }
        let endpoint: SocketAddr = args[0].parse()?;
        if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
            return Err("a trusted numeric loopback broker is required".into());
        }
        let authorized_type: u32 = args[1].parse()?;
        let backend = match args[2].as_str() {
            "gpu" => CandidateBackend::Gpu,
            "npu" => CandidateBackend::Npu,
            _ => return Err("select a verified GPU or NPU route".into()),
        };

        let mut bytes = Vec::new();
        std::io::stdin()
            .lock()
            .take((UNITY_INFERENCE_MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        let intent = UnityInferenceIntent::parse(&bytes)?;
        if intent.type_id() != authorized_type {
            return Err("type is not authorized for the configured model".into());
        }

        // The explicit operator flag is an assertion, not a hardware probe.
        // It confirms the intent, model, fallback safety, listener and selected
        // backend have been independently authorized and checked for readiness.
        let registry = VariableContextRegistry::new(1, 1, 1)?;
        let handle = intent.register_context(&registry, ContextMask::SENSITIVE)?;
        let plan = intent.prepare(&registry, handle, &WorkerDirective::inference())?;
        let gpu = backend == CandidateBackend::Gpu;
        let npu = backend == CandidateBackend::Npu;
        let candidates = [ChaosPlacementCandidate {
            candidate_id: 1,
            eligible: true,
            // Single operator-verified candidate: no cross-device ranking.
            baseline_cost: 0.0,
            numa_node: None,
            backend,
            memory_bandwidth_capable: false,
            parallel_capable: gpu,
            latency_cost: 0.0,
            throughput_cost: 0.0,
        }];
        let profile = TaskProfile {
            is_inference: true,
            is_data_parallel: gpu,
            estimated_bytes: plan.payload_bytes(),
            cpu_retry_safe: true,
            ..TaskProfile::default()
        };
        let policy = BackendPolicy::from_env();
        let pool = ContextPermitPool::new(
            &registry,
            ContextPermitLimits {
                cpu: 0,
                gpu: if gpu { 1 } else { 0 },
                npu: if npu { 1 } else { 0 },
            },
        )?;
        let ledger = ContextExecutionLedger::new(1)?;
        let mut config = GpuAdapterConfig::new(endpoint.to_string());
        config.max_retries = 0;
        config.max_frame_size = 64 * 1024;
        let client = LifecycleClient::new(config)?.with_wire_mode(LifecycleWireMode::Brk2);
        let tracked = plan
            .submit(UnityInferenceDispatch {
                client: &client,
                registry: &registry,
                pool: &pool,
                ledger: &ledger,
                admission: ContextAdmission {
                    candidates: &candidates,
                    profile: &profile,
                    policy: &policy,
                    gates: BackendGates {
                        cpu: BackendGate::Unavailable,
                        gpu: if gpu {
                            BackendGate::Ready
                        } else {
                            BackendGate::Unavailable
                        },
                        npu: if npu {
                            BackendGate::Ready
                        } else {
                            BackendGate::Unavailable
                        },
                    },
                    chaos: None,
                },
                priority: 1,
                timeout_ms: 3000,
            })
            .await?;
        // A reported fallback and local ledger status remain distinct from
        // requested placement. Never retry a confirmed response automatically.
        eprintln!(
            "requested={} reported={:?} recorded={:?}",
            tracked.execution.requested.device_preference(),
            tracked.execution.execution.backend,
            tracked.recorded
        );
        drop(decode_unity_inference_result(
            &tracked.execution.execution.result,
        )?);
        std::io::stdout()
            .lock()
            .write_all(&tracked.execution.execution.result)?;
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    native::run().await
}

#[cfg(target_arch = "wasm32")]
fn main() {
    eprintln!("Unity inference host requires a native trusted broker connection.");
}
