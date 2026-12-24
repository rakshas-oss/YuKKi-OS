#![cfg(not(target_arch = "wasm32"))]

use yukkios::brk2::{self, Field, Header, Limits, Message, WireType};
use yukkios::chaos_heuristic_adapter::{CandidateBackend, ChaosPlacementCandidate};
use yukkios::exec_policy::{BackendPolicy, TaskProfile};
use yukkios::gpu_adapter::{GpuAdapterConfig, LifecycleClient, LifecycleWireMode};
use yukkios::unity_inference::{
    decode_unity_inference_result, UnityInferenceDispatch, UnityInferenceError,
    UnityInferenceIntent, UNITY_INFERENCE_MAX_BYTES,
};
use yukkios::variable_context::{ContextMask, VariableContextRegistry};
use yukkios::variable_context_admission::{BackendGate, BackendGates, ContextAdmission};
use yukkios::variable_context_execution::{
    ContextExecutionLedger, ExecutionStage, ReportedBackend,
};
use yukkios::variable_context_reservation::{ContextPermitLimits, ContextPermitPool};
use yukkios::worker_policy::WorkerDirective;

const UNITY: &[u8] = br#"{"schema_version":1,"task_id":"scene-1","type_id":7,"accelerator":"gpu","values":[1.5,-2]}"#;

fn candidate(eligible: bool) -> ChaosPlacementCandidate {
    ChaosPlacementCandidate {
        candidate_id: 1,
        eligible,
        baseline_cost: 0.25,
        numa_node: None,
        backend: CandidateBackend::Gpu,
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
        estimated_bytes: 16,
        ..TaskProfile::default()
    }
}

fn policy() -> BackendPolicy {
    BackendPolicy {
        offload_threshold_bytes: 16,
        ..BackendPolicy::default()
    }
}

fn gates() -> BackendGates {
    BackendGates {
        cpu: BackendGate::Ready,
        gpu: BackendGate::Ready,
        npu: BackendGate::Unavailable,
    }
}

#[test]
fn validates_bounds_and_never_accepts_wire_authority() {
    let intent = UnityInferenceIntent::parse(UNITY).unwrap();
    assert_eq!(intent.values(), &[1.5, -2.0]);
    assert!(UnityInferenceIntent::parse(&vec![0; UNITY_INFERENCE_MAX_BYTES + 1]).is_err());
    assert!(UnityInferenceIntent::parse(
        br#"{"schema_version":1,"task_id":"x","type_id":1,"accelerator":"gpu","values":[1],"eligible":true}"#
    )
    .is_err());
    assert!(decode_unity_inference_result(&[0; 7]).is_err());
    assert!(decode_unity_inference_result(&f64::INFINITY.to_be_bytes()).is_err());
}

#[tokio::test]
async fn stale_or_ineligible_context_never_submits() {
    let intent = UnityInferenceIntent::parse(UNITY).unwrap();
    let registry = VariableContextRegistry::new(2, 1, 1).unwrap();
    let parent = intent
        .register_context(&registry, ContextMask::SENSITIVE)
        .unwrap();
    let child = intent.derive_context(&registry, parent).unwrap();
    let snapshot = registry.resolve_live(child).unwrap();
    assert!(snapshot
        .context
        .metadata
        .mask
        .contains(ContextMask::SENSITIVE));
    let plan = intent
        .prepare(&registry, child, &WorkerDirective::inference())
        .unwrap();
    let client = LifecycleClient::new(GpuAdapterConfig::new("127.0.0.1:1"))
        .unwrap()
        .with_wire_mode(LifecycleWireMode::Brk2);
    let pool = ContextPermitPool::new(
        &registry,
        ContextPermitLimits {
            cpu: 1,
            gpu: 1,
            npu: 0,
        },
    )
    .unwrap();
    let ledger = ContextExecutionLedger::new(1).unwrap();
    let profile = profile();
    let policy = policy();
    let ineligible = [candidate(false)];
    let eligible = [candidate(true)];
    for (candidates, remove_parent) in [(&ineligible[..], false), (&eligible[..], true)] {
        if remove_parent {
            registry.remove(parent).unwrap();
        }
        let dispatch = UnityInferenceDispatch {
            client: &client,
            registry: &registry,
            pool: &pool,
            ledger: &ledger,
            admission: ContextAdmission {
                candidates,
                profile: &profile,
                policy: &policy,
                gates: gates(),
                chaos: None,
            },
            priority: 1,
            timeout_ms: 1000,
        };
        assert!(matches!(
            plan.submit(dispatch).await,
            Err(UnityInferenceError::Reservation(_))
        ));
    }
    assert_eq!(pool.available(CandidateBackend::Gpu), 1);
}

#[tokio::test]
async fn unity_wire_to_reserved_broker_inference_preserves_reported_backend() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut length = [0; 4];
        stream.read_exact(&mut length).await.unwrap();
        let len = u32::from_be_bytes(length) as usize;
        assert!(len <= brk2::DEFAULT_MAX_FRAME);
        let mut frame = vec![0; len + 4];
        frame[..4].copy_from_slice(&length);
        stream.read_exact(&mut frame[4..]).await.unwrap();
        let message = brk2::decode(&frame, Limits::default()).unwrap();
        let request = brk2::BrokerRequest::from_message(&message).unwrap();
        assert_eq!(request.task_id, "scene-1");
        assert_eq!(request.kind, "inference");
        assert_eq!(request.device_preference.as_deref(), Some("gpu"));
        assert_eq!(
            request.payload,
            [1.5_f64.to_be_bytes(), (-2.0_f64).to_be_bytes()].concat()
        );
        assert_eq!(request.preferred_numa_node, None);
        let mut response = Message::new(Header::new(
            brk2::MSG_RESPONSE,
            message.header.request_id,
            brk2::SCHEMA_BROKER_RESPONSE,
            1,
        ));
        response.push(Field::utf8(1, "scene-1"));
        response.push(Field::u8(2, 0));
        response.push(Field::new(
            3,
            WireType::I64,
            (-1_i64).to_be_bytes().to_vec(),
        ));
        response.push(Field::u64(4, 10));
        response.push(Field::bytes(5, &3.5_f64.to_be_bytes()));
        response.push(Field::utf8(6, ""));
        response.push(Field::utf8(7, "cpu"));
        stream
            .write_all(&brk2::encode(&response, Limits::default()).unwrap())
            .await
            .unwrap();
    });

    let intent = UnityInferenceIntent::parse(UNITY).unwrap();
    let registry = VariableContextRegistry::new(1, 1, 1).unwrap();
    let handle = intent
        .register_context(&registry, ContextMask::DISTRIBUTED)
        .unwrap();
    let plan = intent
        .prepare(&registry, handle, &WorkerDirective::inference())
        .unwrap();
    let client = LifecycleClient::new(GpuAdapterConfig::new(endpoint))
        .unwrap()
        .with_wire_mode(LifecycleWireMode::Brk2);
    let pool = ContextPermitPool::new(
        &registry,
        ContextPermitLimits {
            cpu: 1,
            gpu: 1,
            npu: 0,
        },
    )
    .unwrap();
    let ledger = ContextExecutionLedger::new(1).unwrap();
    let tracked = plan
        .submit(UnityInferenceDispatch {
            client: &client,
            registry: &registry,
            pool: &pool,
            ledger: &ledger,
            admission: ContextAdmission {
                candidates: &[candidate(true)],
                profile: &profile(),
                policy: &policy(),
                gates: gates(),
                chaos: None,
            },
            priority: 1,
            timeout_ms: 1000,
        })
        .await
        .unwrap();
    assert_eq!(tracked.recorded, Ok(()));
    assert_eq!(tracked.execution.requested.device_preference(), "gpu");
    assert_eq!(
        decode_unity_inference_result(&tracked.execution.execution.result).unwrap(),
        vec![3.5]
    );
    assert_eq!(
        ledger.snapshot(tracked.ticket).unwrap().stage,
        ExecutionStage::BrokerResponse {
            backend: ReportedBackend::Known(CandidateBackend::Cpu),
            worker_telemetry_present: false,
        }
    );
    assert_eq!(pool.available(CandidateBackend::Gpu), 1);
    server.await.unwrap();
}
