# Hypercompiler how-to: context-aware function orchestration

> **Plain-language guide:** Hypercompiler is the name of an explicit orchestration pattern, not a new language compiler. VCF tracks context, and the broker/API accepts explicitly prepared work. See the [glossary of abbreviations and terms](GLOSSARY.md).

**Source baseline:** YuKKi-OS `main` at [`ed60a3b2`](https://github.com/rakshas-oss/YuKKi-OS/commit/ed60a3b2f4b1bf9f1b42c7b727c6046a71adff3a), including [Variable Context Fabric (VCF) Phase 10, PR #323](https://github.com/rakshas-oss/YuKKi-OS/pull/323). These APIs are included in published v6.31.0 and v6.32.0; they are not in v6.30.0.

In this guide, **Hypercompiler** names an application-level orchestration pattern: describe a function's runtime context, resolve its dependencies, construct a plan, admit and execute it, and record the result. The application-level pattern is not a standalone binary, language compiler, JIT, automatic variable tracker, or new wire protocol. The application explicitly composes existing native Rust functions; Wasmtime performs actual compilation of supported Wasm modules only through the separate composition/runtime APIs.

**Want to hypercompile when the machine boots?** Use the dedicated [Boot Hypercompiler how-to](HYPERCOMPILE_BOOT_HOWTO.md) for the merged native opt-in startup subsystem in the v6.33.0 candidate. It prepares advisory context recipes and optionally compiles a pinned accelerator-facing host Wasm guest; it does not automatically dispatch or compile device kernels. The [reference](HYPERCOMPILE_BOOT.md) covers implementation limits. The examples below still use the original Phase 10 function-level APIs.

## 1. Choose the path

| Workload | Existing functions to call | Execution owner |
| --- | --- | --- |
| Native Rust function, exact or CPU-only work | `ContextSchedulingPlan::prepare`, `reconcile`, `ContextPermitPool::try_reserve`, `ContextReservation::begin`, `ContextExecutionLedger::track` | Caller executes the function locally |
| Composed typed Wasm functions | `CompositionRuntime::prepare_json` / `prepare`, `activate`, `call` / `call_with_spatial_key` | YuKKi-OS native Wasmtime host; caller may wrap the local call in the VCF lifecycle |
| Eligible heterogeneous inference | `ContextBrokerPlan::prepare`, `reserve_admission`, `submit_reserved_inference` | Trusted Overhauled BRK2 broker |
| Compatible GPU Wasm task | `ContextBrokerPlan::prepare`, `reserve_admission`, `submit_reserved_wsm1` | Trusted BRK2/WSM1 broker; no NPU WSM1 |

All paths begin with **authorization and hard constraints**, not Chaos or a descriptor. The caller owns the input payload, function identity, output validation, deadline, compatibility, sandbox and current eligibility checks. Neither metadata nor a local permit authorizes executing or transmitting a payload. Overhauled remains the separate placement/execution tier; Stovecoil remains an evidence and operator-review boundary, not a compiler or scheduler. No new integration with either repository is required for the local example.

## 2. Get the implementation

From a native host with the repository's pinned Rust toolchain and native build prerequisites (see [build instructions](../README.md#build-and-run)):

~~~sh
git clone https://github.com/rakshas-oss/YuKKi-OS.git
cd YuKKi-OS
git checkout --detach ed60a3b2f4b1bf9f1b42c7b727c6046a71adff3a
cargo test --locked --lib variable_context
~~~

The VCF modules are native-only (`cfg(not(target_arch = "wasm32"))`), explicitly invoked and available without a new Cargo feature. The registry, index, pool and ledger should be long-lived objects per trusted local scope/resource domain. Do not construct new budgets per job in a production application. Use the published v6.32.0 tag or pin another reviewed source revision.

## 3. Function-level build order

| Phase / source | Function(s) | Output and purpose |
| --- | --- | --- |
| 1 — [variable_context](../src/variable_context.rs) | `new`, `register`, `snapshot`, `update`, `remove` | Bounded metadata and opaque generational identity |
| 2 — same module | `derive`, `snapshot_with_lineage`, `resolve_live`, `update_overrides` | Live single-parent dependency chain; leaf-first generations |
| 3 — [scheduling](../src/variable_context_scheduling.rs) | `prepare`, `ties`, `check_current`; `ContextTieSet::select` | Advisory plan preserving measured minimum costs and hard eligibility |
| 4 — [broker](../src/variable_context_broker.rs) | `prepare`, `project`, `submit_inference`, `submit_wsm1` | Existing BRK2 directive and device hint; no context IDs on wire |
| 5 — registry journal | `new_with_changes`, `change_cursor`, `read_changes`, `ContextChange::invalidates` | Bounded pull-based invalidation; no producer callbacks |
| 6 — [index](../src/variable_context_index.rs) | `new`, `track`, `poll`, `drain_invalidated`, `remove`, `reset` | Caller-owned index of exact dependency generations |
| 7 — index | `rehydrate_scheduling`, `rehydrate_broker` | Replace only invalidated plans; no dispatch or automatic retry |
| 8 — [admission](../src/variable_context_admission.rs) | `reconcile`, broker `reconcile_admission` | Ready / deferred / unavailable / no eligible candidate |
| 9 — [reservation](../src/variable_context_reservation.rs) | `try_reserve`, `begin`; broker `reserve_admission`, `begin_admission` | Nonblocking owned local budget guard; fresh checks before attempt |
| 10 — [execution](../src/variable_context_execution.rs) | `track`, `mark_attempted`, `finish_local`, `snapshot`, `drain_terminal`; broker `submit_reserved_*` | Bounded local lifecycle evidence; capacity released on drop |

Execution flow (the index is optional if no plan is cached):

~~~mermaid
flowchart TD
    A["Authorized input + runtime observations"] --> B["register / derive / resolve_live"]
    B --> C["prepare plan"]
    C --> D["track dependencies in index"]
    D --> E["reconcile / try_reserve"]
    E -->|denied or deferred| X["Return structured decision; no work"]
    E -->|reserved| F["begin with fresh observations"]
    F -->|stale| R["Discard reservation; revalidate"]
    F -->|active| G["ledger.track / mark_attempted"]
    G --> H["Local function or explicit BRK2 attempt"]
    H --> I["finish / drop; snapshot / drain"]
    D -->|poll detects changed generation| J["Discard old plan / rehydrate"]
    J --> E
~~~

Generation evidence is not a transaction with execution. The last local checks can be invalidated by subsequent mutations; payload lifetime, authorization and actual resource admission are separate responsibilities.

## 4. End-to-end local function example

Save this as `examples/hypercompiler_local.rs` in the checked-out repository for a local experiment. It is a deterministic CPU-only example using synthetic, known eligible candidate observations. It deliberately does not require a broker, device, network service or crawler. Replace the fixture with live, authorized observations in a real integration.

~~~rust
use yukkios::chaos_descriptor::ChaosDescriptor;
use yukkios::chaos_heuristic_adapter::{CandidateBackend, ChaosPlacementCandidate};
use yukkios::exec_policy::{BackendPolicy, TaskProfile};
use yukkios::numa::NumaTopology;
use yukkios::variable_context::{
    ContextMask, ContextMetadata, ContextOverrides, VariableContextRegistry,
};
use yukkios::variable_context_admission::{
    reconcile, AdmissionObservations, BackendGate, BackendGates, ContextAdmission,
    ContextAdmissionDecision,
};
use yukkios::variable_context_execution::{ContextExecutionLedger, ExecutionStage};
use yukkios::variable_context_index::ContextPlanIndex;
use yukkios::variable_context_reservation::{ContextPermitLimits, ContextPermitPool};
use yukkios::variable_context_scheduling::ContextSchedulingPlan;
use yukkios::worker_policy::{WorkerClass, WorkerDirective};

// Application function. VCF holds metadata, never the input or result.
fn sum_squares(input: &[u32]) -> u64 {
    input.iter().map(|&x| u64::from(x) * u64::from(x)).sum()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let descriptor = ChaosDescriptor::parse(
        "chaos://v1/sum-squares?size=small&accelerator=cpu",
    )?;
    let hints = descriptor.heuristic_profile();

    let registry = VariableContextRegistry::new_with_changes(64, 1, 7, 64)?;
    let meta = ContextMetadata {
        type_id: 1,
        lineage_id: None,
        mask: ContextMask::MUTABLE,
        worker_class: WorkerClass::ExactCpu,
        accelerator: hints.accelerator,
        preferred_numa_node: None,
    };
    let root = registry.register(meta)?;
    let leaf = registry.derive(root, ContextOverrides::default())?;
    assert_eq!(registry.resolve_live(leaf)?.path(), &[leaf, root]);

    // Subscribe before preparing cached plans. For this example, no NUMA hint.
    let mut index = ContextPlanIndex::new(&registry, 4, 16)?;
    let topology = NumaTopology::portable_fallback();
    let directive = WorkerDirective::exact_cpu();
    let plan = ContextSchedulingPlan::prepare(&registry, leaf, &directive, &topology)?;
    index.track(1, plan.resolved())?;

    // Simulate a parent metadata revision: the descendant handle survives.
    let root = registry.update(root, ContextMetadata { type_id: 2, ..meta })?;
    assert!(plan.check_current(&registry).is_err());
    assert_eq!(index.poll()?.newly_invalidated, 1);
    let mut affected = [0_u64; 4];
    assert_eq!(index.drain_invalidated(&mut affected)?, 1);
    assert_eq!(affected[0], 1);
    // Replace the invalidated plan, do not reuse its old generation evidence.
    let plan = index.rehydrate_scheduling(1, &directive, &topology)?;
    assert_eq!(plan.resolved().path(), &[leaf, root]);
    assert_eq!(plan.resolved().context.metadata.type_id, 2);

    // In production the caller independently measures costs, availability,
    // compatibility and authorization; these are synthetic CPU observations.
    let candidates = [ChaosPlacementCandidate {
        candidate_id: 10,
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
    let admission = || ContextAdmission {
        candidates: &candidates,
        profile: &profile,
        policy: &policy,
        gates,
        chaos: None,
    };
    // Preview without consuming Chaos. Reservation repeats admission checks.
    let decision = reconcile(&plan, &registry, admission())?;
    assert!(matches!(decision, ContextAdmissionDecision::Ready {
        backend: CandidateBackend::Cpu, candidate_id: 10, ..
    }));

    let pool = ContextPermitPool::new(&registry, ContextPermitLimits {
        cpu: 1, gpu: 0, npu: 0,
    })?;
    let ledger = ContextExecutionLedger::new(4)?;
    let reservation = pool.try_reserve(&plan, admission())?;
    // Fixture is static; real applications must resample just before begin.
    let current = AdmissionObservations {
        candidates: &candidates, profile: &profile, policy: &policy, gates,
    };
    let active = reservation.begin(&plan, current)?;
    let mut tracked = ledger.track(active)?;
    let ticket = tracked.ticket();
    tracked.mark_attempted()?;

    let answer = sum_squares(&[1, 2, 3, 4]);
    assert_eq!(answer, 30);
    tracked.finish_local()?;
    assert_eq!(ledger.snapshot(ticket)?.stage, ExecutionStage::LocalCompletion);
    assert_eq!(pool.available(CandidateBackend::Cpu), 1);

    let mut records = [None; 4];
    assert_eq!(ledger.drain_terminal(&mut records)?, 1);
    assert_eq!(records[0].unwrap().ticket, ticket);
    println!("sum_squares = {answer}; local completion recorded");

    assert!(index.remove(1));
    registry.remove(leaf)?;
    registry.remove(root)?;
    Ok(())
}
~~~

Run from the repository root:

~~~sh
cargo run --locked --example hypercompiler_local
~~~

Expected output: `sum_squares = 30; local completion recorded`. This is an example assembled from the existing public API and repository lifecycle fixtures; it illustrates the contract, not a measured hardware or throughput result.

### Chaotic ties and conditional recovery

For a plan with multiple eligible candidates, `plan.ties(&candidates, &policy)?` returns the original indices of the minimum-cost survivors, narrowed by advisory context preference only for exact cost ties. Pass `Some(&mut chaos)` to `ContextTieSet::select` or to the actual `ContextAdmission` used for reservation if desired (create a caller-owned `ChaosSchedulerContext::new(seed)`). Do not draw during a preview and again during reservation. Zero/one survivors do not advance Chaos state.

Use `ChaosSchedulerContext::checkpoint` and `restore` only with the same relevant candidate order, topology and measured observations for replay. For an explicit ELSE recovery path, `recover_with_bounded_permutations` accepts a callback returning `Eligible`, `FallbackEligible`, `Defer` or `HardReject`. It is capped at 256 candidates and eight rounds and is not part of the VCF selection path. Do not treat a hard rejection as fallback or send a deferred job; repeat only with fresh authorized conditions. See [conditional pruning](CHAOS_CONDITIONAL_PRUNING.md).

The descriptor parser's optional `rank_candidates` adapter has its own bounded additive-penalty contract; do not feed that adjusted rank back into VCF as if it were measured baseline cost. See [heuristic descriptors](CHAOS_HEURISTIC_DESCRIPTORS.md).

## 5. Compose actual Wasm functions (optional)

The preceding example invokes a Rust function directly. To compile and link multiple core-Wasm functions, use the distinct native `CompositionRuntime` instead. The shipped example has the `math-kernel` provider and `risk-score` / `risk-alert` consumers, assembled by declared typed imports.

~~~sh
wat2wasm examples/wasm-composition/math-kernel.wat -o math-kernel.wasm
wat2wasm examples/wasm-composition/risk-score.wat -o risk-score.wasm
wat2wasm examples/wasm-composition/risk-alert.wat -o risk-alert.wasm
~~~

In the host application, prepare and activate vetted modules before admitting calls:

~~~rust
use std::fs;
use yukkios::wasm_composition::{CompositionRuntime, ModuleArtifact};

fn prepare_runtime() -> Result<CompositionRuntime, Box<dyn std::error::Error>> {
    let manifest = fs::read("examples/wasm-composition/manifest.json")?;
    let artifacts = ["math-kernel", "risk-score", "risk-alert"]
        .into_iter()
        .map(|id| -> Result<ModuleArtifact, std::io::Error> {
            Ok(ModuleArtifact {
                module_id: id.into(),
                version: "1.0.0".into(),
                wasm: fs::read(format!("{id}.wasm"))?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let runtime = CompositionRuntime::with_defaults();
    let prepared = runtime.prepare_json(&manifest, &artifacts)?;
    runtime.activate(prepared)?;
    Ok(runtime)
}
~~~

After an independent CPU VCF reservation and `ledger.track(active)?`, call `tracked.mark_attempted()?`, then:

~~~rust
let score = runtime.call("risk-engine", "risk-score-policy", &[55])?;
let alert = runtime.call_with_spatial_key(
    "risk-engine", "risk-alert-policy", &[55], 0x98F4_CA01_E5B2_3344,
)?;
tracked.finish_local()?;
~~~

This fragment assumes the entrypoints and inputs have already been authorized and that the local guard covers both calls. Alternatively admit each call separately. Validate policy outputs before treating them as successful business results. If a call errors, propagate the error and drop the guard (outcome unknown in the ledger if already attempted). The runtime has its own Store admission, saturation, import validation, fuel and memory limits; the external VCF guard does not replace them. Changes to a VCF context do not activate Wasm modules automatically; changing an active release requires a new prepare/activate cycle. See [composition manifest, replica routing and limits](WASM_PROGRAM_COMPOSITION.md).

## 6. Explicit broker/accelerator function path (optional)

For an authorized accelerator workload with a trusted, explicitly enabled `LifecycleClient` in `LifecycleWireMode::Brk2`, use a broker plan. Supply a numeric loopback endpoint for a trusted local broker or an authenticated local mTLS proxy; loopback alone is not authentication. Do not enable a device merely because a descriptor requested it.

This fragment assumes a long-lived registry, pool, ledger, current context handle and real separately validated candidates/profile/policy/gates. A `None` topology prevents inherited locality from crossing an unknown broker NUMA numbering domain.

~~~rust
use yukkios::variable_context_admission::{AdmissionObservations, ContextAdmission};
use yukkios::variable_context_broker::{ContextBrokerPlan, ContextInferenceRequest};
use yukkios::worker_policy::WorkerDirective;

let plan = ContextBrokerPlan::prepare(
    &registry, handle, &WorkerDirective::inference(), None,
)?;
let reservation = plan.reserve_admission(&pool, ContextAdmission {
    candidates: &candidates,
    profile: &profile,
    policy: &policy,
    gates,
    chaos: None,
})?;
// Recollect these observations immediately before submission.
let current = AdmissionObservations {
    candidates: &current_candidates,
    profile: &current_profile,
    policy: &current_policy,
    gates: current_gates,
};

let result = plan.submit_reserved_inference(
    &client, &registry, &ledger, reservation, current,
    ContextInferenceRequest {
        task_id: authorized_task_id,
        payload: authorized_payload,
        priority: 1,
        timeout_ms: 1000,
    },
).await?;
// Preserve the response even if independent local ledger recording failed.
let requested = &result.execution.requested;
let reported = &result.execution.execution.backend;
let telemetry = &result.execution.execution.worker_telemetry;
let recorded = &result.recorded;
~~~

The submission method consumes the reservation, revalidates, transfers the active guard to the ledger, marks the attempt and selects the same candidate with Chaos disabled. The reserved candidate is local bookkeeping, not a broker worker ID. A ready CPU admission stays on the local CPU path; NPU uses the inference route. For a compatible GPU Wasm task, use `submit_reserved_wsm1(&client, &registry, &ledger, reservation, current, &task).await` with a validated `WasmTaskRequest` and `max_retries = 0`. No automatic retry/failover occurs here. Use a broker workload for which any permissible broker-selected backend is safe and check actual reported results and telemetry.

On a typed `ContextTrackedBrokerError::AttemptFailed { ticket, error }`, inspect the ticket (if recording succeeded); its outcome is unknown, not proof that a request failed remotely or never arrived. On cancellation, the local permit releases when the owning future drops; remote work may still be running. Do not automatically replay a side-effecting operation. See [Overhauled interoperability](OVERHAULED_INTEROP.md) and [worker policy](WORKER_CLASS_POLICY.md).

## 7. Bounds, recovery and operational rules

| Resource | Current hard limit |
| --- | --- |
| Context registry slots | 65,536 per registry |
| Dependency chain | 32 edges / 33 registrations; no multi-parent DAG |
| Optional mutation journal | 4,096 entries; overwrites oldest on overflow |
| Index | 4,096 plans, 135,168 dependency edges; up to 64 changes per poll |
| Candidate scan | 256 candidates, finite eligible baseline costs in [0, 1] |
| CPU/GPU/NPU permits | 65,536 total per pool; zero for disabled local backend |
| Execution records | 4,096 active + retained terminal; no overwrite |

- **Stale plan:** discard/rebuild using current leaf evidence. Updated parents are resolved live; removed/recycled registrations cannot be resurrected.
- **Journal history lost / index reset required:** discard every cached plan associated with that index, reset, and prepare afresh. If observation cannot be reenabled, use direct live validation rather than stale cache entries.
- **Soft/hard backpressure, unavailable backend, no candidate, pool exhausted:** do not dispatch. Report the returned decision, respect advisory cooldown and policy, resample only through explicitly bounded caller retries.
- **Selection changed before start:** reservation is consumed and local capacity releases; obtain a fresh plan/permit if still authorized.
- **Ledger full:** drain terminal records in bounded batches; preserve evidence where needed before discarding it. Active records are not reclaimable through drain.
- **Error after attempt or cancellation:** outcome unknown; independently supervise remote work. Before-attempt drop records abandoned. No durability, attestation or exactly-once guarantee.
- **Security:** handles, owner/scope, masks, lineage, candidate IDs and execution tickets remain process-local; only existing authorized payloads and advisory broker fields cross the BRK2 boundary. SENSITIVE is descriptive and not a permission.
- **Performance:** reuse bounded objects; perform descriptor parsing, index polling and planning at explicit admission boundaries. Existing NUMA-aware, production WASM HTTP and Chaos crawlers remain separate and make no VCF calls. No background thread, automatic context migration or per-fetch instrumentation is added.

## 8. Validate before production adoption

~~~sh
cargo fmt --all -- --check
cargo test --locked --lib variable_context
cargo test --locked --lib chaos_pruning
cargo test --locked --lib wasm_composition
cargo bench --locked --bench variable_context_benchmark
~~~

The repository tests exercise stale and foreign handles, dependency depth, change journal overflow, selective rehydration, policy precedence, backpressure, permit exhaustion, cancellation, mock BRK2 dispatch and ledger transitions. The Criterion benchmarks measure opt-in registry operations, traversal, invalidation, candidate scans, reservations and lifecycle overhead. For deployment, separately measure same-host crawler throughput, tail latency, allocation, resource use and numerical correctness; real GPU/NPU placement and remote termination require independent evidence. Do not label these local microbenchmarks end-to-end crawler or physical accelerator results.

See [VCF design and validation](VARIABLE_CONTEXT_FABRIC.md), [architecture](ARCHITECTURE.md), [changelog](CHANGELOG.md), [versioning](VERSIONING.md), and [security model](SECURITY.md).
