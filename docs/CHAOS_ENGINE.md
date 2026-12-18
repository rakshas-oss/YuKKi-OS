# Classical Chaos Engine

This document describes the classical Chaos Engine and replayable scheduler
context shipped in [YuKKi-OS v6.28.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.28.0).

The Chaos Engine is a classical numerical subsystem built around the Lorenz
system. It is not quantum hardware, a cryptographic primitive, a load
estimator, or a general-purpose compute accelerator.

## Responsibilities

The engine exposes a caller-owned `ChaosEngineState` API for independent
Lorenz streams. Each state contains its coordinates and parameters and can be
initialized, reseeded, stepped, resynchronized, sampled for a bounded signal,
or used to weave a frame. The API performs no heap allocation, locking, global
registry lookup, or shared-state access. Distinct state objects may be used
concurrently; callers must not mutate the same object concurrently.

The existing `chaos_engine_init`, `chaos_engine_reseed`,
`generate_lorenz_step`, `weave_spatiotemporal_frame`, and
`force_lorenz_resync` symbols remain as ABI-compatible wrappers over one
legacy state instance. Their historical singleton semantics remain and
concurrent access requires external synchronization. New integrations should
use `ChaosEngineState` and the `chaos_engine_state_*` functions.

The scheduler API retains its existing `ChaosSchedulerState` layout and
symbols as a source/ABI compatibility alias over the same caller-owned engine
implementation. It does not access the legacy frame instance.

## Numerical and safety contract

The engine supports two explicit integration methods:

- **Euler** remains the default for `chaos_engine_state_step`,
  `chaos_engine_state_weave_frame`, scheduler hints, and legacy wrappers.
- **RK4** is opt-in through `chaos_engine_state_step_ex` and
  `chaos_engine_state_weave_frame_ex`. It performs four derivative
  evaluations per step and is intended for consumers that choose numerical
  accuracy over the lower cost of Euler.

Both methods retain the same finite-input and coordinate bounds. The absolute
step size must not exceed 0.01. RK4 is not enabled in the crawler scheduler
path and must not be substituted there without workload-specific benchmarking.

Lorenz parameters must be finite, sigma and beta positive, and absolute rho
no greater than 1,000; sigma and beta are capped at 1,000. State coordinates
must be finite and have absolute value no greater than 1,000,000.

Invalid caller-owned state is reinitialized to the documented defaults and the
step is rejected. Invalid step sizes or integrator values reset coordinates
and return an error. Invalid reseed parameters are rejected transactionally
without changing the active instance. The scheduler signal remains mapped to
a finite bounded value in [-1, 1].

## Checkpoint and restore

`ChaosEngineSnapshot` captures a validated copy of one caller-owned
`ChaosEngineState`, together with a snapshot version and structure size.
Restore checks both metadata fields and validates every state coordinate and
parameter before changing the destination. Failed restores leave the
destination unchanged.

The snapshot covers the Lorenz coordinates and parameters only. It does not
capture scheduler thread rotation seeds, caller-selected integrator policy,
external time-step sequences, or diagnostics counters. To reproduce a run,
the caller must restore the snapshot and continue with the same ordered
integrator choices and time steps. Replay is expected to match within the same
floating-point implementation and execution environment; bit-for-bit results
across different architectures, compilers, or floating-point modes are not
guaranteed.

The C snapshot is an in-memory ABI structure, not a portable wire or disk
format. Do not persist or transmit its raw bytes as a cross-version or
cross-platform format. Applications needing durable checkpoints should encode
the version and numeric fields explicitly, define byte order and floating-point
representation, and protect the serialized data according to their trust
boundary. The snapshot structure itself is not a cryptographic integrity
mechanism.

## Optional diagnostics

Pass a caller-owned `ChaosEngineDiagnostics` pointer to the extended step or
frame API to count Euler steps, RK4 steps, rejected steps, state recoveries,
and numerical failures. Counters saturate rather than wrapping. Pass a null
pointer to omit diagnostic counter updates; the standard scheduler and legacy
wrappers do so. Diagnostics state is independent and must not be concurrently
mutated by multiple callers without external synchronization.

## API usage

The extended APIs are additive. A caller can select RK4 and collect diagnostics
without changing the default Euler path used by existing consumers:

```c
ChaosEngineState state;
ChaosEngineDiagnostics diagnostics;
ChaosEngineSnapshot checkpoint;

chaos_engine_state_init(&state);
chaos_engine_diagnostics_init(&diagnostics);

/* Opt in to RK4 for this stream. */
if (chaos_engine_state_step_ex(&state, 0.001, CHAOS_INTEGRATOR_RK4,
                               &diagnostics) == 0 &&
    chaos_engine_state_snapshot(&state, &checkpoint) == 0) {
    /* Restore validates metadata and state before committing the copy. */
    if (chaos_engine_state_restore(&state, &checkpoint) == 0) {
        /* Continue with the same integrator/time-step sequence. */
    }
}
```

## Scheduling integration

YuKKi-OS uses the signal only after measured lane load and CPU-weighted
capacity produce an exact tie. The signal cannot override queue pressure,
NUMA-locality policy, global concurrency limits, deadlines, or explicit
placement. It does not run in fetch, parsing, extraction, WASM, or Math Fabric
kernels.

The feature remains disabled by default. Each OS thread owns its Lorenz state
and receives a rotation seed once, on first use. The shared atomic counter is
therefore absent from the repeated tie-breaking path. A single candidate
returns immediately without advancing the attractor.

No broker operation, queue, allocation, background task, protocol field, or
additional network hop is introduced by this feature.

## Replayable scheduler contexts

`ChaosSchedulerContext` is an additive, caller-owned scheduler stream. Create
it with an explicit 64-bit rotation seed, use it only when selecting among
equally ranked lanes, and checkpoint it when a reproducible scheduling trace
is required. The context holds its own Lorenz state and seed; it does not use
thread-local storage, a shared registry, a lock, or an atomic counter.

`ChaosSchedulerCheckpoint` is a versioned field-based value containing the
six numeric Lorenz fields and rotation seed. It derives Serde serialization,
so callers can encode it as JSON or another supported format without dumping
the native C struct's alignment or byte layout. Restore rejects unsupported
versions and invalid, non-finite, or out-of-range numeric state before
returning a context.

`CrawlerNumaAdvisor::acquire_with_chaos_context` is the explicit NUMA
admission entrypoint for a caller-owned context. It applies the context only
when more than one lane has the same measured load/capacity score. The usual
`acquire` method and the existing thread-local opt-in remain available; the
feature remains disabled by default. A context never overrides measured load,
lane capacity, the global semaphore ceiling, deadlines, or explicit placement.

Replay requires the same initial checkpoint, candidate-count sequence,
topology, and admission/load observations. The checkpoint does not capture
external scheduler inputs or concurrent task timing, so it cannot reproduce
an entire distributed crawler execution by itself. Floating-point results
are expected to match in the same execution environment; cross-architecture
bitwise identity is not promised. This is a logical scheduling replay aid,
not a portable guarantee of identical physical NUMA placement.

Example:

```rust
use yukkios::chaos_scheduler::ChaosSchedulerContext;

let mut context = ChaosSchedulerContext::new(0xA11CE);
let checkpoint = context.checkpoint();
let encoded = serde_json::to_vec(&checkpoint)?;
let decoded = serde_json::from_slice(&encoded)?;
let mut resumed = ChaosSchedulerContext::restore(&decoded)?;
let tie_index = resumed.next_tie_index(4);
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Bounded replay traces and drift rejection

`ChaosSchedulerReplayTrace` is an opt-in, caller-owned recorder layered over
`ChaosSchedulerContext`. It stores the initial scheduler checkpoint, a
caller-defined topology fingerprint, and an ordered bounded sequence of
`(candidate_count, observation_fingerprint, selected_index)` events.
Recording is explicit and may allocate; the default scheduler path, legacy
thread-local wrapper, and `CrawlerNumaAdvisor::acquire()` do not create or
consult traces.

The caller must compute fingerprints from canonical, versioned inputs. A
topology fingerprint should cover stable topology identity relevant to lane
construction (for example sorted NUMA node IDs and CPU membership), not raw
structs, pointer values, discovery ordering, or transient load. Each
observation fingerprint should cover ordered candidate identities and the
measured score/capacity observations used to establish the tie. These
fingerprints are compatibility checks, not cryptographic integrity checks.
Do not hash timestamps or task completion timing when the goal is logical
admission replay.

`begin_replay` rejects a topology mismatch and invalid initial checkpoint.
`replay_next` verifies candidate count and observation fingerprint before
staging the Chaos state transition; a failed event check or decision mismatch
does not advance the replay cursor or mutate its state. Reordered or missing
observations therefore fail explicitly rather than being silently treated as
a valid replay. Traces are capped at
`CHAOS_SCHEDULER_MAX_REPLAY_EVENTS` events; the trace format has its own
version, independent of the checkpoint version.

Example:

```rust
use yukkios::chaos_scheduler::{
    ChaosSchedulerContext, ChaosSchedulerReplayTrace,
};

let mut context = ChaosSchedulerContext::new(0xA11CE);
let mut trace = ChaosSchedulerReplayTrace::new(&context, topology_fingerprint);
let selected = trace.record_next(&mut context, tied_lanes.len(), observation_fingerprint)?;

let mut replay = trace.begin_replay(topology_fingerprint)?;
let replayed = replay.replay_next(
    &trace,
    topology_fingerprint,
    tied_lanes.len(),
    observation_fingerprint,
)?;
assert_eq!(selected, replayed);
```

The API records only the tie decision and caller-supplied fingerprints. It
cannot reconstruct unrecorded lane loads, candidate identities, concurrent
admission timing, or physical memory placement. A caller must supply the same
ordered external observations to replay. The trace is diagnostic/replay
metadata, not a scheduler policy input and not a guarantee of distributed
execution determinism.

## Compatibility and payload terminology

The legacy frame payload transform retains its existing 16-byte XOR-compatible
output for wire compatibility. It is a lightweight payload mask, not
encryption, a cryptographic binding, or a quantum/Pauli operation. Callers
must not rely on it for confidentiality, authenticity, or integrity.

The historical C wrapper signatures, `ChaosSchedulerState` alias, and
`SpatiotemporalFrame` layout remain unchanged. The snapshot and extended
integrator/diagnostics APIs are additive.

## Validation and performance qualification

Run the focused native tests and normal quality gates:

```sh
cargo test --locked chaos_scheduler
cargo test --locked --test test_ffi_bindings
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
```

Run the microbenchmark before enabling the tie-breaker in a production
workload:

```sh
cargo bench --bench chaos_scheduler_benchmark
```

The benchmark compares a round-robin index reference, the thread-local
compatibility wrapper, and caller-owned contexts across several candidate
counts. It separately measures context creation, checkpoint copy, restore,
and JSON round-trip. It is a microbenchmark, not a crawler throughput claim. Qualification must also measure end-to-end pages/second,
lane utilization, P50/P95/P99 admission latency, and CPU time with the feature
disabled and enabled on the target topology. Keep the feature disabled unless
the measured workload shows a repeatable benefit without a tail-latency
regression.

Adversarial tests and microbenchmarks cover malformed/unknown checkpoint
versions, non-finite state, failed-restore isolation, zero/one-candidate no-op
behavior, and measured-lane-priority preservation. Rejection benchmarks assert
the exact restore error rather than silently counting any failure as success.

## Current limitations

- The legacy process-global compatibility instance remains single-owner;
  callers needing concurrent frame streams must allocate separate
  `ChaosEngineState` objects.
- The scheduler primitive is a tie-break signal, not an adaptive control
  system. It does not learn from throughput or predict lane cost.
- `ChaosEngineSnapshot` remains an in-memory engine-state ABI snapshot and does not include scheduler rotation state. Use `ChaosSchedulerCheckpoint` for the versioned, field-based scheduler checkpoint and 64-bit rotation seed; replay still depends on matching external admission observations and does not promise cross-architecture bitwise identity.
- No SIMD, GPU, NPU, quantum, or Math Fabric acceleration is implemented.
- The microbenchmark does not replace full crawler and system-level
  qualification.


## Advisory workload descriptors

The additive `chaos_descriptor` module parses bounded `chaos://v1/` workload
strings into typed descriptors and advisory heuristic profiles. It is separate
from the Lorenz engine and the tie-breaking path: descriptor preferences do
not override measured load, capacity, deadlines, affinity, or backend
eligibility, and do not change the existing Chaos decision sequence.

See [Chaos Heuristic Workload Descriptors](CHAOS_HEURISTIC_DESCRIPTORS.md)
for the grammar, limits, API, validation behavior and current implementation
boundary.


## Application use-case guidance

The scheduler's most defensible use cases are those with multiple candidates already equivalent under the application's hard policy: scientific parameter-sweep workers, eligible heterogeneous execution lanes, repeatable contention experiments, NUMA admission ties, and bounded analysis pipelines. In each case, keep task semantics, numerical inputs, security policy and hard resource checks outside the Chaos Engine. Compare against the existing scheduler and round-robin on identical traces before enabling the feature.

The separate [Chaos Scheduler application-domain roadmap](CHAOS_SCHEDULER_RESEARCH.md) describes proposed distributed-science, CPU/GPU/NPU, anti-herding, resilience, digital-twin, multi-agent, NUMA, Daybreak execution-optimization and multivariate finance/environmental experiments. Those domains are research proposals, not claims of completed production integrations. In particular, Daybreak remains the security-analysis authority; Chaos may only be evaluated as an optional execution-lane ranking aid and must not change security findings, scan coverage or authorization.


## Conditional pruning and permutation recovery

The additive, opt-in conditional pruning and bounded ELSE/WHILE recovery API is documented in [Conditional Chaos Pruning](CHAOS_CONDITIONAL_PRUNING.md). It runs only when ordinary pruning has no immediately selectable candidate; it preserves hard rejection, uncertainty/defer semantics, caller-owned replay state, and explicit no-feasible-schedule outcomes. It is an allocating slow path and does not change ordinary scheduler timing or dispatch.


## Extensible bounded case dispatch

The additive case registry provides an opt-in, frozen set of workload-case descriptors. It resolves a unique highest-priority match and adapts the evaluator result to the existing conditional-pruning decisions. Unknown, ambiguous, and over-budget dispatches remain explicit non-eligible outcomes. The registry does not invoke Chaos or alter candidate ranking; Chaos remains downstream and limited to eligible equivalent candidates. See [Bounded Chaos Case Dispatch](CHAOS_CASE_DISPATCH.md) for limits, lifecycle, and validation requirements.
