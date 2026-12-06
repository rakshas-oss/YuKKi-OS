# Classical Chaos Engine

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

The current implementation uses a bounded, fixed Euler step:

- Scheduler tie-break step: 0.001.
- Legacy frame step: caller supplied, with absolute value no greater than 0.01.
- Lorenz parameters: finite values, positive sigma and beta, and absolute rho
  no greater than 1,000; sigma and beta are capped at 1,000.
- State coordinates must be finite and have absolute value no greater than
  1,000,000.

Invalid scheduler state is reset to the documented default Lorenz parameters
and initial coordinates. Invalid caller-owned step input resets that instance's coordinates; invalid
state is fully reinitialized. Invalid reseed parameters are rejected
transactionally without changing the active instance. Legacy wrapper step
errors retain the historical coordinate-reset behavior. The scheduler signal is mapped to a finite bounded value in
[-1, 1].

The Euler integrator is intentionally retained for this scheduler-facing
signal: it is inexpensive and only runs when the crawler has multiple NUMA
lanes with exactly equal normalized active-load scores. This is not a claim
that Euler integration is suitable for high-accuracy scientific simulation.
A future scientific/numerical API would need an explicit integrator and
accuracy contract rather than silently changing this scheduler primitive.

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

## Compatibility and payload terminology

The legacy frame payload transform retains its existing 16-byte XOR-compatible
output for wire compatibility. It is a lightweight payload mask, not
encryption, a cryptographic binding, or a quantum/Pauli operation. Callers
must not rely on it for confidentiality, authenticity, or integrity.

The C function signatures and `ChaosSchedulerState` layout remain unchanged
by the hardening work. The new bounds are defensive runtime constraints.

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

The benchmark compares the tie-break path with deterministic first-candidate
selection for a four-lane exact tie. It is a microbenchmark, not a crawler
throughput claim. Qualification must also measure end-to-end pages/second,
lane utilization, P50/P95/P99 admission latency, and CPU time with the feature
disabled and enabled on the target topology. Keep the feature disabled unless
the measured workload shows a repeatable benefit without a tail-latency
regression.

## Current limitations

- The legacy process-global compatibility instance remains single-owner;
  callers needing concurrent frame streams must allocate separate
  `ChaosEngineState` objects.
- The scheduler primitive is a tie-break signal, not an adaptive control
  system. It does not learn from throughput or predict lane cost.
- No SIMD, GPU, NPU, quantum, or Math Fabric acceleration is implemented.
- The microbenchmark does not replace full crawler and system-level
  qualification.
