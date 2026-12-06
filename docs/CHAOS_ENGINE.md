# Classical Chaos Engine

The Chaos Engine is a classical numerical subsystem built around the Lorenz
system. It is not quantum hardware, a cryptographic primitive, a load
estimator, or a general-purpose compute accelerator.

## Responsibilities

The engine currently has two distinct interfaces:

- The legacy frame API (\`chaos_engine_init\`, \`chaos_engine_reseed\`,
  \`generate_lorenz_step\`, and \`weave_spatiotemporal_frame\`) maintains one
  process-global state for compatibility with existing frame consumers.
- The scheduler API (\`ChaosSchedulerState\`,
  \`chaos_scheduler_state_init\`, and \`chaos_scheduler_tiebreak\`) operates on
  caller-owned state. It is reentrant when each caller owns a distinct state
  object and does not read or mutate the legacy frame state.

The legacy global frame API is single-owner and must not be called concurrently
without external synchronization. New concurrent consumers should use
caller-owned state rather than sharing the global generator.

## Numerical and safety contract

The current implementation uses a bounded, fixed Euler step:

- Scheduler tie-break step: 0.001.
- Legacy frame step: caller supplied, with absolute value no greater than 0.01.
- Lorenz parameters: finite values, positive sigma and beta, and absolute rho
  no greater than 1,000; sigma and beta are capped at 1,000.
- State coordinates must be finite and have absolute value no greater than
  1,000,000.

Invalid scheduler state is reset to the documented default Lorenz parameters
and initial coordinates. Invalid legacy step input or invalid global state
resets the legacy coordinates to the default origin state. Invalid
initialization/reseed parameters are rejected without changing the active
configuration. The scheduler signal is mapped to a finite bounded value in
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

The C function signatures and \`ChaosSchedulerState\` layout remain unchanged
by the hardening work. The new bounds are defensive runtime constraints.

## Validation and performance qualification

Run the focused native tests and normal quality gates:

\`\`\`sh
cargo test --locked chaos_scheduler
cargo test --locked --test test_ffi_bindings
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
\`\`\`

Run the microbenchmark before enabling the tie-breaker in a production
workload:

\`\`\`sh
cargo bench --bench chaos_scheduler_benchmark
\`\`\`

The benchmark compares the tie-break path with deterministic first-candidate
selection for a four-lane exact tie. It is a microbenchmark, not a crawler
throughput claim. Qualification must also measure end-to-end pages/second,
lane utilization, P50/P95/P99 admission latency, and CPU time with the feature
disabled and enabled on the target topology. Keep the feature disabled unless
the measured workload shows a repeatable benefit without a tail-latency
regression.

## Current limitations

- The legacy process-global frame generator remains single-owner for ABI
  compatibility; it is not a concurrent multi-stream engine.
- The scheduler primitive is a tie-break signal, not an adaptive control
  system. It does not learn from throughput or predict lane cost.
- No SIMD, GPU, NPU, quantum, or Math Fabric acceleration is implemented.
- The microbenchmark does not replace full crawler and system-level
  qualification.
