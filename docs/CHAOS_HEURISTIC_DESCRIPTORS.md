# Chaos Heuristic Workload Descriptors

**Status:** Implemented parser and advisory-profile foundation. Runtime placement
integration, learned heuristics, and performance benefit are not claimed.

## Purpose

A Chaos descriptor is a compact, versioned string representation of workload
intent. YuKKi-OS parses it into typed fields and derives an advisory
`ChaosHeuristicProfile`. The descriptor is an input format, not an executable
instruction and not a placement decision.

The first version is intentionally isolated from the existing Lorenz engine
and Chaos Scheduler tie-breaking path.

## Format

```text
chaos://v1/eigensolver?matrix=sparse&size=large&locality=prefer-local&accelerator=auto&latency=balanced&confidence=0.92
```

The path segment is a workload identifier. Version 1 recognizes:

| Field | Accepted values | Default | Meaning |
|---|---|---|---|
| `matrix` | `sparse`, `dense` | unspecified | Workload matrix shape |
| `size` | `small`, `medium`, `large` | unspecified | Author-supplied coarse size class |
| `locality` | `any`, `prefer-local` | any | Advisory NUMA locality preference |
| `accelerator` | `auto`, `cpu`, `gpu`, `npu`, `none` | auto | Requested backend preference |
| `latency` | `throughput`, `balanced`, `low-latency` | balanced | Optimization objective |
| `confidence` | finite number in [0, 1] | 1.0 | Author-supplied confidence |

Keys are case-sensitive and each key may appear only once. Unknown extension
keys are ignored after syntax and size validation, and their count is exposed
on the parsed descriptor. This allows forward-compatible producers without
silently accepting malformed known fields.

## Bounds and validation

The parser enforces:

- 2,048-byte maximum encoded descriptor;
- 64-byte maximum workload identifier;
- 64-byte maximum key or value;
- 16 maximum query fields;
- restricted ASCII identifier, key and value characters;
- no empty query segments, duplicate keys, invalid known values, NaN,
  infinity or confidence outside [0, 1].

The parser performs no I/O and does not percent-decode input. Producers should
emit canonical lowercase identifiers and unescaped values. Invalid input
returns a typed error; it does not panic or partially return a descriptor.

## Rust API

```rust
use yukkios::chaos_descriptor::ChaosDescriptor;

let descriptor = ChaosDescriptor::parse(
    "chaos://v1/eigensolver?matrix=sparse&size=large&locality=prefer-local&accelerator=auto&latency=balanced&confidence=0.92",
)?;

let profile = descriptor.heuristic_profile();
assert!(profile.memory_bandwidth_sensitive);
assert!(profile.parallel_candidate);
assert!(profile.prefer_numa_locality);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The resulting profile is typed and serializable. Sparse matrix input currently
maps to a memory-bandwidth-sensitive hint; a large size class maps to a
parallel-execution candidate; and `prefer-local` maps to a NUMA locality
preference. These are simple, transparent rules, not a learned model or a
claim about actual workload behavior.

## Scheduling and safety boundary

A profile is advisory only. It must be intersected with runtime capability,
measured queue pressure, capacity, deadlines, explicit affinity, memory
availability and backend eligibility before a scheduler considers a placement.

In particular:

- `accelerator=gpu` or `accelerator=npu` does not make that device eligible
  and does not force execution on it;
- `locality=prefer-local` does not guarantee physical NUMA placement;
- `confidence` is producer-supplied metadata, not a calibrated probability;
- descriptor parsing does not alter numerical inputs, solver behavior or
  Chaos Engine state;
- the current implementation does not feed heuristic values into Lorenz
  tie-breaking or change the scheduler's existing candidate ranking.

The parser is intended to run at workload admission or control-plane
boundaries, not repeatedly in a scheduling hot path. Consumers should retain
the typed profile rather than reparse the string.



## Candidate-preference adapter

The opt-in `chaos_heuristic_adapter` module converts a typed profile plus
caller-supplied runtime observations into a stable ranking of eligible
candidates. It does not parse strings, inspect hardware, select a worker, or
change the existing scheduler automatically.

The caller supplies, for each candidate:

- an authoritative `eligible` flag after hard policy checks;
- a normalized baseline cost from the existing scheduler;
- NUMA node and CPU/GPU/NPU backend identity;
- memory-bandwidth and parallel capability flags;
- normalized latency and throughput costs.

All cost inputs must be finite and in [0, 1], with lower values better. The
caller also supplies the preferred NUMA node from trusted runtime context.
Only eligible candidates are scored; ineligible entries are omitted even if
their costs are invalid.

The adapter adds a confidence-scaled penalty, with a hard maximum of 0.25:

| Preference | Maximum penalty |
|---|---:|
| Memory-bandwidth capability mismatch | 0.04 |
| Parallel capability mismatch | 0.04 |
| NUMA locality mismatch | 0.06 |
| Accelerator preference mismatch | 0.06 |
| Latency/throughput objective | 0.05 |

The result is sorted by adjusted cost using a stable sort. A confidence of
zero leaves baseline ranking unchanged. Exact ties preserve input order, so
the caller may continue to apply the existing Chaos tie-breaker only to a
genuine tie. Explicit GPU/NPU preferences remain preferences: they do not
make unavailable or policy-ineligible hardware eligible. `accelerator=none`
prefers CPU but does not prohibit other backends.

### Example

```rust
use yukkios::chaos_descriptor::ChaosDescriptor;
use yukkios::chaos_heuristic_adapter::{
    rank_candidates, CandidateBackend, ChaosPlacementCandidate,
};

let descriptor = ChaosDescriptor::parse(
    "chaos://v1/eigensolver?matrix=sparse&size=large&locality=prefer-local&accelerator=auto&confidence=0.9",
)?;
let profile = descriptor.heuristic_profile();

let candidates = [
    ChaosPlacementCandidate {
        candidate_id: 10,
        eligible: true, // Set only after hard policy and capacity checks.
        baseline_cost: 0.35,
        numa_node: Some(0),
        backend: CandidateBackend::Cpu,
        memory_bandwidth_capable: true,
        parallel_capable: true,
        latency_cost: 0.4,
        throughput_cost: 0.3,
    },
    ChaosPlacementCandidate {
        candidate_id: 11,
        eligible: true,
        baseline_cost: 0.30,
        numa_node: Some(1),
        backend: CandidateBackend::Gpu,
        memory_bandwidth_capable: true,
        parallel_capable: true,
        latency_cost: 0.2,
        throughput_cost: 0.2,
    },
];

let ranking = rank_candidates(&profile, &candidates, Some(0))?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

The adapter caps one invocation at 256 candidates and validates profile
confidence and all eligible candidate costs. It returns a typed error for
invalid inputs or allocation failure. It has no global state, locks, I/O,
retry loops or Chaos Engine calls.

### Benchmark and integration boundary

`cargo bench --bench chaos_heuristic_adapter_benchmark` compares baseline
ranking with profile-aware ranking at 8, 32, 128 and 256 candidates. The
benchmark is a microbenchmark only; no performance win is claimed until it
has been run on representative hardware and compared with the scheduler's
actual end-to-end path.

The adapter is exposed as a separate API and is not wired into live crawler,
eigensolver, broker or worker placement. A future integration must normalize
the existing scheduler's baseline costs, populate candidate features from
trusted telemetry, run only at admission/replanning boundaries, and measure
end-to-end overhead and placement quality before enabling it by default.

## Validation and next research step

Unit tests cover parsing, profile derivation, field-order equivalence,
defaults, unknown extensions, duplicate keys, invalid values, non-finite
confidence, byte limits and field-count limits.

The adapter is now implemented as a separate, opt-in candidate-ranking API with unit tests and a Criterion microbenchmark. Live scheduler integration, measured performance results and demonstrated workload benefit remain future work.


## Runtime observation interchange

The native `chaos_runtime_telemetry` module validates the shared
`chaos-runtime-observation/v1` JSON contract before converting Overhauled
execution evidence into adapter candidates. The caller supplies hard
eligibility separately; unverified NUMA residency is never promoted to worker
placement. See the [shared Overhauled schema and contract](https://github.com/rakshas-oss/overhauled/blob/main/docs/CHAOS_RUNTIME_TELEMETRY.md)
and the identical fixture under `tests/fixtures/interop/`.


## Opt-in live scheduler bridge

The native `chaos_live_scheduler` module connects validated runtime
observations to the existing Chaos heuristic adapter and caller-owned Lorenz
tie-break state. A caller supplies a bounded snapshot of observations and
separately computed eligibility. The module does not discover hardware,
estimate capacity, dispatch work, or change broker protocols.

At an admission or replanning boundary:

1. YuKKi-OS performs hard checks (capacity, deadline, sandbox, policy,
   backend availability and affinity) and marks each candidate eligible or
   ineligible.
2. Overhauled supplies observations of actual completed execution attempts.
   Failed, fallback and rejected attempts are omitted from ranking.
3. YuKKi-OS validates the observation, applies the descriptor's advisory
   preferences, and preserves baseline cost as the primary score.
4. The caller-owned Chaos state is consulted only for exact adjusted-cost
   ties. The returned ranking is advisory; the caller still performs the
   authoritative placement/admission operation.

One scheduler instance should be retained per independent scheduling stream.
Its checkpoint can be persisted for deterministic replay. Candidate batches
remain capped at 256, duplicate IDs are rejected, and malformed completed
observations fail closed. The preferred NUMA node must come from current
YuKKi-OS topology context; descriptor input and page-residency evidence cannot
assert physical worker affinity.

This bridge is opt-in and is not yet connected to every broker/crawler/
eigensolver admission path. It must be integrated at a specific caller-owned
admission boundary and benchmarked against that path before default enablement.
