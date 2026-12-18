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

## Validation and next research step

Unit tests cover parsing, profile derivation, field-order equivalence,
defaults, unknown extensions, duplicate keys, invalid values, non-finite
confidence, byte limits and field-count limits.

The next stage is a separately benchmarked adapter from typed profiles to
candidate preference scoring. That adapter must preserve hard eligibility
checks and ordinary ranking, keep the current Chaos tie-breaker tie-only, and
compare decisions against a no-descriptor baseline. It must not be described
as an implemented capability until those integrations and tests exist.
