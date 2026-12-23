# Variable Context Fabric (VCF), Phase 1

VCF is an opt-in native Rust API for metadata about registered runtime variables.
It does not instrument primitive variable access, store payloads, discover
hardware, select execution backends, or alter the existing scheduler.

## Ownership and lifecycle

- A caller creates a `VariableContextRegistry` for one trusted owner/scope and
  chooses a capacity between 1 and 65,536. The bound is per registry; the
  trusted caller must also budget registry count and lifetime.
- Registration returns an opaque handle with a registry identity, slot and
  generation. Updates compare the expected handle and issue a fresh generation
  even if the metadata is unchanged. Removal invalidates the handle; slot reuse
  never reuses a generation. Exhaustion fails closed rather than wrapping.
- Snapshots are coherent copies, not leases. They can become stale immediately.
  A caller requiring a mutation must use the expected generation, not a cached
  snapshot. No lock guard or reference into the arena is exposed.
- Registry creation reserves the slot array and free list. Lookups are indexed,
  and registration, update and removal are O(1) with no post-construction heap
  allocation. The per-registry read/write lock may contend; no lock-free or
  hard-real-time guarantee is made.

## Reuse and policy boundary

`ContextMetadata` uses the existing `WorkerClass` and
`AcceleratorPreference` types. The optional preferred NUMA node is only a
preference, consistently with `WorkerDirective`. Actual residency evidence
remains the responsibility of the existing page-memory verification path.
`BackendPolicy`, authorization, sandboxing, measured resource availability and
admission checks remain authoritative. The context mask describes mutable,
distributed, recursive and sensitive metadata; it grants no permissions.
Unknown mask bits are rejected. A lineage ID is opaque; traversal, inheritance,
and recursive resolution are explicitly out of scope.

The registry is a trusted, process-local library object, not an authentication
mechanism. Owner and scope IDs are labels, not proof of principal identity.
Do not expose registry access to untrusted guests, treat a context flag as an
access check, or accept handles across process or wire boundaries. Phase 1
defines no serialization or protocol change.

## Example

```rust
use yukkios::chaos_descriptor::AcceleratorPreference;
use yukkios::variable_context::{ContextMask, ContextMetadata, VariableContextRegistry};
use yukkios::worker_policy::WorkerClass;

let registry = VariableContextRegistry::new(1024, 1, 7)?;
let metadata = ContextMetadata {
    type_id: 42,
    lineage_id: None,
    mask: ContextMask::MUTABLE,
    worker_class: WorkerClass::Throughput,
    accelerator: AcceleratorPreference::Auto,
    preferred_numa_node: Some(0),
};
let handle = registry.register(metadata)?;
let snapshot = registry.snapshot(handle)?;
assert!(snapshot.metadata.mask.contains(ContextMask::MUTABLE));
let updated = registry.update(handle, metadata)?;
registry.remove(updated)?;
# Ok::<(), yukkios::variable_context::ContextError>(())
```

## Validation

```sh
cargo test --locked --lib variable_context
cargo bench --locked --bench variable_context_benchmark
```

Unit tests exercise mask validation, hard capacity, slot reuse, cross-registry
isolation, generation exhaustion, concurrent compare-and-replace and snapshot
consistency, and fixed-capacity churn. The Criterion benchmark compares copied
snapshot access with indexed registry lookup plus filtering, and measures
updates and slot recycling at multiple full-arena capacities. There is no
wall-clock assertion in the tests. Benchmark figures are not crawler results.

Existing NUMA-aware, production WASM HTTP and Chaos crawlers remain separate
and make no VCF calls. Existing Chaos Engine state, tie-breaking and conditional
pruning are unchanged. No new dependency, feature flag, environment setting,
wire format, or background synchronization is introduced. Future phases should
benchmark any proposed scheduler or crawler integration against unchanged
baselines before enabling it.
