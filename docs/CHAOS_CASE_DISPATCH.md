# Bounded Chaos Case Dispatch

**Status:** Additive, opt-in API. This module classifies candidate workload
conditions and adapts the result to the existing conditional-pruning model.
It is not a scheduler, admission controller, plugin runtime, or execution
engine.

## Contract

A caller registers a finite set of `CaseDescriptor` values, then freezes the
registry before sharing it with scheduling workers. Registration is a
control-plane operation; evaluation is read-only.

A case matches when its workload class agrees with the input and every
required capability bit is present. The dispatcher selects only a unique
highest-priority match. Equal highest priorities are reported as ambiguous;
they are not resolved by registration order or Chaos.

The initial hard limits are:

- 128 registered cases per registry;
- 8 matching cases examined per candidate;
- explicit caller-owned candidate and evaluation budgets remain the caller's
  responsibility;
- no runtime case registration after freeze.

The match limit counts all matching descriptors, not only descriptors tied
for highest priority. This prevents a large set of lower-priority cases from
creating unbounded evaluation work.

## Pruning adapter

The selected case evaluator returns one of:

- `Eligible`
- `FallbackEligible`
- `Defer`
- `HardReject`

These map directly to the existing `PruneDecision` values. Unmatched,
ambiguous, and over-budget dispatch outcomes remain distinct outcomes; none
is silently converted to eligibility or hard rejection. Callers should
preserve uncertainty and choose a conservative defer/retry path.

The dispatcher does not call `ChaosSchedulerContext` and does not alter
`recover_with_bounded_permutations`. If the caller subsequently invokes
bounded recovery, the existing 256-candidate and 8-round limits still apply.
Chaos remains limited to ordering equivalent candidates after hard
eligibility checks.

## Concurrency and lifecycle

Build and populate a registry on a control-plane path. Call `freeze` before
sharing it. Frozen registries have no mutation API and can be evaluated
through shared references. Evaluator closures are supplied by the caller;
they should be deterministic, bounded, side-effect-free, and must not perform
I/O or block.

The current API returns `Unmatched` if evaluated before freeze. This is a
fail-closed lifecycle rule, not an eligibility decision.

## Example

```rust
use yukkios::chaos_case_dispatch::{
    CaseDescriptor, CaseEvaluation, CaseInput, CaseRegistry, WorkloadClass,
};

let mut registry = CaseRegistry::new();
registry.register(CaseDescriptor {
    id: 10,
    priority: 100,
    workload_class: WorkloadClass::Accelerator,
    required_capabilities: 0b0011,
})?;
registry.freeze();

let input = CaseInput {
    workload_class: WorkloadClass::Accelerator,
    available_capabilities: 0b0111,
};
let result = registry.evaluate(input, |case, _| {
    // Apply workload-specific policy using the supplied immutable snapshot.
    let _ = case;
    CaseEvaluation::Eligible
});
# let _ = result;
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Validation and performance qualification

Focused tests cover freeze lifecycle, duplicate IDs, registration capacity,
priority selection, ambiguity, capability matching, match-budget enforcement,
and preservation of unknown outcomes in the pruning adapter.

Before production integration, compare this registry against a direct
`match` baseline at 1, 8, 32, 64, and 128 registered cases. Measure
P50/P95/P99 dispatch latency, CPU cost, and allocations. Also test under
concurrent read-only evaluation. Do not enable it on the default hot path
unless measurements show no material tail-latency regression.

This API does not yet include observation freshness, dynamic reevaluation,
registry fingerprinting, or replay-trace integration. Those belong to a
separate follow-up after this contract is validated.
