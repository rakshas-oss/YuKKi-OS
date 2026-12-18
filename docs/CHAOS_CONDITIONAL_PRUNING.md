# Conditional Chaos Pruning and Bounded Permutation Recovery

**Status:** Additive, opt-in YuKKi-OS API. It is a bounded recovery primitive,
not a replacement scheduler or a guarantee that every workload has a schedule.

## Decision model

The caller performs ordinary conditional pruning first:

- **IF / THEN:** evaluate eligibility and retain candidates that pass.
- **ELSE:** classify remaining candidates as fallback-eligible, deferred/unknown,
  or hard-rejected.
- **WHILE:** only when no candidate is immediately selectable, the caller may
  invoke bounded permutation recovery over the original candidate set.

The evaluator returns one of four explicit decisions:

| Decision | Meaning |
|---|---|
| `Eligible` | All hard checks passed; may be selected immediately. |
| `FallbackEligible` | Permitted only as an explicit fallback after recovery rounds. |
| `Defer` | Evidence is missing or uncertain; do not silently prune it. |
| `HardReject` | A hard policy, capability, deadline, or resource check failed. |

A preference mismatch must not be represented as `HardReject`. Keep soft
preferences separate from hard eligibility.

## Bounded permutation recovery

`recover_with_bounded_permutations` is called explicitly on the ELSE path.
It permutes candidate indices using a caller-owned `ChaosSchedulerContext`,
then re-evaluates candidates in that order. Each candidate is visited at most
once per round; duplicate visits within a round are impossible.

Limits are fixed by the module:

- at most 256 candidates per invocation;
- at most 8 permutation rounds;
- caller may request fewer rounds;
- empty inputs, zero rounds, and oversized candidate sets return
  `InvalidInput`.

The implementation allocates a temporary index vector per round. It is
therefore an explicit recovery slow path, not part of the ordinary admission
or hot scheduling path. Do not enable it on latency-sensitive paths without
benchmarking. Repeated rounds are useful only when the evaluator can observe
changing external conditions; with a pure, static evaluator, another
permutation cannot change feasibility.

## Outcomes and safety

- `Selected { fallback: false }`: a candidate passed all hard checks.
- `Selected { fallback: true }`: no fully eligible candidate was found, no
  deferred candidate remained, and a caller-approved fallback was available.
- `Deferred`: at least one candidate remains uncertain and no fully eligible
  candidate was found. The caller must preserve/revisit that work.
- `NoFeasibleSchedule`: all candidates were hard-rejected. Do not fabricate a
  schedule or bypass the rejecting policy.
- `InvalidInput`: bounds or invocation parameters were invalid.

Hard checks must be re-evaluated by the caller's callback on every visit.
This helper does not authorize work, override resource ceilings, waive
deadlines, bypass NUMA/affinity constraints, or alter Daybreak security policy.
It does not dispatch tasks. The caller remains responsible for atomic
admission after selection and for handling a race between evaluation and
admission.

The context is caller-owned and checkpointable using the existing
`ChaosSchedulerContext` checkpoint API. For replay, record the candidate
identity/order, topology and canonical external observations alongside the
context checkpoint; the context alone cannot reproduce those inputs.

## Example

```rust
use yukkios::chaos_pruning::{
    recover_with_bounded_permutations, PruneDecision, RecoveryOutcome,
};
use yukkios::chaos_scheduler::ChaosSchedulerContext;

let candidates = [/* caller-owned eligible candidate descriptions */];
let mut chaos = ChaosSchedulerContext::new(0xBC_A1);

let outcome = recover_with_bounded_permutations(
    &candidates,
    &mut chaos,
    3,
    |candidate| {
        // Recheck hard policy, capability, capacity and deadline constraints.
        // Return Defer if required evidence is missing or stale.
        let _ = candidate;
        PruneDecision::HardReject
    },
);

match outcome {
    RecoveryOutcome::Selected { candidate_index, fallback } => {
        // Revalidate/atomically admit before dispatch.
        let _ = (candidate_index, fallback);
    }
    RecoveryOutcome::Deferred => { /* retain for a later admission attempt */ }
    RecoveryOutcome::NoFeasibleSchedule => { /* explicit no-schedule result */ }
    RecoveryOutcome::BudgetExhausted | RecoveryOutcome::InvalidInput => {
        /* bounded recovery did not produce a selection */
    }
}
```

## Validation

Focused tests cover eligible selection, full-round fallback delay, uncertainty
preservation, all-hard-reject behavior, and input/round bounds. Qualification
must additionally benchmark the recovery path against ordinary pruning and
fixed/round-robin ordering, measuring evaluations, allocation cost, decision
latency and end-to-end admission tail latency. The default scheduler path
remains unchanged.
