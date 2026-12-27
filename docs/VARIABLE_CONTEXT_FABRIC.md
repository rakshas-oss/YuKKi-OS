# Variable Context Fabric (VCF), Phases 1–10

> **Plain-language guide:** The Variable Context Fabric (VCF) keeps metadata about registered variables and their relationships. It does not independently grant permission or guarantee physical placement. See the [glossary of abbreviations and terms](GLOSSARY.md).

VCF is an opt-in native Rust API for metadata about registered runtime variables.
It does not instrument primitive variable access, store payloads, discover
hardware or alter the existing scheduler. Explicit adapters can project advisory
context into scheduling and broker requests.

For a function-level walkthrough assembling the existing APIs, including a CPU-only example, composed Wasm functions and the optional reserved BRK2 lifecycle, see [Hypercompiler how-to](HYPERCOMPILER_HOWTO.md). This is an orchestration pattern, not a standalone compiler. The source baseline is [Phase 10 merge `ed60a3b2`](https://github.com/rakshas-oss/YuKKi-OS/commit/ed60a3b2f4b1bf9f1b42c7b727c6046a71adff3a); the VCF phases postdate the published v6.30.0 tag.

**Boot preparation extension:** merged [PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) adds an opt-in startup consumer of these existing VCF APIs in the v6.33.0 candidate. See [how to hypercompile on boot](HYPERCOMPILE_BOOT_HOWTO.md) for local recipe caching, offline startup and explicit bridge delivery. Phases 1–10 described below remain the underlying function-level contract.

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
  allocation. Phase 2 adds fixed-size provenance and override storage per slot. The per-registry read/write lock may contend; no lock-free or
  hard-real-time guarantee is made.

## Reuse and policy boundary

`ContextMetadata` uses the existing `WorkerClass` and
`AcceleratorPreference` types. The optional preferred NUMA node is only a
preference, consistently with `WorkerDirective`. Actual residency evidence
remains the responsibility of the existing page-memory verification path.
`BackendPolicy`, authorization, sandboxing, measured resource availability and
admission checks remain authoritative. The context mask describes mutable,
distributed, recursive and sensitive metadata; it grants no permissions.
Unknown mask bits are rejected. The caller's lineage ID remains an opaque
annotation; live dependency identity is maintained separately.

The registry is a trusted, process-local library object, not an authentication
mechanism. Owner and scope IDs are labels, not proof of principal identity.
Do not expose registry access to untrusted guests, treat a context flag as an
access check, or accept handles across process or wire boundaries. No phase defines serialization or protocol changes.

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

## Phase 2: live dependency traversal

A root is created with `register`. A child is created with
`derive(parent_handle, overrides)`, and may itself become a parent.
A relationship is single-parent and within one registry (owner/scope).
No reparenting, arbitrary graph mutation or cross-registry edges are accepted.

- `snapshot` preserves Phase 1's cached O(1) behavior. For a derived
  context it returns metadata recorded at registration or its last local
  update; it deliberately does not claim ancestor freshness.
- `snapshot_with_lineage` also returns the historical parent generation
  and edge depth.
- `resolve_live` follows the current parent registration through to the
  root under a single read lock, then applies overrides root-to-leaf.
  The result contains the resolved leaf metadata and the exact current
  generations of every dependency, leaf first. The result can become
  stale immediately after the lock is released; it is not a payload lease
  or a transactional authorization.
- A parent's current generation may change without breaking a child
  reference. Removal is different: stable registration generations prevent
  a reused slot from impersonating the former parent. Resolution fails
  with `DependencyGone` until the caller creates a new valid chain.
- `update_overrides` replaces the local override set and advances the
  child's generation. Omitted fields inherit live values; nested options
  allow explicit clearing of optional fields. Existing `update` applies
  a full local replacement (all fields become overrides), leaving the
  dependency edge intact. Root update semantics are unchanged.
- Derived masks always include RECURSIVE. SENSITIVE is propagated from
  live ancestor metadata and is sticky once recorded in a derived entry's
  cached metadata; the other descriptive bits inherit unless overridden.
  A transient sensitive reading alone does not mutate that cache. These
  attributes never grant access, establish physical residency, or override
  authoritative scheduling/security policy.

Traversal is iterative and bounded at 32 edges (33 registrations). Strictly
older parent registration identity and depth checks prevent cycles; broken
or malformed dependencies fail closed. Each resolution uses fixed stack
storage and no per-call heap allocation, with O(depth) time and a bounded
read-lock duration in number of steps, not a hard real-time latency guarantee.
There are no reverse edges, fan-out notifications, multi-parent DAGs, or
automatic migration. The caller explicitly requests live resolution, so
existing crawlers and the Chaos Engine remain outside this path.

```rust
# use yukkios::variable_context::*;
# use yukkios::chaos_descriptor::AcceleratorPreference;
# use yukkios::worker_policy::WorkerClass;
# fn example() -> Result<(), Box<dyn std::error::Error>> {
let registry = VariableContextRegistry::new(64, 1, 7)?;
let metadata = ContextMetadata {
    type_id: 1,
    lineage_id: None,
    mask: ContextMask::SENSITIVE,
    worker_class: WorkerClass::Throughput,
    accelerator: AcceleratorPreference::Auto,
    preferred_numa_node: None,
};
let root = registry.register(metadata)?;
let child = registry.derive(root, ContextOverrides::default())?;
let updated = registry.update(root, ContextMetadata { type_id: 2, ..metadata })?;
let live = registry.resolve_live(child)?;
assert_eq!(live.context.metadata.type_id, 2);
assert_eq!(live.path(), &[child, updated]);
# Ok(())
# }
```

## Phase 3: context-aware scheduling (explicit opt-in)

`variable_context_scheduling::ContextSchedulingPlan` is an admission-boundary
adapter. It is not called by existing crawler, scheduler or broker paths.

1. Supply a current variable handle, the caller-authorized `WorkerDirective`
   and the runtime-discovered `NumaTopology`. `prepare` calls
   `resolve_live` exactly once, validates the directive, and fills a missing
   preferred NUMA node only when the topology identifies a CPU-bearing node.
2. Supply a bounded slice of live `ChaosPlacementCandidate` values and the
   current `BackendPolicy`. The caller must already have applied all hard
   constraints: availability, deadlines, affinity, capacity, security,
   retry safety and workload compatibility. The adapter also rejects
   non-CPU candidates when the backend policy forbids accelerators or the
   authoritative directive is ExactCpu.
3. `ties` scans at most 256 candidates with fixed storage, no allocation
   and no registry access. The lowest measured baseline cost always wins;
   only exact minimum-cost ties may be narrowed by the number of mismatched
   locality and accelerator preferences. Both preferences are advisory,
   weighted equally; unknown NUMA preference contributes no mismatch.
   Ineligible candidates never enter the result. The original input order
   is retained for remaining ties.
4. `check_current` explicitly resolves the variable again to detect
   changes to any dependency generation before dispatch. A changed leaf
   or missing parent is a dependency error, while a changed live ancestor
   produces StalePlan; discard the plan and prepare a fresh one. The
   caller also must revalidate current resources, topology and policy.
   This is not an atomic admission transaction or a payload lease.
5. `ContextTieSet::select` can use the existing caller-owned
   `ChaosSchedulerContext` for remaining exact ties. Zero/one survivors
   consume no Chaos signal; disabling Chaos picks the first survivor.

The context worker class never replaces the authoritative baseline class;
spatial affinity and deadlines remain unchanged. A NUMA preference is not
placement or residency evidence. Sensitive, recursive and other metadata
flags remain descriptive and grant no permissions. The adapter introduces no
new wire fields, global state, implicit migration or default scheduling
overhead. It deliberately does not implement ADI discovery broadcasts, remote
dispatch, multi-parent graph resolution, or automatic policy decisions.

## Phase 4: heterogeneous broker dispatch (explicit opt-in)

`variable_context_broker::ContextBrokerPlan` reuses the Phase 3 plan and
existing `LifecycleClient` BRK2 dispatch methods. It does not add a wire
schema or dispatch from existing crawler paths.

- Prepare with a caller-authorized directive and a topology only when the
  broker and variable share a known NUMA numbering domain. Otherwise omit
  the topology; inherited locality is not exported. Explicit baseline NUMA
  preferences already authored for that broker remain intact.
- Project against live eligible candidates and policy. The exact cost and
  Chaos tie rules in Phase 3 still apply. Dependency generations are checked
  again before each explicit dispatch, without holding a registry lock across
  network I/O. This is an observation, not an atomic distributed admission.
- The existing BRK2 device preference and worker directive carry only advisory
  placement intent. No registry handle, owner/scope, type, mask, lineage or
  dependency stamps are forwarded. The caller owns the payload and must
  authorize its disclosure. The candidate ID is local bookkeeping, not a
  specific broker worker selector.
- Inference uses the existing BRK2 inference task; compatible CPU/GPU WASM
  modules use the existing WSM1-over-BRK2 task. NPU inference is a separate
  task kind, not a WSM1 accelerator. CPU-only policy and ExactCpu requests
  are rejected by this adapter so callers keep their authoritative CPU route.
- Only explicitly enabled BRK2 clients with numeric loopback endpoints are
  accepted. Loopback is not peer authentication: the operator must establish
  a trusted local broker or authenticated local mTLS proxy using the existing
  deployment practices. The caller retains authorization, resource admission,
  workload compatibility, sandboxing and fallback-safety responsibilities.
- WSM1 dispatch requires zero configured retries; inference already makes
  a single request. Re-prepare and revalidate before intentional retries.
  Broker backend and worker telemetry remain separate from requested hints.
  Missing telemetry is unknown, and a reported fallback is not evidence of
  requested placement. Use this advisory route only for workloads that can
  safely execute on any backend the broker may choose.

## Phase 5: bounded live invalidation (explicit opt-in)

`VariableContextRegistry::new_with_changes` enables a preallocated journal of
1–4096 committed mutations per registry. The default constructor has no journal
and no extra heap allocation. Journal writes share the existing mutation lock;
no callback, dependency reverse-index, background worker, global allocation,
or crawler call is introduced. Each successful register, derive, update,
override update or removal emits exactly one process-local change. Failed
mutations emit nothing. A full journal overwrites its oldest entry rather than
waiting for a reader. Each reader has an independent opaque cursor.

1. Capture `change_cursor` **before** preparing any plans. This subscribes at
   the current tail. Resolve/prepare plans as usual.
2. Poll via `read_changes` with a caller-owned `[Option<ContextChange>]` buffer.
   The returned count identifies the initialized prefix. The cursor advances
   only for copied entries; the rest of the buffer is unchanged. Polling is
   bounded by journal capacity, not registry size or descendant count.
3. For each cached scheduling plan, apply
   `change.invalidates(plan.resolved())`; for broker plans use
   `plan.invalidated_by(change)`. Only an exact previous dependency handle
   matches, including registry identity and generation. A changed root thus
   invalidates plans depending on it without scanning the registry. The caller
   owns its plan collection and may index plans by dependency handle if needed.
   Registration and unrelated mutations do not invalidate existing plans.
4. On `HistoryLost`, discard all plans associated with that cursor, capture a
   new cursor **before** preparing replacements, and repeat. No partial batch is
   returned on loss. Sequence exhaustion permanently disables the journal but
   leaves normal registry mutations and direct resolution intact. Foreign
   cursors and poisoned locks fail closed. No wraparound is permitted.
5. Keep the authoritative generation check before dispatch. Polling is advisory
   and can race with later mutations; it is not a transaction, payload lease,
   authorization, or execution cancellation. Updates to a leaf require the
   caller to obtain its new current handle; removal cannot be repaired by slot
   reuse. Changes and cursors must remain within the trusted registry owner's
   domain; they are not wire fields.

No push or cross-node invalidation transport is introduced. This pull-based
design bounds producer work and lets each caller choose a polling cadence.

## Phase 6: indexed dependency propagation (explicit opt-in)

`variable_context_index::ContextPlanIndex` is a caller-owned, single-consumer
reverse index over exact dependency generations. It borrows one observed
registry and captures its own Phase 5 cursor. Callers keep ownership of actual
plans and payloads. No crawler, existing scheduler or registry writer calls
the index.

- Construct with explicit budgets (up to 4096 plans and 135168 edges).
  Allocation is reserved at construction; each root-to-leaf dependency path
  contributes at most 33 edges. Track a unique local plan ID using
  `plan.resolved()` for either scheduling or broker plans. Tracking revalidates
  the exact path against the registry, including a plan prepared before
  subscription. Duplicate IDs, stale paths, foreign handles and capacity
  failures leave the index unchanged.
- Poll up to 64 changes per call. Sorted edges locate the matching generation
  range with two binary searches. Only matching edges and indexed plan records
  are visited, rather than every cached plan. A single high-fanout change may
  affect up to the whole configured plan capacity. Each plan is invalidated
  and enqueued at most once per tracked lifetime.
- Drain IDs in bounded caller-owned batches; undrained notifications remain
  queued. Removing a plan clears its edges and any pending notification before
  reuse of its ID. Invalidation persists until removal, even after draining.
  Registrations and replayed changes to old generations do not invalidate
  newer plans.
- History loss or another observation error latches a reset-required state.
  Discard **all** associated cached plans before resetting; reset captures a
  fresh cursor and clears index storage without reallocation. If observation
  is exhausted, use direct live validation instead.
- Polling is not a lease or authorization. Retain live dependency checks before
  actual dispatch, and keep records, IDs and events within the trusted local
  registry domain.

Sorted vector insertion/removal may shift entries (bounded by configured edge
and plan capacities), an intentional tradeoff for deterministic allocation-free
polling. No network propagation, implicit plan cache, background threads or
registry write-path changes are introduced.

## Phase 7: selective context rehydration (explicit opt-in)

After an index poll invalidates a plan, the caller can invoke
`ContextPlanIndex::rehydrate_scheduling` or `rehydrate_broker` for its local ID.
No plan is automatically dispatched or retried. The caller must discard the old
plan and replace it with the returned plan.

- Supply the current authoritative worker directive and discovered topology
  on every rebuild. Broker topology may be supplied only for a known shared
  NUMA numbering domain. Actual eligibility, measured costs, backend policy,
  admission, authorization and fallback safety are still evaluated by the
  existing dispatch/selection paths; none is cached by this index.
- Rehydration uses the same original leaf registration, verified by a private
  stable birth stamp saved during live resolution. A leaf update can therefore
  be refreshed without accepting stale handles through ordinary APIs. A removed
  leaf or parent, even if its slot was recycled, fails closed. All live metadata
  and dependency generations are resolved again under one registry read lock.
- Only invalidated IDs can be rebuilt. Unknown IDs, invalid directives,
  dependency loss and known journal loss fail without replacing dependencies.
  A zero-length journal read detects history loss before the rebuild. The
  existing reset requirement still applies.
- Replace only changed generation edges, retaining unaffected edges and other
  tracked plans. Clear the rebuilt plan's invalidation and queued notification
  only on successful preparation. Replay of older updates cannot invalidate
  a new generation. If a new mutation races with rehydration, subsequent
  journal polling can invalidate the new path; direct pre-dispatch validation
  remains mandatory. No registry lock is held across selection or network I/O.

The index stores evidence, not an authorization or payload lease. Rehydration
does not revive a removed registration or guarantee placement; callers must
explicitly track a new registration if appropriate. No automatic retry,
background processing, cross-domain propagation or crawler integration occurs.

## Phase 8: admission reconciliation (explicit opt-in)

`variable_context_admission::reconcile` and
`ContextBrokerPlan::reconcile_admission` connect freshly prepared or
rehydrated plans to caller-authorized live resource observations. No default
runtime or crawler route invokes these APIs.

- Supply the existing `TaskProfile` and `BackendPolicy`, a bounded slice of
  already eligible/ineligible candidates, and CPU/GPU/NPU `BackendGates`.
  Gates express unavailable, ready, soft backpressure or hard backpressure
  (with a nonzero advisory retry interval). They are observations, not leases.
- Revalidate context generations. Select the primary backend using the
  existing policy and reported GPU/NPU presence; ExactCpu directives and
  exact-precision/CPU-only policy remain CPU-only. An accelerator under
  backpressure is present but not ready: return a structured deferred
  decision rather than silently switching backend. An absent accelerator is
  handled by the existing policy, while an unavailable CPU is explicitly
  rejected. No remote backend is inferred.
- For a ready primary, narrow the supplied candidate set to that backend
  without allocation or changing source indices. Only already eligible
  candidates may win. Measured minimum cost and contextual exact ties are
  unchanged within the selected backend; Chaos advances only for remaining
  ties. No eligible candidate returns a structured denial. No automatic retry,
  cooldown timer, reservation or fallback is introduced.
- A ready CPU decision stays on the authoritative local CPU path. A ready
  accelerator is advisory: revalidate resource admission, authorization and
  fallback safety before using the existing BRK2 dispatch methods. Pass the
  selected original candidate as a one-element slice with Chaos disabled to
  avoid a second tie draw. Existing broker dispatch repeats generation and
  transport checks. WSM1 remains CPU/GPU only, NPU inference is separate;
  no broker device preference can guarantee the backend eventually used.

The new adapter does not bypass existing scheduler, broker, deadline or
sandbox decisions. Caller-supplied observations may become stale after
reconciliation; current admission and generation checks remain mandatory.

## Phase 9: bounded local admission reservations (explicit opt-in)

`variable_context_reservation::ContextPermitPool` uses the same Tokio owned
semaphore primitive as existing runtime components. It is bound to one trusted
registry and configured with explicit CPU/GPU/NPU local admission budgets, with
an aggregate maximum of 65536 permits. A zero backend budget prevents local
claims for that backend. Create one pool per resource domain being bounded,
not a separate pool for each request. No global pool or crawler integration
is introduced.

1. Call `try_reserve` for a scheduling plan, or `reserve_admission` for a
   broker plan, using fresh Phase 8 inputs. Check existing policy, pressure,
   exact generation evidence and eligible minimum-cost ties. Attempt a
   nonblocking owned permit acquisition on the selected backend. Denials and
   pool exhaustion are structured errors; there is no waiter queue or automatic
   fallback. Recheck context after acquisition and draw Chaos at most once,
   only when a permit and remaining exact ties exist.
2. A non-cloneable `ContextReservation` holds the permit, the local candidate
   selection, dependency path and authoritative directive. Call `begin` (or
   broker `begin_admission`) with the current plan and new
   `AdmissionObservations` before starting. A changed context/directive,
   backend, pressure, eligible minimum tie or original candidate identity
   rejects and releases the reservation. No second Chaos draw occurs.
   Candidate ordering and IDs must identify the same caller-authorized
   observations; if they change, acquire again.
3. The returned `ActiveContextReservation` owns the permit for the local
   operation lifetime. Completion, drop, errors and cancellation of a task
   actually owning the guard release exactly one permit. A guard can be moved
   into a local async task; no explicit unlock callback is needed. Available
   and in-use counts are instantaneous observations, not atomic cross-backend
   snapshots.
4. CPU reservations stay on the authoritative local CPU route. For a broker
   accelerator route, hold the active guard while using the existing BRK2
   dispatch with the selected one-element candidate slice and Chaos disabled.
   The existing security, generation, payload, worker admission and placement
   checks remain mandatory. A reservation is a **local admission budget for
   requested placement**, not physical GPU/NPU capacity, a payload lease,
   remote cancellation or backend attestation. The broker can report fallback
   and actual worker evidence independently. The caller must ensure fallback
   safety and any separate resource admission, and retain guards for actual
   local work until it stops. Canceling a local task does not prove remote
   termination.

No extra heap allocation occurs on successful acquisition/start beyond
preallocated semaphore state and fixed-size context evidence. This is not an
atomic transaction with registry writers or external resource changes. The
caller must still enforce deadlines, compatibility, authorization and
supervision at execution.

## Phase 10: bounded execution lifecycle coordination (explicit opt-in)

`variable_context_execution::ContextExecutionLedger` tracks only local
observations of an explicitly admitted operation. It preallocates 1–4096
records, including active and retained terminal entries. The caller owns the
ledger within a trusted resource domain; no global ledger, payload, task ID,
context handle, lineage, or remote worker ID is stored or transmitted.

- `track` transfers a Phase 9 active guard and creates an opaque local ticket.
  Full capacity refuses tracking and releases the supplied local permit;
  active/terminal records are never overwritten. Retire terminal entries
  using bounded caller-provided `drain_terminal` buffers. A recycled ticket
  cannot alias its predecessor; foreign and exhausted tickets fail closed.
- `mark_attempted` records entry into the local execution path, not proof of
  transmission. `finish_local` records caller-reported local completion.
  Dropping before attempt records abandoned; dropping after attempt records
  outcome unknown. The owned guard releases local capacity without claiming
  that remote work stopped. No locks are held across I/O or awaits.
- `ContextBrokerPlan::submit_reserved_inference` and
  `submit_reserved_wsm1` consume a reservation plus fresh observations,
  validate plan and transport boundaries, transfer the active guard to
  the ledger, and invoke the existing one-candidate BRK2 path with no second
  Chaos draw. CPU remains local; NPU uses inference, not WSM1; WSM1 retries
  remain prohibited. Existing broker/worker admission and payload checks
  remain authoritative, and no new wire fields are emitted.
- Successful calls return the original execution response, local ticket and
  independent ledger recording result. A broker response records only
  reported backend (known CPU/GPU/NPU, absent or unrecognized) and telemetry
  presence, separate from requested placement. An I/O or execution error
  after attempt is conservatively outcome unknown, with the ticket returned
  in the typed failure. Local cancellation also records outcome unknown if
  recording succeeds. A poisoned ledger fails closed; independent permit
  release still operates. A reported backend is not physical attestation.

Local ledger capacity and local admission capacity are distinct. The caller
must drain retained records and enforce authorization, fallback safety,
deadlines and remote supervision independently. No automatic retry, remote
cancellation, background work or crawler hooks are introduced.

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
wall-clock assertion in the tests. Phase 2 covers live parent updates, local
overrides, recycled parents, foreign handles, depth/capacity limits, cycle
rejection and concurrent generation coherence. Live traversal benchmarks at
depths 1, 8 and 32 measure its opt-in cost. Phase 3 adds eligible-candidate, measured-cost, exact-CPU, disabled
acceleration, stale-ancestor, topology and deterministic Chaos-state tests.
Its microbenchmarks cover admission preparation and allocation-free candidate
scans at 8, 64 and 256 entries. Phase 4 tests cover namespace isolation, stale dependencies, eligibility,
CPU-only admission, BRK2 mode gating and a loopback inference fixture that
checks the existing wire fields and independently reported backend. Its
projection benchmark includes live revalidation and candidate selection at
8, 64 and 256 entries. Phase 5 adds selective replay, journal capacity,
independent cursors, overflow/resynchronization, failed-mutation, sequence
exhaustion and concurrent generation-chain tests. Journal microbenchmarks
compare opt-in and unobserved updates and batches of 8, 64 and 256 changes.
Phase 6 covers fanout, duplicate notification suppression, capacity,
foreign/stale paths, recycled slots, history loss and concurrent batched
polling. Indexed single-target polling is benchmarked at 8, 64 and 256
tracked plans with fixture preparation outside the measured operation.
Phase 7 tests cover ancestor and leaf updates, current directives,
NUMA namespace isolation, removal/recycling, replay, failed preparation and
journal overrun before refresh. Selective rehydration microbenchmarks cover
paths of depth 1, 8 and 32, with preparation and invalidation outside the
measured operation. Phase 8 adds policy precedence, unavailable/pressured backends, exact and
CPU-only paths, candidate bounds, stale/rehydrated contexts and Chaos-state
tests. The existing mock BRK2 inference fixture also exercises reconciliation
before dispatch. Its microbenchmarks cover 8, 64 and 256 candidates.
Phase 9 tests cover capacity and overflow, independent backend claims,
revalidation failures, stale/foreign context, Chaos state, concurrent claims
and cancellation-safe release. The mock BRK2 fixture now holds an active local
permit through the request. Reservation/start/release microbenchmarks span
8, 64 and 256 candidates. Phase 10 adds bounded lifecycle, foreign/recycled tickets, transition
validation, exhaustion, cancellation and mock BRK2 response-evidence tests.
Tracked reservation lifecycle microbenchmarks cover 8, 64 and 256 candidates.
Benchmark figures are not crawler results.

Existing NUMA-aware, production WASM HTTP and Chaos crawlers remain separate
and make no VCF calls. Existing Chaos Engine state, tie-breaking and conditional
pruning are unchanged. No new dependency, feature flag, environment setting,
wire format, or background synchronization is introduced. Future phases should
benchmark any proposed scheduler or crawler integration against unchanged
baselines before enabling it.
