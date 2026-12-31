# Chaos Crawler: distributed data-to-computation research

**Status:** Research and integration plan with an implemented opt-in CPU
numerical reference. **Published release pair (2026-12-25 UTC):** [YuKKi-OS v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) ([`5ec10b38579e`](https://github.com/rakshas-oss/YuKKi-OS/commit/5ec10b38579eb5c47c83b79db16fee99f3a75d2b)) and [Overhauled v1.21.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.21.0) ([`d92e3b8ad937`](https://github.com/rakshas-oss/overhauled/commit/d92e3b8ad9372a7c6b69c9fffee837399e2124ea)) include the opt-in YSP1 CPU numerical reference from [YuKKi-OS #330](https://github.com/rakshas-oss/YuKKi-OS/pull/330) and [Overhauled #173](https://github.com/rakshas-oss/overhauled/pull/173). Earlier paired conformance tested Overhauled revision [`5e2fd392`](https://github.com/rakshas-oss/overhauled/commit/5e2fd3924931812f5bd52981d989809983473ce0); the v6.32.0 workflow pins merged worker revision [`7002c173`](https://github.com/rakshas-oss/overhauled/commit/7002c1738bc007822d36d6f231cc736a7eeeafac). Source publication does not imply full CI or physical multi-host/accelerator qualification. The full live source-to-result pipeline and
physical multi-host/heterogeneous hardware qualification remain open.

**Repository boundary:** YuKKi-OS owns crawler policy, data acquisition,
distributed frontier participation, workload meaning and Chaos Engine
scheduling semantics. Overhauled owns local broker execution, Math Fabric
numerical primitives, accelerator backends and broker-side resource admission.

**Crawler differentiation:** Chaos Crawler is distinct from the NUMA-aware
crawler and the production network-asset WASM HTTP crawler. Their ownership,
allowed data paths, prohibited coupling and regression requirements are
defined in [Crawler Systems Boundaries](CRAWLER_SYSTEMS_BOUNDARIES.md).
The Chaos Crawler consumes explicit structured observations; it does not own
HTTP acquisition or crawler page-memory placement.

## 1. Research objective

Chaos Crawler explores a data-to-computation pipeline in which explicitly
admitted, bounded and provenance-bearing structured observations can feed
multivariate and sparse numerical workloads, including eigensolver
experiments. Candidate research domains include financial time series,
environmental sensor networks, industrial telemetry and other governed
multivariate streams. These are workload domains, not claims that the crawler
provides financial forecasts, causal inference or validated environmental
models.

The research question is not simply whether crawling can be distributed or
whether a sparse kernel can run on a GPU. It is whether the complete path from
source discovery through data preparation, sparse computation and result
publication can scale across nodes and heterogeneous hardware without
sacrificing:

- source and network policy;
- bounded memory, concurrency, queues, retries and execution time;
- numerical validity, convergence reporting and reproducibility;
- the established Chaos Engine tie-breaking behavior;
- crawler throughput and the existing single-worker fast path; or
- truthful reporting of actual execution, transfer and placement outcomes.

The name **Chaos** refers to the existing YuKKi-OS Chaos Engine scheduling
and tie-breaking facilities. It does not mean that numerical results are
randomized, that the eigensolver is a chaotic numerical method, or that
Chaos Engine decisions may change mathematical results. Its role is to
reproducibly diversify equivalent scheduling choices; it does not generate,
normalize or interpret the scientific observations.

### Application use cases and data-domain boundaries

The Chaos Crawler is suited to experiments where a researcher can define a
stable observation schema and preserve source provenance. Examples include:

- **Financial time series:** compare relationships among explicitly selected
  market, macroeconomic or operational indicators; test rolling-window
  covariance/correlation and sparse feature representations. These outputs
  are exploratory statistics, not trading signals or investment advice.
- **Environmental observations:** analyze sensor streams such as temperature,
  air quality, precipitation or water measurements; compare spatial/temporal
  relationships and identify candidate anomalies. Sensor calibration,
  units, sampling gaps and station metadata must be retained.
- **Industrial and infrastructure telemetry:** investigate multivariate
  equipment or network measurements using bounded feature matrices and
  reference-validated numerical routines.
- **Cross-domain experiments:** combine datasets only when timestamps, units,
  sampling cadence, normalization and provenance can be reconciled explicitly.

In every case, Chaos scheduling is a separate experimental variable. It may
rank equivalent eligible workers; it must not alter the observation values,
statistical method, solver initialization, reduction order or acceptance
criteria. Benchmark the numerical pipeline and scheduler independently.

The data workflow does not imply unrestricted web acquisition. The production
network-asset WASM HTTP crawler remains the fetch authority for its own
approved sources, while Chaos Crawler accepts only observations deliberately
selected and normalized under an application dataset policy. Raw HTML is not
silently converted into numerical input.

## 2. Current implementation boundary

The following table separates existing capabilities from the proposed
integration. Status refers to the repository implementation, not a claim of
independent production qualification.

| Area | Current status | Boundary |
|---|---|---|
| Single-worker crawler | Implemented | Existing `Crawler::crawl()` path remains the default. |
| Local multi-worker frontier | Implemented, opt-in | Bounded process-local URL coordination and worker admission. |
| Distributed frontier | Implemented, opt-in | YuKKi workers use Overhauled's mTLS `crawl-fabric/1` lease coordinator. |
| Fetch and extraction policy | Implemented | YuKKi retains URL validation, DNS pinning, robots enforcement, fetch limits and YCR1/YCE1 processing. |
| Sitemap/feed bootstrap | Implemented as opt-in discovery | Registered sitemap/feed acquisition is bounded and policy-controlled; it is not an unrestricted crawl seed source. |
| Chaos scheduling | Implemented | Chaos is a tie-break for otherwise equivalent choices, not an override of measured load, capacity, deadlines or explicit placement. |
| Chaos workload descriptors | Implemented, opt-in | Bounded `chaos://v1/` descriptors express advisory workload preferences; they do not grant capabilities or eligibility. |
| Runtime observation validation | Implemented, native and opt-in | `chaos-runtime-observation/v1` observations are bounded and validated; caller-owned hard eligibility remains separate from telemetry. |
| Live Chaos ranking bridge | Implemented as an opt-in API | Validated completed-execution observations can be ranked with the heuristic adapter; caller-owned Chaos state affects exact adjusted-cost ties only. It does not dispatch or wire itself into every production admission path. |
| Overhauled runtime telemetry producer | Contract and shared fixture defined; production emitter pending | A schema/consumer conformance fixture exists; real producer-side sampling, documented cost normalization and end-to-end runtime telemetry are still required. |
| Multivariate numeric tooling | Implemented foundations | YuKKi has numeric data paths and benchmark-driven datasets; this does not imply automatic conversion of arbitrary pages into matrices. |
| Sparse CSR and CPU Lanczos | Implemented in Overhauled Math Fabric | Bounded CPU reference path with validation, reorthogonalization, residual and convergence reporting. |
| Single-GPU sparse Lanczos | Implemented as optional CUDA path | Device-resident Krylov work; no automatic dispatch or crawler integration. |
| Multi-GPU sparse SpMV | Implemented as opt-in primitives/session | Topology discovery, row partitioning, serialized/concurrent SpMV and persistent session support. |
| Multi-GPU Lanczos | Implemented in Overhauled as a correctness-first, opt-in solver | Uses persistent multi-GPU SpMV, with the Krylov basis and deterministic scalar reductions in bounded host workspace. It is not yet a fully device-resident Krylov implementation; physical multi-GPU runtime qualification remains required. |
| Crawler-to-sparse-workload adapter | Implemented as an opt-in library primitive | `crawler_sparse::build_gram_csr` converts bounded schema-v1 sparse numeric observations into deterministic symmetric Gram-matrix CSR. It does not fetch pages, run in the crawler hot path, or submit to a solver. |
| Multi-node eigensolver coordination core | Implemented initial bounded primitives in YuKKi-OS | `distributed_eigensolver` validates symmetric job envelopes, builds stable weighted CSR row partitions from worker offers, estimates per-node shard/Krylov memory, and performs ordered scalar collectives. The development YSP1 reference path adds authenticated bounded CSR/vector transfer, worker CPU SpMV, global gather, Lanczos iteration and cooperative cancellation. Physical multi-host execution and accelerator qualification remain outstanding. |
| NPU sparse SpMV | Partially implemented in Overhauled; Ethos-U85 adapter merged in Overhauled PR #153 | The shared bounded NpuSpmvExecutor contract and optional Qualcomm QNN HTP matrix-specific quantized SpMV adapter are merged. The opt-in Linux Ethos-U85 matrix-specialized int8 SpMV adapter, Vela bundle packer and calibration-sidecar tooling were merged in Overhauled PR #153; its DRM-enabled build and software-side conformance tests pass. Physical U85 execution, Vela graph correctness, calibration quality and performance remain unvalidated on target hardware. Neither adapter is a full NPU Lanczos solver; host FP64 recurrence/reductions and final residual validation remain. |
| Hermetic Chaos Crawler data-to-result CI benchmark | First CPU reference slice implemented on `bench/chaos-crawler-e2e-ci` | A deterministic admitted-observation fixture is scheduled through the caller-owned Chaos tie-break context, converted by `crawler_sparse::build_gram_csr`, serialized with a content digest, and solved by Overhauled's actual bounded CPU Lanczos implementation. This validates the structured-data-to-eigenpair path; it does not yet time live HTTP fetching, WASM HTML extraction, a remote frontier, or physical accelerators. |

Implementation references:

- [YuKKi-OS distributed crawler frontier](DISTRIBUTED_CRAWLER_FABRIC.md)
- [YuKKi-OS empty-dataspace bootstrap](EMPTY_DATASPACE_BOOTSTRAP.md)
- [YuKKi-OS crawler and WASM processing](WASM_CRAWLER.md)
- [YuKKi-OS crawler page-memory backends](CRAWLER_PLATFORM_PAGE_MEMORY.md)
- [Overhauled Math Fabric and sparse eigensolver](https://github.com/rakshas-oss/overhauled/blob/main/docs/MATH_FABRIC.md)
- [Overhauled distributed crawler frontier contract](https://github.com/rakshas-oss/overhauled/blob/main/docs/CRAWL_FABRIC_V1.md)

For the detailed state of CUDA sparse and multi-GPU APIs, use the Overhauled
Math Fabric document as the implementation authority. In particular, Overhauled now exposes an opt-in multi-GPU Lanczos largest-eigenpair solver on top of its persistent multi-GPU SpMV session. Its current implementation keeps the Krylov basis and scalar reductions in bounded host workspace while the partitioned sparse operator runs across participating GPUs; it is not yet a fully device-resident distributed Krylov implementation. See the Overhauled Math Fabric document for the API and exact execution boundary.

## 3. System architecture and ownership

### 3.1 Data and execution flow

The intended research pipeline is:

1. **Discover sources.** Start from explicit seeds, registered manifests,
   allowlisted sitemaps or feeds. Source discovery remains opt-in and bounded.
2. **Acquire data.** YuKKi workers validate URLs, pin public DNS results,
   enforce robots rules, pace requests and apply per-page and per-worker byte
   and time limits.
3. **Extract and normalize.** Produce bounded structured observations with
   source identity, timestamps, units, schema/version and provenance. Raw page
   HTML is not sent to the broker as a numerical workload.
4. **Validate a dataset.** Reject malformed, non-finite, inconsistent or
   out-of-policy records before numerical preparation. Missing values,
   duplicate observations, unit conversions and time-window rules must be
   explicit domain policy, not implicit solver behavior.
5. **Construct a sparse problem.** The opt-in `crawler_sparse::build_gram_csr`
   adapter consumes newline-delimited schema-v1 numeric observations and builds
   canonical CSR for the symmetric Gram matrix `X^T X`. It sorts feature IDs,
   accumulates in input order, emits row/column-sorted CSR and records the exact
   input digest. It rejects malformed, duplicate, non-finite or over-budget
   input. This is a first explicit numeric representation, not a generic HTML
   or arbitrary-page-to-matrix converter.
6. **Solve.** Overhauled Math Fabric provides local numerical execution and
   supported CPU/GPU paths. A future distributed solver may partition work
   across nodes after its numerical and failure semantics are specified.
7. **Validate and publish results.** Check residuals, convergence, finite
   outputs, provenance and completion status before publishing a result.
   Results carry enough metadata to reproduce the input selection and solver
   configuration.

The crawler frontier distributes URL ownership; it does not distribute
matrix rows, Krylov vectors, reductions or eigensolver state. Those require a
separate, explicitly versioned numerical-work protocol. The merged
distributed_eigensolver module is a planning/reduction foundation only; it
does not alter this boundary.

### 3.2 Responsibility split

**YuKKi-OS**

- source registration, crawl policy and URL-fetch authority;
- local and remote frontier participation;
- page extraction, structured observation preparation and provenance;
- Chaos Engine scheduling and deterministic tie-breaking semantics;
- workload deadlines and high-level job meaning;
- authenticated peer/control-plane coordination;
- bounded WASM processing when explicitly enabled.

**Overhauled**

- local broker admission and worker-class queues;
- Math Fabric operations and sparse numerical primitives;
- supported CPU and accelerator execution backends;
- local device capability and topology discovery;
- device-side allocation limits, synchronization, cancellation and cleanup;
- actual backend and execution telemetry.

The crawler's distributed frontier is coordinated by Overhauled, but
Overhauled does not fetch URLs, enforce robots policy or receive raw page HTML
as part of frontier leasing. Application code may separately submit bounded,
prepared computation through supported broker interfaces; that is not an
automatic crawler-to-eigensolver integration.

## 4. Chaos Engine semantics

Chaos Engine behavior is part of the scheduling contract and must remain
stable while the computational pipeline evolves.

- Chaos may break ties only among choices that are equivalent under the
  existing scheduler's measured criteria.
- It must not outrank queue pressure, capacity, deadlines, explicit affinity,
  resource eligibility or verified placement constraints.
- A deterministic caller-owned scheduler context and checkpoint must retain
  their versioned replay semantics.
- Zero- and one-candidate decisions must retain their existing behavior.
- A solver's initialization, sparse matrix values, reduction order,
  convergence tests and eigenpair selection must not depend on crawler
  scheduling randomness.
- Replaying a crawl scheduling decision is distinct from reproducing a
  numerical result. Numerical reproducibility requires its own dataset,
  solver, backend and reduction metadata.

Any future coupling between crawl admission and compute scheduling must be
opt-in, measured, and isolated from the ordinary crawler path. Do not add a
global lock, broker round-trip, device discovery call or numerical work to the
per-URL hot path.

## 5. Numerical workload contract

The initial numerical target is sparse computation, with symmetric CSR
eigensolver experiments as the first well-defined workload.

### Input requirements

A numerical job should identify:

- dataset and immutable content digest;
- source and observation provenance;
- schema and normalization version;
- matrix dimensions and nonzero count;
- canonical CSR row offsets, column indices and finite values;
- symmetry requirement and validation outcome;
- scalar type and index width;
- solver and initialization configuration;
- workspace and memory ceilings;
- deadline, cancellation token and retry policy.

The adapter must reject malformed CSR, out-of-range or unordered column
indices, invalid row offsets, non-finite coefficients, unsupported matrix
properties and arithmetic overflow before execution.

### Result requirements

A successful result should report:

- requested and actual backend;
- device and node identity where available;
- matrix and dataset digests;
- eigenvalue/eigenvector result and scalar type;
- Ritz residual and convergence state;
- iteration count and termination reason;
- solver configuration and numerical tolerances;
- elapsed time, transfer time and bytes moved where measured;
- memory-budget use and any fallback or rejected placement;
- software, driver and hardware identifiers needed to interpret the result.

A non-converged result must remain explicitly non-converged. Do not silently
promote a partial Ritz estimate to an exact eigenpair.

### Numerical determinism

Stable row ownership and fixed-order result assembly are necessary but do not
by themselves guarantee bitwise-identical floating-point results across
different devices. Parallel reduction trees, fused operations and backend
implementations can change rounding. Define the required level explicitly:
mathematical tolerance, deterministic-within-backend, or bitwise replay.
Never claim cross-vendor bitwise reproducibility without evidence.

## 6. Distributed execution model

Distributed crawling and distributed numerical execution are separate
protocols with different ownership and failure behavior.

The first coordination primitives now live in YuKKi-OS's
`distributed_eigensolver` module. A validated symmetric job envelope carries
the matrix digest, dimensions, Lanczos limits, seed and workspace ceilings.
Worker offers are sorted by node identity and assigned contiguous weighted CSR
row ranges; the planner checks row/nonzero capacity and estimates each shard's
CSR plus Krylov-vector storage. Scalar collective rounds bind contributions to
a job, iteration and reduction phase, reject duplicates/non-finite values, and
sum in stable partition-ID order.

The planning primitives remain local and transport-independent. A separate,
explicitly invoked [YSP1 numerical reference transport](DISTRIBUTED_NUMERICAL_TRANSPORT.md)
adds TLS 1.3 mutual authentication, stateless remote CPU SpMV, bounded
full-vector broadcast/gather, full-reorthogonalized Lanczos iteration,
independent residual verification, a deadline/cancellation fence and a fresh
attempt restart. No automatic crawler or broker path invokes it. The worker
is CPU-only, not physical multi-host or heterogeneous accelerator qualification.

The reference implements versioned authenticated messages, bounded CSR/vector
transfer, per-node and aggregate workspace estimates, cancellation/deadline
fences and whole-attempt restart. Development builds also support
[local coordinator recovery](DISTRIBUTED_NUMERICAL_TRANSPORT.md#resume-an-interrupted-solve).
An admitted standby can replace a primary after a confirmed connection refusal,
replaying the complete round. Production work must qualify actual process and
device allocations, remote preemption and teardown, storage durability, dynamic
repartitioning and broader node/device-loss handling. A failed round never
publishes partial output.

[Paired numerical CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741293065) passed six Rust numerical unit tests and a real two-worker loopback TLS process test (including authentication/identity negative cases and a known eigenpair). [Rustfmt and Clippy](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292635) passed, as did the [separate fixture-to-CPU-eigenpair benchmark](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292611); macOS jobs were cancelled in the broader workflows. These results are correctness/conformance evidence, not physical multi-host, accelerator, production security or measured distributed throughput qualification.

Do not reuse crawler URL leases as numerical task leases. A URL lease
represents permission to fetch a resource; a numerical partition has
different input immutability, memory, retry and aggregation requirements.

For iterative Lanczos, the distributed design must account for repeated
sparse matrix/vector operations, Krylov basis storage, global dot products,
orthogonalization and projected eigensolve. Communication cost can dominate
the arithmetic. Partitioning must therefore be evaluated against the
communication and synchronization cost of the full iteration, not only
nonzero counts or nominal accelerator throughput.

A multi-node solver must not be advertised until numerical partitions,
collective operations, failure semantics and physical multi-node validation
exist.

## 7. Performance principles

The objective is end-to-end throughput, not maximum accelerator utilization
at any cost.

- Preserve the ordinary single-worker crawler path.
- Keep local crawling local; use the remote frontier only when cross-worker
  coordination justifies its lease/control-plane overhead.
- Do not transfer page bodies to Overhauled merely to schedule numerical work.
- Prepare and validate structured data outside the solver's inner loop.
- Reuse resident matrix and device resources across iterative operations where
  the backend API supports it.
- Avoid repeated host/device transfers of Krylov vectors and sparse matrices.
- Use device-resident intermediates when they reduce total cost and remain
  within explicit memory ceilings.
- Compare CPU, single-GPU and multi-GPU execution at the same problem size and
  accuracy requirement.
- Keep accelerator dispatch opt-in until representative crossover evidence
  supports a safe policy.
- Report rejected accelerator placement and CPU fallback rather than
  describing requested placement as achieved placement.
- Avoid adding broker hops, shared hot locks or per-page telemetry work to
  the fetch/extraction fast path.

The current distributed crawler uses bounded URL leases. Its coordinator is
in-memory, lease expiry can lead to at-least-once processing, and worker-side
byte and WASM budgets are not automatically cluster-wide. Side-effecting
processors must be idempotent. These properties must not be described as
durable exactly-once job execution.

## 8. Benchmark and validation plan

Benchmarks should be staged so that a component improvement is not confused
with an end-to-end system improvement.

### A. Crawler baseline

Measure the existing single-worker path and opt-in local/remote frontier
modes on the same controlled source corpus.

Record:

- pages and bytes fetched per second;
- successful, rejected, retried and timed-out pages;
- extraction throughput and queue wait;
- CPU and memory use;
- per-host request pacing and policy outcomes;
- frontier lease latency and coordinator load;
- page-memory evidence where supported;
- effect of worker count and concurrency on tail latency.

Report local and remote modes separately. Remote mode includes lease/control
exchanges; do not compare it to local mode without accounting for that cost.

### B. Dataset preparation

Measure structured-record throughput, validation rejection rates, duplicate
handling, normalization cost, CSR construction time, matrix dimensions and
nonzero count. Preserve source and dataset digests so the numerical benchmark
can be replayed independently of network fetching.

### C. Numerical baseline

Use the bounded CPU CSR/SpMV and CPU Lanczos reference as the correctness
baseline. Compare supported single-GPU Lanczos and the opt-in multi-GPU
Lanczos solver on identical validated symmetric CSR inputs. Record residuals,
convergence, eigenvalue agreement, iterations, median and tail latency,
host/device transfer cost and workspace use. For multi-GPU, clearly label
whether the run is toolkit-only, skipped for lack of hardware, or executed on
physical devices.

### D. Multi-GPU solver and primitives

The opt-in multi-GPU Lanczos solver now exists in Overhauled. Its current
correctness-first execution path reuses persistent partitioned multi-GPU SpMV,
while the Krylov basis, recurrence and deterministic reorthogonalization remain
in bounded host workspace. Validate the solver separately from the underlying
multi-GPU SpMV primitives:

- verify eigenvalue, Ritz residual and reconstructed eigenvector against CPU
  reference results on a documented symmetric CSR suite;
- exercise deterministic repeatability, cancellation, allocation limits,
  device errors and cleanup;
- run on physical systems with at least two visible CUDA devices and record
  topology, interconnect, transfer cost and per-device memory use;
- distinguish toolkit compilation and hardware-test skips from physical
  multi-GPU runtime validation.

The next performance increment is to move Krylov basis segments and
orthogonalization onto devices and reduce deterministic partial scalars, only
after the current host-coordinated path is physically qualified. Do not claim
multi-node numerical execution or a speedup from solver availability alone.

### E. End-to-end experiment

The first CI slice is a hermetic structured-observation-to-eigenpair benchmark.
It generates a bounded, deterministic fixture representing observations that
have already passed source admission, exercises the real caller-owned Chaos
Scheduler only when two admission lanes are exactly tied, invokes
`crawler_sparse::build_gram_csr`, writes the resulting canonical CSR and digest,
and passes that exact CSR file to Overhauled's production CPU Lanczos
implementation. The solver stage validates convergence, residual, finite
eigenvalue and eigenvector normalization. CI uploads separate stage reports
for fixture generation, Chaos admission, CSR construction/serialization and
CPU solve latency. Performance values are diagnostic artifacts, not noisy
hosted-runner pass/fail thresholds.

This first slice is deliberately not described as a live crawl benchmark:
it does not open HTTP connections, execute HTML extraction WASM, coordinate a
remote frontier, execute numerical partitions on remote workers, or publish
through a production job lifecycle. Existing
crawler policy/security tests remain separate. A test-only transport seam must
be designed before deterministic local HTTP fixtures can exercise the actual
fetch path; do not weaken public-address/DNS protections to make CI fixtures
reachable. Physical CUDA, multi-GPU and NPU runs also remain separate and must
report actual backend/device evidence. The next integration increment should
connect the crawler's explicit structured-observation sink to this same
immutable dataset contract, then add hardware-enabled runs where suitable
runners are available.

For every benchmark result, retain both repository commit SHAs, source and
matrix digests, observation/feature counts, worker assignment counts, tie
selection count, solver backend, convergence, residual, iterations and memory
ceilings. Include fetching, normalization, matrix construction, queueing,
transfers, solver execution, result validation and publication only when each
stage is actually part of the measured executable. Report warm/cold runs and
distinguish network-bound, CPU-bound and accelerator-bound phases.

### F. Reproducibility record

Every published result should include:

- source corpus and dataset digest;
- repository commit and build configuration;
- CPU, GPU/NPU and interconnect models;
- OS, compiler, driver and runtime versions;
- matrix dimensions, nonzeros, scalar/index types and sparsity profile;
- solver parameters, tolerance and convergence criteria;
- per-device and aggregate memory ceilings;
- raw benchmark output and repeat count;
- whether hardware was physical, virtualized or simulated.

Modeled energy estimates must be labeled as modeled. Do not report them as
measured power or whole-system energy savings.

## 9. Security and resource safeguards

The crawler and numerical pipeline must preserve the existing trust boundaries.

- Only the native YuKKi host fetches external URLs under allowlist, DNS,
  robots, redirect, pacing, timeout and byte policies.
- A WASM processor receives only bounded input and explicitly granted
  capabilities; it does not gain unrestricted sockets, process creation,
  credentials or filesystem access.
- Distributed frontier workers authenticate to the Overhauled coordinator
  using the existing TLS 1.3 mutual-authentication contract.
- URL leases are fenced and bounded. Lease expiry may cause reprocessing.
- Numerical jobs must authenticate their submitter and participating nodes
  and validate dataset/job identity before accepting results.
- Every matrix, vector, Krylov workspace, staging buffer, queue and transfer
  must have an explicit limit.
- Cancellation must stop new work, drain or safely terminate submitted device
  work, and release resources before reporting completion.
- On allocation, device, node or validation failure, do not publish partial
  output as a successful result.
- A requested NUMA node, accelerator or memory domain is a preference unless
  the relevant backend reports verified evidence.

Do not weaken existing protocol conformance, crawler URL protections, Chaos
Engine semantics or native platform tests to make an integration pass.

## 10. Roadmap and exit criteria

### Phase 1 — document and freeze the workload contract

- Define the structured observation schema and provenance requirements.
- Define deterministic normalization and sparse matrix construction for one
  explicit dataset family.
- Specify job/result metadata, memory ceilings and convergence criteria.
- Keep crawler fetching and numerical execution decoupled.

**Exit:** a fixed input corpus produces a reproducible, validated CSR dataset
with a stable digest and a documented CPU reference result.

### Phase 2 — local crawler-to-numerics adapter

- **Implemented:** add `crawler_sparse::build_gram_csr` for bounded schema-v1
  sparse feature observations and deterministic symmetric Gram-matrix CSR.
- **Remaining:** define the caller-owned observation sink/selection boundary,
  then connect the prepared CSR to a bounded local Overhauled execution bridge.
- Keep conversion outside the per-URL fetch hot path; do not add broker calls,
  matrix construction or accelerator discovery to crawler workers by default.
- Preserve existing crawler defaults and keep numerical work disabled unless
  explicitly requested.

**Exit:** an end-to-end local run produces a validated numerical result with
source digest and solver provenance, without changing default crawler behavior
or adding unbounded queues/copies. The current adapter alone does not meet this
end-to-end exit criterion.

### Phase 3 — single-node heterogeneous solver evaluation

- Compare CPU reference and single-GPU resident Lanczos.
- Define and test accelerator eligibility, fallback and strict-required
  behavior.
- Measure complete API cost, including transfer, synchronization and teardown.
- Keep automatic dispatch disabled until representative crossover evidence
  exists.

**Exit:** repeatable physical-hardware measurements show correctness,
convergence and workload-specific performance boundaries.

### Phase 4 — qualify and optimize multi-GPU Lanczos

- Qualify the implemented opt-in host-coordinated multi-GPU Lanczos solver on
  physical systems with at least two CUDA devices.
- Compare eigenpairs and residuals against the CPU reference across a
  documented symmetric CSR matrix suite.
- Extend fault-injection coverage for cancellation, allocation limits, device
  errors, session teardown and output preservation.
- Profile host/device staging and synchronization before changing the
  execution model.
- Then move Krylov basis segments and orthogonalization onto devices, retaining
  deterministic reduction policy and bounded per-device/aggregate memory.

**Exit:** physical multi-GPU runs match the CPU reference within declared
tolerances, pass resource/failure tests, and publish reproducible transfer,
latency and memory measurements. A device-resident follow-on must demonstrate
its own correctness and measured benefit.

### Phase 5 — multi-node numerical coordination

- **Implemented first increment:** add the transport-independent
  `distributed_eigensolver` job validation, stable weighted CSR row planning,
  per-node shard/Krylov workspace estimates, and ordered scalar collective
  rounds with duplicate/non-finite/missing-contribution rejection.
- **Implemented reference increment (#330 / #173):** authenticated YSP1 and bounded CSR/vector
  transfer to a separate Overhauled CPU worker; explicit global vector assembly,
  coordinator-owned Lanczos and independent residual verification.
- **Reference cancellation/recovery:** absolute deadline, cooperative cancellation,
  fail-closed aggregation and new-attempt restart. The opt-in checkpoint path
  restores complete numerical rounds under the same worker plan.
- Pre-authorized CPU standby replacement handles a confirmed connection
  refusal with full round replay, bounded admission and a fresh attempt ID.
- Qualify persistent shard residency, actual allocation/admission and remote
  device-loss cancellation/reassignment before production.
- Validate heterogeneous node combinations and partial failure behavior.

**Exit:** physical multi-node tests demonstrate correct results, bounded
resource use, authenticated coordination and transparent failure reporting.
The current reference implementation and paired loopback process tests do not meet the physical multi-host exit criterion.

### Phase 6 — cross-vendor and research qualification

- Add additional accelerator adapters only where real kernels and test
  hardware exist.
- Compare vendor implementations using identical datasets and tolerances.
- Publish raw benchmark artifacts, reproducibility instructions and known
  limitations.
- Invite external numerical and systems review.

**Exit:** independently reproducible results and documented compatibility
boundaries support external technical evaluation.

## 11. Collaboration opportunities

The most useful external review is focused and falsifiable:

- **Eigensolver researchers:** convergence, reorthogonalization, sparse
  partitioning, reduction strategies and numerical conformance.
- **Distributed linear algebra projects:** communication-avoiding methods,
  task scheduling, collective operations and benchmark methodology.
- **GPU vendors:** supported sparse-kernel APIs, device topology, memory
  interoperability, synchronization and physical test systems.
- **Portable compute communities:** capability discovery and backend
  interoperability without replacing vendor runtimes.
- **Crawler/data systems researchers:** source governance, streaming dataset
  construction, provenance and bounded distributed ingestion.

The initial collaboration request should ask for technical review or a
comparative benchmark, not imply that a vendor has endorsed the project or
committed hardware.

## 12. Non-goals and claims discipline

This project does not aim to:

- replace established vendor runtimes, SYCL, CUDA, ROCm or numerical libraries;
- route every crawler fetch through the broker;
- send raw page HTML to the numerical execution tier;
- make every crawler observation an eigensolver input;
- force GPU/NPU execution when CPU is faster or required capabilities are
  unavailable;
- change Chaos Engine tie-breaking to influence numerical answers;
- claim that a multi-GPU SpMV primitive is a distributed eigensolver;
- claim multi-node eigensolver support before the numerical protocol and
  physical tests exist;
- claim exactly-once execution from expiring crawler leases; or
- infer physical NUMA/device placement from a requested hint.

**Success means a measured, reproducible path from governed distributed data
acquisition to correct sparse numerical results, with each boundary,
resource cost and execution outcome visible.**


## NPU sparse execution status

Overhauled provides the shared bounded `NpuSpmvExecutor` contract and two vendor-specific sparse SpMV adapters at different validation stages:

- **Qualcomm QNN HTP:** the optional Windows ARM64 matrix-specific quantized CSR SpMV adapter is merged. Its graph and QDQ model are generated offline, bound to a matrix fingerprint, and calibrated against representative input vectors. Runtime rejects inputs outside the recorded magnitude envelope and caller tolerances tighter than the measured calibration error. Calibration is empirical, not a worst-case numerical guarantee. Physical Snapdragon HTP validation remains outstanding.
- **Arm Ethos-U85:** the opt-in Linux DRM `EthosU85SparseSpmvExecutor` implementation was merged in [Overhauled PR #153](https://github.com/rakshas-oss/overhauled/pull/153). It runs a Vela-compiled, matrix-specialized signed-int8 CSR SpMV graph from a `YU85BND1` bundle. A `Y85CSR1` sidecar binds the bundle to the exact canonical CSR matrix and records the target-board calibration error and input magnitude envelope. The PR includes a bounded Vela bundle packer and sidecar generator; these package artifacts and record operator-supplied calibration measurements, but do not compile the Vela graph or perform calibration. The DRM-enabled Linux build and software-side conformance tests pass. Physical U85 execution, Vela graph correctness, calibration quality and performance still require a target board.

A complete opt-in NPU-backed Lanczos solver is implemented in Overhauled [PR #154](https://github.com/rakshas-oss/overhauled/pull/154), merged at `5aedd820` (separate from YSP1). It repeatedly dispatches matrix-bound CSR SpMV to the selected QNN or Ethos-U85 adapter, while deterministic initialization, FP64 alpha/beta reductions, two-pass reorthogonalization and the projected eigensolve remain on the host. It uses caller-owned bounded workspaces and verifies the final Rayleigh quotient and residual with the CPU FP64 reference before committing the result. Accelerator calibration is not treated as a universal error guarantee. It is not a distributed multi-node solver or an automatic crawler-to-eigensolver execution path. Physical U85/HTP graph validation, calibration and performance still require target hardware. See the [Overhauled NPU sparse Lanczos document](https://github.com/rakshas-oss/overhauled/blob/main/docs/NPU_SPARSE_LANCZOS.md) and [Ethos-U85 bundle contract](https://github.com/rakshas-oss/overhauled/blob/main/docs/ETHOSU_U85_BUNDLE.md).
