# YuKKi-OS crawler systems: boundaries and interoperability

> **Plain-language guide:** The three crawlers have separate jobs: NUMA-aware placement, HTTP/WASM web acquisition, and Chaos Crawler structured numerical research. See the [glossary of abbreviations and terms](GLOSSARY.md).

**Status:** Architecture guidance for the current YuKKi-OS and Overhauled ecosystem. This document distinguishes three crawler systems that may share infrastructure but must not be collapsed into one crawler, scheduler, worker lifecycle, or data path.

**Normative rule:** subsystem ownership and existing contracts take precedence over convenience. A shared library, runtime, broker, queue primitive, or telemetry format does not make two crawler systems interchangeable.

## 1. The three systems at a glance

| System | Primary purpose | Owns | Does not own |
|---|---|---|---|
| NUMA-aware crawler | Improve locality and resource behavior for crawler work on heterogeneous/multi-socket hosts | NUMA-aware admission advice, page-buffer placement evidence, locality telemetry, node-local resource decisions that are already supported | Network asset discovery policy, HTTP authority, Chaos numerical semantics, solver dispatch |
| Production network-asset WASM HTTP crawler | Discover and retrieve approved network resources, extract bounded content, optionally run isolated processors | URL/source policy, DNS validation and pinning, robots behavior, HTTP fetch, redirect policy, pacing, page budgets, extraction and worker-local WASM processing | NUMA guarantees beyond its explicit placement advisor, sparse numerical meaning, eigensolver execution |
| Chaos Crawler | Turn admitted structured observations into bounded multivariate/sparse computational workloads | Dataset semantics, observation validation/provenance, Chaos Engine tie-breaking where applicable, sparse workload construction, solver-workload planning | General-purpose URL discovery, production HTTP fetch authority, raw HTML extraction, network asset scanning |

These are separate architectural responsibilities. They may be deployed in the same YuKKi-OS process or host where existing implementation permits; the distinction does **not** require three executables, three copies of the HTTP stack, or duplicated infrastructure.

## 2. NUMA-aware crawler

### Purpose

The NUMA-aware crawler concerns the placement and locality of crawler execution resources. Its objective is to reduce avoidable remote-memory traffic and make admission decisions aware of available local capacity without claiming placement that the operating system or allocator has not verified.

### Responsibility boundary

- Observe the topology and memory-pressure information supported by the current platform backend.
- Use the existing crawler NUMA advisor to weight bounded admission lanes and make supported admission decisions.
- Use existing page-buffer allocation and placement-verification mechanisms where available.
- Report whether placement was honored, rejected, unavailable, or only observed as residency.
- Keep resource limits and ordinary crawler behavior authoritative.

The advisor is not a promise that Tokio tasks are pinned, that every allocation is local, or that all crawler memory—including WASM linear memory, caller-owned datasets, GPU staging, and device VRAM—is covered. Platform behavior differs: a preferred node is an intent until the relevant backend verifies the touched pages. On platforms where only residency can be observed, report residency, not NUMA locality.

### Non-goals

The NUMA-aware crawler does not become the production network crawler's source policy, nor does it become the Chaos Crawler's numerical scheduler. It must not introduce a broker round-trip into the HTTP fetch/extraction hot path merely to obtain a placement hint. It must not claim a physical NUMA guarantee from an advisory lane weight.

## 3. Production network-asset WASM HTTP crawler

### Purpose

This is the production network acquisition and processing system. It discovers and retrieves resources under explicit policy, then extracts bounded records or passes bounded page content to an explicitly selected processor.

### Responsibility boundary

YuKKi-OS remains the fetch authority and owns:
- source registration and explicit seed/allowlist policy;
- URL canonicalization and validation;
- DNS resolution validation and pinning, including rejection of private/special-use destinations where required by policy;
- redirect behavior, robots policy, per-host pacing and request deadlines;
- per-page, per-worker and aggregate resource ceilings that the implementation actually enforces;
- bounded HTML extraction and structured page records;
- optional worker-local WASM processing after a successful fetch;
- output provenance, error reporting and retry behavior.

The optional distributed frontier is an opt-in coordination mode. Overhauled's `crawl-fabric/1` coordinator owns URL admission, deduplication, hostname lease pacing, fencing, retry and reassignment state. YuKKi workers still validate and fetch URLs and retain page HTML, extractor input and processor input/output locally. The coordinator is not a proxy and does not receive page bodies. Lease expiry may cause at-least-once processing; side-effecting processors therefore need idempotent behavior. This mode is not durable exactly-once execution.

### WASM boundary

WASM processing is a bounded, explicit stage after host-authorized acquisition. A page processor does not gain arbitrary network access, credentials, or unrestricted host filesystem/process capabilities by being a WASM module. If a processor needs additional external data, the native host must retrieve it through the existing crawler policy and pass a bounded input. Do not add a general-purpose guest network escape hatch as an interoperability shortcut.

### Non-goals

The production network crawler does not build sparse matrices from arbitrary HTML by default, invoke Chaos tie-breaking for every URL, or submit every fetched page to Overhauled's numerical backend. The browser's Crawler utility and its presentation of extracted summaries are also not the Chaos Crawler.

## 4. Chaos Crawler

### Purpose

Chaos Crawler is the structured-data-to-computation system. It explores multivariate, sparse and eigensolver workloads over admitted observations. "Chaos" refers to the existing Chaos Engine scheduling/tie-breaking contract; it does not mean randomizing numerical results or changing solver mathematics.

### Responsibility boundary

YuKKi-OS owns:
- explicit observation schemas and dataset selection;
- validation, normalization policy and provenance;
- stable source/dataset digesting;
- Chaos Engine decisions under their existing eligibility and tie rules;
- bounded sparse workload construction through the opt-in `crawler_sparse::build_gram_csr` primitive;
- bounded partition planning and high-level workload intent.

Overhauled owns the numerical execution capabilities it actually implements:
- Math Fabric CPU reference operations and sparse solver APIs;
- optional CUDA/single-GPU and multi-GPU execution paths;
- supported NPU SpMV adapters and their exact limitations;
- device allocation, synchronization, cleanup and backend telemetry.

The `crawler_sparse::build_gram_csr` primitive consumes bounded schema-v1 numeric observations and constructs canonical symmetric Gram-matrix CSR. It does not fetch URLs, parse HTML, run in the HTTP crawler's per-page hot path, or automatically submit a solver job.

The current end-to-end CI benchmark is a hermetic fixture-to-CPU-eigenpair path: admitted-observation fixtures exercise the Chaos tie-break context, CSR construction and bounded partition planning, then the exact YCSR1 artifact is consumed by Overhauled's CPU Lanczos benchmark. It is not a live crawl benchmark, remote numerical execution, or physical GPU/NPU qualification.

### Non-goals

Chaos Crawler is not another HTTP crawler, network scanner, frontier coordinator, WASM page extractor, or replacement for the NUMA-aware crawler. It must not inherit URL-lease semantics as numerical task semantics. A URL lease grants temporary ownership of a fetch; a numerical partition has immutable input, memory, retry, aggregation and cancellation requirements of its own.

## 5. Interoperability: share contracts, not identities

The systems may interoperate through narrow, explicit contracts. They must retain separate ownership and lifecycle.

### Permitted interoperability paths

1. **NUMA support for crawler workers:** an existing crawler worker may consume locality advice and page-buffer placement evidence. The advisor remains advisory where the platform cannot verify placement. This is a placement concern, not a change to fetch policy.
2. **Production crawler to structured observations:** an application may deliberately select and normalize extracted information into a documented observation schema. This is an explicit data-preparation step; raw HTML is not silently treated as a numeric dataset.
3. **Observation dataset to Chaos Crawler:** validated, bounded, provenance-bearing observations may be supplied to the Chaos Crawler adapter. Dataset digest, schema version, units, timestamps, duplicate/missing-value policy and source provenance must travel with the dataset.
4. **Chaos workload to Overhauled Math Fabric:** a validated canonical CSR artifact and explicit solver configuration may be handed to a supported Overhauled API. Record the requested and actual backend, solver result, convergence, residual, transfer cost where measured, and any fallback/rejection.
5. **Distributed URL coordination:** the production crawler may opt into the existing `crawl-fabric/1` lease coordinator. This coordinates URL ownership only; it is not the numerical partition protocol.
6. **Shared operational telemetry:** systems may expose common resource and health fields, provided metric names preserve their meaning and distinguish advisory intent from verified outcome.

### Prohibited or unsafe coupling

- Do not route ordinary page fetching through Overhauled's broker or send page bodies to the crawl coordinator.
- Do not use the distributed URL frontier as a queue for CSR row partitions, Krylov vectors, or solver retries.
- Do not make the production crawler depend on Chaos Engine scheduling or solver availability.
- Do not make Chaos Crawler depend on live HTTP availability; deterministic offline datasets and fixture-based execution must remain possible.
- Do not make the NUMA advisor a global scheduler or silently reinterpret its decisions as GPU/NPU placement.
- Do not infer GPU/NPU execution from a requested backend, compiled target, visible device, or skipped hardware test.
- Do not expose unrestricted networking to WASM processors to bypass the native fetch authority.
- Do not add a mandatory shared crawler abstraction, global lock, broker hop, new wire opcode, or protocol change merely to make the three systems look uniform.

## 6. Data and control-plane boundaries

| Boundary | Payload/control allowed | Must remain outside |
|---|---|---|
| YuKKi worker ↔ Overhauled crawl-fabric coordinator | Bounded URL metadata, lease identity, completion/renewal and fencing fields defined by `crawl-fabric/1` | HTML, page bodies, WASM input/output, credentials, CSR shards and Krylov vectors |
| Production crawler → observation preparation | Explicit extracted fields and provenance selected by application policy | Implicit full-page-to-matrix conversion |
| Observation preparation → Chaos adapter | Versioned bounded numeric observations and dataset identity/digest | Network authority, fetch credentials and unbounded raw documents |
| Chaos adapter → numerical solver | Validated CSR plus dimensions, digest, numeric type, solver options, memory/deadline limits | URL lease state, HTML and crawler worker internals |
| YuKKi placement intent → execution backend | Existing bounded affinity/NUMA hints and explicit placement outcomes | Assumption that a hint guarantees placement or changes protocol defaults |

Crawler URL leases and numerical job/partition lifecycles must remain distinct even if both eventually use authenticated peer communication. A future numerical transport requires its own versioned contract, authentication scope, bounded transfer rules, cancellation and failure semantics. Do not reuse `crawl-fabric/1` for that purpose.

## 7. Scheduling and performance invariants

- Preserve the existing ordinary `Crawler::crawl()` behavior and local fast path.
- Preserve Chaos Engine tie-breaking semantics: Chaos may choose only among choices that are equivalent under the existing measured criteria; it cannot override load, capacity, deadlines, eligibility or explicit constraints.
- Keep NUMA placement advisory unless the relevant allocator/backend verifies it.
- Keep CPU execution as the portable reference and fallback where the API permits fallback; explicit no-fallback requests must remain explicit.
- Do not add device discovery, solver work, global locks, broker round-trips or heavyweight telemetry to the per-URL hot path.
- Keep queues, buffers, worker counts, retries, parser sizes, WASM fuel/memory and numerical workspaces bounded.
- Preserve cancellation, output-commit and teardown guarantees of the subsystem that owns each operation.
- Benchmark full-path costs, including queueing, transfer, synchronization and validation—not only kernel time.
- Use representative workload thresholds only after repeatable same-host crossover evidence. Do not turn one synthetic fixture into a universal dispatch threshold.

## 8. Testing and regression strategy

Test the three systems independently before testing their seams.

### NUMA-aware crawler
- Verify advisor decisions against bounded lane load and pressure inputs.
- Test unavailable, rejected, honored and residency-only placement outcomes.
- Verify page-buffer allocation limits and that unsupported memory domains are not claimed.
- Ensure no new broker or solver dependency appears in the fetch path.

### Production network-asset WASM HTTP crawler
- Exercise URL allowlists, DNS pinning/rebinding defenses, private/special-use rejection, redirect policy, robots failures, host pacing, byte limits, deadlines and cancellation.
- Test local and distributed frontier behavior separately, including lease expiry and duplicate/at-least-once processing.
- Verify page bodies and WASM inputs/outputs remain worker-local.
- Test WASM resource limits and denied capabilities independently of network policy.

### Chaos Crawler
- Preserve deterministic scheduler replay and exact tie behavior.
- Test schema, non-finite values, duplicates, bounds, CSR canonicalization and digest stability.
- Validate solver convergence, residual, finite outputs, workspace limits and explicit backend reporting.
- Distinguish CPU CI, CUDA compilation, skipped hardware tests and physical accelerator execution.

### Interoperability contracts
- Test the exact URL-metadata lease boundary without page-body transfer.
- Test observation schema and digest compatibility independently of live fetching.
- Test YCSR1 producer/consumer compatibility and reject malformed or oversized artifacts.
- Test cancellation, failure and resource accounting at each boundary.
- Include negative tests proving that one crawler cannot accidentally activate another crawler's lifecycle.

## 9. Safe evolution sequence

1. **Document and audit ownership first.** Map the source modules, runtime entry points, configuration flags, resource budgets and existing contracts for each system.
2. **Add boundary regression tests.** Assert the current data/control-plane separations before changing implementation.
3. **Improve one subsystem at a time.** A NUMA placement improvement belongs to the NUMA-aware crawler; network acquisition belongs to the production crawler; observation-to-computation work belongs to Chaos Crawler; solver/backend work belongs to Overhauled.
4. **Add interoperability only when a real use case needs it.** Prefer existing stable contracts and opt-in adapters. Define new protocols only when the payload/lifecycle is genuinely new.
5. **Measure before automatic integration.** Require end-to-end evidence and rollback/fallback behavior before introducing automatic routing or dispatch.

## 10. Source-of-truth documents

- [Production WASM/HTTP crawler](WASM_CRAWLER.md)
- [Distributed crawler frontier](DISTRIBUTED_CRAWLER_FABRIC.md)
- [Crawler page-memory and placement backends](CRAWLER_PLATFORM_PAGE_MEMORY.md)
- [Chaos Crawler research and numerical pipeline](CHAOS_CRAWLER_RESEARCH.md)
- [Benchmark methodology](BENCHMARKING.md)
- [YuKKi-OS / Overhauled interoperability](OVERHAULED_INTEROP.md)
- [Overhauled crawl-fabric contract](https://github.com/rakshas-oss/overhauled/blob/main/docs/CRAWL_FABRIC_V1.md)
- [Overhauled Math Fabric and sparse solver APIs](https://github.com/rakshas-oss/overhauled/blob/main/docs/MATH_FABRIC.md)
