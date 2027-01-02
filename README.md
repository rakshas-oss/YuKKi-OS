# YuKKi-OS v6.35.0

> **Plain-language guide:** New readers can start with the idea that YuKKi-OS coordinates work, Overhauled runs supported computations and Stovecoil records evidence. The glossary explains processor types, memory placement, network formats and the difference between a request and verified execution. See the [glossary of abbreviations and terms](docs/GLOSSARY.md).

> **Coordinate the system. Connect the workload. Keep execution flexible.**
>
> YuKKi-OS is a Rust platform for coordinating computers, streams of data, and isolated workloads. The control plane decides which work is allowed and where it should go; the host runtime manages that work. Compatible execution backends can be connected when needed.

> **Also in v6.35.0** [Review-first security patch production](docs/PATCH_PRODUCTION.md) generates bounded, commit-bound Rust source repairs and exact Cargo dependency corrections, then validates candidates and optionally opens a draft PR. It is maintenance tooling, not automatic runtime deployment.
>
> **Source release** · [v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0) · [Release notes](docs/RELEASE_NOTES_v6.35.0.md) · [Set up the Alerts tab](docs/BROWSER_RUNTIME.md#stovecoil-alert-topology) with [Stovecoil v0.3.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.3.0).
>
> **v6.33.0 boot preparation:** merged [boot Hypercompiler PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) and [release metadata PR #337](https://github.com/rakshas-oss/YuKKi-OS/pull/337). [Boot-time Hypercompiler how-to](docs/HYPERCOMPILE_BOOT_HOWTO.md) · [release notes](docs/RELEASE_NOTES_v6.33.0.md) · [qualification boundaries](docs/VERSIONING.md#v6330-release-scope).
>
> **Published v6.32.0 scope:** [working factors and qualification boundaries](docs/VERSIONING.md#v6320-published-scope). Use the immutable tag for reproducible builds. The earlier [release/v6.31.0](https://github.com/rakshas-oss/YuKKi-OS/tree/release/v6.31.0) maintenance branch remains separate.
>
> **Paired releases:** [Overhauled v1.21.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.21.0) owns broker execution; [Stovecoil v0.2.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.2.0) consumes evidence independently. Both retain their own qualification gates.
>
> **v6.29.0 published release:** adds authenticated HTTP streaming for length-prefixed YKMC frames and opt-in RTP/UDP delivery for existing subscriptions, with bounded YKRF/1 fragmentation/reassembly and RTCP reporting. Existing stream ownership, egress budgets and wire identities remain in force.

YuKKi-OS brings together authenticated peer networking, workload coordination, bounded stream processing, WebAssembly execution, spatial and multivariate data paths, and interoperability with the separate [Overhauled](https://github.com/rakshas-oss/overhauled) broker. It is a distributed systems platform, not just a multiple-producer, multiple-consumer (MPMC) microkernel. MPMC means several callers can add work and several workers can take it.

> **Ecosystem efficiency · simulation:** The Overhauled NVLink-aware broker benchmark reached **87.3 ops/s** vs **58.4 ops/s** for round-robin (**+49.5% throughput**). At equal average system power, that models **33.1% less energy per operation**. This is workload-specific simulation, not measured whole-system OPEX or electricity savings; see [benchmark details](https://github.com/rakshas-oss/overhauled#throughput-and-energy-efficiency-model).


## Related Rakshas-OSS projects

- [Overhauled](https://github.com/rakshas-oss/overhauled) — separate broker and heterogeneous compute runtime; connect it explicitly for supported workloads using [broker interoperability](docs/OVERHAULED_INTEROP.md).
- [Stovecoil](https://github.com/rakshas-oss/Stovecoil) — independent, authorization-controlled security assessment and bounded evidence intake; not a scheduler or required runtime dependency.
- [Kovert](https://github.com/rakshas-oss/Kovert) — hardware topology and provenance research blueprint; potential research companion, not a live hardware registry or implemented runtime connector.

Each project has its own releases, license and qualification boundaries. Links describe roles and documented integration surfaces, not automatic runtime dependencies.

## Start here: guided setup

From this repository's checkout, with Python 3.8+ and the existing build tools installed:

```sh
python3 scripts/setup.py               # recommended local build
python3 scripts/setup.py --advanced    # smart, host-aware option polls
python3 scripts/setup.py --dry-run     # preview without building
```

On Windows use `py -3` or `python`. The setup does not start services or change runtime security policy. [Setup and advanced profiles](docs/SETUP.md) · use `--list` for scriptable profile names. Native build and deployment instructions remain supported.

## v6.30.0 heterogeneous eigensolver coordination release (published 2026-12-07 UTC)

The published v6.30.0 release advances YuKKi-OS coordination for heterogeneous
sparse eigensolver workloads:

- **Bounded multi-node coordination core:** validates symmetric job
  descriptions, plans stable weighted CSR row partitions, estimates per-node
  shard and Krylov workspace, and performs deterministic scalar aggregation.
- **Chaos Crawler sparse workload construction:** converts bounded crawler
  observations into sparse workloads while retaining crawler admission and
  resource safeguards.
- **Accelerator integration:** coordinates with Overhauled's opt-in CUDA,
  Qualcomm QNN HTP and Ethos-U85 sparse execution paths. YuKKi-OS retains
  workload policy; backend execution and exact CPU residual verification
  remain in Overhauled.

The v6.30.0 release did not include a complete distributed Lanczos runtime.
The subsequent opt-in numerical reference is described below. Hardware
qualification remains separate from CPU-only CI. Existing protocol identities and
the caller-owned replayable Chaos Scheduler contract remain unchanged.

## v6.33.0: hypercompile on boot

Start the native peer with:

```sh
yukki_core_node node <bootstrap-address> <advertised-address> --hypercompile-boot
```

The peer prepares bounded hardware-aware VCF recipes off the network loop,
reuses a strictly validated persistent advisory recipe cache, and waits
locally for its initial authenticated mesh connection if the bootstrap is
unavailable. An optional pinned XPU-facing Wasm guest is compiled by Wasmtime
on the host CPU, not on a GPU/NPU. The single-writer offline update bridge
retains approved release intents for an authorized embedding caller to
deliver when the intended authenticated receiver is reachable.

**Start with the [Boot Hypercompiler how-to](docs/HYPERCOMPILE_BOOT_HOWTO.md)**
for two-terminal setup, Linux boot service, Windows/macOS native setup,
cache inspection, optional guest preparation and reconnection handoff.
See the [engineering reference](docs/HYPERCOMPILE_BOOT.md) and
[release notes](docs/RELEASE_NOTES_v6.33.0.md) for bounds and CI evidence.
This is opt-in: ordinary startup, crawler hot paths and Chaos scheduling
semantics are unchanged. No physical device compilation or automatic
remote update dispatch is implied.

## Resume a distributed Lanczos solve (development)

The [checkpoint guide](docs/DISTRIBUTED_NUMERICAL_TRANSPORT.md#resume-an-interrupted-solve)
shows how to save completed rounds with `--checkpoint` and continue with
`--resume` after the coordinator restarts. Recovery requires the original
matrix, the same worker plan and a separate authentication key. The default
command still starts from the seed. To recover from a refused worker connection,
configure [pre-authorized standby workers](docs/DISTRIBUTED_NUMERICAL_TRANSPORT.md#recover-when-a-worker-is-unavailable).
A replacement repeats the incomplete round without changing the row plan.
For an opt-in [environment-titrated recovery policy](docs/DISTRIBUTED_NUMERICAL_TRANSPORT.md#environment-titrated-chaos-recovery-unreleased),
supply fresh collector observations to weigh queue, workspace, link,
execution, thermal, power, failure history and fault-domain pressures. Chaos
breaks only exact best-score ties among already-admitted standbys.
The optional [predictive readiness policy](docs/DISTRIBUTED_NUMERICAL_TRANSPORT.md#predictive-resource-readiness-unreleased)
uses two fresh observations to prepare an already-reserved standby before
a forecasted resource constraint; actual failover still requires confirmed
connection refusal and fresh eligibility checks.

## v6.32.0 published: authenticated distributed numerical execution

**Published release pair (2026-12-25 UTC):** [YuKKi-OS v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) ([`5ec10b38579e`](https://github.com/rakshas-oss/YuKKi-OS/commit/5ec10b38579eb5c47c83b79db16fee99f3a75d2b)) and [Overhauled v1.21.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.21.0) ([`d92e3b8ad937`](https://github.com/rakshas-oss/overhauled/commit/d92e3b8ad9372a7c6b69c9fffee837399e2124ea)) include the opt-in YSP1 CPU numerical reference from [YuKKi-OS #330](https://github.com/rakshas-oss/YuKKi-OS/pull/330) and [Overhauled #173](https://github.com/rakshas-oss/overhauled/pull/173). Earlier paired conformance tested Overhauled revision [`5e2fd392`](https://github.com/rakshas-oss/overhauled/commit/5e2fd3924931812f5bd52981d989809983473ce0); the v6.32.0 workflow pins merged worker revision [`7002c173`](https://github.com/rakshas-oss/overhauled/commit/7002c1738bc007822d36d6f231cc736a7eeeafac). Source publication does not imply full CI or physical multi-host/accelerator qualification.

The v6.32.0 release uses a central coordinator to send full vectors and row-local compressed sparse row (CSR) shards sequentially to mutually authenticated TLS 1.3 CPU workers. It gathers complete rounds, performs global reductions and Lanczos iteration, verifies the final residual against the original matrix locally, and supports cooperative cancellation, absolute deadlines and fresh-attempt restart. It does not remotely preempt admitted CPU work or implement durable checkpoints, reassignment, persistent device-resident shards or peer halo exchange.

See the [setup, limits and verification guide](docs/DISTRIBUTED_NUMERICAL_TRANSPORT.md). [Paired numerical CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741293065) passed six Rust numerical unit tests and a real two-worker loopback TLS process test (including authentication/identity negative cases and a known eigenpair). [Rustfmt and Clippy](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292635) passed, as did the [separate fixture-to-CPU-eigenpair benchmark](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292611); macOS jobs were cancelled in the broader workflows. These results are correctness/conformance evidence, not physical multi-host, accelerator, production security or measured distributed throughput qualification.
## Current development: Variable Context Fabric / Hypercompiler workflow

The native VCF implementation, verified through [Phase 10 merge `ed60a3b2`](https://github.com/rakshas-oss/YuKKi-OS/commit/ed60a3b2f4b1bf9f1b42c7b727c6046a71adff3a) (PR #323), implements VCF Phases 1–10 **after** the published v6.30.0 tag. These APIs are included in published v6.31.0; do not assume they are present in the v6.30.0 release artifact.

- Register bounded variable metadata, masks and generational handles; resolve a live dependency chain.
- Prepare opt-in context-aware scheduling or BRK2 plans, observe invalidation, and selectively rehydrate affected plans.
- Reconcile CPU/GPU/NPU policy and backpressure; reserve local capacity, recheck current evidence at start, and track local execution outcomes in a bounded ledger.
- Preserve measured minimum-cost ranking and caller-owned Chaos tie-breaking. Default crawler paths, worker security boundaries and existing wire identities remain unchanged.

**Start here:** [Hypercompiler function-level how-to](docs/HYPERCOMPILER_HOWTO.md) (native function example, composed Wasm and explicit heterogeneous broker paths) · [VCF design, limits and validation](docs/VARIABLE_CONTEXT_FABRIC.md) · [post-release commit history](docs/CHANGELOG.md).

**Boot preparation:** [dedicated startup how-to](docs/HYPERCOMPILE_BOOT_HOWTO.md) (v6.33.0, implemented in merged PR #336) extends this application pattern with an opt-in core-node startup entry point. See the [reference](docs/HYPERCOMPILE_BOOT.md).

Hypercompiler is the application-level pattern for composing these existing
functions. The opt-in core-node boot preparation flag is not a standalone
compiler or automatic execution pipeline. VCF does not compile source code
or automatically dispatch work.

## Who this is for

- **Rust and systems developers** building distributed services that need peer coordination, streaming, workload policy, or embedded WebAssembly processing.
- **Platform operators** assembling a control plane for connected nodes and bounded data-processing workloads.
- **Application and runtime integrators** that want to send work to a compatible broker while keeping workload semantics and policy in YuKKi-OS.
- **Spatial and data engineers** working with geospatial observations, chunked media, or bounded multivariate numeric streams.

## Native browser

The [Alerts tab](docs/BROWSER_RUNTIME.md#stovecoil-alert-topology) maps Stovecoil targets, assets and matched CVEs. Filter by review priority or select a node to inspect its relationships.

The optional native desktop browser uses Wry/Tao with the operating-system WebView: Microsoft Edge WebView2 on Windows/MSVC, WKWebView on macOS, and WebKitGTK on Linux (native Wayland, X11, and XWayland). It includes tabs, navigation, bookmarks, and a bounded Crawler utility that opens extracted page summaries in the main browsing tab. Windows builds require the MSVC toolchain and the WebView2 Evergreen Runtime. See [Native browser runtime](docs/BROWSER_RUNTIME.md) and [platform support](docs/PLATFORM_SUPPORT.md).

## Distributed crawler workers (opt-in)

Coordinate crawler workers on one host or across YuKKi-OS nodes through
Overhauled's TLS 1.3 mutual-authentication (mTLS) `crawl-fabric/1` service.
Overhauled owns bounded URL admission, cross-worker deduplication, hostname
lease pacing, fencing, retries and reassignment. YuKKi workers retain URL
validation, public DNS pinning, robots enforcement, HTTP fetching, page-memory
handling, YCR1 extraction and optional YCE1 processing. Page HTML, processor
input and processor output stay on YuKKi workers.

Use `--frontier-seed-only` once to seed a remote crawl, then launch
`--frontier-worker-only` processes with unique worker identities. Worker-side
`--execute-wasm` is opt-in: the selected processor runs locally after a
successful fetch. Run, concurrency and aggregate-output ceilings are shared
across sibling tasks in each process, not cluster-wide. The ordinary
`Crawler::crawl()` path remains unchanged and does not contact the coordinator.

This is bounded in-memory coordination, not durable job storage or exactly-once
execution. Lease expiry can cause at-least-once processing, so side-effecting
processors must be idempotent. Distributed mode adds lease/control exchanges,
not a broker hop or page-body transfer. See
[Distributed crawler frontier](docs/DISTRIBUTED_CRAWLER_FABRIC.md) for setup,
resource limits and recovery constraints.

## v6.29.0 HTTP and RTP/RTCP media transport (published 2026-12-07 UTC)

The published v6.29.0 release incorporates two opt-in media transport paths:
authenticated HTTP delivery of length-prefixed YKMC v1 frames, and RTP/UDP
delivery for an existing stream subscription. The RTP path uses the shared
YKRF/1 envelope to fragment complete YKMC frames and includes bounded
reassembly plus RTCP sender/receiver-report support.

The transport layer does not add codec transcoding or claim H.264, H.265, Opus
or AV1 RTP payload-format compatibility. SRTP, RTSP signalling,
feedback-driven congestion control and HLS/DASH/CMAF muxing are not included.
Existing YKMC v1, MED1, BRK1/BRK2, NXR1 and WSM1 identities remain unchanged.
See the [media transport change log](docs/CHANGELOG.md) and the
[Overhauled media transport implementation](https://github.com/rakshas-oss/overhauled/blob/main/docs/MEDIA_TRANSPORT.md).

## What YuKKi-OS does

- **Coordinates:** authenticated peer sessions, broker discovery, workload directives, and runtime services.
- **Processes:** bounded streams and spatial data; the optional crawler collects allowlisted static HTML and can pass results to an explicitly selected, resource-limited WebAssembly processor.
- **Browses crawler discoveries:** the native browser has a dedicated Crawler utility tab with live result hyperlinks; selecting a result opens its extracted page summary in the main browsing tab, with a separate link to the original HTML.
- **Adopts crawler metrics in browser WASM:** optionally publish bounded numeric observations through the node's existing authenticated gateway, then discover and validate them in the control-plane browser workspace.
- **Hosts:** native Wasmtime composition and supported WebAssembly guest paths, with explicit resource limits and lifecycle boundaries.
- **Interoperates:** the native handoff client uses domain-scoped TLS 1.3 mutual authentication, a pinned receiver CA and client identity, bounded HTTP frames, and monotonic deployment deadlines. The paired Overhauled listener maps the client certificate to a tenant and signed sender identity; envelope and publisher signatures remain independently verified. BRK1/BRK2 continue to connect workload policy to broker execution and placement.

## How YuKKi-OS and Overhauled fit together

YuKKi-OS owns the peer/control plane, workload meaning, stream and spatial semantics, and host-side WebAssembly composition. Overhauled is a separate C++ broker and execution tier: it owns broker admission, worker queues, process-local CPU/NUMA placement, and CPU/GPU/NPU backend selection. A requested accelerator or locality preference is not proof that hardware execution or physical placement occurred; inspect the broker response and telemetry.

## Cross-domain research architecture

YuKKi-OS connects peer coordination, workload policy, host-side execution,
stream and crawler processing, and broker interoperability. The following
research directions describe how those capabilities fit together. They
distinguish current implementation boundaries from work that depends on
additional backends or hardware.

### NUMA-aware scheduling and heterogeneous GPU/NPU execution

YuKKi-OS classifies work and emits bounded worker directives, including
optional logical affinity and preferred-NUMA hints, for the Overhauled
execution tier. Its crawler NUMA advisor can weight bounded admission lanes
and respond to Linux memory pressure, but it does not pin Tokio tasks or
guarantee physical memory placement. Overhauled owns local worker queues,
supported placement verification, and CPU/GPU/NPU backend selection.

This separation is intentional: YuKKi-OS expresses workload meaning and
placement preference; the broker reports what it actually selected or
verified. CPU remains the fallback and correctness baseline. GPU/NPU execution
is conditional on backend availability, workload suitability, data movement,
and resource limits rather than being forced onto every task.

### Chaos-based computation and distributed eigensolvers

YuKKi-OS brings workload coordination and deterministic scheduling semantics
to mathematical processing, including sparse eigensolver workloads and
Lanczos-oriented experiments. Its numerical tooling includes bounded CPU
reference paths and benchmark-driven multivariate datasets; broker
interoperability provides a route to eligible heterogeneous execution through
Overhauled.

The Chaos Engine's established tie-breaking behavior and caller-visible
semantics must remain stable when workloads are decomposed or dispatched.
Distribution and accelerator offload are optimization choices, not changes to
the mathematical contract. Communication, synchronization, sparse structure,
and data locality determine whether a distributed or accelerated path is
actually faster. The existence of a broker backend interface does not imply
that every eigensolver kernel has a GPU or NPU implementation.

The published initial multi-node coordination core provides bounded symmetric-job validation, stable weighted CSR row planning, per-node shard/Krylov workspace estimates and deterministic scalar collective aggregation. The published v6.32.0 opt-in [distributed numerical reference preview](docs/DISTRIBUTED_NUMERICAL_TRANSPORT.md) adds authenticated YSP1 numerical transport, Overhauled CPU remote SpMV, full-vector gather, a coordinator-owned Lanczos loop with independent residual verification, cancellation and fresh-attempt restart. Physical multi-host correctness, accelerator execution, production performance and durable recovery are not yet established.

Overhauled also now provides a bounded NpuSpmvExecutor contract and an optional Qualcomm QNN HTP adapter for matrix-specialized quantized CSR SpMV. That adapter accelerates only the sparse matrix/vector product; it does not implement the complete Lanczos recurrence on the NPU. Host FP64 reductions, reorthogonalization, projected eigensolve and final residual validation remain required. No physical Snapdragon HTP validation is claimed. See the [Overhauled NPU sparse Lanczos design](https://github.com/rakshas-oss/overhauled/blob/main/docs/NPU_SPARSE_LANCZOS.md).

### WebAssembly execution, authenticated networking, and supervision

YuKKi-OS hosts Wasmtime-based WebAssembly composition and bounded worker
execution. It validates module relationships and interfaces, applies
execution/resource boundaries, and keeps guest capabilities narrower than
those of the native host. Guest workers do not receive unrestricted sockets,
process creation, credentials, or filesystem access.

For cross-node artifact deployment, YuKKi-OS's handoff client uses
domain-scoped TLS 1.3 mutual authentication, a pinned receiver CA and client
identity, bounded transfers, signed decisions/receipts, and lifecycle deadlines.
The paired Overhauled receiver independently validates tenant and sender
identity and handles the broker-side deployment workflow. This authenticated
handoff channel is distinct from ordinary BRK1/BRK2 transport and does not
make every broker connection TLS-protected.

### Distributed crawling, multivariate computation, and accelerator use

YuKKi-OS owns crawler policy and URL fetching: validation, DNS pinning, robots
rules, pacing, byte limits, extraction, and optional worker-local WebAssembly
processing. Its opt-in distributed crawler fabric coordinates bounded URL
leases through Overhauled without moving page HTML or processor payloads into
the coordinator. Lease expiry can result in at-least-once work, so
side-effecting processors need idempotent behavior.

The resulting data can feed spatial and multivariate numeric workflows,
including benchmark-driven financial, environmental, and other structured
datasets. YuKKi-OS owns data meaning and preparation; Overhauled provides
numeric aggregation, broker execution, and eligible CPU/GPU/NPU dispatch.
Crawler fetching and extraction remain on the YuKKi-OS path rather than
incurring an automatic broker hop. Accelerator use is explicit and
workload-dependent, not a blanket property of the crawler.

### Structured crawler-to-sparse adapter (implemented primitive)

The opt-in `crawler_sparse::build_gram_csr` library primitive converts
newline-delimited schema-v1 sparse numeric observations into a canonical
symmetric Gram-matrix CSR workload. It sorts feature coordinates, accumulates
in stable input order, records the exact source-byte digest, and enforces
explicit input, observation, feature, pair-update and nonzero ceilings.
It consumes structured numeric records—not raw HTML—and is not invoked by
the crawler's per-URL path. The library primitive is implemented, but a
separate bounded local execution bridge, job lifecycle and result publication
are still required before claiming automatic eigensolver submission.

### Integration principle

YuKKi-OS is the peer/control-plane and host-runtime tier: it owns workload
semantics, policy, data acquisition, stream/spatial processing, and WebAssembly
composition. Overhauled is the separate local execution and placement tier.
Their contracts allow the system to combine topology-aware scheduling,
mathematical workloads, supervised portable execution, and distributed data
processing without hiding resource movement, claiming unverified placement,
or weakening existing protocol boundaries.

## Network authority and the WebAssembly boundary

Crawler HTTP/HTTPS requests are made by the native YuKKi-OS host under URL/domain allowlists, DNS pinning, robots policy, redirect refusal, per-host pacing, byte budgets and timeouts. The YCR1 extractor and YCE1 page processor receive bounded document bytes; they do not receive sockets, WASI, filesystem access or credentials. The supervised worker path also denies guest network access and process creation.

A page processor therefore cannot fetch arbitrary URLs itself. When a workflow needs external data, the host must fetch it separately under the crawler's policy and pass only bounded input to the processor. There is no general-purpose guest network API or automatic broker fetch proxy in the v6.28.0 release or the current main-branch integration.

The crawler's NUMA advisor weights bounded admission lanes and adjusts new admission under Linux memory pressure. It does not pin Tokio tasks, bind allocations to NUMA memory, or add an Overhauled broker hop to the page-fetch/extraction path. Overhauled's crawler metrics library accepts caller-normalized numeric observations; it does not receive raw HTML or perform fetching.

See [crawler fabric](docs/WASM_CRAWLER.md), [worker containment](docs/WASM_WORKER_CONTAINMENT.md), and [broker interoperability](docs/OVERHAULED_INTEROP.md).

## Choose a starting point

- **Build the runtime:** [Build and run](#build-and-run) and the [platform deployment notes](#platform-deployment).
- **Use HTTP/RTP media streaming:** [streaming guide](docs/USER_HOWTO_STREAMING.md) (YKMC-over-HTTP, YKRF/1 RTP/UDP and RTCP limits).
- **Understand the three crawler systems:** [crawler subsystem boundaries and interoperability](docs/CRAWLER_SYSTEMS_BOUNDARIES.md) (NUMA-aware crawler, production network-asset WASM HTTP crawler, and Chaos Crawler remain distinct).\n- **Add crawler processing:** [WASM Crawler Fabric](docs/WASM_CRAWLER.md).
- **Scale crawler workers:** [Distributed crawler frontier](docs/DISTRIBUTED_CRAWLER_FABRIC.md) (opt-in; Overhauled mTLS coordinator).
- **Compose WebAssembly programs:** [composition guide](docs/WASM_PROGRAM_COMPOSITION.md).
- **Connect a broker:** [broker interoperability](docs/OVERHAULED_INTEROP.md) and [protocol documentation](#documentation).
- **Understand the architecture:** [architecture diagram and component map](#architecture-map--full-colour-ansi-palette).
- **Research Chaos-assisted scheduling:** [Chaos Scheduler application domains and research roadmap](docs/CHAOS_SCHEDULER_RESEARCH.md) (current contract, future domains, falsifiable hypotheses and benchmark criteria).

## Release and deployment notes

The release tag is a source/version reference; it does not mean that prebuilt binaries or every workspace package are published to a registry. Check the relevant package metadata and [package distribution guide](docs/PACKAGING.md) before choosing an installation path. YuKKi-OS is intended for development, validation, and deployment work; obtain an independent security review appropriate to your threat model before production use.

## Current baseline
- **YuKKi-OS source release** [v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0) · the earlier pinned distributed numerical pair remains YuKKi-OS v6.32.0 / Overhauled v1.21.0.
- **Release assets:** GitHub provides generated source archives. At the 2026-12-25 verification, no manually attached runtime/browser/guest/benchmark archives or SHA256SUMS were listed for v6.32.0. Check the live release asset list before downloading; the previous [v6.31.0 release](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.31.0) remains available.
- **Release metadata:** root Cargo package, root Cargo.lock package entry and Docker OCI metadata are 6.35.0. GitHub publication does not imply crates.io or GHCR publication.
- **Runtime:** `yukki_core_node`.
- **Rust toolchain:** 1.98.1 (`rust-toolchain.toml`).
- **WASM targets:** browser `wasm32-unknown-unknown`, WASI guest worker `wasm32-wasip1`, and native-host Wasmtime composition.
- **Independent package versions:** browser runtime, browser-WASM, crawler extractor, and WASI guest packages remain separately versioned at 0.1.0.



**Allocator-level memory verification:** Overhauled's generic BRK2 payload arena verifies placement on Linux (`move_pages`) and Windows/MSVC (`QueryWorkingSetEx`); macOS uses `mmap`/`mincore` for residency snapshots only and never claims NUMA locality. YuKKi-OS crawler buffers are separate: Windows verifies each touched page against its advisory node hint, while macOS reports resident-page evidence. Neither allocator places Wasmtime guest memory or caller-owned datasets. See [platform support](docs/PLATFORM_SUPPORT.md), [crawler page memory](docs/CRAWLER_PLATFORM_PAGE_MEMORY.md), and [BRK2 locality placement](docs/BRK2_LOCALITY_PLACEMENT_V1.md).

## What's new in v6.28.0 (published 2026-12-06 UTC)

- **Replayable scheduler contexts:** add caller-owned `ChaosSchedulerContext` with an explicit 64-bit rotation seed and versioned, field-based `ChaosSchedulerCheckpoint` serialization.
- **Deterministic admission replay:** add `CrawlerNumaAdvisor::acquire_with_chaos_context` for reproducible tie decisions when measured lane load and capacity are equal.
- **Adversarial restore validation:** reject unsupported checkpoint versions and invalid/non-finite state; keep a live context unchanged after failed restore. Zero- and one-candidate requests do not advance the attractor.
- **Heuristic boundary:** Chaos is a tie-break only. It cannot outrank measured lane pressure, capacity, deadlines, or explicit placement; the normal crawler path remains unchanged and the feature remains opt-in.
- **Performance evidence:** extend the Criterion microbenchmark across candidate counts, compatibility and caller-owned paths, and checkpoint operations. Microbenchmarks are not end-to-end crawler throughput claims; production enablement still requires same-host repeated workload measurements.
## What's new in v6.27.0 (published 2026-12-05 UTC)

- **Distributed crawler frontier:** add opt-in local and multi-host worker scheduling through Overhauled's TLS 1.3 mTLS `crawl-fabric/1` coordinator.
- **Worker-side WASM processing:** Frontier workers can opt into `--execute-wasm`; one shared YCE1 context keeps run, concurrency and output ceilings shared per YuKKi process while page bytes and outputs stay local.
- **Bounded retries and ownership:** retain URL allowlists, DNS pinning, robots policy, page and node-level byte limits, fenced leases and bounded admission. Lease expiry can lead to at-least-once processing, so side-effecting processors must be idempotent.
- **Compatibility:** no BRK1/BRK2, NXR1, MED1, YKMC or WSM1 wire identity changes. The default single-worker crawler path is unchanged.
- **Release boundary:** v6.27.0 is published as a GitHub source release; crates.io and OCI image publication remain separate.

## What's new in v6.26.0 (published 2026-12-04 UTC)

- **Windows/macOS crawler page-memory backend:** add bounded native page buffers for large documents. Windows uses a crawler-lane node hint with `VirtualAllocExNuma` and `QueryWorkingSetEx` page verification; macOS uses anonymous `mmap` and `mincore` residency snapshots only.
- **Promotion heuristic:** keep documents below 64 KiB on the ordinary `Vec` path; allocate known-large responses directly into the mapping and promote unknown-length responses once after crossing the threshold. Enforce the configured per-page byte ceiling and verify only after the response body completes.
- **Visible evidence:** successful crawler records expose optional `page_memory` evidence (`portable_buffer`, `resident_snapshot`, `node_verified`, or `unverified`). An allocation preference alone never counts as proof.
- **Broker interoperability docs:** reflect merged Overhauled Windows and macOS BRK2 payload backends while preserving the ownership distinction between broker payload arenas and YuKKi crawler buffers.
- **Compatibility:** no YKMC, BRK1/BRK2, NXR1 or WSM1 wire identity changes. Wasmtime guest memory and execution remain outside the native page-buffer allocator.

This release incorporates the implementation in [YuKKi-OS #250](https://github.com/rakshas-oss/YuKKi-OS/pull/250) and the paired broker backend in [Overhauled #115](https://github.com/rakshas-oss/overhauled/pull/115).

## What's new in v6.25.0 (published 2026-12-04 UTC)

- **Domain-scoped native mTLS handoff:** add MtlsHandoffTransport for TLS 1.3 HTTPS with an explicit server CA, client certificate, per-domain sender issuer/subject/key ID and audience pinning. The client rejects plaintext, redirects and environment proxies, bounds request/response frames, and propagates the deployment deadline. The paired Overhauled listener binds the verified certificate fingerprint to the configured domain and sender identity; signed deployment and publisher envelopes are still checked independently.
- **NUMA-assisted crawler scheduling:** introduce topology-weighted, bounded per-node admission lanes. Global crawler concurrency remains the hard ceiling; per-domain pacing, robots, byte budgets and WASM fuel limits remain in force. Linux memory-headroom sampling scales new admission rather than cancelling in-flight work. This is advisory scheduling—not hard CPU affinity or NUMA-local allocation—and adds no broker hop or payload serialization.
- **Supervised WASM worker containment:** provide explicit Linux Landlock/seccomp/cgroup-v2, Windows capability-free AppContainer/Job Object, and macOS Seatbelt launch paths. Sandboxing is opt-in through the matching platform constructor; the generic process supervisor is not an OS sandbox. macOS memory limits Wasmtime guest linear memory, not full host/JIT RSS, and the current sandbox-exec backend is deprecated by Apple.
- **Bounded crawler history and failure handling:** shard bounded run-history lanes and retain panic/trap failure signals without letting hostile event production create an unbounded history queue.
- **Native Windows browser qualification:** add MSVC/WebView2 build and runtime smoke coverage. The WebView2 Evergreen Runtime remains an operator prerequisite.

**Compatibility and limits:** YKSW, YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities remain unchanged. NUMA lane selection does not pin Tokio threads or bind memory. The worker network boundary is intentionally separate from host-side crawler fetching. See [mTLS transport](docs/WASM_MTLS_TRANSPORT.md), [worker containment](docs/WASM_WORKER_CONTAINMENT.md), [platform support](docs/PLATFORM_SUPPORT.md), and [WASM Crawler Fabric](docs/WASM_CRAWLER.md).

[Release notes](docs/CHANGELOG.md) · [Versioning and compatibility](docs/VERSIONING.md) · [Package distribution](docs/PACKAGING.md).


## What's new in v6.24.0 (published 2026-12-01)

- **Deadline-aware WASM handoff:** add `HandoffCallContext` with one monotonic deadline across preparation, chunk transfer and activation, plus a cloneable cooperative cancellation signal.
- **Transport contract:** add `DeadlineAwareHandoffTransport` and `HandoffSender::deploy_with_context`, while retaining the legacy deployment API.
- **Commit safety:** preserve signed activation-receipt verification at the remote commit point; callers must not blindly retry when activation may already have committed.
- **Compatibility:** existing YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities remain unchanged.
- **Operational boundary:** production transports must enforce authenticated socket connect/read/write deadlines and cancellation-aware I/O. Cancellation is cooperative; the legacy synchronous transport cannot forcibly interrupt a blocked call.

[Release notes](docs/CHANGELOG.md) · [Versioning and compatibility](docs/VERSIONING.md) · [Execution latency isolation](docs/EXECUTION_LATENCY_ISOLATION.md).

## What's new in v6.23.0 (published 2026-11-28)

- **Native browser crawler workflow:** the Wry browser runtime has a dedicated Crawler utility tab. Completed crawl results appear as hyperlinks; selecting one opens a YuKKi-generated text-only page summary in the last active main browsing tab, with a separate link to the original HTML.
- **Extractive previews and bounded delivery:** summaries contain a visible-text excerpt (up to 480 characters), fetch metadata, digest, and up to eight validated links. Raw HTML is not broadcast to browser UI components. A bounded 16-record event queue applies backpressure.
- **Optional control-plane metric publishing:** a single opt-in control reuses the node's existing authenticated gateway configuration. It publishes batches of schema-v1 numeric page observations for browser-WASM adoption; URLs, titles, excerpts, and HTML are excluded.
- **Browser-WASM adoption:** the browser workspace discovers these data streams separately from media streams and validates selected observations with its Rust WASM core.
- **Bounded storage and privacy:** observation retention is node-local and in-memory (128 streams, 512 observations per stream, 16,384 total). This does not imply durable storage or peer-mesh replication. Publishing failure does not cancel local crawling.

This release adds browser-facing crawler and control-plane data-stream integration. It does not turn the crawler into a JavaScript browser, AI semantic summarizer, distributed persistent frontier, or automatic accelerator pipeline. The existing crawler allowlist, DNS pinning, robots, pacing, redirect, byte, timeout, concurrency, and WASM fuel/memory controls remain authoritative.


## What's new in v6.22.1 (published 2026-11-27)

- **NDJSON validation test correction:** verify that an unterminated final record remains buffered by `push()` and is validated by `finish()`, rather than expecting incomplete input to be emitted immediately.
- **Toolchain formatting:** apply the pinned Rust 1.98.1 rustfmt layout to `guest-worker/src/lib.rs`.
- **Scope:** test and formatting maintenance only. No decoder implementation, runtime behavior, public API, wire protocol, or independently versioned 0.1.0 workspace package is changed.

## What's new in v6.22.0 (published 2026-11-26)

- **User-selected crawler processing:** add the native YCE1 CrawlerDataExecutor, the Crawler::crawl_with_processor API and the explicit yukki_crawl --execute-wasm option. Only an operator-selected, import-free core-Wasm module runs; crawled page content cannot install or choose code, and page scripts are never executed.
- **Bounded processor isolation:** use a fresh Wasmtime Store/instance per invocation; validate exports, pointers and lengths; cap module/input/output size, guest memory and fuel; limit concurrent instances, total executions and aggregate crawl output. Persist processor/input/output digests and output references.
- **Incremental multivariate stream decoding:** expose NdjsonObservationDecoder for schema-v1 numeric observations. It retains at most one incomplete line (16 KiB by default), emits at most 256 records per push, accepts 1–32 dimensions and preserves null as missing data. It rejects unknown fields, unsupported versions, oversized records and non-finite numbers.
- **Pairwise aggregation:** the paired published Overhauled v1.11.0 release adds a CPU-only, fixed-memory online covariance/correlation accumulator for up to 32 dimensions. Missing values are omitted pairwise; sample counts are part of the result. This is a separate library, not an automatic network-to-broker path or GPU/NPU crawler dispatch.

The decoder parses data but does not authenticate sources or authorize forwarding. Applications remain responsible for per-source/tenant admission, bounded queues, backpressure and audit policy. Existing YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities are unchanged.

## What's new in v6.21.0 (published 2026-11-26)

- **Bounded WASM crawler fabric:** add the opt-in `yukki_crawl` CLI and Rust library with native asynchronous HTTP/HTTPS fetching and a separate no-std YCR1 WebAssembly HTML extractor. The guest has no WASI, imports, sockets, filesystem access or credentials.
- **Crawl safety controls:** require explicit DNS-domain allowlists, pin validated DNS answers, reject private/special-use destinations, disable proxy environment inheritance, do not follow redirects, evaluate robots.txt fail-closed, and enforce per-host pacing, page/crawl byte budgets, timeouts, bounded concurrency and guest fuel/memory limits.
- **Metriculation reports:** emit per-page status, timestamp, SHA-256, byte count, extracted title/links, fetch and extraction timings, plus aggregate crawl metrics. Reports are local JSON output; crawler data is not automatically forwarded to Overhauled.
- **Security and CI maintenance:** merge the Aikido dependency/security remediation and crawler validation fixes. This does not constitute an independent external security audit.
- **Paired C++ aggregation:** Overhauled v1.10.0 adds an optional CPU-only, constant-memory C++ accumulator for normalized page observations. It is a separate library, not a BRK operation or automatic GPU/NPU crawler path.

The crawler is a bounded static-HTML vertical slice, not a general-purpose browser, distributed frontier, historical metrics database, or JavaScript execution environment. See [WASM Crawler Fabric](docs/WASM_CRAWLER.md) for the operator contract and limitations.

## What's new in v6.20.0 (published 2026-11-26)

- **Persistent BRK transport:** add an endpoint-scoped pool of persistent BRK1/BRK2 TCP sessions. Each checked-out connection carries one request/response exchange; it is recycled only after a complete, valid response is decoded. Timeouts, cancellation, disconnects and malformed responses discard the socket.
- **Bounded connection admission:** configure the pool with `YUKKI_GPU_MAX_CONNECTIONS` (default 16, range 1..256). The pool applies backpressure when all connection permits are in use. Non-idempotent requests are not automatically replayed after an ambiguous transport failure.
- **Strict mTLS sidecar routing:** `YUKKI_GPU_REQUIRE_MTLS_PROXY=true` requires a numeric loopback endpoint so the application is routed through a local TLS terminator. The paired Overhauled deployment profile uses stunnel TLS 1.3 and a loopback-only broker bind.
- **Paired broker hardening:** Overhauled adds a 1,024-session ceiling, strict loopback-listener enforcement and an optional fsync-backed replay journal. The journal preserves accepted nonces across a single-process restart; it does not persist staged artifacts or active runtime state.
- **Compatibility:** existing YKMC, BRK1/BRK2, NXR1 and WSM1 identities remain unchanged. The Rust pool is still plain TCP; TLS is supplied by the sidecar, and certificate identity is not yet bound to signed artifact-sender authorization.

The native browser runtime remains a separate workspace package at 0.1.0. Browser-WASM and WASI guest-worker package versions remain independently versioned at 0.1.0.

## WASM Crawler Fabric

YuKKi-OS now includes an opt-in bounded crawler CLI and library. Native async
HTTP/HTTPS fetching is kept outside the sandbox; a no-std Wasm guest performs
HTML title and link extraction with isolated linear memory, fuel limits and no
WASI or host imports. Explicit DNS-domain allowlists, DNS pinning, private
address rejection, robots.txt checks, no automatic redirects, per-host pacing,
and page/crawl byte budgets constrain collection.

Build the guest and run a crawl using the [crawler guide](docs/WASM_CRAWLER.md):

~~~sh
rustup target add wasm32-unknown-unknown
cargo build --manifest-path crawler-wasm/Cargo.toml --target wasm32-unknown-unknown --release
cargo run --release --bin yukki_crawl -- \
  --seed https://example.org/ --allow-domain example.org \
  --wasm crawler-wasm/target/wasm32-unknown-unknown/release/yukkios_crawler_wasm.wasm
~~~

This first slice handles static HTML/XHTML only. It does not execute JavaScript,
follow redirects, crawl outside the allowlist, or automatically forward raw
documents to Overhauled. Its JSON report records page provenance, hashes,
bytes, links, and fetch/extraction timing. Persistent distributed frontiers,
historical storage, browser-rendered extraction and signed plugin admission
remain follow-up work.

## What's new in v6.19.0 (published)

- **Native browser runtime:** add a native WebKit-based browser shell for Linux and macOS, with Linux X11, native Wayland and XWayland display paths. The browser runtime includes bounded graphics benchmark coverage and can delegate compatible work to Overhauled through explicit BRK2 device preferences; CPU fallback remains available. This native runtime is a separate workspace package and retains its own `0.1.0` version.

- **Authenticated WASM handoff sender:** add a Rust sender API with pluggable signing and receiver-receipt verification, separate deployment-sender and artifact-publisher identities, canonical manifests/digests, bounded sequential chunk transfer and signed activation requests.
- **Untrusted stream availability:** stream ingestion and consumption remain independent of executable-artifact publisher authorization. Untrusted NXR1/MED1/media sources do not need a WASM publisher key.
- **Stream flood controls:** enforce hard media-store ceilings (64 MiB retained media, 256 streams, 4,096 chunks per stream, 16,384 total retained chunks and 256 KiB per chunk). Default ingestion budgets are 1,024 chunks/s globally (burst 256) and 8 MiB/s globally (burst 4 MiB), plus 256 chunks/s per stream (burst 64) and 2 MiB/s per stream (burst 1 MiB); stream opening is limited to 16/s (burst 32). The gateway and WebSocket paths also apply global/per-peer request, connection and control-rate limits with backpressure.
- **Transport boundary:** YuKKi-OS supplies the handoff protocol client and caller-provided transport abstraction; it does not silently fall back to plaintext TCP or provide TLS itself. The integration must use mTLS 1.3 or an equivalent authenticated protected channel and verify the receiver's signed decision/receipt.
- **Flood boundary:** application-level quotas bound process work and retained memory; they do not stop volumetric DDoS before traffic reaches the host. Keep network-edge firewall/proxy/provider mitigation in place.

PR #168 merged to main at 2869a8baf9f1dd878b492b9c78fd1ca2562d2a0d as part of the v6.19.0 release work. That release advanced the native yukkios package and its OCI metadata; the browser-WASM and WASI guest-worker packages retain their independent 0.1.0 versions.

## Package distribution

The GitHub source release is [v6.35.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.35.0). The root Cargo/Cargo.lock and OCI metadata are 6.35.0; this does not by itself publish the crate to crates.io or an image to GHCR. Use a crates.io dependency only after that exact version is visible in the registry. See [package distribution and publishing](docs/PACKAGING.md) for source installation, package validation, and publisher setup.

## Security and hardening notes

The project includes defensive validation in native mesh helpers, FHSS synchronization, and the guest-worker shared memory channel. See [docs/SECURITY_HARDENING_NOTES.md](docs/SECURITY_HARDENING_NOTES.md) for details.

## v6.14.0 published feature baseline

The published v6.14.0 release added YuKKi-OS's policy and client side of the
cross-repository worker-class contract:

- Public `WorkerClass` and validated `WorkerDirective` APIs cover Control,
  RealtimeSpatial, Throughput, ExactCpu and Inference work.
- Directives derive stable logical spatial affinity from resolved NXR1
  routes and carry the resolver's advisory NUMA hint.
- Existing `TaskProfile` values map to worker classes with ExactCpu
  precedence, then spatial, explicit inference, and Throughput defaults.
- Relative task deadlines are converted with checked arithmetic to absolute
  Unix-nanosecond BRK2 deadlines.
- BRK2 optional request fields 11–13 carry worker class, logical affinity and
  preferred NUMA node. The explicit WSM1 task API requires BRK2 for directives
  and exposes optional queue/service/worker/NUMA telemetry.
- Lifecycle requests use Control; generic BRK2 WSM1 tasks default to
  Throughput; model inference callers explicitly select Inference.

YuKKi-OS owns workload semantics and directive policy. Overhauled owns local
worker queues, admission budgets, Linux CPU/NUMA affinity, backend selection
and execution. Existing YKMC, BRK1, BRK2, NXR1 and WSM1 identities remain
compatible. Logical affinity and preferred NUMA values are hints, not proof
of physical placement. See [Worker class policy](docs/WORKER_CLASS_POLICY.md)
and [Overhauled interoperability](docs/OVERHAULED_INTEROP.md).

The current parallelism work also removes avoidable coordination from the
native resolver and benchmark paths: unordered payload dispatch skips sequence
tracking, strict ordering is scoped per source, benchmark workers aggregate
metrics locally, and stateless Wasm replicas are ranked using active-call load
as well as service-time history. These changes do not alter BRK2 or NXR1 wire
formats.

## What's new in v6.17.0

The published v6.17.0 release builds on the v6.16.0 broker-discovery and
BRK2 locality-codec baseline:

- **Conventional WASM imports:** when a core-Wasm import namespace exactly
  matches a module ID in the same composition program, YuKKi-OS infers the
  provider binding. Explicit `bindings` entries remain available for aliases.
  Inferred bindings use the existing dependency ordering, exact signature
  validation and linker registration; unmatched imports still fail closed.
- **Authenticated WASM handoff contract v1:** adds a shared JSON Schema and
  protocol document for signed capability offers, prepare requests, decisions,
  receipts, cancellation and digest-verified artifact chunks. It specifies
  Ed25519 signatures over RFC 8785 canonical bytes, sender/audience binding,
  expiry and replay checks, bounded transfer, backend capability negotiation,
  and separate prepare/activate phases.
- **Implementation boundary at v6.17.0:** that release delivered the normative handoff schema and protocol specification. The published v6.19.0 release added the Rust `HandoffSender` API, separate deployment/publisher signing, bounded sequential chunk streaming, signed prepare-decision and receipt verification, and the paired Overhauled `HandoffReceiver` state machine/runtime bridge (PR #86). A concrete mTLS transport adapter, durable replay/staging service and ordinary broker-listener integration are still not included. The shared-Store Wasmtime isolation limitation still applies.

See [the composition guide](docs/WASM_PROGRAM_COMPOSITION.md),
[the handoff contract](docs/WASM_AUTHENTICATED_HANDOFF.md), and
[the schema](protocol/wasm-handoff-v1.schema.json).

## What's new in v6.16.0

The published v6.16.0 release coordinates broker discovery and BRK2 locality intent
with Overhauled:

- **Broker service discovery:** bounded lease records advertise an optional
  broker endpoint through `YUKKI_BROKER_ENDPOINT`. Validated announcements
  relay over the authenticated peer mesh with message-ID deduplication,
  bounded hop count, lease expiry and replay to joining peers.
- **BRK2 locality intent/result codec:** request field 14 carries nested
  locality intent; response field 13 carries a structured placement result.
  Validation covers extension version, scope, mode, optional NUMA node,
  payload ceiling, duplicate nested fields and unknown critical fields.
- **Compatibility:** `prefer` is non-critical; `bind` and `interleave`
  require the critical flag. An absent response result means unknown/not
  applied, never successful placement.

**Boundaries:** the discovery mechanism is bootstrap-relayed authenticated
gossip with an in-memory lease cache, not Kademlia or a full DHT. Discovery
does not authorize execution, and BRK1/BRK2 transport still needs a trusted
private network or independently authenticated proxy. The locality work is
verified Linux generic-compute payload placement is available in Overhauled main; the field 14 request remains intent and the field 13 outcome is authoritative only when present.
The GPU adapter does not automatically request the extension, and no
locality claim is made for WASM linear memory, datasets, accelerator staging,
GPU VRAM or NPU memory.


## v6.12.0 published feature baseline

The published v6.12.0 release unified browser spatial processing with benchmark-led native numerics. The browser-WASM path provides WGS84/ECEF and ENU transforms, Hermite interpolation, a bounded 512-entity store, antimeridian-aware queries, freshness- and distance-constrained observation resolution, and iterative arc–secant–tangent trajectory simplification. Native JSONL manifests drive real multivariate workloads across drone, finance, and environmental data; measured profiles select bounded batch/worker policies rather than generating substitute benchmark datasets. YuKKi-OS also owns a bounded CPU real-symmetric Jacobi eigensolver for 1–64 dimensional covariance/correlation matrices, with sorted eigenvalues, column eigenvectors, residual and orthogonality diagnostics, plus a domain-checked real arcsecant mapping. The `yukki_dataset_bench` and `yukki_eigensolver_bench` tools keep dataset semantics and numerical correctness in YuKKi-OS, while Overhauled remains the separate execution/placement tier. Existing YKMC, BRK1/BRK2, NXR1, and WSM1 contracts are preserved; no GPU/NPU eigensolver acceleration or measured power saving is claimed.

## v6.13.0 published feature set

The published v6.13.0 release adds native multi-module WebAssembly program composition
and time-weighted spatial replica pools. YuKKi-OS compiles declared core-Wasm
modules with Wasmtime, validates a directed acyclic module graph and exact
function signatures, instantiates isolated Store/instance replicas, and
atomically activates a prepared multi-program release. Stateless policies
may opt into bounded pools (up to eight replicas per program and 32 per
deployment); time-weighted service measurements and an optional stable
logical key influence replica selection. Busy stores are skipped, and full
saturation returns ProgramSaturated rather than waiting on a blocked store.

The composition API is a native Rust library integration. It does not add a
`yukki_core_node` subcommand or public HTTP deployment route. Stateful
programs retain the one-replica default; multi-replica execution requires an
explicit `stateless: true` declaration. The replica key is logical workload
affinity, not physical NUMA pinning. The separate Overhauled repository
continues to own broker dispatch and accelerator placement.

The scheduler starts at a 1 ms service-time estimate, applies a 7/8 prior plus 1/8 latest-sample EWMA, and adds a 25% locality penalty to non-preferred replicas. Its stable logical key is not geographic routing or physical NUMA pinning. Multi-replica execution is only valid for policies explicitly declared stateless; the safe default is one stateful replica. See [the composition guide](docs/WASM_PROGRAM_COMPOSITION.md) for limits and the Rust API.

## Architecture map — full-colour ANSI palette

![YuKKi-OS control and runtime architecture diagram](docs/diagrams/yukkios-architecture.svg)

YuKKi-OS is the coordination and host-runtime tier: it authenticates peer
sessions, coordinates bounded services, hosts Wasmtime guests, and owns stream,
spatial and multivariate dataset semantics. The Overhauled broker is a separate
execution tier reached over BRK1/BRK2. A production WSM1 task/lifecycle call
uses the adapter boundary; the optional browser benchmark instead executes
spatial WASM locally in Node and sends host-prepared numeric records as direct
BRK2 inference requests.

The diagram includes the worker-directive contract and BRK2 v1 locality-placement extension. YuKKi-OS owns workload classification and emits optional deadline, worker-class, logical-affinity, advisory preferred-NUMA and bounded nested placement intent (request field 14). The response may carry a structured placement outcome (field 13); an absent result means unknown/not applied. Overhauled verifies generic compute payload placement on Linux and Windows/MSVC; its macOS backend reports residency only. NXR1/MED1/WSM1 typed payloads remain outside the broker arena. Separately, YuKKi-OS crawler page buffers verify Windows node placement or report macOS residency snapshots. Neither backend covers WASM linear memory, caller-owned datasets or accelerator staging/VRAM. The browser module is not the native daemon, and accelerator use remains optional and broker-reported. For a terminal-
rendered 24-bit ANSI version, run `bash docs/diagrams/print-ansi.sh`.


## CLI and stream gateway

```text
yukki_core_node bootstrap <bind-address>
yukki_core_node node <bootstrap-address> <advertised-address>
yukki_core_node gateway [listen-address] [--insecure-dev]
yukki_core_node streams list
yukki_core_node streams tune <stream-id> [--from <seq>]
```

The gateway defaults to `127.0.0.1:7670`. Open `/dashboard` for the stream dashboard and enter the gateway bearer token to load stream data. Set `YUKKI_GATEWAY_TOKEN` before starting `gateway`. The `/dashboard` HTML page is public; the stream APIs require the bearer token. `--insecure-dev` bypasses the protected gateway API auth gate and is only for local development.

Required for the peer mesh: `YUKKI_PSK_HEX` (64 hex chars / 32 bytes).

Required for an authenticated gateway: `YUKKI_GATEWAY_TOKEN` (1–4096 visible bearer-token characters).

Optional logging variable: `RUST_LOG` (default `info`).

## Build and run

```bash
cargo build --release --locked
export YUKKI_PSK_HEX="$(openssl rand -hex 32)"
./target/release/yukki_core_node bootstrap 0.0.0.0:7660
# in another shell
./target/release/yukki_core_node node 127.0.0.1:7660 127.0.0.1:9999
```

## Broker interoperability

The peer mesh and broker transports are separate:

- **Peer mesh:** X25519 + PSK + HKDF + ChaCha20-Poly1305.
- **Generic broker client** (`src/broker_client.rs`): raw TCP with a 4-byte big-endian length-prefixed JSON protocol. It is not the Overhauled protocol.
- **Overhauled adapter:** raw TCP with the same length prefix and BRK1/v1 or BRK2/v2 binary envelopes. WSM1 carries sandbox task and lifecycle payloads inside broker requests and responses. The Overhauled broker remains the execution tier, while YuKKi-OS remains the control-plane and mesh authority.

YuKKi-OS remains the control plane. Overhauled owns placement and execution, including the opt-in physical Ethos-U85 Linux DRM backend. BRK2 `device_preference=npu` is the existing NPU dispatch request.

The browser-WASM benchmark has a separate, optional BRK2 measurement mode. The Node runner executes the local spatial WASM module and can submit host-prepared numeric fixture records directly to Overhauled as BRK2 inference requests. This mode does not use the production GPU adapter or wrap the records in WSM1; it measures a broker round trip, not guest compilation/execution or browser rendering. See [Benchmarking](docs/BENCHMARKING.md) and [Overhauled interoperability](docs/OVERHAULED_INTEROP.md).

Default generic broker endpoint: `127.0.0.1:9000`.

Generic broker boundary variables:

- `YUKKI_BROKER_ENDPOINT`
- `YUKKI_BROKER_CONNECT_TIMEOUT_MS` (1..=600000 ms)
- `YUKKI_BROKER_REQUEST_TIMEOUT_MS` (1..=600000 ms)
- `YUKKI_BROKER_MAX_FRAME_BYTES`
- `YUKKI_BROKER_TRANSPORT_SECURITY` (`plaintext-boundary` or `authenticated-proxy`)

`authenticated-proxy` is documentary metadata; it does not enable TLS by itself. Per-task `timeout_ms` on broker task requests must be `1..=300000` ms; zero and oversized values are rejected.

## Geospatial and chunked media codecs

The Rust library provides an interoperable GeoJSON avenue model (`ArcGisAvenue`) using validated WGS84 longitude/latitude coordinates and optional route/avenue properties. The legacy NXR1 codec remains available for cross-version compatibility, but validation boundaries are strict and must be treated as trust-sensitive input.

Audio/video data is supported as codec-agnostic pass-through `MediaChunk`s. `LiveMediaStreams` provides bounded in-memory stream opening, ordered ingestion, sequence/range reads, acknowledgement, and retention semantics with explicit resource bounds.

See [docs/API.md](docs/API.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for API, wire layouts, trust boundaries, and resource limits. [docs/USER_HOWTO_STREAMING.md](docs/USER_HOWTO_STREAMING.md) explains the retention and playback flow.

## GPU-backed WASM sandbox adapter

The optional `src/gpu_adapter.rs` boundary supports Overhauled via BRK1/BRK2 plus WSM1 task and lifecycle payloads. The adapter is disabled by default (`YUKKI_GPU_ADAPTER_ENABLED=false`); ordinary mesh traffic remains available without GPU backend activation.

The native `wasm_composition` runtime also links multiple core-Wasm modules
into one or several live policy programs. Stateless programs can opt into
isolated replica pools; a time-weighted spatial scheduler uses recent service
time and a logical workload key to route around busy or slow replicas.
Saturated pools fail fast rather than queueing behind a locked Store. See
[WASM program composition](docs/WASM_PROGRAM_COMPOSITION.md).

Adapter variables:

- `YUKKI_GPU_ADAPTER_ENABLED` (`true` / `false`, default `false`)
- `YUKKI_GPU_BROKER_ENDPOINT` (default `127.0.0.1:9090`)
- `YUKKI_GPU_CONNECT_TIMEOUT_MS`, `YUKKI_GPU_REQUEST_TIMEOUT_MS`, `YUKKI_GPU_QUIESCE_TIMEOUT_MS` (each 1..=600000 ms)
- `YUKKI_GPU_MAX_FRAME_BYTES` (default 1048576 / 1 MiB)
- `YUKKI_GPU_MAX_RETRIES` (default `3`)

CPU is the always-available correctness baseline. GPU and NPU are optional, best-effort broker tiers. `device_preference=npu` requests NPU dispatch; it does not guarantee hardware use. Exact-precision guarantees are only valid when the backend itself is the trusted execution environment.

## Platform deployment

The native node and browser runtime support Windows/MSVC; the browser uses Microsoft Edge WebView2. The browser application (`wasm32-unknown-unknown`) and WASI Preview 1 guest (`wasm32-wasip1`) are separate WebAssembly deployment surfaces, not native Windows builds. See [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md), [docs/BROWSER_WASM.md](docs/BROWSER_WASM.md), and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for their distinct build and deployment procedures. The browser client uses the Rust verifier to validate chunk metadata before fetch/retention operations.

## Documentation

- [Hypercompile on boot](docs/HYPERCOMPILE_BOOT_HOWTO.md) · [Hypercompiler function-level how-to](docs/HYPERCOMPILER_HOWTO.md) · [Variable Context Fabric (Phases 1–10)](docs/VARIABLE_CONTEXT_FABRIC.md) · [Conditional Chaos pruning](docs/CHAOS_CONDITIONAL_PRUNING.md)
- [Architecture and implementation map](docs/ARCHITECTURE.md) · [Step-by-step system administration how-to](docs/SYSADMIN_HOWTO.md) · [API reference](docs/API.md) · [Worker class policy](docs/WORKER_CLASS_POLICY.md)
- [Composed WASM programs and time-weighted replica routing](docs/WASM_PROGRAM_COMPOSITION.md) · [WASM guest worker](guest-worker/README.md)
- [Versioning](docs/VERSIONING.md) · [Changelog](docs/CHANGELOG.md)

- [Empty-dataspace crawler bootstrap](docs/EMPTY_DATASPACE_BOOTSTRAP.md) · [Overhauled broker interoperability](docs/OVERHAULED_INTEROP.md) · [Ethos-U85 deployment](docs/ETHOSU_U85_DEPLOYMENT.md)
- [BRK2 conformance](docs/BRK2_CONFORMANCE_V1.md) · [BRK2 locality placement v1](docs/BRK2_LOCALITY_PLACEMENT_V1.md) · [BRK1/BRK2 executable corpus](docs/BRK_CONFORMANCE_V1.md)
- [Overhauled broker service discovery](docs/BROKER_SERVICE_DISCOVERY.md)
- [Deployment](docs/DEPLOYMENT.md) · [System administration](docs/SYSADMIN_HOWTO.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Browser WASM gateway workspace](docs/BROWSER_WASM.md) · [Native browser runtime and peer GPU/NPU delegation](docs/BROWSER_RUNTIME.md) · [MMO browser spatial core](docs/MMO_BROWSER_WASM.md) · [Spatial and multivariate data how-to](docs/USER_HOWTO_MMO.md) · [Benchmarking](docs/BENCHMARKING.md) · [Benchmark-driven datasets and eigensolver](docs/BENCHMARK_DRIVEN_DATASETS.md) · [Streaming how-to](docs/USER_HOWTO_STREAMING.md)
- [Native benchmark-driven datasets and eigensolver](docs/BENCHMARK_DRIVEN_DATASETS.md) · [Chaos Crawler distributed computation research](docs/CHAOS_CRAWLER_RESEARCH.md) · [Example multivariate manifest](examples/benchmark-datasets/manifest.json)
- [Security hardening notes](docs/SECURITY_HARDENING_NOTES.md)

## Docker

The repository ships a Dockerfile that builds and embeds `yukki_core_node`.

```bash
docker build -t yukkios:6.29.0 .
```

Current limitation: no built-in TLS termination for peer or broker links.

## License

GPL-3.0-only. See [LICENSE](LICENSE).


## Overhauled broker discovery

YuKKi-OS nodes can advertise reachable Overhauled worker brokers through the authenticated peer mesh. Set `YUKKI_BROKER_ENDPOINT=host:port` and optionally `YUKKI_BROKER_CAPABILITIES=cpu,gpu,npu`. Discovery uses bounded leases and hop-limited gossip; it is not yet a Kademlia DHT. See [the broker service discovery guide](docs/BROKER_SERVICE_DISCOVERY.md) and [the cross-repository wire contract](docs/OVERHAULED_INTEROP.md).

## Optional HTTP and RTP/RTCP media transports

YuKKi-OS can expose continuous, authenticated HTTP delivery of length-prefixed
YKMC v1 frames and can send those frames over RTP/UDP using the dynamic YKRF/1
fragment envelope. RTCP sender reports and receiver-report parsing are
available through the native RTP module. These paths are opt-in; the ordinary
crawler and broker paths are unchanged. YKRF/1 is not a standard H.264/Opus
payload format, and SRTP, RTSP, HLS/DASH/CMAF and codec-specific packetizers
remain separate capabilities.


## Current eigensolver implementation boundary

The original coordination work is a deterministic planning and scalar-collective core. The development [YSP1 reference path](docs/DISTRIBUTED_NUMERICAL_TRANSPORT.md) adds authenticated remote CPU shard execution without claiming hardware-qualified multi-node deployment. The crawler-to-sparse adapter prepares a canonical symmetric Gram CSR workload, but it is not automatically invoked by page crawling or submitted to an eigensolver. Overhauled provides optional Qualcomm QNN HTP and Linux Ethos-U85 sparse SpMV adapters. A complete opt-in NPU-backed Lanczos solver was merged in [Overhauled PR #154](https://github.com/rakshas-oss/overhauled/pull/154): it runs SpMV through the selected adapter, keeps FP64 recurrence and reorthogonalization on the host, and verifies the final Ritz residual with the CPU reference. Physical Ethos-U85/Snapdragon validation remains outstanding; the NPU solver is separate from the CPU-only YSP1 worker. Keep CPU FP64 validation as the numerical correctness authority, preserve Chaos Engine tie-breaking, and report hardware execution only when the selected backend and device telemetry confirm it.
 
## Open-science research publication

Read the [Rakshas-OSS research abstract and architectural blueprints](docs/RESEARCH_ABSTRACT.md) for a current, source-linked overview of the five projects, their latest merged contributions and separately identified proposals.

This project is part of Aditya Muralidhar's Rakshas-OSS open-science research program. Cite the exact publication version when referencing a specific manuscript.

Latest editions (2 January 2027, CC BY 4.0):

- **Research Program, v1.3** — [10.5281/zenodo.25901301](https://doi.org/10.5281/zenodo.25901301) ([all versions](https://doi.org/10.5281/zenodo.25182194)).
- **Architectural Review and Reproducibility Assessment, v1.2** — [10.5281/zenodo.25901346](https://doi.org/10.5281/zenodo.25901346) ([all versions](https://doi.org/10.5281/zenodo.25461149)).
- **The Conductor and the Fault Lines, v1.1** — [10.5281/zenodo.25901357](https://doi.org/10.5281/zenodo.25901357) ([all versions](https://doi.org/10.5281/zenodo.25621516)) (security, QoS and industrial-control boundaries).

These are open-access research publications, not software-release DOIs, peer-review claims, security audits or evidence of physical hardware/industrial qualification.

See [docs/RESEARCH_PUBLICATION.md](docs/RESEARCH_PUBLICATION.md) for the project-specific research relationship, scope, and citation guidance. Cite the work using the repository's [CITATION.cff](CITATION.cff).

## Unity SDK (preview)

The independently versioned Unity 2022.3+ package `com.rakshas.yukkios` 0.2.0 provides authenticated bounded telemetry and host-owned VCF simulation intent/BRK2 dispatch. See [installation, usage, and validation instructions](integrations/unity/package/README.md). It introduces no Unity dependency into the core runtime, grants no scheduling or backend authorization, and is not a claim of Unity/physical accelerator validation.
