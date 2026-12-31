## Unreleased

- Opt-in [predictive resource readiness](DISTRIBUTED_NUMERICAL_TRANSPORT.md#predictive-resource-readiness-unreleased)
  uses two fresh, time-distinct collector observations to forecast worsening
  pressure and workspace, then prepares exclusive assignments from existing
  standby reservations. Only a confirmed TCP refusal can use a fresh,
  revalidated assignment; otherwise the existing environmental ranking applies.
  Readiness reports are invocation-local and do not change YSP1 or checkpoints.
  Rust continuity results add optional predictive readiness and failover-use fields.

- Opt-in [environment-titrated Chaos recovery](DISTRIBUTED_NUMERICAL_TRANSPORT.md#environment-titrated-chaos-recovery-unreleased)
  ranks authorized unused standbys using bounded fresh operator observations,
  pressure-dependent weights and an owned Chaos stream for exact ties.
  Inadequate observed capacity is excluded. No changes to the checkpoint or wire
  formats; default recovery keeps its canonical order and JSON event shape.
  The Rust `NumericalFailover` event adds an optional `environment` audit field.

- The distributed numerical reference can select a pre-authorized, capacity-admitted
  CPU standby on a confirmed connection refusal. Incomplete rounds are replayed
  under fresh attempt IDs. The original deadline, ordered aggregation and independent
  residual verification remain enforced. See [standby recovery](DISTRIBUTED_NUMERICAL_TRANSPORT.md#recover-when-a-worker-is-unavailable).
  The new `WorkerUnavailable` and `RecoveryExhausted` error variants distinguish
  refusal and standby exhaustion from other failures.

- Distributed Lanczos can [resume from an authenticated local checkpoint](DISTRIBUTED_NUMERICAL_TRANSPORT.md#resume-an-interrupted-solve)
  after coordinator interruption. The new Rust entry point and example flags are opt-in.
  YSP1 and the Overhauled worker are unchanged. Downstream exhaustive matches on
  `NumericalError` should handle the new `Checkpoint` variant.

## v6.35.0 — Interactive exposure topology

The [Alerts tab](BROWSER_RUNTIME.md#stovecoil-alert-topology) reads a local snapshot from [Stovecoil v0.3.0](https://github.com/rakshas-oss/Stovecoil/releases/tag/v0.3.0). This version also includes [review-first patch production](PATCH_PRODUCTION.md). [Release notes](RELEASE_NOTES_v6.35.0.md).

## v6.34.0 (2026-12-28 UTC) — Security Hypercompiler Fabric

Opt-in native host-WASM patch slot: exact signed manifest and policy verification, bounded candidate compilation, sandboxed smoke test, transactional in-process generation switch and explicit authorized higher-generation rollback. Root Cargo, lockfile and OCI metadata align at 6.34.0; uses the already locked ring 0.17.14 as a direct native dependency. Existing crawler and default boot paths, wire identities and Chaos semantics remain unchanged. [How-to](SECURITY_HYPERCOMPILER.md) · [release notes](RELEASE_NOTES_v6.34.0.md). Publication and CI qualification are separate.

## v6.33.0 (2026-12-27 UTC) — Boot Hypercompiler and offline bridge

Merged [PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) at [`65b3309268df`](https://github.com/rakshas-oss/YuKKi-OS/commit/65b3309268dfeb24b710052717ba79420c8083e6). Native opt-in `--hypercompile-boot` initializes bounded local VCF recipes, waits on initial bootstrap unavailability without bypassing authentication, persists a version/topology/policy-checked 16 KiB recipe cache, and can compile an independently digest-pinned XPU-facing host Wasm guest (≤1 MiB). Up to 64 plans are retained.

The single-writer offline bridge keeps up to 32 exact update intents in a 64 KiB journal. Delivery on reconnection is explicit and uses the existing authenticated signed-artifact handoff; ambiguous attempts remain fenced for review. No default crawler/scheduler changes, native executable cache, device-side compilation, automatic remote dispatch or continuous rejoin are implied.

[Boot Hypercompiler how-to](HYPERCOMPILE_BOOT_HOWTO.md) · [engineering reference](HYPERCOMPILE_BOOT.md) · [v6.33.0 release notes and qualification](RELEASE_NOTES_v6.33.0.md). [Feature-head quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237917) passed formatting, Clippy, Ubuntu tests, lockfile, RustSec and Docker jobs; [package validation](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237860) and [paired numerical conformance](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237841) passed. Other CI was incomplete at verification; exact-tag and physical device qualification remain separate.

Root Cargo, lockfile package entry and OCI metadata are 6.33.0 without dependency changes. Independent package release versions remain unchanged. Source release: [v6.33.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.33.0).

---

## v6.32.0 — published (2026-12-25) — authenticated distributed numerical reference

**Published release pair (2026-12-25 UTC):** [YuKKi-OS v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) ([`5ec10b38579e`](https://github.com/rakshas-oss/YuKKi-OS/commit/5ec10b38579eb5c47c83b79db16fee99f3a75d2b)) and [Overhauled v1.21.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.21.0) ([`d92e3b8ad937`](https://github.com/rakshas-oss/overhauled/commit/d92e3b8ad9372a7c6b69c9fffee837399e2124ea)) include the opt-in YSP1 CPU numerical reference from [YuKKi-OS #330](https://github.com/rakshas-oss/YuKKi-OS/pull/330) and [Overhauled #173](https://github.com/rakshas-oss/overhauled/pull/173). Earlier paired conformance tested Overhauled revision [`5e2fd392`](https://github.com/rakshas-oss/overhauled/commit/5e2fd3924931812f5bd52981d989809983473ce0); the v6.32.0 workflow pins merged worker revision [`7002c173`](https://github.com/rakshas-oss/overhauled/commit/7002c1738bc007822d36d6f231cc736a7eeeafac). Source publication does not imply full CI or physical multi-host/accelerator qualification.

The reference implementation uses a central coordinator to send full vectors and row-local compressed sparse row (CSR) shards sequentially to mutually authenticated TLS 1.3 CPU workers. It gathers complete rounds, performs global reductions and Lanczos iteration, verifies the final residual against the original matrix locally, and supports cooperative cancellation, absolute deadlines and fresh-attempt restart. It does not remotely preempt admitted CPU work or implement durable checkpoints, reassignment, persistent device-resident shards or peer halo exchange.

[Paired numerical CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741293065) passed six Rust numerical unit tests and a real two-worker loopback TLS process test (including authentication/identity negative cases and a known eigenpair). [Rustfmt and Clippy](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292635) passed, as did the [separate fixture-to-CPU-eigenpair benchmark](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292611); macOS jobs were cancelled in the broader workflows. These results are correctness/conformance evidence, not physical multi-host, accelerator, production security or measured distributed throughput qualification.

[Operator guide and qualification boundaries](DISTRIBUTED_NUMERICAL_TRANSPORT.md). Root Cargo, root lockfile package entry and OCI image label are 6.32.0; dependency resolutions and Unity SDK 0.2.0 are unchanged. [GitHub Release](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) is published. GitHub provides generated source archives. At the 2026-12-25 verification, no manually attached runtime/browser/guest/benchmark archives or SHA256SUMS were listed for v6.32.0. Check the live release asset list before downloading; the previous [v6.31.0 release](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.31.0) remains available. Registry uploads remain separate. For the new release baseline, track [numerical interop CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51748500896), [quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51748500987) and [platform build CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51748501004). These runs had not completed at verification; the earlier successful conformance runs below remain separate evidence.

---

## v6.31.0 — published (2026-12-24)

Development baseline: [`c1b6abb9`](https://github.com/rakshas-oss/YuKKi-OS/commit/c1b6abb902ba0c77c14095234e6efda07a8f9d69). Root Cargo/lockfile and OCI metadata are aligned at 6.31.0.

The published v6.31.0 release consolidates the post-v6.30.0 [Variable Context Fabric (VCF)](VARIABLE_CONTEXT_FABRIC.md), including all ten phases, bounded dependency traversal and invalidation, admission reservations, and execution tracking. It includes the opt-in Unity SDK `com.rakshas.yukkios` 0.2.0 ([PR #325](https://github.com/rakshas-oss/YuKKi-OS/pull/325)): authenticated multivariate telemetry and validated simulation intents prepared by a trusted Rust host for explicit BRK2 dispatch. No new wire identity, implicit scheduler/accelerator eligibility, or crawler hot-path dependency is introduced. Unity Editor/player, actual accelerator execution and end-to-end deployment qualification are separate gates.

### Variable Context Fabric build order

These Variable Context Fabric build-order merges followed v6.30.0 and are
included in published v6.31.0. GitHub release publication does not imply external
package publication or a new benchmark result.

| Phase | Merged PR and commit | Capability |
| --- | --- | --- |
| 1 | [#313](https://github.com/rakshas-oss/YuKKi-OS/pull/313) · [`6b42f083`](https://github.com/rakshas-oss/YuKKi-OS/commit/6b42f0831fd21ccc4b86233df7fb7e85568a24f7) | Bounded registry, masks, generational handles |
| 2 | [#314](https://github.com/rakshas-oss/YuKKi-OS/pull/314) · [`315eae20`](https://github.com/rakshas-oss/YuKKi-OS/commit/315eae20188712551e40ac525429ff03d6a19273) | Live single-parent dependency traversal |
| 3 | [#315](https://github.com/rakshas-oss/YuKKi-OS/pull/315) · [`ca1133cb`](https://github.com/rakshas-oss/YuKKi-OS/commit/ca1133cbe0ad60c4ba4bff48a672a78dc34d098e) | Opt-in scheduling and exact-cost tie selection |
| 4 | [#316](https://github.com/rakshas-oss/YuKKi-OS/pull/316) · [`e34402a6`](https://github.com/rakshas-oss/YuKKi-OS/commit/e34402a6206da71a476b82007b3b1f425878877d) | Existing BRK2 heterogeneous dispatch adapter |
| 5 | [#317](https://github.com/rakshas-oss/YuKKi-OS/pull/317) · [`65c91cd3`](https://github.com/rakshas-oss/YuKKi-OS/commit/65c91cd32ef64f75e013f310fe13500abb383ddc) | Bounded mutation journal and pull invalidation |
| 6 | [#318](https://github.com/rakshas-oss/YuKKi-OS/pull/318) · [`45186a39`](https://github.com/rakshas-oss/YuKKi-OS/commit/45186a39d9c9936434b6d0c2370d21584b08e897) | Indexed generation dependency propagation |
| 7 | [#319](https://github.com/rakshas-oss/YuKKi-OS/pull/319) · [`45d67545`](https://github.com/rakshas-oss/YuKKi-OS/commit/45d675456969433d338b88821dad7cdabdb59042) | Selective scheduling/broker plan rehydration |
| 8 | [#320](https://github.com/rakshas-oss/YuKKi-OS/pull/320) · [`0ae47900`](https://github.com/rakshas-oss/YuKKi-OS/commit/0ae4790022ec97fee483d8d4339b9099ed8a8386) | Admission reconciliation with explicit backend pressure |
| 9 | [#322](https://github.com/rakshas-oss/YuKKi-OS/pull/322) · [`ea292482`](https://github.com/rakshas-oss/YuKKi-OS/commit/ea292482f65d6ada3179c1fddb7cabac4b194bd0) | Nonblocking local owned-permit reservations |
| 10 | [#323](https://github.com/rakshas-oss/YuKKi-OS/pull/323) · [`ed60a3b2`](https://github.com/rakshas-oss/YuKKi-OS/commit/ed60a3b2f4b1bf9f1b42c7b727c6046a71adff3a) | Bounded execution ledger and reserved broker submission |

- Phase 8 formatting correction: [#321](https://github.com/rakshas-oss/YuKKi-OS/pull/321) · [`d7d9015a`](https://github.com/rakshas-oss/YuKKi-OS/commit/d7d9015a0a5bc5b80b680955ff1a0dc0d1d13cdf). Phase 10 includes the cumulative formatting commit [`b5f508f2`](https://github.com/rakshas-oss/YuKKi-OS/commit/b5f508f298653d4c5755022f079878b6cba653af).
- Earlier post-release Chaos work added bounded heuristic descriptors ([#298](https://github.com/rakshas-oss/YuKKi-OS/pull/298) · [`7861f8bd`](https://github.com/rakshas-oss/YuKKi-OS/commit/7861f8bdd5b5c9e500a1aa16c996a6b303816666)), validated runtime observation interchange ([#299](https://github.com/rakshas-oss/YuKKi-OS/pull/299) · [`2cc9d0e6`](https://github.com/rakshas-oss/YuKKi-OS/commit/2cc9d0e63e1f7c4aab09e2e77f3c8aa268cefb88)), and explicit conditional-pruning permutation recovery ([#304](https://github.com/rakshas-oss/YuKKi-OS/pull/304) · [`9e704d3c`](https://github.com/rakshas-oss/YuKKi-OS/commit/9e704d3c99755e0dba6ae4adc6fee7440b372819)).
- Latest dependency merges: [#309](https://github.com/rakshas-oss/YuKKi-OS/pull/309) · [`2be5fbe7`](https://github.com/rakshas-oss/YuKKi-OS/commit/2be5fbe735759862089ff314537497c23521b94f) (tracing-subscriber 0.3.24), [#311](https://github.com/rakshas-oss/YuKKi-OS/pull/311) · [`5851d133`](https://github.com/rakshas-oss/YuKKi-OS/commit/5851d133cebb7060ac5637751c58659d7009185a) (tracing 0.1.45), [#312](https://github.com/rakshas-oss/YuKKi-OS/pull/312) · [`8fd2a332`](https://github.com/rakshas-oss/YuKKi-OS/commit/8fd2a332090902326b405cc75f5a4a76689798ac) (cc 1.15.0). The reviewed root lockfile also resolves Wasmtime 51.0.2 and quick-xml 0.42.0.
- Native opt-in API only: no automatic crawler or scheduler calls, no new wire fields, no implicit accelerator authorization, no remote cancellation or physical placement guarantee. The existing runtime policies remain authoritative.

See [Hypercompiler how-to](HYPERCOMPILER_HOWTO.md) for a complete function-level
workflow and [VCF](VARIABLE_CONTEXT_FABRIC.md) for detailed contracts.

---

## v6.30.0 (published 2026-12-07 UTC) — heterogeneous eigensolver coordination

The published release documents YuKKi-OS integration with the merged
accelerator and distributed-computation work:

- Track the complete Overhauled NPU sparse Lanczos solver and its bounded,
  cancellation-aware execution contract. YuKKi-OS remains the workload
  coordinator; solver execution and exact CPU residual verification belong
  to the selected Overhauled backend.
- Record the Linux Ethos-U85 sparse SpMV adapter and the supported
  Windows ARM64 Qualcomm QNN HTP adapter as optional backend capabilities.
  Neither backend is assumed present on a generic host.
- Advance the distributed eigensolver coordination core: bounded symmetric
  job validation, stable weighted CSR row partition planning, per-node
  shard/workspace estimates and deterministic scalar collective aggregation.
  This is not yet a complete remote Lanczos implementation: authenticated
  numerical transport, remote SpMV, global vector exchange, cancellation
  and recovery remain follow-on work.
- Preserve Chaos Engine tie-breaking semantics, caller-owned replayable
  scheduler contexts, existing crawler throughput safeguards and wire
  identities. Distribution and accelerator offload remain explicit choices.

The v6.30.0 tag and GitHub Release are published. Hardware and multi-node
qualification are distinct from CPU-only CI and planning-core tests.

---

## v6.29.0 (published 2026-12-07)
Date: 2026-12-07

### HTTP and RTP/RTCP media transport

- Publish authenticated HTTP delivery of length-prefixed YKMC v1 frames for
  existing streams, reusing stream ownership, relay policy, egress budgets,
  idle timeouts and bounded concurrent-session admission.
- Publish opt-in RTP/UDP delivery for existing subscriptions, with bounded
  YKRF/1 fragmentation/reassembly and RTCP sender/receiver-report support.
- Preserve existing YKMC v1, MED1, BRK1/BRK2, NXR1 and WSM1 wire identities.
- Keep codec transcoding, codec-specific RTP payload formats, SRTP, RTSP,
  feedback congestion control and HLS/DASH/CMAF muxing outside this release.

---

## v6.28.0 (published 2026-12-06)
Date: 2026-12-06

### Replayable caller-owned Chaos Scheduler contexts

- Add `ChaosSchedulerContext` with independent caller-owned Lorenz state and an explicit 64-bit rotation seed; retain the existing lazy thread-local compatibility wrapper.
- Add versioned `ChaosSchedulerCheckpoint` values using named numeric fields and Serde rather than serializing the C struct's memory layout. Restore validates the version and all numeric state before returning a new context.
- Add `CrawlerNumaAdvisor::acquire_with_chaos_context` for explicit replayable tie-breaking. The context is consulted only after measured queue/load and capacity ranking produces an exact tie.
- Preserve the default `acquire()` path, disabled-by-default policy, broker and crawler transport, and BRK1/BRK2, NXR1, MED1, YKMC and WSM1 wire identities.

### Heuristic limits and adversarial validation

- Replay requires the same checkpoint, candidate-count sequence, topology, and measured admission/load observations. It does not recreate distributed task timing or guarantee cross-architecture bitwise identity.
- Reject unknown checkpoint versions, non-finite/out-of-range state and malformed field sets; failed restore must not mutate a live context. Zero/one candidate requests must not advance state.
- Verify that a lower-load lane still wins over a chaotic tie signal and that only equal measured lane scores consult the context.
- Keep the signal out of fetch, parse, extraction, WASM, and Math Fabric numeric kernels. It adds no new queue, lock, allocation, broker hop, or per-step atomic increment to the caller-owned path.

### Benchmark and release boundary

- Extend `chaos_scheduler_benchmark` to compare a simple round-robin reference, the thread-local compatibility wrapper, and caller-owned contexts across candidate counts, plus context creation, checkpoint/restore costs, and bounded rejection paths for unsupported versions and non-finite state.
- Add the scheduler Criterion target to the native performance workflow. The microbenchmark is diagnostic only; end-to-end qualification still requires repeated pages/second, lane utilization, admission P50/P95/P99 and CPU-time measurements on the same topology.
- Synchronize root Cargo metadata, the root Cargo.lock package entry and Docker OCI label to 6.28.0. The v6.28.0 GitHub source release was published on 2026-12-06 and has no manually attached binary assets. crates.io upload and OCI publication remain separate actions.

---
## v6.27.0 (published 2026-12-05)

### Distributed crawler workers and worker-local WASM

- Add bounded local-frontier worker scheduling and the mTLS client for Overhauled's `crawl-fabric/1` coordinator.
- Add seed-only and worker-only CLI modes for coordinated multi-host crawls, with worker identity bound to a TLS client-certificate fingerprint.
- Integrate opt-in YCE1 processing into local and remote Frontier workers through `--execute-wasm`. One processor context is shared across sibling tasks so run, concurrency and aggregate-output ceilings remain shared within each YuKKi process.
- Keep URL validation, DNS pinning, robots policy, HTTP fetching, page-memory handling, YCR1 extraction and YCE1 processing on YuKKi workers. Only URL metadata and lease lifecycle messages cross the coordinator link; page bodies and processor outputs remain local.
- Keep the ordinary `Crawler::crawl()` path unchanged and add no default coordinator or broker hop. Preserve BRK1/BRK2, NXR1, MED1, YKMC and WSM1 wire identities.

### Operational limits

- The Overhauled frontier is bounded but in-memory; coordinator restart loses queue and lease state.
- Lease expiry and reassignment make processing at-least-once, not exactly-once. Side-effecting processors need idempotent output keys or duplicate-input tolerance.
- YCE1 run, concurrency and output limits are per worker process, not cluster-wide. Download-byte limits are per YuKKi node; URL admission limits are coordinator-wide.
- Overhauled's `CrawlWorkerDispatchAdapter` remains a separate API for application-supplied prepared work. It does not automatically execute crawler fetches or YCE1 page processors.

### Version and publication boundary

- Synchronize root Cargo, Cargo.lock package entry and Docker OCI label to 6.27.0. Cargo generates the lockfile update in the branch-refresh workflow.
- v6.27.0 was published as a GitHub source release on 2026-12-05. crates.io upload and OCI publication remain separate actions.

---

## v6.26.0 (published 2026-12-04)

### Crawler page memory and broker interoperability

- Add a bounded native page buffer for large crawler documents. Small bodies remain on `Vec`; known-large responses use native mappings and unknown-length bodies promote once after 64 KiB.
- Windows uses the active crawler lane's advisory node hint, `VirtualAllocExNuma`, and `QueryWorkingSetEx` to verify every touched page before reporting `node_verified`.
- macOS uses anonymous `mmap` and `mincore` for a point-in-time residency snapshot. It never reports NUMA-node placement.
- Serialize optional `page_memory` evidence on successful crawler result records; allocation preferences are not treated as placement proof.
- Synchronize the Overhauled platform contract: Linux and Windows can report verified broker-owned generic compute payload placement; macOS remains resident-page telemetry only. Broker arenas and YuKKi crawler buffers are separate allocation domains.
- Keep the 64 KiB promotion threshold heuristic, page byte ceiling, global crawl budget and admission semaphore. Verify after full-body receipt, not per network chunk.
- Keep Wasmtime compilation, Store/instance creation, guest memory, BRK2 framing and other existing wire identities unchanged.

### Validation

- Native Windows/MSVC and macOS crawler page-memory workflow passed formatting, allocator/residency and crawler regression tests.
- Broader YuKKi-OS tests, integration, package validation and WASM crawler workflows passed for the implementation PR head.
- Overhauled native Windows/MSVC and macOS broker allocator workflow passed broker build, allocator verification and broker-service tests.

### Version and publication boundary

- Align the root Cargo package, root Cargo.lock package entry and Docker OCI label to 6.26.0.
- The v6.26.0 tag and GitHub Release are published. crates.io and GHCR publication remain separate.

---
## v6.25.0 (published 2026-12-04)

### Cross-platform supervised WASM worker containment

- Add per-worker containment paths for Linux (Landlock, network-denying seccomp and delegated cgroup-v2), Windows (capability-free AppContainer and Job Object), and macOS (deny-by-default Seatbelt).
- Keep the network-capable YuKKi-OS supervisor outside the worker boundary. Crawler fetches and gateway operations remain in the host; workers use bounded YKSW IPC and are not granted network capabilities.
- Require the platform-specific new_*_sandboxed constructor. The generic WasmWorkerSupervisor::new remains a bounded process runner without this OS containment guarantee.
- Fail closed when controls are unavailable or cannot be installed. Linux requires pre-provisioned finite cgroup-v2 delegation and supported Landlock/seccomp; Windows must assign the suspended worker to its Job Object before resume; macOS refuses unsandboxed fallback if /usr/bin/sandbox-exec is unavailable.
- Document actual resource semantics: Windows Job Object caps memory and CPU rate; Linux enforces cgroup/rlimit controls; macOS caps Wasmtime guest linear memory but not complete host/JIT RSS. sandbox-exec is deprecated by Apple and is a compatibility backend pending an XPC/App Sandbox migration.
- Restore `cargo test --all-targets --locked` in both main Rust test workflows; the published release does not narrow pre-existing all-target validation.

### Adversarial and compatibility boundary

- Exercise real OS launch enforcement, not only policy-string tests. Invalid policy, denied capability, process-start failure, malformed or truncated YKSW IPC, output overflow, timeout and cleanup failure must fail without retrying unsandboxed.
- Host-side crawler networking and worker networking are separate policies. Worker network denial does not replace host egress allowlists or external DDoS mitigation.
- Preserve YKSW framing and existing YKMC, BRK1/BRK2, NXR1 and WSM1 identities.
- The v6.25.0 Git tag and GitHub Release were published on 2026-12-04 UTC with no manually attached binary assets. crates.io and OCI registry publication remain separate.

---

## v6.24.0 (published 2026-12-01)

### Deadline-aware authenticated WASM handoff

- Add `HandoffCallContext` with one monotonic deadline for the complete prepare → chunk transfer → activation sequence; progress on individual chunks does not reset the total budget.
- Add cloneable cooperative cancellation and `DeadlineAwareHandoffTransport`; transports receive the remaining deadline and must apply it to socket connect/read/write waits.
- Add `HandoffSender::deploy_with_context`, preserving the legacy deployment API for source compatibility.
- Validate cancellation/deadlines between transport operations and chunks; preserve receipt verification at the remote activation commit point to avoid blind retries after a possibly successful activation.
- Keep deployment off scheduler, reactor, crawler and browser event loops. A blocking legacy transport cannot be forcibly preempted by the Rust API.

### Compatibility and release boundary

- Existing YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities remain unchanged.
- This release adds a deadline-aware client contract, not a production transport implementation or hard process preemption. Production adapters must provide authenticated transport, finite socket deadlines and cancellation-aware I/O.
- The v6.24.0 Git tag and GitHub Release were published on 2026-12-01. No manually attached binary assets are claimed; crates.io and OCI registry publication remain separate.

---

## v6.23.0 (published 2026-11-28)

### Native browser crawler workflow

- Add a dedicated Crawler utility tab to the native Wry browser runtime, backed by the existing allowlist-constrained native crawler.
- Stream bounded page-completion events to the utility. Result hyperlinks open a YuKKi-generated, text-only extractive summary in the last active main browsing tab; the summary includes a separate original-HTML link.
- Bound summaries to a 480-character visible-text excerpt and up to eight validated links. Keep raw HTML on the native host and out of browser UI events. A 16-record event queue applies backpressure.

### Optional control-plane data-stream adoption

- Add an opt-in crawler metric-publishing control that reuses the node's existing authenticated gateway configuration; no second gateway URL or token is requested.
- Publish batches of 16 schema-v1 numeric observations for browser-WASM adoption. URL, title, excerpt, and raw HTML are excluded.
- Let the browser-WASM workspace discover these observation streams separately from media streams and validate adopted records through its Rust WASM core.
- Keep the observation store bounded to 128 streams, 512 observations per stream, and 16,384 observations total. The initial store is node-local and in-memory, not durable or peer-mesh replicated.

### Boundaries and release status

- This is a browser-facing crawler workflow and numeric telemetry path, not a JavaScript browser, AI semantic summarizer, persistent distributed frontier, or automatic accelerator pipeline.
- Publishing is optional and non-fatal; local crawling and local result navigation remain available when the gateway is absent or publishing fails.
- Existing YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities remain unchanged.
- The v6.23.0 tag and GitHub Release were published on 2026-11-28. No binary assets are manually attached; crates.io publication is separate. See [VERSIONING.md](VERSIONING.md) for release and distribution boundaries.

---

## v6.22.1 (published 2026-11-27)

### Post-release validation maintenance

- Correct the NDJSON streaming regression test to reflect the incremental decoder contract: a final record without a newline remains buffered by `push()` and is validated by `finish()`.
- Apply the pinned Rust 1.98.1 rustfmt formatting to `guest-worker/src/lib.rs`.

### Scope

- No decoder implementation, runtime behavior, public API, protocol framing or independently versioned browser/WASI workspace package is changed.
- The v6.22.1 GitHub Release is published with native/browser/WASI assets and SHA256SUMS attached.

---

## v6.22.0 (published 2026-11-26)

### User-selected crawler processing

### User-directed execution over ingested data

- Add the native YCE1 `CrawlerDataExecutor` API for explicitly running user-selected, capability-free core-Wasm processors over successfully fetched page bytes.
- Wire the API into `Crawler::crawl_with_processor` and the native `yukki_crawl --execute-wasm` workflow; persist results through a caller-provided sink (the CLI uses a digest-named local-file sink).
- Add per-page processor/input/output digests, output byte counts, execution duration, output references and error provenance to JSON reports.
- Give each invocation a fresh Wasmtime Store/instance; reject imports and bound module size, input/output bytes, guest memory and fuel. Cap processing at four concurrent instances, 1,024 runs and 64 MiB aggregate output per crawl.
- Keep crawled content opaque: pages cannot install/select processors and page scripts are never implicitly executed. Applications remain responsible for user authorization, processor provenance, job admission and audit logging.

### Bounded multivariate stream observation decoding

- Add the incremental NdjsonObservationDecoder API for untrusted schema-v1 numeric observations.
- Preserve source ID, sequence, timestamp and missing-value positions; accept up to 32 dimensions and reject unknown fields, unsupported schema versions, invalid source IDs, oversized records and non-finite values.
- Bound retained incomplete input to 16 KiB by default and emitted complete records to 256 per push by default. Source authentication, per-tenant admission, network ingestion and backpressure remain application responsibilities.

### Cross-repository aggregation

- Pair with the published Overhauled v1.11.0 fixed-memory multivariate_stats library for online pairwise covariance and Pearson correlation across up to 32 dimensions. Missing dimensions are omitted pairwise; each matrix cell carries its own sample count.
- Aggregation remains CPU-only and caller-driven. It does not introduce a BRK message, raw-page transfer, automatic broker route or GPU/NPU dispatch.

### Boundaries and release gate

- Existing YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities remain unchanged.
- The NDJSON decoder parses data; it does not authenticate sources or authorize forwarding.
- The YCE1 processor runs only when an application or operator explicitly selects a module. It does not execute instructions supplied by crawled content.
- The v6.22.0 tag and GitHub Release were published on 2026-11-26. The release currently has no attached binary assets; GitHub Release publication does not imply crates.io availability. See [VERSIONING.md](VERSIONING.md) for the current published v6.24.0 baseline and future release process.

---

## v6.21.0 (published 2026-11-26)

### Bounded WASM crawler fabric and metriculation

- Add the opt-in native `yukki_crawl` CLI and crawler library with native asynchronous HTTP/HTTPS networking and a separate no-std YCR1 HTML extractor guest.
- Isolate extraction in Wasmtime with no imports/WASI and explicit guest memory/fuel ceilings. The guest handles bounded static HTML title/link extraction only.
- Require explicit allowed DNS domains, pin validated DNS answers, reject private/special-use destinations, disable inherited proxies, refuse redirects, fail closed on robots policy errors, and enforce per-host pacing, page/crawl byte budgets, request timeouts and bounded concurrency.
- Emit JSON page records with retrieval time, HTTP status, byte count, SHA-256, title, normalized links, fetch/extraction timings and error provenance, plus crawl-level counts and means.
- Add paired Overhauled v1.10.0 constant-memory aggregation for normalized numeric page observations. The C++ accumulator is a separate CPU library; it does not define a BRK message or accept raw HTML.
- Merge the Aikido remediation and crawler validation fixes in PR #188. This is not a substitute for independent security review.

### Boundaries and release gate

- This is not a browser renderer, JavaScript engine, form/CAPTCHA automation system, distributed frontier, durable historical database or automatic accelerator pipeline.
- No YKMC, BRK1/BRK2, NXR1 or WSM1 wire-format change is intended.
- The crawler requires network egress controls at deployment level; application SSRF protections do not replace a restricted network namespace/firewall.
- The v6.21.0 GitHub Release was published on 2026-11-26 with native/browser/WASI assets and SHA256SUMS. See [VERSIONING.md](VERSIONING.md) for v6.22.1 release history and the current published v6.24.0 baseline.

---

## v6.20.0 (published 2026-11-26)

### Bounded persistent broker transport and strict sidecar routing

- Add an endpoint-scoped persistent BRK1/BRK2 TCP connection pool with one request/response exchange per lease; retain existing framing and correlation semantics.
- Bound active plus idle sessions with `YUKKI_GPU_MAX_CONNECTIONS` (default 16, maximum 256). Recycle only fully decoded successful exchanges; discard uncertain sockets and do not automatically replay non-idempotent requests.
- Add `YUKKI_GPU_REQUIRE_MTLS_PROXY=true` strict mode to reject non-numeric or non-loopback endpoints and route traffic through a local mTLS sidecar.
- Pair with Overhauled PR #93: bounded client sessions, loopback-only plaintext listener guard, TLS 1.3 stunnel profile and optional fsync-backed replay-nonce journal.

### Compatibility, security and release boundaries

- Preserve YKMC, BRK1/BRK2, NXR1 and WSM1 identities; no wire-format version change is introduced.
- The Rust socket pool remains plain TCP. TLS is terminated by the documented sidecar; the client does not inspect the sidecar's negotiated certificate identity.
- TLS peer identity is not yet passed into receiver authorization. Durable replay nonce records do not make staged artifact bytes, prepared deployments or active-release state restart-safe.
- Non-idempotent operations are not automatically replayed after an ambiguous failure. Existing untrusted-stream paths remain independently available under their existing bounds.
- PR #184 restored the missing `rand 0.9.5` Cargo.lock dependency entry; that repaired lockfile resolution but did not remediate the separately reported low-severity transitive rand advisory.
- The `v6.20.0` Git tag and GitHub Release were published on 2026-11-26 with native/browser/WASI assets and SHA256SUMS. This does not claim crates.io publication.

---

## v6.19.0 (published 2026-11-24)

### Native browser runtime and graphics delegation

- Add the native `yukki-browser` runtime as a separate workspace package, using WebKitGTK on Linux and WKWebView on macOS.
- Exercise Linux X11/Xvfb, native Wayland and XWayland startup paths with deterministic headless smoke orchestration; add macOS runtime contract/build coverage.
- Add a bounded CPU graphics benchmark smoke path and upload platform benchmark reports with the runtime artifacts.
- Expose explicit BRK2 device-preference APIs for browser WSM1 and inference work; return broker-reported backend telemetry so callers can distinguish requested from actual execution.
- Keep browser-runtime package versioning independent at `0.1.0`; this release advances only the native `yukkios` package.

### Compatibility and boundaries

- The browser shell is native desktop software, not the browser-WASM gateway or WASI guest worker. It does not make Windows/MSVC a supported native target.
- GPU/NPU delegation remains broker-mediated and capability-dependent. A preference is not proof of accelerator execution; CPU fallback and exact-CPU policy remain authoritative.
- Existing YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities remain unchanged.
- The `6.19.0` Git tag and GitHub Release were published on 2026-11-24. This does not claim crates.io publication.

---

# Changelog

## v6.18.0 (published 2026-11-22)

### Authenticated WASM handoff sender

- Add the native Rust sender API with pluggable signing and receiver-receipt verification.
- Separate deployment-sender identity from artifact-publisher provenance; construct canonical manifests/digests and sign prepare, sequential bounded artifact chunks and activation requests.
- Keep key storage and transport security caller-supplied. The client does not silently use plaintext TCP as a substitute for authenticated transport.
- Pair with the Overhauled receiver in PR #86. This is not yet an authenticated network listener or a durable cross-process deployment transaction; protected transport and durable replay/staging integration remain deployment requirements.

### Streaming flood resistance without publisher gating

- Preserve ingestion and consumption of untrusted streams; stream trust is independent of executable-artifact publisher authorization.
- Enforce hard media-store ceilings of 64 MiB retained data, 256 streams, 16,384 retained chunks and 256 KiB per chunk.
- Add global/per-stream chunk and byte token buckets plus stream-open churn rate limiting.
- Retain gateway and WebSocket global/per-peer request and connection caps, control-rate limits, timeouts, bounded relay work, quotas and acknowledgement backpressure.
- These controls bound application resource use; upstream edge filtering is still required against volumetric network floods.

### Release metadata and boundaries

- Advance the native yukkios Cargo package, root lockfile, OCI image label, README, versioning guide and version assertion to 6.18.0.
- Keep browser-WASM and WASI guest-worker workspace package versions independent at 0.1.0.
- Preserve YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities. The 6.18.0 GitHub Release was subsequently published; no external package registry upload is implied.

---

## v6.17.0 (published 2026-11-22)

### WebAssembly composition and authenticated handoff contract

- Infer conventional core-Wasm module imports when an import namespace exactly
  matches a module ID in the same composition program. Explicit bindings remain
  supported for aliases; inferred dependencies continue through dependency
  ordering, exact function-signature validation and linker registration.
- Add the authenticated WASM handoff v1 protocol document and shared JSON
  Schema covering signed capability offers, prepare requests, decisions,
  receipts, cancellation and bounded digest-verified artifact chunks.
- Specify Ed25519 signatures over RFC 8785 canonical bytes, sender/audience
  binding, expiry and replay checks, backend capability negotiation and
  separate prepare/activate phases.

### CI validation

PR #164 merged after all four required workflows passed on
`ced85a24636b35c2506f83a47ffd57cee918e996` (2026-11-22): Test & Code Quality,
Multi-Platform Build, Integration Tests, and Coverage & Metrics. Validation
included native Linux/macOS/Windows unit tests, supported Linux/macOS builds,
WASI and browser-WASM validation, security/dependency audits, formatting and
Clippy, Docker build, mesh and ABI/FFI tests, paired Overhauled BRK1/BRK2
conformance and live Rust-to-C++ interoperability, simulated NPU/CPU fallback,
coverage and Criterion benchmarks. The pull-request release-archive job was skipped because no release-tag
event occurred; the post-merge release event built and attached 10 assets.

### Compatibility and security boundaries

- No YKMC, BRK1/BRK2, NXR1 or WSM1 wire-format change is intended.
- The authenticated handoff is a protocol specification, not a completed
  network receiver or distributed deployment implementation. Receiver-side
  cryptographic enforcement, durable replay state, publisher provenance checks
  and cross-repository activation remain separate implementation work.
- The `6.17.0` tag points to `c07052f2011dc727c4a0cb7a0684a8ca435faa52`.
  The GitHub Release is published with 10 assets, including SHA256SUMS.
- GitHub Release publication does not imply publication to external package
  registries.

## v6.16.0 (published 2026-11-21)

### Broker discovery and BRK2 locality-placement codec

- Add the bounded lease-based broker service registry and optional endpoint advertisement through `YUKKI_BROKER_ENDPOINT`, relayed over the authenticated peer mesh with bounded hop count, lease expiry, message-ID deduplication and replay to newly joining peers.
- Clarify that this is bootstrap-relayed authenticated gossip with an in-memory lease cache, not Kademlia or a full DHT. Discovery records are not authorization; BRK1/BRK2 transport still requires a trusted private network or independently authenticated proxy.
- Add Rust BRK2 request field 14 locality-intent and response field 13 placement-result codec helpers, with bounded nested-TLV validation and explicit criticality rules.
- Preserve the response rule that an absent placement result means unknown/not applied, never successful placement.

### Ownership and limitations

YuKKi-OS owns workload policy and broker endpoint discovery; Overhauled owns local queueing, admission, worker placement and execution. This release does not add a broker-owned NUMA allocator or verify physical memory placement. The codec does not automatically request locality from the GPU adapter and makes no placement claim for WASM linear memory, datasets, accelerator staging, GPU VRAM or NPU memory. The discovery layer is not a DHT and does not authenticate broker transport.

### Release gate

Require native platform tests, browser-WASM and WASI validation, integration and live Overhauled interoperability, formatting/Clippy, security and dependency audits, coverage and benchmark smoke tests. Do not tag or publish v6.16.0 until all required checks pass and the release commit is approved.

# Changelog

## v6.15.0 (published 2026-11-21)

### Parallel spatiotemporal payload resolution

- `SequencePolicy::AllowAll` bypasses sequence-state locking and sends
  directly to the bounded destination queue.
- Strict `RejectNonIncreasing` sequencing uses a short route-map lookup and
  per-source mutex, allowing different sources targeting the same destination
  to validate and enqueue concurrently while preserving atomic check/enqueue/
  watermark semantics for each individual source.
- Strict sequence tracking is bounded to 65,536 source entries per route.
  The new `ResolverError::SequenceSourceLimit` reports a saturated tracking
  map; queue-full failures do not advance the source watermark.

### Load-aware composed-program scheduling

- Added `TimeWeightedSpatialScheduler::ranked_candidates_with_load` to rank
  replicas using service-time EWMA multiplied by current active-call load,
  while retaining the bounded spatial-locality preference.
- Active-call counts are a scheduling snapshot, not a reservation or queue
  depth guarantee. Non-blocking Store admission remains the final check;
  saturated programs still report `ProgramSaturated`.

### Lower-contention native benchmarks

- Dataset and eigensolver benchmark workers claim adaptive chunks instead of
  issuing a shared atomic operation for every batch/solve.
- Workers keep latency, checksum, residual and orthogonality metrics locally,
  then merge after all workers join. Numerical quality checks remain visible
  in the measured run.
- The optimization reduces shared benchmark instrumentation in the hot path;
  it is not a claim of a universal throughput or power improvement.

### Compatibility and release boundary

- No YKMC, BRK1/BRK2, NXR1 or WSM1 wire-format changes are introduced.
- The new resolver sequence-source error is an explicit bounded-resource
  outcome. Strict per-source ordering and no-watermark-advance-on-queue-full
  semantics remain intact.
- v6.15.0 was published after native/browser/WASI, integration, format,
  Clippy, audit, coverage and benchmark checks pass and the release commit
  is reviewed.

## v6.14.0 (published 2026-11-20)

### YuKKi-aware broker worker directives

- Added public `WorkerClass` and validated `WorkerDirective` types for
  Control, RealtimeSpatial, Throughput, ExactCpu and Inference workloads.
- Derive stable logical spatial affinity from resolved NXR1 source/destination
  routes and preserve the resolver's advisory NUMA hint.
- Map existing `TaskProfile` semantics into worker classes: ExactCpu takes
  precedence for exact-precision work; spatial context selects
  RealtimeSpatial; explicit inference profiles select Inference; remaining
  and data-parallel work selects Throughput.
- Convert relative `deadline_ms` values to checked absolute Unix-nanosecond
  BRK2 deadlines using a caller-supplied submission timestamp.
- Extend the Rust BRK2 codec with optional worker class, affinity and
  preferred-NUMA request fields 11–13.
- Add `submit_wsm1_task_with_worker_directive`, requiring BRK2 when a
  directive is present and returning optional worker telemetry. Lifecycle
  operations use Control; generic BRK2 WSM1 tasks default to Throughput;
  callers explicitly select Inference for model inference.
- Add policy/protocol tests and live Overhauled interoperability coverage.

### Compatibility and boundaries

- YuKKi-OS selects workload meaning and policy; Overhauled owns local worker
  queues, admission, CPU/NUMA placement, backend selection and execution.
- NXR1, WSM1 and BRK envelope identities are unchanged. BRK1/raw WSM1 paths
  remain compatible and do not transmit worker directives.
- The logical affinity key and NUMA hint are advisory. Actual NUMA placement
  is reported by Overhauled only when its Linux affinity operation succeeds.
- The v6.14.0 tag and GitHub release were published on 2026-11-20. External
  package publication remains a separate verification step.

---

## Unreleased

## v6.13.1 (release candidate; tag pending)

### Browser-WASM benchmark hardening

- Added bounded CLI validation: at most 1,000 iterations, 1,024 operations
  and the fixed 512-entity spatial capacity; broker ports and device
  preferences are range/enum checked.
- Hardened manifest, dataset and profile validation, including size ceilings,
  IDs, finite spatial outputs, resolver success and simplifier result bounds.
- Added an optional Node-to-Overhauled BRK2 benchmark leg. It sends
  host-prepared numeric records as ordinary inference requests and verifies
  response schema, request/task correlation, success status, backend identity,
  selected-GPU consistency, output bounds and deterministic CPU results.
- Reports now explicitly distinguish local-only Wasm measurements from live
  broker interoperability. They do not claim WSM1 guest execution, browser
  rendering, streaming, NUMA scheduling, or physical accelerator qualification
  unless the relevant path is separately exercised.

### Interoperability documentation and architecture maps

- Clarified the browser-WASM benchmark bridge as direct BRK2 inference traffic,
  separate from production WSM1 guest/task lifecycle operations.
- Added step-by-step instructions for running the optional CPU-only broker
  round trip and interpreting backend/fallback telemetry.
- Added ANSI-inspired full-colour SVG architecture maps and terminal
  renderers for both repositories, distinguishing library primitives from
  daemon/HTTP features and preserving the YuKKi-OS/Overhauled responsibility
  boundary.
- Preserved YKMC, BRK1/BRK2, NXR1 and WSM1 wire contracts.

### Release metadata and qualification

- Bumped the native Cargo package/root lockfile, OCI image label, library
  banner and version metadata assertion to 6.13.1.
- v6.13.1 was superseded before publication by v6.14.0; do not treat it as
  a published tag or release.
- Benchmark improvements are qualification-tool improvements; no universal
  throughput, latency, power or OPEX gain is claimed.

## v6.13.0 (published 2026-11-18)

### Native composed WebAssembly programs

- Added `CompositionRuntime` to assemble one or more live policy programs
  from a validated directed acyclic graph of core-Wasm modules and typed
  function imports.
- Added SHA-256 content-addressed, bounded in-process module caching and
  isolated per-replica Wasmtime Stores. Multi-replica execution requires an
  explicit `stateless: true` manifest declaration.
- Added atomic process-local activation of a prepared multi-program release;
  failed preparation leaves the active release unchanged, while already
  admitted calls retain their previous program set until completion.
- Added time-weighted replica ranking with stable SplitMix64 logical affinity,
  7/8 prior plus 1/8 latest-sample service-time EWMA, a 25% non-locality
  penalty and non-blocking Store admission. Full saturation returns an
  explicit `ProgramSaturated` error.
- Clarified that logical shard affinity is not geographic scheduling or
  physical NUMA pinning, and that composition remains a library API without a
  built-in CLI or HTTP deployment endpoint.

### Documentation and release metadata

- Aligned the architecture and sysadmin guides with the separate
  `ModuleLifecycleManager` and `CompositionRuntime` APIs, including exact
  scheduler scoring behavior and a WAT-to-Wasm build sequence.
- Updated the API reference, README, changelog, versioning guide, Cargo
  package/lockfile, OCI label and version metadata test to `6.13.0`.
- Preserved the YuKKi-OS/Overhauled boundary and existing YKMC, BRK1/BRK2,
  NXR1 and WSM1 protocol contracts.

---

## v6.12.0 (published 2026-11-18)

### Manifest-driven multivariate datasets and benchmark policy

- Added a bounded native JSON/JSONL manifest pipeline. Source rows and declared
  feature fields are the benchmark inputs; profiles define warm-up/sample
  windows, batch sizes, worker counts, objectives, and optional latency limits.
- Added `yukki_dataset_bench` to run NXR1 encode/decode and domain-scoped
  geospatial workload measurements across drone, finance, and environmental
  records. Reports preserve source identity, throughput/latency, working-set
  estimates, checksums, and the measured candidate selected by each profile.
- Connected measured dataset recommendations to YuKKi-OS bounded queue-policy
  APIs without changing broker/protocol wire formats or creating an artificial
  second dataset.

### Native symmetric numerics

- Added a bounded cyclic-Jacobi real-symmetric eigensolver for finite matrices
  with dimensions 1..=64. It returns ascending eigenvalues, column eigenvectors,
  residual and orthogonality diagnostics, and explicit failures for invalid,
  asymmetric, non-finite, overflowed, or non-convergent input.
- Added a domain-checked real arcsecant mapping, defined only for finite
  eigenvalues with `|lambda| >= 1`; this mapping is an optional representation,
  not a replacement for the eigensolver.
- Added `yukki_eigensolver_bench`, which consumes the same manifest feature
  fields, builds bounded correlation-matrix batches, measures throughput and
  P95 latency, and reports numerical quality alongside the selected candidate.
- Kept the numerical implementation in YuKKi-OS. Overhauled can measure
  broker/backend execution through its existing adapter and must not duplicate
  the eigensolver algorithm. No GPU/NPU acceleration or power-opex reduction
  is claimed by this CPU reference implementation.

### Browser spatial, spatiotemporal, and WASM workflows

- Documented the browser-WASM WGS84/ECEF and ENU transforms, Hermite
  interpolation, bounded 512-entity store, antimeridian-aware bounding boxes,
  freshness/distance-constrained nearest-observation resolution, and iterative
  arc–secant–tangent trajectory simplification.
- Added a user how-to for the browser spatial panel and the Manifest of Drones
  schema as a domain-neutral catalogue for drone telemetry, finance/market-site
  data, environmental mapping, real-estate observations, and similar
  multivariate sources. Full domain attributes and provenance remain on the
  host side; the spatial WASM ABI carries only the required spatial identity
  and time fields.
- Preserved the separate YuKKi-OS and Overhauled repositories, plus existing
  YKMC, BRK1/BRK2, NXR1, and WSM1 wire contracts.

### Benchmark infrastructure and release metadata

- Retained fixture-driven Criterion microbenchmarks and the browser-WASM Node
  runner that instantiates the actual compiled `wasm32-unknown-unknown`
  module. Native Criterion and browser-WASM CI reports remain diagnostic;
  shared-host timing thresholds are not used.
- Bumped the Rust package, root lockfile entry, OCI image label, README,
  versioning guide, API reference, and version assertion to `6.12.0`.
- Kept browser-WASM package versioning and the WASI guest artifact independent.

## v6.11.0 (superseded merged candidate; no tag published)

- Integrated the first browser spatial/spatiotemporal and native Criterion
  fixture candidate.
- This merged candidate was superseded before release tagging after required
  CI validation exposed benchmark type, ownership, and formatting defects.
  No `v6.11.0` release artifact or tag should be treated as published.

## v6.10.0 (last published release before the v6.11.0/v6.12.0 candidates)

### Event-driven draining, mesh validation, and NXR1 interoperability

- Replaced polling in WASM module draining with event-driven
  `tokio::sync::Notify` wakeups registered before counter inspection.
- Rejected non-finite mesh coordinates before R-tree insertion.
- Validated peer-advertised address lengths before broadcasting node-fleet
  updates.
- Hardened remote stream relay sequence arithmetic and validated complete
  upstream batches before mutating the mirror.
- Added real 256-byte NXR1 encode/decode Criterion benchmarks.
- Rejected negative WASM bridge timeouts before invoking the host handler.

---

## v6.9.5 (archived)

### Remote stream relay and dashboard

- Added `StreamRelay` to mirror discovered remote streams locally with shared,
  rate-limited upstream pulls, plus `OriginChunkClient` for authenticated HTTP
  metadata and chunk-range requests.
- Added the gateway stream dashboard at `/dashboard`; the static page is
  public, while stream data still requires the bearer token.
- Applications opt in by wiring a relay into `serve_with_relay`; the CLI does
  not configure an origin or relay automatically.
- The origin client uses plain HTTP with bounded I/O and response sizes; use a
  trusted network or TLS-terminating proxy. Origin descriptors omit codec
  metadata, so `OriginChunkClient` reports the codec as `unknown`.
