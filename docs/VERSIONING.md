# YuKKi-OS — Versioning

> **Plain-language guide:** A release tag identifies one exact source version. CI is automated build/test checking; publication and device qualification are independent. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Release state

- **Post-release development:** [review-first security patch production](PATCH_PRODUCTION.md), bounded source/dependency candidate generation and optional draft PR; not part of the v6.34.0 release tag. Existing releases are not changed.

- **Current GitHub source release:** [v6.34.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.34.0) (2026-12-28 UTC). Check the live release page for attached assets and checksums; GitHub-generated source archives are not prebuilt runtimes. Previous release: [v6.33.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.33.0) (2026-12-27 UTC).
- **Root Cargo package and lockfile package entry:** 6.34.0 at the current release tag and on main.
- **Previous release-preparation merge (v6.32.0):** [`5ec10b38579e`](https://github.com/rakshas-oss/YuKKi-OS/commit/5ec10b38579eb5c47c83b79db16fee99f3a75d2b) ([PR #332](https://github.com/rakshas-oss/YuKKi-OS/pull/332)); root dependency resolutions unchanged.
- **OCI image label:** 6.34.0 at the current release tag and on main. GHCR publication remains separate.
- **Immutable-tag caveat:** v6.34.0 and earlier release tags remain immutable. crates.io upload and OCI publication are independent actions.
- **Rust toolchain:** 1.98.1. **Runtime binary:** `yukki_core_node`.
- **Independent workspace packages:** native browser runtime, browser-WASM, crawler extractor and WASI guest remain independently versioned at 0.1.0.
- **External package publication:** crates.io and GHCR are not implied by a GitHub source release.

## Branch and release baseline

- **Release source:** [v6.34.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.34.0); merged [PR #338](https://github.com/rakshas-oss/YuKKi-OS/pull/338) at [`a0483f61f71d`](https://github.com/rakshas-oss/YuKKi-OS/commit/a0483f61f71d86e5b5da58c771e4b99cce834769). The tag identifies the precise source.
- **Maintenance branch:** No `release/v6.32.0` branch was present at verification; use the tag. The earlier [`release/v6.31.0`](https://github.com/rakshas-oss/YuKKi-OS/tree/release/v6.31.0) branch remains separate.
- **Development branch:** [`main`](https://github.com/rakshas-oss/YuKKi-OS/tree/main) — may contain later fixes; not itself a released baseline.

Use the immutable tag for reproducible checkouts and citations. A separate maintenance branch, if created, should start at the exact published commit; `main` remains the integration branch. Older releases remain accessible by tag and need no extra branch unless maintenance warrants one.

## v6.34.0 published scope

The [Security Hypercompiler Fabric](SECURITY_HYPERCOMPILER.md) adds explicitly authorized signed host-WASM replacement compilation, isolated smoke validation, generation-fenced in-process activation and separately authorized rollback. See [release notes](RELEASE_NOTES_v6.34.0.md), [exact-merge quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52177878505) and [integration CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52177878535). Publication is not complete production or device qualification. Source/dependency candidate production is separate post-release work; it does not extend the signed activation boundary.

## v6.33.0 release scope

Implements [PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) merged at [`65b3309268df`](https://github.com/rakshas-oss/YuKKi-OS/commit/65b3309268dfeb24b710052717ba79420c8083e6).
Root package, root lockfile package entry, and OCI version label are aligned at 6.33.0; external package versions and dependency resolutions remain unchanged.

| Working factor | Release scope | Qualification boundary |
| --- | --- | --- |
| Service boot | Native opt-in VCF recipe/plan preparation; initial offline connection retry | No kernel compilation, offline peer admission, continuous rejoin, or remote dispatch |
| Cache | Up to 16 KiB recipes; max 64 plans; exact live topology/policy match and fresh handles | No executable binary cache, durable workload checkpoint, or measured speedup |
| Accelerator-facing guest | Optional digest-pinned local Wasm ≤1 MiB; host CPU compile and XPU ABI validation | No activation at startup, device-side kernel compilation, or inferred hardware readiness |
| Offline update bridge | Single-writer 32-record, 64 KiB intent outbox and caller-authorized authenticated handoff | No automatic daemon or blind retry of ambiguous attempts |
| CI | [Feature PR quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237917): Rustfmt, Clippy, Ubuntu tests (11 new tests), lockfile, Docker, RustSec passed; [package validation](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237860) and [paired numerical conformance](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237841) passed | Feature-head evidence only; remaining jobs, release-preparation/merge CI, physical hosts and live handoff qualification are separate |

[Dedicated boot how-to](HYPERCOMPILE_BOOT_HOWTO.md) · [Reference](HYPERCOMPILE_BOOT.md) · [Release notes](RELEASE_NOTES_v6.33.0.md). Track [release-preparation merge quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52171837808); source publication is distinct from full CI and production qualification. Existing wire identities, crawler behavior, worker security boundaries and Chaos semantics are unchanged.

## v6.32.0 published scope

**Published release pair (2026-12-25 UTC):** [YuKKi-OS v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) ([`5ec10b38579e`](https://github.com/rakshas-oss/YuKKi-OS/commit/5ec10b38579eb5c47c83b79db16fee99f3a75d2b)) and [Overhauled v1.21.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.21.0) ([`d92e3b8ad937`](https://github.com/rakshas-oss/overhauled/commit/d92e3b8ad9372a7c6b69c9fffee837399e2124ea)) include the opt-in YSP1 CPU numerical reference from [YuKKi-OS #330](https://github.com/rakshas-oss/YuKKi-OS/pull/330) and [Overhauled #173](https://github.com/rakshas-oss/overhauled/pull/173). Earlier paired conformance tested Overhauled revision [`5e2fd392`](https://github.com/rakshas-oss/overhauled/commit/5e2fd3924931812f5bd52981d989809983473ce0); the v6.32.0 workflow pins merged worker revision [`7002c173`](https://github.com/rakshas-oss/overhauled/commit/7002c1738bc007822d36d6f231cc736a7eeeafac). Source publication does not imply full CI or physical multi-host/accelerator qualification.

The reference implementation uses a central coordinator to send full vectors and row-local compressed sparse row (CSR) shards sequentially to mutually authenticated TLS 1.3 CPU workers. It gathers complete rounds, performs global reductions and Lanczos iteration, verifies the final residual against the original matrix locally, and supports cooperative cancellation, absolute deadlines and fresh-attempt restart. It does not remotely preempt admitted CPU work or implement durable checkpoints, reassignment, persistent device-resident shards or peer halo exchange.

[Paired numerical CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741293065) passed six Rust numerical unit tests and a real two-worker loopback TLS process test (including authentication/identity negative cases and a known eigenpair). [Rustfmt and Clippy](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292635) passed, as did the [separate fixture-to-CPU-eigenpair benchmark](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51741292611); macOS jobs were cancelled in the broader workflows. These results are correctness/conformance evidence, not physical multi-host, accelerator, production security or measured distributed throughput qualification.

See the [distributed numerical transport guide](DISTRIBUTED_NUMERICAL_TRANSPORT.md). Root Cargo, lockfile and OCI metadata are 6.32.0 in the published source; Unity UPM remains 0.2.0.

For the new release baseline, track [numerical interop CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51748500896), [quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51748500987) and [platform build CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51748501004). These runs had not completed at verification; the earlier successful conformance runs below remain separate evidence.

The [Hypercompiler how-to](HYPERCOMPILER_HOWTO.md) covers explicit use of the
native VCF modules through Phase 10. Use a pinned, reviewed source revision
when using these APIs. A context-aware plan, local admission reservation and
execution ledger are not a new executable, protocol or physical accelerator
guarantee. The existing v6.30.0 tag remains unchanged. The [changelog](CHANGELOG.md)
tracks merged phase commits and dependency changes; release/package publication
requires a separate decision.

## v6.31.0 published scope

The v6.31.0 release consolidates the post-v6.30.0 [Variable Context Fabric (VCF)](VARIABLE_CONTEXT_FABRIC.md), including all ten phases, bounded dependency traversal and invalidation, admission reservations, and execution tracking. It includes the opt-in Unity SDK `com.rakshas.yukkios` 0.2.0 ([PR #325](https://github.com/rakshas-oss/YuKKi-OS/pull/325)): authenticated multivariate telemetry and validated simulation intents prepared by a trusted Rust host for explicit BRK2 dispatch. No new wire identity, implicit scheduler/accelerator eligibility, or crawler hot-path dependency is introduced. Unity Editor/player, actual accelerator execution and end-to-end deployment qualification are separate gates.

The Unity UPM package is independently versioned at 0.2.0; it is not a Cargo package. The paired Overhauled v1.20.0 and Stovecoil v0.2.0 releases are independent. The published v6.30.0 tag and artifacts remain unchanged.

| Working factor | In release | Evidence boundary |
|---|---|---|
| Native context-aware orchestration | VCF bounded registry, dependencies, admission/reservations and execution ledger | Explicit opt-in; no new compiler, no implicit dispatch or remote cancellation |
| Distributed and heterogeneous execution | Existing mesh, sandboxed browser/guest, sparse coordination and BRK2 | Not a complete remote multi-node Lanczos implementation or proof of physical GPU/NPU placement |
| Qualification | [Release build/publish](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/51678866827) passed all 14 displayed jobs | Separate main-push macOS tests were cancelled; Unity Editor/player, physical devices and throughput qualification remain separate |

## v6.30.0 published release scope

The published release coordinates the merged heterogeneous sparse-eigensolver work
without overstating the current distributed implementation. YuKKi-OS owns
workload policy and coordination; Overhauled owns the optional accelerator
solver execution and exact CPU residual verification. The release records
optional Qualcomm QNN HTP and Linux Ethos-U85 sparse SpMV adapters, subject to
their platform and hardware requirements.

The v6.30.0 distributed eigensolver core validates bounded symmetric jobs,
plans stable weighted CSR row partitions, estimates per-node shard/Krylov
workspace and performs deterministic scalar collective aggregation. It does
not yet implement authenticated numerical wire transport, remote SpMV, global
vector exchange, complete multi-node Lanczos execution, cancellation or
recovery. The post-release CPU reference described above addresses these at preview scope; durable recovery and physical qualification remain follow-on milestones.

The v6.30.0 release preserves the caller-owned replayable Chaos Scheduler
contract, default crawler behavior and existing protocol identities. It is
published and immutable. Hardware qualification, multi-node validation and
external package publication remain separate actions.

## v6.29.0 published release assessment

The published v6.29.0 release adds authenticated HTTP streaming for
length-prefixed YKMC v1 frames and opt-in RTP/UDP delivery for existing
subscriptions, including bounded YKRF/1 fragmentation/reassembly and RTCP
sender/receiver-report support. Existing stream ownership, egress budgets,
timeouts and wire identities remain in force.

The release does not add codec transcoding, codec-specific H.264/H.265/Opus/
AV1 RTP packetization, SRTP, RTSP signalling, feedback-driven congestion
control or HLS/DASH/CMAF muxing. The v6.29.0 tag and GitHub Release are
published and immutable; crates.io upload and OCI publication remain separate.

---

## v6.28.0 published release assessment

The published v6.28.0 release adds the caller-owned replayable Chaos Scheduler context and its explicit NUMA-admission entrypoint. A versioned, field-based checkpoint records the Lorenz state and 64-bit rotation seed; restore checks the checkpoint version and numeric state transactionally before returning a context.

The context influences only exact ties after measured lane pressure and capacity ranking. It cannot override deadlines, capacity, explicit placement or global admission limits. The feature remains opt-in; the default crawler admission path, the legacy thread-local compatibility wrapper, network/worker mechanics and protocol identities remain compatible.

Replay is conditional on the same checkpoint, candidate-count sequence, topology and measured admission observations. It does not capture concurrent distributed task timing or guarantee cross-architecture bitwise identity. The new Criterion suite measures tie-selection and checkpoint overhead in isolation; it is not an end-to-end crawler performance claim. Production enablement requires controlled same-host workload qualification.

The root Cargo package, root Cargo.lock package entry and Docker OCI label are aligned at 6.28.0. The v6.28.0 tag and GitHub Release are published and immutable; crates.io upload and OCI publication remain separate actions.


## v6.27.0 published release assessment

The published v6.27.0 release integrates the distributed crawler across YuKKi-OS and Overhauled. YuKKi provides bounded local worker scheduling, a TLS 1.3 mTLS client for the Overhauled `crawl-fabric/1` coordinator, seed-only and worker-only CLI modes, and opt-in worker-side YCE1 processing through `--execute-wasm`. Overhauled provides bounded shared URL admission, deduplication, hostname lease pacing, fencing, retry/reassignment and an embeddable adapter for explicitly prepared work.

YuKKi remains the only URL-fetch authority. URL normalization, allowlists, public DNS pinning, robots policy, HTTP fetching, page-memory handling, YCR1 extraction and optional YCE1 execution remain on YuKKi workers. Only URL metadata and lease lifecycle messages cross the coordinator link. The separate Overhauled `CrawlWorkerDispatchAdapter` does not automatically execute crawler fetches or receive page HTML.

The YCE1 processor context is shared across sibling tasks within each YuKKi process. Run, concurrency and aggregate-output ceilings are per process, not cluster-wide; download-byte ceilings are per worker node. Coordinator state is in-memory, and expired leases can be reassigned, so processing is at-least-once. Side-effecting processors must be idempotent. The release does not change BRK1/BRK2, NXR1, MED1, YKMC or WSM1 wire identities.

The ordinary single-worker `Crawler::crawl()` path remains unchanged. Frontier scheduling and processor execution are opt-in. The v6.27.0 tag and GitHub Release are published and immutable; crates.io upload and OCI publication remain separate actions.

## v6.26.0 published release assessment

The v6.26.0 release adds bounded native crawler page buffers for large documents. Windows uses the active crawler lane's advisory node hint, `VirtualAllocExNuma` and `QueryWorkingSetEx` to verify every touched page before reporting `node_verified`. macOS uses anonymous `mmap` and `mincore` for a point-in-time residency snapshot only and never claims NUMA-node placement. Broker payload arenas and YuKKi crawler buffers remain separate allocation domains.

It preserves the YKSW/YKMC and BRK1/BRK2/NXR1/WSM1 wire identities. Wasmtime guest memory, caller-owned datasets and accelerator staging remain outside these native page-buffer allocators. The v6.26.0 GitHub tag and release were published on 2026-12-04; registry and container-image publication remain separate.

## Version assessment

The published v6.24.0 native package source includes the deadline-aware authenticated WASM handoff client contract:

- A dedicated Crawler utility tab in the native Wry browser runtime receives bounded page-completion events from the native crawler.
- Result hyperlinks open an extractive, text-only page summary in the last active main browsing tab. The summary provides a separate hyperlink to the original HTML; raw HTML is not broadcast to the browser UI.
- An optional publishing control reuses the node's configured authenticated gateway. It sends batches of schema-v1 numeric page observations for adoption by the browser-WASM workspace; page URLs, titles, excerpts, and raw HTML are excluded.
- The browser-WASM workspace discovers the node-local observation streams separately from YKMC media and validates adopted records in its Rust WASM core.

These are additive native/browser and gateway-surface capabilities and justify a minor version increment from 6.22.x to 6.23.0. No existing YKMC, BRK1, BRK2, NXR1, or WSM1 wire identity is intentionally changed.

### v6.24.0 published release assessment

The published 6.24.0 release is an additive API feature release:

- `HandoffCallContext` supplies one monotonic deadline across prepare, chunk transfer and activation.
- `HandoffCancellation` is cloneable so callers can request cancellation from another task or thread.
- `DeadlineAwareHandoffTransport` and `HandoffSender::deploy_with_context` make remaining-time and cancellation requirements explicit while retaining the legacy API.
- The receiver's signed activation receipt remains authoritative at the remote commit point; a late receipt must not trigger an automatic blind retry.
- No existing YKMC, BRK1, BRK2, NXR1 or WSM1 wire identity is changed.

This is cooperative transport-level cancellation, not forcible preemption. The transport implementation must enforce socket-level deadlines and cancellation-aware I/O. The legacy synchronous transport cannot bound an indefinitely blocking implementation. The candidate does not change the independently versioned 0.1.0 browser/WASI workspace packages.

### v6.25.0 published release assessment

The published v6.25.0 release adds NUMA-assisted crawler scheduling, supervised WASM worker containment and native TLS 1.3 handoff-client support:

- Linux requires a dedicated non-root identity, pre-provisioned delegated cgroup-v2 with finite memory/CPU/PID controls, Landlock ABI v1+, and the supported seccomp syscall architecture. The worker is denied network syscalls and confined to a private workspace; missing prerequisites fail closed.
- Windows launches the worker in a capability-free AppContainer with an explicit inherited-handle allowlist. A per-worker Job Object applies memory and hard CPU-rate limits, a one-process maximum and kill-on-close cleanup. The service supervisor remains outside AppContainer and retains crawler/control-plane networking.
- macOS applies a deny-by-default Seatbelt profile through /usr/bin/sandbox-exec, denies network and process creation, and restricts writes to the private workspace. Apple deprecates sandbox-exec; the launcher fails closed if it is unavailable. The configured memory ceiling applies to Wasmtime guest linear memory (64 KiB..=512 MiB), not complete host/JIT RSS.
- Supervisor admission remains bounded: max_concurrent_workers is 1..=64, module bytes and fuel must be finite, and wall time is 1..=3600 seconds. Saturation is rejected rather than queued without bound.
- Containment is opt-in. WasmWorkerSupervisor::new does not provide the OS sandbox; callers must use the matching new_linux_sandboxed, new_windows_sandboxed or new_macos_sandboxed constructor.

The network-capable crawler/control-plane host is deliberately outside the worker sandbox. Workers receive staged data over bounded YKSW IPC; giving worker code network access is not needed for crawling and would widen the attack surface. YKSW and existing YKMC, BRK1, BRK2, NXR1 and WSM1 identities remain unchanged.

## Compatibility, privacy, and security boundaries

- The crawler fetches allowlisted static HTML/XHTML. It does not execute page JavaScript, solve CAPTCHAs, submit forms, bypass access controls, or follow redirects.
- The page preview is an extractive visible-text excerpt, not an AI-generated semantic summary.
- Raw HTML remains on the native host and is not broadcast into the crawler utility or generated summary view.
- Crawler results remain local unless an operator explicitly enables the numeric metric-publishing option. The published observation vector excludes URLs, titles, excerpts, and page bodies.
- Gateway publishing requires the existing bearer-authenticated gateway configuration. Remote publishing requires HTTPS; missing or unavailable gateway configuration leaves local crawling available and reports a non-fatal publish warning.
- The observation store is bounded to 128 streams, 512 observations per stream, and 16,384 observations total. It is in-memory and node-local; persistence and peer-mesh replication are not implied.
- The browser result event queue is bounded to 16 pending records; per-event link and preview limits remain enforced. The UI page-count control does not replace crawler network policy.
- YCR1 extraction and optional YCE1 processor execution remain separate capabilities. Crawled content is opaque data and cannot install or select executable code.
- Untrusted stream decoding does not authenticate sources or authorize execution. Applications remain responsible for per-source/tenant admission, bounded queues, backpressure, and audit policy.
- Application-level rate and memory ceilings do not replace host egress controls or upstream DDoS protection.
- The native browser runtime, browser-WASM crate, crawler extractor, and WASI guest worker retain independent 0.1.0 versions.
- GitHub source/artifact publication does not imply crates.io publication.

## Validation record and future release process

The v6.25.0 Git tag and GitHub Release were published on 2026-12-04. The release has no manually attached binary assets. Do not infer that crates.io or GHCR publication occurred. The immutable tag metadata caveat is recorded above. For future releases, repeat the following checks on the exact proposed tag candidate:

1. Run `bash scripts/check-cargo-lockfiles.sh`, `cargo +1.98.1 metadata --format-version 1 --locked`, `cargo +1.98.1 fmt --all -- --check`, `cargo +1.98.1 test --all-targets --locked`, and strict Clippy on the exact candidate.
2. Validate standalone crawler-WASM, browser-WASM, browser-runtime, and WASI guest manifests and lockfiles; build all supported native, browser, and WASI targets, and run native AppContainer/Job Object and macOS Seatbelt worker tests on their matching runners.
3. Pass Cargo package validation, lockfile integrity, RustSec/license audits, coverage, Docker validation, and supported native Linux/macOS tests.
4. Exercise crawler domain allowlists, DNS pinning, private/special-address rejection, proxy disablement, redirect refusal, robots fail-closed behavior, pacing, page/crawl budgets, timeouts, concurrency, and YCR1/YCE1 fuel/memory/output caps.
5. Test browser Crawler utility event ordering, bounded-queue backpressure, hyperlink navigation to the main tab, extractive summary length, original-HTML navigation, and the guarantee that raw HTML is not sent to browser UI components.
6. Test opt-in gateway publishing with inherited token/address configuration, HTTPS-only remote mode, non-fatal behavior when publishing is unavailable, 16-record batching, nine numeric fields, and exclusion of URLs/text/HTML.
7. Test data-stream admission and retention limits, source/tenant quotas at callers, browser-WASM discovery and schema validation, and the node-local/non-durable storage boundary.
8. Pass paired Overhauled CMake/CTest crawler-metric and multivariate tests, BRK1/BRK2 live interoperability, browser-WASM broker smoke, NPU simulator and CPU fallback, plus supported Wayland/X11/XWayland smoke tests.
9. Confirm untrusted stream ingestion remains independent of executable-publisher authorization and that existing wire identities are unchanged.
10. For v6.33.0, validate the native boot, offline bridge, cache revalidation and pinned host-Wasm test suites; confirm the default path does not enable boot preparation. Record physical startup and device results separately.
11. After the required checks pass and the release commit is approved, publish the next intended tag and GitHub Release. Verify crates.io and OCI registry publication separately.

## Published release history

- v6.32.0 — published 2026-12-25; authenticated distributed CPU numerical reference.
- v6.31.0 — published 2026-12-24; VCF Phases 1–10 and Unity SDK 0.2.0.
- v6.30.0 — published 2026-12-07; heterogeneous sparse eigensolver coordination core.
- v6.29.0 — published 2026-12-07; HTTP and RTP/RTCP media transport.

- v6.28.0 — published 2026-12-06; replayable caller-owned Chaos Scheduler contexts, versioned checkpoints, validated restore and adversarial scheduler benchmarks. No manually attached binary assets; crates.io and OCI publication remain separate.
- v6.27.0 — published 2026-12-05; opt-in distributed crawler frontier workers and worker-local YCE1 processing through `--execute-wasm`.
- v6.26.0 — published 2026-12-04; bounded cross-platform crawler page-memory backends and allocator evidence.
- v6.25.0 — published 2026-12-04; NUMA-assisted crawler admission, supervised Linux Landlock/seccomp/cgroup-v2, Windows AppContainer/Job Object and macOS Seatbelt worker launch, plus native TLS 1.3 mTLS handoff client. No manually attached binary assets.
- v6.24.0 — published 2026-12-01; deadline-aware authenticated WASM handoff client contract. No manually attached binary assets.



- v6.23.0 — published 2026-11-28; native-browser crawler utility, extractive summary navigation, optional authenticated numeric metric publishing, and browser-WASM observation adoption. No manually attached binary assets.
- v6.22.1 — published 2026-11-27; NDJSON final-record test and Rust formatting maintenance. Native/browser/WASI archives and SHA256SUMS are attached to the GitHub Release.
- v6.22.0 — published 2026-11-26; user-selected YCE1 crawler processing and bounded multivariate NDJSON observations. No release assets were attached.
- v6.21.0 — published 2026-11-26; bounded WASM crawler fabric, static extraction, provenance/metriculation reports, and security remediation.
- v6.20.0 — published 2026-11-26; persistent broker sessions and strict mTLS-proxy endpoint routing.
- v6.19.0 — published 2026-11-24; native browser runtime, graphics smoke coverage, and BRK2 device-preference delegation.
- v6.18.0 — published 2026-11-22; authenticated WASM sender and untrusted-stream flood controls.
- v6.17.0 — published 2026-11-22; conventional WASM import binding and the authenticated WASM handoff contract/schema.
- v6.16.0 — published 2026-11-21; lease-based broker discovery and BRK2 locality intent/result codec support.
- v6.15.0 — published 2026-11-21; resolver and benchmark concurrency improvements.
- v6.14.0 — published 2026-11-20; YuKKi workload directives and BRK2 worker-class interoperability.
