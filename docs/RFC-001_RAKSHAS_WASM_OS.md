# RFC-001: Rakshas WASM-Native Operating Environment

- Status: Proposed architecture baseline
- Applies to: YuKKi-OS, Overhauled, crawler and browser integrations
- Compatibility: additive; native execution and existing wire protocols remain first-class

## 1. Decision

Evolve Rakshas-OSS as a hybrid native/WASM distributed computing environment. WASM components are the portable, capability-constrained application/service unit. YuKKi-OS remains the host operating-system and distributed control-plane foundation. Overhauled remains the broker-side execution, admission and heterogeneous placement tier.

This RFC does not propose replacing the kernel, rewriting native services in WASM, or making WASM mandatory for drivers, kernel paths, low-latency networking, or accelerator runtimes.

## 2. Standards baseline

Use the WebAssembly Component Model with version-pinned WIT packages. Support WASI 0.2 components as the conservative compatibility baseline and introduce WASI 0.3 async/stream/future support behind an explicitly negotiated runtime capability. Do not silently treat Preview 1 core modules as components; keep legacy core-module execution behind a separate adapter.

Every artifact records its component model profile, WIT package versions, required imports/exports, runtime feature set and compatibility range. Producer and consumer WIT revisions are pinned together in CI.

## 3. Responsibility boundaries

### YuKKi-OS
- Own workload intent, peer identity, policy and distributed placement decisions.
- Own process/service lifecycle, quotas, cancellation and observability at the host boundary.
- Resolve eligible native, local-WASM or remote-WASM execution targets.
- Keep untrusted stream ingestion separate from executable artifact authorization.
- Preserve NUMA-aware placement hints and existing BRK1/BRK2, NXR1, WSM1 and crawler contracts.

### Overhauled
- Own broker admission, bounded worker queues, local CPU/NUMA placement and backend dispatch.
- Expose a stable native broker adapter for workload directives and execution receipts.
- Provide optional Wasmtime-backed component execution only when built with the required runtime feature.
- Verify artifact digests and declared runtime requirements before staging/activation.
- Return the actual selected backend; a requested GPU/NPU/NUMA preference is never proof of execution or placement.

### Crawler and browser
- Crawler fetch/network policy remains host-owned; untrusted page content never chooses or installs executable code.
- User-selected transforms execute as isolated, quota-limited components.
- Browser-facing results remain hyperlink-first with bounded text summaries; raw HTML is not broadcast to UI components.
- Optional control-plane stream publication remains opt-in and authenticated.

## 4. Shared execution contract

The cross-repository contract is versioned independently from BRK wire protocols. It defines:
- artifact identity, digest, signature and provenance;
- component profile, WIT package lock and runtime feature requirements;
- workload class, deadline and placement preferences;
- explicit capabilities and resource ceilings;
- prepare, validate, activate, cancel and release lifecycle;
- bounded input/output and async stream semantics;
- execution receipt, actual backend and resource telemetry;
- error taxonomy and retry/idempotency rules.

The existing authenticated WASM handoff contract remains the artifact-transfer security baseline. This RFC extends its runtime-selection metadata; it does not replace its signing, replay, audience, expiry, digest or receipt requirements.

## 5. Process and isolation model

Execution classes:
1. Native system services: kernel-facing operations, drivers, networking datapaths and accelerator integration.
2. Local WASM components: portable user workloads, transforms and plugins.
3. Delegated WASM components: authenticated remote execution on a node advertising compatible runtime and resource capabilities.

Each WASM invocation receives a fresh or explicitly pooled instance under a documented reset policy. Store-level limits include fuel/instruction budget, linear memory, table/instance count, wall-clock deadline, concurrent invocations, queued bytes and output bytes. Cancellation must terminate host waits and release admission permits. No ambient filesystem, environment, network or clock access is granted by default.

## 6. Scheduler contract

The scheduler filters by trust, capability and runtime compatibility before ranking by workload class, deadline, NUMA locality, CPU/memory pressure, accelerator eligibility and network cost. A remote target must satisfy the same capability ceiling and artifact identity. Placement hints are advisory; receipts and telemetry report what actually happened.

## 7. Stream contract

Streams are bounded and backpressured end-to-end. WASI 0.3 streams/futures may be used only after runtime and guest profile negotiation. WASI 0.2 and native adapters remain available. Queue limits, per-source/tenant admission, byte budgets, rate limits, cancellation and retention are host-enforced. Parsing data does not authenticate or authorize its source.

## 8. Compatibility and migration

- Keep native Rust/C++ APIs and current release lines intact.
- Preserve BRK1/BRK2, NXR1, WSM1, MED1 and crawler wire identities.
- Keep Preview 1/core-module compatibility isolated behind explicit adapters.
- Add component support incrementally; never silently reinterpret an existing artifact.
- Keep CPU-only builds and tests authoritative; hardware tests remain opt-in and hardware-labelled.
- Pin Wasmtime, WIT packages and guest toolchains as a tested compatibility set.

## 9. Staged delivery

| Stage | YuKKi-OS | Overhauled | Exit criteria |
|---|---|---|---|
| 1. Contract | WIT package, manifest and conformance fixtures | matching contract types and validation | identical golden fixtures; version negotiation tests |
| 2. Runtime | process manager API and lifecycle adapter | runtime selection, compile/instantiate boundary | quota, cancellation and malformed-artifact tests |
| 3. Security | capability policy and host resource broker | broker-side authorization and receipt binding | deny-by-default and adversarial isolation suite |
| 4. Scheduling | placement policy and remote eligibility | local worker admission and actual-backend receipt | deterministic policy tests and locality telemetry |
| 5. Streams | bounded stream adapter and crawler transform API | bounded transform/aggregation adapter | flood, backpressure, cancellation and data-integrity tests |
| 6. Deployment | package resolver, rollout and rollback orchestration | verified artifact cache/staging | signature, digest, rollback and replay tests |
| 7. Production validation | cross-repo integration and operator runbooks | CPU-only plus optional accelerator validation | full conformance matrix; no weakened checks |

Stages may be developed in parallel only after Stage 1's contract is frozen. Each stage must remain independently buildable and mergeable.

## 10. Security invariants

- Deny-by-default capabilities.
- Untrusted stream data never confers code-publishing authority.
- Signed artifact identity is distinct from node transport identity.
- mTLS authenticates transport peers; artifact signatures and audience binding authorize code deployment.
- Resource limits are enforced by the host, not trusted to guest declarations.
- Bounded queues, rate limits and cancellation prevent unbounded application-level work.
- Hardware execution requires explicit backend enablement and reports actual selection.
- Volumetric DDoS still requires network-edge mitigation.

## 11. Required validation

Native regression, component conformance, ABI compatibility, malformed WIT/artifact handling, signature/replay/audience/expiry checks, memory/fuel/deadline exhaustion, cancellation, queue flooding, stream backpressure, cross-repository protocol fixtures, CPU-only builds, sanitizer tests and optional hardware tests. CI must not weaken or delete meaningful tests to obtain green status.

## 12. Non-goals

No new kernel, no mandatory WASM for native services, no automatic execution of crawled scripts, no implicit GPU/NPU claim, no protocol-breaking BRK revision, and no claim that application quotas alone prevent volumetric DDoS.
