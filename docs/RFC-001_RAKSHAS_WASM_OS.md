# RFC-001: Cross-repository execution interoperability

- Status: Proposed
- Scope: YuKKi-OS ↔ Overhauled integration
- Compatibility: additive; native OS responsibilities and existing protocols remain first-class

## 1. Decision

This RFC does **not** propose a WASM-native operating system or a change to YuKKi-OS's architectural identity.

YuKKi-OS remains a native operating system and distributed orchestration platform. WebAssembly is an optional workload format that YuKKi-OS may request Overhauled to execute through a narrow, versioned adapter.

The goal is to make the existing repositories interoperate cleanly without moving runtime ownership, component composition, or general-purpose WASM lifecycle management into YuKKi-OS.

## 2. Responsibility boundaries

### YuKKi-OS owns
- Native OS services, hardware and device integration.
- NUMA-aware scheduling, memory placement and native workload execution.
- System security policy, node identity and authenticated mesh membership.
- Workload intent, placement constraints and whether remote execution is permitted.
- Delegation requests and validation of returned execution receipts.
- Existing crawler, stream-routing and system-service responsibilities.

YuKKi-OS may expose an optional adapter for submitting a workload to Overhauled. That adapter must not become a second WASM runtime manager.

### Overhauled owns
- WASM runtime integration, component validation and runtime compatibility.
- Component composition and execution lifecycle.
- Artifact staging, runtime selection and execution receipts.
- Host-enforced WASM quotas and capability mediation.
- Execution backend dispatch and optional accelerator integration.
- Bounded execution queues and runtime telemetry.

### Crawler and browser
Crawler ingestion, parsing and browser presentation remain YuKKi-OS product/system functionality. If a user explicitly selects a WASM transformation, YuKKi-OS delegates it to Overhauled through the shared contract. Crawled content is data, never executable authority. Hyperlink-first browser presentation and bounded summaries remain unchanged.

## 3. Shared interoperability contract

The shared contract is a cross-repository boundary, not a new OS subsystem. It covers:
- request, deployment and release identifiers;
- artifact digest, profile and compatibility requirements;
- bounded resource requests;
- requested capability profile (resolved by host policy, never trusted as an ACL);
- placement hints and remote-execution permission;
- prepare/execute/cancel lifecycle;
- execution receipt, actual runtime/backend and stable error codes.

Keep the contract versioned and independently testable. Do not duplicate the full manifest validator or runtime manager in YuKKi-OS. Prefer a small typed client/adapter and shared golden fixtures.

## 4. Security boundary

- YuKKi-OS authenticates mesh peers and authorizes whether delegation is allowed.
- Overhauled independently verifies artifact integrity and deployment authorization before execution.
- mTLS authenticates the transport peer; it does not replace artifact signatures, publisher authorization, audience binding, expiry or replay protection.
- Overhauled enforces WASM memory, fuel, deadline, instance, input/output and queue limits.
- YuKKi-OS validates receipt identity and correlates it with the original request.
- Untrusted crawler data cannot trigger deployment or execution.
- Application-level quotas do not replace network-edge DDoS protection.

## 5. Execution flow

1. YuKKi-OS classifies a workload and decides whether native execution or delegation is appropriate.
2. If WASM execution is requested, YuKKi-OS creates a versioned request and sends it over the authenticated existing handoff channel.
3. Overhauled validates the contract, artifact, authorization and runtime compatibility.
4. Overhauled enforces quotas, selects an available backend and executes.
5. Overhauled returns a receipt containing the request identity, artifact digest, actual backend, outcome and bounded telemetry.
6. YuKKi-OS verifies and records the receipt.

No assumption is made that every WASM request is remotely executable or that an accelerator preference guarantees accelerator use.

## 6. Compatibility constraints

- Preserve YuKKi-OS native Rust/C++ and system-service architecture.
- Preserve BRK1/BRK2, NXR1, WSM1, MED1 and crawler protocol compatibility.
- Preserve existing authenticated mesh and artifact-transfer protections.
- Keep WASM optional; native workloads do not need conversion.
- Do not add Wasmtime or a second general-purpose WASM runtime manager to YuKKi-OS.
- Keep CPU-only builds and existing hardware-independent CI authoritative.

## 7. Staged implementation

| Stage | YuKKi-OS | Overhauled |
|---|---|---|
| 1. Contract | typed request/receipt adapter and golden fixtures | canonical manifest validation and compatibility fixtures |
| 2. Execution | delegation client and cancellation handling | runtime selection and lifecycle adapter |
| 3. Security | policy decision, peer identity and receipt correlation | artifact authorization, quotas and capability enforcement |
| 4. Placement | native scheduler chooses local vs delegate | report eligible runtime/backend and actual placement |
| 5. Streams | crawler opts into delegated transforms | bounded transform execution and stream adapters |
| 6. Deployment | submit deployment intent and observe status | verified staging, cache, rollout and rollback |
| 7. Qualification | native regressions and end-to-end interoperability | runtime, isolation, resource and performance tests |

## 8. Validation

Require shared golden fixtures, contract-version negotiation, malformed-request rejection, digest/signature/audience/expiry/replay checks, cancellation and cleanup, quota exhaustion, bounded queue/flood tests, receipt correlation, protocol compatibility and end-to-end tests.

Do not weaken or remove existing meaningful tests to obtain green CI. Hardware-specific tests remain explicitly labelled and optional where hardware is unavailable.

## 9. Non-goals

- Replacing or redesigning the YuKKi-OS kernel.
- Turning YuKKi-OS into a WASM OS.
- Moving Overhauled's runtime manager into YuKKi-OS.
- Making WASM mandatory for native services.
- Replacing existing mesh, crawler or broker protocols.
- Automatically executing crawled scripts or data.
