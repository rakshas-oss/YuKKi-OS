# Authenticated WASM handoff contract v1

Normative envelope: `protocol/wasm-handoff-v1.schema.json`. The shared
schema is kept byte-for-byte aligned with Overhauled.

## Ownership and discovery

YuKKi-OS owns workload semantics, deployment/release identity, module
metadata, publisher selection, resource intent and deployment orchestration.
Overhauled owns admission, local module validation, backend availability,
runtime promotion and execution telemetry. Broker/service discovery returns
candidate locations only; it is never artifact authorization.

## Sender implementation

The Rust library `yukkios::wasm_handoff` provides:

- `HandoffSender::build_prepare`: validates core-Wasm headers and artifact
  bounds, builds canonical manifest/module/aggregate SHA-256 digests, signs
  the deployment request and adds a separate publisher attestation.
- `HandoffSender::for_each_chunk`: emits one signed chunk at a time through
  a callback, allowing transport backpressure without constructing a second
  in-memory vector of base64-encoded artifact data.
- `HandoffSender::build_activation`: signs the explicit activation request.
- `HandoffSender::deploy`: drives prepare, bounded chunk transfer and
  activation through a caller-supplied `HandoffTransport`, verifies the
  receiver's signed prepare decision and validates the signed activation
  receipt before reporting success.

Private keys are not stored by this module. `HandoffSigner` is the boundary
for a local Ed25519 implementation, OS key store or HSM. Publisher and
deployment signers are separate. `HandoffReceiptVerifier` must pin the
receiver's issuer, subject, key ID and audience and verify its Ed25519
signature.

`HandoffTransport` is intentionally an interface, not a plaintext TCP
client. YuKKi-OS ships the native TLS 1.3 `MtlsHandoffTransport` adapter in
`wasm_handoff_mtls`; it pins a server CA and domain-scoped client identity,
rejects plaintext downgrade, redirects and inherited proxies, and bounds
frames and deployment deadlines. Overhauled v1.13.0 provides the optional
matching mTLS HTTPS routes for prepare, chunks and activate. The listener
binds the client leaf-certificate fingerprint to the configured tenant and
expected Ed25519 sender identity before the receiver validates signed
deployment and publisher claims. The service is separate from BRK1/BRK2 TCP
and does not add TLS to the broker listener. See
`docs/WASM_MTLS_TRANSPORT.md` and Overhauled's
`docs/WASM_HANDOFF_MTLS_HTTP.md`.

## Deferred update bridge (v6.33.0 candidate)

The native `offline_bridge::OfflineBridge` API introduced by merged
[PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) allows an embedding
operator to persist exact release intents for a temporarily unavailable
provisioned receiver. The 32-record/64 KiB single-writer journal stores
canonical manifest/artifact-set digests and target/release identity, not
artifact bytes, secrets or expiring signed envelopes. Delivery on reconnect
uses an explicit caller-supplied fresh authorized `BridgeDelivery` and
this existing signed, deadline-aware authenticated handoff. No network
dispatch is triggered by staging or mesh discovery; outcomes that remain
`Attempted` require reconciliation before retirement or another authorized
operation. See [the dedicated boot guide](HYPERCOMPILE_BOOT_HOWTO.md#7-bridge-an-approved-software-update-to-a-temporarily-offline-receiver).

## Authentication and replay

Sign RFC 8785 JSON Canonicalization Scheme bytes of the envelope with the
`signature` member omitted, using Ed25519. Verify key ID, exact issuer and
subject, audience, expiry, nonce uniqueness, request ID and transport peer
identity. The receiver uses a separate publisher trust store; a deployment
sender cannot authorize its own artifact publisher identity.

The receiver's current replay guard is bounded and process-local unless the
optional Overhauled nonce journal is configured. That journal persists
consumed nonces for a single broker process; it does not make staged artifacts,
prepared sessions or active-release state durable. Multi-node/restart-safe
deployments still require shared transactional replay and staging storage.
The sender creates fresh UUID message IDs/nonces for each prepare, chunk and
activation message. Capability offers are hints only; re-check capabilities
during receiver prepare.

## Artifact transfer and runtime selection

Transfer portable core-Wasm bytes and canonical metadata only. Do not transfer
compiled modules, native caches, Stores, instances, memory or runtime handles.
Every module has a version, length and SHA-256 digest. After an accepted,
signed prepare decision, send sequential bounded chunks with transfer ID,
digest, offset, total length, per-chunk digest and final marker. The sender
respects the receiver's returned chunk ceiling and streams one chunk at a time.

The receiver verifies publisher provenance, module/manifest/aggregate digests,
capabilities and stricter local/requested limits. It currently accepts only
the configured Wasmtime backend policy and requires explicit module-validation
and atomic-activation callbacks. No-compatible-backend or missing callback
means rejection, not silent fallback.

## Flood controls and untrusted streams

The WASM sender validates 1..=256 modules, per-module and aggregate size,
core-Wasm version, unique identifiers, bounded chunks and finite resource
limits before emitting data. It does not load all chunks into memory at once.

Separately, stream ingestion remains available to untrusted sources; a WASM
publisher key is not required to send or view media/geospatial data. The stream
store has hard ceilings of 64 MiB retained payload, 256 streams, 16,384
retained chunks and 256 KiB per chunk. The gateway caps total TCP connections
at 128; per remote IP it allows a 40-request burst and refills at 20 requests
per second, while global requests are capped at a 300-request burst and
100 requests per second. WebSockets are capped at 64 globally and four per IP.
A WebSocket may have only one chunk awaiting acknowledgement, has a 60-second
idle timeout, and remote origin pulls are bounded to eight concurrent
operations. Existing relay batch/rate limits and store backpressure continue
to apply. Excess traffic is throttled or rejected; these limits prevent
unbounded in-process growth, not volumetric denial-of-service upstream of the
host's network interface.

## Lifecycle and isolation boundary

`DISCOVERED -> AUTHORIZED -> PREPARE_ACCEPTED -> TRANSFERRING -> VERIFIED ->
VALIDATED -> ACTIVATED`. Preparation and activation are separate; activation
is local, not a distributed atomic transaction. Failed preparation or module
validation must leave the active release unchanged. Receipts identify the
actual backend/engine/ABI; missing telemetry is unknown.

The current Overhauled shared-Store Wasmtime embedding is not an untrusted
multi-tenant sandbox. Until fuel/epoch interruption, per-task isolation and
teardown, and fine-grained WASI grants are qualified, restrict execution to
trusted artifacts or an independently isolated process boundary.

## Conformance status

Both repositories have sender/receiver unit coverage for canonical messages,
Ed25519 trust, publisher provenance, replay, chunk integrity, bounded staging,
signed decisions/receipts, rate limiting and failed-activation rollback.
The production TLS transport adapter, durable replay service, capability-offer
endpoint and actual broker listener integration remain separate work.


## Supervised worker execution (YuKKi-OS)

The native-only `wasm_supervisor::WasmWorkerSupervisor` provides a separate
process boundary for each authenticated artifact execution. It starts a fresh
`yukki_wasm_worker` process per invocation, admits at most the configured
1..=64 concurrent workers, rejects modules above the configured 64 MiB
ceiling, and applies one monotonic wall-clock deadline. The child is configured
with `kill_on_drop`; a timed-out supervisor future terminates the child rather
than leaving an untracked execution running.

The parent sends a fixed YKSW v1 frame over stdin containing the fuel budget,
exact module length and SHA-256 digest. The worker verifies the complete frame
and digest before passing the module to `RustasmSandbox`, which enforces
Wasmtime fuel, a 512 KiB stack ceiling and a 16 MiB linear-memory ceiling.
The worker returns exactly one fixed-width result; malformed/trailing output
or a non-zero child exit is rejected. Worker slots are independent of crawler,
broker and NUMA queue workers.

Build the executable with `cargo build --release --bin yukki_wasm_worker`.
Configure the supervisor with the absolute path to that executable.

The Linux launcher has an explicit fail-closed mode. Construct it with
`WasmWorkerSupervisor::new_linux_sandboxed` and a
`LinuxWorkerSandboxConfig`; the ordinary `new` constructor remains an
unsandboxed development/test mode and must not be used for hostile multi-tenant
artifacts. For example:

```rust
let supervisor = WasmWorkerSupervisor::new_linux_sandboxed(
    worker_config,
    LinuxWorkerSandboxConfig {
        cgroup_root: "/sys/fs/cgroup/yukki-workers".into(),
        memory_bytes: 512 * 1024 * 1024,
        cpu_seconds: 60,
        cpu_quota_micros: 100_000,
        cpu_period_micros: 100_000,
        pids_limit: 16,
    },
)?;
```

The host administrator must provision `cgroup_root` as a delegated cgroup-v2
subtree with the `memory`, `cpu` and `pids` controllers enabled. The
supervisor creates a unique child cgroup per invocation, writes finite
`memory.max`, `cpu.max` and `pids.max` limits, moves the child into it
before sending the request, and kills/cleans the cgroup on teardown. The worker
verifies that its effective cgroup limits do not exceed the requested policy.
The service itself must run under a dedicated, non-root OS identity; root
execution is rejected.

Before Wasmtime initialization, the worker requires Landlock ABI v1 or newer,
sets `no_new_privs`, applies address-space/CPU/file-size/file-descriptor/core
rlimits, restricts filesystem access to a private mode-0700 per-invocation
workspace, and installs seccomp rules denying socket/network operations,
io_uring, namespace/mount changes, BPF, ptrace and other sensitive syscalls. The seccomp filter also pins the native audit architecture and rejects x32/alternate syscall ABIs before applying its deny list.
Missing kernel facilities, cgroup controllers, finite limits, workspace
ownership or permissions cause worker rejection; there is no fallback to the
unsandboxed path. The worker workspace and cgroup are unique per execution.
The sandbox does not modify crawler, broker or NUMA worker pools.

## Windows worker containment

Windows uses `WasmWorkerSupervisor::new_windows_sandboxed` with
`WindowsWorkerSandboxConfig`. The supervisor creates a dedicated AppContainer
profile with an empty capability list, stages the worker executable in that
profile's private data area, and launches the worker with the AppContainer
security capability attribute. The supervisor itself remains outside the
AppContainer, so the crawler and broker retain their normal network access.
No internet, private-network or broker capability is granted to the worker.

Before the worker's primary thread is resumed, it is assigned to a per-invocation
Job Object with a hard process-memory limit, job-memory limit, one-process
limit, CPU-rate hard cap and `KILL_ON_JOB_CLOSE`. The worker verifies that its
token is an AppContainer with no capabilities and that it is in a Job Object.
Closing the supervisor future or timing it out closes the Job Object and
terminates the worker. Windows policy setup is fail-closed; profile creation,
restricted process launch, Job Object setup or token verification failure
rejects the execution.

Example:

```rust
let supervisor = WasmWorkerSupervisor::new_windows_sandboxed(
    worker_config,
    WindowsWorkerSandboxConfig {
        memory_bytes: 512 * 1024 * 1024,
        cpu_rate_percent: 50,
    },
)?;
```

The worker executable is copied into the AppContainer's private workspace
before launch. The AppContainer profile is persistent and reused for later
invocations; each worker receives a fresh private execution directory. The
Job Object's active-process limit prevents the worker from creating child
processes.

## macOS worker containment

macOS uses `WasmWorkerSupervisor::new_macos_sandboxed` with
`MacOsWorkerSandboxLimits`. The supervisor invokes the worker through
`/usr/bin/sandbox-exec` with a deny-by-default Seatbelt profile before the
worker executable starts. The profile allows the system runtime's read-only
paths, the exact worker executable and a private mode-0700 workspace; it permits
executable mappings needed by the Wasmtime JIT and denies network access,
process creation and any other executable launch. The worker independently
applies finite address-space/CPU-time, file-size, file-descriptor and core-dump
limits before Wasmtime initialization. A missing wrapper, rejected profile,
invalid workspace or resource-limit failure rejects execution rather than
falling back to an unsandboxed worker.

Apple currently marks `sandbox-exec` as deprecated; this path is a fail-closed
compatibility backend for macOS runners that still provide the tool, not a
claim that it is Apple's preferred long-term API. A future distribution-grade
macOS host should migrate this worker boundary to a separately signed XPC
service/helper with App Sandbox entitlements. The sandbox does not restrict the
YuKKi service process itself, so crawler and broker networking remain outside
the worker profile.

Example:

```rust
let supervisor = WasmWorkerSupervisor::new_macos_sandboxed(
    worker_config,
    MacOsWorkerSandboxLimits {
        memory_bytes: 512 * 1024 * 1024,
        cpu_seconds: 60,
    },
)?;
```

The Linux, Windows and macOS policies are independent opt-in constructors.
The ordinary `WasmWorkerSupervisor::new` constructor remains an unsandboxed
development/test path and must not be used for hostile multi-tenant artifacts.
All three sandbox implementations are defense-in-depth, not a proof against
kernel/OS vulnerabilities or a substitute for platform patching and secure
service configuration. Production activation of untrusted artifacts must use
the platform's sandboxed constructor and pass its real-host integration test.

Existing adversarial protocol tests remain enabled. Linux sandbox policy
validation is unit-tested; the `WASM Crawler` workflow provisions a delegated
cgroup-v2 subtree and exercises a real Linux worker. The multi-platform workflow runs native integration tests for Windows
AppContainer/Job Object containment and macOS Seatbelt confinement, alongside
the existing Linux, browser and WASI checks. A platform policy is not considered
qualified until its corresponding real-host integration test passes.
