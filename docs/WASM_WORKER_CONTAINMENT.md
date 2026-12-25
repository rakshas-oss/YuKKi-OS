# Supervised WASM worker containment

> **Plain-language guide:** A supervised worker is an isolated program. WASM is WebAssembly, IPC is communication between processes, and OS refers to the operating system applying containment. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Scope and construction

YuKKi-OS keeps the network-capable control plane, crawler fetcher and stream gateway in the host process. The optional WasmWorkerSupervisor executes one staged core-Wasm module in a fresh worker process and exchanges bounded input/output through the YKSW worker protocol. The worker is intentionally not given network access: crawler fetches happen in the host under existing domain allowlist, DNS pinning, redirect refusal, robots, pacing, timeout and byte-budget controls.

The constructor distinction is security-critical:

- WasmWorkerSupervisor::new(config) provides bounded process/IPC execution but does not enable a platform OS sandbox.
- new_linux_sandboxed(config, policy), new_windows_sandboxed(config, policy), and new_macos_sandboxed(config, policy) request the matching OS containment backend. Use only the constructor compiled for the actual deployment OS.

A fresh process avoids carrying a Wasmtime Store, trap, panic, allocator failure or corrupted worker state into the next invocation. Admission is bounded: max_concurrent_workers must be 1..=64; requests beyond available slots fail as saturated instead of entering an unbounded queue. Module size, fuel and wall time must be finite; wall time is limited to 1..=3600 seconds. Keep the process runner off listener, scheduler and crawler hot paths.

## Platform enforcement

### Linux

The worker requires a dedicated non-root identity, a pre-provisioned delegated cgroup-v2 subtree and finite memory, CPU-quota and PID controls. The supervisor creates a per-worker cgroup under that delegation and verifies the effective limits before execution. The worker then installs:

- Landlock ABI v1 or newer with read/execute access limited to runtime paths and write access limited to its private mode-0700 workspace.
- A seccomp filter that rejects unsupported syscall ABIs and denies network socket/connect operations.
- Finite RLIMIT_AS, CPU time, file size (8 MiB), file descriptors (64) and disabled core dumps.

Do not make the service root just to get cgroup access. Provision delegation to the dedicated service account before enabling the sandbox. Missing controllers, unlimited or looser cgroup limits, unsupported Landlock/seccomp, root execution or workspace validation failures must reject execution. Do not catch these errors and retry with the unsandboxed constructor.

### Windows

The launcher creates the worker with a capability-free AppContainer token and a private per-invocation workspace. The process inherits only the explicit standard-I/O handle allowlist; unrelated service handles must not flow into the worker. It starts suspended, assigns the worker to its Job Object, and resumes only after assignment succeeds.

The Job Object enforces per-process and job memory ceilings, a hard CPU-rate cap, a one-active-process limit, and kill-on-job-close cleanup. Assignment or policy setup failure terminates the suspended process and returns an error. The host service remains outside AppContainer, so it can continue network fetches and control-plane communication without giving those capabilities to the worker.

### macOS

The launcher constructs a deny-by-default Seatbelt profile and invokes /usr/bin/sandbox-exec before the worker begins executing. The profile permits the executable/runtime read paths and private workspace writes, denies network access and process creation, and uses finite CPU-time, file-size (8 MiB), descriptor (64) and core-dump limits. The worker must use the private workspace for temporary files.

All YuKKi-OS Wasmtime engine constructors use the shared
`src/wasmtime_config.rs` helper. On macOS this keeps the trap-handler backend
consistent across engines in one process; do not create a second engine with a
conflicting `macos_use_mach_ports` setting. This avoids process-global trap
handler configuration conflicts.

Apple deprecates sandbox-exec. The current implementation is a compatibility backend and fails closed if the executable is unavailable; do not silently fall back to a plain process. Plan migration to a signed XPC helper with App Sandbox entitlements for long-lived platform support.

**Memory caveat:** Darwin's RLIMIT_RSS is not a usable hard memory cap in this implementation. The configured memory value (64 KiB..=512 MiB) is passed into Wasmtime and limits guest linear memory; it does not cap the worker's full host process RSS, JIT code, allocator metadata or all runtime overhead. Keep the process under an independent service-level memory budget and do not describe the current macOS worker as having a hard host-memory ceiling.

## Adversarial verification

A release qualification should exercise actual process launch on each supported OS, not only compile the target or inspect the generated policy string.

| Attack or fault | Required outcome |
|---|---|
| Missing cgroup delegation, Landlock or seccomp support | Sandboxed Linux launch fails closed |
| Worker runs as root or requests limits looser than its cgroup | Reject before guest execution |
| Attempted network socket/connect from worker | Denied; host-side crawler networking remains available |
| Symlink, traversal or malformed workspace path | Reject; writes remain inside the private workspace |
| Windows worker requests an unlisted inherited handle | Handle is not inherited |
| Windows Job Object assignment fails | Suspended worker is terminated; never resume outside the job |
| macOS Seatbelt unavailable | Reject; never launch unsandboxed |
| Worker forks/execs another process or attempts network access | Denied by platform policy |
| Oversized module, malformed YKSW frame or oversized output | Reject without unbounded allocation or partial success |
| Fuel exhaustion, trap, panic or wall-clock deadline | Return failure, terminate/reap worker and release admission slot |
| Concurrent admission exceeds configured worker count | Reject as saturated; no unbounded waiting queue |
| Supervisor cancellation or crash | Verify bounded worker teardown and child/job reaping in native tests |

Test malformed lengths at boundary values (zero, maximum, maximum+1), truncated headers and payloads, integer overflows, repeated cancellation, process-exit races, output arriving after timeout, and restart under load. Confirm the system distinguishes execution failure from successful execution with an empty result. Do not interpret a timeout as proof that the guest had no side effects outside the staged workspace unless the OS policy and host integration demonstrate that property.

## Capacity and operational heuristics

Keep the worker pool separate from broker and crawler executors. Start with a small worker count and tune only from observed admission rejection, execution duration, memory pressure and CPU contention. Reserve host resources for the network supervisor; guest memory is only one component of total RSS.

On Linux, choose the worker cgroup limit as a strict child budget under the service cgroup, leaving headroom for the supervisor and kernel. On Windows, the Job Object memory ceiling covers the worker/job, but the host supervisor's memory must be accounted separately. On macOS, combine the Wasmtime guest-memory setting with an independent host/service memory limit because the implementation does not hard-cap worker RSS.

Record non-sensitive per-execution metadata: worker policy/backend, module digest, input/output byte counts, elapsed time, exit status, timeout/cancellation reason and saturation count. Do not log module bytes, user payloads, signing keys or gateway tokens. Retain metrics with bounded cardinality and bounded storage. Apply external egress/firewall controls to the host; in-process queue/rate limits do not protect the machine from volumetric network saturation.

## Release and compatibility boundary

This document describes the published v6.25.0 baseline. Existing YKSW, YKMC, BRK1/BRK2, NXR1 and WSM1 wire identities are unchanged. The worker boundary is opt-in and not a substitute for a separate tenant/VM boundary, independent security review, current kernel/runtime patching or adversarial verification on the actual host OS. The macOS Seatbelt `sandbox-exec` backend is transitional and deprecated by Apple; the implementation fails closed if it is unavailable. On macOS the configured memory limit applies to Wasmtime guest linear memory, not total process RSS or JIT/runtime allocations.
