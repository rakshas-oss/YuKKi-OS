# Platform Support and Deployment Profiles

This document defines the supported deployment boundaries for YuKKi-OS.

## Native Windows (MSVC)

The native node is built for `x86_64-pc-windows-msvc` using the Microsoft Visual C++ toolchain. The native browser runtime in `browser-runtime/` also targets MSVC through Tao and Wry, using Microsoft Edge WebView2 for page rendering. The CI release build produces `yukki_core_node.exe`; the Windows test job exercises the native target.

Build locally from a Visual Studio Developer PowerShell with the MSVC C++
build tools installed:

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release --locked --target x86_64-pc-windows-msvc
cargo test --all-targets --locked
```

Build and test the native browser separately:

```powershell
cargo test --manifest-path browser-runtime/Cargo.toml --locked
cargo build --manifest-path browser-runtime/Cargo.toml --release --locked --bin yukki-browser
.\\browser-runtime\\target\\release\\yukki-browser.exe https://example.com
```

The browser requires the Microsoft Edge WebView2 Evergreen Runtime at execution time. It is not bundled or installed automatically. The `Browser Runtime MSVC` workflow compiles, tests, and launches the browser for a bounded WebView2 startup/shutdown smoke test on a Windows runner. A separate interactive desktop acceptance test remains recommended before a desktop release.

The optional `native-crypto` feature requires separately installed and configured mbedTLS libraries and is not part of the default Windows build.

## WebAssembly guest deployment (WASI Preview 1)

The WebAssembly deployment artifact is the isolated, `no_std` guest worker in
`guest-worker/`, not the native YuKKi-OS node/library. It targets
`wasm32-wasip1` and is hosted by the native YuKKi-OS Wasmtime runtime.

Build and test:

```sh
rustup target add wasm32-wasip1
cargo build --manifest-path guest-worker/Cargo.toml --release --locked --target wasm32-wasip1
cargo test --manifest-path guest-worker/Cargo.toml --locked
```

Artifact:
`guest-worker/target/wasm32-wasip1/release/yukki_guest_worker.wasm`

The host validates module size, imports, exports, fuel, memory, and execution
limits before instantiation. Deployment HTTP authentication belongs to the
front end that invokes the host-side ingest handler.

## Browser application (wasm32-unknown-unknown)

The browser client is a separate static application in `browser-wasm/`.
Its Rust verifier is compiled for `wasm32-unknown-unknown`; the HTML/JavaScript
shell runs in the browser and connects to the existing authenticated stream
gateway. This is not a browser compilation of the native node or the WASI
sandbox guest.

Build and test:

```sh
rustup target add wasm32-unknown-unknown
cargo test --manifest-path browser-wasm/Cargo.toml --locked
cargo build --manifest-path browser-wasm/Cargo.toml --release --locked --target wasm32-unknown-unknown
```

The static site consists of `browser-wasm/index.html`, `app.js`,
`styles.css`, and `yukki_browser_core.wasm`. CI packages these files into
the `yukkios-browser-wasm` artifact. Serve them over HTTPS. A same-origin
reverse proxy is the simplest deployment; cross-origin static hosting requires
an exact `YUKKI_GATEWAY_CORS_ORIGINS` allow-list on the gateway.

The browser client uses authenticated HTTP chunk-range reads. It does not put
the bearer token in a URL; the browser WebSocket API cannot set the custom
Authorization header required by the current gateway WebSocket endpoint.
The Rust WASM verifier validates YKMC v1 framing and bounds; it does not
decode media codecs.

## Explicit non-goals

- The native node is not itself a browser `wasm32-unknown-unknown` application; use the separate `browser-wasm/` client for browser deployment.
- The WASI guest worker does not contain the peer mesh, TCP broker client,
  gateway, or Wasmtime host runtime.
- The guest worker does not provide a standalone network server.
- Native MSVC builds with optional mbedTLS are supported only when the
  operator supplies compatible Windows mbedTLS libraries and linker settings.

## Optional supervised WASM worker containment

The per-worker OS sandbox is a separate opt-in execution profile; it is not implied by native support for an OS, by Wasmtime guest fuel/memory settings, or by the generic worker-process constructor. Callers must use the platform-specific constructor in WasmWorkerSupervisor and provision the corresponding host policy.

| Host | Enforcement | Qualification caveat |
|---|---|---|
| Linux | Non-root worker, delegated cgroup-v2 memory/CPU/PID controls, Landlock filesystem policy, network-denying seccomp and finite rlimits | Requires a runner with delegated cgroup-v2 controllers and supported Landlock/seccomp; missing prerequisites fail closed |
| Windows/MSVC | Capability-free AppContainer, explicit inherited-handle allowlist, per-worker Job Object memory/CPU/process limits and kill-on-close | Verify actual AppContainer launch and Job Object assignment on a native Windows runner |
| macOS | Deny-by-default Seatbelt, private writable workspace, network/process-creation denial and finite CPU/file/descriptor limits | Current launcher uses deprecated /usr/bin/sandbox-exec and fails closed if unavailable; configured memory limits Wasmtime guest linear memory, not full host/JIT RSS |

The generic WasmWorkerSupervisor::new constructor does not establish these OS boundaries. The network-capable crawler/control-plane host remains outside the worker sandbox; crawler fetching does not require granting network access to untrusted guest code. See [Supervised WASM worker containment](WASM_WORKER_CONTAINMENT.md) for setup, capacity planning, failure modes and adversarial qualification.

## Qualification gates

A platform is release-qualified only when its corresponding CI jobs pass:
native Windows build and tests for MSVC; native browser-runtime tests and executable build for MSVC (plus an interactive WebView2 smoke test before desktop release); WASI guest build and guest tests;
and browser verifier build/tests plus static-site packaging for browser WASM. A successful cross-compile alone is not runtime qualification.


## NUMA payload placement across broker platforms

NUMA payload placement is implemented by the separate Overhauled broker, not
by YuKKi-OS itself. YuKKi-OS may provide a BRK2 field 14 placement preference
or requirement; the broker's response field 13 is the only authoritative
outcome. A missing result means unknown/not applied.

| Platform | Current Overhauled payload-memory behavior | Operational interpretation |
|---|---|---|
| Linux | Bounded page-aligned arenas for the generic BRK2 compute payload; policy applied before first touch and every page checked with `move_pages` | `honored` is reported only after the exact leased payload's residency is verified. Requires supported `get_mempolicy`, `mbind`, and `move_pages` syscalls and policy permission. |
| Windows / MSVC | `VirtualAllocExNuma` node-specific broker arenas with `QueryWorkingSetEx` verification of every touched page; segmented 64 KiB stripes implement interleave when multiple process-visible memory nodes exist | `honored` is returned only when every page/stripe verifies against the requested node policy. Any allocation/query mismatch falls back for `prefer` or rejects mandatory modes. |
| macOS | Bounded anonymous `mmap` broker arena with `mincore` point-in-time residency snapshot | Does not expose a node-selection/page-to-node proof in this backend. `prefer` falls back with `node_unavailable`; mandatory `bind`/`interleave` reject. Residency is not NUMA locality or pinning. |

The Windows and macOS backends now have native allocator/residency verification and dedicated CI. They do not emulate Linux `mbind`: Windows reports verified node placement only after per-page checks, while macOS reports residency only and cannot claim node locality. The broker placement scope remains the generic BRK2 compute payload; NXR1, MED1 and WSM1 typed payloads, crawler buffers, WASM linear memory, caller datasets and accelerator memory are outside the broker arena. See
[BRK2 locality placement](https://github.com/rakshas-oss/overhauled/blob/main/docs/BRK2_LOCALITY_PLACEMENT_V1.md).


## Crawler page-memory backends

YuKKi-OS owns the crawler document buffer; this is distinct from the Overhauled broker's BRK2 request-payload arena.

| Platform | Crawler allocation | Evidence and limits |
|---|---|---|
| Windows / MSVC | Large documents use a bounded native mapping and the active crawler lane's advisory node hint with `VirtualAllocExNuma` | `QueryWorkingSetEx` checks each touched page. `node_verified` is emitted only when every page is valid and reports the requested node. Mismatch or query failure yields residency-only or unverified evidence; the buffer remains usable. |
| macOS | Large documents use bounded anonymous `mmap` | `mincore` snapshots page residency after the completed body. The outcome is `resident_snapshot`, never `node_verified`; it is not a pinning guarantee. |
| Linux and other portable targets | Existing `Vec` storage | This change does not claim NUMA-local crawler-buffer allocation on these targets. |

The crawler keeps documents below 64 KiB on `Vec`. Known-large responses allocate into the mapping at the start; unknown-length responses promote once after crossing 64 KiB, copying the already received prefix once. The page mapping is capped by `max_page_bytes`, and verification runs once after the complete response body—not on each network chunk. Successful crawler records expose optional `page_memory` evidence. Small-page behavior, the global crawl byte budget, concurrency semaphore, Wasmtime guest boundary and wire identities remain unchanged. See [crawler platform page memory](CRAWLER_PLATFORM_PAGE_MEMORY.md).