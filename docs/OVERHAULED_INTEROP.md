# YuKKi-OS ↔ Overhauled broker interoperability

> **Plain-language guide:** Interoperability means two separately versioned programs understand the same messages. BRK1/BRK2 are broker message formats; WSM1 is a WebAssembly work/lifecycle format. See the [glossary of abbreviations and terms](GLOSSARY.md).

This document describes the current cross-repository contract between the YuKKi-OS Rust client and the Overhauled C++ broker. Overhauled is authoritative for broker execution behavior and its protocol documentation; YuKKi-OS documents the matching client path. The repositories are independently built and have no source dependency on each other.

## Responsibility boundary

- **YuKKi-OS:** authenticated peer-mesh control plane, task policy, and optional broker client.
- **Overhauled:** placement and execution plane, broker service, CPU/GPU dispatch, and optional NPU executor.
- **Interop:** bounded binary broker frames over TCP. Peer-mesh encryption is not automatically inherited by this separate broker connection.

The generic `src/broker_client.rs` JSON protocol is not the Overhauled wire protocol. For the Overhauled endpoint, use the GPU adapter's BRK1/BRK2 client and WSM1 task/lifecycle payloads.

## Distributed crawler frontier (separate from BRK)

The opt-in Overhauled `crawl_frontierd` service coordinates multiple YuKKi
crawler processes over TLS 1.3 mTLS. This is a separate HTTP control-plane
contract (`crawl-fabric/1`), not a BRK1/BRK2 request kind. Its mTLS client
certificate is bound to one tenant and worker ID. The coordinator leases
normalized URLs, deduplicates them across workers, applies shared hostname
spacing, and fences stale workers after lease expiry.

YuKKi retains all URL and network authority: domain allowlists, DNS pinning,
public-address rejection, robots policy, fetch pacing, byte/time ceilings,
HTTP fetching and local WASM extraction. Overhauled does not fetch URLs or
receive raw page HTML. The default single-node crawler path does not connect to
the coordinator; distributed mode adds only bounded URL/lease control traffic.

See [WASM_CRAWLER.md](WASM_CRAWLER.md#distributed-crawl-workers) for the
YuKKi worker API/CLI and
[Overhauled's frontier daemon documentation](https://github.com/rakshas-oss/overhauled/blob/main/docs/CRAWL_FRONTIER.md)
for server construction, certificate bindings, endpoint limits and the
in-memory durability boundary. The existing BRK scheduler and CPU/GPU/NPU
execution path remain separate; page HTML is not automatically submitted to
the broker.

## Authenticated numerical execution (YSP1; separate from BRK and crawler leases)

**Published release pair (2026-12-25 UTC):** [YuKKi-OS v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0) ([`5ec10b38579e`](https://github.com/rakshas-oss/YuKKi-OS/commit/5ec10b38579eb5c47c83b79db16fee99f3a75d2b)) and [Overhauled v1.21.0](https://github.com/rakshas-oss/overhauled/releases/tag/v1.21.0) ([`d92e3b8ad937`](https://github.com/rakshas-oss/overhauled/commit/d92e3b8ad9372a7c6b69c9fffee837399e2124ea)) include the opt-in YSP1 CPU numerical reference from [YuKKi-OS #330](https://github.com/rakshas-oss/YuKKi-OS/pull/330) and [Overhauled #173](https://github.com/rakshas-oss/overhauled/pull/173). Earlier paired conformance tested Overhauled revision [`5e2fd392`](https://github.com/rakshas-oss/overhauled/commit/5e2fd3924931812f5bd52981d989809983473ce0); the v6.32.0 workflow pins merged worker revision [`7002c173`](https://github.com/rakshas-oss/overhauled/commit/7002c1738bc007822d36d6f231cc736a7eeeafac). Source publication does not imply full CI or physical multi-host/accelerator qualification.

The published v6.32.0 coordinator sends full vectors and row-local compressed sparse row (CSR) shards sequentially to mutually authenticated TLS 1.3 CPU workers. It gathers complete rounds, performs global reductions and Lanczos iteration, verifies the final residual against the original matrix locally, and supports cooperative cancellation, absolute deadlines and fresh-attempt restart. It does not remotely preempt admitted CPU work or implement durable checkpoints, reassignment, persistent device-resident shards or peer halo exchange.

Development builds add [opt-in coordinator checkpoints](DISTRIBUTED_NUMERICAL_TRANSPORT.md#resume-an-interrupted-solve).
After a restart the coordinator uses a new attempt UUID and the same row assignments.
The worker still receives ordinary YSP1 requests and keeps no checkpoint state.
Optional [standby recovery](DISTRIBUTED_NUMERICAL_TRANSPORT.md#recover-when-a-worker-is-unavailable)
reuses the identical stateless worker protocol. The coordinator owns standby admission,
selection and complete-round replay after a refused TCP connection.

Use [the coordinator guide](DISTRIBUTED_NUMERICAL_TRANSPORT.md) and the [pinned worker guide](https://github.com/rakshas-oss/overhauled/blob/5e2fd3924931812f5bd52981d989809983473ce0/docs/NUMERICAL_SPMV_TRANSPORT.md). Numerical worker authorization is distinct from peer-mesh, BRK, WASM handoff and URL frontier authorization. This route carries explicitly validated matrix data, never page bodies or crawler leases. No ordinary BRK wire or caller default changes.

## Wire stack

```text
TCP connection
└── uint32_be frame length (body bytes only)
    └── BRK1/v1 or BRK2/v2 request/response body
        └── WSM1 task/lifecycle payload (request.payload / response.result)
```

The 4-byte prefix is not included in the body length. Both implementations use big-endian envelope integers. BRK1 remains supported; BRK2 is selected by frame magic. There is no JSON HELLO negotiation, remote cancellation contract, or TLS implied by this framing.

## BRK1 and BRK2

BRK1 request/response layouts, validation limits, and status values are specified in [Overhauled `BROKER_PROTOCOL.md`](https://github.com/rakshas-oss/overhauled/blob/main/docs/BROKER_PROTOCOL.md). Request timeout is explicitly required and must be `1..=300000` ms; zero and values above five minutes are rejected. The decoder does not infer a deadline from payload size.

BRK2 uses the same length prefix, a 32-byte fixed header, then 8-byte-header TLV fields. Header and TLV lengths are checked, reserved bits and malformed values are rejected, singular duplicates are invalid, unknown optional fields are forward-compatible, and unknown critical fields are rejected at schema validation. Request schema 1 and response schema 2 are shared by the Rust codec and C++ broker. The request correlation ID is echoed in the response.

The current broker request schema includes the optional `device_preference` string field (field 10): `cpu`, `gpu`, or `npu`. Unknown preference values are rejected. The response includes `backend` (field 7), allowing clients to distinguish `cpu`, `gpu`, and `npu` execution rather than assuming that a request preference guarantees a device. Clients should validate this field together with `selected_gpu`; `selected_gpu=-1` alone cannot distinguish CPU from NPU. These fields do not change BRK1 framing. See the Overhauled protocol document and shared conformance corpus for the normative current schema and vectors.

## WSM1 payload kinds

The outer request `kind` selects the broker handler:

| Kind | WSM1 payload |
|---|---|
| `wasm.task.v1` | TaskRequest (message type 1) |
| `wasm.lifecycle.prepare.v1` | LifecycleRequest, Prepare (1) |
| `wasm.lifecycle.drain.v1` | LifecycleRequest, Drain (2) |
| `wasm.lifecycle.release.v1` | LifecycleRequest, Release (3) |
| `wasm.lifecycle.query.v1` | LifecycleRequest, Query (4) |

Responses carry a WSM1 TaskResponse (message type 2) or LifecycleResponse (message type 4) in the broker result. YuKKi-OS verifies that the outer task ID matches the inner task ID or request ID. WSM1 layouts, enums, buffer descriptors, and lifecycle sequencing are specified in [Overhauled `WASM_INTEROP.md`](https://github.com/rakshas-oss/overhauled/blob/main/docs/WASM_INTEROP.md).

## Authenticated WASM artifact handoff (separate from WSM1)

The v1 authenticated handoff protocol is a separate executable-artifact path; it is not a BRK2 frame extension and does not change WSM1 task/lifecycle messages.

- YuKKi-OS provides `yukkios::wasm_handoff::HandoffSender` to validate core-Wasm artifacts, construct canonical manifest/digests, sign deployment and separate publisher provenance, emit sequential signed chunks, and issue an activation request.
- Overhauled provides the `HandoffReceiver` API to check deployment-sender and publisher trust independently, replay/expiry, module/chunk/aggregate digests, capability/resource policy, bounded admission and signed prepare/activation receipts.
- When Overhauled is built with both `ENABLE_WASM_HANDOFF=ON` and `ENABLE_WASM_RUNTIME=ON`, `WasmHandoffRuntimeBridge` can validate/compile the full module set in a fresh runtime/store and atomically promote it after success.
- YuKKi-OS provides `MtlsHandoffTransport`, a TLS 1.3 client with an explicit CA, client certificate, domain-scoped sender identity, bounded HTTP frames, no redirects/proxy inheritance, and a monotonic deployment deadline. The caller still configures the receiver receipt verifier and trust material.
- Overhauled v1.13.0 provides an opt-in mTLS HTTPS listener for `/v1/wasm-handoff/prepare`, `/v1/wasm-handoff/chunks` and `/v1/wasm-handoff/activate`. The listener binds the client leaf-certificate fingerprint to one tenant and expected Ed25519 sender tuple before the receiver checks signed sender and publisher provenance.
- The listener is enabled separately with `ENABLE_WASM_HANDOFF=ON` and `ENABLE_WASM_HANDOFF_HTTP=ON`; it is not wired into or wrapped around the ordinary BRK1/BRK2 listener. BRK TCP remains a separate unauthenticated transport and needs its own trusted-network or mTLS-proxy boundary.

The standalone Linux `wasm_handoff_httpd` bootstrap has no runtime activation callback and cannot activate workloads. An optional replay journal preserves consumed nonces across a single-process restart but does not persist staged artifact bytes, prepared sessions or active runtime state. The shared-Store Wasmtime runtime is not a hostile multi-tenant sandbox, so restrict artifacts to operator-authorized trusted code or an independently isolated process.

The handoff HTTPS listener is not a crawler fetch service or a general network proxy. YuKKi's native crawler fetches over HTTP/HTTPS in the host; its YCR1/YCE1 guest modules receive bounded bytes without sockets, WASI or credentials. Overhauled's `crawler_metrics` API accepts caller-normalized numeric observations only.

This trust domain applies only to executable artifacts. Untrusted NXR1/MED1/YKMC and stream-relay data remains accessible without a WASM publisher key and is protected by separate framing, storage, connection, rate and backpressure limits.

The YuKKi-OS v6.33.0 release adds the opt-in boot Hypercompiler
and durable offline update-intent bridge from merged PR #336. Its explicit
reconnection delivery reuses the authenticated handoff receiver above; it
does not introduce a new broker opcode, implicitly dispatch an update or
qualify the receiver's physical accelerator. See [boot how-to](HYPERCOMPILE_BOOT_HOWTO.md)
and [bridge bounds](HYPERCOMPILE_BOOT.md#bridge-updates-to-offline-nodes).
The pinned historical numerical reference pair is unchanged.

## Qualcomm GPU/NPU and Ethos-U85 execution

YuKKi-OS remains the control plane and requests placement using the existing BRK2 `device_preference` field; no new wire negotiation is required. `gpu` and `npu` select the broker's Adreno GPU and Hexagon HTP/NPU paths on supported Windows ARM64 systems. Build the Overhauled broker with `ENABLE_QNN=ON` and the extracted Qualcomm.ML.OnnxRuntime.QNN package as documented in [Overhauled's Windows ARM64 QNN guide](https://github.com/rakshas-oss/overhauled/blob/main/docs/QNN_WINDOWS_ARM64.md). Supply ONNX model paths with `--qnn-gpu-model` and/or `--qnn-htp-model`.

YuKKi's `submit_inference_task_with_directive` lets a caller preserve its worker class and preferred NUMA node while selecting `gpu` or `npu`. Overhauled applies the class/node hint to its CPU worker queue, then executes the compatible model on the selected QNN backend. The broker response's backend is the evidence of where it ran; an Adreno request has no CUDA GPU ordinal.

The crawler's existing fetch and HTML/Wasm extraction steps are not model inference. They remain on its NUMA-aware admission lanes and CPU/Wasm path. A separate inference stage can use the new directive-aware API after the caller has prepared numeric model inputs. The node hint is advisory for broker CPU scheduling and does not bind model tensors to physical accelerator memory.

The existing physical Ethos-U85 backend remains an opt-in Linux DRM path. Build it on Linux with:

```sh
cmake -S . -B build \
  -DENABLE_ETHOSU_DRM=ON \
  -DENABLE_CUDA=OFF \
  -DENABLE_TENSORRT=OFF \
  -DBUILD_BROKER=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Start with a Vela-generated bundle:

```sh
./build/broker_server 9090 --npu-ethosu-bundle model.yu85
```

If needed, select a DRM render node explicitly using `--ethosu-device /dev/dri/renderD128`. The `YU85BND1` format, tensor quantization, region layout, and runtime requirements are documented in [Overhauled `ETHOSU_U85_BUNDLE.md`](https://github.com/rakshas-oss/overhauled/blob/main/docs/ETHOSU_U85_BUNDLE.md). YuKKi's existing BRK2 preference is the dispatch signal; the broker reports NPU only when execution completes on that executor. If a request is marked fallback-safe and hardware execution fails, configured CPU fallback may apply.

`--npu-simulated` is a distinct CPU-emulated path for conformance/CI; it is not NPU hardware acceleration. The source `src/drivers/ethosu85_async.rs` in YuKKi-OS is an orphaned placeholder, not a Linux DRM driver, and is not an execution path. Physical validation requires an appropriate kernel exposing the mainline Ethos-U DRM UAPI, a compatible Vela command stream and bundle, and a successful inference on the target board. Compilation or simulator tests alone do not establish board support.

## Compatibility and security limits

- Overhauled accepts BRK1 and BRK2 on the same TCP listener; client and server must agree on each frame's envelope and schema.
- The C++ listener does not implement the YuKKi JSON `HandshakeRequest` or `CancelTaskRequest`.
- Local cancellation or socket closure does not guarantee preemption of broker work already executing.
- Broker transport is a bounded protocol, not an authentication layer. Use a trusted network or an independently secured proxy; labels such as `authenticated-proxy` do not enable TLS.
- Keep client frame/payload limits at or below server `ProtocolLimits`. Task timeout must be `1..=300000` ms.
- CPU fallback is only allowed where the request/task policy is marked safe; requesting a backend is not proof that backend was used. Inspect the response backend.

## Browser-WASM benchmark bridge (BRK2 inference, not WSM1)

The browser-WASM runner provides a second, benchmark-only route to the same
broker. It builds and executes YuKKi-OS's local spatial module in Node's
WebAssembly runtime, then optionally sends host-prepared numeric records from
the multivariate fixture directly to the Overhauled BRK2 listener as ordinary
inference tasks. This client does not use the YuKKi production GPU adapter,
does not submit WSM1 task/lifecycle envelopes, and does not send executable
Wasm modules to Overhauled.

From the YuKKi-OS repository root, after building the browser module and
starting a trusted CPU-only Overhauled broker on port 9090:

~~~sh
node browser-wasm/bench/run.mjs --quick --broker-host 127.0.0.1 --broker-port 9090 --broker-device cpu --output browser-wasm-brk2.json
~~~

Without `--broker-host`, the runner performs local WASM measurements only.
With broker mode enabled, the report includes actual backend counts, selected
GPU IDs, fallback count, and request latency. The response's BRK2 backend
field is authoritative; a requested GPU/NPU preference is not proof of
hardware use. BRK2 has no built-in authentication or TLS, so keep this
benchmark endpoint on loopback, a trusted private network, or a separately
secured proxy.

This path validates a useful data-plane seam, not the complete application
stack: it does not test the browser UI, gateway, Wasmtime guest lifecycle,
streaming, worker-class queue contention, or physical accelerator
qualification. YuKKi-OS owns workload classification, logical spatial affinity,
and the advisory NUMA hint sourced from its resolver. Overhauled independently
discovers the CPUs allowed to its process, applies best-effort Linux worker
thread affinity, owns GPU topology and backend selection, and returns queue,
service, and applied-NUMA telemetry. This keeps the two NUMA responsibilities
distinct rather than duplicating the resolver or pretending a logical key is
a physical CPU placement.


## Conformance and live interoperability

Both repositories carry the shared BRK1/BRK2 conformance corpus and language-specific runners. The live YuKKi-OS integration workflow builds the CPU-only C++ broker and exercises Rust lifecycle operations over its TCP listener in BRK1 and BRK2 modes. The Overhauled CPU-only CTest suite includes protocol, conformance, service, backend-dispatch, broker-server E2E, and other registered tests. These CI and simulator checks validate protocol/software behavior, not physical Ethos-U85 hardware.

- [YuKKi BRK2 conformance](BRK2_CONFORMANCE_V1.md)
- [YuKKi executable BRK corpus](BRK_CONFORMANCE_V1.md)
- [Overhauled BRK2 conformance](https://github.com/rakshas-oss/overhauled/blob/main/docs/BRK2_CONFORMANCE_V1.md)
- [Overhauled executable BRK corpus](https://github.com/rakshas-oss/overhauled/blob/main/docs/BRK_CONFORMANCE_V1.md)


## YuKKi-directed worker classes

The optional BRK2 worker directive now lets YuKKi-OS select one of Control,
RealtimeSpatial, Throughput, ExactCpu, or Inference. Fields 11–13 carry class,
logical affinity key, and preferred NUMA node. Overhauled applies the local
class queue and placement policy, then returns queue wait, service time,
worker ID, and applied NUMA node as optional response fields. Per-class queues
grow dynamically and preserve FIFO order within their class; a process-wide
request-count and in-flight memory budget remains in force to protect the
broker from memory exhaustion. See [WORKER_CLASS_POLICY.md](WORKER_CLASS_POLICY.md)
and the [Overhauled worker-fabric guide](https://github.com/rakshas-oss/overhauled/blob/main/docs/YUKKI_WORKER_FABRIC.md).


## Broker service discovery

The optional `YUKKI_BROKER_ENDPOINT=host:port` setting makes a YuKKi-OS node advertise a reachable Overhauled broker through the authenticated peer mesh. `YUKKI_BROKER_CAPABILITIES` optionally supplies descriptive comma-separated capability labels (default `cpu`). Records advertise BRK1/BRK2, a bounded frame limit, node/service IDs, and a lease. YuKKi refreshes the lease every 30 seconds, expires stale records, bounds the registry to 4,096 entries, and forwards announcements for at most eight hops. See [BROKER_SERVICE_DISCOVERY.md](BROKER_SERVICE_DISCOVERY.md).

This is gossip-based discovery over the current bootstrap-relayed mesh, not a Kademlia DHT. Discovery does not authorize execution. The broker protocol remains unauthenticated; advertise only an endpoint protected by a trusted private network or independently authenticated mTLS proxy. The service record contains coarse capabilities only and must not expose raw CPU/NUMA topology.


## BRK2 NUMA payload placement and platform support

YuKKi-OS encodes optional locality intent in BRK2 request field 14. The
receiver's response field 13 is authoritative when present; no result means
unknown/not applied. `prefer` permits fallback, while mandatory `bind` and
`interleave` requests must be rejected when the receiver cannot meet them.

Overhauled owns the broker-side allocator for the generic compute request payload. It lazily reserves bounded reusable page-aligned arenas, applies local placement policy and verifies every page in the exact lease before reporting `honored`. Linux uses `mbind`/`move_pages`; Windows uses `VirtualAllocExNuma`/`QueryWorkingSetEx` and verified segmented 64 KiB interleave stripes; macOS uses anonymous `mmap`/`mincore` for residency only and therefore cannot report NUMA node placement. The request node is interpreted in the receiver's allowed memory-node namespace; this extension has no topology negotiation or remote node-ID translation. The implementation leases the full payload, so a smaller `max_bytes` limit reports `size_limit` fallback/rejection rather than claiming partial placement.

**Windows/MSVC:** the native backend attempts `VirtualAllocExNuma` for bind/prefer and verifies every touched page with `QueryWorkingSetEx`. Interleave is implemented with page-aligned 64 KiB stripes across process-visible memory nodes; every stripe must verify before success. Allocation or query mismatch falls back for `prefer` and rejects mandatory modes. A node hint or CPU-group affinity alone is not proof.

**macOS:** the native backend uses bounded anonymous `mmap` and a post-copy `mincore` snapshot. `prefer` returns fallback with `node_unavailable`; mandatory `bind`/`interleave` reject. Residency is not node-placement proof and is not pinned.

NXR1, MED1 and WSM1 typed handlers are also outside the initial arena path on
all platforms: they report `unsupported_scope` fallback/rejection rather than
claiming a copy consumed by a different handler was placed. The normal request
path without field 14 performs no arena setup or additional payload copy.

Native Windows/MSVC and macOS allocator behavior is covered by `.github/workflows/numa-platform-backends.yml`, which builds the broker and runs allocator plus broker-service tests on matching native runners. Windows can report `honored` after complete node verification; macOS remains residency-only.
