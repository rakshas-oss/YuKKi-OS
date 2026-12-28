# Boot-time Hypercompiler and offline update bridge (v6.33.0)

**Operator walkthrough:** [How to hypercompile on boot](HYPERCOMPILE_BOOT_HOWTO.md). The native feature was merged in [PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336) and is included in the [v6.33.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.33.0) source release. This reference describes implementation limits, not a claim of production qualification.

This native opt-in path builds on VCF Phases 1–10. "Boot" means starting the
YuKKi-OS core-node service, not compiling a kernel, rewriting native Rust code,
or starting an unrestricted remote executor.

## Enable

Use the existing approved mesh credentials and explicitly opt in:

```sh
cargo run --locked --bin yukki_core_node -- node 127.0.0.1:9000 127.0.0.1:9001 --hypercompile-boot
```

The ordinary node invocation, bootstrap server, gateway and all three
separate crawlers are unchanged. The boot task runs once, off the asynchronous
network loop. It discovers local NUMA topology using the existing adapter,
falls back to portable CPU information when discovery is unavailable, and
builds bounded advisory VCF dependency plans. The native topology discovery
itself retains its current OS-specific resource behavior.

The prepared recipes are control (1), exact CPU (2), CPU throughput (3),
inference intent (4), and one optional CPU throughput locality hint for each
CPU-bearing node (IDs 5 onward). At most 64 plans and 60 topology nodes are
retained; over-limit topology fails closed rather than truncating and claiming
completeness. No physical residency or GPU/NPU readiness is inferred.
`YUKKI_FORCE_CPU_FALLBACK=true` removes accelerator intent.

## Offline startup and cache

The same invocation prepares its advisory local state while the bootstrap TCP
address is unavailable and retries connectivity every five seconds after each
failed attempt. Successful connection still requires the existing authenticated
handshake. Invalid configuration and authentication errors fail closed; no
offline peer is treated as authenticated. No peer discovery, authorization,
remote dispatch or new gateway access is enabled while offline. The regular
mesh service begins after authentication. A later disconnect after successful
registration retains the existing exit behavior; continuous rejoin is a
follow-on. Embedded applications may use `BootContext` for local orchestration
with the existing runtime's fresh authorization and admission checks.

The default persistent recipe cache is `.yukki-hypercompile-cache.json` in the
service working directory. Set `YUKKI_BOOT_CACHE_FILE` to an operator-owned
path with an existing private parent directory. Use a distinct path per
service instance. The cache is a bounded 16 KiB advisory descriptor file, not
native machine code or a durable execution checkpoint. It is written through
a unique temporary file and renamed. Every boot independently derives the
expected topology, version, OS, architecture and current policy. A hit
requires exact equality; the VCF registry and generation handles are always
rebuilt. Invalid, stale and oversized caches are ignored and replaced;
inability to persist does not authorize work or prevent fresh local plans.
The cache does not promise a measured startup acceleration, multiwriter
support or power-loss-durable directory metadata.

## Implicit accelerator guest preparation

When the ordinary boot opt-in is enabled and the operator additionally provides
both `YUKKI_BOOT_XPU_WASM` (local regular file) and
`YUKKI_BOOT_XPU_SHA256` (64 hexadecimal digits obtained from an independently
approved artifact), the service compiles a matching binary guest, at most
1 MiB, with its existing Wasmtime XPU-ingest ABI validator. It retains the
host-compiled module without instantiating or invoking it. Invalid, changed or
unapproved bytes never activate. No native executable binary is deserialized
from a cache, and no Wasm is fetched from peers. The operator remains
responsible for selecting trusted artifacts and bounding the service process;
the input cap is not a hard compiler memory/CPU limit.

The accelerator-facing inference plan is advisory and requires existing
admission, a compatible broker and freshly observed capabilities. Wasmtime
compiles the guest for the **host CPU**, not a GPU or NPU kernel. Device-side
compilation, loading, physical device qualification, signed portable artifact
promotion, executable-code cache and compiler-specific cancellation remain
follow-ons. No device compiler is invoked merely because the node advertises
GPU/NPU labels.

## Bridge updates to offline nodes

`offline_bridge::OfflineBridge` supplies a bounded single-writer durable
outbox with up to 32 records in a 64 KiB journal. It records a stable
provisioned target identity, the existing handoff audience, deployment/release
IDs, canonical manifest digest and artifact-set digest. The artifact bytes
must remain available in a trusted operator artifact store. It never persists
credentials, expiring signed envelopes, or executable binaries.

1. While a target is unavailable, an authorized operator/application calls
   `OfflineBridge::stage` with the configured `HandoffSender` and exact
   artifacts. This creates an intent, not permission.
2. When the intended receiver reconnects, the caller independently verifies
   the receiver's identity and current authorization, supplies the exact
   artifacts and a pinned receipt verifier and deadline-aware authenticated
   transport in `BridgeDelivery`, then calls `deliver_on_reconnect`.
3. The journal persists `Attempted` **before** any wire operation. The
   existing sender creates fresh short-lived signed prepare/chunk/activation
   messages and validates the receipt. A matching signed artifact-set receipt
   records `Delivered`. Errors, lost receipts or interruption retain
   `Attempted`: they require reconciliation, never automatic blind retry.
4. Explicit `retire_after_review` removes a reviewed record without claiming
   remote rollback or cancellation.

This is a transport-independent bridge API for the existing authenticated
WASM handoff receiver (currently the compatible Overhauled listener). It
does not introduce a new YuKKi mesh update opcode or a daemon that dispatches
updates upon incidental peer discovery. A caller must configure the existing
mTLS handoff and pinned signing trust and explicitly authorize delivery.
A totally disconnected receiver cannot receive data; queued work awaits
connectivity. A physical offline bundle/import workflow and automatic
reconnect-driven queue consumption remain future work. Stable receiver
identity is not the ephemeral core-node session UUID.

## Security patch extension (v6.34.0 published)

The opt-in [Security Hypercompiler Fabric](SECURITY_HYPERCOMPILER.md) reuses the host compiler and existing WASM ABI for signed, tested, generation-bound in-process guest replacements. It does not change ordinary boot behavior or make the offline bridge an automatic deployment service.

## Verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib hypercompile_boot
cargo test --locked --lib offline_bridge
cargo test --locked --bin yukki_core_node offline_mode
cargo bench --locked --bench variable_context_benchmark -- hypercompile_boot
```

Tests cover cold/hit/bad/stale cache states, fresh generations, CPU-only policy,
NUMA fallback, topology bounds, digest-pinned host WASM compilation, offline
error classes, durable bridge queue capacity and recovery, target mismatch,
and an ambiguous delivery failure. The benchmark measures synthetic plan
preparation, not crawler throughput or accelerator performance. Physical
multi-host boot/rejoin, real hardware compilation and live handoff delivery
need separate qualification.

No new dependencies or existing protocol identity changes are introduced.
