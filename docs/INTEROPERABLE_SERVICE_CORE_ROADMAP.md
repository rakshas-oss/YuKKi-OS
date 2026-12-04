# Interoperable Service Core — YuKKi-OS implementation roadmap

**Status:** roadmap synchronized for the v6.26.0 tag-preparation change. Overhauled PR #115 is merged with native Linux/Windows broker payload placement and macOS residency-only verification; YuKKi-OS PR #250 is merged with native crawler page-memory buffers for Windows and macOS. These additions do not add TLS to the ordinary BRK1/BRK2 TCP listener or imply HELLO capability negotiation.

YuKKi-OS owns the Rust control plane: broker client lifecycle, authenticated peer discovery, endpoint policy, task/lifecycle dispatch, handoff sending, and client-side capability enforcement. Overhauled remains authoritative for broker admission, execution, and applied placement.

## Compatibility invariants

- Keep existing BRK1, BRK2, WSM1, NXR1, MED1, and YKMC identities and existing required fields working.
- New BRK2 capabilities are opt-in and only used after an authenticated peer confirms support.
- Do not infer authentication from BRK framing, peer-mesh authentication, a capability label, or a discovery record.
- Preserve access to untrusted NXR1/MED1/YKMC and stream-relay inputs. Executable-artifact publisher authorization must not become a prerequisite for data-stream ingestion.
- Never report requested GPU/NPU/locality as applied execution. Treat broker response telemetry as authoritative.
- All integration branches are based on canonical `main`; no feature branch is a CI dependency.

## Verified starting point

- The production broker endpoint uses the BRK1/BRK2 binary framing and WSM1 task/lifecycle payloads; legacy JSON broker APIs are not the current Overhauled listener contract.
- Broker connections are not automatically protected by the authenticated YuKKi peer mesh.
- The native `MtlsHandoffTransport` and Overhauled v1.13.0 mTLS HTTPS ingress now provide a dedicated authenticated handoff path with certificate-to-domain and certificate-to-sender binding. It remains separate from BRK1/BRK2. The standalone Linux bootstrap has no activation callback; replay journaling does not persist staged bytes or runtime state.
- Overhauled PR #113 adds the lazy Linux payload arena; merged PR #115 extends it to Windows (verified node placement and interleave stripes) and macOS (residency-only snapshot, no NUMA claim). NXR1/MED1/WSM1 typed paths remain outside the arena; no response result means unknown/not applied.
- BRK2 node IDs are receiver-local to the broker's allowed memory-node set. There is no topology negotiation or remote node-ID translation in this extension; integrations must provision any mapping out of band.
- Current discovery is bounded lease-based gossip, not a Kademlia DHT.

- The opt-in native WASM Crawler Fabric is a separate capability: native host networking and URL policy plus a no-import YCR1 guest for static HTML extraction. Its JSON metriculation report is not part of BRK1/BRK2 or the authenticated artifact-handoff transport. Overhauled's C++ metric accumulator consumes normalized numeric observations only; it is not automatically wired into the crawler.

## Cargo resolution and reproducibility guard

The November 26, 2026 lockfile incident is now repaired on canonical `main`:

- The lockfile-only change removed the `rand 0.9.5` package record while `tungstenite 0.29.0` still referenced it.
- This made locked Linux/macOS/MUSL builds, Docker, tests, Clippy and RustSec audit fail. The audit tool panicked because the dependency tree was incomplete.
- PR [#184](https://github.com/rakshas-oss/YuKKi-OS/pull/184) restored the exact package record and was merged at `39bb428cb35e159e23c4a56fd345bcc185f1e89c`.

The follow-on guard added here runs `cargo metadata --locked` against each checked-in, independently resolved lockfile (root, guest-worker, and browser-wasm) from both quality and integration workflows. It fails before downstream tests if the selected manifest graph would rewrite its lockfile. All changes to lockfiles must be produced by Cargo, reviewed as dependency-graph changes, and committed with the matching manifest updates; do not hand-delete package records or weaken `--locked` checks.

**Security follow-up remains open:** Aikido reported low-severity `AIKIDO-2026-875754` on `rand 0.9.5`, involving deserialization validation of `UniformChar`. Restoring the missing stanza repairs dependency resolution; it does not remediate that advisory. The current transitive path comes from the older Axum WebSocket dependency chain (`tungstenite 0.29.0`). Upgrade only when a compatible Axum release moves that path to `tokio-tungstenite 0.30.x` / `rand 0.10.x`, then regenerate the lockfile with Cargo and rerun native, browser, package, audit, and paired interoperability validation. Do not suppress the advisory or hand-edit the lockfile to conceal it.

## Work packages

**Implementation update (combined transport/handoff slice):** the Rust BRK1/BRK2 `LifecycleClient` now has a bounded endpoint-scoped single-flight persistent connection pool (`YUKKI_GPU_MAX_CONNECTIONS`, default 16, range 1..256). It reuses only fully decoded successful exchanges and discards uncertain connections. The TCP pool does not itself implement TLS. An optional strict mode, `YUKKI_GPU_REQUIRE_MTLS_PROXY=true`, rejects any configured endpoint that is not a numeric loopback socket, allowing deployments to force the path through a local mTLS client proxy. The matching Overhauled stunnel profile lives in its `deploy/mtls/` directory. It is still a sidecar security boundary, not native Rust TLS. The remaining YS0 work includes idle expiry/keepalive and production soak/benchmark qualification.


### YS0 — Reusable broker transport

- Introduce a long-lived endpoint-scoped client connection pool with bounded parallel connections, bounded pending requests, keepalive/idle expiry, and reconnect backoff.
- Multiplex only where the selected BRK transport implementation can correlate responses unambiguously; otherwise use a bounded pool of single-flight connections.
- Keep request deadlines end-to-end and ensure a failed connection fails or retries only idempotent requests.
- Keep BRK1 callers and existing BRK2 framing behavior compatible.
- Tests: pool saturation, reconnect, stale socket, concurrent request correlation, timeout, cancellation, and one-hour connection-count soak.

### YS1 — Shared protocol contract and feature confirmation

- Consume one normative contract for schemas, fixtures, and conformance vectors rather than maintaining independently edited copies.
- Before allocating any BRK2 message-type values, audit both implementations' assigned/reserved values and publish the assignment in the contract.
- Add optional HELLO capability confirmation only after that audit. HELLO confirms capabilities and the already-selected transport profile; it must never upgrade plaintext to TLS.
- Replace legacy best-effort JSON cancellation only after the peer confirms the BRK2 CANCEL capability. Preserve the existing local cancellation semantics for old peers.
- Tests: old-peer no-HELLO behavior, unknown optional/critical fields, request-ID correlation, cross-language fixtures, and negotiated/non-negotiated cancellation.

### YS2 — Authenticated broker connections

This work package is for the general BRK1/BRK2 broker transport. It is not the
dedicated WASM handoff HTTPS path, which now has its own TLS 1.3 client and
optional Overhauled HTTP listener. The BRK listener remains raw TCP.

- Add endpoint-specific mTLS 1.3 client configuration for LAN and WAN profiles, with WAN plaintext refusal.
- Pin discovered broker identity to the key/certificate fingerprint advertised by authenticated discovery.
- Treat discovery data as routing metadata, not authorization; reject profile or identity mismatch.
- Bind handoff sender identity to the authenticated transport peer.
- Support certificate rotation without dropping in-flight work beyond the documented reconnect policy.

### YS3 — Handoff and execution lifecycle

**Implemented in v6.25.0 / Overhauled v1.13.0:** native TLS 1.3
`MtlsHandoffTransport`, certificate-to-domain/sender binding at the receiver,
bounded prepare/chunk/activate HTTP routes, and a bounded handoff executor.

**Remaining qualification:** durable staged-artifact and active-runtime state,
restart-safe multi-process replay semantics, activation callback wiring in the
standalone Linux bootstrap, and production soak/adversarial deployment tests.

- Keep transfer concurrency, total bytes, per-module bytes, chunk sizes, and deadlines bounded before buffering.
- Use durable sender/receiver replay state and release staging only after a verified terminal outcome.
- Keep the WSM1 task/lifecycle contract distinct from executable-artifact handoff.
- Do not claim multi-tenant isolation until runtime/process isolation exists.

### YS4 — Scoped discovery and observability

- Add zone and link-class metadata to authenticated broker discovery.
- Replace bootstrap-hub dependence incrementally with bounded zone-local seeds and relay policy.
- Export connection-pool, handshake, retry, request, cancellation, and discovery metrics.
- Carry optional trace correlation only after the shared contract defines it.
- Report only observed broker/backend/placement outcomes.

## Release gates

1. **A:** YS0 and YS1; BRK1/BRK2 live interoperability and shared corpus green.
2. **B:** YS2; LAN/WAN profile enforcement, identity pinning, and certificate-rotation tests green.
3. **C:** YS3; authenticated handoff prepare/transfer/activate/invoke/drain/release and restart replay tests green.
4. **D:** YS4; multi-zone discovery soak, bounded memory, health/metrics, and operational documentation green.

The implementation and native CI gates for the allocator/page-buffer slice passed. Root package metadata is prepared as v6.26.0; creation of the tag and GitHub Release remains a separate release action.
