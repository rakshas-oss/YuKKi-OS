# YuKKi-OS — Versioning

## Release state

- **Latest published GitHub release:** [v6.25.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.25.0) (published 2026-12-04); no binary assets are manually attached.
- **Tag-preparation root Cargo package:** 6.26.0.
- **Tag-preparation root Cargo.lock package entry:** 6.26.0.
- **Tag-preparation OCI image label:** 6.26.0; GHCR publication is separate.
- **Immutable-tag caveat:** the v6.25.0 tag snapshot still contains Cargo/Cargo.lock version 6.24.0 and Docker label 6.24.0 because metadata synchronization merged after the tag was cut; the tag has not been rewritten. The 6.26.0 changes prepare the next tag.
- **Rust toolchain pin:** 1.98.1.
- **Runtime binary:** `yukki_core_node`.
- **Independent workspace packages:** native browser runtime, browser-WASM, crawler extractor, and WASI guest remain independently versioned at 0.1.0.
- **External package publication:** crates.io is not claimed; GitHub Release publication and registry publication are separate.

The published v6.24.0 release adds the deadline-aware authenticated WASM handoff client contract. It advances the native yukkios package and OCI image metadata while retaining the separately versioned 0.1.0 browser/WASI workspace packages. GitHub tag publication does not imply crates.io or OCI registry publication.



**Latest published release:** v6.25.0 (2026-12-04). It adds NUMA-assisted bounded crawler admission, supervised Linux/Windows/macOS worker-launch paths, and the native TLS 1.3 handoff client paired with Overhauled's optional mTLS HTTPS ingress. The ordinary BRK1/BRK2 TCP transport remains separate and unauthenticated unless deployed behind its own trusted-network or proxy boundary. See the published release notes and the worker/mTLS documentation for remaining platform and deployment limitations.





## v6.26.0 tag-preparation assessment

The v6.26.0 tag-preparation change advances the YuKKi-OS runtime package after the merged native crawler page-memory backend and the paired Overhauled Windows/macOS payload allocators. The crawler uses ordinary `Vec` buffers below 64 KiB; larger bodies use a bounded native page mapping. Windows optionally requests node-local allocation and verifies every touched page with `QueryWorkingSetEx`. macOS uses `mmap` and `mincore` for a residency snapshot only and never claims NUMA placement. Successful crawler records expose optional `page_memory` evidence.

This is a real runtime feature release, not a metadata-only patch. It preserves the YKSW/YKMC and BRK1/BRK2/NXR1/WSM1 wire identities. Wasmtime guest memory, caller-owned datasets and Overhauled's broker-owned payload arenas remain separate allocation domains. Native Windows/macOS page-memory tests and the broader implementation PR checks passed. The v6.25.0 immutable tag remains unchanged; tag and GitHub Release creation are the next separate release actions.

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
10. After the required checks pass and the release commit is approved, publish the next intended tag and GitHub Release. Verify crates.io and OCI registry publication separately.

## Published release history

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
