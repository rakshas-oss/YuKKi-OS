# YuKKi-OS v6.33.0 — Boot Hypercompiler and offline update bridge

**Source release:** [v6.33.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.33.0) · 2026-12-27 UTC. Boot implementation: [PR #336](https://github.com/rakshas-oss/YuKKi-OS/pull/336), merged at [`65b3309268df`](https://github.com/rakshas-oss/YuKKi-OS/commit/65b3309268dfeb24b710052717ba79420c8083e6). Release metadata: [PR #337](https://github.com/rakshas-oss/YuKKi-OS/pull/337). Previous release: [v6.32.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.32.0).

## New in this release

- **Hypercompile at service boot:** `yukki_core_node node <bootstrap-address> <advertised-address> --hypercompile-boot` explicitly prepares bounded CPU-first Variable Context Fabric (VCF) recipes and optional accelerator intent in a background startup task.
- **Offline-first preparation:** the node prepares locally while its initial bootstrap TCP connection is unavailable, and retries the authorized bootstrap. Authentication and normal workload admission remain mandatory. A later disconnect after registration retains the existing exit behavior.
- **Persistent advisory recipe cache:** bounded 16 KiB file keyed by schema, package version, OS, architecture, topology and policy; every startup derives expected recipes and regenerates process-local handles. Up to 64 plans are retained. No native executable cache or durable execution checkpoint.
- **Optional XPU-facing host WASM:** compile a local SHA-256-pinned, ABI-compatible binary (≤1 MiB) with existing Wasmtime validation. The module is not instantiated at boot; GPU/NPU device kernel compilation and physical device qualification remain separate.
- **Offline update bridge:** single-writer 32-record/64 KiB durable intent journal. An authorized embedding caller can stage releases while a provisioned target is offline, then explicitly deliver with the existing fresh signed handoff and authenticated transport upon reconnection. Ambiguous attempts require reconciliation rather than blind retry.

## Getting started

[How to hypercompile on boot](HYPERCOMPILE_BOOT_HOWTO.md) covers building, a local two-terminal mesh, offline startup, cache reuse, Linux systemd startup, Windows/macOS native commands, optional guest preparation, troubleshooting, and the offline bridge. [Engineering reference](HYPERCOMPILE_BOOT.md) records limits and trust boundaries.

## Qualification

For the merged-feature PR head `cfb759942132`, [quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237917) passed Rustfmt, Clippy, lockfile integrity, RustSec, Docker and Ubuntu unit-test jobs at verification. The Ubuntu unit-test log contains all six boot-context tests, all four bridge tests and the offline error classification test. [Cargo package validation](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237860) and [paired numerical conformance](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52170237841) passed. Remaining feature and release-preparation merge workflows were incomplete at verification; see [release-preparation merge quality CI](https://github.com/rakshas-oss/YuKKi-OS/actions/runs/52171837808) and [live workflow runs](https://github.com/rakshas-oss/YuKKi-OS/actions). These results are not exact-tag CI, real multi-host boot/rejoin, physical accelerator compilation, or production live-handoff qualification.

No existing protocol identity, dependency resolution, crawler hot path, Chaos Engine semantics, native worker security boundary or independent Unity (0.2.0)/browser/guest package version is changed. The boot subsystem is native-only and opt-in. The compatible Overhauled handoff receiver remains separate; no new mandatory interop dependency is introduced.

## Distribution and qualification

- Root Cargo version, lockfile package entry and OCI label were verified at 6.33.0 on the release-preparation merge. Use the immutable tag for exact source.
- The release-preparation merge CI was still pending at release alignment; no complete CI or production-readiness claim is made. Existing CI gates remain unchanged.
- Verify attached assets and checksums on the release page. Crates.io, GHCR and Unity publication are independent.
