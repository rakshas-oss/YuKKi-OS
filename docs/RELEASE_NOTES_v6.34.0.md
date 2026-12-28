# YuKKi-OS v6.34.0 — Security Hypercompiler Fabric (initial host-WASM phase)

**Published source release:** [v6.34.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.34.0), 2026-12-28 UTC; merge [`a0483f61f71d`](https://github.com/rakshas-oss/YuKKi-OS/commit/a0483f61f71d86e5b5da58c771e4b99cce834769). Publication, full CI and production qualification are separate.
Previous published source baseline: [v6.33.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.33.0).

## Changes

- Native opt-in `security_hypercompile::PatchSlot` embedding API: exact
  signed manifest verification/authorization boundary, stable target and
  component binding, expiry, base digest and strictly increasing generation.
- Reuses the boot host compiler and existing WASM ingest ABI. A bounded
  candidate is compiled and smoke-tested without real XPU or stream access.
  A successful candidate becomes the active compiled module for subsequent
  admitted calls; failed preparation leaves the previous revision intact.
- Explicitly signed and authorized higher-generation replacements support
  policy-controlled rollback; no automatic installation of old vulnerable bytes.
- Root Cargo package, root lockfile package entry and OCI metadata advance
  to 6.34.0; the existing locked ring 0.17.14 becomes a direct native dependency; resolved package versions and independent package versions unchanged.

[Operator and developer how-to](SECURITY_HYPERCOMPILER.md).

## Qualification boundaries

The built-in pinned Ed25519 verifier requires an independently provisioned
public key and approved signed-manifest digest. Alternative verification
providers must enforce equivalent policy. Local activation is in-process and single-owner; durable state,
automatic advisory ingestion, native dependency rebuilds, remote rollout
automation and device-side compilation are not implemented in this phase.
Existing offline bridge and independently authenticated handoff remain
available for compatible artifacts. Existing startup defaults, crawler roles,
Chaos semantics and protocol identities remain unchanged.

Before tagging, require passing exact-head CI including rustfmt, Clippy,
locked Cargo tests, lockfile/package checks and security audit. Do not infer
physical multi-host/device qualification, crates.io or OCI publication from
a GitHub source tag.
