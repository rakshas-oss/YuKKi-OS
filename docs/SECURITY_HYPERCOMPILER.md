# Security Hypercompiler Fabric (SHF): host-WASM patch lifecycle

**Published source release:** [v6.34.0](https://github.com/rakshas-oss/YuKKi-OS/releases/tag/v6.34.0). Explicit native embedding API, not a new
daemon, apt/Cargo updater, operating-system patcher, or automatic boot action.

The boot Hypercompiler already builds advisory VCF recipes and compiles an
independently digest-pinned accelerator-facing host guest. SHF reuses that
compiler and the existing WASM ingest ABI, adding signed replacement metadata,
an isolated smoke probe, and a serially owned active compiled module. A
successful update changes actual subsequent guest execution in that slot.

## Trust and preparation

- Provision a stable target identity, component ID, current approved artifact,
  SHA-256 digest, and monotonic generation through trusted deployment state.
- Obtain reviewed replacement WASM and an advisory identifier from a trusted
  source. Do not treat advisory text, observations, a peer's PSK, or a cache as
  executable authorization.
- Create a `PatchManifest` (schema 1). Its exact JSON encodes target, component,
  advisory, generation, base and replacement SHA-256 (32-byte JSON arrays),
  issue and expiration times (Unix seconds). Maximum manifest size: 4 KiB.
  Sign the exact bytes preceded by `PATCH_SIGNATURE_DOMAIN`, including its
  trailing NUL, using a separately pinned Ed25519 publisher key.
- Use `PinnedPatchAuthority::new(public_key, approved_signed_sha256)` with
  the independently provisioned Ed25519 public key and SHA-256 of the exact
  domain-prefixed reviewed manifest. Both signature and local approval must
  match. Alternatively implement `PatchAuthority` with a vetted keystore and
  equivalent policy. Never accept a verification key or approval from the patch.
- Supply a separately selected local smoke fixture and expected result.
  Compile a local binary WASM guest (maximum 1 MiB) for the host CPU; there
  is no native device kernel compilation or deserialization of cached code.
  Run the preparation on an operator-bounded background worker, not on
  a crawler, network reactor or scheduler critical path.

## Apply to an explicitly managed slot

The application owns the slot and must still enforce workload authorization.
The following is an embedding example; the trusted inputs, signature,
authority and handler are provisioned by the application.

```rust,ignore
use yukkios::security_hypercompile::{
    PatchRequest, PatchProbe, PatchRevision, PatchSlot,
};

// Values come from trusted local deployment state, not the candidate.
let mut slot = PatchSlot::open(
    "node-a",
    "xpu-worker",
    approved_baseline_bytes,
    PatchRevision {
        generation: approved_generation,
        sha256: approved_baseline_digest,
    },
)?;
// Off the network loop: check policy, compile, probe, switch.
let revision = slot.apply(PatchRequest {
    manifest_json: signed_manifest_bytes,
    signature: &publisher_signature,
    artifact: replacement_bytes,
    authority: &pinned_publisher_and_policy,
    now: trusted_unix_seconds,
    probe: PatchProbe {
        tensor: &trusted_regression_fixture,
        expected_status: 0,
    },
})?;
// Persist the approved artifact and revision externally before relying on
// it across process restarts; reconcile interrupted deployments.
assert_eq!(slot.revision(), revision);
// Subsequent separately admitted requests use the compiled new revision.
let result = slot.run(channel_id, tensor_bytes, authorized_xpu_handler)?;
```

The manifest must name the exact active digest and a strictly greater
generation; a stale or replayed manifest, wrong target, expired approval,
changed bytes, ABI error, trap, or unexpected smoke status fails closed.
The activation state changes only after compile and probe success. Probe
execution uses the existing fuel/linear-memory and epoch settings without
a live accelerator or stream handle. A single smoke fixture is not proof
that a vulnerability was removed. The compiler's CPU and memory usage are
not hard-bounded by the input cap; external supervision remains required.

The active and candidate modules have separate engines. The slot is serially
owned and its mutable invocation API keeps its engine-private epoch watchdog
from interrupting unrelated workloads. No stream consumption is provided by
the slot. It does not drain or replace other, independently managed workers.

## Recovery, offline boot and remote nodes

A failed candidate never replaces the previous active module. An intentional
rollback is a **new signed higher-generation replacement** pointing to the
current digest and explicitly authorized older bytes. Do not automatically
restore a vulnerable revision. A restart must load an independently approved
artifact and generation from protected durable deployment state; the SHF slot
itself is in-process, not a crash-consistent installer or persistent replay
ledger. With no connectivity the local trusted baseline and patch bundle can
still be compiled and tested. An expired approval is not accepted offline.

For remote Overhauled-compatible artifacts, use the existing
[offline bridge](HYPERCOMPILE_BOOT.md#bridge-updates-to-offline-nodes) and
[authenticated WASM handoff](WASM_AUTHENTICATED_HANDOFF.md) separately:
queue an exact operator-approved compatible artifact set and deliver it with
fresh signed publisher/deployment authorization once the intended peer is
mutually authenticated. The SHF manifest is NOT a handoff envelope; an XPU
ingest guest is not automatically a compatible Overhauled worker artifact.
A lost remote receipt remains ambiguous and requires reconciliation. No new
wire message, automatic remote dispatch, or incidental discovery trust.

Stovecoil remains an independent evidence source; it is not permitted to
authorize compilation or deployment. Separate post-release [review-first patch
production](PATCH_PRODUCTION.md) generates bounded source/dependency changes and
can submit validated drafts; it neither signs nor invokes this activation API.
Arbitrary advisory-to-remedy synthesis, durable transactional startup recovery,
physical accelerator builds and production canaries remain follow-on work.

## Verify

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib security_hypercompile
cargo test --locked --lib hypercompile_boot
cargo test --locked --lib wasm_ingest
cargo test --locked --lib offline_bridge
```

Focused tests exercise real pinned Ed25519 verification and deployment approval,
execution before/after successful activation, rejection
of invalid authorization/expiry/wrong target/digest, unsuccessful compilation
and smoke probe, replay and explicitly authorized higher-generation rollback,
bad baseline and size bounds. Check PR/merge CI before release; these tests
do not qualify physical devices, multi-host rollout, actual advisory fixes,
or a production key-provisioning system.

## Deliver a reviewed guest to Overhauled

Use the native `wasm_handoff::security_patch::ReceiverBaseline` with
`HandoffSender::deploy_security_patch(baseline, request, auth, transport, context)`.
This opt-in embedding call runs on a background worker. It has no boot hook.
A Smokepack proposal uses the schema above. Sign the exact reviewed bytes
with the specified domain and authorize their digest independently. Supply
the replacement bytes and a locally chosen smoke fixture in PatchRequest.
The adapter samples the system clock itself.

Bind a unique receiver audience to the target on both ends. Provision the
[mutual TLS transport](WASM_MTLS_TRANSPORT.md), signers and receipt verifier
from trusted configuration. Reject shared audiences for this workflow.
Use a fresh deployment ID and a deadline shorter than the message lifetime
(for example 60 seconds with a 300-second lifetime). The entire message
lifetime must fit inside the remaining manifest validity window.

The caller serializes work per target, verifies current state and supplies
the approved baseline. A temporary SHF slot checks the signed replacement,
compiles it and runs the probe. Only the original verified guest bytes enter
the standard handoff, with component as module ID and generation as version.
Overhauled applies its own admission rules. The SHF manifest stays local.
Persist the verified receipt, check remote state and service health before
advancing the deployment floor. Reconcile timeouts before retrying.
The adapter provides no fleet discovery, durable queue or kernel installer.
