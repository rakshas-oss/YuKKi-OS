//! Explicit, operator-authorized host-WASM security patch lifecycle.
//!
//! The caller owns one slot and its trusted publisher verifier, clock, node
//! identity and initial deployment floor. No network access, native source
//! builds, OS changes, automatic peer activation or crawler hooks occur here.

use crate::hypercompile_boot::{compile_xpu_bytes, BootError, BOOT_MAX_WASM_BYTES};
use crate::ingress::{from_slice, IngressLimits};
use crate::wasm_ingest::{run_compiled_guest, IngestError, XpuHandler};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Instant};
use thiserror::Error;
use wasmtime::Module;

pub const PATCH_MAX_MANIFEST_BYTES: usize = 4096;
pub const PATCH_MAX_PROBE_BYTES: usize = 4096;
pub const PATCH_MAX_ARTIFACT_BYTES: usize = BOOT_MAX_WASM_BYTES;
pub const PATCH_SIGNATURE_DOMAIN: &[u8] = b"yukki-security-patch/1\0";
pub const PATCH_SCHEMA: u32 = 1;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("patch exceeds a configured bound or has invalid metadata")]
    Invalid,
    #[error("patch publisher or deployment approval was rejected")]
    Unauthorized,
    #[error("patch target, base digest or generation does not match")]
    Stale,
    #[error("patch is not currently valid")]
    Expired,
    #[error("artifact digest does not match its approved manifest")]
    Digest,
    #[error("patch smoke probe failed")]
    Probe,
    #[error(transparent)]
    Compile(#[from] BootError),
    #[error(transparent)]
    Execute(#[from] IngestError),
}

/// The signature covers the exact JSON bytes, prefixed by
/// PATCH_SIGNATURE_DOMAIN. No JSON reserialization is used for verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchManifest {
    pub schema: u32,
    pub target: String,
    pub component: String,
    pub advisory: String,
    pub generation: u64,
    pub base_sha256: [u8; 32],
    pub replacement_sha256: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}

/// Trusted embedding policy, never supplied by a guest or remote peer.
/// Implementations must verify Ed25519 under an independently pinned
/// publisher key and authorize this exact signed deployment for this slot.
/// No permissive or default verifier is provided.
pub trait PatchAuthority {
    fn verify_and_authorize(&self, signed_bytes: &[u8], signature: &[u8; 64]) -> bool;
}

/// Concrete single-deployment authority. The public key and digest of the
/// domain-prefixed, reviewed manifest must be provisioned independently of
/// the patch bundle (for example by an operator-controlled deployment job).
/// A valid publisher signature alone is not deployment permission.
pub struct PinnedPatchAuthority {
    public_key: [u8; 32],
    approved_signed_sha256: [u8; 32],
}

impl PinnedPatchAuthority {
    pub fn new(public_key: [u8; 32], approved_signed_sha256: [u8; 32]) -> Self {
        Self {
            public_key,
            approved_signed_sha256,
        }
    }
}

impl PatchAuthority for PinnedPatchAuthority {
    fn verify_and_authorize(&self, signed_bytes: &[u8], signature: &[u8; 64]) -> bool {
        signed_bytes.starts_with(PATCH_SIGNATURE_DOMAIN)
            && patch_digest(signed_bytes) == self.approved_signed_sha256
            && UnparsedPublicKey::new(&ED25519, self.public_key)
                .verify(signed_bytes, signature)
                .is_ok()
    }
}

/// A trusted local probe fixture, independent of patch-provided metadata.
/// The guest gets no real accelerator or stream access during this probe.
pub struct PatchProbe<'a> {
    pub tensor: &'a [u8],
    pub expected_status: i32,
}

pub struct PatchRequest<'a> {
    pub manifest_json: &'a [u8],
    pub signature: &'a [u8; 64],
    pub artifact: &'a [u8],
    pub authority: &'a dyn PatchAuthority,
    /// Trusted current Unix time in seconds; not a remote timestamp.
    pub now: u64,
    pub probe: PatchProbe<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchRevision {
    pub generation: u64,
    pub sha256: [u8; 32],
}

/// A single, serially owned slot with one active compiled module.
/// Its engine is private: concurrent epoch watchdogs cannot affect other
/// slots. Dropping the slot releases compiled code. No executable cache is
/// deserialized. Durable generation fencing is the operator's responsibility.
pub struct PatchSlot {
    target: String,
    component: String,
    revision: PatchRevision,
    module: Module,
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

pub fn patch_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

impl PatchSlot {
    /// Open an explicitly provisioned baseline. Both the digest and the
    /// generation must be obtained from trusted deployment state, not from
    /// an unverified persisted recipe or guest.
    pub fn open(
        target: &str,
        component: &str,
        baseline: &[u8],
        approved_revision: PatchRevision,
    ) -> Result<Self, PatchError> {
        if !valid_identifier(target)
            || !valid_identifier(component)
            || baseline.len() > PATCH_MAX_ARTIFACT_BYTES
        {
            return Err(PatchError::Invalid);
        }
        if patch_digest(baseline) != approved_revision.sha256 {
            return Err(PatchError::Digest);
        }
        let module = compile_xpu_bytes(baseline)?;
        Ok(Self {
            target: target.into(),
            component: component.into(),
            revision: approved_revision,
            module,
        })
    }

    pub fn revision(&self) -> PatchRevision {
        self.revision
    }

    /// Verify, compile, and smoke-test before publishing the candidate.
    /// Failure leaves the active revision and its compiled code untouched.
    /// The caller must serialize use and run this off async/hot-path threads.
    pub fn apply(&mut self, request: PatchRequest<'_>) -> Result<PatchRevision, PatchError> {
        let started = Instant::now();
        if request.manifest_json.len() > PATCH_MAX_MANIFEST_BYTES
            || request.artifact.len() > PATCH_MAX_ARTIFACT_BYTES
            || request.probe.tensor.is_empty()
            || request.probe.tensor.len() > PATCH_MAX_PROBE_BYTES
        {
            return Err(PatchError::Invalid);
        }

        let manifest: PatchManifest = from_slice(
            request.manifest_json,
            IngressLimits::CONTROL.with_max_bytes(PATCH_MAX_MANIFEST_BYTES),
        )
        .map_err(|_| PatchError::Invalid)?;
        if manifest.schema != PATCH_SCHEMA
            || !valid_identifier(&manifest.target)
            || !valid_identifier(&manifest.component)
            || !valid_identifier(&manifest.advisory)
        {
            return Err(PatchError::Invalid);
        }
        let mut signed =
            Vec::with_capacity(PATCH_SIGNATURE_DOMAIN.len() + request.manifest_json.len());
        signed.extend_from_slice(PATCH_SIGNATURE_DOMAIN);
        signed.extend_from_slice(request.manifest_json);
        if !request
            .authority
            .verify_and_authorize(&signed, request.signature)
        {
            return Err(PatchError::Unauthorized);
        }
        if manifest.issued_at >= manifest.expires_at
            || request.now < manifest.issued_at
            || request.now >= manifest.expires_at
        {
            return Err(PatchError::Expired);
        }
        if manifest.target != self.target
            || manifest.component != self.component
            || manifest.generation <= self.revision.generation
            || manifest.base_sha256 != self.revision.sha256
            || manifest.replacement_sha256 == self.revision.sha256
        {
            return Err(PatchError::Stale);
        }
        if patch_digest(request.artifact) != manifest.replacement_sha256 {
            return Err(PatchError::Digest);
        }

        let candidate = compile_xpu_bytes(request.artifact)?;
        // The probe cannot invoke the live accelerator or read/ack streams.
        let offline_handler: XpuHandler = Arc::new(|_, _| -1);
        match run_compiled_guest(&candidate, 0, request.probe.tensor, offline_handler, None) {
            Ok(status) if status == request.probe.expected_status => {}
            _ => return Err(PatchError::Probe),
        }

        // Expiry also applies to activation, not just initial admission.
        let activation_time = request
            .now
            .checked_add(started.elapsed().as_secs())
            .ok_or(PatchError::Expired)?;
        if activation_time >= manifest.expires_at {
            return Err(PatchError::Expired);
        }
        let revision = PatchRevision {
            generation: manifest.generation,
            sha256: manifest.replacement_sha256,
        };
        self.module = candidate;
        self.revision = revision;
        Ok(revision)
    }

    /// Subsequent admitted calls execute the active compiled revision. A
    /// separate caller still authorizes this invocation and its XPU handler.
    /// An explicit higher-generation signed replacement can restore old bytes
    /// if policy permits; there is no automatic vulnerable-version rollback.
    pub fn run(
        &mut self,
        channel_id: u64,
        tensor: &[u8],
        handler: XpuHandler,
    ) -> Result<i32, PatchError> {
        Ok(run_compiled_guest(
            &self.module,
            channel_id,
            tensor,
            handler,
            None,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test double only. Production must verify a real pinned Ed25519 key
    // plus deployment policy; this is not a cryptographic test.
    struct TestAuthority;

    impl PatchAuthority for TestAuthority {
        fn verify_and_authorize(&self, signed_bytes: &[u8], signature: &[u8; 64]) -> bool {
            signed_bytes.starts_with(PATCH_SIGNATURE_DOMAIN) && *signature == [7; 64]
        }
    }

    fn guest(status: i32) -> Vec<u8> {
        wat::parse_str(format!(
            "(module (memory (export \"memory\") 1)
             (func (export \"execute_inference_pipeline\")
              (param i32 i32 i32) (result i32) i32.const {status}))"
        ))
        .unwrap()
    }

    fn slot(baseline: &[u8]) -> PatchSlot {
        PatchSlot::open(
            "node-a",
            "xpu-worker",
            baseline,
            PatchRevision {
                generation: 1,
                sha256: patch_digest(baseline),
            },
        )
        .unwrap()
    }

    fn manifest(base: &[u8], candidate: &[u8]) -> PatchManifest {
        PatchManifest {
            schema: PATCH_SCHEMA,
            target: "node-a".into(),
            component: "xpu-worker".into(),
            advisory: "CVE-test".into(),
            generation: 2,
            base_sha256: patch_digest(base),
            replacement_sha256: patch_digest(candidate),
            issued_at: 10,
            expires_at: 20_000,
        }
    }

    fn apply(
        slot: &mut PatchSlot,
        manifest: &PatchManifest,
        artifact: &[u8],
        signature: &[u8; 64],
        now: u64,
        expected_status: i32,
    ) -> Result<PatchRevision, PatchError> {
        slot.apply(PatchRequest {
            manifest_json: &serde_json::to_vec(manifest).unwrap(),
            signature,
            artifact,
            authority: &TestAuthority,
            now,
            probe: PatchProbe {
                tensor: &[0; 16],
                expected_status,
            },
        })
    }

    fn run(slot: &mut PatchSlot) -> i32 {
        slot.run(0, &[0; 16], Arc::new(|_, _| -1)).unwrap()
    }

    #[test]
    fn pinned_authority_requires_real_signature_and_exact_deployment_approval() {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let public_key: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let old = guest(1);
        let new = guest(2);
        let mut slot = slot(&old);
        let manifest_json = serde_json::to_vec(&manifest(&old, &new)).unwrap();
        let mut signed = PATCH_SIGNATURE_DOMAIN.to_vec();
        signed.extend_from_slice(&manifest_json);
        let signature: [u8; 64] = key.sign(&signed).as_ref().try_into().unwrap();
        let authority = PinnedPatchAuthority::new(public_key, patch_digest(&signed));
        assert!(authority.verify_and_authorize(&signed, &signature));
        assert!(!authority.verify_and_authorize(&signed, &[0; 64]));
        let wrong_approval = PinnedPatchAuthority::new(public_key, [0; 32]);
        assert!(!wrong_approval.verify_and_authorize(&signed, &signature));
        let wrong_publisher = PinnedPatchAuthority::new([0; 32], patch_digest(&signed));
        assert!(!wrong_publisher.verify_and_authorize(&signed, &signature));
        slot.apply(PatchRequest {
            manifest_json: &manifest_json,
            signature: &signature,
            artifact: &new,
            authority: &authority,
            now: 15,
            probe: PatchProbe {
                tensor: &[0; 16],
                expected_status: 2,
            },
        })
        .unwrap();
        assert_eq!(run(&mut slot), 2);
    }

    #[test]
    fn verified_patch_changes_actual_execution_and_fences_replay() {
        let old = guest(1);
        let new = guest(2);
        let mut slot = slot(&old);
        assert_eq!(run(&mut slot), 1);
        let patch = manifest(&old, &new);
        let revision = apply(&mut slot, &patch, &new, &[7; 64], 15, 2).unwrap();
        assert_eq!(revision.generation, 2);
        assert_eq!(revision.sha256, patch_digest(&new));
        assert_eq!(run(&mut slot), 2);
        assert!(matches!(
            apply(&mut slot, &patch, &new, &[7; 64], 15, 2),
            Err(PatchError::Stale)
        ));
    }

    #[test]
    fn unauthorized_expired_wrong_target_and_tampered_artifact_are_rejected() {
        let old = guest(1);
        let new = guest(2);
        let mut slot = slot(&old);
        let mut patch = manifest(&old, &new);
        assert!(matches!(
            apply(&mut slot, &patch, &new, &[0; 64], 15, 2),
            Err(PatchError::Unauthorized)
        ));
        assert!(matches!(
            apply(&mut slot, &patch, &new, &[7; 64], 20_000, 2),
            Err(PatchError::Expired)
        ));
        assert!(matches!(
            apply(&mut slot, &patch, &old, &[7; 64], 15, 2),
            Err(PatchError::Digest)
        ));
        patch.target = "node-b".into();
        assert!(matches!(
            apply(&mut slot, &patch, &new, &[7; 64], 15, 2),
            Err(PatchError::Stale)
        ));
        assert_eq!(slot.revision().generation, 1);
        assert_eq!(run(&mut slot), 1);
    }

    #[test]
    fn failed_compile_or_probe_keeps_previous_active_revision() {
        let old = guest(1);
        let new = guest(2);
        let mut slot = slot(&old);
        let invalid = b"invalid wasm";
        assert!(matches!(
            apply(
                &mut slot,
                &manifest(&old, invalid),
                invalid,
                &[7; 64],
                15,
                0
            ),
            Err(PatchError::Compile(_))
        ));
        assert!(matches!(
            apply(&mut slot, &manifest(&old, &new), &new, &[7; 64], 15, 0),
            Err(PatchError::Probe)
        ));
        assert_eq!(slot.revision().generation, 1);
        assert_eq!(run(&mut slot), 1);
    }

    #[test]
    fn rollback_requires_a_new_authorized_generation() {
        let old = guest(1);
        let new = guest(2);
        let mut slot = slot(&old);
        apply(&mut slot, &manifest(&old, &new), &new, &[7; 64], 15, 2).unwrap();
        let mut rollback = manifest(&new, &old);
        assert!(matches!(
            apply(&mut slot, &rollback, &old, &[7; 64], 15, 1),
            Err(PatchError::Stale)
        ));
        rollback.generation = 3;
        apply(&mut slot, &rollback, &old, &[7; 64], 15, 1).unwrap();
        assert_eq!(slot.revision().generation, 3);
        assert_eq!(run(&mut slot), 1);
    }

    #[test]
    fn bounds_and_bad_baseline_fail_closed() {
        let old = guest(1);
        assert!(matches!(
            PatchSlot::open(
                "node-a",
                "xpu-worker",
                &old,
                PatchRevision {
                    generation: 1,
                    sha256: [0; 32]
                },
            ),
            Err(PatchError::Digest)
        ));
        let mut slot = slot(&old);
        let oversized = vec![0; PATCH_MAX_MANIFEST_BYTES + 1];
        assert!(matches!(
            slot.apply(PatchRequest {
                manifest_json: &oversized,
                signature: &[7; 64],
                artifact: &old,
                authority: &TestAuthority,
                now: 15,
                probe: PatchProbe {
                    tensor: &[0; 16],
                    expected_status: 0
                },
            }),
            Err(PatchError::Invalid)
        ));
        assert_eq!(slot.revision().generation, 1);
    }
}
