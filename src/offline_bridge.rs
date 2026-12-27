//! Durable, operator-owned store-and-forward intents for offline update targets.
//! No expired signed envelope, credential, payload or executable is persisted.
//! The caller supplies live authorization, pinned receiver identity, artifacts
//! and the existing authenticated handoff transport when a peer reconnects.

use crate::hypercompile_boot::{read_bounded, write_bounded_json, BootError};
use crate::ingress::{from_slice, IngressLimits};
use crate::wasm_handoff::{
    DeadlineAwareHandoffTransport, HandoffCallContext, HandoffDeploymentAuth, HandoffError,
    HandoffReceipt, HandoffSender, WasmArtifact,
};
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf};
use thiserror::Error;
use uuid::Uuid;

pub const BRIDGE_MAX_RECORDS: usize = 32;
pub const BRIDGE_MAX_BYTES: usize = 64 * 1024;
const BRIDGE_SCHEMA: u32 = 1;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error(transparent)]
    Storage(#[from] BootError),
    #[error(transparent)]
    Handoff(#[from] HandoffError),
    #[error("invalid or incompatible offline bridge journal")]
    InvalidJournal,
    #[error("offline bridge journal is full")]
    Full,
    #[error("unknown bridge intent")]
    Unknown,
    #[error("bridge target, recipe or delivery state does not match")]
    Mismatch,
    #[error("activation receipt artifact digest differs; outcome requires review")]
    ReceiptMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeRecipe {
    pub receiver_audience: String,
    pub deployment_id: String,
    pub release_id: String,
    pub manifest_digest: String,
    pub artifact_set_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeState {
    Pending,
    Attempted,
    Delivered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeRecord {
    pub id: Uuid,
    /// Stable provisioned receiver identity, NOT a transient mesh peer UUID.
    pub target: String,
    pub recipe: BridgeRecipe,
    pub state: BridgeState,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema: u32,
    records: Vec<BridgeRecord>,
}

/// Supply this only once a trusted, caller-configured, mutually authenticated
/// receiver and a fresh authorized deployment have been established. Strings
/// alone do not authenticate peers. The transport and receipt verifier must
/// independently pin the intended peer's certificate and signing identity.
pub struct BridgeDelivery<'a> {
    pub authenticated_target: &'a str,
    pub sender: &'a HandoffSender,
    pub artifacts: &'a [WasmArtifact],
    pub auth: HandoffDeploymentAuth<'a>,
    pub transport: &'a mut dyn DeadlineAwareHandoffTransport,
    pub issued_at: u64,
    pub context: &'a HandoffCallContext,
}

/// Single-writer local journal. Protect the parent directory and serialize
/// access to this file. A staged record is not deployment authorization.
pub struct OfflineBridge {
    path: PathBuf,
    journal: Journal,
}

fn valid_identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn valid_digest(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn valid_record(record: &BridgeRecord) -> bool {
    !record.id.is_nil()
        && valid_identifier(&record.target, 128)
        && valid_identifier(&record.recipe.receiver_audience, 256)
        && valid_identifier(&record.recipe.deployment_id, 128)
        && valid_identifier(&record.recipe.release_id, 128)
        && valid_digest(&record.recipe.manifest_digest)
        && valid_digest(&record.recipe.artifact_set_digest)
}

impl OfflineBridge {
    pub fn open(path: PathBuf) -> Result<Self, BridgeError> {
        let journal = match read_bounded(&path, BRIDGE_MAX_BYTES) {
            Ok(bytes) => from_slice::<Journal>(
                &bytes,
                IngressLimits::CONTROL.with_max_bytes(BRIDGE_MAX_BYTES),
            )
            .map_err(|_| BridgeError::InvalidJournal)?,
            Err(BootError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Journal {
                schema: BRIDGE_SCHEMA,
                records: Vec::new(),
            },
            Err(error) => return Err(error.into()),
        };
        if journal.schema != BRIDGE_SCHEMA
            || journal.records.len() > BRIDGE_MAX_RECORDS
            || journal.records.iter().enumerate().any(|(index, record)| {
                !valid_record(record)
                    || journal.records[..index]
                        .iter()
                        .any(|previous| previous.id == record.id)
            })
        {
            return Err(BridgeError::InvalidJournal);
        }
        Ok(Self { path, journal })
    }

    pub fn records(&self) -> &[BridgeRecord] {
        &self.journal.records
    }

    fn commit(&mut self, next: Journal) -> Result<(), BridgeError> {
        write_bounded_json(&self.path, &next, BRIDGE_MAX_BYTES)?;
        self.journal = next;
        Ok(())
    }

    /// Stage the exact artifact recipe without retaining bytes or signing keys.
    /// Identical pending entries are idempotent; no network access takes place.
    pub fn stage(
        &mut self,
        target: &str,
        sender: &HandoffSender,
        artifacts: &[WasmArtifact],
    ) -> Result<Uuid, BridgeError> {
        let record = BridgeRecord {
            id: Uuid::new_v4(),
            target: target.into(),
            recipe: sender.bridge_recipe(artifacts)?,
            state: BridgeState::Pending,
        };
        if !valid_record(&record) {
            return Err(BridgeError::InvalidJournal);
        }
        if let Some(existing) = self
            .journal
            .records
            .iter()
            .find(|item| item.target == record.target && item.recipe == record.recipe)
        {
            return if existing.state == BridgeState::Pending {
                Ok(existing.id)
            } else {
                Err(BridgeError::Mismatch)
            };
        }
        if self.journal.records.len() >= BRIDGE_MAX_RECORDS {
            return Err(BridgeError::Full);
        }
        let id = record.id;
        let mut next = self.journal.clone();
        next.records.push(record);
        self.commit(next)?;
        Ok(id)
    }

    /// Attempt delivery only when the caller explicitly supplies fresh trust,
    /// authorization and the exact staged artifacts. Persist Attempted before
    /// I/O. Any error or crash leaves the outcome unknown, never auto-retried.
    pub fn deliver_on_reconnect(
        &mut self,
        id: Uuid,
        delivery: BridgeDelivery<'_>,
    ) -> Result<HandoffReceipt, BridgeError> {
        let index = self
            .journal
            .records
            .iter()
            .position(|record| record.id == id)
            .ok_or(BridgeError::Unknown)?;
        let record = &self.journal.records[index];
        if record.state != BridgeState::Pending
            || record.target != delivery.authenticated_target
            || record.recipe != delivery.sender.bridge_recipe(delivery.artifacts)?
        {
            return Err(BridgeError::Mismatch);
        }
        let expected_digest = record.recipe.artifact_set_digest.clone();
        let mut next = self.journal.clone();
        next.records[index].state = BridgeState::Attempted;
        self.commit(next)?;
        let receipt = delivery.sender.deploy_with_context(
            delivery.artifacts,
            delivery.auth,
            delivery.transport,
            delivery.issued_at,
            delivery.context,
        )?;
        if receipt.artifact_set_digest != expected_digest {
            return Err(BridgeError::ReceiptMismatch);
        }
        let mut next = self.journal.clone();
        next.records[index].state = BridgeState::Delivered;
        self.commit(next)?;
        Ok(receipt)
    }

    /// Explicit retirement after independent operator review. Does not imply
    /// rollback, remote cancellation or proof of a previously ambiguous result.
    pub fn retire_after_review(&mut self, id: Uuid) -> Result<(), BridgeError> {
        let mut next = self.journal.clone();
        let index = next
            .records
            .iter()
            .position(|record| record.id == id)
            .ok_or(BridgeError::Unknown)?;
        next.records.remove(index);
        self.commit(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm_handoff::{
        HandoffCancellation, HandoffIdentity, HandoffReceiptVerifier, HandoffSigner, PrepareDecision,
        PrepareOptions,
    };
    use std::time::Duration;

    fn sender() -> HandoffSender {
        HandoffSender::new(
            HandoffIdentity {
                issuer: "fixture-issuer".into(),
                subject: "fixture-subject".into(),
                key_id: "fixture-key".into(),
            },
            PrepareOptions::default(),
            4096,
        )
        .unwrap()
    }

    struct TestFile(PathBuf);

    impl TestFile {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("yukki-bridge-{}", Uuid::new_v4())))
        }
    }

    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn artifact() -> Vec<WasmArtifact> {
        vec![WasmArtifact {
            module_id: "fixture".into(),
            version: "1".into(),
            bytes: wat::parse_str("(module)").unwrap(),
        }]
    }

    #[test]
    fn stage_is_durable_idempotent_and_target_bound() {
        let file = TestFile::new();
        let sender = sender();
        let artifacts = artifact();
        let mut queue = OfflineBridge::open(file.0.clone()).unwrap();
        let id = queue.stage("receiver-one", &sender, &artifacts).unwrap();
        assert_eq!(
            queue.stage("receiver-one", &sender, &artifacts).unwrap(),
            id
        );
        drop(queue);
        let mut recovered = OfflineBridge::open(file.0.clone()).unwrap();
        assert_eq!(recovered.records()[0].id, id);
        assert_eq!(recovered.records()[0].state, BridgeState::Pending);
        let second = recovered
            .stage("receiver-two", &sender, &artifacts)
            .unwrap();
        assert_ne!(id, second);
        recovered.retire_after_review(id).unwrap();
        assert_eq!(recovered.records().len(), 1);
    }

    #[test]
    fn capacity_and_corruption_fail_closed() {
        let file = TestFile::new();
        let sender = sender();
        let artifacts = artifact();
        let mut queue = OfflineBridge::open(file.0.clone()).unwrap();
        for index in 0..BRIDGE_MAX_RECORDS {
            queue
                .stage(&format!("receiver-{index}"), &sender, &artifacts)
                .unwrap();
        }
        assert!(matches!(
            queue.stage("too-many", &sender, &artifacts),
            Err(BridgeError::Full)
        ));
        std::fs::write(&file.0, b"not a journal").unwrap();
        assert!(matches!(
            OfflineBridge::open(file.0.clone()),
            Err(BridgeError::InvalidJournal)
        ));
    }

    struct FixtureSigner;

    impl HandoffSigner for FixtureSigner {
        fn key_id(&self) -> &str {
            "fixture-key"
        }

        fn issuer(&self) -> &str {
            "fixture-issuer"
        }

        fn subject(&self) -> &str {
            "fixture-subject"
        }

        fn sign_ed25519(&self, _message: &[u8]) -> Result<[u8; 64], String> {
            Ok([0; 64])
        }
    }

    impl HandoffReceiptVerifier for FixtureSigner {
        fn verify_ed25519(
            &self,
            _issuer: &str,
            _subject: &str,
            _key_id: &str,
            _audience: &str,
            _message: &[u8],
            _signature: &str,
        ) -> bool {
            false
        }
    }

    #[derive(Default)]
    struct UnavailableTransport {
        calls: usize,
    }

    impl DeadlineAwareHandoffTransport for UnavailableTransport {
        fn prepare_until(
            &mut self,
            _request: &[u8],
            _context: &HandoffCallContext,
        ) -> Result<PrepareDecision, String> {
            self.calls += 1;
            Err("fixture disconnected".into())
        }

        fn append_chunk_until(
            &mut self,
            _chunk: &[u8],
            _context: &HandoffCallContext,
        ) -> Result<(), String> {
            panic!("failed prepare must not send chunks");
        }

        fn activate_until(
            &mut self,
            _activation: &[u8],
            _context: &HandoffCallContext,
        ) -> Result<HandoffReceipt, String> {
            panic!("failed prepare must not activate");
        }
    }

    #[test]
    fn target_mismatch_never_contacts_transport_and_error_fences_retry() {
        let file = TestFile::new();
        let sender = sender();
        let artifacts = artifact();
        let signer = FixtureSigner;
        let context =
            HandoffCallContext::new(Duration::from_secs(10), HandoffCancellation::default())
                .unwrap();
        let mut queue = OfflineBridge::open(file.0.clone()).unwrap();
        let id = queue.stage("receiver-one", &sender, &artifacts).unwrap();
        let mut transport = UnavailableTransport::default();
        for target in ["wrong-receiver", "receiver-one"] {
            let result = queue.deliver_on_reconnect(
                id,
                BridgeDelivery {
                    authenticated_target: target,
                    sender: &sender,
                    artifacts: &artifacts,
                    auth: HandoffDeploymentAuth {
                        deployment_signer: &signer,
                        publisher_signer: &signer,
                        receipt_verifier: &signer,
                    },
                    transport: &mut transport,
                    issued_at: 1_800_000_000,
                    context: &context,
                },
            );
            assert!(result.is_err());
            if target == "wrong-receiver" {
                assert_eq!(transport.calls, 0);
                assert_eq!(queue.records()[0].state, BridgeState::Pending);
            }
        }
        assert_eq!(transport.calls, 1);
        drop(queue);
        let recovered = OfflineBridge::open(file.0.clone()).unwrap();
        assert_eq!(recovered.records()[0].state, BridgeState::Attempted);
    }

    #[test]
    fn interrupted_attempt_is_not_requeued() {
        let file = TestFile::new();
        let sender = sender();
        let artifacts = artifact();
        let mut queue = OfflineBridge::open(file.0.clone()).unwrap();
        queue.stage("receiver-one", &sender, &artifacts).unwrap();
        let mut interrupted = queue.journal.clone();
        interrupted.records[0].state = BridgeState::Attempted;
        queue.commit(interrupted).unwrap();
        drop(queue);
        let mut recovered = OfflineBridge::open(file.0.clone()).unwrap();
        assert_eq!(recovered.records()[0].state, BridgeState::Attempted);
        assert!(matches!(
            recovered.stage("receiver-one", &sender, &artifacts),
            Err(BridgeError::Mismatch)
        ));
    }
}
