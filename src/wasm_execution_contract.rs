//! Versioned cross-repository WASM execution contract.
//!
//! This module validates deployment intent before the existing handoff and
//! composition layers are invoked. It does not grant capabilities or execute
//! guest code; those remain host/runtime responsibilities.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

pub const EXECUTION_CONTRACT_VERSION: u32 = 1;
pub const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_FUEL: u64 = 1_000_000_000;
pub const MAX_WALL_TIME_MS: u64 = 60_000;
pub const MAX_IO_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_CAPABILITIES: usize = 32;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ComponentProfile {
    CoreModulePreview1,
    ComponentWasi02,
    ComponentWasi03,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadClass {
    Control,
    RealtimeSpatial,
    Throughput,
    ExactCpu,
    Inference,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIdentity {
    pub id: String,
    pub version: String,
    /// Canonical lower-case digest: "sha256:" followed by 64 hex digits.
    pub sha256: String,
    pub profile: ComponentProfile,
    /// Digest of the pinned WIT package lock; empty only for legacy core modules.
    #[serde(default)]
    pub wit_lock_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub memory_bytes: u64,
    pub fuel: u64,
    pub wall_time_ms: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub max_instances: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlacementHints {
    pub workload: WorkloadClass,
    #[serde(default)]
    pub preferred_numa_node: Option<u32>,
    #[serde(default)]
    pub accelerator: Option<String>,
    #[serde(default)]
    pub allow_remote: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionManifest {
    pub schema_version: u32,
    pub request_id: String,
    pub deployment_id: String,
    pub release_id: String,
    pub artifact: ArtifactIdentity,
    pub limits: ResourceLimits,
    pub placement: PlacementHints,
    /// Opaque identifier resolved by host policy; never a guest-supplied ACL.
    pub capability_set_id: String,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ContractError {
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(&'static str),
    #[error("unsupported execution contract version {0}")]
    UnsupportedVersion(u32),
    #[error("invalid artifact digest")]
    InvalidDigest,
    #[error("invalid WIT lock digest for component artifact")]
    InvalidWitDigest,
    #[error("resource limits exceed host policy or contain an unlimited/zero value")]
    InvalidLimits,
    #[error("too many, duplicate, or invalid capability declarations")]
    InvalidCapabilities,
    #[error("artifact size is zero or exceeds the host maximum")]
    InvalidArtifactSize,
    #[error("artifact bytes do not match the declared SHA-256 digest")]
    ArtifactDigestMismatch,
}

fn valid_identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')
        })
}

pub fn is_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl ExecutionManifest {
    pub fn from_json(bytes: &[u8], max_bytes: usize) -> Result<Self, ContractError> {
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err(ContractError::InvalidLimits);
        }
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|_| ContractError::InvalidIdentifier("manifest"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != EXECUTION_CONTRACT_VERSION {
            return Err(ContractError::UnsupportedVersion(self.schema_version));
        }
        for (value, max, label) in [
            (self.request_id.as_str(), 128, "request_id"),
            (self.deployment_id.as_str(), 128, "deployment_id"),
            (self.release_id.as_str(), 128, "release_id"),
            (self.artifact.id.as_str(), 128, "artifact.id"),
            (self.artifact.version.as_str(), 64, "artifact.version"),
            (self.capability_set_id.as_str(), 128, "capability_set_id"),
        ] {
            if !valid_identifier(value, max) {
                return Err(ContractError::InvalidIdentifier(label));
            }
        }
        if !is_sha256(&self.artifact.sha256) {
            return Err(ContractError::InvalidDigest);
        }
        match self.artifact.profile {
            ComponentProfile::CoreModulePreview1 => {}
            ComponentProfile::ComponentWasi02 | ComponentProfile::ComponentWasi03 => {
                if !self.artifact.wit_lock_sha256.as_deref().is_some_and(is_sha256) {
                    return Err(ContractError::InvalidWitDigest);
                }
            }
        }
        let l = &self.limits;
        if l.memory_bytes == 0
            || l.memory_bytes > MAX_MEMORY_BYTES
            || l.fuel == 0
            || l.fuel > MAX_FUEL
            || l.wall_time_ms == 0
            || l.wall_time_ms > MAX_WALL_TIME_MS
            || l.input_bytes > MAX_IO_BYTES
            || l.output_bytes > MAX_IO_BYTES
            || l.max_instances == 0
            || l.max_instances > 32
        {
            return Err(ContractError::InvalidLimits);
        }
        if self.required_capabilities.len() > MAX_CAPABILITIES {
            return Err(ContractError::InvalidCapabilities);
        }
        let mut unique = BTreeSet::new();
        for capability in &self.required_capabilities {
            if !valid_identifier(capability, 128) || !unique.insert(capability) {
                return Err(ContractError::InvalidCapabilities);
            }
        }
        if self.placement.accelerator.as_ref().is_some_and(|v| !valid_identifier(v, 64)) {
            return Err(ContractError::InvalidIdentifier("placement.accelerator"));
        }
        Ok(())
    }

    /// Verify bytes before staging. A digest match is integrity, not publisher
    /// authorization; the authenticated handoff signature checks remain required.
    pub fn verify_artifact_bytes(&self, bytes: &[u8]) -> Result<(), ContractError> {
        if bytes.is_empty() || bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(ContractError::InvalidArtifactSize);
        }
        let digest = format!("sha256:{}", hex_lower(&Sha256::digest(bytes)));
        if digest != self.artifact.sha256 {
            return Err(ContractError::ArtifactDigestMismatch);
        }
        Ok(())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> ExecutionManifest {
        ExecutionManifest {
            schema_version: 1,
            request_id: "req-01".into(),
            deployment_id: "edge-worker".into(),
            release_id: "r1".into(),
            artifact: ArtifactIdentity {
                id: "transform".into(),
                version: "1.0.0".into(),
                sha256: format!("sha256:{}", "0".repeat(64)),
                profile: ComponentProfile::ComponentWasi02,
                wit_lock_sha256: Some(format!("sha256:{}", "1".repeat(64))),
            },
            limits: ResourceLimits {
                memory_bytes: 16 * 1024 * 1024,
                fuel: 10_000_000,
                wall_time_ms: 5_000,
                input_bytes: 1024 * 1024,
                output_bytes: 1024 * 1024,
                max_instances: 2,
            },
            placement: PlacementHints {
                workload: WorkloadClass::Throughput,
                preferred_numa_node: None,
                accelerator: None,
                allow_remote: false,
            },
            capability_set_id: "crawler-transform-readonly".into(),
            required_capabilities: vec!["stream.read".into()],
        }
    }

    #[test]
    fn validates_component_manifest_and_rejects_unknown_fields() {
        let value = manifest();
        value.validate().unwrap();
        let mut json = serde_json::to_vec(&value).unwrap();
        json.pop();
        json.extend_from_slice(b",\"unexpected\":true}");
        assert!(ExecutionManifest::from_json(&json, 64 * 1024).is_err());
    }

    #[test]
    fn rejects_zero_or_excessive_resource_limits() {
        let mut value = manifest();
        value.limits.fuel = 0;
        assert_eq!(value.validate(), Err(ContractError::InvalidLimits));
        let mut value = manifest();
        value.limits.memory_bytes = MAX_MEMORY_BYTES + 1;
        assert_eq!(value.validate(), Err(ContractError::InvalidLimits));
    }

    #[test]
    fn rejects_duplicate_capabilities() {
        let mut value = manifest();
        value.required_capabilities.push("stream.read".into());
        assert_eq!(value.validate(), Err(ContractError::InvalidCapabilities));
    }

    #[test]
    fn verifies_artifact_digest_before_staging() {
        let bytes = b"tiny wasm placeholder";
        let mut value = manifest();
        value.artifact.sha256 = format!("sha256:{}", hex_lower(&Sha256::digest(bytes)));
        value.verify_artifact_bytes(bytes).unwrap();
        assert_eq!(
            value.verify_artifact_bytes(b"different"),
            Err(ContractError::ArtifactDigestMismatch)
        );
    }

    #[test]
    fn legacy_core_module_does_not_require_wit_lock_but_components_do() {
        let mut value = manifest();
        value.artifact.profile = ComponentProfile::CoreModulePreview1;
        value.artifact.wit_lock_sha256 = None;
        value.validate().unwrap();
        value.artifact.profile = ComponentProfile::ComponentWasi03;
        assert_eq!(value.validate(), Err(ContractError::InvalidWitDigest));
    }
}
