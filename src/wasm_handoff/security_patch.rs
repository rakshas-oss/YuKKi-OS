//! Explicit SHF preflight followed by the existing authenticated Overhauled handoff.
use super::{
    DeadlineAwareHandoffTransport, HandoffCallContext, HandoffDeploymentAuth, HandoffError,
    HandoffReceipt, HandoffSender, WasmArtifact,
};
use crate::security_hypercompile::{
    PatchError, PatchManifest, PatchRequest, PatchRevision, PatchSlot, PATCH_MAX_MANIFEST_BYTES,
};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Trusted per-receiver state, selected independently of the incoming proposal.
pub struct ReceiverBaseline<'a> {
    pub target: &'a str,
    pub component: &'a str,
    pub bytes: &'a [u8],
    pub revision: PatchRevision,
}

#[derive(Debug, Error)]
pub enum PatchDeliveryError {
    #[error(transparent)]
    Patch(#[from] PatchError),
    #[error(transparent)]
    Handoff(#[from] HandoffError),
}

fn now() -> Result<u64, PatchError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PatchError::Expired)?
        .as_secs())
}

fn check_window(now: u64, lifetime: u64, expires: u64) -> Result<(), PatchError> {
    if now.checked_add(lifetime).is_some_and(|end| end <= expires) {
        Ok(())
    } else {
        Err(PatchError::Expired)
    }
}

impl HandoffSender {
    /// Use a unique receiver audience equal to the approved target. Provision the
    /// corresponding mTLS transport separately. Never derive endpoints from alerts.
    /// Serialize per receiver and reconcile ambiguous outcomes before retrying.
    pub fn deploy_security_patch(
        &self,
        baseline: ReceiverBaseline<'_>,
        mut request: PatchRequest<'_>,
        auth: HandoffDeploymentAuth<'_>,
        transport: &mut dyn DeadlineAwareHandoffTransport,
        context: &HandoffCallContext,
    ) -> Result<HandoffReceipt, PatchDeliveryError> {
        context.check()?;
        if self.options.receiver_audience != baseline.target {
            return Err(PatchError::Unauthorized.into());
        }
        if request.manifest_json.len() > PATCH_MAX_MANIFEST_BYTES {
            return Err(PatchError::Invalid.into());
        }
        let manifest: PatchManifest =
            serde_json::from_slice(request.manifest_json).map_err(|_| PatchError::Invalid)?;
        let mut scratch = PatchSlot::open(
            baseline.target,
            baseline.component,
            baseline.bytes,
            baseline.revision,
        )?;
        context.check()?;
        request.now = now()?;
        let bytes = request.artifact;
        let revision = scratch.apply(request)?;
        drop(scratch);
        let issued = now()?;
        if issued < manifest.issued_at {
            return Err(PatchError::Expired.into());
        }
        let lifetime = self.options.message_lifetime_secs;
        check_window(issued, lifetime, manifest.expires_at)?;
        if context.remaining()?.as_secs() >= lifetime {
            return Err(HandoffError::DeadlineExceeded.into());
        }
        let artifact = WasmArtifact {
            module_id: baseline.component.to_owned(),
            version: revision.generation.to_string(),
            bytes: bytes.to_vec(),
        };
        Ok(self.deploy_with_context(&[artifact], auth, transport, issued, context)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_cannot_outlive_approval() {
        assert!(check_window(100, 30, 130).is_ok());
        assert!(check_window(100, 30, 129).is_err());
        assert!(check_window(u64::MAX, 1, u64::MAX).is_err());
    }
}
