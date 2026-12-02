//! Native mutual-TLS transport for the authenticated WASM handoff contract.
//!
//! This adapter uses TLS 1.3 with mandatory client certificates and an
//! operator-provisioned CA trust anchor. Each instance is bound to exactly one
//! user domain and one sender signing identity; use a separate instance and
//! certificate profile for each domain. The receiver MUST map the authenticated
//! client certificate to the X-Yukki-Domain header and reject mismatches.
//!
//! Wire endpoints:
//! - POST /v1/wasm-handoff/prepare
//! - POST /v1/wasm-handoff/chunks
//! - POST /v1/wasm-handoff/activate
//!
//! The receiver verifies the signed contract envelope independently of TLS.
//! TLS authenticates the channel and peer; Ed25519 authenticates workload
//! intent and publisher provenance. Neither mechanism substitutes for the
//! other.

use std::io::{Read, Take};
use std::time::Duration;

use reqwest::blocking::{Client, Response};
use reqwest::{Certificate, Identity, StatusCode, Url};
use serde_json::Value;

use crate::wasm_handoff::{
    DeadlineAwareHandoffTransport, HandoffCallContext, HandoffError, HandoffIdentity,
    HandoffReceipt, HandoffTransport, PrepareDecision,
};

pub const PREPARE_PATH: &str = "v1/wasm-handoff/prepare";
pub const CHUNK_PATH: &str = "v1/wasm-handoff/chunks";
pub const ACTIVATE_PATH: &str = "v1/wasm-handoff/activate";

pub const MAX_PREPARE_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_CHUNK_FRAME_BYTES: usize = 6 * 1024 * 1024;
pub const MAX_ACTIVATION_FRAME_BYTES: usize = 16 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
pub const DEFAULT_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(300);

/// PEM material is supplied by the caller (normally loaded from the OS
/// credential store or a protected secret mount). The identity PEM contains
/// the client certificate chain and its private key. Never log this value.
pub struct MtlsHandoffConfig {
    pub endpoint: String,
    pub user_domain: String,
    pub receiver_audience: String,
    pub sender_identity: HandoffIdentity,
    pub client_identity_pem: Vec<u8>,
    pub server_ca_pem: Vec<u8>,
    pub timeout: Duration,
}

impl std::fmt::Debug for MtlsHandoffConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsHandoffConfig")
            .field("endpoint", &self.endpoint)
            .field("user_domain", &self.user_domain)
            .field("receiver_audience", &self.receiver_audience)
            .field("sender_identity", &self.sender_identity)
            .field("client_identity_pem", &"[REDACTED]")
            .field("server_ca_pem", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// A bounded, domain-scoped TLS 1.3 client for an Overhauled handoff receiver.
///
/// Construct one transport per user domain. Do not share a transport across
/// domains: the mTLS client certificate and signed sender identity are pinned
/// to the configured domain for the lifetime of this object. This adapter uses
/// reqwest's synchronous client; call it from a blocking worker, not directly
/// on a Tokio async executor thread.
pub struct MtlsHandoffTransport {
    client: Client,
    endpoint: Url,
    user_domain: String,
    receiver_audience: String,
    sender_identity: HandoffIdentity,
    timeout: Duration,
}

impl std::fmt::Debug for MtlsHandoffTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsHandoffTransport")
            .field("endpoint", &self.endpoint)
            .field("user_domain", &self.user_domain)
            .field("receiver_audience", &self.receiver_audience)
            .field("sender_identity", &self.sender_identity)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl MtlsHandoffTransport {
    pub fn new(config: MtlsHandoffConfig) -> Result<Self, HandoffError> {
        validate_domain_id(&config.user_domain)?;
        if config.receiver_audience.is_empty() || config.receiver_audience.len() > 256 {
            return Err(HandoffError::InvalidInput(
                "receiver_audience must be 1..=256 bytes".into(),
            ));
        }
        validate_sender_identity(&config.sender_identity)?;
        if config.timeout.is_zero() || config.timeout > Duration::from_secs(3600) {
            return Err(HandoffError::InvalidInput(
                "mTLS transport timeout must be in 1..=3600 seconds".into(),
            ));
        }

        let mut endpoint = Url::parse(&config.endpoint).map_err(|error| {
            HandoffError::InvalidInput(format!("invalid handoff endpoint: {error}"))
        })?;
        if endpoint.scheme() != "https"
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(HandoffError::InvalidInput(
                "handoff endpoint must be an https URL without credentials, query, or fragment"
                    .into(),
            ));
        }
        if !endpoint.path().ends_with('/') {
            let path = format!("{}/", endpoint.path());
            endpoint.set_path(&path);
        }

        let identity = Identity::from_pem(&config.client_identity_pem).map_err(|error| {
            HandoffError::InvalidInput(format!("invalid client certificate/key PEM: {error}"))
        })?;
        let root = Certificate::from_pem(&config.server_ca_pem).map_err(|error| {
            HandoffError::InvalidInput(format!("invalid server CA PEM: {error}"))
        })?;

        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .tls_built_in_root_certs(false)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .identity(identity)
            .add_root_certificate(root)
            .timeout(config.timeout)
            .build()
            .map_err(|error| {
                HandoffError::InvalidInput(format!("could not build mTLS client: {error}"))
            })?;

        Ok(Self {
            client,
            endpoint,
            user_domain: config.user_domain,
            receiver_audience: config.receiver_audience,
            sender_identity: config.sender_identity,
            timeout: config.timeout,
        })
    }

    fn post(
        &self,
        path: &str,
        body: &[u8],
        maximum_body: usize,
        context: &HandoffCallContext,
    ) -> Result<(StatusCode, Vec<u8>), String> {
        context.check().map_err(|error| error.to_string())?;
        if body.is_empty() || body.len() > maximum_body {
            return Err(format!(
                "handoff request frame is outside 1..={maximum_body} bytes"
            ));
        }
        let timeout = context.remaining().map_err(|error| error.to_string())?;
        let url = self
            .endpoint
            .join(path)
            .map_err(|error| error.to_string())?;
        let response = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ACCEPT, "application/json")
            .header("X-Yukki-Domain", &self.user_domain)
            .header("X-Yukki-Handoff-Contract", "wasm-handoff/1")
            .timeout(timeout)
            .body(body.to_vec())
            .send()
            .map_err(|error| format!("mTLS handoff request failed: {error}"))?;
        context.check().map_err(|error| error.to_string())?;
        read_bounded_response(response, context)
    }

    fn validate_sender(&self, message: &[u8]) -> Result<(), String> {
        if message.is_empty() || message.len() > MAX_CHUNK_FRAME_BYTES {
            return Err("signed handoff message exceeds transport frame bound".into());
        }
        let value: Value = serde_json::from_slice(message)
            .map_err(|_| "signed handoff message is not valid JSON".to_string())?;
        if value.get("contract").and_then(Value::as_str) != Some("wasm-handoff/1") {
            return Err("signed handoff contract version mismatch".into());
        }
        if value.get("audience").and_then(Value::as_str) != Some(self.receiver_audience.as_str()) {
            return Err("signed handoff audience does not match this receiver".into());
        }
        let signature = value
            .get("signature")
            .and_then(Value::as_object)
            .ok_or_else(|| "signed handoff signature is missing".to_string())?;
        if signature.get("alg").and_then(Value::as_str) != Some("Ed25519")
            || signature.get("key_id").and_then(Value::as_str)
                != Some(self.sender_identity.key_id.as_str())
            || signature
                .get("value")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        {
            return Err("signed handoff signature metadata is invalid".into());
        }
        let sender = value
            .get("sender")
            .and_then(Value::as_object)
            .ok_or_else(|| "signed handoff sender identity is missing".to_string())?;
        let issuer = sender.get("issuer").and_then(Value::as_str).unwrap_or("");
        let subject = sender.get("subject").and_then(Value::as_str).unwrap_or("");
        let key_id = sender.get("key_id").and_then(Value::as_str).unwrap_or("");
        if issuer != self.sender_identity.issuer
            || subject != self.sender_identity.subject
            || key_id != self.sender_identity.key_id
        {
            return Err("signed sender identity does not match this user-domain transport".into());
        }
        Ok(())
    }

    fn context(&self) -> Result<HandoffCallContext, HandoffError> {
        HandoffCallContext::new(self.timeout, Default::default())
    }

    fn prepare_until(
        &self,
        signed_request: &[u8],
        context: &HandoffCallContext,
    ) -> Result<PrepareDecision, String> {
        self.validate_sender(signed_request)?;
        let (status, bytes) = self.post(
            PREPARE_PATH,
            signed_request,
            MAX_PREPARE_FRAME_BYTES,
            context,
        )?;
        if !status.is_success() {
            return Err(format!("receiver rejected prepare with HTTP {status}"));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| "receiver prepare response is malformed or oversized".into())
    }

    fn append_chunk_until(
        &self,
        signed_chunk: &[u8],
        context: &HandoffCallContext,
    ) -> Result<(), String> {
        self.validate_sender(signed_chunk)?;
        let (status, _) = self.post(CHUNK_PATH, signed_chunk, MAX_CHUNK_FRAME_BYTES, context)?;
        if !status.is_success() {
            return Err(format!(
                "receiver rejected artifact chunk with HTTP {status}"
            ));
        }
        context.check().map_err(|error| error.to_string())
    }

    fn activate_until(
        &self,
        signed_activation: &[u8],
        context: &HandoffCallContext,
    ) -> Result<HandoffReceipt, String> {
        self.validate_sender(signed_activation)?;
        let (status, bytes) = self.post(
            ACTIVATE_PATH,
            signed_activation,
            MAX_ACTIVATION_FRAME_BYTES,
            context,
        )?;
        if !status.is_success() {
            return Err(format!("receiver rejected activation with HTTP {status}"));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| "receiver activation receipt is malformed or oversized".into())
    }
}

impl HandoffTransport for MtlsHandoffTransport {
    fn prepare(&mut self, signed_request: &[u8]) -> Result<PrepareDecision, String> {
        let context = self.context().map_err(|error| error.to_string())?;
        self.prepare_until(signed_request, &context)
    }

    fn append_chunk(&mut self, signed_chunk: &[u8]) -> Result<(), String> {
        let context = self.context().map_err(|error| error.to_string())?;
        self.append_chunk_until(signed_chunk, &context)
    }

    fn activate(&mut self, signed_activation: &[u8]) -> Result<HandoffReceipt, String> {
        let context = self.context().map_err(|error| error.to_string())?;
        self.activate_until(signed_activation, &context)
    }
}

impl DeadlineAwareHandoffTransport for MtlsHandoffTransport {
    fn prepare_until(
        &mut self,
        signed_request: &[u8],
        context: &HandoffCallContext,
    ) -> Result<PrepareDecision, String> {
        MtlsHandoffTransport::prepare_until(self, signed_request, context)
    }

    fn append_chunk_until(
        &mut self,
        signed_chunk: &[u8],
        context: &HandoffCallContext,
    ) -> Result<(), String> {
        MtlsHandoffTransport::append_chunk_until(self, signed_chunk, context)
    }

    fn activate_until(
        &mut self,
        signed_activation: &[u8],
        context: &HandoffCallContext,
    ) -> Result<HandoffReceipt, String> {
        MtlsHandoffTransport::activate_until(self, signed_activation, context)
    }
}

fn read_bounded_response(
    response: Response,
    context: &HandoffCallContext,
) -> Result<(StatusCode, Vec<u8>), String> {
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err("receiver response exceeds 64 KiB".into());
    }
    let mut limited: Take<Response> = response.take((MAX_RESPONSE_BYTES + 1) as u64);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read bounded receiver response: {error}"))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err("receiver response exceeds 64 KiB".into());
    }
    context.check().map_err(|error| error.to_string())?;
    Ok((status, bytes))
}

fn validate_sender_identity(identity: &HandoffIdentity) -> Result<(), HandoffError> {
    let valid = |value: &str, maximum: usize| {
        !value.is_empty() && value.len() <= maximum && !value.contains(['\r', '\n', '|'])
    };
    if !valid(&identity.issuer, 256)
        || !valid(&identity.subject, 256)
        || !valid(&identity.key_id, 128)
    {
        return Err(HandoffError::InvalidInput(
            "sender issuer, subject or key_id is outside the handoff identity bounds".into(),
        ));
    }
    Ok(())
}

fn validate_domain_id(domain: &str) -> Result<(), HandoffError> {
    if domain.is_empty()
        || domain.len() > 128
        || !domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(HandoffError::InvalidInput(
            "user_domain must be 1..=128 ASCII letters, digits, '.', '_' or '-'".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_identifiers_are_strictly_bounded() {
        assert!(validate_domain_id("tenant-a.example").is_ok());
        assert!(validate_domain_id("user_domain_02").is_ok());
        assert!(validate_domain_id("").is_err());
        assert!(validate_domain_id("../tenant").is_err());
        assert!(validate_domain_id("tenant with spaces").is_err());
        assert!(validate_domain_id(&"x".repeat(129)).is_err());
    }

    #[test]
    fn sender_identity_is_pinned_to_transport_domain() {
        let identity = HandoffIdentity {
            issuer: "tenant-a-issuer".into(),
            subject: "node-17".into(),
            key_id: "tenant-a-deploy-key".into(),
        };
        let transport = MtlsHandoffTransport {
            client: Client::builder().build().unwrap(),
            endpoint: Url::parse("https://overhauled.example/").unwrap(),
            user_domain: "tenant-a".into(),
            receiver_audience: "overhauled".into(),
            sender_identity: identity,
            timeout: Duration::from_secs(10),
        };
        let valid = br#"{"contract":"wasm-handoff/1","audience":"overhauled","sender":{"issuer":"tenant-a-issuer","subject":"node-17","key_id":"tenant-a-deploy-key"},"signature":{"alg":"Ed25519","key_id":"tenant-a-deploy-key","value":"signature"}}"#;
        assert!(transport.validate_sender(valid).is_ok());
        let other_tenant = br#"{"contract":"wasm-handoff/1","audience":"overhauled","sender":{"issuer":"tenant-b-issuer","subject":"node-17","key_id":"tenant-b-deploy-key"},"signature":{"alg":"Ed25519","key_id":"tenant-b-deploy-key","value":"signature"}}"#;
        assert!(transport.validate_sender(other_tenant).is_err());
        assert!(transport
            .validate_sender(br#"{"contract":"wasm-handoff/2"}"#)
            .is_err());
        let wrong_audience = br#"{"contract":"wasm-handoff/1","audience":"another-service","sender":{"issuer":"tenant-a-issuer","subject":"node-17","key_id":"tenant-a-deploy-key"},"signature":{"alg":"Ed25519","key_id":"tenant-a-deploy-key","value":"signature"}}"#;
        assert!(transport.validate_sender(wrong_audience).is_err());
    }

    #[test]
    fn frame_limits_reject_empty_and_oversized_payloads() {
        let identity = HandoffIdentity {
            issuer: "issuer".into(),
            subject: "node".into(),
            key_id: "key".into(),
        };
        let transport = MtlsHandoffTransport {
            client: Client::builder().build().unwrap(),
            endpoint: Url::parse("https://overhauled.example/").unwrap(),
            user_domain: "tenant-a".into(),
            receiver_audience: "overhauled".into(),
            sender_identity: identity,
            timeout: Duration::from_secs(10),
        };
        let context =
            HandoffCallContext::new(Duration::from_secs(1), Default::default()).unwrap();
        assert!(transport
            .post(PREPARE_PATH, b"", MAX_PREPARE_FRAME_BYTES, &context)
            .is_err());
        assert!(transport
            .post(
                PREPARE_PATH,
                &vec![b'x'; MAX_PREPARE_FRAME_BYTES + 1],
                MAX_PREPARE_FRAME_BYTES,
                &context
            )
            .is_err());
    }
}
