# YuKKi-OS native mTLS WASM handoff transport

> **Plain-language guide:** Mutual Transport Layer Security (mTLS) authenticates both connection endpoints. Artifact publisher trust and execution authorization remain separate. See the [glossary of abbreviations and terms](GLOSSARY.md).

## Status and ownership

YuKKi-OS now provides a native, domain-scoped TLS 1.3 client adapter in
`yukkios::wasm_handoff_mtls::MtlsHandoffTransport`. It implements both
`HandoffTransport` and `DeadlineAwareHandoffTransport`.

YuKKi-OS owns the authenticated outbound connection, per-domain transport
configuration, sender identity binding, bounded HTTP frames and deadlines.
Overhauled remains the admission and WASM execution authority.

**Integration boundary:** Overhauled v1.13.0 provides the matching opt-in
TLS 1.3 HTTPS listener for the three routes below. Enable it with
`BUILD_BROKER=ON`, `ENABLE_WASM_HANDOFF=ON` and
`ENABLE_WASM_HANDOFF_HTTP=ON`. The listener binds each client-certificate
SHA-256 fingerprint to one configured tenant and expected Ed25519 sender tuple;
the receiver independently checks deployment signatures, publisher provenance,
audience, expiry, replay and digests. The Linux `wasm_handoff_httpd`
bootstrap intentionally has no runtime activation callback, so it can validate
and receive handoff work but cannot activate a release by itself. The optional
replay journal persists consumed nonces, not staged artifact bytes or runtime
state. See [Overhauled's ingress guide](https://github.com/rakshas-oss/overhauled/blob/main/docs/WASM_HANDOFF_MTLS_HTTP.md).

## Domain isolation

Create one transport instance per user domain. Each instance pins:

- a single `user_domain` identifier;
- a single Ed25519 sender `issuer`, `subject` and `key_id`;
- a receiver audience (normally `overhauled`);
- one client certificate/private-key PEM identity;
- one explicit server CA trust anchor;
- one HTTPS endpoint and finite request timeout.

Do not share an instance or client certificate between tenants. Provision a
distinct client certificate profile per domain. On the receiver, map the
authenticated certificate SAN/subject to the configured domain and require
an exact match with the `X-Yukki-Domain` header. Never trust the header alone.
The receiver must also authorize the signed Ed25519 issuer/subject/key tuple
against that domain's trust policy.

The client disables built-in public roots, requires TLS 1.3, requires HTTPS,
does not follow redirects, and does not use environment proxies. The server
certificate hostname is validated by the TLS stack against the URL host.
Certificate and private-key bytes are redacted from Debug output.

## Wire API

The adapter sends JSON contract-v1 envelopes to:

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/wasm-handoff/prepare` | Signed deployment request; returns a signed prepare decision |
| POST | `/v1/wasm-handoff/chunks` | One signed artifact chunk; success response acknowledges receipt |
| POST | `/v1/wasm-handoff/activate` | Signed activation request; returns a signed execution receipt |

Every request includes:

- `Content-Type: application/json`;
- `X-Yukki-Handoff-Contract: wasm-handoff/1`;
- `X-Yukki-Domain: <configured-domain>`;
- the signed envelope sender, audience and Ed25519 signature in the body.

The receiver must reject unknown routes, wrong content types, missing client
certificates, untrusted client CAs, certificate/domain mismatches, sender or
audience mismatches, malformed signed envelopes, replayed nonces, oversized
frames and unauthorized publisher provenance.

## Resource and timeout bounds

- Prepare request: at most 1 MiB.
- Signed chunk request: at most 6 MiB (covers the 4 MiB raw chunk plus base64
  and envelope overhead).
- Activation request: at most 16 KiB.
- Any response: at most 64 KiB, including chunked HTTP responses.
- Request timeout: configured per transport, 1..=3600 seconds.
- The deployment context's remaining monotonic deadline is applied to every
  HTTP request; cancellation is checked before and after network operations.

The synchronous reqwest adapter must run on a blocking worker, not directly
on a Tokio executor thread (reqwest's blocking client cannot be invoked from
inside an async runtime). If the caller is async, move the complete deployment
operation to a dedicated blocking task with owned/Arc-backed signer handles.
It cannot forcibly interrupt an in-flight blocking socket operation on
cancellation; its remaining-deadline timeout bounds that operation. Use the
context-aware deployment API rather than the legacy unbounded transport
interface.

## Example configuration

Load the combined client certificate chain/private key and server CA from
protected OS credential storage or a secret mount; do not embed them in
configuration files or source control.

```rust
use std::time::Duration;
use yukkios::wasm_handoff::HandoffIdentity;
use yukkios::wasm_handoff_mtls::{MtlsHandoffConfig, MtlsHandoffTransport};

let transport = MtlsHandoffTransport::new(MtlsHandoffConfig {
    endpoint: "https://overhauled.internal:9443/".into(),
    user_domain: "tenant-a".into(),
    receiver_audience: "overhauled".into(),
    sender_identity: HandoffIdentity {
        issuer: "spiffe://example.net/tenant-a".into(),
        subject: "node-17".into(),
        key_id: "tenant-a-deployment-key".into(),
    },
    client_identity_pem: load_domain_client_identity()?,
    server_ca_pem: load_overhauled_ca()?,
    timeout: Duration::from_secs(300),
})?;
```

The example's credential-loading functions are application-provided; no
private key is generated, persisted or loaded implicitly by this library.

## Security boundary

mTLS authenticates the channel and the peer certificate. The signed
`wasm-handoff/1` envelope authenticates deployment intent. The separate
publisher attestation authenticates artifact provenance. Overhauled must
verify all three, enforce per-domain resource quotas and replay protection,
and keep execution authorization separate from network identity.

A successful TLS handshake is not a successful deployment. Only a verified
Overhauled prepare decision followed by a verified activation receipt may be
reported as success.
