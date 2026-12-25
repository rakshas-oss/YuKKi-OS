> **Plain-language guide:** Streaming sends data in pieces over time. RTP carries time-sensitive packets, RTCP reports on delivery, and YKMC identifies a media-chunk format. See the [glossary of abbreviations and terms](GLOSSARY.md).

`YUKKI_BROKER_REQUEST_TIMEOUT_MS` (default 5000),
`YUKKI_BROKER_MAX_FRAME_BYTES` (default 65536), and
`YUKKI_BROKER_TRANSPORT_SECURITY` (`plaintext-boundary` by default, or
`authenticated-proxy`). Timeout values must be in `1..=600000` ms; a task's
`timeout_ms` must be in `1..=300000` ms.

`MediaChunk::to_broker_task` wraps an encoded YKMC chunk in the broker task
JSON. `BrokerClientConfig::from_env` reads the broker environment variables,
and `BrokerClient::submit` sends the task:

```rust,ignore
use yukkios::{BrokerClient, BrokerClientConfig, MediaChunk};

let task = chunk.to_broker_task("task-1", "camera-1", "broker", 1, 5_000)?;
let client = BrokerClient::with_config(BrokerClientConfig::from_env()?)?;
let result = client.submit(&task).await?;
```


## HTTP media delivery and RTP/RTCP

YuKKi exposes two optional media transport paths over the existing bounded
media store. Neither changes YKMC v1 or the broker protocol:

- `GET /v1/streams/{id}/http?from={sequence}` streams a continuous HTTP
  response using `application/vnd.yukki.media-chunks; version=1`. The body is
  a sequence of 4-byte big-endian frame lengths followed by complete YKMC v1
  frames. HTTP chunked transfer encoding is handled by the HTTP server.
- `rtp::send_rtp_subscription` sends a caller-owned `Subscription` as RTP/UDP
  with optional RTCP sender reports. The default datagram ceiling is 1,200
  bytes. RTP sequence numbers wrap at 16 bits; RTP timestamps are computed
  from the media timestamp and the configured clock rate.

The RTP dynamic payload type carries **YKRF/1**, YuKKi's bounded fragmentation
envelope for a complete encoded YKMC v1 frame. Each fragment contains the
frame offset and total frame length; the RTP marker bit marks the final
fragment. A receiver reassembles the YKMC frame before decoding it. This is
not an H.264, H.265 or Opus RTP payload format. Codec-specific RTP packetizers
and interoperable browser playback require separate adapters.

The native `rtp::YkrfReassembler` accepts decoded RTP packets and
reconstructs one complete YKMC frame per instance. It supports out-of-order
fragments and idempotent exact retransmission during an incomplete frame. It rejects conflicting sequence
reuse, overlapping ranges, mixed SSRC/timestamps/frame lengths, incorrect
marker placement, and oversized frames. Each instance uses an explicit bounded
frame size and a 512-fragment ceiling; it is not a multi-frame jitter buffer.
Use separate instances for independent RTP sources and apply session timeouts
at the caller boundary.

RTCP sender reports include the NTP timestamp, current RTP timestamp, packet
and payload-octet counters, plus an SDES CNAME. The library exposes bounded
receiver-report parsing for loss/jitter feedback. The first sender slice does
not implement RTCP feedback-driven congestion control, SRTP, RTSP signalling,
or HLS/DASH/CMAF muxing.

Example sender setup (the caller is responsible for authenticating and
authorizing the control-plane subscription before opening the UDP session):

```rust,ignore
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::UdpSocket;
use yukkios::rtp::{send_rtp_subscription, RtpSenderConfig};

let subscription = registry.tune_in("camera-1", 0)?;
let rtp_socket = Arc::new(UdpSocket::bind("0.0.0.0:5004").await?);
let rtcp_socket = Arc::new(UdpSocket::bind("0.0.0.0:5005").await?);
let stats = send_rtp_subscription(
    subscription,
    rtp_socket,
    "192.0.2.10:5004".parse::<SocketAddr>()?,
    Some((rtcp_socket, "192.0.2.10:5005".parse()?)),
    RtpSenderConfig { rtcp_interval: Duration::from_secs(5), ..Default::default() },
).await?;
```

RTP/RTCP are not encrypted by this adapter. Use a trusted private network or
protect the transport externally; do not expose UDP media ports to untrusted
networks until SRTP/keying and RTCP admission are implemented. The HTTP route
continues to use gateway bearer authentication, global connection limits and
the existing per-peer/global egress budgets. Concurrent HTTP media sessions
are capped separately at 32.
## Untrusted-source availability and flood limits

The stream gateway does not require an executable-artifact publisher identity.
External media/geospatial sources remain usable subject to bounded framing,
storage, concurrency and rate controls.

Current in-process defaults/hard limits include:

- Default media ingestion budgets are 1,024 chunks/second globally (burst 256) and 8 MiB/second globally (burst 4 MiB).
- Each stream also has a default 256 chunks/second budget (burst 64) and 2 MiB/second budget (burst 1 MiB). Stream creation is independently limited to 16 opens/second (burst 32).
- The configurable ingestion ceilings are 4,096 chunks/second and 64 MiB/second globally or per stream. Configurations cannot exceed those implementation hard caps.
- Retained media payload is capped at 64 MiB; stream configuration cannot
  exceed 256 streams, 4,096 chunks per stream, 16,384 retained chunks or
  256 KiB per chunk. The default store is smaller: 64 streams, 64 chunks per
  stream and 256 total chunks.
- The gateway accepts at most 128 TCP connections. It rate-limits each
  remote IP to a 40-request burst and 20 requests/second, with an aggregate
  300-request burst and 100 requests/second.
- WebSockets are limited to 64 active sessions globally and four per remote
  IP. Each session accepts a 40-message control burst and refills at 20
  control messages/second. Only one chunk may be awaiting acknowledgement
  per session; sessions close after 60 seconds without activity.
- Stream egress is capped at a 16 MiB global burst and 64 MiB/second, with a
  4 MiB per-peer burst and 8 MiB/second sustained rate. HTTP chunk-range,
  continuous HTTP YKMC, and WebSocket binary responses consume this budget.
- Continuous HTTP media sessions are capped at 32 concurrently; each session
  closes after 60 seconds without media activity and acknowledges each emitted
  chunk so retained storage can be reclaimed.
- Remote origin socket operations are capped at eight concurrent pulls;
  each relay pull is rate-limited and asks for at most eight chunks.

Excess traffic is throttled with HTTP 429 or rejected by bounded store/relay
backpressure. These protections constrain in-process resource use. They do
not replace network-edge DDoS mitigation, firewall policy or deployment-level
quotas at a reverse proxy. Reverse proxies should preserve the actual client
address securely; spoofable `X-Forwarded-For` values are not used as identity.
