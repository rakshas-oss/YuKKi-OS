//! Bounded RTP/RTCP transport for YKMC media chunks.
//!
//! RTP payload type is dynamically negotiated for the YuKKi YKRF/1 fragment
//! envelope. YKRF fragments a complete YKMC v1 frame across RTP packets;
//! it is not an H.264/Opus payload format. Codec-specific RTP interoperability
//! requires a separate payload-format adapter.
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use thiserror::Error;
use tokio::{net::UdpSocket, time::sleep};

use crate::{
    media_codec::{MediaChunk, MediaError, MEDIA_MAX_CHUNK_BYTES},
    stream_registry::{RegistryError, Subscription, SubscriptionRead},
};

pub const RTP_VERSION: u8 = 2;
pub const RTP_HEADER_BYTES: usize = 12;
pub const RTP_DEFAULT_MAX_DATAGRAM_BYTES: usize = 1200;
pub const YKRF_MAGIC: [u8; 4] = *b"YKRF";
pub const YKRF_VERSION: u8 = 1;
pub const YKRF_HEADER_BYTES: usize = 16;
pub const RTCP_MAX_COMPOUND_BYTES: usize = 1500;
pub const RTCP_SENDER_REPORT_TYPE: u8 = 200;
pub const RTCP_RECEIVER_REPORT_TYPE: u8 = 201;
pub const RTCP_SOURCE_DESCRIPTION_TYPE: u8 = 202;

#[derive(Debug, Error)]
pub enum RtpError {
    #[error("invalid RTP payload type")]
    InvalidPayloadType,
    #[error("RTP clock rate must be non-zero")]
    InvalidClockRate,
    #[error("RTP datagram size is too small or exceeds the configured ceiling")]
    InvalidDatagramSize,
    #[error("RTP packet exceeds configured maximum")]
    PacketTooLarge,
    #[error("invalid RTP header, extension, or padding")]
    InvalidRtpPacket,
    #[error("unsupported RTP version")]
    UnsupportedRtpVersion,
    #[error("invalid YKRF fragment")]
    InvalidFragment,
    #[error("YKMC frame exceeds the YKRF maximum")]
    FrameTooLarge,
    #[error("invalid RTCP packet")]
    InvalidRtcpPacket,
    #[error("invalid RTP frame reassembly limit")]
    InvalidReassemblyLimit,
    #[error("RTP fragments do not belong to the same frame")]
    InconsistentFrame,
    #[error("RTP frame contains too many fragments")]
    TooManyFragments,
    #[error("RTP fragments overlap")]
    FragmentOverlap,
    #[error("RTP sequence number was reused for different fragment data")]
    ConflictingDuplicate,
    #[error("RTCP CNAME must contain 1..=255 bytes")]
    InvalidCname,
    #[error("RTCP socket and destination must be configured together")]
    InvalidRtcpConfiguration,
    #[error("UDP send returned a partial datagram")]
    PartialDatagram,
    #[error("media subscription lagged behind retained data")]
    SubscriptionLagged,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Media(#[from] MediaError),
    #[error(transparent)]
    Registry(#[from] RegistryError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpHeaderExtension {
    pub profile: u16,
    /// RFC 3550 extension data, whose length must be a multiple of four bytes.
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpPacket {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence_number: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub csrc: Vec<u32>,
    pub extension: Option<RtpHeaderExtension>,
    pub padding_bytes: u8,
    pub payload: Vec<u8>,
}

impl RtpPacket {
    pub fn encode(&self, max_datagram_bytes: usize) -> Result<Vec<u8>, RtpError> {
        if self.payload_type > 127 || self.csrc.len() > 15 {
            return Err(RtpError::InvalidPayloadType);
        }
        if self
            .extension
            .as_ref()
            .is_some_and(|ext| ext.data.len() % 4 != 0)
        {
            return Err(RtpError::InvalidRtpPacket);
        }
        let extension_bytes = self.extension.as_ref().map_or(0, |ext| 4 + ext.data.len());
        let padding_bytes = usize::from(self.padding_bytes);
        let total = RTP_HEADER_BYTES
            .checked_add(self.csrc.len().saturating_mul(4))
            .and_then(|n| n.checked_add(extension_bytes))
            .and_then(|n| n.checked_add(self.payload.len()))
            .and_then(|n| n.checked_add(padding_bytes))
            .ok_or(RtpError::PacketTooLarge)?;
        if total > max_datagram_bytes || total > u16::MAX as usize {
            return Err(RtpError::PacketTooLarge);
        }

        let mut bytes = Vec::with_capacity(total);
        let padding = self.padding_bytes != 0;
        let extension = self.extension.is_some();
        bytes.push(
            (RTP_VERSION << 6)
                | (u8::from(padding) << 5)
                | (u8::from(extension) << 4)
                | self.csrc.len() as u8,
        );
        bytes.push((u8::from(self.marker) << 7) | self.payload_type);
        bytes.extend_from_slice(&self.sequence_number.to_be_bytes());
        bytes.extend_from_slice(&self.timestamp.to_be_bytes());
        bytes.extend_from_slice(&self.ssrc.to_be_bytes());
        for csrc in &self.csrc {
            bytes.extend_from_slice(&csrc.to_be_bytes());
        }
        if let Some(ext) = &self.extension {
            bytes.extend_from_slice(&ext.profile.to_be_bytes());
            let words = u16::try_from(ext.data.len() / 4).map_err(|_| RtpError::PacketTooLarge)?;
            bytes.extend_from_slice(&words.to_be_bytes());
            bytes.extend_from_slice(&ext.data);
        }
        bytes.extend_from_slice(&self.payload);
        if padding {
            bytes.resize(total, 0);
            bytes[total - 1] = self.padding_bytes;
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8], max_datagram_bytes: usize) -> Result<Self, RtpError> {
        if bytes.len() > max_datagram_bytes || bytes.len() < RTP_HEADER_BYTES {
            return Err(RtpError::InvalidRtpPacket);
        }
        let version = bytes[0] >> 6;
        if version != RTP_VERSION {
            return Err(RtpError::UnsupportedRtpVersion);
        }
        let has_padding = bytes[0] & 0x20 != 0;
        let has_extension = bytes[0] & 0x10 != 0;
        let csrc_count = usize::from(bytes[0] & 0x0f);
        let payload_type = bytes[1] & 0x7f;
        let marker = bytes[1] & 0x80 != 0;
        let sequence_number = u16::from_be_bytes([bytes[2], bytes[3]]);
        let timestamp = u32::from_be_bytes(
            bytes[4..8]
                .try_into()
                .map_err(|_| RtpError::InvalidRtpPacket)?,
        );
        let ssrc = u32::from_be_bytes(
            bytes[8..12]
                .try_into()
                .map_err(|_| RtpError::InvalidRtpPacket)?,
        );
        let mut offset = RTP_HEADER_BYTES;
        let csrc_bytes = csrc_count
            .checked_mul(4)
            .ok_or(RtpError::InvalidRtpPacket)?;
        if offset > bytes.len() || csrc_bytes > bytes.len() - offset {
            return Err(RtpError::InvalidRtpPacket);
        }
        let mut csrc = Vec::with_capacity(csrc_count);
        let (csrc_entries, _) = bytes[offset..offset + csrc_bytes].as_chunks::<4>();
        for part in csrc_entries {
            csrc.push(u32::from_be_bytes(*part));
        }
        offset += csrc_bytes;

        let extension = if has_extension {
            if bytes.len().saturating_sub(offset) < 4 {
                return Err(RtpError::InvalidRtpPacket);
            }
            let profile = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
            let words = usize::from(u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]));
            offset += 4;
            let extension_len = words.checked_mul(4).ok_or(RtpError::InvalidRtpPacket)?;
            if extension_len > bytes.len().saturating_sub(offset) {
                return Err(RtpError::InvalidRtpPacket);
            }
            let data = bytes[offset..offset + extension_len].to_vec();
            offset += extension_len;
            Some(RtpHeaderExtension { profile, data })
        } else {
            None
        };

        let end = if has_padding {
            let padding = usize::from(*bytes.last().ok_or(RtpError::InvalidRtpPacket)?);
            if padding == 0 || padding > bytes.len().saturating_sub(offset) {
                return Err(RtpError::InvalidRtpPacket);
            }
            bytes.len() - padding
        } else {
            bytes.len()
        };
        if end < offset {
            return Err(RtpError::InvalidRtpPacket);
        }
        let padding_bytes = if has_padding {
            *bytes.last().ok_or(RtpError::InvalidRtpPacket)?
        } else {
            0
        };
        Ok(Self {
            marker,
            payload_type,
            sequence_number,
            timestamp,
            ssrc,
            csrc,
            extension,
            padding_bytes,
            payload: bytes[offset..end].to_vec(),
        })
    }
}

/// YKRF/1 fragment envelope carried inside a dynamically negotiated RTP payload.
/// The RTP marker bit marks the last fragment of the encoded YKMC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YkrfFragment {
    pub frame_offset: u32,
    pub frame_length: u32,
    pub payload: Vec<u8>,
}

impl YkrfFragment {
    pub fn encode(&self) -> Result<Vec<u8>, RtpError> {
        if self.frame_length == 0
            || self.frame_offset > self.frame_length
            || self.payload.len() > self.frame_length.saturating_sub(self.frame_offset) as usize
            || self.payload.is_empty()
        {
            return Err(RtpError::InvalidFragment);
        }
        let mut bytes = Vec::with_capacity(YKRF_HEADER_BYTES + self.payload.len());
        bytes.extend_from_slice(&YKRF_MAGIC);
        bytes.push(YKRF_VERSION);
        bytes.extend_from_slice(&[0, 0, 0]);
        bytes.extend_from_slice(&self.frame_offset.to_be_bytes());
        bytes.extend_from_slice(&self.frame_length.to_be_bytes());
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RtpError> {
        if bytes.len() <= YKRF_HEADER_BYTES
            || bytes.get(..4) != Some(&YKRF_MAGIC[..])
            || bytes[4] != YKRF_VERSION
            || bytes.get(5..8) != Some(&[0, 0, 0][..])
        {
            return Err(RtpError::InvalidFragment);
        }
        let frame_offset = u32::from_be_bytes(
            bytes[8..12]
                .try_into()
                .map_err(|_| RtpError::InvalidFragment)?,
        );
        let frame_length = u32::from_be_bytes(
            bytes[12..16]
                .try_into()
                .map_err(|_| RtpError::InvalidFragment)?,
        );
        let payload = bytes[16..].to_vec();
        if frame_length == 0
            || frame_offset > frame_length
            || payload.len() > frame_length.saturating_sub(frame_offset) as usize
            || payload.is_empty()
        {
            return Err(RtpError::InvalidFragment);
        }
        Ok(Self {
            frame_offset,
            frame_length,
            payload,
        })
    }
}

const RTP_MAX_REASSEMBLY_FRAGMENTS: usize = 512;
pub const RTP_DEFAULT_MAX_REASSEMBLY_FRAME_BYTES: usize = MEDIA_MAX_CHUNK_BYTES
    + crate::media_codec::MEDIA_CHUNK_HEADER_LEN
    + crate::media_codec::MEDIA_MAX_STREAM_ID_BYTES
    + crate::media_codec::MEDIA_MAX_CODEC_BYTES;

#[derive(Debug)]
struct ReceivedFragment {
    sequence_number: u16,
    offset: usize,
    length: usize,
}

#[derive(Debug)]
struct FrameAssembly {
    ssrc: u32,
    timestamp: u32,
    frame_length: usize,
    bytes: Vec<u8>,
    covered: Vec<bool>,
    received_bytes: usize,
    received_fragments: Vec<ReceivedFragment>,
    marker_seen: bool,
}

/// Bounded one-frame YKRF/1 receiver. Fragments may arrive out of order.
/// Exact duplicate RTP packets during assembly are ignored; overlaps from different packets,
/// conflicting duplicate sequence numbers and cross-frame interleaving fail.
pub struct YkrfReassembler {
    max_frame_bytes: usize,
    assembly: Option<FrameAssembly>,
}

impl YkrfReassembler {
    pub fn new(max_frame_bytes: usize) -> Result<Self, RtpError> {
        if max_frame_bytes == 0 || max_frame_bytes > RTP_DEFAULT_MAX_REASSEMBLY_FRAME_BYTES {
            return Err(RtpError::InvalidReassemblyLimit);
        }
        Ok(Self {
            max_frame_bytes,
            assembly: None,
        })
    }

    pub fn reset(&mut self) {
        self.assembly = None;
    }

    pub fn push_packet(&mut self, packet: &RtpPacket) -> Result<Option<Vec<u8>>, RtpError> {
        let fragment = YkrfFragment::decode(&packet.payload)?;
        let frame_length = fragment.frame_length as usize;
        if frame_length > self.max_frame_bytes {
            return Err(RtpError::FrameTooLarge);
        }
        let offset = fragment.frame_offset as usize;
        let end = offset
            .checked_add(fragment.payload.len())
            .ok_or(RtpError::InvalidFragment)?;
        if packet.marker != (end == frame_length) {
            return Err(RtpError::InvalidFragment);
        }

        if self.assembly.is_none() {
            self.assembly = Some(FrameAssembly {
                ssrc: packet.ssrc,
                timestamp: packet.timestamp,
                frame_length,
                bytes: vec![0; frame_length],
                covered: vec![false; frame_length],
                received_bytes: 0,
                received_fragments: Vec::with_capacity(RTP_MAX_REASSEMBLY_FRAGMENTS),
                marker_seen: false,
            });
        }
        let assembly = self.assembly.as_mut().ok_or(RtpError::InvalidFragment)?;
        if assembly.ssrc != packet.ssrc
            || assembly.timestamp != packet.timestamp
            || assembly.frame_length != frame_length
        {
            return Err(RtpError::InconsistentFrame);
        }

        if let Some(previous) = assembly
            .received_fragments
            .iter()
            .find(|previous| previous.sequence_number == packet.sequence_number)
        {
            if previous.offset == offset
                && previous.length == fragment.payload.len()
                && assembly.bytes[offset..end] == fragment.payload
            {
                return Ok(None);
            }
            return Err(RtpError::ConflictingDuplicate);
        }
        if assembly.received_fragments.len() >= RTP_MAX_REASSEMBLY_FRAGMENTS {
            return Err(RtpError::TooManyFragments);
        }
        if assembly.covered[offset..end].iter().any(|covered| *covered) {
            return Err(RtpError::FragmentOverlap);
        }

        assembly.bytes[offset..end].copy_from_slice(&fragment.payload);
        assembly.covered[offset..end].fill(true);
        assembly.received_bytes = assembly
            .received_bytes
            .saturating_add(fragment.payload.len());
        assembly.received_fragments.push(ReceivedFragment {
            sequence_number: packet.sequence_number,
            offset,
            length: fragment.payload.len(),
        });
        if packet.marker {
            assembly.marker_seen = true;
        }

        if assembly.received_bytes == assembly.frame_length && assembly.marker_seen {
            let completed = self.assembly.take().ok_or(RtpError::InvalidFragment)?;
            return Ok(Some(completed.bytes));
        }
        Ok(None)
    }
}

#[derive(Debug, Clone)]
pub struct RtpPacketizerConfig {
    pub payload_type: u8,
    pub clock_rate: u32,
    pub ssrc: u32,
    pub initial_sequence: u16,
    pub timestamp_origin: u32,
    pub max_datagram_bytes: usize,
}

impl Default for RtpPacketizerConfig {
    fn default() -> Self {
        Self {
            payload_type: 96,
            clock_rate: 90_000,
            ssrc: 0x5955_4B4B,
            initial_sequence: 0,
            timestamp_origin: 0,
            max_datagram_bytes: RTP_DEFAULT_MAX_DATAGRAM_BYTES,
        }
    }
}

pub struct RtpPacketizer {
    config: RtpPacketizerConfig,
    next_sequence: u16,
    last_timestamp: u32,
    packet_count: u32,
    octet_count: u32,
}

impl RtpPacketizer {
    pub fn new(config: RtpPacketizerConfig) -> Result<Self, RtpError> {
        if config.payload_type > 127 {
            return Err(RtpError::InvalidPayloadType);
        }
        if config.clock_rate == 0 {
            return Err(RtpError::InvalidClockRate);
        }
        if config.max_datagram_bytes <= RTP_HEADER_BYTES + YKRF_HEADER_BYTES
            || config.max_datagram_bytes > 65_507
        {
            return Err(RtpError::InvalidDatagramSize);
        }
        Ok(Self {
            next_sequence: config.initial_sequence,
            last_timestamp: config.timestamp_origin,
            packet_count: 0,
            octet_count: 0,
            config,
        })
    }

    pub fn packetize(&mut self, chunk: &MediaChunk) -> Result<Vec<Vec<u8>>, RtpError> {
        let frame = chunk.encode()?;
        if frame.len()
            > MEDIA_MAX_CHUNK_BYTES
                + crate::media_codec::MEDIA_CHUNK_HEADER_LEN
                + crate::media_codec::MEDIA_MAX_STREAM_ID_BYTES
                + crate::media_codec::MEDIA_MAX_CODEC_BYTES
        {
            return Err(RtpError::FrameTooLarge);
        }
        let timestamp_delta =
            ((chunk.timestamp_ms as u128) * (self.config.clock_rate as u128) / 1000) as u32;
        let timestamp = self.config.timestamp_origin.wrapping_add(timestamp_delta);
        let max_fragment = self.config.max_datagram_bytes - RTP_HEADER_BYTES - YKRF_HEADER_BYTES;
        let frame_length = u32::try_from(frame.len()).map_err(|_| RtpError::FrameTooLarge)?;
        let mut packets = Vec::with_capacity(frame.len().div_ceil(max_fragment));
        let mut offset = 0usize;
        while offset < frame.len() {
            let end = (offset + max_fragment).min(frame.len());
            let fragment = YkrfFragment {
                frame_offset: u32::try_from(offset).map_err(|_| RtpError::FrameTooLarge)?,
                frame_length,
                payload: frame[offset..end].to_vec(),
            }
            .encode()?;
            let fragment_octets = fragment.len();
            let marker = end == frame.len();
            let packet = RtpPacket {
                marker,
                payload_type: self.config.payload_type,
                sequence_number: self.next_sequence,
                timestamp,
                ssrc: self.config.ssrc,
                csrc: Vec::new(),
                extension: None,
                padding_bytes: 0,
                payload: fragment,
            };
            let encoded = packet.encode(self.config.max_datagram_bytes)?;
            self.next_sequence = self.next_sequence.wrapping_add(1);
            self.packet_count = self.packet_count.wrapping_add(1);
            self.octet_count = self
                .octet_count
                .wrapping_add(fragment_octets.min(u32::MAX as usize) as u32);
            packets.push(encoded);
            offset = end;
        }
        self.last_timestamp = timestamp;
        Ok(packets)
    }

    pub fn sender_report(&self, cname: &str, now: SystemTime) -> Result<Vec<u8>, RtpError> {
        RtcpSenderReport {
            ssrc: self.config.ssrc,
            ntp_timestamp: ntp_timestamp(now),
            rtp_timestamp: self.last_timestamp,
            packet_count: self.packet_count,
            octet_count: self.octet_count,
            cname: cname.to_string(),
        }
        .encode_compound()
    }

    pub fn packet_count(&self) -> u32 {
        self.packet_count
    }
    pub fn octet_count(&self) -> u32 {
        self.octet_count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcpSenderReport {
    pub ssrc: u32,
    pub ntp_timestamp: u64,
    pub rtp_timestamp: u32,
    pub packet_count: u32,
    pub octet_count: u32,
    pub cname: String,
}

impl RtcpSenderReport {
    pub fn encode_compound(&self) -> Result<Vec<u8>, RtpError> {
        if self.cname.is_empty() || self.cname.len() > 255 {
            return Err(RtpError::InvalidCname);
        }
        let mut bytes = Vec::with_capacity(64 + self.cname.len());
        bytes.extend_from_slice(&[0x80, RTCP_SENDER_REPORT_TYPE, 0, 6]);
        bytes.extend_from_slice(&self.ssrc.to_be_bytes());
        bytes.extend_from_slice(&self.ntp_timestamp.to_be_bytes());
        bytes.extend_from_slice(&self.rtp_timestamp.to_be_bytes());
        bytes.extend_from_slice(&self.packet_count.to_be_bytes());
        bytes.extend_from_slice(&self.octet_count.to_be_bytes());

        let mut sdes = Vec::with_capacity(16 + self.cname.len());
        sdes.extend_from_slice(&[0x81, RTCP_SOURCE_DESCRIPTION_TYPE, 0, 0]);
        sdes.extend_from_slice(&self.ssrc.to_be_bytes());
        sdes.push(1); // SDES CNAME item
        sdes.push(self.cname.len() as u8);
        sdes.extend_from_slice(self.cname.as_bytes());
        sdes.push(0); // END item
        while sdes.len() % 4 != 0 {
            sdes.push(0);
        }
        let words_minus_one =
            u16::try_from(sdes.len() / 4 - 1).map_err(|_| RtpError::InvalidRtcpPacket)?;
        sdes[2..4].copy_from_slice(&words_minus_one.to_be_bytes());
        bytes.extend_from_slice(&sdes);
        if bytes.len() > RTCP_MAX_COMPOUND_BYTES {
            return Err(RtpError::InvalidRtcpPacket);
        }
        Ok(bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcpReportBlock {
    pub source_ssrc: u32,
    pub fraction_lost: u8,
    pub cumulative_lost: i32,
    pub extended_highest_sequence: u32,
    pub jitter: u32,
    pub last_sender_report: u32,
    pub delay_since_last_sender_report: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcpReceiverReport {
    pub ssrc: u32,
    pub reports: Vec<RtcpReportBlock>,
}

impl RtcpReceiverReport {
    pub fn decode(bytes: &[u8]) -> Result<Self, RtpError> {
        if bytes.len() < 8 || bytes[0] >> 6 != 2 || bytes[1] != RTCP_RECEIVER_REPORT_TYPE {
            return Err(RtpError::InvalidRtcpPacket);
        }
        let count = usize::from(bytes[0] & 0x1f);
        if count > 31 {
            return Err(RtpError::InvalidRtcpPacket);
        }
        let length = (usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) + 1)
            .checked_mul(4)
            .ok_or(RtpError::InvalidRtcpPacket)?;
        let expected = 8usize
            .checked_add(count.checked_mul(24).ok_or(RtpError::InvalidRtcpPacket)?)
            .ok_or(RtpError::InvalidRtcpPacket)?;
        if length != expected || bytes.len() != expected {
            return Err(RtpError::InvalidRtcpPacket);
        }
        let ssrc = u32::from_be_bytes(
            bytes[4..8]
                .try_into()
                .map_err(|_| RtpError::InvalidRtcpPacket)?,
        );
        let mut reports = Vec::with_capacity(count);
        let mut offset = 8;
        for _ in 0..count {
            let source_ssrc = u32::from_be_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| RtpError::InvalidRtcpPacket)?,
            );
            let fraction_lost = bytes[offset + 4];
            let raw_lost = (i32::from(bytes[offset + 5]) << 16)
                | (i32::from(bytes[offset + 6]) << 8)
                | i32::from(bytes[offset + 7]);
            let cumulative_lost = if raw_lost & 0x0080_0000 != 0 {
                raw_lost | !0x00ff_ffff
            } else {
                raw_lost
            };
            let extended_highest_sequence = u32::from_be_bytes(
                bytes[offset + 8..offset + 12]
                    .try_into()
                    .map_err(|_| RtpError::InvalidRtcpPacket)?,
            );
            let jitter = u32::from_be_bytes(
                bytes[offset + 12..offset + 16]
                    .try_into()
                    .map_err(|_| RtpError::InvalidRtcpPacket)?,
            );
            let last_sender_report = u32::from_be_bytes(
                bytes[offset + 16..offset + 20]
                    .try_into()
                    .map_err(|_| RtpError::InvalidRtcpPacket)?,
            );
            let delay_since_last_sender_report = u32::from_be_bytes(
                bytes[offset + 20..offset + 24]
                    .try_into()
                    .map_err(|_| RtpError::InvalidRtcpPacket)?,
            );
            reports.push(RtcpReportBlock {
                source_ssrc,
                fraction_lost,
                cumulative_lost,
                extended_highest_sequence,
                jitter,
                last_sender_report,
                delay_since_last_sender_report,
            });
            offset += 24;
        }
        Ok(Self { ssrc, reports })
    }
}

fn ntp_timestamp(time: SystemTime) -> u64 {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = duration.as_secs().wrapping_add(2_208_988_800);
    let fraction = ((duration.subsec_nanos() as u128) << 32) / 1_000_000_000u128;
    (seconds << 32) | fraction as u64
}

#[derive(Debug, Clone)]
pub struct RtpSenderConfig {
    pub packetizer: RtpPacketizerConfig,
    pub rtcp_interval: Duration,
    pub cname: String,
}

impl Default for RtpSenderConfig {
    fn default() -> Self {
        Self {
            packetizer: RtpPacketizerConfig::default(),
            rtcp_interval: Duration::from_secs(5),
            cname: "yukkios".to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpSenderStats {
    pub chunks: u64,
    pub packets: u64,
    pub payload_octets: u64,
}

pub async fn send_rtp_subscription(
    mut subscription: Subscription,
    rtp_socket: Arc<UdpSocket>,
    rtp_destination: SocketAddr,
    rtcp: Option<(Arc<UdpSocket>, SocketAddr)>,
    config: RtpSenderConfig,
) -> Result<RtpSenderStats, RtpError> {
    if rtcp.is_some()
        && (config.rtcp_interval.is_zero() || config.cname.is_empty() || config.cname.len() > 255)
    {
        return Err(RtpError::InvalidRtcpConfiguration);
    }
    let mut packetizer = RtpPacketizer::new(config.packetizer)?;
    let mut stats = RtpSenderStats::default();
    let mut last_report = Instant::now();
    loop {
        match subscription.next_chunk()? {
            SubscriptionRead::Chunk(chunk) => {
                let encoded_len = chunk.payload.len() as u64;
                for packet in packetizer.packetize(&chunk)? {
                    let sent = rtp_socket.send_to(&packet, rtp_destination).await?;
                    if sent != packet.len() {
                        return Err(RtpError::PartialDatagram);
                    }
                    stats.packets = stats.packets.saturating_add(1);
                }
                stats.chunks = stats.chunks.saturating_add(1);
                stats.payload_octets = stats.payload_octets.saturating_add(encoded_len);
                subscription.acknowledge_through(chunk.sequence_no)?;
                if let Some((socket, destination)) = &rtcp {
                    if last_report.elapsed() >= config.rtcp_interval {
                        let report = packetizer.sender_report(&config.cname, SystemTime::now())?;
                        let sent = socket.send_to(&report, destination).await?;
                        if sent != report.len() {
                            return Err(RtpError::PartialDatagram);
                        }
                        last_report = Instant::now();
                    }
                }
            }
            SubscriptionRead::Waiting => sleep(Duration::from_millis(10)).await,
            SubscriptionRead::Finished => {
                if let Some((socket, destination)) = &rtcp {
                    let report = packetizer.sender_report(&config.cname, SystemTime::now())?;
                    let sent = socket.send_to(&report, destination).await?;
                    if sent != report.len() {
                        return Err(RtpError::PartialDatagram);
                    }
                }
                return Ok(stats);
            }
            SubscriptionRead::Lagged => return Err(RtpError::SubscriptionLagged),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_codec::{MediaStreamMetadata, MediaType};
    use crate::{
        media_codec::LiveMediaStreams, media_codec::MediaStreamConfig,
        stream_registry::StreamRegistry,
    };
    use tokio::net::UdpSocket;

    fn sample_chunk(payload_len: usize) -> MediaChunk {
        MediaChunk {
            stream_id: "cam-1".into(),
            media_type: MediaType::Video,
            codec: "raw".into(),
            sequence_no: 7,
            timestamp_ms: 1_000,
            is_keyframe: true,
            payload: (0..payload_len).map(|n| (n % 251) as u8).collect(),
        }
    }

    #[test]
    fn rtp_rfc3550_header_roundtrip_and_rejects_malformed_lengths() {
        let packet = RtpPacket {
            marker: true,
            payload_type: 96,
            sequence_number: 0x1234,
            timestamp: 0x0102_0304,
            ssrc: 0xaabb_ccdd,
            csrc: vec![],
            extension: None,
            padding_bytes: 0,
            payload: vec![0x11, 0x22, 0x33],
        };
        let expected = [
            0x80, 0xe0, 0x12, 0x34, 0x01, 0x02, 0x03, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22,
            0x33,
        ];
        assert_eq!(packet.encode(1200).unwrap(), expected.to_vec());
        assert_eq!(RtpPacket::decode(&expected, 1200).unwrap(), packet);
        assert!(RtpPacket::decode(&expected[..11], 1200).is_err());
        let mut bad_version = expected;
        bad_version[0] = 0x40;
        assert!(matches!(
            RtpPacket::decode(&bad_version, 1200),
            Err(RtpError::UnsupportedRtpVersion)
        ));
    }

    #[test]
    fn rtp_extension_padding_and_fragment_bounds_are_checked() {
        let packet = RtpPacket {
            marker: false,
            payload_type: 100,
            sequence_number: 3,
            timestamp: 9,
            ssrc: 4,
            csrc: vec![1, 2],
            extension: Some(RtpHeaderExtension {
                profile: 0xBEDE,
                data: vec![1, 2, 3, 4],
            }),
            padding_bytes: 4,
            payload: vec![5, 6, 7],
        };
        let wire = packet.encode(1200).unwrap();
        assert_eq!(RtpPacket::decode(&wire, 1200).unwrap(), packet);
        assert!(YkrfFragment::decode(&[0; 20]).is_err());
        let shared_fragment = YkrfFragment {
            frame_offset: 8,
            frame_length: 11,
            payload: vec![1, 2, 3],
        };
        assert_eq!(
            shared_fragment.encode().unwrap(),
            vec![
                0x59, 0x4b, 0x52, 0x46, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00,
                0x00, 0x0b, 0x01, 0x02, 0x03,
            ]
        );
        assert_eq!(
            YkrfFragment::decode(&shared_fragment.encode().unwrap()).unwrap(),
            shared_fragment
        );
        assert!(YkrfFragment {
            frame_offset: 8,
            frame_length: 9,
            payload: vec![1, 2]
        }
        .encode()
        .is_err());
    }

    #[test]
    fn ykrf_packetizer_fragments_ykmc_and_wraps_sequence_numbers() {
        let chunk = sample_chunk(4096);
        let mut packetizer = RtpPacketizer::new(RtpPacketizerConfig {
            initial_sequence: u16::MAX - 1,
            max_datagram_bytes: 256,
            ..Default::default()
        })
        .unwrap();
        let packets = packetizer.packetize(&chunk).unwrap();
        assert!(packets.len() > 1);
        let decoded = packets
            .iter()
            .map(|raw| RtpPacket::decode(raw, 256).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(decoded[0].sequence_number, u16::MAX - 1);
        assert_eq!(decoded[0].timestamp, 90_000);
        assert_eq!(decoded[1].sequence_number, u16::MAX);
        assert_eq!(decoded[2].sequence_number, 0);
        assert!(decoded.last().unwrap().marker);
        assert!(decoded[..decoded.len() - 1].iter().all(|p| !p.marker));
        let fragments = decoded
            .iter()
            .map(|p| YkrfFragment::decode(&p.payload).unwrap())
            .collect::<Vec<_>>();
        let mut frame = vec![0u8; fragments[0].frame_length as usize];
        for fragment in fragments {
            let start = fragment.frame_offset as usize;
            frame[start..start + fragment.payload.len()].copy_from_slice(&fragment.payload);
        }
        assert_eq!(MediaChunk::decode(&frame).unwrap(), chunk);
    }

    #[test]
    fn ykrf_reassembler_handles_reordering_and_exact_duplicate_packets() {
        let chunk = sample_chunk(4096);
        let mut packetizer = RtpPacketizer::new(RtpPacketizerConfig {
            max_datagram_bytes: 256,
            ..Default::default()
        })
        .unwrap();
        let packets = packetizer.packetize(&chunk).unwrap();
        let decoded = packets
            .iter()
            .map(|wire| RtpPacket::decode(wire, 256).unwrap())
            .collect::<Vec<_>>();
        let mut reassembler = YkrfReassembler::new(RTP_DEFAULT_MAX_REASSEMBLY_FRAME_BYTES).unwrap();

        assert!(reassembler
            .push_packet(decoded.last().unwrap())
            .unwrap()
            .is_none());
        assert!(reassembler
            .push_packet(decoded.last().unwrap())
            .unwrap()
            .is_none());
        let mut completed = None;
        for packet in decoded[..decoded.len() - 1].iter().rev() {
            let result = reassembler.push_packet(packet).unwrap();
            if result.is_some() {
                completed = result;
            }
        }
        let frame = completed.expect("out-of-order fragments complete the frame");
        assert_eq!(MediaChunk::decode(&frame).unwrap(), chunk);
    }

    #[test]
    fn ykrf_reassembler_rejects_overlap_interleaving_and_oversize() {
        let mut reassembler = YkrfReassembler::new(64).unwrap();
        let packet = |sequence_number, timestamp, offset, payload: &[u8], marker| RtpPacket {
            marker,
            payload_type: 96,
            sequence_number,
            timestamp,
            ssrc: 7,
            csrc: Vec::new(),
            extension: None,
            padding_bytes: 0,
            payload: YkrfFragment {
                frame_offset: offset,
                frame_length: 8,
                payload: payload.to_vec(),
            }
            .encode()
            .unwrap(),
        };

        assert!(reassembler
            .push_packet(&packet(1, 100, 0, &[1, 2, 3, 4], false))
            .unwrap()
            .is_none());
        assert!(matches!(
            reassembler.push_packet(&packet(2, 100, 2, &[3, 4, 5, 6], false)),
            Err(RtpError::FragmentOverlap)
        ));
        assert!(matches!(
            reassembler.push_packet(&packet(3, 101, 4, &[5, 6, 7, 8], true)),
            Err(RtpError::InconsistentFrame)
        ));

        let mut oversized = packet(4, 100, 0, &[1, 2, 3, 4], false);
        oversized.payload = YkrfFragment {
            frame_offset: 0,
            frame_length: 65,
            payload: vec![1],
        }
        .encode()
        .unwrap();
        assert!(matches!(
            reassembler.push_packet(&oversized),
            Err(RtpError::FrameTooLarge)
        ));

        // A repeated sequence number may only retransmit identical fragment bytes.
        let conflict = packet(1, 100, 0, &[9, 2, 3, 4], false);
        assert!(matches!(
            reassembler.push_packet(&conflict),
            Err(RtpError::ConflictingDuplicate)
        ));
    }

    #[test]
    fn rtcp_sender_report_is_compound_and_receiver_report_rejects_bad_lengths() {
        let report = RtcpSenderReport {
            ssrc: 7,
            ntp_timestamp: 0x1234_5678_9abc_def0,
            rtp_timestamp: 9,
            packet_count: 10,
            octet_count: 11,
            cname: "node-a".into(),
        };
        let bytes = report.encode_compound().unwrap();
        let expected = vec![
            0x80, 200, 0, 6, 0, 0, 0, 7, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0, 0, 0,
            9, 0, 0, 0, 10, 0, 0, 0, 11, 0x81, 202, 0, 4, 0, 0, 0, 7, 1, 6, b'n', b'o', b'd', b'e',
            b'-', b'a', 0, 0, 0, 0,
        ];
        assert_eq!(bytes, expected);
        assert_eq!(
            RtcpReceiverReport::decode(&[0x80, RTCP_RECEIVER_REPORT_TYPE, 0, 1, 0, 0, 0, 7])
                .unwrap()
                .ssrc,
            7
        );
        assert!(
            RtcpReceiverReport::decode(&[0x80, RTCP_RECEIVER_REPORT_TYPE, 0, 2, 0, 0, 0, 7])
                .is_err()
        );

        let receiver_report = [
            0x81,
            RTCP_RECEIVER_REPORT_TYPE,
            0,
            7,
            0,
            0,
            0,
            7,
            0,
            0,
            0,
            8,
            5,
            0xff,
            0xff,
            0xfe,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            12,
            0,
            0,
            0,
            13,
            0,
            0,
            0,
            14,
        ];
        let decoded_rr = RtcpReceiverReport::decode(&receiver_report).unwrap();
        assert_eq!(decoded_rr.ssrc, 7);
        assert_eq!(decoded_rr.reports.len(), 1);
        assert_eq!(decoded_rr.reports[0].cumulative_lost, -2);
        assert_eq!(decoded_rr.reports[0].jitter, 12);
    }

    #[tokio::test]
    async fn sender_emits_rtp_and_rtcp_to_loopback_udp_sockets() {
        let streams = Arc::new(LiveMediaStreams::new(MediaStreamConfig::default()).unwrap());
        streams
            .open_stream(MediaStreamMetadata {
                stream_id: "cam-1".into(),
                media_type: MediaType::Video,
                codec: "raw".into(),
            })
            .unwrap();
        let mut initial_chunk = sample_chunk(32);
        initial_chunk.sequence_no = 0;
        streams.append_chunk("cam-1", initial_chunk).unwrap();
        streams.close_stream("cam-1").unwrap();
        let registry = StreamRegistry::new("node-a", streams).unwrap();
        let subscription = registry.tune_in("cam-1", 0).unwrap();

        let rtp_rx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let rtcp_rx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let rtp_tx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let rtcp_tx = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let rtp_addr = rtp_rx.local_addr().unwrap();
        let rtcp_addr = rtcp_rx.local_addr().unwrap();
        let task = tokio::spawn(send_rtp_subscription(
            subscription,
            rtp_tx,
            rtp_addr,
            Some((rtcp_tx, rtcp_addr)),
            RtpSenderConfig {
                rtcp_interval: Duration::from_millis(1),
                ..Default::default()
            },
        ));
        let mut datagram = vec![0; 1200];
        let received =
            tokio::time::timeout(Duration::from_secs(3), rtp_rx.recv_from(&mut datagram))
                .await
                .unwrap()
                .unwrap()
                .0;
        assert!(received > RTP_HEADER_BYTES);
        assert_eq!(
            RtpPacket::decode(&datagram[..received], 1200)
                .unwrap()
                .payload_type,
            96
        );
        let report_len =
            tokio::time::timeout(Duration::from_secs(3), rtcp_rx.recv_from(&mut datagram))
                .await
                .unwrap()
                .unwrap()
                .0;
        assert!(report_len >= 28);
        assert_eq!(datagram[1], RTCP_SENDER_REPORT_TYPE);
        assert_eq!(task.await.unwrap().unwrap().chunks, 1);
    }
}
