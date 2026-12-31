//! Cast Streaming RTP packetizer, parser, and NACK retransmission ring.
//!
//! Cast Streaming (`"rtpProfile": "cast"`) places a 7-byte Cast header right after the 12-byte
//! RFC 3550 RTP header (`V=2, P=0, X=0, CC=0`), optionally followed on `packet_id == 0` by the
//! 4-byte `kAdaptiveLatency` playout-delay extension (`0x0402` + `u16` ms). Retransmissions keep
//! their original RTP sequence number so the receiver's packet table deduplicates cleanly.

use std::collections::VecDeque;

/// Dynamic RTP payload type offered for Cast video streams.
pub const VIDEO_PAYLOAD_TYPE: u8 = 96;
/// Dynamic RTP payload type offered for Cast Opus audio streams.
pub const AUDIO_PAYLOAD_TYPE: u8 = 127;

/// Cast video RTP clock rate (90 kHz).
pub const VIDEO_CLOCK_HZ: u32 = 90_000;
/// Cast Opus audio RTP clock rate (48 kHz).
pub const AUDIO_CLOCK_HZ: u32 = 48_000;

/// Safe UDP payload ceiling under a 1500-byte Wi-Fi MTU (20B IPv4 + 8B UDP + headroom).
pub const DEFAULT_MAX_PACKET_BYTES: usize = 1380;

/// Sentinel `packet_id` in RTCP `CAST` feedback requesting every packet of a frame.
pub const ALL_PACKETS_LOST: u16 = 0xFFFF;

const RTP_FIXED_HEADER_LEN: usize = 12;
const CAST_BASE_HEADER_LEN: usize = 7;
/// `ext_type = 1` (`kAdaptiveLatency`) in the upper 6 bits, `ext_size = 2` in the lower 10 bits.
const ADAPTIVE_LATENCY_HEADER: u16 = (1 << 10) | 2;

const FLAG_KEY_FRAME: u8 = 0x80;
const FLAG_HAS_REF_FRAME: u8 = 0x40;

/// Per-frame metadata written into each Cast RTP packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    pub frame_id: u32,
    pub ref_frame_id: u32,
    pub rtp_timestamp: u32,
    pub is_key_frame: bool,
    pub new_playout_delay_ms: Option<u16>,
}

/// Stateful RTP packetizer for one media stream (video or audio).
#[derive(Debug)]
pub struct CastRtpPacketizer {
    ssrc: u32,
    payload_type: u8,
    max_packet_bytes: usize,
    seq: u16,
    sent_packets: u32,
    sent_octets: u32,
}

impl CastRtpPacketizer {
    pub fn new(ssrc: u32, payload_type: u8, max_packet_bytes: usize) -> Self {
        let max_packet_bytes = max_packet_bytes.max(64);
        Self {
            ssrc,
            payload_type: payload_type & 0x7F,
            max_packet_bytes,
            seq: 0,
            sent_packets: 0,
            sent_octets: 0,
        }
    }

    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Cumulative RTP packets emitted (excluding NACK retransmissions, or including if noted).
    pub fn sent_packets(&self) -> u32 {
        self.sent_packets
    }

    /// Cumulative media payload octets emitted (for RTCP Sender Reports).
    pub fn sent_octets(&self) -> u32 {
        self.sent_octets
    }

    /// Slice one AES-CTR encrypted frame into Cast RTP datagrams.
    pub fn packetize(&mut self, meta: FrameMeta, encrypted_payload: &[u8]) -> Vec<Vec<u8>> {
        let base_hdr = RTP_FIXED_HEADER_LEN + CAST_BASE_HEADER_LEN;
        let first_ext = if meta.new_playout_delay_ms.is_some() { 4 } else { 0 };
        let first_cap = self.max_packet_bytes - base_hdr - first_ext;
        let rest_cap = self.max_packet_bytes - base_hdr;

        let total_packets = if encrypted_payload.len() <= first_cap {
            1
        } else {
            let rem = encrypted_payload.len() - first_cap;
            1 + rem.div_ceil(rest_cap)
        };
        let max_packet_id = u16::try_from(total_packets - 1).expect("frame exceeds 65536 packets");

        let mut packets = Vec::with_capacity(total_packets);
        let mut offset = 0usize;
        for pkt_idx in 0..total_packets {
            let packet_id = pkt_idx as u16;
            let is_last = packet_id == max_packet_id;
            let delay_ext = if packet_id == 0 {
                meta.new_playout_delay_ms
            } else {
                None
            };
            let cap = if delay_ext.is_some() { first_cap } else { rest_cap };
            let take = (encrypted_payload.len() - offset).min(cap);
            let slice = &encrypted_payload[offset..offset + take];
            offset += take;

            let hdr_len = base_hdr + if delay_ext.is_some() { 4 } else { 0 };
            let mut pkt = Vec::with_capacity(hdr_len + slice.len());

            // 12-byte RFC 3550 RTP header.
            pkt.push(0x80);
            pkt.push(self.payload_type | if is_last { 0x80 } else { 0x00 });
            pkt.extend_from_slice(&self.seq.to_be_bytes());
            pkt.extend_from_slice(&meta.rtp_timestamp.to_be_bytes());
            pkt.extend_from_slice(&self.ssrc.to_be_bytes());
            self.seq = self.seq.wrapping_add(1);

            // 7-byte Cast header (`is_key`, `has_ref`, extension count, frame/packet/ref IDs).
            let ext_count = u8::from(delay_ext.is_some());
            let flags = (if meta.is_key_frame { FLAG_KEY_FRAME } else { 0 })
                | FLAG_HAS_REF_FRAME
                | (ext_count & 0x3F);
            pkt.push(flags);
            pkt.push((meta.frame_id & 0xFF) as u8);
            pkt.extend_from_slice(&packet_id.to_be_bytes());
            pkt.extend_from_slice(&max_packet_id.to_be_bytes());
            pkt.push((meta.ref_frame_id & 0xFF) as u8);

            if let Some(delay_ms) = delay_ext {
                pkt.extend_from_slice(&ADAPTIVE_LATENCY_HEADER.to_be_bytes());
                pkt.extend_from_slice(&delay_ms.to_be_bytes());
            }

            pkt.extend_from_slice(slice);
            self.sent_packets = self.sent_packets.wrapping_add(1);
            self.sent_octets = self.sent_octets.wrapping_add(slice.len() as u32);
            packets.push(pkt);
        }
        packets
    }
}

/// Decoded header and payload slice of one Cast RTP datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedCastRtp<'a> {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence_number: u16,
    pub rtp_timestamp: u32,
    pub ssrc: u32,
    pub is_key_frame: bool,
    pub frame_id_u8: u8,
    pub packet_id: u16,
    pub max_packet_id: u16,
    pub ref_frame_id_u8: u8,
    pub new_playout_delay_ms: Option<u16>,
    pub payload: &'a [u8],
}

/// Parse a Cast RTP datagram (used by unit tests and mock receivers).
pub fn parse_cast_rtp(buf: &[u8]) -> Option<ParsedCastRtp<'_>> {
    if buf.len() < RTP_FIXED_HEADER_LEN + 6 {
        return None;
    }
    if (buf[0] >> 6) != 2 {
        return None;
    }
    let csrc_len = usize::from(buf[0] & 0x0F) * 4;
    let marker = (buf[1] & 0x80) != 0;
    let payload_type = buf[1] & 0x7F;
    let sequence_number = u16::from_be_bytes([buf[2], buf[3]]);
    let rtp_timestamp = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ssrc = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);

    let mut pos = RTP_FIXED_HEADER_LEN + csrc_len;
    if buf.len() < pos + 6 {
        return None;
    }
    let flags = buf[pos];
    let is_key_frame = (flags & FLAG_KEY_FRAME) != 0;
    let has_ref = (flags & FLAG_HAS_REF_FRAME) != 0;
    let ext_count = usize::from(flags & 0x3F);
    let frame_id_u8 = buf[pos + 1];
    let packet_id = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
    let max_packet_id = u16::from_be_bytes([buf[pos + 4], buf[pos + 5]]);
    pos += 6;
    if packet_id > max_packet_id {
        return None;
    }
    let ref_frame_id_u8 = if has_ref {
        let &r = buf.get(pos)?;
        pos += 1;
        r
    } else if is_key_frame {
        frame_id_u8
    } else {
        frame_id_u8.wrapping_sub(1)
    };

    let mut new_playout_delay_ms = None;
    for _ in 0..ext_count {
        let hdr = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
        pos += 2;
        let ext_type = hdr >> 10;
        let ext_len = usize::from(hdr & 0x03FF);
        let data = buf.get(pos..pos + ext_len)?;
        pos += ext_len;
        if ext_type == 1 && ext_len == 2 {
            new_playout_delay_ms = Some(u16::from_be_bytes([data[0], data[1]]));
        }
    }

    Some(ParsedCastRtp {
        marker,
        payload_type,
        sequence_number,
        rtp_timestamp,
        ssrc,
        is_key_frame,
        frame_id_u8,
        packet_id,
        max_packet_id,
        ref_frame_id_u8,
        new_playout_delay_ms,
        payload: &buf[pos..],
    })
}

struct StoredFrame {
    frame_id: u32,
    packets: Vec<Vec<u8>>,
}

/// Bounded per-stream ring of recent RTP packets for RTCP `CAST` NACK retransmission.
pub struct RetransmitRing {
    capacity: usize,
    frames: VecDeque<StoredFrame>,
}

impl RetransmitRing {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            frames: VecDeque::with_capacity(capacity),
        }
    }

    /// Insert `packets` for `frame_id`, evicting the oldest frame if at capacity.
    pub fn insert(&mut self, frame_id: u32, packets: Vec<Vec<u8>>) {
        if self.frames.len() == self.capacity {
            self.frames.pop_front();
        }
        self.frames.push_back(StoredFrame { frame_id, packets });
    }

    /// Drop every buffered frame acknowledged through `acked_frame_id` (inclusive).
    pub fn ack_through(&mut self, acked_frame_id: u32) {
        while self
            .frames
            .front()
            .is_some_and(|f| f.frame_id <= acked_frame_id)
        {
            self.frames.pop_front();
        }
    }

    /// Number of unacknowledged frames currently retained.
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Look up packets to retransmit for `frame_id`. `all_packets` sends the whole frame.
    pub fn packets_for<'a>(
        &'a self,
        frame_id: u32,
        all_packets: bool,
        packet_ids: &[u16],
    ) -> Vec<&'a [u8]> {
        let Some(stored) = self.frames.iter().find(|f| f.frame_id == frame_id) else {
            return Vec::new();
        };
        if all_packets {
            return stored.packets.iter().map(Vec::as_slice).collect();
        }
        packet_ids
            .iter()
            .filter_map(|&pid| stored.packets.get(usize::from(pid)).map(Vec::as_slice))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_packet_frame_carries_adaptive_latency_on_first_packet_and_marker_on_last() {
        let mut p = CastRtpPacketizer::new(0x1122_3344, VIDEO_PAYLOAD_TYPE, 200);
        let payload: Vec<u8> = (0..450u16).map(|i| (i & 0xFF) as u8).collect();
        let pkts = p.packetize(
            FrameMeta {
                frame_id: 258,
                ref_frame_id: 257,
                rtp_timestamp: 90_000,
                is_key_frame: false,
                new_playout_delay_ms: Some(60),
            },
            &payload,
        );
        assert_eq!(pkts.len(), 3);
        let mut reassembled = Vec::new();
        for (idx, wire) in pkts.iter().enumerate() {
            assert!(wire.len() <= 200);
            let parsed = parse_cast_rtp(wire).unwrap();
            assert_eq!(parsed.ssrc, 0x1122_3344);
            assert_eq!(parsed.payload_type, VIDEO_PAYLOAD_TYPE);
            assert_eq!(parsed.sequence_number, idx as u16);
            assert_eq!(parsed.frame_id_u8, 2);
            assert_eq!(parsed.ref_frame_id_u8, 1);
            assert_eq!(parsed.packet_id, idx as u16);
            assert_eq!(parsed.max_packet_id, 2);
            assert_eq!(parsed.marker, idx == 2);
            assert_eq!(parsed.new_playout_delay_ms, (idx == 0).then_some(60));
            reassembled.extend_from_slice(parsed.payload);
        }
        assert_eq!(reassembled, payload);
        assert_eq!(p.sent_packets(), 3);
        assert_eq!(p.sent_octets(), 450);
    }

    #[test]
    fn retransmit_ring_serves_selective_and_full_nacks_and_evicts_on_ack() {
        let mut ring = RetransmitRing::new(4);
        ring.insert(10, vec![vec![1], vec![2], vec![3]]);
        ring.insert(11, vec![vec![4], vec![5]]);
        assert_eq!(ring.packets_for(10, false, &[0, 2]), vec![&[1][..], &[3][..]]);
        assert_eq!(ring.packets_for(11, true, &[]), vec![&[4][..], &[5][..]]);
        ring.ack_through(10);
        assert!(ring.packets_for(10, true, &[]).is_empty());
        assert_eq!(ring.len(), 1);
    }
}
