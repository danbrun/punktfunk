//! Cast Streaming RTCP Sender Reports (`PT = 200`) and receiver feedback parser.
//!
//! [`SharedClock`] anchors the video (`90_000` Hz) and Opus audio (`48_000` Hz) RTP clocks to
//! one shared capture/wall origin so periodic Sender Reports hold audio/video lip-sync on the
//! receiver. [`parse_compound_rtcp`] decodes Receiver Reports (`PT = 201`), PLI/FIR keyframe
//! asks (`PT = 206, FMT = 1/4`), and `"CAST"` ACK/NACK feedback (`PT = 206, FMT = 15`).

use crate::rtp::ALL_PACKETS_LOST;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds between the NTP epoch (1900-01-01) and the UNIX epoch (1970-01-01).
pub const NTP_UNIX_OFFSET_SECS: u64 = 2_208_988_800;

const RTCP_PT_SR: u8 = 200;
const RTCP_PT_RR: u8 = 201;
const RTCP_PT_PSFB: u8 = 206;
const CAST_MAGIC: [u8; 4] = *b"CAST";

#[derive(Clone, Copy, Debug)]
struct PtsAnchor {
    pts_ns: u64,
    unix_ns: u64,
}

/// Shared media/wall clock correlating video and audio RTP timestamps in RTCP Sender Reports.
///
/// RTP tick zero is the wall time the clock was made, so a Sender Report can go out before any
/// media. The first media `pts_ns` is pinned to the wall time it was mapped at; later ones follow
/// it by their `pts_ns` distance.
#[derive(Debug)]
pub struct SharedClock {
    base_unix_ns: u64,
    pts_anchor: Mutex<Option<PtsAnchor>>,
}

impl Default for SharedClock {
    fn default() -> Self {
        Self::with_base(unix_now_ns())
    }
}

impl SharedClock {
    pub fn new() -> Self {
        Self::default()
    }

    /// A clock whose RTP tick zero is `base_unix_ns`.
    pub fn with_base(base_unix_ns: u64) -> Self {
        Self {
            base_unix_ns,
            pts_anchor: Mutex::new(None),
        }
    }

    /// Map a media `pts_ns` onto `clock_hz` RTP ticks, pinning the first one to `now_unix_ns`.
    pub fn pts_to_rtp(&self, pts_ns: u64, now_unix_ns: u64, clock_hz: u32) -> u32 {
        let mut slot = self.pts_anchor.lock().unwrap_or_else(|e| e.into_inner());
        let anchor = *slot.get_or_insert(PtsAnchor {
            pts_ns,
            unix_ns: now_unix_ns,
        });
        let wall_ns = i128::from(anchor.unix_ns) - i128::from(self.base_unix_ns)
            + i128::from(pts_ns)
            - i128::from(anchor.pts_ns);
        ((wall_ns * i128::from(clock_hz)).div_euclid(1_000_000_000)) as u32
    }

    /// Whether a media `pts_ns` has been mapped yet.
    pub fn media_started(&self) -> bool {
        self.pts_anchor
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Compute `(ntp_secs, ntp_frac, rtp_timestamp)` at `now_unix_ns` for `clock_hz`.
    pub fn sr_timestamps(&self, now_unix_ns: u64, clock_hz: u32) -> Option<(u32, u32, u32)> {
        let unix_secs = now_unix_ns / 1_000_000_000;
        let sub_ns = now_unix_ns % 1_000_000_000;
        let ntp_secs = unix_secs.wrapping_add(NTP_UNIX_OFFSET_SECS) as u32;
        let ntp_frac = ((sub_ns << 32) / 1_000_000_000) as u32;
        let elapsed_ns = i128::from(now_unix_ns) - i128::from(self.base_unix_ns);
        let rtp_ts = ((elapsed_ns * i128::from(clock_hz)).div_euclid(1_000_000_000)) as u32;
        Some((ntp_secs, ntp_frac, rtp_ts))
    }
}

/// Current UNIX wall time in nanoseconds.
pub fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Serialize a 28-byte RFC 3550 RTCP Sender Report (`PT = 200, RC = 0`).
pub fn build_sender_report(
    sender_ssrc: u32,
    ntp_secs: u32,
    ntp_frac: u32,
    rtp_timestamp: u32,
    packet_count: u32,
    octet_count: u32,
) -> [u8; 28] {
    let mut out = [0u8; 28];
    out[0] = 0x80;
    out[1] = RTCP_PT_SR;
    out[2..4].copy_from_slice(&6u16.to_be_bytes());
    out[4..8].copy_from_slice(&sender_ssrc.to_be_bytes());
    out[8..12].copy_from_slice(&ntp_secs.to_be_bytes());
    out[12..16].copy_from_slice(&ntp_frac.to_be_bytes());
    out[16..20].copy_from_slice(&rtp_timestamp.to_be_bytes());
    out[20..24].copy_from_slice(&packet_count.to_be_bytes());
    out[24..28].copy_from_slice(&octet_count.to_be_bytes());
    out
}

/// Missing packets reported for one incomplete frame in an RTCP `"CAST"` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NackRequest {
    pub frame_id: u32,
    pub all_packets: bool,
    pub packet_ids: Vec<u16>,
}

/// Parsed `"CAST"` feedback block for one media SSRC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastFeedback {
    pub media_ssrc: u32,
    /// Highest contiguous `FrameId` completely received and reassembled when `Some`.
    pub acked_frame_id: Option<u32>,
    pub playout_delay_ms: u16,
    pub nacks: Vec<NackRequest>,
}

/// Parsed RFC 3550 Receiver Report block (`PT = 201`) for one sender SSRC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiverReportBlock {
    pub media_ssrc: u32,
    pub fraction_lost: u8,
    pub lsr: u32,
    pub dlsr: u32,
}

/// Aggregated events extracted from one compound RTCP datagram from the receiver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RtcpFeedback {
    pub pli_ssrcs: Vec<u32>,
    pub cast: Vec<CastFeedback>,
    pub rr_blocks: Vec<ReceiverReportBlock>,
    pub fraction_lost: Option<u8>,
}

/// Expand an 8-bit Cast `FrameId` against the sender's latest 32-bit `FrameId` for that stream.
pub fn expand_frame_id(wire_u8: u8, reference: u32) -> Option<u32> {
    let delta = wire_u8.wrapping_sub((reference & 0xFF) as u8) as i8;
    let expanded = i64::from(reference) + i64::from(delta);
    u32::try_from(expanded).ok()
}

/// Parse a compound RTCP packet sent by a Cast Streaming receiver.
pub fn parse_compound_rtcp(
    mut buf: &[u8],
    video_ssrc: u32,
    latest_video_frame: Option<u32>,
    audio_ssrc: u32,
    latest_audio_frame: Option<u32>,
) -> RtcpFeedback {
    let mut out = RtcpFeedback::default();
    while buf.len() >= 4 {
        let first = buf[0];
        if (first >> 6) != 2 {
            break;
        }
        let fmt_or_rc = first & 0x1F;
        let pt = buf[1];
        let words = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        let pkt_len = (words + 1) * 4;
        if buf.len() < pkt_len {
            break;
        }
        let pkt = &buf[..pkt_len];
        buf = &buf[pkt_len..];

        match pt {
            RTCP_PT_RR => {
                // 8-byte RR header + `rc` * 24-byte report blocks.
                let mut pos = 8usize;
                for _ in 0..usize::from(fmt_or_rc) {
                    let Some(block) = pkt.get(pos..pos + 24) else {
                        break;
                    };
                    pos += 24;
                    let media_ssrc = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
                    let fraction_lost = block[4];
                    let lsr = u32::from_be_bytes([block[16], block[17], block[18], block[19]]);
                    let dlsr = u32::from_be_bytes([block[20], block[21], block[22], block[23]]);
                    out.fraction_lost = out.fraction_lost.or(Some(fraction_lost));
                    out.rr_blocks.push(ReceiverReportBlock {
                        media_ssrc,
                        fraction_lost,
                        lsr,
                        dlsr,
                    });
                }
            }
            RTCP_PT_PSFB if (fmt_or_rc == 1 || fmt_or_rc == 4) && pkt.len() >= 12 => {
                let media_ssrc = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                if !out.pli_ssrcs.contains(&media_ssrc) {
                    out.pli_ssrcs.push(media_ssrc);
                }
            }
            RTCP_PT_PSFB if fmt_or_rc == 15 && pkt.len() >= 20 && pkt[12..16] == CAST_MAGIC => {
                let media_ssrc = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
                let reference = if media_ssrc == video_ssrc {
                    latest_video_frame
                } else if media_ssrc == audio_ssrc {
                    latest_audio_frame
                } else {
                    None
                };
                let last_u8 = pkt[16];
                let num_loss = usize::from(pkt[17]);
                let playout_delay_ms = u16::from_be_bytes([pkt[18], pkt[19]]);
                let acked_frame_id = reference.and_then(|r| {
                    // `0xFF` before frame 0 is ACKed means "nothing received yet" (`FrameId::first() - 1`).
                    if r < 128 && last_u8 == 0xFF {
                        None
                    } else {
                        expand_frame_id(last_u8, r).filter(|&id| id <= r)
                    }
                });

                let mut nacks = Vec::new();
                let mut pos = 20usize;
                for _ in 0..num_loss {
                    let Some(entry) = pkt.get(pos..pos + 4) else {
                        break;
                    };
                    pos += 4;
                    let lost_u8 = entry[0];
                    let base_pid = u16::from_be_bytes([entry[1], entry[2]]);
                    let bitmask = entry[3];
                    let Some(frame_id) = reference
                        .and_then(|r| expand_frame_id(lost_u8, r))
                        .filter(|&id| acked_frame_id.is_none_or(|ack| id > ack))
                    else {
                        continue;
                    };
                    if base_pid == ALL_PACKETS_LOST {
                        nacks.push(NackRequest {
                            frame_id,
                            all_packets: true,
                            packet_ids: Vec::new(),
                        });
                    } else {
                        let mut pids = vec![base_pid];
                        for bit in 0..8u16 {
                            if (bitmask & (1 << bit)) != 0 {
                                if let Some(next_pid) = base_pid.checked_add(1 + bit) {
                                    pids.push(next_pid);
                                }
                            }
                        }
                        nacks.push(NackRequest {
                            frame_id,
                            all_packets: false,
                            packet_ids: pids,
                        });
                    }
                }
                out.cast.push(CastFeedback {
                    media_ssrc,
                    acked_frame_id,
                    playout_delay_ms,
                    nacks,
                });
            }
            _ => {}
        }
    }
    out
}

/// Build a `"CAST"` feedback RTCP packet (used by unit tests and mock receivers).
pub fn build_cast_feedback(
    receiver_ssrc: u32,
    media_ssrc: u32,
    last_frame_id_u8: u8,
    playout_delay_ms: u16,
    losses: &[(u8, u16, u8)],
) -> Vec<u8> {
    let total_len = 20 + 4 * losses.len();
    let words_minus_one = u16::try_from((total_len / 4) - 1).expect("rtcp cast packet too large");
    let mut out = Vec::with_capacity(total_len);
    out.push(0x8F);
    out.push(RTCP_PT_PSFB);
    out.extend_from_slice(&words_minus_one.to_be_bytes());
    out.extend_from_slice(&receiver_ssrc.to_be_bytes());
    out.extend_from_slice(&media_ssrc.to_be_bytes());
    out.extend_from_slice(&CAST_MAGIC);
    out.push(last_frame_id_u8);
    out.push(u8::try_from(losses.len()).expect("too many loss entries"));
    out.extend_from_slice(&playout_delay_ms.to_be_bytes());
    for &(fid, pid, mask) in losses {
        out.push(fid);
        out.extend_from_slice(&pid.to_be_bytes());
        out.push(mask);
    }
    out
}

/// Build a 12-byte RFC 4585 PLI (`PT = 206, FMT = 1`) RTCP packet.
pub fn build_pli(receiver_ssrc: u32, media_ssrc: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = 0x81;
    out[1] = RTCP_PT_PSFB;
    out[2..4].copy_from_slice(&2u16.to_be_bytes());
    out[4..8].copy_from_slice(&receiver_ssrc.to_be_bytes());
    out[8..12].copy_from_slice(&media_ssrc.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_id_expansion_crosses_8_bit_wrap_boundary() {
        assert_eq!(expand_frame_id(255, 255), Some(255));
        assert_eq!(expand_frame_id(254, 257), Some(254));
        assert_eq!(expand_frame_id(0, 257), Some(256));
        assert_eq!(expand_frame_id(2, 257), Some(258));
    }

    #[test]
    fn compound_rtcp_parses_pli_wraparound_ack_bitmap_nacks_and_full_frame_nacks() {
        let video_ssrc = 0xCAFE_0001;
        let rx_ssrc = 0xCAFE_0002;
        let mut compound = Vec::new();
        compound.extend_from_slice(&build_pli(rx_ssrc, video_ssrc));
        compound.extend_from_slice(&build_cast_feedback(
            rx_ssrc,
            video_ssrc,
            255, // acked 255 while latest sent is 258
            60,
            &[
                (0, 3, 0b0000_0101),       // frame 256, packets 3, 4, 6
                (1, ALL_PACKETS_LOST, 0),  // frame 257, all packets
            ],
        ));

        let parsed = parse_compound_rtcp(&compound, video_ssrc, Some(258), 0xDEAD, None);
        assert_eq!(parsed.pli_ssrcs, vec![video_ssrc]);
        assert_eq!(parsed.cast.len(), 1);
        let fb = &parsed.cast[0];
        assert_eq!(fb.acked_frame_id, Some(255));
        assert_eq!(fb.playout_delay_ms, 60);
        assert_eq!(
            fb.nacks,
            vec![
                NackRequest {
                    frame_id: 256,
                    all_packets: false,
                    packet_ids: vec![3, 4, 6],
                },
                NackRequest {
                    frame_id: 257,
                    all_packets: true,
                    packet_ids: Vec::new(),
                },
            ]
        );
    }

    #[test]
    fn shared_clock_correlates_video_and_audio_timelines() {
        let t0 = 1_700_000_000_000_000_000u64;
        let clock = SharedClock::with_base(t0);
        assert_eq!(clock.pts_to_rtp(10_000_000, t0, 90_000), 0);
        // 10 ms later: 900 ticks at 90 kHz, 480 ticks at 48 kHz.
        assert_eq!(clock.pts_to_rtp(20_000_000, t0 + 10_000_000, 90_000), 900);
        assert_eq!(clock.pts_to_rtp(20_000_000, t0 + 10_000_000, 48_000), 480);
        let (_, _, sr_v) = clock.sr_timestamps(t0 + 1_000_000_000, 90_000).unwrap();
        let (_, _, sr_a) = clock.sr_timestamps(t0 + 1_000_000_000, 48_000).unwrap();
        assert_eq!(sr_v, 90_000);
        assert_eq!(sr_a, 48_000);
    }
}
