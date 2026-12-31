//! Video and audio intake before Cast encryption: sequence-header caching, Hop-1 gap gating,
//! contiguous Cast `FrameId` mapping, and zero-decode RFC 6716 Code-3 Opus 10 ms bundling.
//!
//! If the host-to-phone link drops an unrecovered inter-frame, [`VideoIntake`] withholds delta
//! frames until the next keyframe so Cast's `FrameId` sequence never develops a permanent hole.
//! Sequence headers (`SPS`/`PPS`, `VPS`/`SPS`/`PPS`, or AV1 `OBU_SEQUENCE_HEADER`) are cached
//! and prepended if a keyframe arrives without them.

use pf_video_codec::Codec;
use std::borrow::Cow;
use std::time::{Duration, Instant};

/// Verdict of [`VideoIntake::admit`] for one incoming video access unit.
#[derive(Debug, PartialEq, Eq)]
pub enum IntakeDecision<'a> {
    Admitted {
        cast_frame_id: u32,
        ref_frame_id: u32,
        is_keyframe: bool,
        payload: Cow<'a, [u8]>,
    },
    Withheld {
        ask_keyframe: bool,
    },
}

/// Stateful video AU gate and sequence-header cache for H.264, HEVC, and AV1.
#[derive(Debug)]
pub struct VideoIntake {
    codec: Codec,
    await_keyframe: bool,
    asked_since_gap: bool,
    last_source_index: Option<u32>,
    next_cast_id: u32,
    h264_sps: Option<Vec<u8>>,
    h264_pps: Option<Vec<u8>>,
    hevc_vps: Option<Vec<u8>>,
    hevc_sps: Option<Vec<u8>>,
    hevc_pps: Option<Vec<u8>>,
    av1_seq_hdr: Option<Vec<u8>>,
}

impl VideoIntake {
    pub fn new(codec: Codec) -> Self {
        Self {
            codec,
            await_keyframe: true,
            asked_since_gap: false,
            last_source_index: None,
            next_cast_id: 0,
            h264_sps: None,
            h264_pps: None,
            hevc_vps: None,
            hevc_sps: None,
            hevc_pps: None,
            av1_seq_hdr: None,
        }
    }

    /// Force the gate to wait for a fresh keyframe (e.g. after a Cast RTCP timeout).
    pub fn reset_to_keyframe(&mut self) {
        self.await_keyframe = true;
        self.asked_since_gap = false;
    }

    /// Most recent `CastFrameId` assigned to an admitted frame.
    pub fn latest_cast_frame_id(&self) -> Option<u32> {
        self.next_cast_id.checked_sub(1)
    }

    /// Inspect `au`, update cached headers, and map onto a gap-free `CastFrameId` or withhold.
    pub fn admit<'a>(
        &mut self,
        source_frame_index: u32,
        wire_is_keyframe: bool,
        au: &'a [u8],
    ) -> IntakeDecision<'a> {
        if au.is_empty() {
            return IntakeDecision::Withheld { ask_keyframe: false };
        }
        let (bitstream_key, has_headers) = self.scan_and_cache(au);
        let is_keyframe = wire_is_keyframe || bitstream_key;

        if !is_keyframe {
            let contiguous = self
                .last_source_index
                .is_some_and(|prev| prev.wrapping_add(1) == source_frame_index);
            if self.await_keyframe || !contiguous {
                self.await_keyframe = true;
                let ask = !self.asked_since_gap;
                self.asked_since_gap = true;
                return IntakeDecision::Withheld { ask_keyframe: ask };
            }
        }

        let payload = if is_keyframe && !has_headers {
            self.prepend_cached_headers(au)
        } else {
            Cow::Borrowed(au)
        };

        self.await_keyframe = false;
        self.asked_since_gap = false;
        self.last_source_index = Some(source_frame_index);

        let cast_frame_id = self.next_cast_id;
        self.next_cast_id = self.next_cast_id.wrapping_add(1);
        let ref_frame_id = if is_keyframe {
            cast_frame_id
        } else {
            cast_frame_id.wrapping_sub(1)
        };

        IntakeDecision::Admitted {
            cast_frame_id,
            ref_frame_id,
            is_keyframe,
            payload,
        }
    }

    fn scan_and_cache(&mut self, au: &[u8]) -> (bool, bool) {
        match self.codec {
            Codec::H264 => {
                let mut saw_idr = false;
                let mut saw_sps = false;
                let mut saw_pps = false;
                for nal in annex_b_nals(au) {
                    let Some(&b0) = nal.first() else { continue };
                    match b0 & 0x1F {
                        7 => {
                            self.h264_sps = Some(nal.to_vec());
                            saw_sps = true;
                        }
                        8 => {
                            self.h264_pps = Some(nal.to_vec());
                            saw_pps = true;
                        }
                        5 => saw_idr = true,
                        _ => {}
                    }
                }
                (saw_idr, saw_sps && saw_pps)
            }
            Codec::H265 => {
                let mut saw_irap = false;
                let mut saw_sps = false;
                let mut saw_pps = false;
                for nal in annex_b_nals(au) {
                    if nal.len() < 2 {
                        continue;
                    }
                    match (nal[0] >> 1) & 0x3F {
                        32 => self.hevc_vps = Some(nal.to_vec()),
                        33 => {
                            self.hevc_sps = Some(nal.to_vec());
                            saw_sps = true;
                        }
                        34 => {
                            self.hevc_pps = Some(nal.to_vec());
                            saw_pps = true;
                        }
                        16..=21 => saw_irap = true,
                        _ => {}
                    }
                }
                (saw_irap, saw_sps && saw_pps)
            }
            Codec::Av1 => {
                let mut saw_seq = false;
                for (obu_type, full_obu) in av1_obus(au) {
                    if obu_type == 1 {
                        self.av1_seq_hdr = Some(full_obu.to_vec());
                        saw_seq = true;
                    }
                }
                (false, saw_seq)
            }
            Codec::PyroWave => (false, true),
        }
    }

    fn prepend_cached_headers<'a>(&self, au: &'a [u8]) -> Cow<'a, [u8]> {
        match self.codec {
            Codec::H264 => {
                let (Some(sps), Some(pps)) = (&self.h264_sps, &self.h264_pps) else {
                    return Cow::Borrowed(au);
                };
                let mut out = Vec::with_capacity(8 + sps.len() + pps.len() + au.len());
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(sps);
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(pps);
                out.extend_from_slice(au);
                Cow::Owned(out)
            }
            Codec::H265 => {
                let (Some(sps), Some(pps)) = (&self.hevc_sps, &self.hevc_pps) else {
                    return Cow::Borrowed(au);
                };
                let vps_len = self.hevc_vps.as_ref().map_or(0, |v| 4 + v.len());
                let mut out = Vec::with_capacity(vps_len + 8 + sps.len() + pps.len() + au.len());
                if let Some(vps) = &self.hevc_vps {
                    out.extend_from_slice(&[0, 0, 0, 1]);
                    out.extend_from_slice(vps);
                }
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(sps);
                out.extend_from_slice(&[0, 0, 0, 1]);
                out.extend_from_slice(pps);
                out.extend_from_slice(au);
                Cow::Owned(out)
            }
            Codec::Av1 => {
                let Some(seq) = &self.av1_seq_hdr else {
                    return Cow::Borrowed(au);
                };
                // Keep a leading OBU_TEMPORAL_DELIMITER (type 2) at byte 0 if present.
                let split_at = av1_obus(au)
                    .first()
                    .filter(|&&(ty, _)| ty == 2)
                    .map_or(0, |&(_, slice)| slice.len());
                let mut out = Vec::with_capacity(seq.len() + au.len());
                out.extend_from_slice(&au[..split_at]);
                out.extend_from_slice(seq);
                out.extend_from_slice(&au[split_at..]);
                Cow::Owned(out)
            }
            Codec::PyroWave => Cow::Borrowed(au),
        }
    }
}

fn annex_b_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            }
            if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    let mut nals = Vec::with_capacity(starts.len());
    for (idx, &(_, payload_start)) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).map_or(data.len(), |&(sc, _)| sc);
        if payload_start < end {
            nals.push(&data[payload_start..end]);
        }
    }
    nals
}

fn av1_obus(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let start = pos;
        let hdr = data[pos];
        pos += 1;
        let obu_type = (hdr >> 3) & 0x0F;
        let has_ext = (hdr & 0x04) != 0;
        let has_size = (hdr & 0x02) != 0;
        if has_ext {
            if pos >= data.len() {
                break;
            }
            pos += 1;
        }
        if !has_size {
            out.push((obu_type, &data[start..]));
            break;
        }
        let mut size = 0usize;
        let mut ok = false;
        for i in 0..8 {
            let Some(&b) = data.get(pos) else { break };
            pos += 1;
            size |= usize::from(b & 0x7F) << (i * 7);
            if (b & 0x80) == 0 {
                ok = true;
                break;
            }
        }
        if !ok || pos + size > data.len() {
            break;
        }
        pos += size;
        out.push((obu_type, &data[start..pos]));
    }
    out
}

/// 5 ms 48 kHz stereo CELT Opus silence packet (config 29, stereo, 1 frame).
pub const OPUS_SILENCE_5MS: [u8; 3] = [0xEC, 0xFF, 0xFE];
/// 10 ms 48 kHz stereo CELT Opus silence packet (config 30, stereo, 1 frame).
pub const OPUS_SILENCE_10MS: [u8; 3] = [0xF4, 0xFF, 0xFE];

/// One Cast audio frame ready for encryption and RTP transmission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundledAudio {
    pub pts_ns: u64,
    pub payload: Vec<u8>,
}

struct ParkedOpus {
    pts_ns: u64,
    arrived: Instant,
    packet: Vec<u8>,
}

/// Zero-decode RFC 6716 Code-3 bundler pairing consecutive 5 ms Opus packets into 10 ms packets.
#[derive(Default)]
pub struct OpusBundler {
    parked: Option<ParkedOpus>,
}

impl OpusBundler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one 5 ms Opus packet (`empty` = DTX, `muted` = silence), returning 0, 1, or 2 frames.
    pub fn push(&mut self, raw: &[u8], pts_ns: u64, muted: bool, now: Instant) -> Vec<BundledAudio> {
        let pkt: &[u8] = if muted || raw.is_empty() {
            &OPUS_SILENCE_5MS
        } else {
            raw
        };
        let single_ok = (pkt[0] & 0x03) == 0 && pkt.len() <= 1 + 1275;
        let Some(first) = self.parked.take() else {
            if single_ok {
                self.parked = Some(ParkedOpus {
                    pts_ns,
                    arrived: now,
                    packet: pkt.to_vec(),
                });
                return Vec::new();
            }
            return vec![BundledAudio {
                pts_ns,
                payload: pkt.to_vec(),
            }];
        };

        if single_ok && (first.packet[0] & 0xFC) == (pkt[0] & 0xFC) {
            return vec![BundledAudio {
                pts_ns: first.pts_ns,
                payload: bundle_code3_pair(first.packet[0] & 0xFC, &first.packet[1..], &pkt[1..]),
            }];
        }

        let mut out = vec![BundledAudio {
            pts_ns: first.pts_ns,
            payload: first.packet,
        }];
        if single_ok {
            self.parked = Some(ParkedOpus {
                pts_ns,
                arrived: now,
                packet: pkt.to_vec(),
            });
        } else {
            out.push(BundledAudio {
                pts_ns,
                payload: pkt.to_vec(),
            });
        }
        out
    }

    /// Whether a single 5 ms packet is parked waiting for its pair.
    pub fn has_parked(&self) -> bool {
        self.parked.is_some()
    }

    /// Flush a lone parked 5 ms packet if it has waited at least `max_hold`.
    pub fn flush_expired(&mut self, now: Instant, max_hold: Duration) -> Option<BundledAudio> {
        let expired = self
            .parked
            .as_ref()
            .is_some_and(|p| now.saturating_duration_since(p.arrived) >= max_hold);
        if expired {
            self.parked.take().map(|p| BundledAudio {
                pts_ns: p.pts_ns,
                payload: p.packet,
            })
        } else {
            None
        }
    }
}

fn bundle_code3_pair(toc_prefix: u8, f0: &[u8], f1: &[u8]) -> Vec<u8> {
    let toc = toc_prefix | 0x03;
    if f0.len() == f1.len() {
        let mut out = Vec::with_capacity(2 + f0.len() + f1.len());
        out.push(toc);
        out.push(0x02); // CBR, no padding, M = 2 frames.
        out.extend_from_slice(f0);
        out.extend_from_slice(f1);
        out
    } else {
        let mut out = Vec::with_capacity(4 + f0.len() + f1.len());
        out.push(toc);
        out.push(0x82); // VBR, no padding, M = 2 frames.
        if f0.len() < 252 {
            out.push(f0.len() as u8);
        } else {
            let rem = f0.len() - 252;
            out.push((252 + (rem & 0x03)) as u8);
            out.push((rem >> 2) as u8);
        }
        out.extend_from_slice(f0);
        out.extend_from_slice(f1);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gap_gate_withholds_delta_after_hop1_drop_and_keeps_cast_frame_ids_contiguous() {
        let mut intake = VideoIntake::new(Codec::H264);
        // Opening delta before any keyframe is withheld and asks for a keyframe once.
        assert_eq!(
            intake.admit(10, false, &[0, 0, 0, 1, 0x41, 0xAA]),
            IntakeDecision::Withheld { ask_keyframe: true }
        );
        assert_eq!(
            intake.admit(11, false, &[0, 0, 0, 1, 0x41, 0xBB]),
            IntakeDecision::Withheld { ask_keyframe: false }
        );

        // IDR with SPS (7) + PPS (8) + IDR (5) opens CastFrameId 0.
        let idr = [
            0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F, // SPS
            0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
            0, 0, 0, 1, 0x65, 0x88, 0x84, // IDR
        ];
        match intake.admit(12, true, &idr) {
            IntakeDecision::Admitted {
                cast_frame_id,
                ref_frame_id,
                is_keyframe,
                ..
            } => assert_eq!((cast_frame_id, ref_frame_id, is_keyframe), (0, 0, true)),
            other => panic!("expected admit, got {other:?}"),
        }

        // Contiguous delta (source 13) becomes CastFrameId 1 referencing 0.
        match intake.admit(13, false, &[0, 0, 0, 1, 0x41, 0x11]) {
            IntakeDecision::Admitted {
                cast_frame_id,
                ref_frame_id,
                is_keyframe,
                ..
            } => assert_eq!((cast_frame_id, ref_frame_id, is_keyframe), (1, 0, false)),
            other => panic!("expected admit, got {other:?}"),
        }

        // Hop-1 gap (source 14 lost; 15 arrives) withholds 15 and asks for a keyframe.
        assert_eq!(
            intake.admit(15, false, &[0, 0, 0, 1, 0x41, 0x22]),
            IntakeDecision::Withheld { ask_keyframe: true }
        );

        // Bare IDR (source 20, missing SPS/PPS) gets cached SPS/PPS prepended and CastFrameId 2!
        let bare_idr = [0, 0, 0, 1, 0x65, 0x99];
        match intake.admit(20, true, &bare_idr) {
            IntakeDecision::Admitted {
                cast_frame_id,
                ref_frame_id,
                payload,
                ..
            } => {
                assert_eq!((cast_frame_id, ref_frame_id), (2, 2));
                assert!(payload.len() > bare_idr.len());
                assert_eq!(&payload[payload.len() - bare_idr.len()..], &bare_idr);
            }
            other => panic!("expected admit, got {other:?}"),
        }
    }

    #[test]
    fn av1_sequence_header_is_cached_and_inserted_after_temporal_delimiter() {
        let mut intake = VideoIntake::new(Codec::Av1);
        // TD (type 2, size 0 -> [0x12, 0x00]) + SEQ (type 1, size 2 -> [0x0A, 0x02, 0xAA, 0xBB])
        // + FRAME (type 6, size 1 -> [0x32, 0x01, 0xCC]).
        let kf1 = [0x12, 0x00, 0x0A, 0x02, 0xAA, 0xBB, 0x32, 0x01, 0xCC];
        assert!(matches!(intake.admit(1, true, &kf1), IntakeDecision::Admitted { .. }));

        // Second keyframe with TD + FRAME but no SEQ gets cached SEQ spliced after TD.
        let kf2 = [0x12, 0x00, 0x32, 0x01, 0xDD];
        match intake.admit(2, true, &kf2) {
            IntakeDecision::Admitted { payload, .. } => {
                assert_eq!(&*payload, &[0x12, 0x00, 0x0A, 0x02, 0xAA, 0xBB, 0x32, 0x01, 0xDD]);
            }
            other => panic!("expected admit, got {other:?}"),
        }
    }

    #[test]
    fn opus_bundler_packs_cbr_and_vbr_code3_pairs_and_flushes_stale_tail() {
        let mut b = OpusBundler::new();
        let now = Instant::now();
        // Two VBR 5 ms packets with matching TOC `0xEC` (1-byte length + >252-byte length).
        let mut p0 = vec![0xEC];
        p0.extend(std::iter::repeat_n(0x11, 260));
        let p1 = vec![0xEC, 0x22, 0x33, 0x44];
        assert!(b.push(&p0, 1_000, false, now).is_empty());
        let out = b.push(&p1, 6_000, false, now + Duration::from_millis(5));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].pts_ns, 1_000);
        assert_eq!(out[0].payload[0], 0xEF); // 0xEC | 0x03 (Code 3)
        assert_eq!(out[0].payload[1], 0x82); // VBR, M = 2
        // 260 = 252 + 4*2 + 0 => [252, 2].
        assert_eq!(&out[0].payload[2..4], &[252, 2]);
        assert_eq!(out[0].payload.len(), 4 + 260 + 3);

        // Lone trailing packet flushes after 6 ms.
        assert!(b.push(&p1, 11_000, false, now).is_empty());
        assert!(b.flush_expired(now + Duration::from_millis(3), Duration::from_millis(6)).is_none());
        let tail = b
            .flush_expired(now + Duration::from_millis(6), Duration::from_millis(6))
            .unwrap();
        assert_eq!(tail.pts_ns, 11_000);
        assert_eq!(tail.payload, p1);
    }
}
