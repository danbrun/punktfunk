//! Direct host-to-Chromecast `0F5096E8` Cast Streaming sender (`FEATURE_CAST_DIRECT`).
//!
//! When a Cast client negotiates `0F5096E8` with the TV, it hands the receiver's LAN `udp_addr`,
//! SSRCs, and AES-128-CTR keys to the host via `MSG_CAST_DIRECT`. The host probes `udp_addr` with
//! RTCP Sender Reports and replies `started` only after seeing an RTCP packet carrying one of
//! the negotiated receiver SSRCs; otherwise it replies `fallback` and the client keeps relaying.

use pf_cast::crypto::CastStreamKeys;
use pf_cast::intake::{IntakeDecision, VideoIntake, OPUS_SILENCE_10MS};
use pf_cast::rtcp::{build_sender_report, parse_compound_rtcp, unix_now_ns, SharedClock};
use pf_cast::rtp::{
    CastRtpPacketizer, FrameMeta, RetransmitRing, AUDIO_CLOCK_HZ, AUDIO_PAYLOAD_TYPE,
    DEFAULT_MAX_PACKET_BYTES, VIDEO_CLOCK_HZ, VIDEO_PAYLOAD_TYPE,
};
use crate::encode::Codec;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const PROBE_RETRY_AT: Duration = Duration::from_millis(100);
const SR_INTERVAL: Duration = Duration::from_millis(500);
const STATS_INTERVAL: Duration = Duration::from_secs(5);
const VIDEO_RING_FRAMES: usize = 128;
const AUDIO_RING_FRAMES: usize = 64;
const NO_ACK: u32 = u32::MAX;

const DEFAULT_STARTUP_VIDEO_HOLD_MS: u32 = 450;
const STARTUP_TRIM_ANCHOR_MS: u32 = 700;
const STARTUP_TRIM_DELAY: Duration = Duration::from_millis(1500);
const TRIM_CHUNK_FRAMES: u32 = 8; // 80 ms chunks stay under Chromium's 100 ms offset threshold.
const TRIM_COOLDOWN_FRAMES: u32 = 2;
const DEFAULT_AUDIO_MAX_IN_FLIGHT: u32 = 60;
const AUDIO_FRAME_TICKS: u32 = 480;
const AUDIO_FRAME: Duration = Duration::from_millis(10);
const RAW_SILENCE_GRACE: Duration = Duration::from_millis(45);
const RAW_AHEAD_CAP: Duration = Duration::from_millis(10);
const STEREO_FRAME_FLOATS: usize = 960;
const MAX_QUEUED_FLOATS: usize = STEREO_FRAME_FLOATS * 8;

fn default_startup_trim_ms(target_delay_ms: u16) -> u32 {
    STARTUP_TRIM_ANCHOR_MS.saturating_sub(u32::from(target_delay_ms))
}

fn read_env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientCmd {
    Start {
        udp_addr: String,
        video_sender_ssrc: u32,
        video_receiver_ssrc: u32,
        video_key_hex: String,
        video_iv_hex: String,
        audio_sender_ssrc: u32,
        audio_receiver_ssrc: u32,
        audio_key_hex: String,
        audio_iv_hex: String,
        target_delay_ms: u16,
    },
    Stop,
}

#[derive(Clone)]
struct StreamCfg {
    sender_ssrc: u32,
    receiver_ssrc: u32,
    keys: CastStreamKeys,
}

struct VideoState {
    intake: VideoIntake,
    rtp: CastRtpPacketizer,
    ring: RetransmitRing,
    latest_frame_id: Option<u32>,
    sent_packets: AtomicU32,
    sent_octets: AtomicU32,
    latest_rtp_ts: AtomicU32,
    startup_hold_ms: u32,
    startup_hold_until: Option<Instant>,
    startup_hold_dropped: u32,
    sent_first_key: bool,
    udp_errors: AtomicU32,
}

struct AudioState {
    rtp: CastRtpPacketizer,
    ring: RetransmitRing,
    encoder: opus::Encoder,
    queue: VecDeque<f32>,
    resample_pos: f64,
    latest_frame_id: Option<u32>,
    next_frame_id: u32,
    sent_packets: AtomicU32,
    sent_octets: AtomicU32,
    latest_rtp_ts: AtomicU32,
    timeline: Option<(Instant, u32, u32)>,
    last_real_audio: Option<Instant>,
    silence_mode: bool,
    first_ack_at: Option<Instant>,
    startup_trim_done: bool,
    default_startup_trim_ms: u32,
    trim_remaining_frames: u32,
    trim_chunk_skipped: u32,
    trim_cooldown_frames: u32,
    last_acked_frame_id: AtomicU32,
    dropped_in_flight: AtomicU64,
    trimmed_frames: AtomicU64,
    underruns: AtomicU32,
}

impl AudioState {
    fn emit_frame(
        &mut self,
        opus_bytes: &[u8],
        rtp_ts: u32,
        now: Instant,
        cfg: &StreamCfg,
        udp: &UdpSocket,
        udp_addr: SocketAddr,
    ) {
        let last_acked = self.last_acked_frame_id.load(Ordering::Relaxed);
        if last_acked != NO_ACK && self.first_ack_at.is_none() {
            self.first_ack_at = Some(now);
        }
        if !self.startup_trim_done
            && self
                .first_ack_at
                .is_some_and(|t| now.saturating_duration_since(t) >= STARTUP_TRIM_DELAY)
        {
            self.startup_trim_done = true;
            let startup_ms = read_env_u32(
                "PUNKTFUNK_CAST_STARTUP_TRIM_MS",
                self.default_startup_trim_ms,
            )
            .min(3000);
            if startup_ms >= 10 {
                self.trim_remaining_frames =
                    self.trim_remaining_frames.saturating_add(startup_ms / 10);
                tracing::info!(ms = startup_ms, "cast direct startup audio trim queued");
            }
        }
        if audio_in_flight(self.next_frame_id, last_acked) >= DEFAULT_AUDIO_MAX_IN_FLIGHT {
            self.dropped_in_flight.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.trim_cooldown_frames > 0 {
            self.trim_cooldown_frames -= 1;
        } else if self.trim_remaining_frames > 0 {
            self.trim_remaining_frames -= 1;
            self.trim_chunk_skipped += 1;
            let total = self.trimmed_frames.fetch_add(1, Ordering::Relaxed) + 1;
            if self.trim_chunk_skipped >= TRIM_CHUNK_FRAMES && self.trim_remaining_frames > 0 {
                self.trim_chunk_skipped = 0;
                self.trim_cooldown_frames = TRIM_COOLDOWN_FRAMES;
            }
            if self.trim_remaining_frames == 0 {
                self.trim_chunk_skipped = 0;
                tracing::info!(
                    total_trimmed_ms = total * 10,
                    "cast direct startup audio trim complete"
                );
            }
            return;
        }
        let fid = self.next_frame_id;
        self.next_frame_id = self.next_frame_id.wrapping_add(1);
        let mut enc = opus_bytes.to_vec();
        cfg.keys.apply_in_place(fid, &mut enc);
        let packets = self.rtp.packetize(
            FrameMeta {
                frame_id: fid,
                ref_frame_id: fid,
                rtp_timestamp: rtp_ts,
                is_key_frame: true,
                new_playout_delay_ms: None,
            },
            &enc,
        );
        for pkt in &packets {
            let _ = udp.send_to(pkt, udp_addr);
        }
        self.sent_packets
            .store(self.rtp.sent_packets(), Ordering::Relaxed);
        self.sent_octets
            .store(self.rtp.sent_octets(), Ordering::Relaxed);
        self.latest_rtp_ts.store(rtp_ts, Ordering::Relaxed);
        self.latest_frame_id = Some(fid);
        self.ring.insert(fid, packets);
    }

    fn ensure_timeline(&mut self, clock: &SharedClock, now: Instant) {
        if self.timeline.is_none() && clock.media_started() {
            if let Some((_, _, rtp0)) = clock.sr_timestamps(unix_now_ns(), AUDIO_CLOCK_HZ) {
                self.timeline = Some((now, rtp0, 0));
                tracing::info!(rtp = rtp0, "cast direct audio timeline started");
            }
        }
    }
}

struct DirectSession {
    udp: Arc<UdpSocket>,
    udp_addr: SocketAddr,
    clock: Arc<SharedClock>,
    video_cfg: StreamCfg,
    audio_cfg: StreamCfg,
    video: Mutex<VideoState>,
    audio: Mutex<AudioState>,
    stop: Arc<AtomicBool>,
    io_thread: Mutex<Option<JoinHandle<()>>>,
}

impl DirectSession {
    fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.io_thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DirectSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Per-session hub routing video and audio directly to a LAN Chromecast when probe succeeds.
pub(crate) struct CastDirectHub {
    active_flag: AtomicBool,
    active: Mutex<Option<Arc<DirectSession>>>,
    codec: Mutex<Codec>,
    generation: Arc<AtomicU64>,
    session_stop: Arc<AtomicBool>,
    keyframe_tx: std::sync::mpsc::Sender<Option<u32>>,
    arrival_poke: crate::capture::PokeSlot,
    reply_tx: tokio::sync::mpsc::UnboundedSender<String>,
}

impl CastDirectHub {
    pub(crate) fn new(
        codec: Codec,
        session_stop: Arc<AtomicBool>,
        keyframe_tx: std::sync::mpsc::Sender<Option<u32>>,
        arrival_poke: crate::capture::PokeSlot,
        reply_tx: tokio::sync::mpsc::UnboundedSender<String>,
    ) -> Self {
        Self {
            active_flag: AtomicBool::new(false),
            active: Mutex::new(None),
            codec: Mutex::new(codec),
            generation: Arc::new(AtomicU64::new(0)),
            session_stop,
            keyframe_tx,
            arrival_poke,
            reply_tx,
        }
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active_flag.load(Ordering::Relaxed)
    }

    pub(crate) fn set_codec(&self, codec: Codec) {
        *self.codec.lock().unwrap_or_else(|e| e.into_inner()) = codec;
        let session = self.active.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(s) = session {
            let mut v = s.video.lock().unwrap_or_else(|e| e.into_inner());
            v.intake = VideoIntake::new(codec);
            self.request_keyframe();
        }
    }

    pub(crate) fn stop(&self, reason: &str) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.active_flag.store(false, Ordering::SeqCst);
        let prev = self.active.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(s) = prev {
            s.shutdown();
            self.request_keyframe();
            let _ = self.reply_tx.send(
                serde_json::json!({ "type": "stopped", "reason": reason }).to_string(),
            );
        }
    }

    pub(crate) fn on_client_json(self: &Arc<Self>, raw: &str) {
        let cmd: ClientCmd = match serde_json::from_str(raw) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "invalid cast direct command");
                let _ = self.reply_tx.send(
                    serde_json::json!({ "type": "fallback", "reason": "bad-command" }).to_string(),
                );
                return;
            }
        };
        match cmd {
            ClientCmd::Stop => self.stop("client-stop"),
            ClientCmd::Start {
                udp_addr,
                video_sender_ssrc,
                video_receiver_ssrc,
                video_key_hex,
                video_iv_hex,
                audio_sender_ssrc,
                audio_receiver_ssrc,
                audio_key_hex,
                audio_iv_hex,
                target_delay_ms,
            } => {
                self.active_flag.store(false, Ordering::SeqCst);
                if let Some(prev) = self.active.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    prev.shutdown();
                }
                let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;

                let addr: SocketAddr = match udp_addr.parse() {
                    Ok(a) => a,
                    Err(_) => {
                        let _ = self.reply_tx.send(
                            serde_json::json!({ "type": "fallback", "reason": "bad-addr" })
                                .to_string(),
                        );
                        return;
                    }
                };
                let (Ok(v_keys), Ok(a_keys)) = (
                    CastStreamKeys::from_hex(&video_key_hex, &video_iv_hex),
                    CastStreamKeys::from_hex(&audio_key_hex, &audio_iv_hex),
                ) else {
                    let _ = self.reply_tx.send(
                        serde_json::json!({ "type": "fallback", "reason": "bad-keys" }).to_string(),
                    );
                    return;
                };

                let hub = Arc::clone(self);
                let video_cfg = StreamCfg {
                    sender_ssrc: video_sender_ssrc,
                    receiver_ssrc: video_receiver_ssrc,
                    keys: v_keys,
                };
                let audio_cfg = StreamCfg {
                    sender_ssrc: audio_sender_ssrc,
                    receiver_ssrc: audio_receiver_ssrc,
                    keys: a_keys,
                };
                std::thread::Builder::new()
                    .name("pf-cast-probe".into())
                    .spawn(move || {
                        hub.probe_and_activate(
                            generation, addr, video_cfg, audio_cfg, target_delay_ms,
                        );
                    })
                    .ok();
            }
        }
    }

    fn probe_and_activate(
        self: &Arc<Self>,
        generation: u64,
        udp_addr: SocketAddr,
        video_cfg: StreamCfg,
        audio_cfg: StreamCfg,
        target_delay_ms: u16,
    ) {
        let clock = Arc::new(SharedClock::new());
        tracing::info!(
            %udp_addr,
            v_tx = video_cfg.sender_ssrc,
            v_rx = video_cfg.receiver_ssrc,
            a_tx = audio_cfg.sender_ssrc,
            a_rx = audio_cfg.receiver_ssrc,
            target_delay_ms,
            "cast direct RTCP probe starting"
        );
        let Some(udp) = probe_receiver(
            udp_addr,
            &clock,
            video_cfg.sender_ssrc,
            video_cfg.receiver_ssrc,
            audio_cfg.sender_ssrc,
            audio_cfg.receiver_ssrc,
        ) else {
            if self.generation.load(Ordering::SeqCst) == generation {
                tracing::info!(%udp_addr, "cast direct RTCP probe timed out — client will relay");
                let _ = self.reply_tx.send(
                    serde_json::json!({ "type": "fallback", "reason": "probe-timeout" })
                        .to_string(),
                );
            }
            return;
        };

        if self.generation.load(Ordering::SeqCst) != generation
            || self.session_stop.load(Ordering::SeqCst)
        {
            return;
        }

        let Ok(mut encoder) =
            opus::Encoder::new(48_000, opus::Channels::Stereo, opus::Application::Audio)
        else {
            let _ = self.reply_tx.send(
                serde_json::json!({ "type": "fallback", "reason": "opus-open" }).to_string(),
            );
            return;
        };
        let _ = encoder.set_bitrate(opus::Bitrate::Bits(128_000));

        let codec = *self.codec.lock().unwrap_or_else(|e| e.into_inner());
        let hold_ms = read_env_u32(
            "PUNKTFUNK_CAST_STARTUP_VIDEO_HOLD_MS",
            DEFAULT_STARTUP_VIDEO_HOLD_MS,
        )
        .min(1500);
        let udp = Arc::new(udp);
        let stop = Arc::new(AtomicBool::new(false));
        let v_ssrc = video_cfg.sender_ssrc;
        let a_ssrc = audio_cfg.sender_ssrc;
        let session = Arc::new(DirectSession {
            udp,
            udp_addr,
            clock,
            video_cfg,
            audio_cfg,
            video: Mutex::new(VideoState {
                intake: VideoIntake::new(codec),
                rtp: CastRtpPacketizer::new(
                    v_ssrc,
                    VIDEO_PAYLOAD_TYPE,
                    DEFAULT_MAX_PACKET_BYTES,
                ),
                ring: RetransmitRing::new(VIDEO_RING_FRAMES),
                latest_frame_id: None,
                sent_packets: AtomicU32::new(0),
                sent_octets: AtomicU32::new(0),
                latest_rtp_ts: AtomicU32::new(0),
                startup_hold_ms: hold_ms,
                startup_hold_until: None,
                startup_hold_dropped: 0,
                sent_first_key: false,
                udp_errors: AtomicU32::new(0),
            }),
            audio: Mutex::new(AudioState {
                rtp: CastRtpPacketizer::new(
                    a_ssrc,
                    AUDIO_PAYLOAD_TYPE,
                    DEFAULT_MAX_PACKET_BYTES,
                ),
                ring: RetransmitRing::new(AUDIO_RING_FRAMES),
                encoder,
                queue: VecDeque::with_capacity(MAX_QUEUED_FLOATS + STEREO_FRAME_FLOATS),
                resample_pos: 0.0,
                latest_frame_id: None,
                next_frame_id: 0,
                sent_packets: AtomicU32::new(0),
                sent_octets: AtomicU32::new(0),
                latest_rtp_ts: AtomicU32::new(0),
                timeline: None,
                last_real_audio: None,
                silence_mode: true,
                first_ack_at: None,
                startup_trim_done: false,
                default_startup_trim_ms: default_startup_trim_ms(target_delay_ms),
                trim_remaining_frames: 0,
                trim_chunk_skipped: 0,
                trim_cooldown_frames: 0,
                last_acked_frame_id: AtomicU32::new(NO_ACK),
                dropped_in_flight: AtomicU64::new(0),
                trimmed_frames: AtomicU64::new(0),
                underruns: AtomicU32::new(0),
            }),
            stop,
            io_thread: Mutex::new(None),
        });

        let io_session = Arc::clone(&session);
        let io_stop = self.session_stop.clone();
        let io_kf = self.keyframe_tx.clone();
        let io_poke = self.arrival_poke.clone();
        let handle = std::thread::Builder::new()
            .name("pf-cast-direct-io".into())
            .spawn(move || run_io_loop(io_session, io_stop, io_kf, io_poke))
            .ok();
        let Some(handle) = handle else {
            let _ = self.reply_tx.send(
                serde_json::json!({ "type": "fallback", "reason": "thread-spawn" }).to_string(),
            );
            return;
        };
        *session.io_thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);

        {
            let mut slot = self.active.lock().unwrap_or_else(|e| e.into_inner());
            if self.generation.load(Ordering::SeqCst) != generation
                || self.session_stop.load(Ordering::SeqCst)
            {
                drop(slot);
                session.shutdown();
                return;
            }
            *slot = Some(session);
            self.active_flag.store(true, Ordering::SeqCst);
        }
        self.request_keyframe();
        tracing::info!(%udp_addr, ?codec, target_delay_ms, "cast direct LAN path active");
        let _ = self
            .reply_tx
            .send(serde_json::json!({ "type": "started" }).to_string());
    }

    pub(crate) fn push_video(
        &self,
        frame_index: u32,
        capture_ns: u64,
        is_keyframe: bool,
        data: &[u8],
    ) {
        let Some(session) = self.active.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return;
        };
        let mut ask_kf = false;
        {
            let mut v = session.video.lock().unwrap_or_else(|e| e.into_inner());
            // Hold frames across the receiver's 500 ms startup delay so video builds no FIFO.
            if let Some(until) = v.startup_hold_until {
                if Instant::now() < until {
                    v.startup_hold_dropped = v.startup_hold_dropped.saturating_add(1);
                    return;
                }
                v.startup_hold_until = None;
                v.intake.reset_to_keyframe();
                tracing::info!(
                    hold_ms = v.startup_hold_ms,
                    dropped_frames = v.startup_hold_dropped,
                    "cast direct startup video hold finished"
                );
                drop(v);
                self.request_keyframe();
                return;
            }

            let (cast_frame_id, ref_frame_id, keyframe, payload) =
                match v.intake.admit(frame_index, is_keyframe, data) {
                    IntakeDecision::Admitted {
                        cast_frame_id,
                        ref_frame_id,
                        is_keyframe,
                        payload,
                    } => (cast_frame_id, ref_frame_id, is_keyframe, payload),
                    IntakeDecision::Withheld { ask_keyframe } => {
                        ask_kf = ask_keyframe;
                        return_or_drop(&mut ask_kf, self);
                        return;
                    }
                };

            let mut encrypted = payload.into_owned();
            session.video_cfg.keys.apply_in_place(cast_frame_id, &mut encrypted);
            let now_ns = unix_now_ns();
            let rtp_ts = session.clock.pts_to_rtp(capture_ns, now_ns, VIDEO_CLOCK_HZ);
            let packets = v.rtp.packetize(
                FrameMeta {
                    frame_id: cast_frame_id,
                    ref_frame_id,
                    rtp_timestamp: rtp_ts,
                    is_key_frame: keyframe,
                    new_playout_delay_ms: None,
                },
                &encrypted,
            );
            for pkt in &packets {
                if session.udp.send_to(pkt, session.udp_addr).is_err() {
                    v.udp_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            if !v.sent_first_key && keyframe {
                v.sent_first_key = true;
                tracing::info!(
                    frame_id = cast_frame_id,
                    bytes = encrypted.len(),
                    packets = packets.len(),
                    "cast direct first keyframe sent"
                );
                if v.startup_hold_ms > 0 {
                    v.startup_hold_until =
                        Some(Instant::now() + Duration::from_millis(u64::from(v.startup_hold_ms)));
                    tracing::info!(hold_ms = v.startup_hold_ms, "cast direct startup video hold armed");
                }
            }
            let sent_pkts = v.rtp.sent_packets();
            let sent_octs = v.rtp.sent_octets();
            v.sent_packets.store(sent_pkts, Ordering::Relaxed);
            v.sent_octets.store(sent_octs, Ordering::Relaxed);
            v.latest_rtp_ts.store(rtp_ts, Ordering::Relaxed);
            v.latest_frame_id = Some(cast_frame_id);
            v.ring.insert(cast_frame_id, packets);
        }
        if ask_kf {
            self.request_keyframe();
        }
    }

    pub(crate) fn push_audio_pcm(&self, rate_hz: u32, channels: u8, samples: &[f32]) {
        let Some(session) = self.active.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return;
        };
        let now = Instant::now();
        let mut a = session.audio.lock().unwrap_or_else(|e| e.into_inner());
        a.ensure_timeline(&session.clock, now);
        if a.timeline.is_none() {
            return;
        }
        let ch = usize::from(channels.max(1));
        if rate_hz == 48_000 {
            for frame in samples.chunks_exact(ch) {
                let (l, r) = downmix_stereo(frame);
                a.queue.push_back(l);
                a.queue.push_back(r);
            }
        } else if rate_hz > 0 {
            let frames = samples.len() / ch;
            let step = f64::from(rate_hz) / 48_000.0;
            while (a.resample_pos as usize) + 1 < frames {
                let idx = a.resample_pos as usize;
                let frac = (a.resample_pos - idx as f64) as f32;
                let (l0, r0) = downmix_stereo(&samples[idx * ch..(idx + 1) * ch]);
                let (l1, r1) = downmix_stereo(&samples[(idx + 1) * ch..(idx + 2) * ch]);
                a.queue.push_back(l0 + (l1 - l0) * frac);
                a.queue.push_back(r0 + (r1 - r0) * frac);
                a.resample_pos += step;
            }
            a.resample_pos = (a.resample_pos - frames as f64).max(0.0);
        }
        if a.queue.len() > MAX_QUEUED_FLOATS {
            let excess = a.queue.len() - STEREO_FRAME_FLOATS * 2;
            a.queue.drain(..excess);
        }
        while a.queue.len() >= STEREO_FRAME_FLOATS {
            let mut pcm = [0f32; STEREO_FRAME_FLOATS];
            for (dst, src) in pcm.iter_mut().zip(a.queue.drain(..STEREO_FRAME_FLOATS)) {
                *dst = src;
            }
            let mut out = [0u8; 1500];
            let Ok(n) = a.encoder.encode_float(&pcm, &mut out) else {
                continue;
            };
            a.last_real_audio = Some(now);
            a.silence_mode = false;
            if let Some((t0, rtp0, k)) = a.timeline.as_mut() {
                let tick_time = *t0 + AUDIO_FRAME * *k;
                if tick_time > now + RAW_AHEAD_CAP {
                    continue;
                }
                let behind = now.saturating_duration_since(tick_time);
                if behind > Duration::from_millis(100) {
                    *k = k.wrapping_add((behind.as_millis() / 10) as u32);
                }
                let rtp_ts = rtp0.wrapping_add(AUDIO_FRAME_TICKS.wrapping_mul(*k));
                *k = k.wrapping_add(1);
                a.emit_frame(
                    &out[..n],
                    rtp_ts,
                    now,
                    &session.audio_cfg,
                    &session.udp,
                    session.udp_addr,
                );
            }
        }
    }

    fn request_keyframe(&self) {
        let _ = self.keyframe_tx.send(None);
        crate::capture::fire_poke(&self.arrival_poke);
    }
}

fn return_or_drop(ask_kf: &mut bool, hub: &CastDirectHub) {
    if *ask_kf {
        *ask_kf = false;
        hub.request_keyframe();
    }
}

impl Drop for CastDirectHub {
    fn drop(&mut self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.active_flag.store(false, Ordering::SeqCst);
        if let Some(s) = self.active.lock().unwrap_or_else(|e| e.into_inner()).take() {
            s.shutdown();
        }
    }
}

fn open_udp(remote: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if remote.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_send_buffer_size(256 << 10);
    let _ = sock.set_recv_buffer_size(256 << 10);
    let bind_any: SocketAddr = if remote.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    sock.bind(&bind_any.into())?;
    let udp: UdpSocket = sock.into();
    udp.set_read_timeout(Some(Duration::from_millis(25)))?;
    Ok(udp)
}

fn send_initial_srs(
    udp: &UdpSocket,
    udp_addr: SocketAddr,
    clock: &SharedClock,
    video_ssrc: u32,
    audio_ssrc: u32,
) {
    let now_ns = unix_now_ns();
    for (ssrc, hz) in [(video_ssrc, VIDEO_CLOCK_HZ), (audio_ssrc, AUDIO_CLOCK_HZ)] {
        if let Some((ntp_s, ntp_f, ts)) = clock.sr_timestamps(now_ns, hz) {
            let _ = udp.send_to(&build_sender_report(ssrc, ntp_s, ntp_f, ts, 0, 0), udp_addr);
        }
    }
}

fn rtcp_matches_receiver_ssrc(buf: &[u8], video_rx_ssrc: u32, audio_rx_ssrc: u32) -> bool {
    if buf.len() < 8 || (buf[0] >> 6) != 2 {
        return false;
    }
    let ssrc = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    ssrc == video_rx_ssrc || ssrc == audio_rx_ssrc
}

fn probe_receiver(
    udp_addr: SocketAddr,
    clock: &SharedClock,
    v_tx: u32,
    v_rx: u32,
    a_tx: u32,
    a_rx: u32,
) -> Option<UdpSocket> {
    let udp = open_udp(udp_addr).ok()?;
    send_initial_srs(&udp, udp_addr, clock, v_tx, a_tx);
    let started = Instant::now();
    let mut retried = false;
    let mut buf = [0u8; 2048];
    while started.elapsed() < PROBE_TIMEOUT {
        if !retried && started.elapsed() >= PROBE_RETRY_AT {
            retried = true;
            send_initial_srs(&udp, udp_addr, clock, v_tx, a_tx);
        }
        let Ok((n, src)) = udp.recv_from(&mut buf) else {
            continue;
        };
        if src == udp_addr && rtcp_matches_receiver_ssrc(&buf[..n], v_rx, a_rx) {
            return Some(udp);
        }
    }
    None
}

fn audio_in_flight(next_frame_id: u32, last_acked: u32) -> u32 {
    if last_acked == NO_ACK {
        next_frame_id
    } else {
        next_frame_id.wrapping_sub(last_acked.wrapping_add(1))
    }
}

fn downmix_stereo(row: &[f32]) -> (f32, f32) {
    const K: f32 = std::f32::consts::FRAC_1_SQRT_2;
    match row.len() {
        0 => (0.0, 0.0),
        1 => (row[0], row[0]),
        2..=5 => (row[0], row[1]),
        6 => {
            let c = row[2] * K;
            (
                (row[0] + c + row[4] * K).clamp(-1.0, 1.0),
                (row[1] + c + row[5] * K).clamp(-1.0, 1.0),
            )
        }
        _ => {
            let c = row[2] * K;
            (
                (row[0] + c + (row[4] + row[6]) * K).clamp(-1.0, 1.0),
                (row[1] + c + (row[5] + row[7]) * K).clamp(-1.0, 1.0),
            )
        }
    }
}

fn run_io_loop(
    session: Arc<DirectSession>,
    session_stop: Arc<AtomicBool>,
    keyframe_tx: std::sync::mpsc::Sender<Option<u32>>,
    arrival_poke: crate::capture::PokeSlot,
) {
    let mut last_sr = Instant::now() - SR_INTERVAL;
    let mut last_stats = Instant::now();
    let mut rtcp_rx = 0u64;
    let mut v_nacks = 0u64;
    let mut a_nacks = 0u64;
    let mut plis = 0u64;
    let mut v_ack = None;
    let mut a_ack = None;
    let mut v_delay = 0u16;
    let mut a_delay = 0u16;
    let mut buf = [0u8; 2048];

    while !session.stop.load(Ordering::Relaxed) && !session_stop.load(Ordering::Relaxed) {
        let now = Instant::now();

        if last_sr.elapsed() >= SR_INTERVAL {
            last_sr = now;
            let now_ns = unix_now_ns();
            if let Some((ntp_s, ntp_f, v_ts)) =
                session.clock.sr_timestamps(now_ns, VIDEO_CLOCK_HZ)
            {
                let (pkts, octs) = {
                    let v = session.video.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        v.sent_packets.load(Ordering::Relaxed),
                        v.sent_octets.load(Ordering::Relaxed),
                    )
                };
                let sr = build_sender_report(
                    session.video_cfg.sender_ssrc,
                    ntp_s,
                    ntp_f,
                    v_ts,
                    pkts,
                    octs,
                );
                let _ = session.udp.send_to(&sr, session.udp_addr);
            }
            if let Some((ntp_s, ntp_f, a_ts)) =
                session.clock.sr_timestamps(now_ns, AUDIO_CLOCK_HZ)
            {
                let (pkts, octs) = {
                    let a = session.audio.lock().unwrap_or_else(|e| e.into_inner());
                    (
                        a.sent_packets.load(Ordering::Relaxed),
                        a.sent_octets.load(Ordering::Relaxed),
                    )
                };
                let sr = build_sender_report(
                    session.audio_cfg.sender_ssrc,
                    ntp_s,
                    ntp_f,
                    a_ts,
                    pkts,
                    octs,
                );
                let _ = session.udp.send_to(&sr, session.udp_addr);
            }
        }

        // Send 10 ms Opus silence when desktop audio pauses past the jitter grace window.
        {
            let mut a = session.audio.lock().unwrap_or_else(|e| e.into_inner());
            a.ensure_timeline(&session.clock, now);
            let stalled = a
                .last_real_audio
                .is_none_or(|t| now.saturating_duration_since(t) >= RAW_SILENCE_GRACE);
            if stalled {
                if !a.silence_mode {
                    a.silence_mode = true;
                    a.underruns.fetch_add(1, Ordering::Relaxed);
                }
                while let Some((t0, rtp0, k)) = a.timeline.as_mut() {
                    let due = *t0 + AUDIO_FRAME * *k;
                    if now < due {
                        break;
                    }
                    let behind = now.saturating_duration_since(due);
                    if behind > Duration::from_millis(100) {
                        *k = k.wrapping_add((behind.as_millis() / 10) as u32);
                    }
                    let rtp_ts = rtp0.wrapping_add(AUDIO_FRAME_TICKS.wrapping_mul(*k));
                    *k = k.wrapping_add(1);
                    a.emit_frame(
                        &OPUS_SILENCE_10MS,
                        rtp_ts,
                        now,
                        &session.audio_cfg,
                        &session.udp,
                        session.udp_addr,
                    );
                }
            }
        }

        if last_stats.elapsed() >= STATS_INTERVAL {
            last_stats = now;
            let (v_frame, v_pkts, udp_err) = {
                let v = session.video.lock().unwrap_or_else(|e| e.into_inner());
                (
                    v.latest_frame_id,
                    v.sent_packets.load(Ordering::Relaxed),
                    v.udp_errors.load(Ordering::Relaxed),
                )
            };
            let (a_frame, a_pkts, a_underruns, a_drop, a_trim_ms, a_ack_raw) = {
                let a = session.audio.lock().unwrap_or_else(|e| e.into_inner());
                (
                    a.latest_frame_id,
                    a.sent_packets.load(Ordering::Relaxed),
                    a.underruns.load(Ordering::Relaxed),
                    a.dropped_in_flight.load(Ordering::Relaxed),
                    a.trimmed_frames.load(Ordering::Relaxed) * 10,
                    a.last_acked_frame_id.load(Ordering::Relaxed),
                )
            };
            let a_in_flight = a_frame.map_or(0, |f| audio_in_flight(f.wrapping_add(1), a_ack_raw));
            tracing::info!(
                ?v_frame,
                v_pkts,
                ?a_frame,
                a_pkts,
                rtcp_rx,
                ?v_ack,
                ?a_ack,
                v_nacks,
                a_nacks,
                plis,
                udp_err,
                a_underruns,
                a_in_flight,
                a_drop,
                a_trim_ms,
                v_delay,
                a_delay,
                "cast direct stats"
            );
        }

        let Ok((n, _)) = session.udp.recv_from(&mut buf) else {
            continue;
        };
        rtcp_rx += 1;
        let latest_v = session
            .video
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_frame_id;
        let latest_a = session
            .audio
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_frame_id;
        let fb = parse_compound_rtcp(
            &buf[..n],
            session.video_cfg.sender_ssrc,
            latest_v,
            session.audio_cfg.sender_ssrc,
            latest_a,
        );
        if fb.pli_ssrcs.contains(&session.video_cfg.sender_ssrc) {
            plis += 1;
            let _ = keyframe_tx.send(None);
            crate::capture::fire_poke(&arrival_poke);
        }
        for cast_fb in fb.cast {
            if cast_fb.media_ssrc == session.video_cfg.sender_ssrc {
                v_delay = cast_fb.playout_delay_ms;
                if let Some(id) = cast_fb.acked_frame_id {
                    v_ack = Some(id);
                }
                v_nacks += cast_fb.nacks.len() as u64;
                let mut retransmit = Vec::new();
                let mut missing = false;
                {
                    let mut v = session.video.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(id) = cast_fb.acked_frame_id {
                        v.ring.ack_through(id);
                    }
                    for nack in &cast_fb.nacks {
                        let found =
                            v.ring
                                .packets_for(nack.frame_id, nack.all_packets, &nack.packet_ids);
                        if found.is_empty() {
                            missing = true;
                        } else {
                            retransmit.extend(found.into_iter().map(|p| p.to_vec()));
                        }
                    }
                }
                for pkt in &retransmit {
                    let _ = session.udp.send_to(pkt, session.udp_addr);
                }
                if missing {
                    let _ = keyframe_tx.send(None);
                    crate::capture::fire_poke(&arrival_poke);
                }
            } else if cast_fb.media_ssrc == session.audio_cfg.sender_ssrc {
                a_delay = cast_fb.playout_delay_ms;
                if let Some(id) = cast_fb.acked_frame_id {
                    a_ack = Some(id);
                }
                a_nacks += cast_fb.nacks.len() as u64;
                let mut retransmit = Vec::new();
                {
                    let mut a = session.audio.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(id) = cast_fb.acked_frame_id {
                        a.ring.ack_through(id);
                        let prev = a.last_acked_frame_id.load(Ordering::Relaxed);
                        if prev == NO_ACK || id.wrapping_sub(prev) < 0x8000_0000 {
                            a.last_acked_frame_id.store(id, Ordering::Relaxed);
                        }
                    }
                    for nack in &cast_fb.nacks {
                        let found =
                            a.ring
                                .packets_for(nack.frame_id, nack.all_packets, &nack.packet_ids);
                        retransmit.extend(found.into_iter().map(|p| p.to_vec()));
                    }
                }
                for pkt in &retransmit {
                    let _ = session.udp.send_to(pkt, session.udp_addr);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtcp_matches_only_expected_receiver_ssrcs() {
        let mut pkt = [0x80u8, 201, 0, 1, 0, 0, 0, 0];
        pkt[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        assert!(rtcp_matches_receiver_ssrc(&pkt, 0x1234_5678, 0x9999_9999));
        assert!(rtcp_matches_receiver_ssrc(&pkt, 0x1111_1111, 0x1234_5678));
        assert!(!rtcp_matches_receiver_ssrc(&pkt, 0x1111_1111, 0x9999_9999));
        assert!(!rtcp_matches_receiver_ssrc(&pkt[..7], 0x1234_5678, 0));
        pkt[0] = 0x40;
        assert!(!rtcp_matches_receiver_ssrc(&pkt, 0x1234_5678, 0));
    }

    #[test]
    fn client_cmd_json_round_trips() {
        let start = ClientCmd::Start {
            udp_addr: "172.22.22.232:57657".into(),
            video_sender_ssrc: 10,
            video_receiver_ssrc: 11,
            video_key_hex: "00".repeat(16),
            video_iv_hex: "11".repeat(16),
            audio_sender_ssrc: 20,
            audio_receiver_ssrc: 21,
            audio_key_hex: "22".repeat(16),
            audio_iv_hex: "33".repeat(16),
            target_delay_ms: 20,
        };
        let encoded = serde_json::to_string(&start).unwrap();
        let decoded: ClientCmd = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, start);

        let stop: ClientCmd = serde_json::from_str(r#"{"type":"stop"}"#).unwrap();
        assert_eq!(stop, ClientCmd::Stop);
    }

    #[test]
    fn default_startup_trim_tracks_target_delay() {
        assert_eq!(default_startup_trim_ms(200), 500);
        assert_eq!(default_startup_trim_ms(80), 620);
        assert_eq!(default_startup_trim_ms(20), 680);
        assert_eq!(default_startup_trim_ms(1000), 0);
    }
}
