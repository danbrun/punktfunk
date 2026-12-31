//! Android Cast relay plane: two-phase `0F5096E8` session parking and media pump threads.
//!
//! Before dialing `punktfunk-host`, Kotlin calls `nativeCastOpenSession` to launch `0F5096E8`,
//! discover the receiver's codecs and target TV dimensions, and park the live Cast V2 session.
//! Once `nativeConnect` succeeds, `nativeAttachCast` binds the parked session onto
//! [`SessionHandle::cast`](crate::session::SessionHandle), renegotiating the video stream in
//! place if the host settled on a fallback codec, and spawns dedicated video, audio, and RTCP
//! threads without opening `AMediaCodec` or `AAudio`.

use crate::cast_net::socket_binder;
use crate::session::{jni_guard, lock_recover, HandleTable, SESSIONS};
use jni::errors::LogErrorAndDefault;
use jni::objects::{JObject, JString};
use jni::sys::{jboolean, jint, jlong};
use jni::EnvUnowned;
use pf_cast::channel::{CastControlSession, CastNegotiated, CastOpenOptions};
use pf_cast::intake::{IntakeDecision, OpusBundler, VideoIntake, OPUS_SILENCE_10MS};
use pf_cast::rtcp::{build_sender_report, parse_compound_rtcp, unix_now_ns, SharedClock};
use pf_cast::rtp::{
    CastRtpPacketizer, FrameMeta, RetransmitRing, AUDIO_CLOCK_HZ, AUDIO_PAYLOAD_TYPE,
    DEFAULT_MAX_PACKET_BYTES, VIDEO_CLOCK_HZ, VIDEO_PAYLOAD_TYPE,
};
use pf_cast::SocketBinder;
use pf_video_codec::Codec;
use punktfunk_core::audio::plane::{PlaneDecoder, PlaneFormat};
use punktfunk_core::client::NativeClient;
use punktfunk_core::error::PunktfunkError;
use punktfunk_core::packet::FLAG_SOF;
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(crate) const CAST_STATUS_IDLE: i32 = 0;
pub(crate) const CAST_STATUS_CONNECTING: i32 = 1;
pub(crate) const CAST_STATUS_STREAMING: i32 = 2;
pub(crate) const CAST_STATUS_FAILED: i32 = 3;

const CAST_OPEN_TIMEOUT: Duration = Duration::from_secs(12);
const CAST_STOP_WAIT: Duration = Duration::from_millis(1500);
const SR_INTERVAL: Duration = Duration::from_millis(500);
const KEEPALIVE_POLL_INTERVAL: Duration = Duration::from_millis(200);
const VIDEO_RING_FRAMES: usize = 128;
const AUDIO_RING_FRAMES: usize = 64;
const IN_FLIGHT_MAX: usize = 128;
const NO_ACK: u32 = u32::MAX;
const STARTUP_TRIM_ANCHOR_MS: u32 = 700;
const STARTUP_TRIM_DELAY: Duration = Duration::from_millis(1500);
const DEFAULT_TRIM_CHUNK_MS: u32 = 80;
const TRIM_COOLDOWN_FRAMES: u32 = 2;
const DEFAULT_AUDIO_MAX_IN_FLIGHT: u32 = 60;
const DEFAULT_STARTUP_VIDEO_HOLD_MS: u32 = 450;
const RAW_SILENCE_GRACE: Duration = Duration::from_millis(45);
const RAW_AHEAD_CAP: Duration = Duration::from_millis(10);
const RAW_BUNDLER_FLUSH: Duration = Duration::from_millis(12);
const PROP_POLL_INTERVAL: Duration = Duration::from_millis(200);

fn default_startup_trim_ms(target_delay_ms: u16) -> u32 {
    STARTUP_TRIM_ANCHOR_MS.saturating_sub(u32::from(target_delay_ms))
}

struct ParkedCast {
    control: CastControlSession,
    negotiated: CastNegotiated,
    binder: Option<SocketBinder>,
    device_name: String,
}

static PARKED_CAST: HandleTable<Mutex<Option<ParkedCast>>> =
    HandleTable::new(0x5000_0000_0000_0001);

/// Session-scoped Cast state read by `nativeCastStatus` and `nativeCastLastError`.
pub(crate) struct CastStatusCell {
    state: AtomicI32,
    last_error: Mutex<String>,
}

impl Default for CastStatusCell {
    fn default() -> Self {
        Self {
            state: AtomicI32::new(CAST_STATUS_IDLE),
            last_error: Mutex::new(String::new()),
        }
    }
}

impl CastStatusCell {
    pub(crate) fn status(&self) -> i32 {
        self.state.load(Ordering::Acquire)
    }

    pub(crate) fn set_streaming(&self) {
        lock_recover(&self.last_error).clear();
        self.state.store(CAST_STATUS_STREAMING, Ordering::Release);
    }

    pub(crate) fn set_idle(&self) {
        self.state.store(CAST_STATUS_IDLE, Ordering::Release);
    }

    pub(crate) fn set_failed(&self, token: &str) {
        *lock_recover(&self.last_error) = token.to_string();
        self.state.store(CAST_STATUS_FAILED, Ordering::Release);
    }

    pub(crate) fn last_error(&self) -> String {
        lock_recover(&self.last_error).clone()
    }
}

#[derive(Clone, Copy)]
struct InFlightVideo {
    cast_frame_id: u32,
    source_index: u32,
    pts_ns: u64,
    handed_wall_ns: u64,
}

struct VideoRelayShared {
    ring: RetransmitRing,
    in_flight: VecDeque<InFlightVideo>,
    latest_frame_id: Option<u32>,
    sent_packets: AtomicU32,
    sent_octets: AtomicU32,
    latest_pts_ns: AtomicU64,
    latest_rtp_ts: AtomicU32,
    udp_errors: AtomicU32,
}

struct AudioRelayShared {
    ring: RetransmitRing,
    latest_frame_id: Option<u32>,
    sent_packets: AtomicU32,
    sent_octets: AtomicU32,
    latest_pts_ns: AtomicU64,
    latest_rtp_ts: AtomicU32,
    max_gap_us: AtomicU64,
    max_queued_ms: AtomicU32,
    underruns: AtomicU32,
    last_acked_frame_id: AtomicU32,
    dropped_in_flight: AtomicU64,
    trimmed_frames: AtomicU64,
}

/// Active Cast relay owned by [`SessionHandle::cast`](crate::session::SessionHandle).
pub(crate) struct CastRelay {
    shutdown: Arc<AtomicBool>,
    done: mpsc::Receiver<()>,
    joins: Vec<JoinHandle<()>>,
}

impl Drop for CastRelay {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + CAST_STOP_WAIT;
        let total = self.joins.len();
        let mut finished = 0usize;
        while finished < total {
            let rem = deadline.saturating_duration_since(Instant::now());
            match self.done.recv_timeout(rem) {
                Ok(()) => finished += 1,
                Err(_) => break,
            }
        }
        if finished == total {
            for j in self.joins.drain(..) {
                let _ = j.join();
            }
        } else {
            log::warn!("cast relay worker threads exceeded stop deadline ({finished}/{total})");
        }
    }
}

fn resolve_cast_addr(addr: &str, port: u16) -> Option<SocketAddr> {
    let trimmed = addr.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (trimmed, port).to_socket_addrs().ok()?.next()
}

fn open_udp_socket(remote: SocketAddr, binder: Option<&SocketBinder>) -> std::io::Result<UdpSocket> {
    let domain = if remote.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(bind_fn) = binder {
        bind_fn(&sock)?;
    }
    let _ = sock.set_send_buffer_size(128 << 10);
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

/// Phase 1: open `0F5096E8` on the Chromecast, negotiate display/codecs, and park the session.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastOpenSession<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    addr: JString<'local>,
    port: jint,
    net_handle: jlong,
    device_name: JString<'local>,
    model: JString<'local>,
    preferred_codec: jint,
    target_delay_ms: jint,
) -> JString<'local> {
    env.with_env(|env| -> jni::errors::Result<JString<'local>> {
        let addr_s = addr.try_to_string(env).unwrap_or_default();
        let name_s = device_name.try_to_string(env).unwrap_or_default();
        let model_s = model.try_to_string(env).unwrap_or_default();
        let port_u16 = u16::try_from(port).unwrap_or(8009);
        let net_u64 = net_handle as u64;
        let pref = u8::try_from(preferred_codec).ok().and_then(Codec::from_bit);
        let mut delay = u16::try_from(target_delay_ms.clamp(20, 1000)).unwrap_or(20);
        if let Some(raw) = crate::sys::sysprop(c"debug.punktfunk.cast_target_delay_ms") {
            if let Ok(parsed) = raw.trim().parse::<u32>() {
                delay = parsed.clamp(20, 1000) as u16;
                log::info!("cast target_delay_ms overridden via sysprop: {delay}");
            }
        }

        let payload = jni_guard(
            json!({"error": "cast-protocol"}).to_string(),
            move || {
                let Some(sock_addr) = resolve_cast_addr(&addr_s, port_u16) else {
                    return json!({"error": "cast-unreachable"}).to_string();
                };
                let binder = socket_binder(net_u64);
                match CastControlSession::open(CastOpenOptions {
                    addr: sock_addr,
                    model: model_s,
                    preferred_codec: pref,
                    target_delay_ms: delay,
                    binder: binder.clone(),
                    timeout: CAST_OPEN_TIMEOUT,
                }) {
                    Ok((control, negotiated)) => {
                        let resp = json!({
                            "cast_handle": 0i64,
                            "width": negotiated.display_width,
                            "height": negotiated.display_height,
                            "hz": negotiated.display_hz,
                            "refresh_mhz": negotiated.display_milli_hz,
                            "codec_bits": negotiated.codec_bits,
                            "selected_codec": negotiated.selected_codec.bit(),
                            "max_bitrate_bps": negotiated.max_bitrate_bps.unwrap_or(0),
                            "max_pixels_per_sec": negotiated.max_pixels_per_sec.unwrap_or(0),
                        });
                        let handle = PARKED_CAST.insert(Mutex::new(Some(ParkedCast {
                            control,
                            negotiated,
                            binder,
                            device_name: if name_s.trim().is_empty() {
                                "Chromecast".into()
                            } else {
                                name_s
                            },
                        })));
                        let mut obj = resp;
                        obj["cast_handle"] = json!(handle);
                        obj.to_string()
                    }
                    Err(e) => {
                        log::warn!("nativeCastOpenSession to {sock_addr} failed: {e}");
                        json!({"error": e.token()}).to_string()
                    }
                }
            },
        );
        env.new_string(payload)
    })
    .resolve::<LogErrorAndDefault>()
}

/// Close and discard an unattached parked Cast session (when the host connect fails or cancels).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastCloseSession(
    _env: EnvUnowned,
    _this: JObject,
    cast_handle: jlong,
) {
    jni_guard((), || {
        if let Some(slot) = PARKED_CAST.remove(cast_handle) {
            if let Some(parked) = lock_recover(&slot).take() {
                parked.control.stop();
            }
        }
    })
}

/// Attach a parked Cast session onto a connected Punktfunk session and start RTP/RTCP relay.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeAttachCast(
    _env: EnvUnowned,
    _this: JObject,
    handle: jlong,
    cast_handle: jlong,
) -> jboolean {
    jni_guard(false, || {
        let Some(parked_arc) = PARKED_CAST.remove(cast_handle) else {
            return false;
        };
        let Some(mut parked) = lock_recover(&parked_arc).take() else {
            return false;
        };
        let Some(h) = SESSIONS.get(handle) else {
            parked.control.stop();
            return false;
        };

        // Stop local decode, keep-alive drain, and local audio before taking the media queues.
        h.stop_local_media_for_cast();
        h.cast_status
            .state
            .store(CAST_STATUS_CONNECTING, Ordering::Release);

        let host_codec = h.client.video_format().codec;
        if host_codec == Codec::PyroWave {
            log::warn!("cast relay cannot forward PyroWave without redial");
            h.cast_status.set_failed("cast-codec");
            parked.control.stop();
            return false;
        }
        if host_codec != parked.negotiated.selected_codec {
            match parked.control.renegotiate_video_codec(host_codec) {
                Ok(updated) => parked.negotiated = updated,
                Err(e) => {
                    log::warn!("cast in-place codec renegotiation to {host_codec:?} failed: {e}");
                    h.cast_status.set_failed(e.token());
                    parked.control.stop();
                    return false;
                }
            }
        }

        let _ = h.client.set_cursor_render(false);
        h.client.set_wave_heals(false);
        let _ = h.client.set_video_paused(false);
        h.stats.set_decoder(
            &format!("{} · Cast", parked.device_name),
            parked.negotiated.target_delay_ms <= 80,
        );

        let direct_err = match try_start_direct(&h.client, &parked.negotiated) {
            Ok(()) => {
                h.stats
                    .set_decoder(&format!("{} · Cast (Direct)", parked.device_name), true);
                let client = h.client.clone();
                let status = h.cast_status.clone();
                let control = parked.control;
                let started =
                    h.cast
                        .replace(move || spawn_direct_keepalive(client, status.clone(), control));
                if started {
                    log::info!(
                        "cast direct LAN mode active: codec={:?} udp={} delay_ms={}",
                        parked.negotiated.selected_codec,
                        parked.negotiated.udp_addr,
                        parked.negotiated.target_delay_ms,
                    );
                    h.cast_status.set_streaming();
                } else {
                    h.cast_status.set_failed("cast-protocol");
                }
                return started;
            }
            Err(reason) => reason,
        };
        log::info!("cast direct unavailable ({direct_err}) — falling back to phone relay");

        let udp = match open_udp_socket(parked.negotiated.udp_addr, parked.binder.as_ref()) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                log::warn!("cast UDP socket open failed: {e}");
                h.cast_status.set_failed("cast-unreachable");
                parked.control.stop();
                return false;
            }
        };

        let _ = h.client.request_keyframe();

        let client = h.client.clone();
        let stats = h.stats.clone();
        let status = h.cast_status.clone();
        let neg = parked.negotiated;
        let control = parked.control;

        log::info!(
            "cast relay starting: codec={:?} udp={} video_ssrc={} audio_ssrc={} delay_ms={}",
            neg.selected_codec,
            neg.udp_addr,
            neg.video.sender_ssrc,
            neg.audio.sender_ssrc,
            neg.target_delay_ms,
        );
        let started = h.cast.replace(move || spawn_relay(client, stats, status.clone(), control, neg, udp));
        if started {
            h.cast_status.set_streaming();
        } else {
            h.cast_status.set_failed("cast-protocol");
        }
        started
    })
}

/// Stop the active Cast relay on `handle`, restoring wave-heal defaults for local decode.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeStopCast(
    _env: EnvUnowned,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || {
        if let Some(h) = SESSIONS.get(handle) {
            h.cast.stop();
            h.client.set_wave_heals(true);
            h.cast_status.set_idle();
        }
    })
}

/// Poll the session's Cast relay state (`0` idle, `1` connecting, `2` streaming, `3` failed).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastStatus(
    _env: EnvUnowned,
    _this: JObject,
    handle: jlong,
) -> jint {
    jni_guard(CAST_STATUS_IDLE, || {
        SESSIONS
            .get(handle)
            .map_or(CAST_STATUS_IDLE, |h| h.cast_status.status())
    })
}

/// Return the error token of the most recent Cast relay failure on `handle` (empty if none).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastLastError<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> JString<'local> {
    env.with_env(|env| -> jni::errors::Result<JString<'local>> {
        let tok = SESSIONS
            .get(handle)
            .map(|h| h.cast_status.last_error())
            .unwrap_or_default();
        env.new_string(tok)
    })
    .resolve::<LogErrorAndDefault>()
}

struct DoneSignal(mpsc::Sender<()>);

impl Drop for DoneSignal {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

const DIRECT_START_TIMEOUT: Duration = Duration::from_millis(600);

fn try_start_direct(client: &NativeClient, neg: &CastNegotiated) -> Result<(), String> {
    if !client.cast_direct_enabled() {
        return Err("host-unsupported".into());
    }
    if read_u32_prop(c"debug.punktfunk.cast_direct", 1) == 0 {
        return Err("disabled".into());
    }
    while client.next_cast_direct(Duration::ZERO).is_ok() {}
    let payload = json!({
        "type": "start",
        "udp_addr": neg.udp_addr.to_string(),
        "video_sender_ssrc": neg.video.sender_ssrc,
        "video_receiver_ssrc": neg.video.receiver_ssrc,
        "video_key_hex": &*neg.video.keys.key_hex(),
        "video_iv_hex": &*neg.video.keys.iv_mask_hex(),
        "audio_sender_ssrc": neg.audio.sender_ssrc,
        "audio_receiver_ssrc": neg.audio.receiver_ssrc,
        "audio_key_hex": &*neg.audio.keys.key_hex(),
        "audio_iv_hex": &*neg.audio.keys.iv_mask_hex(),
        "target_delay_ms": neg.target_delay_ms,
    })
    .to_string();
    client
        .send_cast_direct(payload)
        .map_err(|_| "send-failed".to_string())?;
    let deadline = Instant::now() + DIRECT_START_TIMEOUT;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err("timeout".into());
        };
        match client.next_cast_direct(rem) {
            Ok(raw) => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    continue;
                };
                match v.get("type").and_then(|t| t.as_str()) {
                    Some("started") => return Ok(()),
                    Some("fallback") => {
                        let reason = v
                            .get("reason")
                            .and_then(|r| r.as_str())
                            .unwrap_or("host-fallback");
                        return Err(reason.to_string());
                    }
                    _ => continue,
                }
            }
            Err(PunktfunkError::NoFrame) => return Err("timeout".into()),
            Err(_) => return Err("closed".into()),
        }
    }
}

fn spawn_direct_keepalive(
    client: Arc<NativeClient>,
    status: Arc<CastStatusCell>,
    mut control: CastControlSession,
) -> Option<CastRelay> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let sd = shutdown.clone();
    let handle = std::thread::Builder::new()
        .name("pf-cast-direct-ka".into())
        .spawn(move || {
            let _done = DoneSignal(done_tx);
            while !sd.load(Ordering::Relaxed) {
                match control.poll_keepalive() {
                    Ok(true) => {}
                    Ok(false) => {
                        log::info!("cast receiver ended the 0F5096E8 session (direct)");
                        status.set_failed("cast-closed");
                        sd.store(true, Ordering::SeqCst);
                        break;
                    }
                    Err(e) => {
                        log::warn!("cast control heartbeat lost (direct): {e}");
                        status.set_failed(e.token());
                        sd.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                while let Ok(raw) = client.next_cast_direct(Duration::ZERO) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                        if v.get("type").and_then(|t| t.as_str()) == Some("stopped") {
                            log::info!("cast direct stopped by host");
                            status.set_failed("cast-closed");
                            sd.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
                std::thread::sleep(KEEPALIVE_POLL_INTERVAL);
            }
            control.stop();
            let _ = client.send_cast_direct(r#"{"type":"stop"}"#.into());
        })
        .ok()?;
    Some(CastRelay {
        shutdown,
        done: done_rx,
        joins: vec![handle],
    })
}

fn spawn_relay(
    client: Arc<NativeClient>,
    stats: Arc<crate::stats::VideoStats>,
    status: Arc<CastStatusCell>,
    control: CastControlSession,
    neg: CastNegotiated,
    udp: Arc<UdpSocket>,
) -> Option<CastRelay> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let clock = Arc::new(SharedClock::new());
    let v_shared = Arc::new(Mutex::new(VideoRelayShared {
        ring: RetransmitRing::new(VIDEO_RING_FRAMES),
        in_flight: VecDeque::with_capacity(IN_FLIGHT_MAX),
        latest_frame_id: None,
        sent_packets: AtomicU32::new(0),
        sent_octets: AtomicU32::new(0),
        latest_pts_ns: AtomicU64::new(0),
        latest_rtp_ts: AtomicU32::new(0),
        udp_errors: AtomicU32::new(0),
    }));
    let a_shared = Arc::new(Mutex::new(AudioRelayShared {
        ring: RetransmitRing::new(AUDIO_RING_FRAMES),
        latest_frame_id: None,
        sent_packets: AtomicU32::new(0),
        sent_octets: AtomicU32::new(0),
        latest_pts_ns: AtomicU64::new(0),
        latest_rtp_ts: AtomicU32::new(0),
        max_gap_us: AtomicU64::new(0),
        max_queued_ms: AtomicU32::new(0),
        underruns: AtomicU32::new(0),
        last_acked_frame_id: AtomicU32::new(NO_ACK),
        dropped_in_flight: AtomicU64::new(0),
        trimmed_frames: AtomicU64::new(0),
    }));

    let (done_tx, done_rx) = mpsc::channel::<()>();
    let mut joins = Vec::with_capacity(3);

    // A receiver drops packet 0 of every frame that arrives before its stream's first Sender
    // Report, so both reports go out before any media.
    let now_ns = unix_now_ns();
    for (ssrc, hz) in [
        (neg.video.sender_ssrc, VIDEO_CLOCK_HZ),
        (neg.audio.sender_ssrc, AUDIO_CLOCK_HZ),
    ] {
        if let Some((ntp_s, ntp_f, ts)) = clock.sr_timestamps(now_ns, hz) {
            let _ = udp.send_to(&build_sender_report(ssrc, ntp_s, ntp_f, ts, 0, 0), neg.udp_addr);
        }
    }

    // 1. Video relay thread (`pf-cast-video`).
    {
        let sd = shutdown.clone();
        let done = done_tx.clone();
        let c = client.clone();
        let st = stats.clone();
        let clk = clock.clone();
        let vs = v_shared.clone();
        let sock = udp.clone();
        let v_stream = neg.video.clone();
        let udp_addr = neg.udp_addr;
        let handle = std::thread::Builder::new()
            .name("pf-cast-video".into())
            .spawn(move || {
                let _done = DoneSignal(done);
                run_video_loop(c, st, clk, vs, sock, udp_addr, v_stream, sd);
            })
            .ok()?;
        joins.push(handle);
    }

    // 2. Audio relay thread (`pf-cast-audio`).
    {
        let sd = shutdown.clone();
        let done = done_tx.clone();
        let c = client.clone();
        let clk = clock.clone();
        let ashr = a_shared.clone();
        let sock = udp.clone();
        let a_stream = neg.audio.clone();
        let udp_addr = neg.udp_addr;
        let target_delay_ms = neg.target_delay_ms;
        let handle = std::thread::Builder::new()
            .name("pf-cast-audio".into())
            .spawn(move || {
                let _done = DoneSignal(done);
                run_audio_loop(
                    c,
                    clk,
                    ashr,
                    sock,
                    udp_addr,
                    a_stream,
                    target_delay_ms,
                    sd,
                );
            })
            .ok()?;
        joins.push(handle);
    }

    // 3. RTCP feedback + Sender Report + Cast V2 keepalive thread (`pf-cast-rtcp`).
    {
        let sd = shutdown.clone();
        let done = done_tx;
        let handle = std::thread::Builder::new()
            .name("pf-cast-rtcp".into())
            .spawn(move || {
                let _done = DoneSignal(done);
                run_rtcp_loop(
                    client, stats, status, control, neg, clock, v_shared, a_shared, udp, sd,
                );
            })
            .ok()?;
        joins.push(handle);
    }

    Some(CastRelay {
        shutdown,
        done: done_rx,
        joins,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_video_loop(
    client: Arc<NativeClient>,
    stats: Arc<crate::stats::VideoStats>,
    clock: Arc<SharedClock>,
    shared: Arc<Mutex<VideoRelayShared>>,
    udp: Arc<UdpSocket>,
    udp_addr: SocketAddr,
    stream: pf_cast::channel::NegotiatedStream,
    shutdown: Arc<AtomicBool>,
) {
    let mut current_codec = client.video_format().codec;
    let mut intake = VideoIntake::new(current_codec);
    let mut rtp = CastRtpPacketizer::new(
        stream.sender_ssrc,
        VIDEO_PAYLOAD_TYPE,
        DEFAULT_MAX_PACKET_BYTES,
    );
    let mut logged_first_key = false;
    let mut logged_udp_err = false;
    let startup_hold_ms = read_u32_prop(
        c"debug.punktfunk.cast_startup_video_hold_ms",
        DEFAULT_STARTUP_VIDEO_HOLD_MS,
    )
    .min(1500);
    let mut startup_hold_until: Option<Instant> = None;
    let mut startup_hold_dropped: u32 = 0;

    while !shutdown.load(Ordering::Relaxed) {
        let frame = match client.next_frame(Duration::from_millis(10)) {
            Ok(f) => f,
            Err(PunktfunkError::NoFrame) => continue,
            Err(_) => break,
        };
        while client.next_host_timing(Duration::ZERO).is_ok() {}
        // Hold frames across the receiver's 500 ms startup delay so video does not build a FIFO.
        if let Some(until) = startup_hold_until {
            if Instant::now() < until {
                startup_hold_dropped = startup_hold_dropped.saturating_add(1);
                continue;
            }
            startup_hold_until = None;
            intake.reset_to_keyframe();
            let _ = client.request_keyframe();
            log::info!(
                "cast startup video hold finished: hold_ms={startup_hold_ms} dropped_frames={startup_hold_dropped}"
            );
            continue;
        }
        if !frame.complete || frame.part.is_some_and(|p| !p.first || !p.last) {
            intake.reset_to_keyframe();
            let _ = client.request_keyframe();
            continue;
        }
        if let Some(fmt) = frame.new_format {
            if fmt.codec != current_codec {
                current_codec = fmt.codec;
                intake = VideoIntake::new(current_codec);
            }
        }

        let mode = client.mode();
        stats.note_au(mode, frame.pts_ns / 1_000);

        let is_key = (frame.flags & u32::from(FLAG_SOF)) != 0;
        let (cast_frame_id, ref_frame_id, keyframe, payload) =
            match intake.admit(frame.frame_index, is_key, &frame.data) {
                IntakeDecision::Admitted {
                    cast_frame_id,
                    ref_frame_id,
                    is_keyframe,
                    payload,
                } => (cast_frame_id, ref_frame_id, is_keyframe, payload),
                IntakeDecision::Withheld { ask_keyframe } => {
                    if ask_keyframe {
                        let _ = client.request_keyframe();
                    }
                    continue;
                }
            };

        let first_key_head = (!logged_first_key && keyframe)
            .then(|| payload[..payload.len().min(16)].to_vec());
        let mut encrypted = payload.into_owned();
        stream.keys.apply_in_place(cast_frame_id, &mut encrypted);
        let now_ns = unix_now_ns();
        let rtp_ts = clock.pts_to_rtp(frame.pts_ns, now_ns, VIDEO_CLOCK_HZ);
        let packets = rtp.packetize(
            FrameMeta {
                frame_id: cast_frame_id,
                ref_frame_id,
                rtp_timestamp: rtp_ts,
                is_key_frame: keyframe,
                new_playout_delay_ms: None,
            },
            &encrypted,
        );

        let arm_startup_hold = first_key_head.is_some() && startup_hold_ms > 0;
        if let Some(head) = first_key_head {
            logged_first_key = true;
            log::info!(
                "cast first video keyframe sent: frame_id={} bytes={} packets={} head={:02x?}",
                cast_frame_id,
                encrypted.len(),
                packets.len(),
                head,
            );
        }

        // Pace large keyframe bursts so Android Wi-Fi TX queues do not tail-drop fragments.
        for (idx, pkt) in packets.iter().enumerate() {
            if let Err(e) = udp.send_to(pkt, udp_addr) {
                let g = lock_recover(&shared);
                g.udp_errors.fetch_add(1, Ordering::Relaxed);
                if !logged_udp_err {
                    logged_udp_err = true;
                    log::warn!("cast video UDP send_to {udp_addr} failed: {e}");
                }
            }
            if idx > 0 && (idx & 15) == 0 {
                std::thread::sleep(Duration::from_micros(150));
            }
        }
        if arm_startup_hold {
            startup_hold_until =
                Some(Instant::now() + Duration::from_millis(u64::from(startup_hold_ms)));
            log::info!("cast startup video hold armed: hold_ms={startup_hold_ms}");
        }

        let handed_wall_ns = unix_now_ns();
        let mut guard = lock_recover(&shared);
        guard
            .sent_packets
            .store(rtp.sent_packets(), Ordering::Relaxed);
        guard
            .sent_octets
            .store(rtp.sent_octets(), Ordering::Relaxed);
        guard
            .latest_pts_ns
            .store(frame.pts_ns, Ordering::Relaxed);
        guard.latest_rtp_ts.store(rtp_ts, Ordering::Relaxed);
        guard.latest_frame_id = Some(cast_frame_id);
        guard.ring.insert(cast_frame_id, packets);
        if guard.in_flight.len() == IN_FLIGHT_MAX {
            guard.in_flight.pop_front();
        }
        guard.in_flight.push_back(InFlightVideo {
            cast_frame_id,
            source_index: frame.frame_index,
            pts_ns: frame.pts_ns,
            handed_wall_ns,
        });
    }
}

fn read_u32_prop(name: &std::ffi::CStr, default: u32) -> u32 {
    crate::sys::sysprop(name)
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

fn parse_trim_command(raw: &str) -> Option<(u64, u32)> {
    let (seq_s, ms_s) = raw.trim().split_once(':')?;
    let seq = seq_s.trim().parse::<u64>().ok()?;
    let ms = ms_s.trim().parse::<u32>().ok()?;
    (ms >= 10).then(|| (seq, ms.min(3000)))
}

fn audio_in_flight(next_frame_id: u32, last_acked: u32) -> u32 {
    if last_acked == NO_ACK {
        next_frame_id
    } else {
        next_frame_id.wrapping_sub(last_acked.wrapping_add(1))
    }
}

/// Duration of an RFC 6716 Opus packet in 48 kHz ticks, or `None` if malformed.
fn opus_packet_ticks_48k(pkt: &[u8]) -> Option<u32> {
    let toc = *pkt.first()?;
    let config = toc >> 3;
    let frame_ticks = match config {
        0..=11 => [480u32, 960, 1920, 2880][usize::from(config & 3)],
        12..=15 => [480u32, 960][usize::from(config & 1)],
        _ => [120u32, 240, 480, 960][usize::from(config & 3)],
    };
    let frames = match toc & 3 {
        0 => 1u32,
        1 | 2 => 2u32,
        _ => u32::from(*pkt.get(1)? & 0x3F),
    };
    (frames > 0).then(|| frame_ticks.saturating_mul(frames))
}

fn can_passthrough_opus(fmt: &PlaneFormat) -> bool {
    !fmt.is_pcm() && !fmt.is_bitstream() && fmt.rate_hz == 48_000 && fmt.channels == 2
}

enum AudioMode {
    Unknown,
    RawOpus(OpusBundler),
    Paced(PacedStereoOpus),
}

struct AudioSendGate {
    first_ack_at: Option<Instant>,
    startup_trim_done: bool,
    last_trim_seq: Option<u64>,
    last_prop_poll: Instant,
    trim_remaining_frames: u32,
    trim_chunk_skipped: u32,
    trim_cooldown_frames: u32,
    max_in_flight: u32,
    trim_chunk_frames: u32,
    default_startup_trim_ms: u32,
}

impl AudioSendGate {
    fn new(now: Instant, target_delay_ms: u16) -> Self {
        let max_in_flight = read_u32_prop(
            c"debug.punktfunk.cast_audio_max_in_flight",
            DEFAULT_AUDIO_MAX_IN_FLIGHT,
        )
        .clamp(4, 120);
        let trim_chunk_frames = (read_u32_prop(
            c"debug.punktfunk.cast_audio_trim_chunk_ms",
            DEFAULT_TRIM_CHUNK_MS,
        )
        .clamp(10, 3000)
            / 10)
            .max(1);
        Self {
            first_ack_at: None,
            startup_trim_done: false,
            last_trim_seq: None,
            last_prop_poll: now - PROP_POLL_INTERVAL,
            trim_remaining_frames: 0,
            trim_chunk_skipped: 0,
            trim_cooldown_frames: 0,
            max_in_flight,
            trim_chunk_frames,
            default_startup_trim_ms: default_startup_trim_ms(target_delay_ms),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        payload: &[u8],
        rtp_ts: u32,
        now: Instant,
        next_frame_id: &mut u32,
        last_audio_rtp_ts: &mut Option<u32>,
        stream: &pf_cast::channel::NegotiatedStream,
        rtp: &mut CastRtpPacketizer,
        shared: &Mutex<AudioRelayShared>,
        udp: &UdpSocket,
        udp_addr: SocketAddr,
    ) {
        if self.last_prop_poll.elapsed() >= PROP_POLL_INTERVAL {
            self.last_prop_poll = now;
            self.max_in_flight = read_u32_prop(
                c"debug.punktfunk.cast_audio_max_in_flight",
                DEFAULT_AUDIO_MAX_IN_FLIGHT,
            )
            .clamp(4, 120);
            self.trim_chunk_frames = (read_u32_prop(
                c"debug.punktfunk.cast_audio_trim_chunk_ms",
                DEFAULT_TRIM_CHUNK_MS,
            )
            .clamp(10, 3000)
                / 10)
                .max(1);
            if let Some(raw) = crate::sys::sysprop(c"debug.punktfunk.cast_audio_trim") {
                if let Some((seq, ms)) = parse_trim_command(&raw) {
                    if self.last_trim_seq != Some(seq) {
                        self.last_trim_seq = Some(seq);
                        self.trim_remaining_frames =
                            self.trim_remaining_frames.saturating_add(ms / 10);
                        self.trim_chunk_skipped = 0;
                        self.trim_cooldown_frames = 0;
                        log::info!("cast audio live trim queued: seq={seq} ms={ms}");
                    }
                }
            }
        }
        let last_acked = lock_recover(shared)
            .last_acked_frame_id
            .load(Ordering::Relaxed);
        if last_acked != NO_ACK && self.first_ack_at.is_none() {
            self.first_ack_at = Some(now);
        }
        if !self.startup_trim_done
            && self
                .first_ack_at
                .is_some_and(|t| now.saturating_duration_since(t) >= STARTUP_TRIM_DELAY)
        {
            self.startup_trim_done = true;
            let startup_ms = read_u32_prop(
                c"debug.punktfunk.cast_startup_trim_ms",
                self.default_startup_trim_ms,
            )
            .min(3000);
            if startup_ms >= 10 {
                self.trim_remaining_frames =
                    self.trim_remaining_frames.saturating_add(startup_ms / 10);
                log::info!("cast audio startup trim queued: ms={startup_ms}");
            }
        }
        if audio_in_flight(*next_frame_id, last_acked) >= self.max_in_flight {
            lock_recover(shared)
                .dropped_in_flight
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.trim_cooldown_frames > 0 {
            self.trim_cooldown_frames -= 1;
        } else if self.trim_remaining_frames > 0 {
            self.trim_remaining_frames -= 1;
            self.trim_chunk_skipped += 1;
            let total = lock_recover(shared)
                .trimmed_frames
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            if self.trim_chunk_skipped >= self.trim_chunk_frames && self.trim_remaining_frames > 0 {
                self.trim_chunk_skipped = 0;
                self.trim_cooldown_frames = TRIM_COOLDOWN_FRAMES;
            }
            if self.trim_remaining_frames == 0 {
                self.trim_chunk_skipped = 0;
                log::info!("cast audio trim complete: total_trimmed_ms={}", total * 10);
            }
            return;
        }
        send_audio_frame_rtp(
            payload,
            rtp_ts,
            next_frame_id,
            last_audio_rtp_ts,
            stream,
            rtp,
            shared,
            udp,
            udp_addr,
        );
    }
}

/// 10 ms of 48 kHz audio, the Cast audio frame, in RTP ticks.
const AUDIO_FRAME_TICKS: u32 = 480;
const AUDIO_FRAME: Duration = Duration::from_millis(10);

/// Relay host audio to the receiver as 10 ms Opus frames anchored to video frame 0.
///
/// Stereo 48 kHz Opus packets (5 ms bundled or 10 ms) pass through with zero decode and zero
/// phone queue; other formats fall back to [`PacedStereoOpus`]. Unacked frames are capped and
/// startup or live trim commands skip frames without advancing `frame_id`.
#[allow(clippy::too_many_arguments)]
fn run_audio_loop(
    client: Arc<NativeClient>,
    clock: Arc<SharedClock>,
    shared: Arc<Mutex<AudioRelayShared>>,
    udp: Arc<UdpSocket>,
    udp_addr: SocketAddr,
    stream: pf_cast::channel::NegotiatedStream,
    target_delay_ms: u16,
    shutdown: Arc<AtomicBool>,
) {
    let mut mode = AudioMode::Unknown;
    let mut mode_fmt: Option<PlaneFormat> = None;
    let mut silence_mode = true;
    let mut rtp = CastRtpPacketizer::new(
        stream.sender_ssrc,
        AUDIO_PAYLOAD_TYPE,
        DEFAULT_MAX_PACKET_BYTES,
    );
    // Drain pre-attach queued audio so real samples start aligned with live video.
    while client.next_audio(Duration::ZERO).is_ok() {}
    let mut next_frame_id = 0u32;
    let mut last_audio_rtp_ts: Option<u32> = None;
    // (first tick instant, its RTP timestamp, ticks sent since).
    let mut timeline: Option<(Instant, u32, u32)> = None;
    let mut last_arrival: Option<Instant> = None;
    let mut gate = AudioSendGate::new(Instant::now(), target_delay_ms);

    while !shutdown.load(Ordering::Relaxed) {
        // Audio starts with video: a receiver anchors both timelines on the first frame.
        if timeline.is_none() && clock.media_started() {
            if let Some((_, _, rtp0)) = clock.sr_timestamps(unix_now_ns(), AUDIO_CLOCK_HZ) {
                timeline = Some((Instant::now(), rtp0, 0));
                log::info!("cast audio timeline started: rtp={rtp0}");
            }
        }
        let due = timeline.map(|(t0, _, k)| {
            let base = t0 + AUDIO_FRAME * k;
            if matches!(mode, AudioMode::RawOpus(_)) && !silence_mode {
                base + RAW_SILENCE_GRACE
            } else {
                base
            }
        });
        let now = Instant::now();
        if due.is_none_or(|d| now < d) {
            let wait = due.map_or(AUDIO_FRAME, |d| d - now);
            match client.next_audio(wait) {
                Ok(pkt) => {
                    let arrived = Instant::now();
                    if let Some(prev) = last_arrival.replace(arrived) {
                        let gap_us = arrived.saturating_duration_since(prev).as_micros() as u64;
                        lock_recover(&shared)
                            .max_gap_us
                            .fetch_max(gap_us, Ordering::Relaxed);
                    }
                    if client.audio_muted() {
                        continue;
                    }
                    let fmt = client.audio_format();
                    if mode_fmt != Some(fmt) {
                        mode_fmt = Some(fmt);
                        let raw_ok = can_passthrough_opus(&fmt)
                            && (pkt.data.is_empty()
                                || matches!(opus_packet_ticks_48k(&pkt.data), Some(240 | 480)));
                        if raw_ok {
                            mode = AudioMode::RawOpus(OpusBundler::new());
                            log::info!("cast audio mode: raw-opus passthrough");
                        } else {
                            mode = match PacedStereoOpus::new(fmt) {
                                Some(p) => AudioMode::Paced(p),
                                None => AudioMode::Unknown,
                            };
                            log::info!(
                                "cast audio mode: paced-reencode channels={} pcm={}",
                                fmt.channels,
                                fmt.is_pcm()
                            );
                        }
                    }
                    lock_recover(&shared)
                        .latest_pts_ns
                        .store(pkt.pts_ns, Ordering::Relaxed);

                    match &mut mode {
                        AudioMode::RawOpus(bundler) => {
                            if timeline.is_none() {
                                continue;
                            }
                            let payloads = if pkt.data.is_empty() {
                                vec![OPUS_SILENCE_10MS.to_vec()]
                            } else {
                                match opus_packet_ticks_48k(&pkt.data) {
                                    Some(480) => vec![pkt.data],
                                    Some(240) => bundler
                                        .push(&pkt.data, pkt.pts_ns, false, arrived)
                                        .into_iter()
                                        .map(|b| b.payload)
                                        .collect(),
                                    _ => {
                                        if let Some(mut p) = PacedStereoOpus::new(fmt) {
                                            log::info!(
                                                "cast audio mode: paced-reencode fallback channels={} pcm={}",
                                                fmt.channels,
                                                fmt.is_pcm()
                                            );
                                            p.feed(&pkt.data);
                                            mode = AudioMode::Paced(p);
                                        }
                                        continue;
                                    }
                                }
                            };
                            if let Some((t0, rtp0, k)) = timeline.as_mut() {
                                for payload in payloads {
                                    silence_mode = false;
                                    let tick_time = *t0 + AUDIO_FRAME * *k;
                                    if tick_time > arrived + RAW_AHEAD_CAP {
                                        continue;
                                    }
                                    let behind = arrived.saturating_duration_since(tick_time);
                                    if behind > Duration::from_millis(100) {
                                        *k = k.wrapping_add((behind.as_millis() / 10) as u32);
                                    }
                                    let rtp_ts = rtp0.wrapping_add(AUDIO_FRAME_TICKS.wrapping_mul(*k));
                                    *k = k.wrapping_add(1);
                                    gate.emit(
                                        &payload,
                                        rtp_ts,
                                        arrived,
                                        &mut next_frame_id,
                                        &mut last_audio_rtp_ts,
                                        &stream,
                                        &mut rtp,
                                        &shared,
                                        &udp,
                                        udp_addr,
                                    );
                                }
                            }
                        }
                        AudioMode::Paced(p) => p.feed(&pkt.data),
                        AudioMode::Unknown => {}
                    }
                    continue;
                }
                Err(PunktfunkError::NoFrame) => {
                    if due.is_none_or(|d| Instant::now() < d) {
                        continue;
                    }
                }
                Err(_) => break,
            }
        }
        let now = Instant::now();
        let Some((t0, rtp0, k)) = timeline.as_mut() else {
            continue;
        };
        // A stall longer than 100 ms skips the missed ticks rather than sending a burst.
        let behind = now.saturating_duration_since(*t0 + AUDIO_FRAME * *k);
        if behind > Duration::from_millis(100) {
            *k = k.wrapping_add((behind.as_millis() / 10) as u32);
        }
        let rtp_ts = rtp0.wrapping_add(AUDIO_FRAME_TICKS.wrapping_mul(*k));
        *k = k.wrapping_add(1);

        let payload = match &mut mode {
            AudioMode::Paced(p) => {
                let (data, underrun) = p.next_frame();
                let g = lock_recover(&shared);
                if underrun {
                    g.underruns.fetch_add(1, Ordering::Relaxed);
                }
                g.max_queued_ms.fetch_max(p.queued_ms(), Ordering::Relaxed);
                data
            }
            AudioMode::RawOpus(bundler) => {
                if !silence_mode {
                    silence_mode = true;
                    lock_recover(&shared)
                        .underruns
                        .fetch_add(1, Ordering::Relaxed);
                }
                bundler
                    .flush_expired(now, RAW_BUNDLER_FLUSH)
                    .map_or_else(|| OPUS_SILENCE_10MS.to_vec(), |b| b.payload)
            }
            AudioMode::Unknown => {
                if !silence_mode {
                    silence_mode = true;
                    lock_recover(&shared)
                        .underruns
                        .fetch_add(1, Ordering::Relaxed);
                }
                OPUS_SILENCE_10MS.to_vec()
            }
        };
        gate.emit(
            &payload,
            rtp_ts,
            now,
            &mut next_frame_id,
            &mut last_audio_rtp_ts,
            &stream,
            &mut rtp,
            &shared,
            &udp,
            udp_addr,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn send_audio_frame_rtp(
    opus_bytes: &[u8],
    rtp_ts: u32,
    next_frame_id: &mut u32,
    last_audio_rtp_ts: &mut Option<u32>,
    stream: &pf_cast::channel::NegotiatedStream,
    rtp: &mut CastRtpPacketizer,
    shared: &Mutex<AudioRelayShared>,
    udp: &UdpSocket,
    udp_addr: SocketAddr,
) {
    *last_audio_rtp_ts = Some(rtp_ts);
    let fid = *next_frame_id;
    *next_frame_id = next_frame_id.wrapping_add(1);
    let mut enc = opus_bytes.to_vec();
    stream.keys.apply_in_place(fid, &mut enc);
    let packets = rtp.packetize(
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
    let mut guard = lock_recover(shared);
    guard
        .sent_packets
        .store(rtp.sent_packets(), Ordering::Relaxed);
    guard
        .sent_octets
        .store(rtp.sent_octets(), Ordering::Relaxed);
    guard.latest_rtp_ts.store(rtp_ts, Ordering::Relaxed);
    guard.latest_frame_id = Some(fid);
    guard.ring.insert(fid, packets);
}

/// Interleaved stereo floats in one 10 ms frame at 48 kHz.
const PACED_FRAME_FLOATS: usize = 960;
/// Real audio starts after 30 ms has queued, which covers a typical Wi-Fi burst gap.
const PACED_PREFILL_FLOATS: usize = PACED_FRAME_FLOATS * 3;
/// Past 80 ms queued, the oldest audio is dropped back to the prefill depth.
const PACED_MAX_FLOATS: usize = PACED_FRAME_FLOATS * 8;

/// Host audio (any layout, 48 kHz) decoded to a stereo queue and re-encoded as 10 ms Opus.
struct PacedStereoOpus {
    fmt: PlaneFormat,
    decoder: PlaneDecoder,
    encoder: opus::Encoder,
    decode_scratch: Vec<f32>,
    queue: VecDeque<f32>,
    playing: bool,
}

impl PacedStereoOpus {
    fn new(fmt: PlaneFormat) -> Option<Self> {
        if fmt.rate_hz != 48_000 {
            return None;
        }
        let decoder = PlaneDecoder::new(&fmt).ok()?;
        let mut encoder =
            opus::Encoder::new(48_000, opus::Channels::Stereo, opus::Application::Audio).ok()?;
        let _ = encoder.set_bitrate(opus::Bitrate::Bits(128_000));
        Some(Self {
            decode_scratch: vec![0.0; fmt.max_frame_samples()],
            fmt,
            decoder,
            encoder,
            queue: VecDeque::with_capacity(PACED_MAX_FLOATS + PACED_FRAME_FLOATS),
            playing: false,
        })
    }

    fn feed(&mut self, data: &[u8]) {
        let Ok(frames) = self.decoder.decode(data, &mut self.decode_scratch) else {
            return;
        };
        let ch = usize::from(self.fmt.channels.max(1));
        for i in 0..frames {
            let (l, r) = downmix_stereo(&self.decode_scratch[i * ch..(i + 1) * ch]);
            self.queue.push_back(l);
            self.queue.push_back(r);
        }
        if self.queue.len() > PACED_MAX_FLOATS {
            let excess = self.queue.len() - PACED_PREFILL_FLOATS;
            self.queue.drain(..excess);
        }
    }

    fn queued_ms(&self) -> u32 {
        (self.queue.len() / (PACED_FRAME_FLOATS / 10)) as u32
    }

    /// Encode the next 10 ms frame and report whether real audio ran out mid-play.
    fn next_frame(&mut self) -> (Vec<u8>, bool) {
        if !self.playing && self.queue.len() >= PACED_PREFILL_FLOATS {
            self.playing = true;
        }
        let mut pcm = [0f32; PACED_FRAME_FLOATS];
        let mut underrun = false;
        if self.playing {
            if self.queue.len() >= PACED_FRAME_FLOATS {
                for (dst, src) in pcm.iter_mut().zip(self.queue.drain(..PACED_FRAME_FLOATS)) {
                    *dst = src;
                }
            } else {
                underrun = true;
                self.playing = false;
            }
        }
        let mut out = [0u8; 1500];
        match self.encoder.encode_float(&pcm, &mut out) {
            Ok(n) => (out[..n].to_vec(), underrun),
            Err(_) => (OPUS_SILENCE_10MS.to_vec(), underrun),
        }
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

#[allow(clippy::too_many_arguments)]
fn run_rtcp_loop(
    client: Arc<NativeClient>,
    stats: Arc<crate::stats::VideoStats>,
    status: Arc<CastStatusCell>,
    mut control: CastControlSession,
    neg: CastNegotiated,
    clock: Arc<SharedClock>,
    v_shared: Arc<Mutex<VideoRelayShared>>,
    a_shared: Arc<Mutex<AudioRelayShared>>,
    udp: Arc<UdpSocket>,
    shutdown: Arc<AtomicBool>,
) {
    let mut last_sr = Instant::now() - SR_INTERVAL;
    let mut last_ka = Instant::now();
    let mut last_stats = Instant::now();
    let mut logged_first_fb = false;
    let mut logged_first_rtcp_hex = false;
    let mut logged_first_app_rtcp = false;
    let mut last_v_lsr = 0u32;
    let mut last_a_lsr = 0u32;
    let mut rtcp_rx_count = 0u64;
    let mut total_nacks = 0u64;
    let mut total_plis = 0u64;
    let mut last_ack: Option<u32> = None;
    let mut last_a_ack: Option<u32> = None;
    let mut total_a_nacks = 0u64;
    let mut v_playout_ms = 0u16;
    let mut a_playout_ms = 0u16;
    let mut buf = [0u8; 2048];

    while !shutdown.load(Ordering::Relaxed) {
        if last_ka.elapsed() >= KEEPALIVE_POLL_INTERVAL {
            last_ka = Instant::now();
            match control.poll_keepalive() {
                Ok(true) => {}
                Ok(false) => {
                    log::info!("cast receiver ended the 0F5096E8 session");
                    status.set_failed("cast-closed");
                    shutdown.store(true, Ordering::SeqCst);
                    break;
                }
                Err(e) => {
                    log::warn!("cast control heartbeat lost: {e}");
                    status.set_failed(e.token());
                    shutdown.store(true, Ordering::SeqCst);
                    break;
                }
            }
        }

        if last_sr.elapsed() >= SR_INTERVAL {
            last_sr = Instant::now();
            let now_ns = unix_now_ns();
            if let Some((ntp_s, ntp_f, v_ts)) = clock.sr_timestamps(now_ns, VIDEO_CLOCK_HZ) {
                let (pkts, octs) = {
                    let g = lock_recover(&v_shared);
                    (
                        g.sent_packets.load(Ordering::Relaxed),
                        g.sent_octets.load(Ordering::Relaxed),
                    )
                };
                let sr = build_sender_report(neg.video.sender_ssrc, ntp_s, ntp_f, v_ts, pkts, octs);
                let _ = udp.send_to(&sr, neg.udp_addr);
            }
            if let Some((ntp_s, ntp_f, a_ts)) = clock.sr_timestamps(now_ns, AUDIO_CLOCK_HZ) {
                let (pkts, octs) = {
                    let g = lock_recover(&a_shared);
                    (
                        g.sent_packets.load(Ordering::Relaxed),
                        g.sent_octets.load(Ordering::Relaxed),
                    )
                };
                let sr = build_sender_report(neg.audio.sender_ssrc, ntp_s, ntp_f, a_ts, pkts, octs);
                let _ = udp.send_to(&sr, neg.udp_addr);
            }
        }

        if last_stats.elapsed() >= Duration::from_secs(5) {
            last_stats = Instant::now();
            let (v_frame, v_pkts, v_pts, v_rtp, udp_err) = {
                let g = lock_recover(&v_shared);
                (
                    g.latest_frame_id,
                    g.sent_packets.load(Ordering::Relaxed),
                    g.latest_pts_ns.load(Ordering::Relaxed),
                    g.latest_rtp_ts.load(Ordering::Relaxed),
                    g.udp_errors.load(Ordering::Relaxed),
                )
            };
            let (
                a_frame,
                a_pkts,
                a_pts,
                a_rtp,
                a_gap_ms,
                a_queued_ms,
                a_underruns,
                a_ack_shared,
                a_drop,
                a_trim_ms,
            ) = {
                let g = lock_recover(&a_shared);
                (
                    g.latest_frame_id,
                    g.sent_packets.load(Ordering::Relaxed),
                    g.latest_pts_ns.load(Ordering::Relaxed),
                    g.latest_rtp_ts.load(Ordering::Relaxed),
                    g.max_gap_us.swap(0, Ordering::Relaxed) / 1000,
                    g.max_queued_ms.swap(0, Ordering::Relaxed),
                    g.underruns.load(Ordering::Relaxed),
                    g.last_acked_frame_id.load(Ordering::Relaxed),
                    g.dropped_in_flight.load(Ordering::Relaxed),
                    g.trimmed_frames.load(Ordering::Relaxed) * 10,
                )
            };
            let a_in_flight = a_frame.map_or(0, |f| audio_in_flight(f.wrapping_add(1), a_ack_shared));
            let now_ns = unix_now_ns();
            let v_rtp_err_ms = clock
                .sr_timestamps(now_ns, VIDEO_CLOCK_HZ)
                .map_or(0, |(_, _, sr_v_ts)| {
                    i64::from(v_rtp.wrapping_sub(sr_v_ts) as i32) * 1000
                        / i64::from(VIDEO_CLOCK_HZ)
                });
            let a_rtp_err_ms = clock
                .sr_timestamps(now_ns, AUDIO_CLOCK_HZ)
                .map_or(0, |(_, _, sr_a_ts)| {
                    i64::from(a_rtp.wrapping_sub(sr_a_ts) as i32) * 1000
                        / i64::from(AUDIO_CLOCK_HZ)
                });
            let av_pts_ms = if v_pts > 0 && a_pts > 0 {
                (i128::from(v_pts) - i128::from(a_pts)) / 1_000_000
            } else {
                0
            };
            log::info!(
                "cast stats: v_frame={v_frame:?} v_pkts={v_pkts} a_frame={a_frame:?} a_pkts={a_pkts} rtcp_rx={rtcp_rx_count} ack={last_ack:?} a_ack={last_a_ack:?} nacks={total_nacks} a_nacks={total_a_nacks} plis={total_plis} udp_err={udp_err} av_pts_ms={av_pts_ms} v_rtp_err_ms={v_rtp_err_ms} a_rtp_err_ms={a_rtp_err_ms} a_gap_ms={a_gap_ms} a_queued_ms={a_queued_ms} a_underruns={a_underruns} a_in_flight={a_in_flight} a_drop={a_drop} a_trim_ms={a_trim_ms} v_lsr=0x{last_v_lsr:08x} a_lsr=0x{last_a_lsr:08x} v_delay={v_playout_ms} a_delay={a_playout_ms}"
            );
        }

        let Ok((n, _)) = udp.recv_from(&mut buf) else {
            continue;
        };
        if !logged_first_rtcp_hex {
            logged_first_rtcp_hex = true;
            log::info!("cast first RTCP raw: len={n} hex={:02x?}", &buf[..n.min(64)]);
        }
        if !logged_first_app_rtcp && compound_has_pt(&buf[..n], 204) {
            logged_first_app_rtcp = true;
            log::info!(
                "cast first RTCP PT=204 event log received: len={n} hex={:02x?}",
                &buf[..n.min(64)]
            );
        }
        rtcp_rx_count += 1;
        let latest_v = lock_recover(&v_shared).latest_frame_id;
        let latest_a = lock_recover(&a_shared).latest_frame_id;
        let fb = parse_compound_rtcp(
            &buf[..n],
            neg.video.sender_ssrc,
            latest_v,
            neg.audio.sender_ssrc,
            latest_a,
        );
        for rr in &fb.rr_blocks {
            if rr.media_ssrc == neg.video.sender_ssrc {
                last_v_lsr = rr.lsr;
            } else if rr.media_ssrc == neg.audio.sender_ssrc {
                last_a_lsr = rr.lsr;
            }
        }

        if fb.pli_ssrcs.contains(&neg.video.sender_ssrc) {
            total_plis += 1;
            let _ = client.request_keyframe();
        }

        for cast_fb in fb.cast {
            if cast_fb.media_ssrc == neg.video.sender_ssrc {
                v_playout_ms = cast_fb.playout_delay_ms;
                if let Some(a) = cast_fb.acked_frame_id {
                    last_ack = Some(a);
                }
                total_nacks += cast_fb.nacks.len() as u64;
            } else if cast_fb.media_ssrc == neg.audio.sender_ssrc {
                a_playout_ms = cast_fb.playout_delay_ms;
                if let Some(a) = cast_fb.acked_frame_id {
                    last_a_ack = Some(a);
                }
                total_a_nacks += cast_fb.nacks.len() as u64;
            }
            if !logged_first_fb && cast_fb.media_ssrc == neg.video.sender_ssrc {
                logged_first_fb = true;
                log::info!(
                    "cast first RTCP feedback received: ack_frame_id={:?} nacks={}",
                    cast_fb.acked_frame_id,
                    cast_fb.nacks.len(),
                );
            }
            if cast_fb.media_ssrc == neg.video.sender_ssrc {
                handle_video_feedback(
                    &client,
                    &stats,
                    &v_shared,
                    &udp,
                    neg.udp_addr,
                    &cast_fb,
                );
            } else if cast_fb.media_ssrc == neg.audio.sender_ssrc {
                handle_audio_feedback(&a_shared, &udp, neg.udp_addr, &cast_fb);
            }
        }
    }

    control.stop();
}

fn handle_video_feedback(
    client: &NativeClient,
    stats: &crate::stats::VideoStats,
    v_shared: &Mutex<VideoRelayShared>,
    udp: &UdpSocket,
    udp_addr: SocketAddr,
    fb: &pf_cast::rtcp::CastFeedback,
) {
    let now_wall_ns = unix_now_ns();
    let mut acked = Vec::new();
    let mut retransmit: Vec<Vec<u8>> = Vec::new();
    let mut missing_from_ring = false;

    {
        let mut guard = lock_recover(v_shared);
        if let Some(ack_id) = fb.acked_frame_id {
            guard.ring.ack_through(ack_id);
            while guard
                .in_flight
                .front()
                .is_some_and(|f| f.cast_frame_id <= ack_id)
            {
                if let Some(f) = guard.in_flight.pop_front() {
                    acked.push(f);
                }
            }
        }
        for nack in &fb.nacks {
            let found = guard
                .ring
                .packets_for(nack.frame_id, nack.all_packets, &nack.packet_ids);
            if found.is_empty() {
                missing_from_ring = true;
            } else {
                for pkt in found {
                    retransmit.push(pkt.to_vec());
                }
            }
        }
    }

    for pkt in &retransmit {
        let _ = udp.send_to(pkt, udp_addr);
    }
    if missing_from_ring {
        let _ = client.request_keyframe();
    }

    let mode = client.mode();
    let delay_ns = i128::from(fb.playout_delay_ms) * 1_000_000;
    for f in acked {
        let hop2_us = now_wall_ns.saturating_sub(f.handed_wall_ns) / 1_000;
        client.report_picture_out(f.source_index, now_wall_ns);
        if client.wants_decode_latency() {
            client.report_decode_us(hop2_us.min(u64::from(u32::MAX)) as u32);
        }
        stats.note_output(mode, f.pts_ns / 1_000);
        if stats.enabled() {
            stats.note_decoded(f.pts_ns, i128::from(now_wall_ns), Some(hop2_us));
            stats.note_handed_back_us(hop2_us);
        }
        let displayed_ns = i128::from(now_wall_ns) + delay_ns;
        let _ = crate::stats::publish_e2e(
            &client.video_e2e_shared(),
            displayed_ns,
            client.clock_offset_now_ns(),
            f.pts_ns,
        );
    }
}

fn compound_has_pt(mut data: &[u8], target_pt: u8) -> bool {
    while data.len() >= 4 && (data[0] >> 6) == 2 {
        let pt = data[1];
        let words = usize::from(u16::from_be_bytes([data[2], data[3]]));
        let len = (words + 1) * 4;
        if pt == target_pt {
            return true;
        }
        if data.len() < len {
            break;
        }
        data = &data[len..];
    }
    false
}

fn handle_audio_feedback(
    a_shared: &Mutex<AudioRelayShared>,
    udp: &UdpSocket,
    udp_addr: SocketAddr,
    fb: &pf_cast::rtcp::CastFeedback,
) {
    let mut retransmit: Vec<Vec<u8>> = Vec::new();
    {
        let mut guard = lock_recover(a_shared);
        if let Some(ack_id) = fb.acked_frame_id {
            guard.ring.ack_through(ack_id);
            let prev = guard.last_acked_frame_id.load(Ordering::Relaxed);
            if prev == NO_ACK || ack_id.wrapping_sub(prev) < 0x8000_0000 {
                guard.last_acked_frame_id.store(ack_id, Ordering::Relaxed);
            }
        }
        for nack in &fb.nacks {
            for pkt in guard
                .ring
                .packets_for(nack.frame_id, nack.all_packets, &nack.packet_ids)
            {
                retransmit.push(pkt.to_vec());
            }
        }
    }
    for pkt in &retransmit {
        let _ = udp.send_to(pkt, udp_addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_trim_command_validates_and_clamps() {
        assert_eq!(parse_trim_command("1:200"), Some((1, 200)));
        assert_eq!(parse_trim_command(" 42 : 5000 "), Some((42, 3000)));
        assert_eq!(parse_trim_command("1:9"), None);
        assert_eq!(parse_trim_command("bad"), None);
        assert_eq!(parse_trim_command("1:"), None);
    }

    #[test]
    fn audio_in_flight_handles_unacked_and_wrap() {
        assert_eq!(audio_in_flight(0, NO_ACK), 0);
        assert_eq!(audio_in_flight(5, NO_ACK), 5);
        assert_eq!(audio_in_flight(10, 9), 0);
        assert_eq!(audio_in_flight(10, 6), 3);
        assert_eq!(audio_in_flight(2, u32::MAX - 1), 3);
    }

    #[test]
    fn opus_packet_ticks_parses_durations_and_rejects_bad() {
        // CELT 5 ms stereo (config 29, code 0).
        assert_eq!(opus_packet_ticks_48k(&[0xEC, 0xFF, 0xFE]), Some(240));
        // CELT 10 ms stereo (config 30, code 0).
        assert_eq!(opus_packet_ticks_48k(&[0xF4, 0xFF, 0xFE]), Some(480));
        // CELT 20 ms stereo (config 31, code 0).
        assert_eq!(opus_packet_ticks_48k(&[0xFC, 0xFF, 0xFE]), Some(960));
        // SILK 20 ms mono (config 1, code 0).
        assert_eq!(opus_packet_ticks_48k(&[0x08, 0x00]), Some(960));
        // Hybrid 10 ms mono (config 12, code 0).
        assert_eq!(opus_packet_ticks_48k(&[0x60, 0x00]), Some(480));
        // Code-3 bundled 2 x 5 ms = 10 ms.
        assert_eq!(opus_packet_ticks_48k(&[0xEF, 0x02, 0xAA, 0xBB]), Some(480));
        // Empty, truncated code-3, and zero-frame code-3.
        assert_eq!(opus_packet_ticks_48k(&[]), None);
        assert_eq!(opus_packet_ticks_48k(&[0xEF]), None);
        assert_eq!(opus_packet_ticks_48k(&[0xEF, 0x00]), None);
    }

    #[test]
    fn can_passthrough_opus_requires_48k_stereo_opus() {
        use punktfunk_core::quic::{AUDIO_CODEC_AC3, AUDIO_CODEC_OPUS, AUDIO_CODEC_PCM};
        let ok = PlaneFormat::from_welcome(AUDIO_CODEC_OPUS, 48_000, 16, 2, 10_000, 0);
        assert!(can_passthrough_opus(&ok));
        let pcm = PlaneFormat::from_welcome(AUDIO_CODEC_PCM, 48_000, 16, 2, 10_000, 0);
        assert!(!can_passthrough_opus(&pcm));
        let surround = PlaneFormat::from_welcome(AUDIO_CODEC_OPUS, 48_000, 16, 6, 10_000, 0);
        assert!(!can_passthrough_opus(&surround));
        let ac3 = PlaneFormat::from_welcome(AUDIO_CODEC_AC3, 48_000, 16, 2, 10_000, 0);
        assert!(!can_passthrough_opus(&ac3));
    }

    #[test]
    fn default_startup_trim_tracks_target_delay() {
        assert_eq!(default_startup_trim_ms(200), 500);
        assert_eq!(default_startup_trim_ms(80), 620);
        assert_eq!(default_startup_trim_ms(20), 680);
        assert_eq!(default_startup_trim_ms(1000), 0);
    }
}
