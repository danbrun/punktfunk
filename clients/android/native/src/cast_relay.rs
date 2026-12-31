//! Android direct Cast WebRTC plane: custom receiver launch and JSON signaling bridge.
//!
//! Phase 1 (`nativeCastOpenSession`) launches the custom CAF v3 receiver App ID configured via
//! `debug.punktfunk.cast_app_id`, waits for `ready`, and parks the Cast V2 TLS session.
//! Phase 2 (`nativeAttachCast`) stops local decode/audio and runs a single signaling thread
//! forwarding JSON between `CastWebRtcSession` and `NativeClient`'s `MSG_CAST_SIGNAL` lane.
//! Video and audio flow directly from `punktfunk-host` to the Chromecast over WebRTC.

use crate::cast_net::socket_binder;
use crate::session::{jni_guard, lock_recover, HandleTable, SESSIONS};
use jni::errors::LogErrorAndDefault;
use jni::objects::{JObject, JString};
use jni::sys::{jboolean, jint, jlong};
use jni::EnvUnowned;
use pf_cast::webrtc::{CastWebRtcEvent, CastWebRtcOpenOptions, CastWebRtcReady, CastWebRtcSession};
use punktfunk_core::client::NativeClient;
use punktfunk_core::error::PunktfunkError;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(crate) const CAST_STATUS_IDLE: i32 = 0;
pub(crate) const CAST_STATUS_CONNECTING: i32 = 1;
pub(crate) const CAST_STATUS_STREAMING: i32 = 2;
pub(crate) const CAST_STATUS_FAILED: i32 = 3;

const CAST_OPEN_TIMEOUT: Duration = Duration::from_secs(25);
const CAST_STOP_WAIT: Duration = Duration::from_millis(1500);
const CAST_POLL_TIMEOUT: Duration = Duration::from_millis(15);
const MAX_CAST_WIDTH: u32 = 1920;
const MAX_CAST_HEIGHT: u32 = 1080;
const MAX_CAST_BITRATE_BPS: u64 = 15_000_000;

struct ParkedCast {
    session: CastWebRtcSession,
    ready: CastWebRtcReady,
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

/// Active Cast WebRTC signaling bridge owned by [`SessionHandle::cast`](crate::session::SessionHandle).
pub(crate) struct CastRelay {
    shutdown: Arc<AtomicBool>,
    done: mpsc::Receiver<()>,
    join: Option<JoinHandle<()>>,
}

impl Drop for CastRelay {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + CAST_STOP_WAIT;
        let rem = deadline.saturating_duration_since(Instant::now());
        if self.done.recv_timeout(rem).is_ok() {
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        } else {
            log::warn!("cast signaling thread exceeded stop deadline");
        }
    }
}

fn cast_app_id() -> Option<String> {
    let raw = crate::sys::sysprop(c"debug.punktfunk.cast_app_id")?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn resolve_cast_addr(addr: &str, port: u16) -> Option<SocketAddr> {
    let trimmed = addr.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (trimmed, port).to_socket_addrs().ok()?.next()
}

/// Phase 1: launch the custom Cast WebRTC receiver app and park the session after `ready`.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastOpenSession<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    addr: JString<'local>,
    port: jint,
    net_handle: jlong,
    device_name: JString<'local>,
    _model: JString<'local>,
    _preferred_codec: jint,
    _target_delay_ms: jint,
) -> JString<'local> {
    env.with_env(|env| -> jni::errors::Result<JString<'local>> {
        let addr_s = addr.try_to_string(env).unwrap_or_default();
        let name_s = device_name.try_to_string(env).unwrap_or_default();
        let port_u16 = u16::try_from(port).unwrap_or(8009);
        let net_u64 = net_handle as u64;

        let payload = jni_guard(
            json!({"error": "cast-protocol"}).to_string(),
            move || {
                let Some(app_id) = cast_app_id() else {
                    log::warn!("set debug.punktfunk.cast_app_id with your Cast Console App ID");
                    return json!({"error": "cast-protocol"}).to_string();
                };
                let Some(sock_addr) = resolve_cast_addr(&addr_s, port_u16) else {
                    return json!({"error": "cast-unreachable"}).to_string();
                };
                let binder = socket_binder(net_u64);
                match CastWebRtcSession::open(CastWebRtcOpenOptions {
                    addr: sock_addr,
                    app_id,
                    binder,
                    timeout: CAST_OPEN_TIMEOUT,
                }) {
                    Ok((session, ready)) => {
                        let width = ready.display_width.min(MAX_CAST_WIDTH);
                        let height = ready.display_height.min(MAX_CAST_HEIGHT);
                        let resp = json!({
                            "cast_handle": 0i64,
                            "width": width,
                            "height": height,
                            "hz": 60,
                            "refresh_mhz": 60_000,
                            "codec_bits": ready.codec_bits,
                            "selected_codec": ready.selected_codec,
                            "max_bitrate_bps": MAX_CAST_BITRATE_BPS,
                            "max_pixels_per_sec": u64::from(MAX_CAST_WIDTH) * u64::from(MAX_CAST_HEIGHT) * 60,
                        });
                        let handle = PARKED_CAST.insert(Mutex::new(Some(ParkedCast {
                            session,
                            ready,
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

/// Close and discard an unattached parked Cast session.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastCloseSession(
    _env: EnvUnowned,
    _this: JObject,
    cast_handle: jlong,
) {
    jni_guard((), || {
        if let Some(slot) = PARKED_CAST.remove(cast_handle) {
            if let Some(parked) = lock_recover(&slot).take() {
                parked.session.stop();
            }
        }
    })
}

/// Attach a parked Cast WebRTC session onto a connected Punktfunk session.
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
        let Some(parked) = lock_recover(&parked_arc).take() else {
            return false;
        };
        let Some(h) = SESSIONS.get(handle) else {
            parked.session.stop();
            return false;
        };

        if !h.client.cast_webrtc_enabled() {
            log::warn!("host did not negotiate FEATURE_CAST_WEBRTC");
            h.cast_status.set_failed("cast-protocol");
            parked.session.stop();
            return false;
        }

        h.stop_local_media_for_cast();
        h.cast_status
            .state
            .store(CAST_STATUS_CONNECTING, Ordering::Release);

        let _ = h.client.set_cursor_render(false);
        h.stats
            .set_decoder(&format!("{} · Cast WebRTC", parked.device_name), false);

        let client = h.client.clone();
        let status = h.cast_status.clone();
        let session = parked.session;
        let ready = parked.ready;
        let started = h
            .cast
            .replace(move || spawn_signal_bridge(client, status, session, ready));
        if started {
            h.cast_status.set_streaming();
        } else {
            h.cast_status.set_failed("cast-protocol");
        }
        started
    })
}

/// Stop the active Cast WebRTC bridge on `handle`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeStopCast(
    _env: EnvUnowned,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || {
        if let Some(h) = SESSIONS.get(handle) {
            h.cast.stop();
            h.cast_status.set_idle();
        }
    })
}

/// Poll the session's Cast state (`0` idle, `1` connecting, `2` streaming, `3` failed).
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

/// Return the error token of the most recent Cast failure on `handle` (empty if none).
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

fn spawn_signal_bridge(
    client: Arc<NativeClient>,
    status: Arc<CastStatusCell>,
    mut session: CastWebRtcSession,
    ready: CastWebRtcReady,
) -> Option<CastRelay> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel();
    let sd = shutdown.clone();
    let join = std::thread::Builder::new()
        .name("pf-cast-signal".into())
        .spawn(move || {
            let _done = DoneSignal(done_tx);
            let ready_msg = json!({
                "type": "ready",
                "width": ready.display_width,
                "height": ready.display_height,
            });
            if client.send_cast_signal(ready_msg.to_string()).is_err() {
                status.set_failed("cast-closed");
                session.stop();
                return;
            }
            while !sd.load(Ordering::Relaxed) {
                loop {
                    match client.next_cast_signal(Duration::ZERO) {
                        Ok(msg) => {
                            log::info!("cast signal host -> tv: type={}", signal_kind(&msg));
                            if let Err(e) = session.send_signal(&msg) {
                                log::warn!("cast signal send to receiver: {e}");
                                status.set_failed(e.token());
                                sd.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        Err(PunktfunkError::NoFrame) => break,
                        Err(_) => {
                            sd.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
                if sd.load(Ordering::Relaxed) {
                    break;
                }
                match session.poll(CAST_POLL_TIMEOUT) {
                    Ok(CastWebRtcEvent::Signal(msg)) => {
                        let kind = signal_kind(&msg);
                        if kind == "ready" {
                            continue;
                        }
                        log::info!("cast signal tv -> host: type={kind}");
                        if client.send_cast_signal(msg).is_err() {
                            break;
                        }
                    }
                    Ok(CastWebRtcEvent::Closed) => {
                        log::info!("cast receiver ended the WebRTC session");
                        status.set_failed("cast-closed");
                        break;
                    }
                    Ok(CastWebRtcEvent::Idle) => {}
                    Err(e) => {
                        log::warn!("cast receiver poll: {e}");
                        status.set_failed(e.token());
                        break;
                    }
                }
            }
            let _ = client.send_cast_signal(json!({"type": "stop"}).to_string());
            session.stop();
        })
        .ok()?;
    Some(CastRelay {
        shutdown,
        done: done_rx,
        join: Some(join),
    })
}

fn signal_kind(json_payload: &str) -> String {
    serde_json::from_str::<Value>(json_payload)
        .ok()
        .and_then(|v| v.get("type").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}
