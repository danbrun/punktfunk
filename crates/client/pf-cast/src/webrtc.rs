//! Cast V2 signaling session for a custom CAF v3 WebRTC receiver app.
//!
//! [`CastWebRtcSession`] reuses the crate's TLS `:8009` transport and [`SocketBinder`] to launch
//! a registered receiver App ID, open the `urn:x-cast:io.unom.punktfunk.webrtc` custom message
//! namespace, wait for the receiver's `ready` dimensions, and exchange JSON WebRTC signaling
//! messages while keeping the Cast V2 heartbeat alive.

use crate::channel::{
    cast_tls_config, connect_tcp, map_timeout, remaining, send_json, wait_app_launch_for,
};
use crate::proto::{
    read_framed, write_framed, CastMessage, NS_CONNECTION, NS_HEARTBEAT, NS_RECEIVER, RECEIVER_ID,
    SENDER_ID,
};
use crate::{CastError, SocketBinder};
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Custom Cast message namespace shared with `tools/cast-webrtc-receiver/receiver.js`.
pub const NS_PUNKTFUNK_WEBRTC: &str = "urn:x-cast:io.unom.punktfunk.webrtc";

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_millis(250);
const DEFAULT_WIDTH: u32 = 1920;
const DEFAULT_HEIGHT: u32 = 1080;

/// Display size and supported video codecs reported by the custom receiver in `ready`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastWebRtcReady {
    pub display_width: u32,
    pub display_height: u32,
    pub codec_bits: u8,
    pub selected_codec: u8,
}

/// Options controlling [`CastWebRtcSession::open`].
#[derive(Clone)]
pub struct CastWebRtcOpenOptions {
    pub addr: SocketAddr,
    pub app_id: String,
    pub binder: Option<SocketBinder>,
    pub timeout: Duration,
}

/// Result of one [`CastWebRtcSession::poll`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CastWebRtcEvent {
    Signal(String),
    Closed,
    Idle,
}

/// Live Cast V2 TLS control session connected to a custom WebRTC receiver app.
pub struct CastWebRtcSession {
    tls: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    transport_id: String,
    session_id: String,
    last_ping: Instant,
    stopped: bool,
}

impl CastWebRtcSession {
    /// Launch `opts.app_id` on `opts.addr`, send a `ping`, and wait for `ready`.
    pub fn open(opts: CastWebRtcOpenOptions) -> Result<(Self, CastWebRtcReady), CastError> {
        let app_id = opts.app_id.trim();
        if app_id.is_empty() {
            return Err(CastError::Protocol("cast webrtc app id is empty".into()));
        }
        let deadline = Instant::now() + opts.timeout;
        let tcp = connect_tcp(opts.addr, opts.binder.as_ref(), opts.timeout)?;
        let config = cast_tls_config()?;
        let server_name =
            ServerName::try_from("chromecast.local").expect("static DNS name is valid");
        let conn = rustls::ClientConnection::new(Arc::new(config), server_name)?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);

        tls.get_ref().set_read_timeout(Some(remaining(deadline)?))?;
        tls.get_ref()
            .set_write_timeout(Some(remaining(deadline)?))?;
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock)?;
        }

        send_json(
            &mut tls,
            RECEIVER_ID,
            NS_CONNECTION,
            &json!({"type": "CONNECT", "origin": {}}),
        )?;
        send_json(
            &mut tls,
            RECEIVER_ID,
            NS_RECEIVER,
            &json!({"type": "LAUNCH", "requestId": 1, "appId": app_id}),
        )?;

        let (transport_id, session_id) = wait_app_launch_for(&mut tls, app_id, deadline)?;
        tracing::info!(
            app_id = %app_id,
            transport_id = %transport_id,
            session_id = %session_id,
            "cast webrtc receiver launched"
        );

        send_json(
            &mut tls,
            &transport_id,
            NS_CONNECTION,
            &json!({"type": "CONNECT", "origin": {}}),
        )?;
        send_json(
            &mut tls,
            &transport_id,
            NS_PUNKTFUNK_WEBRTC,
            &json!({"type": "ping"}),
        )?;

        let mut session = Self {
            tls,
            transport_id,
            session_id,
            last_ping: Instant::now(),
            stopped: false,
        };
        let ready = session.wait_ready(deadline)?;
        let _ = session
            .tls
            .get_ref()
            .set_write_timeout(Some(Duration::from_secs(2)));
        Ok((session, ready))
    }

    /// Forward one UTF-8 JSON signaling message to the receiver page.
    pub fn send_signal(&mut self, json_payload: &str) -> Result<(), CastError> {
        let msg = CastMessage::utf8(SENDER_ID, &self.transport_id, NS_PUNKTFUNK_WEBRTC, json_payload);
        write_framed(&mut self.tls, &msg)
    }

    /// Poll for one signaling message or session close while servicing Cast V2 heartbeats.
    pub fn poll(&mut self, timeout: Duration) -> Result<CastWebRtcEvent, CastError> {
        if self.stopped {
            return Ok(CastWebRtcEvent::Closed);
        }
        if self.last_ping.elapsed() >= HEARTBEAT_INTERVAL {
            send_json(
                &mut self.tls,
                RECEIVER_ID,
                NS_HEARTBEAT,
                &json!({"type": "PING"}),
            )?;
            self.last_ping = Instant::now();
        }
        let _ = self
            .tls
            .get_ref()
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))));
        loop {
            match read_framed(&mut self.tls) {
                Ok(msg) => {
                    if let Some(ev) = self.handle_message(&msg)? {
                        return Ok(ev);
                    }
                }
                Err(CastError::Io(e))
                    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    return Ok(CastWebRtcEvent::Idle);
                }
                Err(CastError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => {
                    self.stopped = true;
                    return Ok(CastWebRtcEvent::Closed);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Send `stop` on the custom namespace and close the Cast V2 session cleanly.
    pub fn stop(mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = self.tls.get_ref().set_write_timeout(Some(STOP_TIMEOUT));
        let _ = send_json(
            &mut self.tls,
            &self.transport_id,
            NS_PUNKTFUNK_WEBRTC,
            &json!({"type": "stop"}),
        );
        let _ = send_json(
            &mut self.tls,
            &self.transport_id,
            NS_CONNECTION,
            &json!({"type": "CLOSE"}),
        );
        let _ = send_json(
            &mut self.tls,
            RECEIVER_ID,
            NS_RECEIVER,
            &json!({"type": "STOP", "requestId": 99, "sessionId": self.session_id}),
        );
        let _ = send_json(
            &mut self.tls,
            RECEIVER_ID,
            NS_CONNECTION,
            &json!({"type": "CLOSE"}),
        );
    }

    fn wait_ready(&mut self, deadline: Instant) -> Result<CastWebRtcReady, CastError> {
        const PING_RETRY: Duration = Duration::from_millis(500);
        loop {
            let wait = remaining(deadline)?.min(PING_RETRY);
            self.tls.get_ref().set_read_timeout(Some(wait))?;
            match read_framed(&mut self.tls) {
                Ok(msg) => {
                    if let Some(ev) = self.handle_message(&msg)? {
                        match ev {
                            CastWebRtcEvent::Signal(body) => {
                                tracing::info!(body = %body, "cast webrtc signal during launch");
                                if let Some(ready) = parse_ready(&body) {
                                    return Ok(ready);
                                }
                            }
                            CastWebRtcEvent::Closed => return Err(CastError::ReceiverClosed),
                            CastWebRtcEvent::Idle => {}
                        }
                    }
                }
                Err(CastError::Io(e))
                    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    if Instant::now() >= deadline {
                        return Err(CastError::Timeout);
                    }
                    send_json(
                        &mut self.tls,
                        &self.transport_id,
                        NS_PUNKTFUNK_WEBRTC,
                        &json!({"type": "ping"}),
                    )?;
                }
                Err(e) => return Err(map_timeout(e)),
            }
        }
    }

    fn handle_message(&mut self, msg: &CastMessage) -> Result<Option<CastWebRtcEvent>, CastError> {
        let Some(body) = msg.payload_utf8.as_deref() else {
            return Ok(None);
        };
        if msg.namespace == NS_HEARTBEAT {
            if body.contains("\"PING\"") {
                send_json(
                    &mut self.tls,
                    &msg.source_id,
                    NS_HEARTBEAT,
                    &json!({"type": "PONG"}),
                )?;
            }
            return Ok(None);
        }
        if msg.namespace == NS_PUNKTFUNK_WEBRTC {
            return Ok(Some(CastWebRtcEvent::Signal(body.to_string())));
        }
        if msg.namespace == NS_CONNECTION
            && body.contains("\"CLOSE\"")
            && (msg.source_id == self.transport_id || msg.source_id == RECEIVER_ID)
        {
            self.stopped = true;
            return Ok(Some(CastWebRtcEvent::Closed));
        }
        if msg.namespace == NS_RECEIVER && body.contains("\"RECEIVER_STATUS\"") {
            if !status_keeps_session(body, &self.session_id) {
                self.stopped = true;
                return Ok(Some(CastWebRtcEvent::Closed));
            }
        }
        Ok(None)
    }
}

/// Parse a receiver `ready` payload, defaulting missing dimensions to 1080p and codecs to H.264.
pub fn parse_ready(body: &str) -> Option<CastWebRtcReady> {
    let v: Value = serde_json::from_str(body).ok()?;
    if v.get("type").and_then(Value::as_str) != Some("ready") {
        return None;
    }
    let dim = |key: &str, fallback: u32| -> u32 {
        v.get(key)
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 320)
            .map(|n| n & !1)
            .unwrap_or(fallback)
    };
    let mut codec_bits = 0u8;
    if let Some(list) = v.get("codecs").and_then(Value::as_array) {
        for item in list.iter().filter_map(Value::as_str) {
            match item.to_ascii_lowercase().as_str() {
                "h264" => codec_bits |= 1,
                "av1" => codec_bits |= 4,
                _ => {}
            }
        }
    }
    let (codec_bits, selected_codec) = if codec_bits == 0 {
        (1, 1)
    } else {
        let selected = if (codec_bits & 1) != 0 { 1 } else { 4 };
        (codec_bits, selected)
    };
    Some(CastWebRtcReady {
        display_width: dim("width", DEFAULT_WIDTH),
        display_height: dim("height", DEFAULT_HEIGHT),
        codec_bits,
        selected_codec,
    })
}

fn status_keeps_session(body: &str, session_id: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return true;
    };
    if let Some(apps) = v.pointer("/status/applications").and_then(Value::as_array) {
        return apps
            .iter()
            .any(|a| a.get("sessionId").and_then(Value::as_str) == Some(session_id));
    }
    v.get("status").is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ready_reads_dimensions_and_defaults() {
        assert_eq!(
            parse_ready(r#"{"type":"ready","width":1920,"height":1080}"#),
            Some(CastWebRtcReady {
                display_width: 1920,
                display_height: 1080,
                codec_bits: 1,
                selected_codec: 1,
            })
        );
        assert_eq!(
            parse_ready(r#"{"type":"ready","width":3841,"height":2161}"#),
            Some(CastWebRtcReady {
                display_width: 3840,
                display_height: 2160,
                codec_bits: 1,
                selected_codec: 1,
            })
        );
        assert_eq!(
            parse_ready(r#"{"type":"ready"}"#),
            Some(CastWebRtcReady {
                display_width: DEFAULT_WIDTH,
                display_height: DEFAULT_HEIGHT,
                codec_bits: 1,
                selected_codec: 1,
            })
        );
        assert_eq!(
            parse_ready(r#"{"type":"ready","width":1920,"height":1080,"codecs":["av1"]}"#),
            Some(CastWebRtcReady {
                display_width: 1920,
                display_height: 1080,
                codec_bits: 4,
                selected_codec: 4,
            })
        );
        assert_eq!(
            parse_ready(r#"{"type":"ready","width":1920,"height":1080,"codecs":["av1","h264"]}"#),
            Some(CastWebRtcReady {
                display_width: 1920,
                display_height: 1080,
                codec_bits: 5,
                selected_codec: 1,
            })
        );
        assert_eq!(parse_ready(r#"{"type":"answer","sdp":"v=0"}"#), None);
    }

    #[test]
    fn receiver_status_checks_session_id() {
        assert!(status_keeps_session(
            r#"{"status":{"applications":[{"sessionId":"abc"}]}}"#,
            "abc"
        ));
        assert!(!status_keeps_session(
            r#"{"status":{"applications":[{"sessionId":"other"}]}}"#,
            "abc"
        ));
        assert!(!status_keeps_session(r#"{"status":{}}"#, "abc"));
        assert!(status_keeps_session(r#"{"type":"OTHER"}"#, "abc"));
    }
}
