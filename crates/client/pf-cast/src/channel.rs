//! Cast V2 TLS control session (`:8009`), `0F5096E8` launch, and `OFFER`/`ANSWER` negotiation.
//!
//! [`CastControlSession::open`] connects over a LAN-bound TCP socket, runs TLS 1.2/1.3 using
//! classical ECDH groups (keeping `ClientHello` compact for legacy Chromecast firmware), launches
//! the built-in Cast Streaming app (`0F5096E8`), queries `GET_CAPABILITIES`, and exchanges an
//! `OFFER` for an `ANSWER` reporting the target TV's resolution,
//! refresh rate, bitrate/pixel-rate constraints, selected codec, and media UDP port.
//!
//! If the host later negotiates a fallback codec different from Phase 1's `selected_codec`,
//! [`CastControlSession::renegotiate_video_codec`] sends an in-place single-codec `OFFER` on the
//! already-open `transportId` without relaunching `0F5096E8`.

use crate::crypto::CastStreamKeys;
use crate::proto::{
    read_framed, write_framed, CastMessage, CAST_MIRRORING_APP_ID, NS_CONNECTION, NS_HEARTBEAT,
    NS_RECEIVER, NS_WEBRTC, RECEIVER_ID, SENDER_ID,
};
use crate::rtp::{AUDIO_PAYLOAD_TYPE, VIDEO_PAYLOAD_TYPE};
use crate::{CastError, SocketBinder};
use pf_video_codec::Codec;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Deserialize;
use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const CAPABILITIES_TIMEOUT: Duration = Duration::from_millis(1500);
const POLL_READ_TIMEOUT: Duration = Duration::from_millis(15);
const STOP_TIMEOUT: Duration = Duration::from_millis(250);

/// Parameters negotiated for one RTP stream (video or audio).
#[derive(Clone, Debug)]
pub struct NegotiatedStream {
    pub sender_ssrc: u32,
    pub receiver_ssrc: u32,
    pub payload_type: u8,
    pub keys: CastStreamKeys,
}

/// Complete capability, display, and transport parameters returned by Phase 1 Cast negotiation.
#[derive(Clone, Debug)]
pub struct CastNegotiated {
    /// Bitmask of `pf_video_codec::Codec::bit()` values supported by the receiver (`H264` always set).
    pub codec_bits: u8,
    /// Video codec tentatively selected by Phase 1's `ANSWER.sendIndexes`.
    pub selected_codec: Codec,
    /// Target TV width in pixels (`ANSWER.display.dimensions`, clamped by `constraints.video`).
    pub display_width: u32,
    /// Target TV height in pixels.
    pub display_height: u32,
    /// Target TV whole-hertz refresh rate (e.g. `60` for `59.94`).
    pub display_hz: u32,
    /// Target TV exact refresh rate in millihertz (e.g. `59_940` for `60000/1001`, `60_000` for `60`).
    pub display_milli_hz: u32,
    /// Receiver-reported maximum video bitrate in bits/s, if provided in `ANSWER.constraints`.
    pub max_bitrate_bps: Option<u64>,
    /// Receiver-reported maximum decoded pixels/s, if provided in `ANSWER.constraints`.
    pub max_pixels_per_sec: Option<u64>,
    /// Receiver's local UDP endpoint (`chromecast_ip : answer.udpPort`).
    pub udp_addr: SocketAddr,
    pub video: NegotiatedStream,
    pub audio: NegotiatedStream,
    pub target_delay_ms: u16,
}

/// Options controlling Phase 1 [`CastControlSession::open`].
#[derive(Clone)]
pub struct CastOpenOptions {
    pub addr: SocketAddr,
    pub model: String,
    /// Explicit user codec preference (`None` = Automatic `AV1 > HEVC > H.264`).
    pub preferred_codec: Option<Codec>,
    pub target_delay_ms: u16,
    pub binder: Option<SocketBinder>,
    pub timeout: Duration,
}

/// Live Cast V2 TLS control connection holding the `0F5096E8` session open while streaming.
pub struct CastControlSession {
    tls: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    addr: SocketAddr,
    transport_id: String,
    session_id: String,
    next_seq_num: u32,
    target_delay_ms: u16,
    last_ping: Instant,
    stopped: bool,
}

impl CastControlSession {
    /// Dial `opts.addr`, launch `0F5096E8`, query capabilities, and complete `OFFER`/`ANSWER`.
    pub fn open(opts: CastOpenOptions) -> Result<(Self, CastNegotiated), CastError> {
        let deadline = Instant::now() + opts.timeout;
        let tcp = connect_tcp(opts.addr, opts.binder.as_ref(), opts.timeout)?;
        let config = cast_tls_config()?;
        let server_name = ServerName::try_from("chromecast.local")
            .expect("static DNS name is valid");
        let conn = rustls::ClientConnection::new(Arc::new(config), server_name)?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);

        // Complete the TLS handshake within the connect deadline.
        tls.get_ref().set_read_timeout(Some(remaining(deadline)?))?;
        tls.get_ref().set_write_timeout(Some(remaining(deadline)?))?;
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock)?;
        }

        // Open the receiver-0 virtual connection and launch `0F5096E8`.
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
            &json!({"type": "LAUNCH", "requestId": 1, "appId": CAST_MIRRORING_APP_ID}),
        )?;

        let (transport_id, session_id) = wait_app_launch(&mut tls, deadline)?;
        tracing::info!(
            transport_id = %transport_id,
            session_id = %session_id,
            "cast app launched"
        );

        // Bind a virtual connection to the launched `0F5096E8` application transport.
        send_json(
            &mut tls,
            &transport_id,
            NS_CONNECTION,
            &json!({"type": "CONNECT", "origin": {}}),
        )?;

        // Query `GET_CAPABILITIES` with a short bounded wait (legacy firmware may omit it).
        let mut seq_num = 1u32;
        send_json(
            &mut tls,
            &transport_id,
            NS_WEBRTC,
            &json!({"type": "GET_CAPABILITIES", "seqNum": seq_num}),
        )?;
        let codec_bits = read_capabilities(&mut tls, &transport_id, seq_num, deadline);
        seq_num += 1;

        let ordered_codecs = rank_video_codecs(codec_bits, opts.preferred_codec);
        let mut session = Self {
            tls,
            addr: opts.addr,
            transport_id,
            session_id,
            next_seq_num: seq_num,
            target_delay_ms: opts.target_delay_ms.clamp(20, 1000),
            last_ping: Instant::now(),
            stopped: false,
        };

        let negotiated = match session.exchange_offer(&ordered_codecs, codec_bits, &opts.model, deadline) {
            Ok(neg) => neg,
            Err(_) if ordered_codecs.len() > 1 => {
                // Fallback for older firmware that rejects multi-video `supportedStreams`.
                session.exchange_offer(&[Codec::H264], Codec::H264.bit(), &opts.model, deadline)?
            }
            Err(e) => return Err(e),
        };

        session.tls.get_ref().set_read_timeout(Some(POLL_READ_TIMEOUT))?;
        session.tls.get_ref().set_write_timeout(Some(Duration::from_secs(2)))?;
        Ok((session, negotiated))
    }

    /// Re-run `OFFER`/`ANSWER` in place on the open `0F5096E8` transport for a single `codec`.
    pub fn renegotiate_video_codec(&mut self, codec: Codec) -> Result<CastNegotiated, CastError> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let res = self.exchange_offer(&[codec], codec.bit(), "", deadline);
        let _ = self.tls.get_ref().set_read_timeout(Some(POLL_READ_TIMEOUT));
        res
    }

    /// Service `PING`/`PONG` heartbeats and check whether the receiver closed or pre-empted us.
    /// Returns `Ok(true)` while active, `Ok(false)` if the receiver ended the session.
    pub fn poll_keepalive(&mut self) -> Result<bool, CastError> {
        if self.stopped {
            return Ok(false);
        }
        if self.last_ping.elapsed() >= HEARTBEAT_INTERVAL {
            send_json(&mut self.tls, RECEIVER_ID, NS_HEARTBEAT, &json!({"type": "PING"}))?;
            self.last_ping = Instant::now();
        }
        loop {
            match read_framed(&mut self.tls) {
                Ok(msg) => {
                    if !self.handle_control_message(&msg)? {
                        self.stopped = true;
                        return Ok(false);
                    }
                }
                Err(CastError::Io(e))
                    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    return Ok(true);
                }
                Err(CastError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => {
                    self.stopped = true;
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Stop `0F5096E8` and close the Cast V2 virtual connections cleanly.
    pub fn stop(mut self) {
        self.send_stop_best_effort();
    }

    fn send_stop_best_effort(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = self.tls.get_ref().set_write_timeout(Some(STOP_TIMEOUT));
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

    fn handle_control_message(&mut self, msg: &CastMessage) -> Result<bool, CastError> {
        let Some(body) = msg.payload_utf8.as_deref() else {
            return Ok(true);
        };
        if msg.namespace == NS_HEARTBEAT {
            if body.contains("\"PING\"") {
                send_json(&mut self.tls, &msg.source_id, NS_HEARTBEAT, &json!({"type": "PONG"}))?;
            }
            return Ok(true);
        }
        if msg.namespace == NS_CONNECTION
            && body.contains("\"CLOSE\"")
            && (msg.source_id == self.transport_id || msg.source_id == RECEIVER_ID)
        {
            tracing::info!(source = %msg.source_id, "cast control CLOSE received");
            return Ok(false);
        }
        if msg.namespace == NS_RECEIVER && body.contains("\"RECEIVER_STATUS\"") {
            if let Ok(v) = serde_json::from_str::<Value>(body) {
                if let Some(apps) = v.pointer("/status/applications").and_then(Value::as_array) {
                    let still_ours = apps.iter().any(|a| {
                        a.get("sessionId").and_then(Value::as_str) == Some(self.session_id.as_str())
                    });
                    if !still_ours {
                        tracing::info!(body = %body, "cast receiver status dropped session");
                        return Ok(false);
                    }
                } else if v.get("status").is_some() {
                    // `status` present with no `applications` array means idle home screen.
                    tracing::info!(body = %body, "cast receiver status returned idle");
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn exchange_offer(
        &mut self,
        video_codecs: &[Codec],
        codec_bits: u8,
        model: &str,
        deadline: Instant,
    ) -> Result<CastNegotiated, CastError> {
        let seq_num = self.next_seq_num;
        self.next_seq_num += 1;

        let audio_keys = CastStreamKeys::random()?;
        let audio_ssrc = random_ssrc()?;
        let mut streams = Vec::with_capacity(1 + video_codecs.len());
        streams.push(json!({
            "index": 0,
            "type": "audio_source",
            "codecName": "opus",
            "codecParameter": "",
            "rtpProfile": "cast",
            "rtpPayloadType": AUDIO_PAYLOAD_TYPE,
            "ssrc": audio_ssrc,
            "targetDelay": self.target_delay_ms,
            "bitRate": 128_000,
            "channels": 2,
            "timeBase": "1/48000",
            "aesKey": &*audio_keys.key_hex(),
            "aesIvMask": &*audio_keys.iv_mask_hex(),
            "receiverRtcpEventLog": true
        }));

        struct OfferedVideo {
            index: usize,
            codec: Codec,
            ssrc: u32,
            keys: CastStreamKeys,
        }
        let mut offered_videos = Vec::with_capacity(video_codecs.len());
        for (i, &codec) in video_codecs.iter().enumerate() {
            let index = i + 1;
            let ssrc = random_ssrc()?;
            let keys = CastStreamKeys::random()?;
            streams.push(json!({
                "index": index,
                "type": "video_source",
                "codecName": cast_codec_name(codec),
                "codecParameter": "",
                "channels": 1,
                "errorRecoveryMode": "",
                "level": "",
                "profile": "",
                "protection": "",
                "rtpProfile": "cast",
                "rtpPayloadType": VIDEO_PAYLOAD_TYPE,
                "ssrc": ssrc,
                "targetDelay": self.target_delay_ms,
                "maxBitRate": 10_000_000,
                "maxFrameRate": "60",
                "timeBase": "1/90000",
                "resolutions": [{"width": 1920, "height": 1080}],
                "aesKey": &*keys.key_hex(),
                "aesIvMask": &*keys.iv_mask_hex(),
                "receiverRtcpEventLog": true
            }));
            offered_videos.push(OfferedVideo {
                index,
                codec,
                ssrc,
                keys,
            });
        }

        let offer = json!({
            "type": "OFFER",
            "seqNum": seq_num,
            "offer": {
                "castMode": "mirroring",
                "supportedStreams": streams
            }
        });
        tracing::info!(
            seq_num,
            codecs = ?video_codecs,
            target_delay_ms = self.target_delay_ms,
            "cast OFFER sent"
        );
        send_json(&mut self.tls, &self.transport_id, NS_WEBRTC, &offer)?;

        // Wait for matching `ANSWER`.
        loop {
            self.tls.get_ref().set_read_timeout(Some(remaining(deadline)?))?;
            let msg = read_framed(&mut self.tls).map_err(map_timeout)?;
            if let Some(body) = msg.payload_utf8.as_deref() {
                if matches!(msg.namespace.as_str(), NS_WEBRTC | NS_RECEIVER | NS_CONNECTION) {
                    tracing::info!(ns = %msg.namespace, src = %msg.source_id, body = %body, "cast msg during OFFER");
                }
            }
            if !self.handle_control_message(&msg)? {
                return Err(CastError::ReceiverClosed);
            }
            if msg.namespace != NS_WEBRTC {
                continue;
            }
            let Some(body) = msg.payload_utf8.as_deref() else {
                continue;
            };
            let env: AnswerEnvelope = match serde_json::from_str(body) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if !env.msg_type.eq_ignore_ascii_case("ANSWER") || env.seq_num != Some(seq_num) {
                continue;
            }
            if !env.result.as_deref().unwrap_or("ok").eq_ignore_ascii_case("ok") {
                return Err(CastError::Protocol(format!(
                    "cast offer rejected: {:?}",
                    env.error
                )));
            }
            let ans = env
                .answer
                .ok_or_else(|| CastError::Protocol("cast answer missing body".into()))?;
            if ans.send_indexes.len() != ans.ssrcs.len() {
                return Err(CastError::Protocol("cast answer sendIndexes/ssrcs mismatch".into()));
            }

            let mut audio_rx_ssrc = None;
            let mut chosen_video: Option<(OfferedVideo, u32)> = None;
            for (&idx, &rx_ssrc) in ans.send_indexes.iter().zip(ans.ssrcs.iter()) {
                if idx == 0 {
                    audio_rx_ssrc = Some(rx_ssrc);
                } else if chosen_video.is_none() {
                    if let Some(pos) = offered_videos.iter().position(|v| v.index == idx) {
                        let v = offered_videos.swap_remove(pos);
                        chosen_video = Some((v, rx_ssrc));
                    }
                }
            }
            let (video_pick, video_rx_ssrc) = chosen_video
                .ok_or_else(|| CastError::Protocol("cast answer accepted no video stream".into()))?;
            let audio_rx_ssrc = audio_rx_ssrc.unwrap_or(audio_ssrc.wrapping_add(1));

            let resolved = resolve_display_and_constraints(&ans, model);
            return Ok(CastNegotiated {
                codec_bits,
                selected_codec: video_pick.codec,
                display_width: resolved.width,
                display_height: resolved.height,
                display_hz: resolved.hz,
                display_milli_hz: resolved.milli_hz,
                max_bitrate_bps: resolved.max_bitrate_bps,
                max_pixels_per_sec: resolved.max_pixels_per_sec,
                udp_addr: SocketAddr::new(self.addr.ip(), ans.udp_port),
                video: NegotiatedStream {
                    sender_ssrc: video_pick.ssrc,
                    receiver_ssrc: video_rx_ssrc,
                    payload_type: VIDEO_PAYLOAD_TYPE,
                    keys: video_pick.keys,
                },
                audio: NegotiatedStream {
                    sender_ssrc: audio_ssrc,
                    receiver_ssrc: audio_rx_ssrc,
                    payload_type: AUDIO_PAYLOAD_TYPE,
                    keys: audio_keys,
                },
                target_delay_ms: self.target_delay_ms,
            });
        }
    }
}

impl Drop for CastControlSession {
    fn drop(&mut self) {
        self.send_stop_best_effort();
    }
}

/// Rank receiver-supported codecs matching Android's `Automatic` rule (`AV1 > HEVC > H.264`).
pub fn rank_video_codecs(codec_bits: u8, preferred: Option<Codec>) -> Vec<Codec> {
    let mut out = Vec::with_capacity(3);
    if let Some(p) = preferred {
        if p != Codec::PyroWave && (codec_bits & p.bit()) != 0 {
            out.push(p);
        }
    }
    for candidate in [Codec::Av1, Codec::H265, Codec::H264] {
        if (codec_bits & candidate.bit()) != 0 && !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    if out.is_empty() {
        out.push(Codec::H264);
    }
    out
}

fn cast_codec_name(codec: Codec) -> &'static str {
    match codec {
        Codec::H264 => "h264",
        Codec::H265 => "hevc",
        Codec::Av1 => "av1",
        Codec::PyroWave => "h264",
    }
}

pub(crate) fn connect_tcp(
    addr: SocketAddr,
    binder: Option<&SocketBinder>,
    timeout: Duration,
) -> Result<TcpStream, CastError> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if let Some(bind_fn) = binder {
        bind_fn(&sock)?;
    }
    let _ = sock.set_tcp_nodelay(true);
    sock.connect_timeout(&addr.into(), timeout)
        .map_err(map_io_timeout)?;
    Ok(sock.into())
}

/// Build a `rustls::ClientConfig` accepting self-signed Cast device leaves over TLS 1.2 or 1.3.
/// Cast receivers on LAN port 8009 serve self-signed X.509 v1 certificates that
/// `rustls-webpki` rejects with `UnsupportedCertVersion`.
#[derive(Debug)]
struct CastCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for CastCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

pub(crate) fn cast_tls_config() -> Result<rustls::ClientConfig, CastError> {
    let mut provider = aws_lc_rs::default_provider();
    // Classical ECDH groups keep ClientHello ~280 bytes so Gen 1/2 Chromecasts never fragment.
    provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    let algs = provider.signature_verification_algorithms;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CastCertVerifier { algs }))
        .with_no_client_auth();
    Ok(cfg)
}

pub(crate) fn send_json(
    tls: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    dest: &str,
    ns: &str,
    payload: &Value,
) -> Result<(), CastError> {
    let msg = CastMessage::utf8(SENDER_ID, dest, ns, payload.to_string());
    write_framed(tls, &msg)
}

pub(crate) fn wait_app_launch_for(
    tls: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    app_id: &str,
    deadline: Instant,
) -> Result<(String, String), CastError> {
    loop {
        tls.get_ref().set_read_timeout(Some(remaining(deadline)?))?;
        let msg = read_framed(tls).map_err(map_timeout)?;
        let Some(body) = msg.payload_utf8.as_deref() else {
            continue;
        };
        if msg.namespace == NS_HEARTBEAT && body.contains("\"PING\"") {
            send_json(tls, &msg.source_id, NS_HEARTBEAT, &json!({"type": "PONG"}))?;
            continue;
        }
        if msg.namespace != NS_RECEIVER {
            continue;
        }
        tracing::info!(app_id = %app_id, body = %body, "cast launch status");
        let Ok(v) = serde_json::from_str::<Value>(body) else {
            continue;
        };
        if v.get("type").and_then(Value::as_str) == Some("LAUNCH_ERROR") {
            return Err(CastError::Protocol(format!(
                "cast launch refused: {}",
                v.get("reason").and_then(Value::as_str).unwrap_or("unknown")
            )));
        }
        let Some(apps) = v.pointer("/status/applications").and_then(Value::as_array) else {
            continue;
        };
        for app in apps {
            if app.get("appId").and_then(Value::as_str) == Some(app_id) {
                let transport = app
                    .get("transportId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let session = app
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !transport.is_empty() && !session.is_empty() {
                    return Ok((transport.to_string(), session.to_string()));
                }
            }
        }
    }
}

fn wait_app_launch(
    tls: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    deadline: Instant,
) -> Result<(String, String), CastError> {
    wait_app_launch_for(tls, CAST_MIRRORING_APP_ID, deadline)
}

fn read_capabilities(
    tls: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    transport_id: &str,
    seq_num: u32,
    outer_deadline: Instant,
) -> u8 {
    let mut bits = Codec::H264.bit();
    let mut got_reply = false;
    let cap_deadline = (Instant::now() + CAPABILITIES_TIMEOUT).min(outer_deadline);
    while let Ok(rem) = remaining(cap_deadline) {
        if tls.get_ref().set_read_timeout(Some(rem)).is_err() {
            break;
        }
        let Ok(msg) = read_framed(tls) else {
            break;
        };
        let Some(body) = msg.payload_utf8.as_deref() else {
            continue;
        };
        if msg.namespace == NS_HEARTBEAT && body.contains("\"PING\"") {
            let _ = send_json(tls, &msg.source_id, NS_HEARTBEAT, &json!({"type": "PONG"}));
            continue;
        }
        if msg.namespace != NS_WEBRTC && msg.source_id != transport_id {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(body) else {
            continue;
        };
        if v.get("seqNum").and_then(Value::as_u64) != Some(u64::from(seq_num)) {
            continue;
        }
        if let Some(caps) = v.pointer("/capabilities/mediaCaps").and_then(Value::as_array) {
            for item in caps.iter().filter_map(Value::as_str) {
                if item.eq_ignore_ascii_case("hevc") || item.eq_ignore_ascii_case("h265") {
                    bits |= Codec::H265.bit();
                } else if item.eq_ignore_ascii_case("av1") {
                    bits |= Codec::Av1.bit();
                }
            }
        }
        tracing::info!(codec_bits = bits, body = %body, "cast GET_CAPABILITIES reply");
        got_reply = true;
        break;
    }
    if !got_reply {
        tracing::info!(codec_bits = bits, "cast GET_CAPABILITIES timed out");
    }
    bits
}

#[derive(Deserialize)]
struct AnswerEnvelope {
    #[serde(rename = "type", default)]
    msg_type: String,
    #[serde(rename = "seqNum")]
    seq_num: Option<u32>,
    result: Option<String>,
    error: Option<Value>,
    answer: Option<AnswerBody>,
}

#[derive(Deserialize)]
struct AnswerBody {
    #[serde(rename = "udpPort")]
    udp_port: u16,
    #[serde(rename = "sendIndexes", default)]
    send_indexes: Vec<usize>,
    #[serde(default)]
    ssrcs: Vec<u32>,
    display: Option<DisplayDesc>,
    constraints: Option<ConstraintsDesc>,
}

#[derive(Deserialize)]
struct DisplayDesc {
    dimensions: Option<DimensionsDesc>,
}

#[derive(Deserialize)]
struct ConstraintsDesc {
    video: Option<VideoConstraintsDesc>,
}

#[derive(Deserialize)]
struct VideoConstraintsDesc {
    #[serde(rename = "maxDimensions")]
    max_dimensions: Option<DimensionsDesc>,
    #[serde(rename = "maxPixelsPerSecond")]
    max_pixels_per_second: Option<u64>,
    #[serde(rename = "maxBitRate")]
    max_bit_rate: Option<u64>,
}

#[derive(Clone, Deserialize)]
struct DimensionsDesc {
    width: u32,
    height: u32,
    #[serde(rename = "frameRate")]
    frame_rate: Option<Value>,
}

struct ResolvedDisplay {
    width: u32,
    height: u32,
    hz: u32,
    milli_hz: u32,
    max_bitrate_bps: Option<u64>,
    max_pixels_per_sec: Option<u64>,
}

fn resolve_display_and_constraints(ans: &AnswerBody, model: &str) -> ResolvedDisplay {
    let vc = ans.constraints.as_ref().and_then(|c| c.video.as_ref());
    let max_dim = vc.and_then(|v| v.max_dimensions.as_ref());
    let max_pps = vc.and_then(|v| v.max_pixels_per_second).filter(|&p| p > 0);
    let max_bitrate_bps = vc.and_then(|v| v.max_bit_rate).filter(|&b| b > 0);

    // Prefer `display.dimensions`, then `constraints.video.maxDimensions`, then model tier.
    let base = ans
        .display
        .as_ref()
        .and_then(|d| d.dimensions.as_ref())
        .or(max_dim);

    let (mut w, mut h, mut milli_hz) = match base {
        Some(d) if d.width >= 320 && d.height >= 240 => (
            even_dim(d.width),
            even_dim(d.height),
            d.frame_rate
                .as_ref()
                .and_then(parse_frame_rate_milli_hz)
                .unwrap_or(60_000),
        ),
        _ => {
            if is_legacy_720p_model(model) {
                (1280, 720, 60_000)
            } else {
                (1920, 1080, 60_000)
            }
        }
    };

    // Clamp against `constraints.video.maxDimensions` while preserving aspect ratio.
    if let Some(lim) = max_dim.filter(|d| d.width >= 320 && d.height >= 240) {
        if w > lim.width || h > lim.height {
            let scale_w = f64::from(lim.width) / f64::from(w);
            let scale_h = f64::from(lim.height) / f64::from(h);
            let scale = scale_w.min(scale_h);
            w = even_dim(((f64::from(w) * scale).round() as u32).max(320));
            h = even_dim(((f64::from(h) * scale).round() as u32).max(240));
        }
        if let Some(max_mhz) = lim.frame_rate.as_ref().and_then(parse_frame_rate_milli_hz) {
            milli_hz = milli_hz.min(max_mhz);
        }
    }

    // Clamp refresh rate or dimensions if `maxPixelsPerSecond` binds (e.g. 4K30 receiver on 4K60 TV).
    if let Some(pps) = max_pps {
        let hz_now = ((milli_hz + 500) / 1000).max(1);
        let pixels = u64::from(w) * u64::from(h);
        if pixels * u64::from(hz_now) > pps {
            if pixels * 30 <= pps && w >= 3840 {
                // Keep 1080p60 over 4K30 for low-latency game streaming when a dongle caps at 4K30.
                w = 1920;
                h = 1080;
            } else {
                let scale = (pps as f64 / (pixels * u64::from(hz_now)) as f64).sqrt();
                w = even_dim(((f64::from(w) * scale).floor() as u32).max(320));
                h = even_dim(((f64::from(h) * scale).floor() as u32).max(240));
            }
        }
    }

    milli_hz = milli_hz.clamp(24_000, 120_000);
    let hz = ((milli_hz + 500) / 1000).max(30);
    ResolvedDisplay {
        width: w,
        height: h,
        hz,
        milli_hz,
        max_bitrate_bps,
        max_pixels_per_sec: max_pps,
    }
}

fn even_dim(v: u32) -> u32 {
    v & !1
}

fn is_legacy_720p_model(model: &str) -> bool {
    // Gen 1 `Chromecast` (H2G2-42) advertises exact `md=Chromecast` and prefers 720p60.
    model.trim().eq_ignore_ascii_case("Chromecast")
}

/// Parse Open Screen `FrameRate` JSON (integer, float, `"60"`, `"59.94"`, or `"60000/1001"`).
pub fn parse_frame_rate_milli_hz(v: &Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n.checked_mul(1000)?).ok().filter(|&m| m >= 1000);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= 1.0 {
            return Some((f * 1000.0).round() as u32);
        }
    }
    let s = v.as_str()?.trim();
    if let Some((num_s, den_s)) = s.split_once('/') {
        let num: u64 = num_s.trim().parse().ok()?;
        let den: u64 = den_s.trim().parse().ok()?;
        if den == 0 {
            return None;
        }
        return u32::try_from((num * 1000 + den / 2) / den)
            .ok()
            .filter(|&m| m >= 1000);
    }
    let f: f64 = s.parse().ok()?;
    (f.is_finite() && f >= 1.0).then(|| (f * 1000.0).round() as u32)
}

fn random_ssrc() -> Result<u32, CastError> {
    let mut b = [0u8; 4];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut b)
        .map_err(|_| CastError::Protocol("rng fill for ssrc".into()))?;
    // Keep SSRC non-zero and clear the top bit so JSON numbers stay positive signed 32-bit ints.
    let v = (u32::from_be_bytes(b) & 0x7FFF_FFFF).max(1);
    Ok(v)
}

pub(crate) fn remaining(deadline: Instant) -> Result<Duration, CastError> {
    let now = Instant::now();
    if now >= deadline {
        Err(CastError::Timeout)
    } else {
        Ok(deadline - now)
    }
}

fn map_io_timeout(e: std::io::Error) -> CastError {
    if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
        CastError::Timeout
    } else {
        CastError::Io(e)
    }
}

pub(crate) fn map_timeout(e: CastError) -> CastError {
    match e {
        CastError::Io(io) => map_io_timeout(io),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intake::{IntakeDecision, OpusBundler, VideoIntake};
    use crate::rtcp::{
        build_cast_feedback, parse_compound_rtcp, unix_now_ns, SharedClock,
    };
    use crate::rtp::{
        parse_cast_rtp, CastRtpPacketizer, FrameMeta, RetransmitRing, AUDIO_CLOCK_HZ,
        AUDIO_PAYLOAD_TYPE, DEFAULT_MAX_PACKET_BYTES, VIDEO_CLOCK_HZ, VIDEO_PAYLOAD_TYPE,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::collections::BTreeMap;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn automatic_codec_ranking_matches_android_whole_frame_order() {
        let all = Codec::H264.bit() | Codec::H265.bit() | Codec::Av1.bit();
        assert_eq!(rank_video_codecs(all, None), vec![Codec::Av1, Codec::H265, Codec::H264]);
        assert_eq!(
            rank_video_codecs(all, Some(Codec::H265)),
            vec![Codec::H265, Codec::Av1, Codec::H264]
        );
        // Explicit PyroWave preference is unavailable on Cast and falls back to Automatic order.
        assert_eq!(
            rank_video_codecs(all, Some(Codec::PyroWave)),
            vec![Codec::Av1, Codec::H265, Codec::H264]
        );
    }

    #[test]
    fn rational_and_decimal_frame_rates_parse_to_millihertz() {
        assert_eq!(parse_frame_rate_milli_hz(&json!("60000/1001")), Some(59_940));
        assert_eq!(parse_frame_rate_milli_hz(&json!("59.94")), Some(59_940));
        assert_eq!(parse_frame_rate_milli_hz(&json!(60)), Some(60_000));
    }

    fn parse_hex16(s: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn end_to_end_mock_chromecast_loopback_handshake_reoffer_decrypt_and_nack_recovery() {
        // Stand up a real TLS 1.3 + UDP mock Chromecast on 127.0.0.1.
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["chromecast.local".into()])
            .unwrap()
            .self_signed(&key_pair)
            .unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cast_tcp_addr = tcp_listener.local_addr().unwrap();
        let rx_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_udp_port = rx_udp.local_addr().unwrap().port();

        let mock_receiver = std::thread::spawn(move || {
            let (tcp, _) = tcp_listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);

            let mut video_keys: Option<CastStreamKeys> = None;
            let mut audio_keys: Option<CastStreamKeys> = None;
            let mut video_ssrc = 0u32;
            let mut offers_seen = 0usize;

            // Control loop: answer LAUNCH, GET_CAPABILITIES, initial OFFER (AV1), and re-OFFER (HEVC).
            loop {
                let Ok(msg) = read_framed(&mut tls) else { break };
                let Some(body) = msg.payload_utf8.as_deref() else { continue };
                let v: Value = serde_json::from_str(body).unwrap();
                match (msg.namespace.as_str(), v.get("type").and_then(Value::as_str)) {
                    (NS_RECEIVER, Some("LAUNCH")) => {
                        let status = json!({
                            "type": "RECEIVER_STATUS",
                            "requestId": 1,
                            "status": {
                                "applications": [{
                                    "appId": CAST_MIRRORING_APP_ID,
                                    "sessionId": "sess-42",
                                    "transportId": "web-9"
                                }]
                            }
                        });
                        write_framed(
                            &mut tls,
                            &CastMessage::utf8(RECEIVER_ID, SENDER_ID, NS_RECEIVER, status.to_string()),
                        )
                        .unwrap();
                    }
                    (NS_WEBRTC, Some("GET_CAPABILITIES")) => {
                        let seq = v.get("seqNum").and_then(Value::as_u64).unwrap();
                        let resp = json!({
                            "type": "CAPABILITIES_RESPONSE",
                            "seqNum": seq,
                            "result": "ok",
                            "capabilities": {
                                "mediaCaps": ["video", "audio", "h264", "hevc", "av1", "opus"]
                            }
                        });
                        write_framed(
                            &mut tls,
                            &CastMessage::utf8("web-9", SENDER_ID, NS_WEBRTC, resp.to_string()),
                        )
                        .unwrap();
                    }
                    (NS_WEBRTC, Some("OFFER")) => {
                        offers_seen += 1;
                        let seq = v.get("seqNum").and_then(Value::as_u64).unwrap();
                        let streams = v
                            .pointer("/offer/supportedStreams")
                            .and_then(Value::as_array)
                            .unwrap();
                        // Pick audio index 0 and the first offered video stream (index 1).
                        let a = &streams[0];
                        let vid = &streams[1];
                        audio_keys = Some(CastStreamKeys::from_raw(
                            parse_hex16(a["aesKey"].as_str().unwrap()),
                            parse_hex16(a["aesIvMask"].as_str().unwrap()),
                        ));
                        video_keys = Some(CastStreamKeys::from_raw(
                            parse_hex16(vid["aesKey"].as_str().unwrap()),
                            parse_hex16(vid["aesIvMask"].as_str().unwrap()),
                        ));
                        video_ssrc = vid["ssrc"].as_u64().unwrap() as u32;
                        let ans = json!({
                            "type": "ANSWER",
                            "seqNum": seq,
                            "result": "ok",
                            "answer": {
                                "udpPort": rx_udp_port,
                                "sendIndexes": [0, 1],
                                "ssrcs": [5001, 5002],
                                "display": {
                                    "dimensions": {
                                        "width": 3840,
                                        "height": 2160,
                                        "frameRate": "60000/1001"
                                    }
                                },
                                "constraints": {
                                    "video": {
                                        "maxDimensions": { "width": 3840, "height": 2160, "frameRate": "60" },
                                        "maxBitRate": 30_000_000
                                    }
                                }
                            }
                        });
                        write_framed(
                            &mut tls,
                            &CastMessage::utf8("web-9", SENDER_ID, NS_WEBRTC, ans.to_string()),
                        )
                        .unwrap();
                        if offers_seen == 2 {
                            break;
                        }
                    }
                    _ => {}
                }
            }

            // Receive media packets on UDP, NACK a dropped packet on frame 1, decrypt & return frames.
            let vkeys = video_keys.unwrap();
            let akeys = audio_keys.unwrap();
            rx_udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut v_frames: BTreeMap<u8, BTreeMap<u16, (u16, Vec<u8>)>> = BTreeMap::new();
            let mut a_frames: Vec<Vec<u8>> = Vec::new();
            let mut dropped_once = false;
            let mut buf = [0u8; 2048];
            while v_frames.values().filter(|m| m.values().next().is_some_and(|(max, _)| m.len() == usize::from(*max) + 1)).count() < 3
                || a_frames.is_empty()
            {
                let (n, sender_udp) = rx_udp.recv_from(&mut buf).unwrap();
                let Some(pkt) = parse_cast_rtp(&buf[..n]) else { continue };
                if pkt.payload_type == VIDEO_PAYLOAD_TYPE {
                    // Simulate local Wi-Fi dropping packet 1 of video frame 1 once, then send RTCP NACK.
                    if pkt.frame_id_u8 == 1 && pkt.packet_id == 1 && !dropped_once {
                        dropped_once = true;
                        let nack = build_cast_feedback(5002, video_ssrc, 0, 60, &[(1, 1, 0)]);
                        rx_udp.send_to(&nack, sender_udp).unwrap();
                        continue;
                    }
                    v_frames
                        .entry(pkt.frame_id_u8)
                        .or_default()
                        .insert(pkt.packet_id, (pkt.max_packet_id, pkt.payload.to_vec()));
                } else if pkt.payload_type == AUDIO_PAYLOAD_TYPE {
                    let mut dec = pkt.payload.to_vec();
                    akeys.apply_in_place(u32::from(pkt.frame_id_u8), &mut dec);
                    a_frames.push(dec);
                }
            }

            let mut decoded_video = Vec::new();
            for (&fid, parts) in &v_frames {
                let mut full = Vec::new();
                for (_, chunk) in parts.values() {
                    full.extend_from_slice(chunk);
                }
                vkeys.apply_in_place(u32::from(fid), &mut full);
                decoded_video.push(full);
            }

            // Wait for STOP from sender.
            let mut saw_stop = false;
            while let Ok(msg) = read_framed(&mut tls) {
                if msg.namespace == NS_RECEIVER
                    && msg.payload_utf8.as_deref().unwrap_or_default().contains("\"STOP\"")
                {
                    saw_stop = true;
                    break;
                }
            }
            (decoded_video, a_frames, saw_stop)
        });

        // Phase 1: open Cast session with Automatic codec preference (`None`).
        let (mut session, neg1) = CastControlSession::open(CastOpenOptions {
            addr: cast_tcp_addr,
            model: "Chromecast with Google TV".into(),
            preferred_codec: None,
            target_delay_ms: 60,
            binder: None,
            timeout: Duration::from_secs(3),
        })
        .unwrap();
        assert_eq!(neg1.selected_codec, Codec::Av1);
        assert_eq!((neg1.display_width, neg1.display_height), (3840, 2160));
        assert_eq!((neg1.display_hz, neg1.display_milli_hz), (60, 59_940));
        assert_eq!(neg1.max_bitrate_bps, Some(30_000_000));

        // Phase 2: simulate host lacking AV1 and settling on HEVC -> in-place re-OFFER!
        let neg = session.renegotiate_video_codec(Codec::H265).unwrap();
        assert_eq!(neg.selected_codec, Codec::H265);

        // Stream 3 HEVC frames (frame 1 spans 3 RTP packets) + 2 Opus 5 ms frames (1 bundled 10 ms).
        let tx_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx_udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let clock = SharedClock::new();
        let mut v_intake = VideoIntake::new(Codec::H265);
        let mut v_rtp = CastRtpPacketizer::new(
            neg.video.sender_ssrc,
            VIDEO_PAYLOAD_TYPE,
            DEFAULT_MAX_PACKET_BYTES,
        );
        let mut v_ring = RetransmitRing::new(32);

        let mut sent_video_originals = Vec::new();
        for i in 0..3u32 {
            let mut au = vec![0, 0, 0, 1, if i == 0 { 0x26 } else { 0x02 }, 0x01];
            au.extend((0..if i == 1 { 3000usize } else { 400 }).map(|k| ((k + i as usize) & 0xFF) as u8));
            sent_video_originals.push(au.clone());
            let IntakeDecision::Admitted {
                cast_frame_id,
                ref_frame_id,
                is_keyframe,
                payload,
            } = v_intake.admit(100 + i, i == 0, &au)
            else {
                panic!("frame {i} should be admitted");
            };
            let mut enc = payload.into_owned();
            neg.video.keys.apply_in_place(cast_frame_id, &mut enc);
            let ts = clock.pts_to_rtp(u64::from(i) * 16_666_667, unix_now_ns(), VIDEO_CLOCK_HZ);
            let pkts = v_rtp.packetize(
                FrameMeta {
                    frame_id: cast_frame_id,
                    ref_frame_id,
                    rtp_timestamp: ts,
                    is_key_frame: is_keyframe,
                    new_playout_delay_ms: (i == 0).then_some(neg.target_delay_ms),
                },
                &enc,
            );
            for p in &pkts {
                tx_udp.send_to(p, neg.udp_addr).unwrap();
            }
            v_ring.insert(cast_frame_id, pkts);
        }

        // Send two 5 ms Opus frames -> one 10 ms Code-3 bundled Cast audio packet.
        let mut bundler = OpusBundler::new();
        let now = Instant::now();
        assert!(bundler.push(&[0xEC, 1, 2, 3], 0, false, now).is_empty());
        let bundled = bundler.push(&[0xEC, 4, 5, 6], 5_000_000, false, now);
        assert_eq!(bundled.len(), 1);
        let expected_audio = bundled[0].payload.clone();
        let mut enc_audio = bundled[0].payload.clone();
        neg.audio.keys.apply_in_place(0, &mut enc_audio);
        let mut a_rtp = CastRtpPacketizer::new(
            neg.audio.sender_ssrc,
            AUDIO_PAYLOAD_TYPE,
            DEFAULT_MAX_PACKET_BYTES,
        );
        let a_ts = clock.pts_to_rtp(bundled[0].pts_ns, unix_now_ns(), AUDIO_CLOCK_HZ);
        for p in a_rtp.packetize(
            FrameMeta {
                frame_id: 0,
                ref_frame_id: 0,
                rtp_timestamp: a_ts,
                is_key_frame: true,
                new_playout_delay_ms: Some(neg.target_delay_ms),
            },
            &enc_audio,
        ) {
            tx_udp.send_to(&p, neg.udp_addr).unwrap();
        }

        // Service the mock receiver's RTCP NACK for dropped packet 1 of frame 1.
        let mut rtcp_buf = [0u8; 512];
        let (rn, _) = tx_udp.recv_from(&mut rtcp_buf).unwrap();
        let fb = parse_compound_rtcp(
            &rtcp_buf[..rn],
            neg.video.sender_ssrc,
            v_intake.latest_cast_frame_id(),
            neg.audio.sender_ssrc,
            Some(0),
        );
        assert_eq!(fb.cast.len(), 1);
        for nack in &fb.cast[0].nacks {
            for pkt in v_ring.packets_for(nack.frame_id, nack.all_packets, &nack.packet_ids) {
                tx_udp.send_to(pkt, neg.udp_addr).unwrap();
            }
        }

        session.stop();
        let (got_video, got_audio, saw_stop) = mock_receiver.join().unwrap();
        assert_eq!(got_video, sent_video_originals);
        assert_eq!(got_audio, vec![expected_audio]);
        assert!(saw_stop);
    }
}
