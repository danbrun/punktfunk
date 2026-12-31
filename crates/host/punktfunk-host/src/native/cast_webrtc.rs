//! Direct host-to-Chromecast WebRTC media plane powered by `str0m`.
//!
//! Signaling JSON rides the session's `punktfunk/2` control stream (`MSG_CAST_SIGNAL`).
//! Video (H.264 Annex B or AV1 OBUs) and audio (10 ms stereo Opus) leave on a local UDP socket over
//! DTLS-SRTP directly to the receiver, sharing one monotonic host clock so standard RTCP
//! Sender Reports keep audio and video synchronized.

use serde_json::{json, Value};
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::format::Codec;
use str0m::media::{Direction, Frequency, MediaKind, MediaTime, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::Extension;
use str0m::{Candidate, Event, Input, Output, Rtc, RtcConfig};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const STUN_SERVERS: &[&str] = &["stun.l.google.com:19302", "stun.cloudflare.com:3478"];
const STUN_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_TIMEOUT: Duration = Duration::from_millis(350);
const VIDEO_QUEUE_DEPTH: usize = 2;
const AUDIO_QUEUE_DEPTH: usize = 16;
const UDP_BUF_BYTES: usize = 256 * 1024;
const AUDIO_10MS_TICKS: u64 = 480;
const STATS_INTERVAL: Duration = Duration::from_secs(5);
const DUPLICATE_READY_WINDOW: Duration = Duration::from_secs(2);
const KEYFRAME_RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// One encoded H.264 Annex B access unit or AV1 OBU frame handed from the send loop.
pub(crate) struct CastVideoFrame {
    pub(crate) data: Vec<u8>,
    pub(crate) capture_ns: u64,
    pub(crate) is_keyframe: bool,
}

/// One encoded 10 ms stereo Opus frame handed from the audio plane.
pub(crate) struct CastAudioFrame {
    pub(crate) opus: Vec<u8>,
    pub(crate) pts_ns: u64,
}

/// Non-blocking handle shared by the control task, send thread, and audio thread.
pub(crate) struct CastWebRtcHandle {
    signal_tx: mpsc::UnboundedSender<String>,
    video_tx: mpsc::Sender<CastVideoFrame>,
    audio_tx: mpsc::Sender<CastAudioFrame>,
}

impl CastWebRtcHandle {
    pub(crate) fn push_signal(&self, payload: String) {
        let _ = self.signal_tx.send(payload);
    }

    pub(crate) fn push_video(&self, frame: CastVideoFrame) {
        let _ = self.video_tx.try_send(frame);
    }

    pub(crate) fn push_audio(&self, frame: CastAudioFrame) {
        let _ = self.audio_tx.try_send(frame);
    }
}

/// Build the per-session WebRTC peer future for `SessionScope::task`.
pub(crate) fn spawn(
    stop: Arc<AtomicBool>,
    keyframe_tx: std::sync::mpsc::Sender<Option<u32>>,
    arrival_poke: crate::capture::PokeSlot,
    video_codec: crate::encode::Codec,
) -> (
    Arc<CastWebRtcHandle>,
    mpsc::UnboundedReceiver<String>,
    impl std::future::Future<Output = ()> + Send + 'static,
) {
    let (signal_in_tx, signal_in_rx) = mpsc::unbounded_channel();
    let (signal_out_tx, signal_out_rx) = mpsc::unbounded_channel();
    let (video_tx, video_rx) = mpsc::channel(VIDEO_QUEUE_DEPTH);
    let (audio_tx, audio_rx) = mpsc::channel(AUDIO_QUEUE_DEPTH);
    let handle = Arc::new(CastWebRtcHandle {
        signal_tx: signal_in_tx,
        video_tx,
        audio_tx,
    });
    let worker = Worker {
        stop,
        keyframe_tx,
        arrival_poke,
        video_codec,
        signal_in_rx,
        signal_out_tx,
        video_rx,
        audio_rx,
        udp: None,
        local_addrs: Vec::new(),
        srflx_addr: None,
        peer: None,
    };
    (handle, signal_out_rx, worker.run())
}

struct PeerState {
    rtc: Rtc,
    pending: Option<SdpPendingOffer>,
    video_mid: Mid,
    audio_mid: Mid,
    video_pt: Option<Pt>,
    audio_pt: Option<Pt>,
    dtls_connected: bool,
    awaiting_keyframe: bool,
    origin_ns: Option<u64>,
    origin_instant: Option<Instant>,
    last_audio_ticks: Option<u64>,
    last_video_ticks: Option<u64>,
    offer_sent_at: Instant,
    last_stats_at: Instant,
    last_kf_request: Option<Instant>,
    v_sent: u64,
    a_sent: u64,
    a_dropped_early: u64,
}

struct Worker {
    stop: Arc<AtomicBool>,
    keyframe_tx: std::sync::mpsc::Sender<Option<u32>>,
    arrival_poke: crate::capture::PokeSlot,
    video_codec: crate::encode::Codec,
    signal_in_rx: mpsc::UnboundedReceiver<String>,
    signal_out_tx: mpsc::UnboundedSender<String>,
    video_rx: mpsc::Receiver<CastVideoFrame>,
    audio_rx: mpsc::Receiver<CastAudioFrame>,
    udp: Option<Arc<UdpSocket>>,
    local_addrs: Vec<SocketAddr>,
    srflx_addr: Option<SocketAddr>,
    peer: Option<PeerState>,
}

impl Worker {
    async fn run(mut self) {
        let mut buf = vec![0u8; 2048];
        let mut next_timeout = Instant::now() + Duration::from_secs(1);
        loop {
            if self.stop.load(Ordering::SeqCst) {
                break;
            }
            let sleep_until = tokio::time::Instant::from_std(next_timeout);
            let has_peer = self.peer.is_some();
            tokio::select! {
                sig = self.signal_in_rx.recv() => {
                    let Some(payload) = sig else { break };
                    self.on_signal(&payload).await;
                    next_timeout = self.drain_outputs().await;
                }
                v = self.video_rx.recv() => {
                    let Some(frame) = v else { break };
                    self.on_video(frame);
                    next_timeout = self.drain_outputs().await;
                }
                a = self.audio_rx.recv() => {
                    let Some(frame) = a else { break };
                    self.on_audio(frame);
                    next_timeout = self.drain_outputs().await;
                }
                rx = async {
                    match &self.udp {
                        Some(sock) => sock.recv_from(&mut buf).await,
                        None => std::future::pending().await,
                    }
                }, if has_peer => {
                    if let Ok((n, src)) = rx {
                        self.on_udp(&buf[..n], src);
                        next_timeout = self.drain_outputs().await;
                    }
                }
                _ = tokio::time::sleep_until(sleep_until) => {
                    if let Some(peer) = self.peer.as_mut() {
                        maybe_retry_keyframe(peer, &self.keyframe_tx, &self.arrival_poke);
                        let _ = peer.rtc.handle_input(Input::Timeout(Instant::now()));
                        next_timeout = self.drain_outputs().await;
                    } else {
                        next_timeout = Instant::now() + Duration::from_millis(250);
                    }
                }
            }
        }
    }

    async fn ensure_socket(&mut self) -> Option<Arc<UdpSocket>> {
        if let Some(sock) = &self.udp {
            return Some(sock.clone());
        }
        let sock = match bind_udp_socket() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "cast webrtc UDP socket bind");
                return None;
            }
        };
        let port = sock.local_addr().ok()?.port();
        let sock = Arc::new(sock);
        self.local_addrs = lan_ipv4_addrs(port);
        if self.local_addrs.is_empty() {
            tracing::warn!("cast webrtc found no LAN IPv4 address");
        }
        self.srflx_addr = discover_srflx(&sock).await;
        tracing::info!(
            port,
            local = ?self.local_addrs,
            srflx = ?self.srflx_addr,
            "cast webrtc UDP socket ready"
        );
        self.udp = Some(sock.clone());
        Some(sock)
    }

    async fn on_signal(&mut self, payload: &str) {
        let Ok(v) = serde_json::from_str::<Value>(payload) else {
            tracing::debug!("cast webrtc ignored non-JSON signaling message");
            return;
        };
        let kind = v.get("type").and_then(Value::as_str).unwrap_or_default();
        match kind {
            "ready" => self.start_offer().await,
            "answer" => {
                let Some(sdp) = v.get("sdp").and_then(Value::as_str) else {
                    return;
                };
                self.accept_answer(sdp);
            }
            "ice" => {
                let Some(cand) = v.get("candidate").and_then(Value::as_str) else {
                    return;
                };
                if !cand.trim().is_empty() {
                    self.add_remote_ice(cand);
                }
            }
            "stop" => {
                tracing::info!("cast webrtc peer stopped by signaling");
                self.peer = None;
            }
            "error" => {
                let msg = v.get("message").and_then(Value::as_str).unwrap_or("");
                tracing::warn!(message = %msg, "cast webrtc receiver error");
            }
            _ => tracing::debug!(kind, "cast webrtc ignored signaling message"),
        }
    }

    async fn start_offer(&mut self) {
        if self
            .peer
            .as_ref()
            .is_some_and(|p| p.offer_sent_at.elapsed() < DUPLICATE_READY_WINDOW)
        {
            tracing::debug!("cast webrtc ignored duplicate ready");
            return;
        }
        if self.ensure_socket().await.is_none() {
            return;
        }
        let now = Instant::now();
        let mut config = RtcConfig::new().clear_codecs().enable_opus(true, false);
        config = if self.video_codec == crate::encode::Codec::Av1 {
            config.enable_av1(true)
        } else {
            config.enable_h264(true)
        };
        let mut rtc = config
            .set_extension(5, Extension::PlayoutDelay)
            .set_rtcp_report_interval_audio(Duration::from_millis(500))
            .set_rtcp_report_interval_video(Duration::from_millis(500))
            .build(now);

        for &addr in &self.local_addrs {
            if let Ok(cand) = Candidate::host(addr, Protocol::Udp) {
                rtc.add_local_candidate(cand);
            }
        }
        if let (Some(srflx), Some(&base)) = (self.srflx_addr, self.local_addrs.first()) {
            if let Ok(cand) = Candidate::server_reflexive(srflx, base, Protocol::Udp) {
                rtc.add_local_candidate(cand);
            }
        }

        let mut sdp = rtc.sdp_api();
        let video_mid = sdp.add_media(
            MediaKind::Video,
            Direction::SendOnly,
            Some("punktfunk".into()),
            Some("video".into()),
            None,
        );
        let audio_mid = sdp.add_media(
            MediaKind::Audio,
            Direction::SendOnly,
            Some("punktfunk".into()),
            Some("audio".into()),
            None,
        );
        let Some((offer, pending)) = sdp.apply() else {
            tracing::warn!("cast webrtc offer apply produced no offer");
            return;
        };
        let msg = json!({
            "type": "offer",
            "sdp": offer.to_sdp_string(),
            "iceServers": ice_servers_json(),
        });
        let _ = self.signal_out_tx.send(msg.to_string());
        tracing::info!("cast webrtc offer sent");
        self.peer = Some(PeerState {
            rtc,
            pending: Some(pending),
            video_mid,
            audio_mid,
            video_pt: None,
            audio_pt: None,
            dtls_connected: false,
            awaiting_keyframe: true,
            origin_ns: None,
            origin_instant: None,
            last_audio_ticks: None,
            last_video_ticks: None,
            offer_sent_at: now,
            last_stats_at: now,
            last_kf_request: None,
            v_sent: 0,
            a_sent: 0,
            a_dropped_early: 0,
        });
    }

    fn accept_answer(&mut self, sdp_str: &str) {
        let Some(peer) = self.peer.as_mut() else {
            return;
        };
        let Some(pending) = peer.pending.take() else {
            return;
        };
        let answer = match SdpAnswer::from_sdp_string(sdp_str) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(error = %e, "cast webrtc answer parse");
                return;
            }
        };
        if let Err(e) = peer.rtc.sdp_api().accept_answer(pending, answer) {
            tracing::warn!(error = %e, "cast webrtc answer accept");
            return;
        }
        let target_codec = if self.video_codec == crate::encode::Codec::Av1 {
            Codec::Av1
        } else {
            Codec::H264
        };
        peer.video_pt = peer
            .rtc
            .writer(peer.video_mid)
            .and_then(|w| {
                w.payload_params()
                    .find(|p| p.spec().codec == target_codec)
                    .map(|p| p.pt())
            });
        peer.audio_pt = peer
            .rtc
            .writer(peer.audio_mid)
            .and_then(|w| {
                w.payload_params()
                    .find(|p| p.spec().codec == Codec::Opus)
                    .map(|p| p.pt())
            });
        tracing::info!(
            video_pt = ?peer.video_pt,
            audio_pt = ?peer.audio_pt,
            "cast webrtc answer accepted"
        );
    }

    fn add_remote_ice(&mut self, cand_str: &str) {
        let Some(peer) = self.peer.as_mut() else {
            return;
        };
        match Candidate::from_sdp_string(cand_str) {
            Ok(cand) => peer.rtc.add_remote_candidate(cand),
            Err(e) => tracing::debug!(error = %e, "cast webrtc ignored remote candidate"),
        }
    }

    fn on_udp(&mut self, data: &[u8], src: SocketAddr) {
        let Some(peer) = self.peer.as_mut() else {
            return;
        };
        let dst = match_local_addr(&self.local_addrs, src);
        let Ok(receive) = Receive::new(Protocol::Udp, src, dst, data) else {
            return;
        };
        if let Err(e) = peer.rtc.handle_input(Input::Receive(Instant::now(), receive)) {
            tracing::debug!(error = %e, "cast webrtc handle_input");
        }
    }

    fn on_video(&mut self, frame: CastVideoFrame) {
        let Some(peer) = self.peer.as_mut() else {
            return;
        };
        let Some(pt) = peer.video_pt else {
            return;
        };
        if !peer.dtls_connected {
            return;
        }
        if peer.awaiting_keyframe {
            if !frame.is_keyframe {
                maybe_retry_keyframe(peer, &self.keyframe_tx, &self.arrival_poke);
                maybe_log_stats(peer);
                return;
            }
            peer.awaiting_keyframe = false;
            tracing::info!(bytes = frame.data.len(), "cast webrtc first keyframe sent");
        }
        let (origin_ns, origin_instant) = ensure_origin(peer, frame.capture_ns);
        let rel_ns = frame.capture_ns.saturating_sub(origin_ns);
        let mut ticks = (u128::from(rel_ns) * 90_000 / 1_000_000_000) as u64;
        if let Some(prev) = peer.last_video_ticks {
            if ticks <= prev {
                ticks = prev + 1;
            }
        }
        peer.last_video_ticks = Some(ticks);
        let wallclock = origin_instant + Duration::from_nanos(rel_ns);
        if let Some(writer) = peer.rtc.writer(peer.video_mid) {
            if let Err(e) = writer.playout_delay(MediaTime::ZERO, MediaTime::ZERO).write(
                pt,
                wallclock,
                MediaTime::new(ticks, Frequency::NINETY_KHZ),
                frame.data,
            ) {
                tracing::debug!(error = %e, "cast webrtc video write");
            } else {
                peer.v_sent += 1;
            }
        }
        maybe_log_stats(peer);
    }

    fn on_audio(&mut self, frame: CastAudioFrame) {
        let Some(peer) = self.peer.as_mut() else {
            return;
        };
        let Some(pt) = peer.audio_pt else {
            return;
        };
        if !peer.dtls_connected || peer.awaiting_keyframe {
            peer.a_dropped_early += 1;
            return;
        }
        let Some(origin_ns) = peer.origin_ns else {
            peer.a_dropped_early += 1;
            return;
        };
        if frame.pts_ns < origin_ns {
            peer.a_dropped_early += 1;
            return;
        }
        let origin_instant = peer.origin_instant.unwrap_or_else(Instant::now);
        let rel_ns = frame.pts_ns.saturating_sub(origin_ns);
        let mut ticks = (u128::from(rel_ns) * 48_000 / 1_000_000_000) as u64;
        if let Some(prev) = peer.last_audio_ticks {
            if ticks < prev + AUDIO_10MS_TICKS {
                ticks = prev + AUDIO_10MS_TICKS;
            }
        }
        peer.last_audio_ticks = Some(ticks);
        let wallclock = origin_instant + Duration::from_nanos(rel_ns);
        if let Some(writer) = peer.rtc.writer(peer.audio_mid) {
            if let Err(e) = writer.write(
                pt,
                wallclock,
                MediaTime::new(ticks, Frequency::FORTY_EIGHT_KHZ),
                frame.opus,
            ) {
                tracing::debug!(error = %e, "cast webrtc audio write");
            } else {
                peer.a_sent += 1;
            }
        }
        maybe_log_stats(peer);
    }

    async fn drain_outputs(&mut self) -> Instant {
        let (Some(peer), Some(udp)) = (self.peer.as_mut(), self.udp.clone()) else {
            return Instant::now() + Duration::from_millis(250);
        };
        let mut close_peer = false;
        let next = loop {
            match peer.rtc.poll_output() {
                Ok(Output::Timeout(t)) => break t,
                Ok(Output::Transmit(tx)) => {
                    let _ = udp.send_to(&tx.contents, tx.destination).await;
                }
                Ok(Output::Event(ev)) => match ev {
                    Event::Connected => {
                        peer.dtls_connected = true;
                        peer.awaiting_keyframe = true;
                        peer.origin_ns = None;
                        peer.origin_instant = None;
                        peer.last_audio_ticks = None;
                        peer.last_video_ticks = None;
                        peer.last_kf_request = Some(Instant::now());
                        tracing::info!("cast webrtc DTLS-SRTP connected");
                        request_keyframe(&self.keyframe_tx, &self.arrival_poke);
                    }
                    Event::IceConnectionStateChange(state) => {
                        tracing::info!(?state, "cast webrtc ICE state");
                    }
                    Event::KeyframeRequest(_) => {
                        peer.last_kf_request = Some(Instant::now());
                        request_keyframe(&self.keyframe_tx, &self.arrival_poke);
                    }
                    Event::Closed => {
                        tracing::info!("cast webrtc DTLS closed");
                        close_peer = true;
                    }
                    _ => {}
                },
                Err(e) => {
                    tracing::warn!(error = %e, "cast webrtc poll_output");
                    close_peer = true;
                    break Instant::now() + Duration::from_millis(250);
                }
            }
        };
        if close_peer {
            self.peer = None;
            return next;
        }
        if peer.dtls_connected && peer.awaiting_keyframe {
            next.min(Instant::now() + KEYFRAME_RETRY_INTERVAL)
        } else {
            next
        }
    }
}

fn maybe_retry_keyframe(
    peer: &mut PeerState,
    keyframe_tx: &std::sync::mpsc::Sender<Option<u32>>,
    arrival_poke: &crate::capture::PokeSlot,
) {
    if peer.dtls_connected
        && peer.awaiting_keyframe
        && peer
            .last_kf_request
            .is_none_or(|t| t.elapsed() >= KEYFRAME_RETRY_INTERVAL)
    {
        peer.last_kf_request = Some(Instant::now());
        request_keyframe(keyframe_tx, arrival_poke);
    }
}

fn ensure_origin(peer: &mut PeerState, sample_ns: u64) -> (u64, Instant) {
    let origin_ns = *peer.origin_ns.get_or_insert(sample_ns);
    let origin_instant = *peer.origin_instant.get_or_insert_with(Instant::now);
    (origin_ns, origin_instant)
}

fn maybe_log_stats(peer: &mut PeerState) {
    if peer.last_stats_at.elapsed() < STATS_INTERVAL {
        return;
    }
    peer.last_stats_at = Instant::now();
    tracing::info!(
        v_sent = peer.v_sent,
        a_sent = peer.a_sent,
        a_early = peer.a_dropped_early,
        awaiting_kf = peer.awaiting_keyframe,
        dtls = peer.dtls_connected,
        "cast webrtc stats"
    );
}

fn request_keyframe(
    keyframe_tx: &std::sync::mpsc::Sender<Option<u32>>,
    arrival_poke: &crate::capture::PokeSlot,
) {
    let _ = keyframe_tx.send(None);
    crate::capture::fire_poke(arrival_poke);
}

fn ice_servers_json() -> Value {
    json!([
        { "urls": "stun:stun.l.google.com:19302" },
        { "urls": "stun:stun.cloudflare.com:3478" }
    ])
}

fn bind_udp_socket() -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProtocol::UDP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_send_buffer_size(UDP_BUF_BYTES);
    let _ = sock.set_recv_buffer_size(UDP_BUF_BYTES);
    sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
    UdpSocket::from_std(sock.into())
}

fn lan_ipv4_addrs(port: u16) -> Vec<SocketAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        let IpAddr::V4(ip) = iface.ip() else {
            continue;
        };
        if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() {
            continue;
        }
        out.push(SocketAddr::new(IpAddr::V4(ip), port));
    }
    // Prefer RFC 1918 LAN addresses ahead of virtual or VPN interfaces.
    out.sort_by_key(|addr| match addr.ip() {
        IpAddr::V4(ip) if ip.is_private() => 0,
        _ => 1,
    });
    out
}

fn match_local_addr(locals: &[SocketAddr], src: SocketAddr) -> SocketAddr {
    if let IpAddr::V4(src_ip) = src.ip() {
        let s = src_ip.octets();
        if let Some(&same_net) = locals.iter().find(|addr| match addr.ip() {
            IpAddr::V4(l) => {
                let lo = l.octets();
                lo[0] == s[0] && lo[1] == s[1] && lo[2] == s[2]
            }
            _ => false,
        }) {
            return same_net;
        }
    }
    locals
        .first()
        .copied()
        .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
}

async fn discover_srflx(udp: &UdpSocket) -> Option<SocketAddr> {
    let mut tx_id = [0u8; 12];
    if aws_lc_rs::rand::fill(&mut tx_id).is_err() {
        return None;
    }
    let req = build_stun_binding_request(&tx_id);
    let mut sent_any = false;
    for server in STUN_SERVERS {
        if let Ok(addrs) = tokio::net::lookup_host(server).await {
            if let Some(addr) = addrs.filter(|a| a.is_ipv4()).next() {
                if udp.send_to(&req, addr).await.is_ok() {
                    sent_any = true;
                }
            }
        }
    }
    if !sent_any {
        return None;
    }
    let deadline = tokio::time::Instant::now() + STUN_TIMEOUT;
    let mut buf = [0u8; 512];
    while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline, udp.recv_from(&mut buf)).await {
        if let Some(addr) = parse_stun_binding_response(&buf[..n], &tx_id) {
            return Some(addr);
        }
    }
    None
}

fn build_stun_binding_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

fn parse_stun_binding_response(pkt: &[u8], expected_tx: &[u8; 12]) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_COOKIE || &pkt[8..20] != expected_tx {
        return None;
    }
    let attrs = pkt.get(20..20 + msg_len)?;
    let mut pos = 0usize;
    let mut mapped = None;
    while pos + 4 <= attrs.len() {
        let ty = u16::from_be_bytes([attrs[pos], attrs[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([attrs[pos + 2], attrs[pos + 3]]));
        pos += 4;
        let val = attrs.get(pos..pos + len)?;
        pos += (len + 3) & !3;
        if ty == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]) ^ (STUN_COOKIE >> 16) as u16;
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_COOKIE;
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(raw_ip)), port));
        }
        if ty == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            mapped = Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
    }
    mapped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_binding_request_has_rfc5389_header() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(&tx);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[2..4], &[0x00, 0x00]);
        assert_eq!(&req[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&req[8..20], &tx);
    }

    #[test]
    fn stun_parses_xor_mapped_ipv4_address() {
        let tx = [9u8; 12];
        let ip = Ipv4Addr::new(203, 0, 113, 42);
        let port = 54321u16;
        let xport = (port ^ (STUN_COOKIE >> 16) as u16).to_be_bytes();
        let xip = (u32::from(ip) ^ STUN_COOKIE).to_be_bytes();
        let mut pkt = Vec::with_capacity(32);
        pkt.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        pkt.extend_from_slice(&12u16.to_be_bytes());
        pkt.extend_from_slice(&STUN_COOKIE.to_be_bytes());
        pkt.extend_from_slice(&tx);
        pkt.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        pkt.extend_from_slice(&8u16.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01]);
        pkt.extend_from_slice(&xport);
        pkt.extend_from_slice(&xip);

        assert_eq!(
            parse_stun_binding_response(&pkt, &tx),
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        );
        let mut wrong_tx = tx;
        wrong_tx[0] ^= 1;
        assert_eq!(parse_stun_binding_response(&pkt, &wrong_tx), None);
    }

    #[test]
    fn match_local_addr_prefers_same_slash_24() {
        let locals = vec![
            "10.0.0.5:40000".parse().unwrap(),
            "172.22.22.10:40000".parse().unwrap(),
        ];
        assert_eq!(
            match_local_addr(&locals, "172.22.22.232:5555".parse().unwrap()),
            "172.22.22.10:40000".parse().unwrap()
        );
    }
}
