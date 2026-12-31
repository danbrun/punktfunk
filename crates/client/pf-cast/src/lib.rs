//! Cast V2 control channel, Cast Streaming (`0F5096E8`) media packetizer, and
//! `_googlecast._tcp` mDNS discovery for a client Cast relay.
//!
//! [`channel`] speaks Cast V2 over TLS (`:8009`), launches the built-in Cast Streaming
//! receiver (`0F5096E8`), reads receiver codec capabilities and target TV dimensions from
//! `OFFER`/`ANSWER`, and keeps the control heartbeat alive. [`crypto`], [`rtp`], [`rtcp`],
//! and [`intake`] prepare and recover AES-128-CTR media datagrams without local decode.
//!
//! Sockets pass through an optional [`SocketBinder`] before `bind` or `connect`, so Android
//! can pin LAN Cast traffic to Wi-Fi or Ethernet while the host session rides a VPN tunnel.
#![deny(unsafe_code)]

pub mod channel;
pub mod crypto;
#[cfg(not(any(target_vendor = "apple", target_family = "wasm")))]
pub mod discovery;
pub mod intake;
pub mod proto;
pub mod rtcp;
pub mod rtp;
pub mod webrtc;

use std::sync::Arc;

/// Pre-connect hook that binds a newly created socket to a specific local network interface.
pub type SocketBinder = Arc<dyn Fn(&socket2::Socket) -> std::io::Result<()> + Send + Sync>;

/// Operator-register errors returned by the Cast control and media layers.
#[derive(Debug, thiserror::Error)]
pub enum CastError {
    #[error("cast socket i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("cast tls handshake: {0}")]
    Tls(#[from] rustls::Error),
    #[error("cast wire message: {0}")]
    Proto(&'static str),
    #[error("cast json payload: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cast control protocol: {0}")]
    Protocol(String),
    #[error("cast session closed by receiver")]
    ReceiverClosed,
    #[error("cast operation timed out")]
    Timeout,
}

impl CastError {
    /// Short stable error token for UI classification across JNI.
    pub fn token(&self) -> &'static str {
        match self {
            CastError::Timeout => "cast-timeout",
            CastError::ReceiverClosed => "cast-closed",
            CastError::Io(_) => "cast-unreachable",
            CastError::Tls(_) => "cast-tls",
            CastError::Proto(_) | CastError::Json(_) | CastError::Protocol(_) => "cast-protocol",
        }
    }
}
