//! Android non-VPN socket binding via NDK `android_setsocknetwork`.
//!
//! When the phone runs a full-tunnel VPN (`tun0`), the Punktfunk QUIC data plane uses the
//! default route so it reaches the remote host over the tunnel, while Cast control (`:8009`)
//! and Cast RTP/RTCP sockets bind directly to the local Wi-Fi or Ethernet `Network` handle
//! that Kotlin's `ConnectivityManager` callback tracks.
//!
//! `android_setsocknetwork` is exported by `libandroid.so` from API 23, below the `minSdk` 28
//! floor enforced by `scripts/ci/check-android-jni-imports.sh`.

use pf_cast::SocketBinder;

#[cfg(target_os = "android")]
#[link(name = "android")]
unsafe extern "C" {
    fn android_setsocknetwork(network: u64, fd: std::ffi::c_int) -> std::ffi::c_int;
}

/// Build a [`SocketBinder`] pinning sockets to Android's `net_handle` (`0` = default route).
#[cfg(target_os = "android")]
pub(crate) fn socket_binder(net_handle: u64) -> Option<SocketBinder> {
    if net_handle == 0 {
        return None;
    }
    Some(std::sync::Arc::new(move |sock: &socket2::Socket| {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        // SAFETY: `fd` is a live socket descriptor owned by `sock` across this call;
        // `android_setsocknetwork` (NDK API 23+) reads `net_handle` by value and binds
        // the descriptor without closing or retaining ownership of `fd`.
        let rc = unsafe { android_setsocknetwork(net_handle, fd) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
            // A non-bypassable VPN rejects explicit LAN socket binding; use the default route.
            log::warn!(
                "cast: android_setsocknetwork({net_handle}) refused ({err}); using default route"
            );
            return Ok(());
        }
        Err(err)
    }))
}

#[cfg(not(target_os = "android"))]
pub(crate) fn socket_binder(_net_handle: u64) -> Option<SocketBinder> {
    None
}
