//! `_googlecast._tcp` mDNS discovery, sharing [`pf_client_core::discovery::shared_daemon`].
//!
//! Chromecast and Google TV receivers advertise `_googlecast._tcp.local.` with TXT keys `id`
//! (device UUID), `fn` (friendly name), `md` (model), and `ca` (capability bitmask). Only
//! video-capable receivers (`(ca & 0x01) != 0`) are emitted; audio-only Cast speakers are
//! filtered out at parse time.

use crate::proto::DEFAULT_CAST_PORT;
use mdns_sd::ServiceEvent;
use pf_client_core::discovery::shared_daemon;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// DNS-SD type advertised by Chromecast and Google TV receivers.
pub const CAST_SERVICE_TYPE: &str = "_googlecast._tcp.local.";

/// `ca` TXT bit indicating video output capability (`VIDEO_OUT`).
pub const CAP_VIDEO_OUT: u32 = 0x01;
/// `ca` TXT bit indicating 4K video capability on Cast receivers.
pub const CAP_4K: u32 = 0x10;

const QUEUE: usize = 512;
const RESTART_GAP: Duration = Duration::from_secs(1);

/// One video-capable Cast receiver discovered on the local network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastAdvert {
    /// Stable receiver key (`TXT id`, falling back to `fullname`).
    pub id: String,
    /// Full DNS-SD instance name, used to match `ServiceRemoved`.
    pub fullname: String,
    /// User-visible device name (`TXT fn`).
    pub name: String,
    /// Hardware model string (`TXT md`, e.g. `"Chromecast with Google TV"`).
    pub model: String,
    /// Ranked LAN IPv4 address string.
    pub addr: String,
    /// Cast V2 TLS port (normally `8009`).
    pub port: u16,
    /// Raw `ca` capability mask (`CAP_VIDEO_OUT` guaranteed set).
    pub caps: u32,
}

/// Active Cast receivers keyed by [`CastAdvert::id`].
pub type CastAdverts = BTreeMap<String, CastAdvert>;

/// Incremental update streamed from [`browse_cast`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CastDiscoveryEvent {
    Resolved(CastAdvert),
    Removed { fullname: String },
    Reset,
}

/// Fold one [`CastDiscoveryEvent`] into `adverts`.
pub fn fold_cast(adverts: &mut CastAdverts, event: CastDiscoveryEvent) {
    match event {
        CastDiscoveryEvent::Resolved(advert) => {
            adverts.retain(|_, v| v.fullname != advert.fullname);
            adverts.insert(advert.id.clone(), advert);
        }
        CastDiscoveryEvent::Removed { fullname } => {
            adverts.retain(|_, v| v.fullname != fullname);
        }
        CastDiscoveryEvent::Reset => adverts.clear(),
    }
}

/// Build a [`CastAdvert`] from DNS-SD fields and TXT records, filtering out audio-only units.
pub fn advert_from_cast_txt<'a>(
    fullname: &str,
    port: u16,
    addrs_v4: &[Ipv4Addr],
    mut txt: impl FnMut(&str) -> Option<&'a str>,
) -> Option<CastAdvert> {
    let addr = pick_lan_ipv4(addrs_v4)?.to_string();
    let model = txt("md").unwrap_or_default().trim().to_string();
    let caps = match txt("ca").and_then(|s| s.trim().parse::<u32>().ok()) {
        Some(ca) => {
            if (ca & CAP_VIDEO_OUT) == 0 {
                return None;
            }
            ca
        }
        None => {
            if is_known_audio_only_model(&model) {
                return None;
            }
            CAP_VIDEO_OUT
        }
    };

    let fallback_name = fullname
        .strip_suffix(CAST_SERVICE_TYPE)
        .and_then(|s| s.strip_suffix('.'))
        .unwrap_or(fullname);
    let name = txt("fn")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name)
        .to_string();
    let id = txt("id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fullname)
        .to_string();

    Some(CastAdvert {
        id,
        fullname: fullname.to_string(),
        name,
        model,
        addr,
        port: if port == 0 { DEFAULT_CAST_PORT } else { port },
        caps,
    })
}

fn is_known_audio_only_model(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    lower.contains("chromecast audio")
        || lower.contains("google home")
        || lower.contains("nest audio")
        || lower.contains("nest mini")
}

fn pick_lan_ipv4(addrs: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    addrs
        .iter()
        .copied()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .min_by_key(|ip| {
            let private_rank = if ip.is_private() {
                0u8
            } else if ip.is_link_local() {
                2
            } else {
                1
            };
            (private_rank, u32::from(*ip))
        })
}

/// Handle to trigger an immediate `_googlecast._tcp` PTR re-query.
#[derive(Clone, Debug)]
pub struct CastRescan(async_channel::Sender<()>);

impl CastRescan {
    pub fn request(&self) {
        let _ = self.0.try_send(());
    }
}

/// Start a continuous `_googlecast._tcp` browse on the shared mDNS daemon.
pub fn browse_cast() -> Option<(async_channel::Receiver<CastDiscoveryEvent>, CastRescan)> {
    let daemon = shared_daemon()?;
    let mut receiver = match daemon.browse(CAST_SERVICE_TYPE) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "cast mDNS browse did not start");
            return None;
        }
    };
    let (tx, rx) = async_channel::bounded(QUEUE);
    let (rescan_tx, rescan_rx) = async_channel::bounded(1);
    let worker = daemon.clone();
    std::thread::Builder::new()
        .name("pf-cast-mdns".into())
        .spawn(move || {
            let mut asking = true;
            let mut since_reset = 0usize;
            let mut stale = false;
            let mut last_start: Option<Instant> = None;
            loop {
                if stale {
                    if let Some(at) = last_start {
                        std::thread::sleep(RESTART_GAP.saturating_sub(at.elapsed()));
                    }
                    last_start = Some(Instant::now());
                    if tx.is_closed() {
                        break;
                    }
                    match worker.browse(CAST_SERVICE_TYPE) {
                        Ok(new_rx) => {
                            receiver = new_rx;
                            since_reset = 0;
                            if tx.force_send(CastDiscoveryEvent::Reset).is_err() {
                                break;
                            }
                            stale = false;
                        }
                        Err(mdns_sd::Error::DaemonShutdown) => break,
                        Err(_) => continue,
                    }
                }
                match wait_next(receiver.recv_async(), &rescan_rx, &mut asking, &tx) {
                    Woke::Gone => break,
                    Woke::Rescan => {
                        if let Ok(r) = worker.browse(CAST_SERVICE_TYPE) {
                            receiver = r;
                        }
                    }
                    Woke::Event(Err(_)) => stale = true,
                    Woke::Event(Ok(ev)) => {
                        let update = match ev {
                            ServiceEvent::ServiceResolved(info) => {
                                let props = info.get_properties();
                                let v4: Vec<Ipv4Addr> =
                                    info.get_addresses_v4().into_iter().collect();
                                let Some(adv) = advert_from_cast_txt(
                                    info.get_fullname(),
                                    info.get_port(),
                                    &v4,
                                    |k| props.get_property_val_str(k),
                                ) else {
                                    continue;
                                };
                                CastDiscoveryEvent::Resolved(adv)
                            }
                            ServiceEvent::ServiceRemoved(_ty, fullname) => {
                                CastDiscoveryEvent::Removed { fullname }
                            }
                            _ => continue,
                        };
                        since_reset += 1;
                        match tx.force_send(update) {
                            Ok(Some(_)) if since_reset > QUEUE => stale = true,
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
            drop(worker);
        })
        .inspect_err(|e| tracing::warn!(error = %e, "cast mDNS worker thread did not start"))
        .ok()?;
    Some((rx, CastRescan(rescan_tx)))
}

enum Woke<T> {
    Event(T),
    Rescan,
    Gone,
}

fn wait_next<T>(
    event: impl Future<Output = T>,
    asked: &async_channel::Receiver<()>,
    asking: &mut bool,
    tx: &async_channel::Sender<CastDiscoveryEvent>,
) -> Woke<T> {
    let mut event = std::pin::pin!(event);
    let mut rescan = std::pin::pin!(asked.recv());
    let mut gone = std::pin::pin!(tx.closed());
    block_on(std::future::poll_fn(|cx| {
        if gone.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Woke::Gone);
        }
        if *asking {
            match rescan.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(Woke::Rescan),
                Poll::Ready(Err(_)) => *asking = false,
                Poll::Pending => {}
            }
        }
        event.as_mut().poll(cx).map(Woke::Event)
    }))
}

fn block_on<T>(fut: impl Future<Output = T>) -> T {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Arc::new(Unpark(std::thread::current())).into();
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_out_audio_only_speakers_and_ranks_private_lan_ipv4() {
        let addrs = [
            Ipv4Addr::new(169, 254, 1, 9),
            Ipv4Addr::new(192, 168, 1, 44),
        ];
        // Audio-only (`ca = 4`, bit 0 clear) is excluded.
        let speaker = advert_from_cast_txt(
            "Kitchen._googlecast._tcp.local.",
            8009,
            &addrs,
            |k| match k {
                "id" => Some("uuid-speaker"),
                "fn" => Some("Kitchen Speaker"),
                "md" => Some("Nest Audio"),
                "ca" => Some("4"),
                _ => None,
            },
        );
        assert!(speaker.is_none());

        // Video receiver (`ca = 4101`, bit 0 set) resolves with private IPv4 preferred.
        let tv = advert_from_cast_txt(
            "Chromecast-123._googlecast._tcp.local.",
            8009,
            &addrs,
            |k| match k {
                "id" => Some("uuid-tv"),
                "fn" => Some("Living Room TV"),
                "md" => Some("Chromecast with Google TV"),
                "ca" => Some("4101"),
                _ => None,
            },
        )
        .unwrap();
        assert_eq!(tv.id, "uuid-tv");
        assert_eq!(tv.name, "Living Room TV");
        assert_eq!(tv.addr, "192.168.1.44");
        assert_eq!(tv.port, 8009);
    }

    #[test]
    fn fold_cast_updates_renamed_instance_and_drops_removed() {
        let mut map = CastAdverts::new();
        let a = CastAdvert {
            id: "id-1".into(),
            fullname: "cc._googlecast._tcp.local.".into(),
            name: "Bedroom".into(),
            model: "Chromecast".into(),
            addr: "192.168.1.10".into(),
            port: 8009,
            caps: 1,
        };
        fold_cast(&mut map, CastDiscoveryEvent::Resolved(a.clone()));
        assert_eq!(map.len(), 1);
        fold_cast(
            &mut map,
            CastDiscoveryEvent::Removed {
                fullname: a.fullname,
            },
        );
        assert!(map.is_empty());
    }
}
