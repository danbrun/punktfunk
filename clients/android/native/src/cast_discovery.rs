//! LAN Chromecast discovery (`_googlecast._tcp`) over JNI, sharing the mDNS daemon with
//! [`crate::discovery`].
//!
//! Kotlin holds the Wi-Fi `MulticastLock` while the Cast picker sheet is open and polls
//! snapshots by opaque table handle. Each poll folds events from [`pf_cast::discovery`] into a
//! receiver map keyed by device UUID and returns a newline-delimited list of unit-separated
//! records (`id␟name␟model␟addr␟port␟caps`).

use crate::session::{jni_guard, lock_recover, HandleTable};
use jni::errors::LogErrorAndDefault;
use jni::objects::{JObject, JString};
use jni::sys::jlong;
use jni::EnvUnowned;
use pf_cast::discovery::{
    browse_cast, fold_cast, CastAdvert, CastAdverts, CastDiscoveryEvent, CastRescan,
};
use std::sync::Mutex;

const FIELD_SEP: char = '\u{1f}';

fn encode(a: &CastAdvert) -> String {
    fn clean(s: &str) -> String {
        s.replace(['\n', '\r', FIELD_SEP], "")
    }
    format!(
        "{}{FIELD_SEP}{}{FIELD_SEP}{}{FIELD_SEP}{}{FIELD_SEP}{}{FIELD_SEP}{}",
        clean(&a.id),
        clean(&a.name),
        clean(&a.model),
        clean(&a.addr),
        a.port,
        a.caps,
    )
}

struct CastDiscovery {
    events: async_channel::Receiver<CastDiscoveryEvent>,
    rescan: CastRescan,
    receivers: Mutex<CastAdverts>,
}

impl CastDiscovery {
    fn start() -> Option<Self> {
        let (events, rescan) = browse_cast()?;
        log::info!("native Cast mDNS discovery started");
        Some(Self {
            events,
            rescan,
            receivers: Mutex::default(),
        })
    }

    fn snapshot(&self) -> String {
        let mut receivers = lock_recover(&self.receivers);
        while let Ok(event) = self.events.try_recv() {
            fold_cast(&mut receivers, event);
        }
        receivers.values().map(encode).collect::<Vec<_>>().join("\n")
    }

    fn rescan(&self) {
        self.rescan.request();
    }
}

static CAST_DISCOVERIES: HandleTable<CastDiscovery> = HandleTable::new(0x4000_0000_0000_0001);

/// Start `_googlecast._tcp` browsing and return an opaque handle (`0` on setup failure).
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastDiscoveryStart(
    _env: EnvUnowned,
    _this: JObject,
) -> jlong {
    jni_guard(0, || match CastDiscovery::start() {
        Some(d) => CAST_DISCOVERIES.insert(d),
        None => 0,
    })
}

/// Return the newline-delimited Cast receiver snapshot for `handle`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastDiscoveryPoll<'local>(
    mut env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> JString<'local> {
    env.with_env(|env| -> jni::errors::Result<JString<'local>> {
        let out = CAST_DISCOVERIES
            .get(handle)
            .map(|d| d.snapshot())
            .unwrap_or_default();
        env.new_string(out)
    })
    .resolve::<LogErrorAndDefault>()
}

/// Trigger an immediate `_googlecast._tcp` PTR re-query on `handle`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastDiscoveryRescan(
    _env: EnvUnowned,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || {
        if let Some(d) = CAST_DISCOVERIES.get(handle) {
            d.rescan();
        }
    })
}

/// Stop and drop one Cast discovery handle.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_unom_punktfunk_kit_NativeBridge_nativeCastDiscoveryStop(
    _env: EnvUnowned,
    _this: JObject,
    handle: jlong,
) {
    jni_guard((), || drop(CAST_DISCOVERIES.remove(handle)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_round_trips_six_fields_and_strips_smuggled_separators() {
        let adv = CastAdvert {
            id: "uuid\u{1f}1".into(),
            fullname: "cc._googlecast._tcp.local.".into(),
            name: "Living\nRoom\rTV".into(),
            model: "Chromecast\u{1f}Ultra".into(),
            addr: "192.168.1.50".into(),
            port: 8009,
            caps: 4101,
        };
        let line = encode(&adv);
        assert!(!line.contains('\n') && !line.contains('\r'));
        let parts: Vec<&str> = line.split(FIELD_SEP).collect();
        assert_eq!(
            parts,
            [
                "uuid1",
                "LivingRoomTV",
                "ChromecastUltra",
                "192.168.1.50",
                "8009",
                "4101"
            ]
        );
    }
}
