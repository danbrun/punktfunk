# Chromecast Streaming Investigation Findings

Status: **Paused / Shelved** (2026-12-31)

## Goal

Enable a phone client to start a low-latency, A/V-synchronized Punktfunk stream on an arbitrary
Cast-capable TV while traveling, without installing a native TV app.

## Branches and Architectures

Both branches are clean stacks off `main` (`12637c9d97`) with temporary Nix dev-build edits
(`packaging/nix/packages.nix`) removed.

### `chromecast-screencast`

Targets Google's built-in Cast Streaming mirroring receiver (`0F5096E8`) using `pf-cast`
(`proto.rs`, `channel.rs`, `crypto.rs`, `rtp.rs`, `rtcp.rs`, `intake.rs`, `discovery.rs`):

- **Direct LAN mode** (`crates/host/punktfunk-host/src/native/cast_direct.rs`): host streams
  AES-128-CTR Cast RTP/RTCP directly to the TV over LAN with `v_delay=20, a_delay=20`.
- **Phone-relay fallback** (`clients/android/native/src/cast_relay.rs`): forwards raw Opus
  packets without re-encode, applies a 450 ms startup video hold, 680 ms startup audio trim,
  and caps in-flight audio backlog.

### `chromecast-webrtc`

Targets a custom CAF v3 WebRTC receiver (`tools/cast-webrtc-receiver/`) using `str0m`
(`crates/host/punktfunk-host/src/native/cast_webrtc.rs`):

- Sends H.264 Annex B (default for retail receivers) or AV1 OBUs (when advertised in the
  receiver's `ready` payload) plus 10 ms stereo Opus over DTLS-SRTP directly from the host.
- Supports both LAN and WAN (STUN: `stun.l.google.com:19302`, `stun.cloudflare.com:3478`).
- Signaling JSON rides the session control stream (`MSG_CAST_SIGNAL`) and Cast V2 custom
  namespace `urn:x-cast:io.unom.punktfunk.webrtc`.
- Receiver polish: `receiver.js` advertises detected codecs (`h264` / `av1`) in `ready` and
  only forces `jitterBufferTarget = 0` on video so audio NetEQ is not starved.

## Measured Results and Blockers

### 1. Built-in `0F5096E8` Cast Streaming (`chromecast-screencast`)

- **Google TV Streamer (direct LAN)**: playable low latency and tight A/V sync (~20 ms offset)
  with `v_delay=20, a_delay=20`.
- **LG OLED77C5PUA (webOS)**: persistent ~600–1,000 ms audio lag.
  - Packet-level diff against Chrome desktop tab casting (5,839 UDP packets to
    `172.22.22.247:55384`) confirmed byte-for-byte identical RTP, Cast extension, and RTCP
    Sender Report framing.
  - Four controlled sync probes (exact Chrome VP9+Opus offer, 1,500 ms smooth audio trim ramp
    with contiguous RTP, −1,000 ms RTCP SR audio timestamp shift) left the delay unchanged.
  - Chrome desktop tab cast showed the same ~1 s audio lag on LG webOS at a 1.5 s flash/beep
    interval (1.0 s intervals looked synced only due to 1 Hz aliasing; on Google TV Streamer,
    Chrome ran a brief high-pitched audio speedup to resync).

**Blocker**: receiver-side fixed buffering/sync behavior inside LG webOS `0F5096E8`, which
affects Chrome itself and cannot be eliminated by sender framing or RTCP tuning.

### 2. Custom CAF v3 WebRTC Receiver (`chromecast-webrtc`)

- **Retail Google TV Streamer (`com.google.android.apps.mediashell` `3.74.1015734857.04`,
  Android 14, `armeabi-v7a`)**:
  - Video decode was near-instant (`v_jb_ms=0–2`, `v_dec_ms=10–13`).
  - Audio playout latency (`a_po_ms`) was stuck at **632–655 ms** (with `a_jb_min_ms=171–207`,
    and up to `170,955–220,308` concealed samples when `jitterBufferTarget = 0` was forced on
    audio).
- **Root cause proven in Chromium source**:
  - The Streamer lacks `android.hardware.audio.low_latency`.
  - `media/audio/android/audio_manager_android.cc:1310-1339` (`GetOptimalOutputFramesPerBuffer`)
    skips `PROPERTY_OUTPUT_FRAMES_PER_BUFFER` and falls back to
    `max(2048, AudioTrack.getMinBufferSize / frameSize)` = **8,192 frames (170.7 ms)** unless
    `AlwaysUseAudioManagerOutputFramesPerBuffer` is enabled.
  - `media/base/audio_latency.cc:90-96` (`GetRtcBufferSize`, `TODO(crbug.com/449042042)`)
    forces WebRTC buffer size up to `hardware_buffer_size` (8,192 frames).
  - `media/audio/android/aaudio_stream_wrapper.cc:524-526` pins
    `AAudioStreamBuilder_setFramesPerDataCallback(builder, 8192)` unless
    `AAudioVariableSizedCallbacks` is enabled.
  - Retail `mediashell` (`ro.build.type=user`, `ro.debuggable=0`) ignores
    `/data/local/tmp/castshell-command-line`, so flags cannot be flipped on consumer devices.
- **Live proof in official Chromium `ContentShell.apk` (snapshot `1784950`, `armeabi-v7a`)**:
  - Controlled WebRTC loopback A/B test over active Bluetooth A2DP:

    | Condition | `ctx_base_ms` | `ctx_out_ms` | `a_jb_ms` | `a_jb_min_ms` | `a_conc` | `a_po_ms` |
    |---|---:|---:|---:|---:|---:|---:|
    | Stock Chromium (baseline) | 170.7 | 752 | 174.4 | 258.3 | 872 | 553.3 |
    | Flags ON (`AlwaysUseAudioManagerOutputFramesPerBuffer,AAudioVariableSizedCallbacks`) | 10.7 | 264 | 49.2 | 47.2 | 0 | 240.1 |

  - End-to-end Punktfunk Host (Vulkan Video AV1 + Opus) → `ContentShell.apk` (flags ON,
    bridged via local Cast V2 TLS ↔ WebSocket script because unbranded `ContentShell.apk`
    lacks `video/H264`):
    - **BT A2DP run**: `base_ms=10.7`, `v_dec_ms=12–14`, `v_jb_ms=0–3`, `a_jb_ms=51–99`,
      `a_jb_min_ms=64–92`, `a_po_ms=210–245 ms`.
    - **Wired HDMI run**: `base_ms=10.7`, `v_dec=289..1702`, `v_drop=0`, `v_jb_ms=0–2`,
      `v_dec_ms=11–12`, `a_pkts=79..1575`, `a_jb_ms=49–186`, `a_jb_min_ms=51–67`,
      `a_conc=1440..3610`, **`a_po_ms=49–50 ms`** (~13× lower than retail `mediashell`).
      The user reported **no audible sound** on that HDMI run (likely `ContentShell` HDMI
      output routing between `mmap_no_irq_out` and `AudioOut_25`); left undebugged when pausing.

**Blocker**: both `AlwaysUseAudioManagerOutputFramesPerBuffer` and
`AAudioVariableSizedCallbacks` are `FEATURE_DISABLED_BY_DEFAULT` in Chromium, so retail
`mediashell` cannot achieve low-latency WebRTC audio until Google enables them upstream
(`crbug.com/449042042`) and rolls them out to Cast devices.

## Decisions and Pre-Merge Notes

- Dropped temporary Nix no-LTO edits (`packaging/nix/packages.nix`) from both branches.
- Remaining cleanup before either branch could merge:
  - Replace or remove `debug.punktfunk.cast_*` sysprops in
    `clients/android/native/src/cast_relay.rs` (`cast_app_id` on WebRTC; tuning props on
    screencast).
  - Publish the CAF v3 receiver App ID in Google Cast Developer Console (unpublished apps
    only work on serial-registered developer devices and may be rejected by LG webOS).
  - If WebRTC-only is chosen later, prune unused `0F5096E8` packetizer/crypto modules
    (`intake.rs`, `rtp.rs`, `rtcp.rs`, `crypto.rs`) from `crates/client/pf-cast`.
  - Resolve the `ContentShell` HDMI no-sound quirk before running further end-to-end flag
    verification.

## What Unblocks This Later

1. **WebRTC path (preferred long-term)**: upstream Chromium fix for `crbug.com/449042042`
   enabling `AlwaysUseAudioManagerOutputFramesPerBuffer` and `AAudioVariableSizedCallbacks`
   by default, rolled out in `mediashell`, plus a published CAF v3 receiver App ID.
2. **Screencast path**: acceptable today on Google TV Streamer (~20 ms sync offset), but
   blocked on consistent low-latency audio across third-party receivers such as LG webOS.
