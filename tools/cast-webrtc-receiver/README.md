# punktfunk Cast WebRTC Receiver

Static CAF v3 custom receiver for direct `punktfunk-host` to Chromecast WebRTC streaming.
HTTPS is used only to load `index.html` and `receiver.js`; video and audio flow directly over
WebRTC (`DTLS-SRTP`) between the host and the receiver.

## 1. Host the static files

Deploy `index.html` and `receiver.js` to any HTTPS static host:

- **GitHub Pages**
- **Cloudflare Pages**
- **Firebase Hosting**

Note the final HTTPS URL ending in `index.html`.

## 2. Register in the Google Cast Developer Console

1. Open the [Google Cast SDK Developer Console](https://cast.google.com/publish/).
2. Choose **Add New Application** -> **Custom Receiver**.
3. Enter a name and the HTTPS URL for `index.html`, then save and record the 8-character **App ID**.
4. Under **Cast Receiver Devices**, choose **Add New Device** and enter your test Chromecast or
   Google TV Streamer serial number (from the Google Home app or the device/box).
5. Wait **5-15 minutes** for the registration to propagate, then reboot the receiver.
6. Leave the app **unpublished** during prototyping.

> Note: Built-in Cast receivers on some smart TVs (such as LG webOS) may reject unpublished apps
> and require a published App ID. Use a serial-registered Chromecast / Google TV Streamer while
> prototyping.

## 3. Debugging with `chrome://inspect`

With a serial-registered receiver running the app, open `chrome://inspect` in desktop Chrome on
the same LAN to attach DevTools to the receiver page. You can check console logs, inspect
`pc.connectionState`, and run `await pc.getStats()` to measure jitter buffer delay, frame drops,
and A/V synchronization.

## Signaling namespace

`urn:x-cast:io.unom.punktfunk.webrtc`

- Receiver -> sender: `{ "type": "ready", "width": 1920, "height": 1080, "codecs": ["h264", "av1"] }` (`codecs` optional; omitted defaults to H.264)
- Sender -> receiver: `{ "type": "offer", "sdp": "...", "iceServers": [...] }`
- Receiver -> sender: `{ "type": "answer", "sdp": "..." }`
- Both ways: `{ "type": "ice", "candidate": "...", "sdpMid": "0", "sdpMLineIndex": 0 }`
- Sender -> receiver: `{ "type": "ping" }` (requests a `ready` reply)
- Sender -> receiver: `{ "type": "stop" }`
- Receiver -> sender: `{ "type": "error", "message": "..." }`
