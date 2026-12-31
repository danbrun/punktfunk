const NAMESPACE = "urn:x-cast:io.unom.punktfunk.webrtc";
const videoEl = document.getElementById("remoteVideo");
const statusEl = document.getElementById("status");
const context = cast.framework.CastReceiverContext.getInstance();

let pc = null;
let remoteStream = null;
let statsTimer = null;
let senderId = null;
let remoteDescriptionSet = false;
let pendingIce = [];

function setStatus(text, visible = true) {
  if (!statusEl) return;
  statusEl.textContent = text;
  statusEl.style.display = visible ? "block" : "none";
}

function snapDimensions(w, h) {
  const presets = [
    [3840, 2160],
    [1920, 1080],
    [1280, 720],
  ];
  for (const [pw, ph] of presets) {
    if (Math.abs(w - pw) <= 16 && Math.abs(h - ph) <= 16) {
      return [pw, ph];
    }
  }
  return [w & ~1, h & ~1];
}

function sendMessage(payload) {
  if (!senderId) return;
  context.sendCustomMessage(NAMESPACE, senderId, payload);
}

function detectCodecs() {
  try {
    const caps = RTCRtpReceiver.getCapabilities("video");
    const mimes = (caps && caps.codecs ? caps.codecs : []).map((c) => (c.mimeType || "").toLowerCase());
    const out = [];
    if (mimes.includes("video/h264")) out.push("h264");
    if (mimes.includes("video/av1")) out.push("av1");
    return out.length > 0 ? out : ["h264"];
  } catch (_) {
    return ["h264"];
  }
}

function sendReady() {
  const scale = window.devicePixelRatio || 1;
  const rawW = Math.round(window.innerWidth * scale) || 1920;
  const rawH = Math.round(window.innerHeight * scale) || 1080;
  const [width, height] = snapDimensions(rawW, rawH);
  sendMessage({ type: "ready", width, height, codecs: detectCodecs() });
}

function stopStatsLogging() {
  if (statsTimer !== null) {
    clearInterval(statsTimer);
    statsTimer = null;
  }
}

function startStatsLogging() {
  stopStatsLogging();
  statsTimer = setInterval(async () => {
    if (!pc) return;
    try {
      const report = await pc.getStats();
      let audio = "";
      let video = "";
      let playout = "a_po_ms=na";
      report.forEach((s) => {
        if (s.type === "inbound-rtp" && s.kind === "audio") {
          const emitted = Math.max(1, s.jitterBufferEmittedCount || 0);
          audio = `a_pkts=${s.packetsReceived} a_jb_ms=${Math.round((s.jitterBufferDelay || 0) * 1000 / emitted)} a_jb_min_ms=${Math.round((s.jitterBufferMinimumDelay || 0) * 1000 / emitted)} a_jb_tgt_ms=${Math.round((s.jitterBufferTargetDelay || 0) * 1000 / emitted)} a_conc=${s.concealedSamples || 0}`;
        } else if (s.type === "inbound-rtp" && s.kind === "video") {
          video = `v_dec=${s.framesDecoded} v_drop=${s.framesDropped} v_jb_ms=${Math.round((s.jitterBufferDelay || 0) * 1000 / Math.max(1, s.jitterBufferEmittedCount || 0))} v_dec_ms=${Math.round((s.totalDecodeTime || 0) * 1000 / Math.max(1, s.framesDecoded || 0))}`;
        } else if (s.type === "media-playout" && s.kind === "audio") {
          playout = `a_po_ms=${Math.round((s.totalPlayoutDelay || 0) * 1000 / Math.max(1, s.totalSamplesCount || 0))}`;
        }
      });
      const summary = `muted=${videoEl.muted} vol=${videoEl.volume} ${video} ${audio} ${playout}`;
      console.log("pf.stats " + summary);
    } catch (_) {}
  }, 5000);
}

function cleanupPeerConnection() {
  stopStatsLogging();
  remoteDescriptionSet = false;
  pendingIce = [];
  if (pc) {
    pc.onicecandidate = null;
    pc.ontrack = null;
    pc.onconnectionstatechange = null;
    try {
      pc.close();
    } catch (_) {}
    pc = null;
  }
  if (remoteStream) {
    remoteStream.getTracks().forEach((track) => track.stop());
    remoteStream = null;
  }
  videoEl.srcObject = null;
  setStatus("Ready — waiting for punktfunk");
}

function ensurePeerConnection(iceServers = []) {
  cleanupPeerConnection();

  pc = new RTCPeerConnection({ iceServers });

  pc.onicecandidate = (event) => {
    if (event.candidate) {
      sendMessage({
        type: "ice",
        candidate: event.candidate.candidate,
        sdpMid: event.candidate.sdpMid,
        sdpMLineIndex: event.candidate.sdpMLineIndex,
      });
    }
  };

  pc.ontrack = (event) => {
    if (event.receiver) {
      if ("playoutDelayHint" in event.receiver) {
        event.receiver.playoutDelayHint = 0;
      }
      if (event.track.kind === "video" && "jitterBufferTarget" in event.receiver) {
        event.receiver.jitterBufferTarget = 0;
      }
    }

    const stream = event.streams && event.streams[0];
    if (stream) {
      if (videoEl.srcObject !== stream) {
        remoteStream = stream;
        videoEl.srcObject = stream;
      }
    } else {
      if (!remoteStream) {
        remoteStream = new MediaStream();
      }
      if (!remoteStream.getTracks().some((t) => t.id === event.track.id)) {
        remoteStream.addTrack(event.track);
      }
      if (videoEl.srcObject !== remoteStream) {
        videoEl.srcObject = remoteStream;
      }
    }

    videoEl.muted = false;
    videoEl.volume = 1.0;
    if (videoEl.paused) {
      videoEl.play().then(() => {
        setStatus("", false);
      }).catch((err) => {
        if (err && err.name === "NotAllowedError") {
          videoEl.muted = true;
          videoEl.play().then(() => setStatus("", false)).catch(() => {});
        }
      });
    } else {
      setStatus("", false);
    }
  };

  pc.onconnectionstatechange = () => {
    const state = pc && pc.connectionState;
    if (state === "connected") {
      setStatus("Connected", false);
      startStatsLogging();
    } else if (state === "failed" || state === "closed") {
      cleanupPeerConnection();
    }
  };

  return pc;
}

async function flushPendingIce() {
  if (!pc || !remoteDescriptionSet) return;
  const queued = pendingIce;
  pendingIce = [];
  for (const candidate of queued) {
    await pc.addIceCandidate(candidate);
  }
}

context.addCustomMessageListener(NAMESPACE, async (event) => {
  senderId = event.senderId;
  const msg = typeof event.data === "string" ? JSON.parse(event.data) : event.data;

  try {
    if (msg.type === "offer") {
      setStatus("Offer received — connecting...");
      const peer = ensurePeerConnection(msg.iceServers || []);
      await peer.setRemoteDescription({ type: "offer", sdp: msg.sdp });
      remoteDescriptionSet = true;
      await flushPendingIce();

      const answer = await peer.createAnswer();
      await peer.setLocalDescription(answer);

      sendMessage({
        type: "answer",
        sdp: answer.sdp,
      });
    } else if (msg.type === "ice" && msg.candidate) {
      const candidate = {
        candidate: msg.candidate,
        sdpMid: msg.sdpMid ?? null,
        sdpMLineIndex: msg.sdpMLineIndex ?? null,
      };
      if (pc && remoteDescriptionSet) {
        await pc.addIceCandidate(candidate);
      } else {
        pendingIce.push(candidate);
      }
    } else if (msg.type === "ping") {
      sendReady();
    } else if (msg.type === "stop") {
      cleanupPeerConnection();
    }
  } catch (err) {
    console.error("punktfunk WebRTC receiver error:", err);
    setStatus("Error: " + String(err));
    sendMessage({ type: "error", message: String(err) });
  }
});

context.addEventListener(cast.framework.system.EventType.SENDER_CONNECTED, (event) => {
  senderId = event.senderId;
  sendReady();
});

context.addEventListener(cast.framework.system.EventType.SENDER_DISCONNECTED, (event) => {
  if (event.senderId && senderId && event.senderId !== senderId) return;
  cleanupPeerConnection();
  senderId = null;
});

const options = new cast.framework.CastReceiverOptions();
options.disableIdleTimeout = true;
options.customNamespaces = {
  [NAMESPACE]: cast.framework.system.MessageType.JSON,
};
context.start(options);
setStatus("Ready — waiting for punktfunk");
