(function () {
  if (window.__privacy_guard_injected__) return;
  window.__privacy_guard_injected__ = true;

  // Runs in the page's MAIN world at document_start (manifest "world": "MAIN"), so it wraps the
  // camera/mic/screen/location APIs before any page script can capture the originals.
  function report(details) {
    window.postMessage({ type: "PRIVACY_GUARD_MEDIA_ACCESS", details: { timestamp: Date.now(), ...details } }, "*");
  }

  // ---- Recording state. DEFAULT = ON: if the content script hasn't answered yet (or storage is
  // unreadable) we record anyway, so no access is missed. Only an explicit OFF stops it.
  let recordingEnabled = true, recordingStateKnown = false, stateWaiters = [];
  function setRecordingEnabled(enabled) {
    const was = recordingEnabled;
    recordingEnabled = !!enabled; recordingStateKnown = true;
    const w = stateWaiters; stateWaiters = []; w.forEach(fn => fn(recordingEnabled));
    if (was && !recordingEnabled) activeRecorders.forEach(e => e.finalize());
  }
  function waitForRecordingState(ms) {
    if (recordingStateKnown) return Promise.resolve(recordingEnabled);
    return new Promise((resolve) => {
      const t = setTimeout(() => resolve(recordingEnabled), ms); // fail-safe: default ON
      stateWaiters.push((en) => { clearTimeout(t); resolve(en); });
    });
  }
  window.postMessage({ type: "PRIVACY_GUARD_QUERY_RECORDING" }, "*");
  window.addEventListener("message", (e) => {
    if (e.source !== window) return;
    if (e.data && e.data.type === "PRIVACY_GUARD_RECORDING_STATE") setRecordingEnabled(e.data.enabled);
  });

  // ---- Recording engine. The stream is cloned and recorded in SEGMENTS: each segment is a complete,
  // independently playable file (a plain timesliced recording is not - only its first chunk has a
  // header). Segments overlap slightly when rotating so nothing is lost between files.
  // The page always receives its ORIGINAL stream; a failure here can never break the page.
  const activeRecorders = new Set();
  const SEGMENT_MS = 30000;

  function pickMimeType(stream) {
    if (typeof MediaRecorder === "undefined") return "";
    const v = stream.getVideoTracks().length > 0, a = stream.getAudioTracks().length > 0, c = [];
    if (v && a) c.push("video/webm;codecs=vp8,opus", "video/webm;codecs=vp9,opus", "video/webm", "video/mp4");
    else if (v) c.push("video/webm;codecs=vp8", "video/webm;codecs=vp9", "video/webm", "video/mp4");
    else if (a) c.push("audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/mp4");
    for (const t of c) { try { if (MediaRecorder.isTypeSupported(t)) return t; } catch { /* ignore */ } }
    return "";
  }

  function startRecording(stream, kind) {
    if (!stream || typeof MediaRecorder === "undefined") return;
    const tracks = stream.getTracks();
    if (tracks.length === 0 || tracks.every(t => t.readyState === "ended")) return;
    let clone;
    try { clone = stream.clone(); } catch { return; }
    const mimeType = pickMimeType(clone);
    const sessionId = Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
    let partIndex = 0, stopped = false, current = null, timer = null, pending = 0, entryRef = null;

    function releaseIfDone() {
      if (stopped && pending === 0) {
        clone.getTracks().forEach(t => { try { t.stop(); } catch { /* ignore */ } });
        if (entryRef) activeRecorders.delete(entryRef);
      }
    }
    async function emit(blob, mime) {
      pending++;
      try {
        const buffer = await blob.arrayBuffer();
        window.postMessage({ type: "PRIVACY_GUARD_RECORDING_CHUNK", sessionId, partIndex: partIndex++, mimeType: mime || mimeType || "video/webm", origin: location.origin, kind, byteLength: buffer.byteLength, buffer }, "*", [buffer]);
      } catch { /* one lost segment shouldn't take down the session */ }
      pending--; releaseIfDone();
    }
    function startSegment() {
      if (stopped) return null;
      let rec;
      try { rec = new MediaRecorder(clone, mimeType ? { mimeType } : undefined); } catch { finalize(); return null; }
      const chunks = [];
      rec.ondataavailable = (e) => { if (e.data && e.data.size > 0) chunks.push(e.data); };
      rec.onerror = (e) => { try { window.postMessage({ type: "PRIVACY_GUARD_RECORDING_ERROR", origin: location.origin, sessionId, message: (e.error && e.error.message) || "unknown" }, "*"); } catch { /* ignore */ } };
      rec.onstop = () => {
        const blob = new Blob(chunks, { type: rec.mimeType || mimeType || "video/webm" });
        if (blob.size > 0) emit(blob, rec.mimeType); else releaseIfDone();
      };
      try { rec.start(1000); } catch { finalize(); return null; }
      current = rec; return rec;
    }
    function rotate() {
      if (stopped) return;
      const old = current;
      startSegment();                                   // start the next segment first -> no gap
      try { if (old && old.state !== "inactive") old.stop(); } catch { /* ignore */ }
      timer = setTimeout(rotate, SEGMENT_MS);
    }
    function finalize() {
      if (stopped) return;
      stopped = true; clearTimeout(timer);
      try { if (current && current.state !== "inactive") current.stop(); } catch { /* ignore */ }
      setTimeout(releaseIfDone, 0);
      setTimeout(() => { pending = 0; releaseIfDone(); }, 5000); // failsafe: always release the hardware
    }

    const entry = { clone, kind, finalize }; entryRef = entry; activeRecorders.add(entry);

    // Finalize when ALL tracks of the original stream have ended (Stop sharing, permission revoked, tab closed...).
    const src = stream.getTracks();
    let live = src.filter(t => t.readyState === "live").length;
    if (live === 0) { finalize(); return; }
    src.forEach(t => { if (t.readyState === "live") t.addEventListener("ended", () => { live = src.filter(x => x.readyState === "live").length; if (live === 0) finalize(); }, { once: true }); });
    window.addEventListener("pagehide", finalize, { once: true });

    if (startSegment()) timer = setTimeout(rotate, SEGMENT_MS);
  }

  // ---- Wrapped APIs: always return the ORIGINAL stream.
  function afterStream(result, kind) {
    if (result && typeof result.then === "function") {
      result.then(stream => {
        waitForRecordingState(3000).then(en => { if (en && stream) { try { startRecording(stream, kind); } catch { /* ignore */ } } });
      }).catch(() => {});
    }
    return result;
  }
  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
    const orig = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
    navigator.mediaDevices.getUserMedia = function (c, ...rest) {
      report({ video: !!(c && c.video), audio: !!(c && c.audio) });
      return afterStream(orig(c, ...rest), "camera");
    };
  }
  ["getUserMedia", "webkitGetUserMedia", "mozGetUserMedia"].forEach((name) => {
    if (typeof navigator[name] === "function") {
      const orig = navigator[name].bind(navigator);
      navigator[name] = function (c, ...rest) {
        report({ video: !!(c && c.video), audio: !!(c && c.audio) });
        return afterStream(orig(c, ...rest), "camera");
      };
    }
  });
  if (navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia) {
    const orig = navigator.mediaDevices.getDisplayMedia.bind(navigator.mediaDevices);
    navigator.mediaDevices.getDisplayMedia = function (c) { report({ screen: true }); return afterStream(orig(c), "screen"); };
  }
  if (navigator.geolocation) {
    ["getCurrentPosition", "watchPosition"].forEach((fn) => {
      if (typeof navigator.geolocation[fn] === "function") {
        const o = navigator.geolocation[fn].bind(navigator.geolocation);
        navigator.geolocation[fn] = function (...args) { report({ location: true }); return o(...args); };
      }
    });
  }
})();
