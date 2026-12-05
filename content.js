// ============================================================================
// Detection relay (unchanged behavior)
// ============================================================================
window.addEventListener("message", (event) => {
  if (event.source === window && event.data?.type === "PRIVACY_GUARD_MEDIA_ACCESS") {
    chrome.runtime.sendMessage({
      action: "MEDIA_ACCESS_DETECTED",
      details: event.data.details,
      url: window.location.href,
      origin: window.location.origin
    }).catch(() => {});

    const d = event.data.details || {};
    const types = [];
    if (d.video) types.push("Camera");
    if (d.audio) types.push("Microphone");
    if (d.screen) types.push("Screen sharing");
    if (d.location) types.push("Location");
    if (types.length > 0 && window.top === window) showAccessWarningBanner(window.location.origin, types);
  }
});

// ============================================================================
// Recording: toggle query responder + initial state push
// ============================================================================
window.addEventListener("message", async (event) => {
  if (event.source !== window) return;
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "PRIVACY_GUARD_QUERY_RECORDING") {
    try {
      const stored = await chrome.storage.local.get("recordMediaAccess");
      window.postMessage({
        type: "PRIVACY_GUARD_RECORDING_STATE",
        enabled: stored.recordMediaAccess !== false
      }, "*");
    } catch { /* ignore */ }
    return;
  }

  if (msg.type === "PRIVACY_GUARD_RECORDING_CHUNK") {
    handleRecordingChunk(msg);
    return;
  }

  if (msg.type === "PRIVACY_GUARD_RECORDING_ERROR") {
    logRecordedActivity({
      type: "recorded",
      origin: msg.origin || location.origin,
      detail: `Recording error: ${msg.message || "unknown"}`
    });
    return;
  }

  if (msg.type === "PRIVACY_GUARD_RECORDING_WARNING") {
    logRecordedActivity({
      type: "recorded",
      origin: msg.origin || location.origin,
      detail: msg.message || "Recording warning"
    });
    return;
  }
});

// Push the current state to the page as soon as possible (before any user
// interaction), then re-push on every change.
chrome.storage.local.get("recordMediaAccess").then((stored) => {
  window.postMessage({
    type: "PRIVACY_GUARD_RECORDING_STATE",
    enabled: stored.recordMediaAccess !== false
  }, "*");
}).catch(() => {});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.recordMediaAccess) {
    window.postMessage({
      type: "PRIVACY_GUARD_RECORDING_STATE",
      enabled: changes.recordMediaAccess.newValue !== false
    }, "*");
  }
});

// ============================================================================
// Recording: chunk → download (content-script blob URL + <a download>)
// ============================================================================
function handleRecordingChunk(msg) {
  let url = null, filename = "privacy-guard-capture/recording.webm";
  try {
    const blob = new Blob([msg.buffer], { type: msg.mimeType || "video/webm" });
    url = URL.createObjectURL(blob);
    filename = buildRecordingFilename(msg.origin, msg.partIndex, msg.mimeType, msg.sessionId);
    const done = (ok) => logRecordedActivity({ type: "recorded", origin: msg.origin || location.origin,
      detail: ok ? `${formatBytes(msg.byteLength)} recording saved to Downloads/privacy-guard-capture` : "Recording could not be saved" });
    // Preferred: chrome.downloads via the background worker (no "multiple downloads" prompt, real subfolder).
    chrome.runtime.sendMessage({ action: "CX_SAVE_RECORDING", url, filename }, (res) => {
      if (chrome.runtime.lastError || !res || !res.ok) { try { anchorDownload(url, filename); done(true); } catch { done(false); } }
      else done(true);
    });
    setTimeout(() => { try { URL.revokeObjectURL(url); } catch { /* ignore */ } }, 5 * 60000);
  } catch (err) {
    logRecordedActivity({ type: "recorded", origin: msg.origin || location.origin, detail: `Failed to save recording: ${err && err.message ? err.message : "unknown"}` });
  }
}

// Fallback if the background worker can't take the download.
function anchorDownload(url, filename) {
  const a = document.createElement("a");
  a.href = url; a.download = filename.replace(/\//g, "_"); a.rel = "noopener"; a.style.display = "none";
  (document.body || document.documentElement).appendChild(a); a.click(); a.remove();
}

function buildRecordingFilename(origin, partIndex, mimeType, sessionId) {
  const ext = (mimeType || "").includes("mp4") ? "mp4" : "webm";
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  const stamp = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}_${pad(d.getHours())}-${pad(d.getMinutes())}-${pad(d.getSeconds())}`;
  let host = "unknown";
  try {
    host = new URL(origin).hostname.replace(/[^a-z0-9.-]/gi, "_");
  } catch {
    host = String(origin || "unknown").replace(/[^a-z0-9.-]/gi, "_");
  }
  const part = String((partIndex | 0) + 1).padStart(3, "0");
  const kind = (mimeType || "").startsWith("audio") ? "audio" : "video";
  return `privacy-guard-capture/${stamp}_${host}_${kind}_${part}.${ext}`;
}

function formatBytes(n) {
  if (typeof n !== "number" || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(2)} MB`;
}

// The spec forbids modifying background.js, so the content script writes
// "recorded" entries into the same activityLog key background.js uses.
async function logRecordedActivity(entry) {
  try {
    const stored = await chrome.storage.local.get(["activityLog"]);
    const log = Array.isArray(stored.activityLog) ? stored.activityLog : [];
    log.unshift({ timestamp: Date.now(), ...entry });
    await chrome.storage.local.set({ activityLog: log.slice(0, 200) });
  } catch { /* ignore */ }
}

// ============================================================================
// Banner (unchanged behavior)
// ============================================================================
let currentBannerHost = null;

function showAccessWarningBanner(origin, types) {
  try {
    if (currentBannerHost && currentBannerHost.isConnected) {
      currentBannerHost.remove();
    }

    const host = document.createElement("div");
    host.style.cssText = "all: initial; position: fixed; top: 0; left: 0; right: 0; z-index: 2147483647;";
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      .banner { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #7f1d1d; color: #fff; padding: 12px 16px; display: flex; align-items: center; gap: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.4); font-size: 14px; line-height: 1.4; }
      .icon { font-size: 20px; flex-shrink: 0; }
      .text { flex: 1; }
      .text b { font-weight: 700; }
      .dismiss { background: rgba(255,255,255,0.15); border: none; color: #fff; padding: 6px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600; flex-shrink: 0; }
      .dismiss:hover { background: rgba(255,255,255,0.25); }
    `;

    const banner = document.createElement("div");
    banner.className = "banner";

    const icon = document.createElement("span");
    icon.className = "icon";
    icon.textContent = "🛡️";

    const text = document.createElement("span");
    text.className = "text";
    const originEl = document.createElement("b");
    originEl.textContent = origin;
    text.appendChild(originEl);
    text.appendChild(document.createTextNode(` is requesting access to: ${types.join(", ")}`));

    const dismissBtn = document.createElement("button");
    dismissBtn.className = "dismiss";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", () => host.remove());

    banner.appendChild(icon);
    banner.appendChild(text);
    banner.appendChild(dismissBtn);
    shadow.appendChild(style);
    shadow.appendChild(banner);

    setTimeout(() => { if (host.isConnected) host.remove(); }, 12000);

    currentBannerHost = host;
    (document.body || document.documentElement).appendChild(host);
  } catch (e) {
    console.error("[Privacy Guard] Failed to show access warning banner:", e);
  }
}