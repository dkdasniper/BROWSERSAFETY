document.addEventListener("DOMContentLoaded", () => {
  loadActivity();
  document.getElementById("clearBtn").addEventListener("click", async () => {
    await chrome.runtime.sendMessage({ action: "CLEAR_ACTIVITY_LOG" });
    loadActivity();
  });
});

function relativeTime(timestamp) {
  const diffMs = Date.now() - timestamp;
  const minute = 60000, hour = 3600000, day = 86400000;
  if (diffMs < minute) return "just now";
  if (diffMs < hour) return `${Math.floor(diffMs / minute)}m ago`;
  if (diffMs < day) return `${Math.floor(diffMs / hour)}h ago`;
  if (diffMs < day * 30) return `${Math.floor(diffMs / day)}d ago`;
  return new Date(timestamp).toLocaleDateString();
}

function loadActivity() {
  chrome.runtime.sendMessage({ action: "GET_ACTIVITY_LOG" }, (res) => {
    if (!res) return;

    document.getElementById("totalBlocked").textContent = res.stats.totalBlocked || 0;
    document.getElementById("totalAccess").textContent = res.stats.totalAccessEvents || 0;

    const list = document.getElementById("eventList");
    list.innerHTML = "";

    if (!res.log || res.log.length === 0) {
      const empty = document.createElement("li");
      empty.className = "empty-state";
      empty.textContent = "No activity recorded yet. Blocked sites and camera/mic/location detections will show up here.";
      list.appendChild(empty);
      return;
    }

    res.log.forEach(entry => {
      const li = document.createElement("li");
      li.className = "event-item " + (entry.type === "blocked" ? "blocked" : "access");

      const icon = document.createElement("div");
      icon.className = "event-icon";
      icon.innerHTML = window.icon(entry.type === "blocked" ? "ban" : entry.type === "recorded" ? "video" : "eye");

      const body = document.createElement("div");
      body.className = "event-body";

      const origin = document.createElement("div");
      origin.className = "event-origin";
      origin.textContent = entry.origin || "Unknown site";

      const detail = document.createElement("div");
      detail.className = "event-detail";
      detail.textContent = entry.type === "blocked" ? `Blocked: ${entry.detail}` : entry.type === "recorded" ? entry.detail : `Requested: ${entry.detail}`;

      body.appendChild(origin);
      body.appendChild(detail);

      const time = document.createElement("div");
      time.className = "event-time";
      time.textContent = relativeTime(entry.timestamp);

      li.appendChild(icon);
      li.appendChild(body);
      li.appendChild(time);
      list.appendChild(li);
    });
  });
}
