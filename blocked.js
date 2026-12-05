document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const target = params.get("target");
  const reason = params.get("reason");

  const targetEl = document.getElementById("targetUrl");
  if (target) {
    targetEl.textContent = target;
    targetEl.style.display = "block";
  }

  const reasonEl = document.getElementById("blockReason");
  if (reason) {
    reasonEl.textContent = reason;
    reasonEl.style.display = "block";
  }

  document.getElementById("goBackBtn").addEventListener("click", () => {
    if (history.length > 1) {
      history.back();
    } else {
      // No history to go back to (e.g. the tab opened directly on the malicious URL) -
      // fall back to a safe default instead of leaving the user stuck on this page.
      window.location.href = "https://www.google.com";
    }
  });

  const continueBtn = document.getElementById("continueAnywayBtn");
  if (target) {
    continueBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ action: "USER_OVERRIDE_CONTINUE", url: target }).catch(() => {});
    });
  } else {
    continueBtn.style.display = "none"; // nothing to navigate to without a target URL
  }
});
