const DEFAULT_PROTECTED_DOMAINS = [
  // Payments
  "paypal.com", "venmo.com", "cash.app", "wise.com", "stripe.com", "zellepay.com",
  // Banking
  "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com", "capitalone.com", "usbank.com", "pnc.com",
  // Email / cloud / productivity
  "google.com", "accounts.google.com", "microsoft.com", "outlook.com", "live.com",
  "apple.com", "icloud.com", "yahoo.com", "protonmail.com", "dropbox.com",
  // Crypto exchanges - a heavily phished category
  "coinbase.com", "binance.com", "kraken.com", "blockchain.com",
  // Shipping/delivery - a common smishing vector that leads to browser phishing pages
  "usps.com", "fedex.com", "ups.com", "dhl.com",
  // Social / commerce
  "amazon.com", "netflix.com", "facebook.com", "instagram.com", "linkedin.com"
];

document.addEventListener("DOMContentLoaded", async () => {
  const sbKeyInput = document.getElementById("sbKeyInput");
  const uhKeyInput = document.getElementById("uhKeyInput");

  const stored = await chrome.storage.local.get(["safeBrowsingApiKey", "urlhausAuthKey", "protectedDomains"]);

  if (stored.safeBrowsingApiKey) {
    sbKeyInput.placeholder = `Currently set (ends in ...${stored.safeBrowsingApiKey.slice(-4)})`;
  }
  if (stored.urlhausAuthKey) {
    uhKeyInput.placeholder = `Currently set (ends in ...${stored.urlhausAuthKey.slice(-4)})`;
  }

  renderDomains(stored.protectedDomains && stored.protectedDomains.length ? stored.protectedDomains : DEFAULT_PROTECTED_DOMAINS);

  document.getElementById("sbKeySave").addEventListener("click", async () => {
    const value = sbKeyInput.value.trim();
    if (!value) return;
    await chrome.storage.local.set({ safeBrowsingApiKey: value });
    sbKeyInput.value = "";
    sbKeyInput.placeholder = `Currently set (ends in ...${value.slice(-4)})`;
    showStatus("sbKeyStatus", "Saved.");
  });

  document.getElementById("uhKeySave").addEventListener("click", async () => {
    const value = uhKeyInput.value.trim();
    if (!value) return;
    await chrome.storage.local.set({ urlhausAuthKey: value });
    uhKeyInput.value = "";
    uhKeyInput.placeholder = `Currently set (ends in ...${value.slice(-4)})`;
    showStatus("uhKeyStatus", "Saved.");
  });

  document.getElementById("domainAdd").addEventListener("click", async () => {
    const input = document.getElementById("domainInput");
    const value = input.value.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
    if (!value) return;

    const current = await getCurrentDomains();
    if (!current.includes(value)) current.push(value);
    await chrome.storage.local.set({ protectedDomains: current });
    input.value = "";
    renderDomains(current);
  });

  document.getElementById("domainInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") document.getElementById("domainAdd").click();
  });
});

async function getCurrentDomains() {
  const stored = await chrome.storage.local.get(["protectedDomains"]);
  return stored.protectedDomains && stored.protectedDomains.length
    ? stored.protectedDomains.slice()
    : DEFAULT_PROTECTED_DOMAINS.slice();
}

function showStatus(id, text) {
  const el = document.getElementById(id);
  el.textContent = text;
  setTimeout(() => { el.textContent = ""; }, 2500);
}

function renderDomains(list) {
  const ul = document.getElementById("domainList");
  ul.innerHTML = "";
  list.forEach(domain => {
    const li = document.createElement("li");

    const span = document.createElement("span");
    span.textContent = domain;

    const btn = document.createElement("button");
    btn.textContent = "Remove";
    btn.className = "remove-btn";
    btn.addEventListener("click", async () => {
      const current = await getCurrentDomains();
      const updated = current.filter(d => d !== domain);
      await chrome.storage.local.set({ protectedDomains: updated });
      renderDomains(updated);
    });

    li.appendChild(span);
    li.appendChild(btn);
    ul.appendChild(li);
  });
}
