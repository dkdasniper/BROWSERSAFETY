try {
  const script = document.createElement('script');
  script.src = chrome.runtime.getURL('inspector-inject.js');
  (document.head || document.documentElement).appendChild(script);
  script.onload = () => script.remove();
} catch (e) {
  console.error('[Privacy Guard] Failed to inject inspector script:', e);
}

window.addEventListener("message", (event) => {
  if (event.source === window && event.data?.type === "PRIVACY_GUARD_STACK_REPORT") {
    chrome.runtime.sendMessage({
      action: "STACK_REPORT",
      details: event.data.details,
      url: window.location.href
    }).catch(() => {});
  }
});

// Brand-impersonation check: does this page ask for a password while prominently
// mentioning a brand from your protected-sites list, on a domain that isn't theirs?
// Every other phishing check in this extension looks at the URL/domain string - this is
// the one check that looks at what the PAGE ITSELF is doing, which is what catches a
// phishing page hosted on a brand-new, perfectly clean domain that simply copies a real
// login page's content. Runs independently of the tech-stack report above (it needs its
// own async read from storage) and reports via its own message so it can only ever add
// a warning, never overwrite anything the tech-stack report already found.
(async function checkBrandImpersonation() {
  try {
    if (!document.querySelector('input[type="password"]')) return; // only pages asking for a password

    const stored = await chrome.storage.local.get(["protectedDomains"]);
    const domains = Array.isArray(stored.protectedDomains) ? stored.protectedDomains : [];
    if (domains.length === 0) return;

    const currentHost = location.hostname.toLowerCase();
    const titleText = (document.title || "").toLowerCase();
    // A bounded sample of visible text - enough to catch a prominent brand mention
    // without scanning the whole page. innerText (not textContent) deliberately, since
    // this should reflect what a person would actually see, not hidden markup.
    const bodySample = (document.body?.innerText || "").slice(0, 2000).toLowerCase();

    for (const domain of domains) {
      const d = domain.toLowerCase().trim();
      if (!d) continue;
      const brand = d.split(".")[0];
      if (brand.length < 4) continue; // avoid short/generic names causing noise
      if (currentHost === d || currentHost.endsWith("." + d)) continue; // this IS the real site

      if (titleText.includes(brand) || bodySample.includes(brand)) {
        chrome.runtime.sendMessage({
          action: "BRAND_CHECK",
          url: window.location.href,
          warning: `This page asks for a password and prominently mentions "${brand}", but you're not on ${d} - a common sign of a fake login page.`
        }).catch(() => {});
        return;
      }
    }
  } catch {
    // storage/DOM access issue - fail silently, this is a bonus signal, not core functionality
  }
})();

// Link scan on request from the popup. Runs entirely in-page: reads <a href> values only,
// makes no network requests and sends nothing anywhere except back to the popup that asked.
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.action !== "CX_SCAN_LINKS") return;
  (async () => {
    let domains = self.CX.DEFAULT_PROTECTED;
    try {
      const s = await chrome.storage.local.get(["protectedDomains"]);
      if (Array.isArray(s.protectedDomains) && s.protectedDomains.length) domains = s.protectedDomains;
    } catch { /* use defaults */ }
    try { sendResponse(self.CX.scanLinks(document, location, domains)); } catch { sendResponse(null); }
  })();
  return true;
});
