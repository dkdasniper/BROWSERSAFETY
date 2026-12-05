// Local, offline heuristics shared by the popup and the page scanner. No network requests.
(function (root) {
  const SHORTENERS = ["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rebrand.ly","cutt.ly","shorturl.at","tiny.cc","rb.gy","t.ly","lnkd.in","s.id"];
  const ABUSED_TLDS = ["top","xyz","zip","click","gq","tk","cf","ml","ga","work","country","kim","loan","men","download","review","stream","science","party","trade","win","bid","icu","cyou","rest","monster","support","mov"];
  const DEFAULT_PROTECTED = ["paypal.com","venmo.com","cash.app","wise.com","stripe.com","chase.com","bankofamerica.com","wellsfargo.com","citibank.com","capitalone.com","usbank.com","pnc.com","google.com","microsoft.com","outlook.com","live.com","apple.com","icloud.com","yahoo.com","protonmail.com","dropbox.com","coinbase.com","binance.com","kraken.com","blockchain.com","usps.com","fedex.com","ups.com","dhl.com","amazon.com","netflix.com","facebook.com","instagram.com","linkedin.com"];
  const SECOND_LEVEL = ["co","com","org","net","gov","ac","edu"];

  function isIp(host) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":"); }
  function regDomain(host) {
    host = (host || "").toLowerCase().replace(/^www\./, "");
    if (isIp(host)) return host;
    const p = host.split(".");
    if (p.length >= 3 && p[p.length - 1].length === 2 && SECOND_LEVEL.includes(p[p.length - 2])) return p.slice(-3).join(".");
    return p.slice(-2).join(".");
  }
  function distance(a, b) {
    const m = a.length, n = b.length; if (!m) return n; if (!n) return m;
    let prev = Array.from({ length: n + 1 }, (_, i) => i);
    for (let i = 1; i <= m; i++) {
      const cur = [i];
      for (let j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = cur;
    }
    return prev[n];
  }
  const normalize = (s) => s.replace(/0/g, "o").replace(/1/g, "l").replace(/rn/g, "m").replace(/vv/g, "w");

  // Returns {domain, why} if `host` imitates one of the protected domains, else null.
  function lookalike(host, protectedDomains) {
    const reg = regDomain(host), label = reg.split(".")[0], tld = reg.split(".").slice(1).join(".");
    if (isIp(reg)) return null;
    for (const d of protectedDomains || []) {
      const pd = regDomain(String(d).toLowerCase().trim()); if (!pd) continue;
      if (reg === pd) return null;                                   // this IS the real site
      const brand = pd.split(".")[0], ptld = pd.split(".").slice(1).join(".");
      if (brand.length < 4) continue;
      if (label === brand && tld !== ptld) return { domain: pd, why: "Same name, different ending" };
      if (label !== brand && normalize(label) === normalize(brand)) return { domain: pd, why: "Look-alike characters" };
      if (label !== brand && label.length >= 5 && distance(label, brand) <= (brand.length >= 8 ? 2 : 1)) return { domain: pd, why: "A few characters off" };
      if (brand.length >= 5 && label.includes(brand) && label !== brand) return { domain: pd, why: `Contains “${brand}”` };
    }
    return null;
  }
  function analyzeHost(host, protectedDomains) {
    host = (host || "").toLowerCase();
    const tld = host.split(".").pop();
    return { rawIp: isIp(host), punycode: host.includes("xn--"), unusualTld: ABUSED_TLDS.includes(tld), lookalike: lookalike(host, protectedDomains) };
  }

  function scanLinks(doc, loc, protectedDomains) {
    const seen = new Set(), suspicious = []; let total = 0;
    const anchors = doc.querySelectorAll("a[href]");
    for (let i = 0; i < Math.min(anchors.length, 600); i++) {
      const a = anchors[i]; let u;
      try { u = new URL(a.href, loc.href); } catch { continue; }
      if (u.protocol !== "http:" && u.protocol !== "https:") continue;
      total++;
      if (seen.has(u.href)) continue; seen.add(u.href);
      const host = u.hostname.toLowerCase(), reasons = [];
      const text = (a.textContent || "").trim().replace(/\s+/g, " ").slice(0, 80);
      if (SHORTENERS.includes(regDomain(host))) { reasons.push("URL shortener", "Destination hidden"); }
      if (host !== loc.hostname.toLowerCase()) {
        const h = analyzeHost(host, protectedDomains);
        if (h.rawIp) reasons.push("Raw IP address");
        if (h.punycode) reasons.push("Punycode domain");
        if (h.lookalike) reasons.push("Lookalike domain");
      }
      const m = text.match(/^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[\/?#]|$)/i);
      if (m && regDomain(m[1]) !== regDomain(host)) reasons.push("Mismatched link");
      if (reasons.length) suspicious.push({ href: u.href.slice(0, 160), host, text, reasons });
    }
    return { total, suspicious: suspicious.slice(0, 20), suspiciousCount: suspicious.length };
  }

  root.CX = { SHORTENERS, ABUSED_TLDS, DEFAULT_PROTECTED, regDomain, isIp, lookalike, analyzeHost, scanLinks };
})(typeof window !== "undefined" ? window : self);
