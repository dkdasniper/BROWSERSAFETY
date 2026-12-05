const CONFIG = {
  // No real key ships in source anymore - set your own via the extension's Settings page
  // (right-click the extension icon > Options, or the gear link in the popup). This field
  // only exists as a fallback for anyone who pasted a key directly into this file earlier.
  SAFE_BROWSING_API_KEY: 
  LOCAL_BLOCKLIST: ["malicious-example.com", "phishing-site.test", "bad-example.org"]
};

// --- User-configurable settings, loaded from chrome.storage.local -------------------
// Kept in module-level variables so every check function can read them synchronously
// without an extra async round-trip per URL. Refreshed whenever the Settings page saves.
let safeBrowsingApiKey = null;
let urlhausAuthKey = null;
let protectedDomains = [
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
// Sites you've explicitly blocked yourself via the popup's "Block this site" button -
// separate from CONFIG.LOCAL_BLOCKLIST (which ships with the extension) so your own
// additions survive independently of it.
let customBlocklist = [];

async function loadUserConfig() {
  try {
    const stored = await chrome.storage.local.get(["safeBrowsingApiKey", "urlhausAuthKey", "protectedDomains", "customBlocklist"]);
    safeBrowsingApiKey = stored.safeBrowsingApiKey || null;
    urlhausAuthKey = stored.urlhausAuthKey || null;
    if (Array.isArray(stored.protectedDomains) && stored.protectedDomains.length > 0) {
      protectedDomains = stored.protectedDomains;
    }
    customBlocklist = Array.isArray(stored.customBlocklist) ? stored.customBlocklist : [];
  } catch (err) {
    console.error("[Privacy Guard] Failed to load user config:", err);
  }
}
loadUserConfig();
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && (changes.safeBrowsingApiKey || changes.urlhausAuthKey || changes.protectedDomains || changes.customBlocklist)) {
    loadUserConfig();
  }
});

const getApiEndpoint = (key) =>
  `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${key}`;

const urlSafetyCache = new Map();

// --- Instant, network-level blocking for the local blocklist ---
// declarativeNetRequest redirects these before the browser sends a single byte of the
// request, instead of waiting on tabs.onUpdated + an async fetch() while the page has
// already started loading.
async function installLocalBlocklistRules() {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();

    const rules = CONFIG.LOCAL_BLOCKLIST.map((domain, i) => ({
      id: i + 1,
      priority: 1,
      action: {
        type: "redirect",
        redirect: {
          extensionPath: `/blocked.html?target=${encodeURIComponent("https://" + domain)}&reason=${encodeURIComponent("This domain is on your local blocklist.")}`
        }
      },
      condition: {
        urlFilter: `||${domain}^`,
        resourceTypes: ["main_frame"]
      }
    }));

    // Fingerprint only the fields that matter for correctness (not a raw object diff,
    // which could false-mismatch on Chrome-added defaults or ordering) - if the rule set
    // is already right, skip the write. This runs on every service worker wake-up, which
    // MV3 does often, so skipping unnecessary churn here isn't cosmetic.
    const fingerprint = (rs) => rs
      .map(r => `${r.id}:${r.condition.urlFilter}:${r.action?.redirect?.extensionPath || ""}`)
      .sort()
      .join("|");

    if (fingerprint(existing) === fingerprint(rules)) {
      return;
    }

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: existing.map(r => r.id),
      addRules: rules
    });
    console.log(`[Privacy Guard] Installed ${rules.length} local blocklist DNR rule(s).`);
  } catch (err) {
    console.error("[Privacy Guard] Failed to install DNR rules:", err);
  }
}

chrome.runtime.onInstalled.addListener(installLocalBlocklistRules);
installLocalBlocklistRules(); // also self-heal every time the service worker wakes up

// --- Site Inspector: passive, read-only visibility into the current tab ---
// Everything below only OBSERVES traffic/DOM state the browser already has for tabs you
// have open - it never originates new requests to guess at hidden paths, and it never
// scans ports.
// Plain-language explanations for each header - the raw kebab-case names
// (content-security-policy, x-frame-options, etc.) mean nothing to most people, and a
// bare "F" grade with no context isn't much better.
const SECURITY_HEADER_INFO = {
  "content-security-policy": {
    label: "Content Security Policy",
    explain: "Limits which scripts and resources are allowed to run on the page, making it harder for injected malicious code to execute."
  },
  "strict-transport-security": {
    label: "Force HTTPS (HSTS)",
    explain: "Tells your browser to always use the encrypted connection for this site, even if a link points to the unencrypted version."
  },
  "x-content-type-options": {
    label: "Block file-type guessing",
    explain: "Stops the browser from guessing a file's type, which attackers can otherwise exploit to sneak in disguised scripts."
  },
  "x-frame-options": {
    label: "Clickjacking protection",
    explain: "Stops other sites from invisibly embedding this page to trick you into clicking something you didn't mean to."
  },
  "referrer-policy": {
    label: "Referrer control",
    explain: "Controls how much of the page you came from gets shared with the next site you click through to."
  },
  "permissions-policy": {
    label: "Feature permission limits",
    explain: "Limits which browser features (camera, microphone, location...) this page is allowed to request at all."
  }
};
const SECURITY_HEADERS_CHECKED = Object.keys(SECURITY_HEADER_INFO);

const TECH_HEADERS = ["server", "x-powered-by", "x-generator"];

// Identifies the WAF/CDN/edge provider a site sits behind, when detectable from response
// headers. Purely informational - deliberately NOT factored into the security score below,
// since being behind a major provider like Cloudflare is just as common among phishing
// sites hiding their origin server as it is among legitimate ones. It's a "who's in front
// of this site" fact, not a trust signal.
function detectSecurityProvider(headers) {
  const server = (headers["server"] || "").toLowerCase();
  if (headers["cf-ray"] !== undefined) return "Cloudflare";
  if (headers["x-sucuri-id"] !== undefined || headers["x-sucuri-cache"] !== undefined) return "Sucuri";
  if (headers["x-iinfo"] !== undefined) return "Imperva / Incapsula";
  if (headers["x-akamai-transformed"] !== undefined || server.includes("akamaighost")) return "Akamai";
  if (headers["x-amz-cf-id"] !== undefined) return "Amazon CloudFront";
  if (headers["x-fastly-request-id"] !== undefined) return "Fastly";
  if (headers["x-vercel-id"] !== undefined) return "Vercel Edge Network";
  if (headers["x-nf-request-id"] !== undefined) return "Netlify Edge";
  return null;
}

// Which backend language a detected framework runs on, for grouping in the popup.
const FRAMEWORK_LANGUAGE_MAP = {
  "Laravel": "PHP",
  "Django": "Python",
  "Ruby on Rails": "Ruby",
  "ASP.NET MVC": ".NET / C#",
  "ASP.NET Core": ".NET / C#",
  "Express": "Node.js"
};

// Word-boundary-safe substring check on a header value - plain .includes() would let
// "unicorn" (the Ruby server) match inside "gunicorn" (Python's Gunicorn server), which
// is exactly the kind of false positive this exists to prevent.
function serverHas(value, term) {
  const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`\\b${escaped}\\b`, "i").test(value || "");
}

// Backend language/framework signals inferred from response headers and cookie names,
// both already captured for other features - this adds no new requests or permissions.
// Cookie names in particular are some of the most reliable fingerprints available:
// JSESSIONID has meant "Java" for over 20 years, PHPSESSID is PHP's own default name, etc.
function detectBackendStack(headers, cookies) {
  const cookieNames = new Set(cookies.map(c => c.name));
  const server = headers["server"] || "";
  const poweredBy = (headers["x-powered-by"] || "").toLowerCase();
  const has = (h) => headers[h] !== undefined;

  const languages = new Set();
  const frameworks = new Set();

  if (poweredBy.includes("php") || cookieNames.has("PHPSESSID")) languages.add("PHP");
  if (server.toLowerCase().includes("gunicorn") || serverHas(server, "werkzeug") || serverHas(server, "uwsgi") ||
      (cookieNames.has("csrftoken") && cookieNames.has("sessionid"))) languages.add("Python");
  if (has("x-runtime") || serverHas(server, "passenger") || serverHas(server, "puma") || serverHas(server, "unicorn") ||
      [...cookieNames].some(n => n.endsWith("_session"))) languages.add("Ruby");
  if (cookieNames.has("JSESSIONID") || serverHas(server, "tomcat") || serverHas(server, "jetty") ||
      serverHas(server, "jboss") || serverHas(server, "wildfly")) languages.add("Java");
  if (poweredBy.includes("asp.net") || has("x-aspnet-version") || has("x-aspnetmvc-version") ||
      cookieNames.has("ASP.NET_SessionId") || [...cookieNames].some(n => n.startsWith(".AspNetCore"))) languages.add(".NET / C#");
  if (poweredBy.includes("express") || cookieNames.has("connect.sid")) languages.add("Node.js");

  if (cookieNames.has("laravel_session")) { frameworks.add("Laravel"); languages.add("PHP"); }
  if (cookieNames.has("csrftoken") && cookieNames.has("sessionid")) { frameworks.add("Django"); languages.add("Python"); }
  if (has("x-runtime")) { frameworks.add("Ruby on Rails"); languages.add("Ruby"); }
  if (has("x-aspnetmvc-version")) { frameworks.add("ASP.NET MVC"); languages.add(".NET / C#"); }
  if ([...cookieNames].some(n => n.startsWith(".AspNetCore"))) { frameworks.add("ASP.NET Core"); languages.add(".NET / C#"); }
  if (poweredBy.includes("express")) { frameworks.add("Express"); languages.add("Node.js"); }

  return { languages: [...languages].sort(), frameworks: [...frameworks].sort() };
}

// --- Phishing heuristics: pure functions of the URL/hostname, zero network calls ---

// Maps visually-confusable characters to their Latin look-alike - both the "ASCII art"
// style tricks (1/l, 0/o) and Unicode homoglyphs (Cyrillic/Greek letters that render
// identically to Latin ones in most fonts, e.g. Cyrillic "а" vs Latin "a").
const HOMOGLYPH_MAP = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
  "і": "i", "ѕ": "s", "ј": "j", "һ": "h", "к": "k", "м": "m", "т": "t",
  "α": "a", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "ν": "v", "κ": "k"
};

function normalizeHomoglyphs(str) {
  let out = "";
  for (const ch of str) out += HOMOGLYPH_MAP[ch] || ch;
  return out.replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d");
}

// Damerau-Levenshtein (optimal string alignment variant): like ordinary edit distance,
// but also counts an adjacent-character swap as a single edit instead of two - realistic
// typosquat domains are frequently registered off exactly this kind of typo
// ("gogole.com"), which plain Levenshtein under-weights.
function damerauLevenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[a.length][b.length];
}

function splitDomain(hostname) {
  const parts = hostname.split(".");
  if (parts.length < 2) return { sld: hostname, tld: "" };
  return { sld: parts[parts.length - 2], tld: parts[parts.length - 1] };
}

// Four independent detection methods, checked in order of specificity. Only flags CLOSE
// matches to a domain you explicitly listed as protected - not a general "any similar
// domain" scan, which would false-positive constantly on ordinary browsing.
function checkTyposquat(hostname) {
  // Pass 1: if this hostname exactly matches - or is a legitimate subdomain of - ANY
  // protected entry, it's safe, full stop. This has to complete before any fuzzy method
  // below runs against ANY entry - otherwise two genuinely different real sites on your
  // own watchlist that happen to be a character apart (ups.com and usps.com, say) could
  // flag each other, if the fuzzy check against one ran before reaching the other's exact
  // match.
  for (const protectedDomain of protectedDomains) {
    const target = protectedDomain.toLowerCase().trim();
    if (target && (hostname === target || hostname.endsWith("." + target))) return null;
  }

  const { sld: visitedSld, tld: visitedTld } = splitDomain(hostname);
  const normalizedSld = normalizeHomoglyphs(visitedSld);

  // Pass 2: fuzzy methods, now safe to run since nothing here is a real protected site.
  for (const protectedDomain of protectedDomains) {
    const target = protectedDomain.toLowerCase().trim();
    if (!target) continue;

    const { sld: targetSld, tld: targetTld } = splitDomain(target);

    // Method 1: homoglyph-normalized exact match - visually identical, different bytes.
    // Highest confidence there is: not "close", but IDENTICAL once the trick is undone.
    if (normalizedSld + "." + visitedTld === target) {
      return {
        matchedDomain: protectedDomain,
        detail: `renders identically to ${protectedDomain} using look-alike characters`
      };
    }

    // Method 2: same name, different ending - paypal.net/.org/.xyz instead of
    // paypal.com. Extremely common in practice and invisible to whole-string edit
    // distance, since a 3-letter TLD swap can dominate the distance score on its own.
    if (normalizedSld === targetSld && visitedTld !== targetTld) {
      return {
        matchedDomain: protectedDomain,
        detail: `same name as ${protectedDomain}, but a different ending (.${visitedTld} instead of .${targetTld})`
      };
    }

    // Method 3: Damerau-Levenshtein distance on the normalized name - catches character
    // swaps, drops, doubles, and adjacent-key transpositions.
    const distance = damerauLevenshtein(normalizedSld, targetSld);
    const threshold = targetSld.length <= 6 ? 1 : 2;
    if (distance > 0 && distance <= threshold) {
      return {
        matchedDomain: protectedDomain,
        detail: `${distance} character${distance > 1 ? "s" : ""} off from ${protectedDomain}`
      };
    }

    // Method 4: the protected name is embedded in this hostname at a label/word boundary,
    // but isn't the actual site you're on - paypal.com.evil.xyz, or
    // secure-paypal-login.com. Length and boundary guards keep short/generic names
    // (e.g. a 2-letter brand) from matching unrelated words that merely contain them.
    if (targetSld.length >= 4) {
      const boundary = new RegExp(`(^|[.-])${targetSld.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([.-]|$)`);
      if (boundary.test(hostname) && visitedSld !== targetSld) {
        return {
          matchedDomain: protectedDomain,
          detail: `"${protectedDomain.split(".")[0]}" appears in the address, but the actual site is ${registrableDomainApprox(hostname)}`
        };
      }
    }
  }
  return null;
}

function registrableDomainApprox(hostname) {
  const parts = hostname.split(".");
  return parts.length <= 2 ? hostname : parts.slice(-2).join(".");
}

function detectMixedScript(hostname) {
  const hasCyrillic = /[\u0400-\u04FF]/.test(hostname);
  const hasGreek = /[\u0370-\u03FF]/.test(hostname);
  const hasLatin = /[a-z]/i.test(hostname);
  return (hasCyrillic && hasLatin) || (hasGreek && hasLatin);
}

function isPunycode(hostname) {
  return hostname.split(".").some(label => label.startsWith("xn--"));
}

function isIpLiteral(hostname) {
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const ipv6 = hostname.startsWith("[") && hostname.endsWith("]");
  return ipv4 || ipv6;
}

function hasUserinfoTrick(urlString) {
  try {
    return new URL(urlString).username !== "";
  } catch {
    return false;
  }
}

// A handful of free ccTLDs (historically issued by Freenom) with a long-documented,
// heavily disproportionate abuse rate for spam and phishing, precisely because they cost
// nothing to register in bulk. Not remotely a guarantee of anything malicious on their
// own - plenty of legitimate hobby sites use them too - just a mild signal worth showing.
const ABUSED_FREE_TLDS = new Set(["tk", "ml", "ga", "cf", "gq"]);

function hasAbusedFreeTld(hostname) {
  const tld = hostname.split(".").pop();
  return ABUSED_FREE_TLDS.has(tld);
}

// Domain names built from a financial/personal-data concept plus an urgency or action
// word are a recognizable scam-domain pattern ("moneysend", "verify-account-secure").
// Deliberately requires ONE FROM EACH LIST, not just any match - a single generic word
// like "pay" or "secure" alone shows up in huge numbers of completely legitimate domains
// (Payoneer, Paytm, secure-checkout systems), and would make this heuristic noise rather
// than signal. Requiring the combination is what keeps it precise.
const FINANCIAL_KEYWORDS = [
  "money", "cash", "wallet", "fund", "crypto", "bitcoin", "wire", "transfer",
  "refund", "payout", "prize", "reward", "bonus", "jackpot", "lottery", "winner",
  "payment", "bank", "account", "invoice", "billing"
];
const URGENCY_ACTION_KEYWORDS = [
  "send", "claim", "verify", "confirm", "secure", "unlock", "restore", "suspend",
  "urgent", "alert", "expire", "limited", "immediate", "grab", "win", "free", "update"
];

function findSuspiciousKeywordCombo(hostname) {
  const sld = registrableDomainApprox(hostname).split(".")[0].toLowerCase();
  const financial = FINANCIAL_KEYWORDS.find(w => sld.includes(w));
  const urgency = URGENCY_ACTION_KEYWORDS.find(w => sld.includes(w));
  return (financial && urgency) ? { financial, urgency } : null;
}

// Well-known generic link shorteners. Deliberately excludes brand-owned ones (youtu.be,
// amzn.to) that are extremely common, essentially never abused, and would just add a
// fetch's worth of latency to completely routine links.
const SHORTENER_DOMAINS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "v.gd", "x.co", "soo.gd"
]);

// Resolves where a URL actually leads after following any redirects. A HEAD request is
// enough for this and avoids downloading a page body we don't need. Times out quickly so
// a slow or unresponsive redirect target can't stall navigation checks, and fails open
// (returns null) on any error - same "don't block on an inconclusive result" principle as
// every other check here.
async function resolveFinalDestination(urlToCheck) {
  try {
    const response = await fetchWithTimeout(urlToCheck, { method: "HEAD", redirect: "follow" }, 4000);
    return response.url || null;
  } catch (err) {
    let hostForLog = urlToCheck;
    try { hostForLog = new URL(urlToCheck).hostname; } catch { /* keep original if unparseable */ }
    console.warn("[Privacy Guard] Redirect resolution failed or timed out for", hostForLog, "-", err instanceof Error ? err.message : err);
    return null;
  }
}

// If a URL is a known shortener, or already tripped a client-side heuristic, follow where
// it actually leads and re-run the checks ALREADY trusted enough to block on (local
// blocklist, your protected-sites watchlist, Safe Browsing, URLhaus) against the REAL
// destination. A redirect is one of the oldest tricks for hiding a bad link behind a
// clean-looking one - this doesn't invent a new judgment call, it just applies the
// existing ones one hop further down the chain.
async function checkRedirectDestination(originalUrl) {
  const finalUrl = await resolveFinalDestination(originalUrl);
  if (!finalUrl || finalUrl === originalUrl) return null;

  try {
    const finalHost = new URL(finalUrl).hostname.toLowerCase();

    if (CONFIG.LOCAL_BLOCKLIST.some(domain => finalHost === domain || finalHost.endsWith("." + domain))) {
      return `This link redirects to ${finalHost}, which is on your local blocklist.`;
    }

    const typosquat = checkTyposquat(finalHost);
    if (typosquat) {
      return `This link redirects to a domain that ${typosquat.detail}.`;
    }

    const [sbReason, uhReason] = await Promise.all([
      checkSafeBrowsing(finalUrl),
      checkUrlhaus(finalUrl)
    ]);
    if (sbReason) return `This link redirects to ${finalHost}, which Google Safe Browsing flags as a threat.`;
    if (uhReason) return `This link redirects to ${finalHost}, which URLhaus has on record as malicious.`;
  } catch {
    // malformed final URL - nothing more to check
  }
  return null;
}

// Heuristic signals - informational (surfaced in the popup), NOT auto-blocked, since any
// single one of these can have a legitimate explanation on its own. checkTyposquat is the
// exception, handled separately in isMaliciousUrl below, because it's scoped to domains
// you specifically said you care about, which makes false positives both rarer and easy
// to fix (just edit your protected-sites list on the Settings page).
function runUrlHeuristics(urlString) {
  const warnings = [];
  try {
    const hostname = new URL(urlString).hostname.toLowerCase();
    if (detectMixedScript(hostname)) {
      warnings.push("Domain mixes Latin letters with Cyrillic/Greek look-alike characters - a classic homograph phishing technique.");
    }
    if (isPunycode(hostname)) {
      warnings.push("Domain uses punycode (xn--) encoding - double check this is the site you expect.");
    }
    if (isIpLiteral(hostname)) {
      warnings.push("This is a raw IP address rather than a domain name - unusual for normal browsing.");
    }
    if (hasUserinfoTrick(urlString)) {
      warnings.push("URL contains an @ before the real destination - a classic trick to disguise where a link goes.");
    }
    if (hasAbusedFreeTld(hostname)) {
      warnings.push("Uses a free top-level domain (.tk/.ml/.ga/.cf/.gq) that's disproportionately used for spam and phishing - not proof of anything, but worth extra caution.");
    }
    const keywordCombo = findSuspiciousKeywordCombo(hostname);
    if (keywordCombo) {
      warnings.push(`Domain name combines "${keywordCombo.financial}" with "${keywordCombo.urgency}" - a common wording pattern in scam and phishing domains.`);
    }
  } catch {
    // malformed URL - nothing to check
  }
  return warnings;
}

// tabId -> report. Plain in-memory map, same trade-off as urlSafetyCache: it resets if the
// service worker restarts mid-session, but the next navigation rebuilds it anyway.
const siteReports = new Map();

function blankSiteReport(url) {
  let mainHost = null;
  try {
    mainHost = url ? new URL(url).hostname.toLowerCase() : null;
  } catch {
    mainHost = null;
  }
  return {
    url: url || null,
    mainHost, // cached once here instead of re-parsed on every onBeforeRequest event below
    accessFlags: new Set(), // accumulates video/audio/screen/location across this page's lifetime
    statusCode: null,
    headers: {},
    externalHosts: new Set(),
    scriptHosts: new Set(),
    mixedContent: false,
    frontendFrameworks: [],
    platforms: [],
    tools: [],
    generator: null,
    htmlLang: null,
    inlineSourceMapHint: false,
    phishingSignals: url ? runUrlHeuristics(url) : [],
    formWarnings: []
  };
}

function gradeHeaders(headers) {
  const toFriendly = (key) => ({ key, ...SECURITY_HEADER_INFO[key] });
  const present = SECURITY_HEADERS_CHECKED.filter(h => headers[h] !== undefined).map(toFriendly);
  const missing = SECURITY_HEADERS_CHECKED.filter(h => headers[h] === undefined).map(toFriendly);
  const total = SECURITY_HEADERS_CHECKED.length;
  const ratio = present.length / total;
  let grade = "F";
  if (ratio >= 0.9) grade = "A";
  else if (ratio >= 0.7) grade = "B";
  else if (ratio >= 0.5) grade = "C";
  else if (ratio >= 0.3) grade = "D";
  const summary = `${present.length} of ${total} modern browser security protections ${present.length === 1 ? "is" : "are"} turned on for this site.`;
  return { grade, present, missing, summary };
}

// A single at-a-glance grade combining everything else this extension already checks:
// connection security, header coverage, active phishing signals, cookie hygiene, and
// source-map exposure. Distinct from (but partly built on) the headers-only grade above -
// this is meant to answer "how does this site look overall", not just "are the headers
// good". Starts at 100 and only loses points; nothing here can push it above 100.
function computeSecurityLevel({ isHttps, mixedContent, headerInfo, phishingSignalCount, cookies, inlineSourceMapHint }) {
  let score = 100;
  const reasons = [];

  if (!isHttps) {
    score -= 40;
    reasons.push("connection is not encrypted (HTTP)");
  }
  if (mixedContent) {
    score -= 15;
    reasons.push("loads some content over an insecure connection");
  }

  const headerTotal = headerInfo.present.length + headerInfo.missing.length;
  if (headerTotal > 0) {
    const missingRatio = headerInfo.missing.length / headerTotal;
    const headerPenalty = Math.round(missingRatio * 20);
    if (headerPenalty > 0) {
      score -= headerPenalty;
      reasons.push(`missing ${headerInfo.missing.length} of ${headerTotal} recommended security headers`);
    }
  }

  if (phishingSignalCount > 0) {
    score -= Math.min(40, phishingSignalCount * 20);
    reasons.push(`${phishingSignalCount} active phishing signal${phishingSignalCount > 1 ? "s" : ""} detected`);
  }

  const insecureCookieCount = cookies.filter(c => !c.secure || !c.httpOnly).length;
  if (insecureCookieCount > 0) {
    score -= Math.min(10, insecureCookieCount * 2);
    reasons.push(`${insecureCookieCount} cookie${insecureCookieCount > 1 ? "s" : ""} missing Secure/HttpOnly`);
  }

  if (inlineSourceMapHint) {
    score -= 5;
    reasons.push("exposes inline debug/source-map data");
  }

  score = Math.max(0, Math.min(100, score));
  let grade = "F";
  if (score >= 90) grade = "A";
  else if (score >= 70) grade = "B";
  else if (score >= 50) grade = "C";
  else if (score >= 30) grade = "D";

  return { score, grade, reasons };
}

// Decodes the (unencrypted-by-design) middle segment of a JWT so the popup can show what
// claims a cookie carries, without ever handling or displaying the raw token itself.
function tryDecodeJwtPayload(value) {
  if (typeof value !== "string") return null;
  const parts = value.split(".");
  if (parts.length !== 3) return null;
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded));
    return (payload && typeof payload === "object" && !Array.isArray(payload)) ? payload : null;
  } catch {
    return null;
  }
}

function classifyCookieLifetime(cookie) {
  if (cookie.session) return { kind: "session", label: "Session (until browser closes)" };
  if (!cookie.expirationDate) return { kind: "unknown", label: "Unknown" };
  const days = Math.round((cookie.expirationDate * 1000 - Date.now()) / 86400000);
  if (days < 0) return { kind: "expired", label: "Expired" };
  if (days > 365) return { kind: "long", label: `Persistent - ~${Math.round(days / 365)}y from now` };
  return { kind: "persistent", label: `Persistent - ~${days}d from now` };
}

// chrome.cookies reports SameSite using its own internal enum names, not the terms people
// actually recognize from browser dev tools or articles about tracking.
function friendlySameSite(value) {
  const map = {
    no_restriction: "None (sent even cross-site)",
    lax: "Lax (sent on normal navigation only)",
    strict: "Strict (never sent cross-site)",
    unspecified: "Not set"
  };
  return map[value] || value;
}

// A curated set of very well-documented cookies from major platforms - including the
// same session-cookie names already trusted elsewhere in this file for backend-language
// detection (PHPSESSID, JSESSIONID, etc.), reused here rather than re-derived - plus
// generic pattern-based fallbacks, plus a final structural fallback based on security
// flags. Deliberately returns null only when genuinely nothing can be inferred - a
// made-up-sounding purpose is worse than none, but "not identified" should be the rare
// case, not the default one.
const KNOWN_COOKIES = {
  // Meta / Facebook / Instagram
  "datr": "Meta (Facebook/Instagram) - device identifier used for fraud & security checks",
  "sb": "Meta (Facebook) - browser identifier used for security checks",
  "fr": "Meta (Facebook) - ad targeting and measurement",
  "c_user": "Meta (Facebook) - your logged-in user ID",
  "xs": "Meta (Facebook) - session authentication",
  "ig_did": "Instagram - device identifier",
  "mid": "Meta (Facebook/Instagram) - machine/browser identifier",
  "ds_user_id": "Instagram - your logged-in user ID",
  "_fbp": "Meta (Facebook) Pixel - cross-site ad tracking",
  // Google
  "_ga": "Google Analytics - distinguishes visitors",
  "_gid": "Google Analytics - distinguishes visitors (short-lived)",
  "_gat": "Google Analytics - throttles request rate",
  "NID": "Google - remembers preferences, often used for ad personalization",
  "1P_JAR": "Google - ad measurement",
  // Microsoft / Bing / LinkedIn
  "MUID": "Microsoft - cross-site ad tracking/personalization",
  "_uetsid": "Microsoft (Bing) Ads - conversion tracking",
  "_uetvid": "Microsoft (Bing) Ads - cross-session visitor tracking",
  "bcookie": "LinkedIn - browser identifier",
  "lidc": "LinkedIn - routing/load balancing, not tracking",
  "li_sugr": "LinkedIn - ad tracking",
  // Twitter/X
  "guest_id": "X (Twitter) - anonymous visitor identifier",
  "personalization_id": "X (Twitter) - ad personalization",
  "ct0": "X (Twitter) - CSRF protection token, not tracking",
  // Infrastructure / security (not tracking)
  "__cf_bm": "Cloudflare - bot detection/security, not tracking",
  "__cfruid": "Cloudflare - bot detection/security, not tracking",
  "cf_clearance": "Cloudflare - proof you passed a security/CAPTCHA check",
  "AWSALB": "AWS load balancer - routes you consistently to the same server, not tracking",
  "AWSALBCORS": "AWS load balancer - routes you consistently to the same server, not tracking",
  // Payments
  "__stripe_mid": "Stripe - fraud prevention for payments",
  "__stripe_sid": "Stripe - fraud prevention for payments",
  // Support widgets
  "__zlcmid": "Zendesk - customer support chat widget",
  // Session cookies - same identifiers already trusted for backend-language detection
  "PHPSESSID": "PHP session identifier - keeps you logged in / maintains this visit",
  "JSESSIONID": "Java session identifier - keeps you logged in / maintains this visit",
  "connect.sid": "Node.js (Express) session identifier",
  "ASP.NET_SessionId": "ASP.NET session identifier",
  "laravel_session": "Laravel (PHP) session identifier"
};

// Weaker, structural last resort for cookies that match nothing by name - flags alone
// don't prove intent, so this stays explicitly hedged ("likely"/"possibly") rather than
// asserting a specific purpose the way the name-based rules above do.
function inferCookiePurposeFromStructure(cookie) {
  if (cookie.httpOnly && cookie.secure) {
    return "Likely an authentication/session cookie - HttpOnly + Secure is the standard pattern for login sessions, since page scripts can't read it.";
  }
  if (!cookie.httpOnly && !cookie.session) {
    return "Possibly used for tracking or personalization - readable by page scripts (not HttpOnly) and persists across visits.";
  }
  return null;
}

function guessCookiePurpose(cookie) {
  const name = cookie.name;
  if (KNOWN_COOKIES[name]) return KNOWN_COOKIES[name];

  const lower = name.toLowerCase();
  if (lower.includes("csrf") || lower.includes("xsrf")) {
    return "Security token that blocks a specific web attack (CSRF) - not used to track you";
  }
  if (lower.startsWith("_ga")) return "Google Analytics - visitor tracking";
  if (lower.startsWith("_hj")) return "Hotjar - session recording/heatmap analytics";
  if (lower.startsWith("_uet")) return "Microsoft/Bing Ads - conversion tracking";
  if (lower.startsWith("intercom-")) return "Intercom - customer support chat widget";
  if (lower.startsWith("_shopify")) return "Shopify - store/cart functionality";
  if (lower.includes("consent") || lower.includes("gdpr")) return "Remembers your cookie/privacy consent choice";
  if (/^(lang|locale|currency|region)([_-]|$)/i.test(lower)) return "Remembers a display preference (language/currency/region)";
  if (/^(cart|basket)/i.test(lower)) return "Shopping cart contents";
  if (/ab.?test|optimizely|^split_/i.test(lower)) return "A/B testing - which experiment variant you're shown";
  if (/(^|_)sid$|session/i.test(lower)) return "Session identifier - likely keeps you logged in or tracks this visit";

  return inferCookiePurposeFromStructure(cookie);
}

async function findCookieBearingHosts(hosts) {
  // Bounded so a pathological page (hundreds of distinct external domains) can't fan out
  // into hundreds of parallel cookie-store queries every time the popup opens - 60 already
  // covers every realistic page by a wide margin.
  const bounded = hosts.slice(0, 60);
  const checks = await Promise.all(bounded.map(async (host) => {
    try {
      const cookies = await chrome.cookies.getAll({ domain: host });
      return cookies.length > 0 ? host : null;
    } catch {
      return null;
    }
  }));
  return checks.filter(Boolean);
}

// --- Activity log: a real history instead of a notification that vanishes -----------
// The detailed log is capped at 200 entries so storage can't grow unbounded, but the
// lifetime counters are separate and uncapped - the log is "what happened recently", the
// counters are "how much has this protected you overall", and trimming the former
// shouldn't shrink the latter.
const ACTIVITY_LOG_MAX = 200;

async function logActivityEvent(entry) {
  try {
    const stored = await chrome.storage.local.get(["activityLog", "activityStats"]);
    const log = Array.isArray(stored.activityLog) ? stored.activityLog : [];
    log.unshift({ timestamp: Date.now(), ...entry });
    const trimmed = log.slice(0, ACTIVITY_LOG_MAX);

    const stats = stored.activityStats && typeof stored.activityStats === "object"
      ? stored.activityStats
      : { totalBlocked: 0, totalAccessEvents: 0 };
    if (entry.type === "blocked") stats.totalBlocked += 1;
    if (entry.type === "access") stats.totalAccessEvents += 1;

    await chrome.storage.local.set({ activityLog: trimmed, activityStats: stats });
  } catch (err) {
    console.error("[Privacy Guard] Failed to log activity:", err);
  }
}

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.tabId < 0) return; // not tied to a real tab (e.g. our own fetch calls)

    if (details.type === "main_frame") {
      siteReports.set(details.tabId, blankSiteReport(details.url));
      return;
    }

    const report = siteReports.get(details.tabId);
    if (!report || !report.mainHost) return;

    try {
      const reqHost = new URL(details.url).hostname.toLowerCase();
      if (reqHost !== report.mainHost) {
        report.externalHosts.add(reqHost);
        if (details.type === "script") report.scriptHosts.add(reqHost);
      }
      if (details.url.startsWith("http://") && report.url.startsWith("https://")) {
        report.mixedContent = true;
      }
    } catch {
      // data:, blob:, chrome-extension: etc. - not meaningful for this report
    }
  },
  { urls: ["<all_urls>"] }
);

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.type !== "main_frame" || details.tabId < 0) return;
    const report = siteReports.get(details.tabId) || blankSiteReport(details.url);
    report.url = details.url;
    report.statusCode = details.statusCode;
    report.headers = {};
    (details.responseHeaders || []).forEach(h => {
      report.headers[h.name.toLowerCase()] = h.value;
    });
    siteReports.set(details.tabId, report);
  },
  { urls: ["<all_urls>"], types: ["main_frame"] },
  ["responseHeaders"]
);

chrome.tabs.onRemoved.addListener((tabId) => siteReports.delete(tabId));

// --- Malicious URL detection: local blocklist, typosquat watchlist, Safe Browsing, URLhaus ---

// Shared wrapper for every outbound fetch in this file: a timeout so a slow/unresponsive
// API can't hang a navigation check indefinitely, and credentials:"omit" so none of these
// requests ever carry the browser's cookies for the target - not to the threat-intel APIs
// (they don't need them), and especially not to a redirect-resolution target, which could
// be an untrusted destination.
async function fetchWithTimeout(url, options = {}, timeoutMs = 5000) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, credentials: "omit", signal: controller.signal });
  } finally {
    clearTimeout(timeoutId);
  }
}

async function checkSafeBrowsing(urlToCheck) {
  const activeKey = safeBrowsingApiKey || CONFIG.SAFE_BROWSING_API_KEY;
  if (!activeKey || activeKey === "YOUR_GOOGLE_SAFE_BROWSING_API_KEY") {
    console.warn("[Privacy Guard] No Safe Browsing API key configured (set one on the extension's Settings page) - skipping this check.");
    return null;
  }

  try {
    const payload = {
      client: { clientId: "privacy-guard-extension", clientVersion: "1.2.0" },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url: urlToCheck }]
      }
    };

    const response = await fetchWithTimeout(getApiEndpoint(activeKey), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }, 5000);

    if (!response.ok) {
      const errorBody = await response.text().catch(() => "");
      console.error(`[Privacy Guard] Safe Browsing API returned ${response.status} ${response.statusText}: ${errorBody}`);
      return null;
    }

    const data = await response.json();
    if (data.matches && data.matches.length > 0) {
      return `Google Safe Browsing flagged this URL (${data.matches[0].threatType || "threat"}).`;
    }
    return null;
  } catch (error) {
    console.error("[Privacy Guard] Safe Browsing check threw:", error);
    return null;
  }
}

// URLhaus (abuse.ch) - a second, independent malware/phishing URL database, focused
// specifically on malware-distribution URLs. Optional: only runs if an Auth-Key is set
// on the Settings page. Free at https://auth.abuse.ch/.
async function checkUrlhaus(urlToCheck) {
  if (!urlhausAuthKey) return null;

  try {
    const response = await fetchWithTimeout("https://urlhaus-api.abuse.ch/v1/url/", {
      method: "POST",
      headers: {
        "Auth-Key": urlhausAuthKey,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: `url=${encodeURIComponent(urlToCheck)}`
    }, 5000);

    if (!response.ok) {
      console.error(`[Privacy Guard] URLhaus API returned ${response.status} ${response.statusText}`);
      return null;
    }

    const data = await response.json();
    if (data.query_status === "ok") {
      return `URLhaus (abuse.ch) has this URL on record as ${data.threat || "malicious"} (${data.url_status || "unknown status"}).`;
    }
    return null;
  } catch (error) {
    console.error("[Privacy Guard] URLhaus check threw:", error);
    return null;
  }
}

// Short-lived overrides from the "I understand the risk, continue anyway" link on the
// blocked page - lets a single deliberate click through without permanently disabling any
// check, and without needing to touch persistent storage for something meant to be
// temporary. 60 seconds is enough to complete one navigation, not enough to matter if the
// domain is checked again in a later session.
const userOverrides = new Map(); // url -> expiry timestamp
function isOverridden(url) {
  const expiry = userOverrides.get(url);
  if (!expiry) return false;
  if (Date.now() > expiry) {
    userOverrides.delete(url);
    return false;
  }
  return true;
}

// Returns null if the URL looks safe, or a human-readable reason string if it should be
// blocked. Local blocklist and the typosquat watchlist are checked first since they're
// free/instant; Safe Browsing and URLhaus (both optional, both configured on the Settings
// page) run in parallel afterward.
async function isMaliciousUrl(urlToCheck) {
  if (!urlToCheck || (!urlToCheck.startsWith("http://") && !urlToCheck.startsWith("https://"))) {
    return null;
  }
  if (isOverridden(urlToCheck)) return null;

  try {
    const hostname = new URL(urlToCheck).hostname.toLowerCase();

    if (CONFIG.LOCAL_BLOCKLIST.some(domain => hostname === domain || hostname.endsWith("." + domain))) {
      return "This domain is on your local blocklist.";
    }
    if (customBlocklist.some(domain => hostname === domain || hostname.endsWith("." + domain))) {
      return "You added this domain to your blocklist.";
    }

    const typosquat = checkTyposquat(hostname);
    if (typosquat) {
      return `This domain ${typosquat.detail}, which is on your protected sites list. Double-check the address bar before entering any credentials - this is a common phishing technique.`;
    }

    if (urlSafetyCache.has(urlToCheck)) {
      return urlSafetyCache.get(urlToCheck);
    }

    const [sbReason, uhReason] = await Promise.all([
      checkSafeBrowsing(urlToCheck),
      checkUrlhaus(urlToCheck)
    ]);
    let reason = sbReason || uhReason || null;

    // Nothing fired yet, but this is a known shortener or already tripped a client-side
    // heuristic (mixed script, abused TLD, etc.) - worth the extra round trip to see where
    // it actually leads, since a redirect is a common way to hide a bad link behind a
    // clean-looking one. Skipped for everything else so ordinary browsing never pays for
    // this fetch, and skipped for raw IP addresses specifically - there's no meaningful
    // redirect chain to resolve there, and no reason to send a speculative request toward
    // what could be a local/private network address.
    if (!reason && !isIpLiteral(hostname) && (SHORTENER_DOMAINS.has(hostname) || runUrlHeuristics(urlToCheck).length > 0)) {
      reason = await checkRedirectDestination(urlToCheck);
    }

    urlSafetyCache.set(urlToCheck, reason);
    setTimeout(() => urlSafetyCache.delete(urlToCheck), 5 * 60 * 1000);

    return reason;
  } catch (error) {
    console.error("[Privacy Guard] isMaliciousUrl threw:", error);
    return null;
  }
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === "MEDIA_ACCESS_DETECTED") {
    const tabId = sender.tab?.id;
    const d = request.details || {};
    const requestedNow = [];
    if (d.video) requestedNow.push("Camera");
    if (d.audio) requestedNow.push("Microphone");
    if (d.screen) requestedNow.push("Screen sharing");
    if (d.location) requestedNow.push("Location");
    if (requestedNow.length === 0) return;

    if (tabId != null) {
      const report = siteReports.get(tabId);
      if (report) {
        if (d.video) report.accessFlags.add("video");
        if (d.audio) report.accessFlags.add("audio");
        if (d.screen) report.accessFlags.add("screen");
        if (d.location) report.accessFlags.add("location");
      }
      // Media (camera/mic/screen) is continuous-capture and takes badge priority over a
      // location read even if location happened more recently - once detected, either
      // stays reflected in the badge for the rest of this page's lifetime.
      const everHadMedia = report
        ? (report.accessFlags.has("video") || report.accessFlags.has("audio") || report.accessFlags.has("screen"))
        : !!(d.video || d.audio || d.screen);

      if (everHadMedia) {
        chrome.action.setBadgeText({ text: "LIVE", tabId });
        chrome.action.setBadgeBackgroundColor({ color: "#D93025", tabId });
      } else {
        chrome.action.setBadgeText({ text: "LOC", tabId });
        chrome.action.setBadgeBackgroundColor({ color: "#F59E0B", tabId });
      }
    }

    const isMedia = !!(d.video || d.audio || d.screen);
    logActivityEvent({ type: "access", origin: request.origin, detail: requestedNow.join(", ") });
    chrome.notifications.create({
      type: "basic",
      iconUrl: "icon.png",
      title: `${isMedia ? "📷🎙️" : "📍"} Access Detected`,
      message: `${request.origin} requested: ${requestedNow.join(", ")}`
    });
  }

  if (request.action === "TOGGLE_PERMISSION") {
    const setting = request.allow ? "allow" : "block";
    const targets = {
      camera: chrome.contentSettings.camera,
      microphone: chrome.contentSettings.microphone,
      location: chrome.contentSettings.location,
      notifications: chrome.contentSettings.notifications
    };
    const settingTarget = targets[request.permissionType];

    if (settingTarget) {
      settingTarget.set({
        primaryPattern: `${request.origin}/*`,
        setting: setting
      }, () => sendResponse({ status: "success" }));
      return true;
    }
  }

  if (request.action === "GET_PERMISSION_STATUS") {
    const origin = request.origin;
    if (!origin || !origin.startsWith("http")) {
      sendResponse({ camera: "allow", microphone: "allow", location: "allow", notifications: "allow" });
      return;
    }

    Promise.all([
      new Promise(resolve => chrome.contentSettings.camera.get({ primaryUrl: `${origin}/*` }, resolve)),
      new Promise(resolve => chrome.contentSettings.microphone.get({ primaryUrl: `${origin}/*` }, resolve)),
      new Promise(resolve => chrome.contentSettings.location.get({ primaryUrl: `${origin}/*` }, resolve)),
      new Promise(resolve => chrome.contentSettings.notifications.get({ primaryUrl: `${origin}/*` }, resolve))
    ]).then(([camSetting, micSetting, locSetting, notifSetting]) => {
      sendResponse({
        camera: camSetting.setting,
        microphone: micSetting.setting,
        location: locSetting.setting,
        notifications: notifSetting.setting
      });
    });
    return true;
  }

  if (request.action === "STACK_REPORT") {
    const tabId = sender.tab?.id;
    if (tabId == null) return;
    const report = siteReports.get(tabId);
    // Only attach if this report is still for the same page the signal came from - avoids
    // a late-arriving message from a previous page clobbering a report for a new one.
    if (report && report.url === request.url) {
      const d = request.details || {};
      report.frontendFrameworks = Array.isArray(d.frontendFrameworks) ? d.frontendFrameworks : [];
      report.platforms = Array.isArray(d.platforms) ? d.platforms : [];
      report.tools = Array.isArray(d.tools) ? d.tools : [];
      report.generator = d.generator || null;
      report.htmlLang = d.htmlLang || null;
      report.inlineSourceMapHint = !!d.inlineSourceMapHint;
      // Accumulate rather than replace - BRAND_CHECK (below) reports independently and
      // asynchronously, and either message could arrive first. Deduped at read time in
      // GET_SITE_REPORT, so accumulating here is always safe.
      if (Array.isArray(d.formWarnings) && d.formWarnings.length > 0) {
        report.formWarnings = [...report.formWarnings, ...d.formWarnings];
      }
    }
    return; // fire-and-forget, no response expected
  }

  if (request.action === "BRAND_CHECK") {
    const tabId = sender.tab?.id;
    if (tabId == null) return;
    const report = siteReports.get(tabId);
    if (report && report.url === request.url && request.warning) {
      report.formWarnings = [...report.formWarnings, request.warning];
    }
    return; // fire-and-forget, no response expected
  }

  if (request.action === "GET_SITE_REPORT") {
    (async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.url || !tab.url.startsWith("http")) {
        sendResponse({ available: false });
        return;
      }

      const report = siteReports.get(tab.id) || blankSiteReport(tab.url);
      const headerInfo = gradeHeaders(report.headers);

      let cookies = [];
      try {
        cookies = await chrome.cookies.getAll({ url: tab.url });
      } catch (err) {
        console.error("[Privacy Guard] cookies.getAll failed:", err);
      }

      // Backend language/framework detection from headers + cookies, merged with the
      // frontend JS frameworks the content script found in the DOM.
      const backend = detectBackendStack(report.headers, cookies);
      const frameworksByLanguage = {};
      if (report.frontendFrameworks.length > 0) {
        frameworksByLanguage["JavaScript"] = [...report.frontendFrameworks];
      }
      backend.frameworks.forEach(fw => {
        const lang = FRAMEWORK_LANGUAGE_MAP[fw];
        if (!lang) return;
        frameworksByLanguage[lang] = frameworksByLanguage[lang] || [];
        if (!frameworksByLanguage[lang].includes(fw)) frameworksByLanguage[lang].push(fw);
      });
      const languages = [...new Set([
        ...(report.frontendFrameworks.length > 0 ? ["JavaScript"] : []),
        ...backend.languages
      ])].sort();

      const serverHeaders = [];
      TECH_HEADERS.forEach(h => {
        if (report.headers[h]) serverHeaders.push(`${h}: ${report.headers[h]}`);
      });

      const securityProvider = detectSecurityProvider(report.headers);

      const externalHosts = [...report.externalHosts].sort();
      const trackingHosts = await findCookieBearingHosts(externalHosts);

      const isHttps = tab.url.startsWith("https://");
      const combinedPhishingSignals = [...new Set([...report.phishingSignals, ...report.formWarnings])];
      const securityLevel = computeSecurityLevel({
        isHttps,
        mixedContent: report.mixedContent,
        headerInfo,
        phishingSignalCount: combinedPhishingSignals.length,
        cookies,
        inlineSourceMapHint: report.inlineSourceMapHint
      });

      sendResponse({
        available: true,
        isHttps,
        mixedContent: report.mixedContent,
        securityLevel,
        securityProvider,
        headerGrade: headerInfo.grade,
        headerSummary: headerInfo.summary,
        headersPresent: headerInfo.present,
        headersMissing: headerInfo.missing,
        externalHosts,
        scriptHosts: [...report.scriptHosts].sort(),
        trackingHosts,
        languages,
        frameworksByLanguage,
        platforms: report.platforms,
        tools: report.tools,
        serverHeaders,
        generator: report.generator,
        htmlLang: report.htmlLang,
        inlineSourceMapHint: report.inlineSourceMapHint,
        phishingSignals: combinedPhishingSignals,
        // Only name + flags + (for JWTs) decoded claims - deliberately never the raw
        // cookie value.
        cookies: cookies.map(c => ({
          name: c.name,
          domain: c.domain,
          secure: c.secure,
          httpOnly: c.httpOnly,
          sameSiteLabel: friendlySameSite(c.sameSite),
          purpose: guessCookiePurpose(c),
          lifetime: classifyCookieLifetime(c),
          jwtPayload: tryDecodeJwtPayload(c.value)
        }))
      });
    })();
    return true;
  }

  if (request.action === "USER_OVERRIDE_CONTINUE") {
    const tabId = sender.tab?.id;
    if (request.url) {
      userOverrides.set(request.url, Date.now() + 60000); // 60s grace window, single navigation
      if (tabId != null) chrome.tabs.update(tabId, { url: request.url });
    }
    return;
  }

  if (request.action === "GET_ACTIVITY_LOG") {
    (async () => {
      const stored = await chrome.storage.local.get(["activityLog", "activityStats"]);
      sendResponse({
        log: Array.isArray(stored.activityLog) ? stored.activityLog : [],
        stats: stored.activityStats || { totalBlocked: 0, totalAccessEvents: 0 }
      });
    })();
    return true;
  }

  if (request.action === "CLEAR_ACTIVITY_LOG") {
    (async () => {
      await chrome.storage.local.set({ activityLog: [] });
      sendResponse({ status: "cleared" });
    })();
    return true;
  }

  if (request.action === "QUICK_PROTECT_SITE") {
    (async () => {
      const hostname = (request.domain || "").toLowerCase().trim();
      if (!hostname) { sendResponse({ status: "error" }); return; }
      const domain = registrableDomainApprox(hostname);
      const stored = await chrome.storage.local.get(["protectedDomains"]);
      const current = Array.isArray(stored.protectedDomains) && stored.protectedDomains.length
        ? stored.protectedDomains.slice()
        : protectedDomains.slice();
      if (!current.includes(domain)) current.push(domain);
      await chrome.storage.local.set({ protectedDomains: current });
      sendResponse({ status: "ok", domain });
    })();
    return true;
  }

  if (request.action === "QUICK_BLOCK_SITE") {
    (async () => {
      const hostname = (request.domain || "").toLowerCase().trim();
      if (!hostname) { sendResponse({ status: "error" }); return; }
      const domain = registrableDomainApprox(hostname);
      const stored = await chrome.storage.local.get(["customBlocklist"]);
      const current = Array.isArray(stored.customBlocklist) ? stored.customBlocklist.slice() : [];
      if (!current.includes(domain)) current.push(domain);
      await chrome.storage.local.set({ customBlocklist: current });
      sendResponse({ status: "ok", domain });
    })();
    return true;
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
  if (changeInfo.url) {
    const reason = await isMaliciousUrl(changeInfo.url);
    if (reason) {
      let origin = changeInfo.url;
      try { origin = new URL(changeInfo.url).hostname; } catch { /* keep raw url if unparseable */ }
      logActivityEvent({ type: "blocked", origin, detail: reason });

      const blockedPageUrl = chrome.runtime.getURL("blocked.html") +
        "?target=" + encodeURIComponent(changeInfo.url) +
        "&reason=" + encodeURIComponent(reason);
      chrome.tabs.update(tabId, { url: blockedPageUrl });
    }
  }
});


// ============================================================================
// Recordings: save segments produced by the page-side recorder (camera/mic/screen access).
// The media bytes never leave the device: this only hands a local blob URL to Chrome's download manager.
// ============================================================================
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.action !== "CX_SAVE_RECORDING") return;
  try {
    chrome.downloads.download({ url: msg.url, filename: msg.filename, conflictAction: "uniquify", saveAs: false }, (id) => {
      const err = chrome.runtime.lastError;
      sendResponse({ ok: !err && id != null, error: err ? err.message : null });
    });
  } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e) }); }
  return true;
});
