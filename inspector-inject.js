(function () {
  if (window.__privacy_guard_inspector_injected__) return;
  window.__privacy_guard_inspector_injected__ = true;

  function safe(fn) {
    try { return !!fn(); } catch { return false; }
  }

  function detectStack() {
    const frameworkChecks = [
      ["React", () => window.React || document.querySelector("[data-reactroot], #__next")],
      ["Next.js", () => window.__NEXT_DATA__],
      ["Gatsby", () => window.___gatsby || document.getElementById("___gatsby")],
      ["Remix", () => window.__remixContext],
      ["Vue", () => window.Vue || document.querySelector("[data-v-app], #__nuxt")],
      ["Nuxt", () => window.__NUXT__],
      ["Angular", () => document.querySelector("[ng-version]")],
      ["jQuery", () => window.jQuery],
      ["Svelte", () => document.querySelector("[class*='svelte-']")],
      ["Ember.js", () => window.Ember],
      ["Alpine.js", () => window.Alpine || document.querySelector("[x-data]")],
      ["Backbone.js", () => window.Backbone]
    ];

    const platformChecks = [
      ["WordPress", () => document.querySelector('meta[name="generator"][content*="WordPress" i]') ||
        /\/wp-(content|includes)\//.test(document.documentElement.outerHTML.slice(0, 20000))],
      ["Shopify", () => window.Shopify || document.querySelector('link[href*="cdn.shopify.com"]')],
      ["Wix", () => window.wixBiSession || document.querySelector('meta[name="generator"][content*="Wix" i]')],
      ["Squarespace", () => window.Static && window.Squarespace],
      ["Webflow", () => document.querySelector('meta[content*="Webflow" i]')]
    ];

    const toolChecks = [
      ["Google Analytics / GA4", () => window.gtag || window.dataLayer],
      ["Google Tag Manager", () => document.querySelector('script[src*="googletagmanager.com"]')],
      ["Meta Pixel", () => window.fbq],
      ["Stripe.js", () => window.Stripe],
      ["Hotjar", () => window.hj],
      ["Segment", () => window.analytics && typeof window.analytics.track === "function"]
    ];

    const run = (checks) => checks.filter(([, test]) => safe(test)).map(([name]) => name);

    const frontendFrameworks = run(frameworkChecks);
    const platforms = run(platformChecks);
    const tools = run(toolChecks);

    const generator = document.querySelector('meta[name="generator"]')?.content || null;
    const htmlLang = document.documentElement.lang || null;

    // Only checks INLINE <script> tags (their text is already sitting in the DOM) - does
    // not fetch any external .js file, so this never makes a new network request.
    let inlineSourceMapHint = false;
    document.querySelectorAll("script:not([src])").forEach(s => {
      if (s.textContent && s.textContent.includes("//# sourceMappingURL=")) inlineSourceMapHint = true;
    });

    return { frontendFrameworks, platforms, tools, generator, htmlLang, inlineSourceMapHint };
  }

  // Well-known, legitimate third-party payment processors. A checkout form submitting
  // card details to one of these is completely normal, secure e-commerce practice (often
  // required for PCI compliance) - NOT a phishing signal. Without this allowlist, this
  // check would flag huge numbers of totally ordinary checkout pages.
  const KNOWN_PAYMENT_PROCESSORS = [
    "stripe.com", "paypal.com", "squareup.com", "square.com", "braintreegateway.com",
    "braintree-api.com", "adyen.com", "adyenpayments.com", "checkout.com", "klarna.com",
    "afterpay.com", "affirm.com", "authorize.net", "worldpay.com", "2checkout.com",
    "shopify.com", "shopifycs.com", "recurly.com"
  ];

  function isKnownPaymentProcessor(hostname) {
    return KNOWN_PAYMENT_PROCESSORS.some(d => hostname === d || hostname.endsWith("." + d));
  }

  // Recognizes financial and personal-ID fields by their type/name/id/autocomplete
  // attributes ONLY - never reads what's actually typed into them. Structure, not content.
  function classifyField(el) {
    const auto = (el.getAttribute("autocomplete") || "").toLowerCase();
    const probe = `${el.name || ""} ${el.id || ""} ${el.getAttribute("placeholder") || ""}`.toLowerCase();

    if (auto.startsWith("cc-") || /card.?number|credit.?card|\bcvv\b|\bcvc\b|security.?code/i.test(probe)) {
      return "financial";
    }
    if (/\bssn\b|social.?security|routing.?number|\biban\b/i.test(probe)) {
      return "personal-id";
    }
    return null;
  }

  function detectInsecureForms() {
    const warnings = [];
    const isHttps = location.protocol === "https:";

    document.querySelectorAll("form").forEach(form => {
      const hasPassword = !!form.querySelector('input[type="password"]');
      const fieldKinds = new Set(
        [...form.querySelectorAll("input")].map(classifyField).filter(Boolean)
      );

      if (!hasPassword && fieldKinds.size === 0) return; // nothing sensitive on this form

      if (hasPassword && !isHttps) {
        warnings.push("A password field exists on this page, but the page itself isn't served over HTTPS.");
      }

      const action = form.getAttribute("action");
      if (!action) return;
      try {
        const actionUrl = new URL(action, location.href);
        const crossDomain = actionUrl.hostname !== location.hostname;

        if (crossDomain && hasPassword) {
          warnings.push(`A form with a password field submits to a different domain (${actionUrl.hostname}) than the page you're on.`);
        }
        if (crossDomain && fieldKinds.has("financial") && !isKnownPaymentProcessor(actionUrl.hostname)) {
          warnings.push(`A form with what looks like a payment field submits to ${actionUrl.hostname}, which isn't a recognized payment processor.`);
        }
        if (crossDomain && fieldKinds.has("personal-id")) {
          warnings.push(`A form with what looks like a personal ID field (SSN/routing number/similar) submits to a different domain (${actionUrl.hostname}).`);
        }
        if (!crossDomain && isHttps && actionUrl.protocol !== "https:" && (hasPassword || fieldKinds.size > 0)) {
          warnings.push("A form asking for sensitive information submits over plain HTTP even though the page is HTTPS.");
        }
      } catch {
        // relative/invalid action - nothing meaningful to flag
      }
    });

    return [...new Set(warnings)];
  }

  function report() {
    const stack = detectStack();
    stack.formWarnings = detectInsecureForms();
    window.postMessage({ type: "PRIVACY_GUARD_STACK_REPORT", details: stack }, "*");
  }

  // Give framework/analytics scripts a moment to set their globals before checking -
  // many are loaded async or deferred, so checking immediately at load would miss them.
  if (document.readyState === "complete") {
    setTimeout(report, 800);
  } else {
    window.addEventListener("load", () => setTimeout(report, 800));
  }
})();
