# Privacy & Data Handling

This document exists because the permissions this extension requests are serious ones —
`<all_urls>`, `cookies`, `webRequest`, and (with recording enabled) the ability to capture
full camera/microphone/screen content. It's meant to be checked, not taken on faith, so
every claim below points to exactly where in the code it's enforced.

## Camera, microphone, screen sharing, location — detection

**The extension never has access to the actual data — only to the fact that it was requested.**

`inject.js` runs in the page's own JavaScript context and wraps the browser APIs a site
must call to request these:

- `navigator.mediaDevices.getUserMedia` (camera/mic) — modern API and the legacy/prefixed
  fallbacks (`getUserMedia`, `webkitGetUserMedia`, `mozGetUserMedia`)
- `navigator.mediaDevices.getDisplayMedia` (screen sharing)
- `navigator.geolocation.getCurrentPosition` / `watchPosition` (location)

In the detection path, the wrapper reads only *what type* of access is being requested
(a boolean: is video wanted, is audio wanted), reports that, and then calls the real,
original browser function completely unmodified.

## Saving camera / microphone / screen captures locally — **on by default**

**Read this section: it is the most consequential behaviour in the extension.**

Whenever any website (including embedded iframes) uses your **camera, microphone or screen sharing**, the extension
saves a copy of what that site received **on your own device**. This is a safety feature: you get a local record of
what a site was able to see and hear. It is controlled by the **"Save camera & mic locally"** switch in the popup
(`chrome.storage.local.recordMediaAccess`). **Default: ON** — only an explicit OFF stops it.

- **How:** `inject.js` runs in the page's main world at `document_start` (manifest `"world": "MAIN"`), so it wraps
  `getUserMedia` / `getDisplayMedia` before any page script can keep a reference to the originals. It clones the
  stream and records the clone with `MediaRecorder`. The page always receives its original, untouched stream.
- **Files:** recorded in **30-second segments**, each a complete, playable `.webm` file (video+audio, or audio only),
  named `privacy-guard-capture/<date>_<site>_<video|audio>_<n>.webm` inside your Downloads folder.
- **Nothing is uploaded. Ever.** No network request is made from this path. The content script turns each segment into
  a local blob URL and asks the background worker to pass it to Chrome's download manager (`chrome.downloads`, which is why
  the `downloads` permission is requested). If that fails it falls back to a plain `<a download>`.
- **Stop = flush.** Turning the switch OFF, "Stop sharing", revoked permission, or closing the tab ends the recording
  and the final segment is saved. The camera/mic hardware is always released afterwards.
- **Fails silent, page never breaks.** If `MediaRecorder` is unavailable or the codec is unsupported the page is not
  affected; a `recorded` entry in the Activity log explains the failure. The page is never notified.
- **Only your own device's streams are captured** (what the site receives from your camera/mic/screen), not other
  participants in a call. But your microphone can still pick up other people in the room.

**Risks you must manage.** Files are **not encrypted** beyond your disk encryption. Anyone with access to your Downloads
folder (shared computer, cloud-synced Downloads) can see them. Video calls, telehealth, ID checks and anything else that
uses your camera will be saved. **You are responsible for consent from anyone who can be seen or heard and for
complying with local recording / wiretapping / biometric-privacy law.** Delete the files when you no longer need them,
or switch the feature OFF in the popup.

## Where that detection report goes

`report()` → `window.postMessage()` (same page, same origin) → `content.js` relays it via
`chrome.runtime.sendMessage()`. Without an explicit target extension ID, that API can
*only* reach this extension's own background script — this is a platform guarantee, not
a configuration choice. The payload at every step is the boolean flags above, nothing
else. It's used to show a local browser notification and set a toolbar badge — both of
which display *on your device only* and involve no network request.

## Cookies

Cookie *names*, *domain*, and *security flags* (Secure/HttpOnly/SameSite) are read via
`chrome.cookies.getAll()` to power the Cookies and Cross-site Tracking sections. The raw
cookie **value** is never included in anything sent to the popup:

```js
cookies: cookies.map(c => ({
  name: c.name, domain: c.domain, secure: c.secure, httpOnly: c.httpOnly,
  sameSiteLabel: friendlySameSite(c.sameSite), purpose: guessCookiePurpose(c),
  lifetime: classifyCookieLifetime(c), jwtPayload: tryDecodeJwtPayload(c.value)
  // ^ note: no `value` field
}))
## Link scan & reputation checks — offline

When you open the popup, `inspector-content.js` (page side) reads the `href` and visible text of the `<a>` links on the
current page and checks them locally with `cx-heuristics.js` for: URL shorteners, raw IP addresses, punycode domains,
lookalikes of your protected sites, and link text that names a different domain than the link goes to. The result is
returned only to the popup that asked (`chrome.tabs.sendMessage`). **No network request is made, nothing is stored,
and nothing is sent to any server.** The popup's "Reputation" panel uses the same offline heuristics plus the phishing
signals already collected by the extension; it does not look up domain age, blocklists or hosting location.
