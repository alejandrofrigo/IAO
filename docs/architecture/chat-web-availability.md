# IAOGPT public web chat availability

## Objective and truthful service boundary

The public chat is a static web application at
`https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html`. The page shell is
served by GitHub Pages. Text generation is performed locally in each visitor's
browser with Transformers.js and the quantized
`onnx-community/Qwen2.5-0.5B-Instruct` model. This is not a hosted inference
API and does not require a central chat server.

No single static host, browser, CDN, model repository, DNS provider, or Internet
connection can guarantee 100% global availability. The honest target is:
(1) make the static shell resilient, (2) load the model through more than one
runtime CDN, (3) retain the downloaded model in browser storage, (4) recover
from offline/online transitions, and (5) continuously measure the public URL.

## Implemented in the web client

- The chat links its web manifest and registers `iao-sw.js` over HTTPS.
- The service worker precaches the chat shell and its first-party scripts.
- Navigation uses network-first with the cached chat page as an offline fallback.
- Static first-party scripts use stale-while-revalidate.
- The federation bootstrap is network-first so stale relay or endpoint settings
  are not silently treated as current.
- Service-worker activation deletes only old caches with the
  `iaogpt-chat-shell-` prefix. It deliberately preserves unrelated Cache API
  stores, including Transformers.js model cache.
- Transformers.js browser caching is explicitly enabled. The browser is asked
  for persistent storage where supported; the browser may decline or later
  evict storage.
- The model runtime tries jsDelivr first and esm.sh as a secondary module CDN.
- WebGPU is attempted when exposed by the browser; WASM is the CPU fallback.
- Online/offline events update the status and retry model initialization when
  connectivity returns. A visible retry control is provided after startup
  failure.

## Secondary web delivery path

The chat exposes a second static delivery URL through jsDelivr's GitHub CDN,
pinned to an immutable repository commit:

`https://cdn.jsdelivr.net/gh/alejandrofrigo/IAO@f45f58d3a3d50dfb543e06475ab43b2cebb93fba/web/iaogpt-gpt.html`

The new chat header and share action expose this fallback. It serves a pinned
snapshot of the same repository, so relative scripts and assets resolve from
the CDN path without a separate application backend. The snapshot is
deliberately immutable for reproducibility; update the pinned SHA after a
reviewed release.

This is a separate delivery hostname and CDN network, not an independent source
of truth: it still depends on the public GitHub repository being available to
jsDelivr, and it does not create a second inference backend or federation node.
The primary Pages URL remains canonical. Do not claim global 100% uptime.

## Monitoring

`.github/workflows/chat-web-availability.yml` probes the public Pages HTML, runtime, service worker, manifest and federation
bootstrap, plus the pinned CDN mirror's HTML, runtime, federation scripts and
service worker, every 15 minutes
after the workflow is present on the default branch. It retries transient HTTP
failures and fails the run if any required resource is unavailable or
incomplete.

This is external synthetic monitoring, not an uptime guarantee. GitHub Actions
scheduled runs can be delayed, and a passing probe only proves those HTTP
resources answered from that runner at that time. It does not prove model
inference on every device, federation connectivity, or 24/7 execution.

## Known limits and operational risks

- A first-time visitor needs network access to fetch the JavaScript runtime and
  model weights. Browser inference can work offline only after the runtime and
  required model assets are present in that browser's caches.
- Browser storage is quota-managed and may be evicted. The persistent-storage
  request is advisory, not a guarantee.
- WebGPU support varies by browser/device; WASM is the compatibility fallback
  but may be slow or exceed memory limits on low-end phones.
- GitHub Pages is a static host, not an inference backend or persistent peer.
  Its published-site limits include a 1 GB site-size ceiling, a soft 100 GB
  monthly bandwidth limit and possible rate limiting. GitHub also states Pages
  is not intended as free hosting for a site primarily providing commercial
  SaaS. Confirm the project's intended use against current GitHub terms.
- The current public federation bootstrap intentionally contains no authorized
  native API endpoints and no WSS signaling relay. This does not prevent local
  chat inference, but it prevents automatic external peer discovery/admission.
- A service worker cannot make an unavailable origin globally reachable. True
  multi-origin availability requires independently operated mirrors and
  integrity-checked release artifacts; no mirror should be enabled without
  authorization and verification.

## Evidence required before claiming full availability

1. A successful deployment of this exact commit to the public Pages URL.
2. Repeated independent HTTP probes from multiple networks and regions.
3. Browser tests on Android Chrome, desktop Chromium, Firefox and Safari where
   supported, including WebGPU failure and WASM fallback.
4. A first-run model download test and a subsequent offline reload/inference
   test on the same device.
5. Storage-eviction and low-memory tests.
6. A documented recovery procedure for Pages/CDN/model-host outages.
7. Separate external peer tests before making any federation claims.

Until all seven are evidenced, report the chat as resiliently served and locally
inferencing where supported, not "100% active worldwide".
