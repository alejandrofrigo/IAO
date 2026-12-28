# IAOGPT public web chat availability

## Objective and honest guarantee boundary

The public chat is a static web application at
`https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html`. The page shell is
served by GitHub Pages. Text generation runs locally in each visitor's browser
with Transformers.js and the quantized
`onnx-community/Qwen2.5-0.5B-Instruct` model. This is not a hosted inference
API and is not a persistent federation peer.

No application can guarantee 100% global availability across arbitrary
Internet, DNS, hosting, device, browser, storage and model-provider failures.
The engineering objective is to remove avoidable single points of failure,
degrade gracefully, measure independent delivery paths, and publish evidence
without overstating what a probe proves.

## Implemented client resilience

- The chat links its web manifest and registers `iao-sw.js` over HTTPS.
- The service worker precaches the chat shell and first-party scripts.
- Navigation uses network-first with a cached chat page as an offline fallback.
- Static first-party scripts use stale-while-revalidate.
- The federation bootstrap is network-first so stale relay or endpoint settings
  are not silently treated as current.
- Service-worker activation deletes only caches with the
  `iaogpt-chat-shell-` prefix and preserves unrelated model caches.
- Transformers.js browser caching is enabled. The browser is asked for
  persistent storage where supported; this request can be denied and stored
  data can later be evicted.
- The model runtime has two module-CDN paths: jsDelivr and esm.sh, each bounded
  by a timeout. WebGPU is attempted when available; WASM is the CPU fallback.
- Online/offline transitions update the status and retry model initialization
  when connectivity returns. A visible retry control is provided after failure.
- After the model runtime and required model assets are cached, local inference
  may continue offline on that device. A first-time visitor still needs network
  access to download them.

## Static delivery fallback

The canonical page is GitHub Pages. The chat also exposes an immutable jsDelivr
snapshot as a manually selectable fallback:

`https://cdn.jsdelivr.net/gh/alejandrofrigo/IAO@6797b30ca81993b2b6e87e3a5cb462bf43970202/web/iaogpt-gpt.html`

The fallback is pinned to a commit rather than a moving branch so its contents
are reproducible. It serves the same repository snapshot through a different
delivery hostname and CDN path. It is not an independent source of truth:
both paths ultimately depend on GitHub repository content. It is also not an
independent inference backend or federation node. Refresh the pin only after a
reviewed release and successful public probes.

## Improved public dependency probes

`.github/workflows/chat-web-availability.yml` now:

- runs on pull requests affecting the chat, on pushes to the default branch,
  on manual dispatch, and on the existing 15-minute schedule after the
  workflow is present on the default branch;
- executes a probe matrix on Linux, Windows and macOS GitHub-hosted runners;
- checks the complete critical asset set (HTML, runtime, service worker,
  manifest and federation bootstrap) on both GitHub Pages and the pinned
  jsDelivr fallback;
- considers static delivery healthy when at least one complete origin serves
  the whole asset set, rather than declaring total outage merely because one
  of the two paths failed;
- checks both Transformers.js module-CDN routes and the Hugging Face model
  repository metadata endpoint, retrying transient failures.

The runner-platform matrix provides different operating-system environments,
not a guarantee of geographically independent regions or networks. GitHub may
place runners in the same or changing locations. A successful run proves only
that the tested URLs answered from that runner at that time. It does not prove
a full model-weight download, successful inference on every device, offline
persistence, 24/7 execution, or external federation connectivity.

The immutable CDN snapshot is a last-known-good release path. It may not
contain unmerged pull-request changes. The Pages path likewise reflects the
published site, not an unmerged branch.

## What remains necessary for stronger availability

1. **Independent hosting origins:** publish the same reviewed release to at
   least two independently operated hosting systems, with separate control
   planes and origin storage. A CDN hostname backed by the same Git repository
   does not satisfy this condition.
2. **Automatic routing and failover:** use health-checked active-active or
   active-passive routing across those origins, with measured DNS/client
   convergence and tested failback. This requires a domain and an authorized
   routing/DNS operator; no paid provider or Cloudflare dependency is enabled
   by this change.
3. **Independent content persistence:** for an IPFS release, pin the same
   content-addressed release on multiple independently operated, continuously
   reachable peers. IPFS content addressing alone does not guarantee persistence;
   unpinned content can be garbage-collected.
4. **Browser-level evidence:** test first-run downloads and actual inference on
   Android Chrome, desktop Chromium, Firefox and Safari where supported;
   test WebGPU failure, WASM fallback, low-memory behavior, storage eviction,
   and offline reload/inference after successful caching.
5. **Federation availability:** publish only authorized native endpoints or
   signaling relays. Demonstrate external connectivity from independent
   networks, two persistent independent operators, signed bilateral admission,
   durable replication, and recovery after loss of the original peer. A browser
   session or an ephemeral CI runner is not a persistent peer.

## Current external blockers

- The federation bootstrap intentionally has empty `native_endpoints` and
  `signaling_urls`. No public native endpoint or WSS relay has been authorized
  and verified. The new chat therefore cannot claim automatic external peer
  admission.
- No independently operated secondary origin with a separate source of truth
  has been authorized or provisioned.
- No multi-operator IPFS pin set or persistent peer set has been evidenced.
- No real phone-native persistent peer, independent replicated quorum, or
  recovery after loss of the source peer has been accredited.
- GitHub Pages is a static host, not a persistent runtime or inference server.
  Its documented usage limits and service terms must be checked against the
  intended deployment; this design does not treat Pages as an SLA-backed
  commercial SaaS host.

## Reporting rule

Report each dimension separately:

- **Static shell:** at least one complete delivery origin passes the probe.
- **Model readiness:** at least one runtime CDN and model metadata endpoint
  respond; actual model download and inference require browser tests.
- **Offline readiness:** only evidenced for a device after cached assets and
  offline inference have been tested there.
- **Federation:** only evidenced by real independent peers and signed external
  protocol exchanges.

Until the independent-origin, browser, and federation evidence exists, report
IAOGPT as having improved fallback paths and monitored dependencies, never as
"100% active worldwide".
