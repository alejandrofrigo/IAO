"use strict";
const CACHE_PREFIX = "iaogpt-chat-shell-";
const CACHE = CACHE_PREFIX + "v18";
const SHELL = [
  "./iaogpt-gpt.html",
  "./iaogpt-gpt.js",
  "./iaogpt-model-manifest.json",
  "./iao-transformers.bundle.js",
  "./onnxruntime/manifest.json",
  "./hostless-federation.js",
  "./libp2p-browser.bundle.js",
  "./nostr-signaling.js",
  "./p2p-artifact-transfer.js",
  "./nostr-tools.bundle.js",
  "./federation-bootstrap.json",
  "./libp2p-browser-bootstrap.json",
  "./libp2p-relay-seeds.json",
  "./manifest.webmanifest"
];

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE)
      .then(async cache => {
        await cache.addAll(SHELL);
        const response = await cache.match("./onnxruntime/manifest.json");
        if (!response) throw new Error("IAOGPT_ONNX_RUNTIME_MANIFEST_MISSING");
        const manifest = await response.json();
        if (manifest?.schema !== "IAOGPT_ONNX_RUNTIME_ASSETS_V1" || !Array.isArray(manifest.files) || !manifest.files.length) {
          throw new Error("IAOGPT_ONNX_RUNTIME_MANIFEST_INVALID");
        }
        await cache.addAll(manifest.files);
      })
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(
        keys
          .filter(key => key.startsWith(CACHE_PREFIX) && key !== CACHE)
          .map(key => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

async function networkFirst(request, fallbackUrl) {
  const cache = await caches.open(CACHE);
  try {
    const response = await fetch(request);
    if (response.ok && response.type === "basic") {
      await cache.put(new Request(request.url), response.clone());
    }
    return response;
  } catch (error) {
    return (await cache.match(new Request(request.url))) ||
      (fallbackUrl ? await cache.match(fallbackUrl) : null) ||
      Promise.reject(error);
  }
}

async function staleWhileRevalidate(request) {
  const cache = await caches.open(CACHE);
  const cached = await cache.match(request);
  const update = fetch(request).then(response => {
    if (response.ok && response.type === "basic") {
      cache.put(request, response.clone()).catch(() => {});
    }
    return response;
  }).catch(() => null);
  if (cached) {
    update.catch(() => {});
    return cached;
  }
  const response = await update;
  if (response) return response;
  throw new Error("IAOGPT_ASSET_UNAVAILABLE");
}

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || url.pathname.includes("/v1/")) return;

  if (request.mode === "navigate") {
    event.respondWith(networkFirst(request, "./iaogpt-gpt.html"));
    return;
  }

  if (url.pathname.endsWith("/federation-bootstrap.json")) {
    event.respondWith(networkFirst(request));
    return;
  }

  if (["script", "style", "worker"].includes(request.destination) ||
      /\.(?:html|js|css|webmanifest)$/.test(url.pathname)) {
    event.respondWith(staleWhileRevalidate(request));
  }
});
