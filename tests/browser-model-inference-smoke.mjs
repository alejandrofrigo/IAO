import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import os from "node:os";
import { chromium } from "playwright";

const root = path.resolve("web");
const mime = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".css": "text/css; charset=utf-8",
  ".webmanifest": "application/manifest+json"
};

let server = null;
let chatUrl = process.env.IAOGPT_CHAT_URL || null;
let origin;
if (!chatUrl) {
  server = http.createServer((request, response) => {
    try {
      const url = new URL(request.url || "/", "http://127.0.0.1");
      const pathname = url.pathname === "/" ? "/iaogpt-gpt.html" : decodeURIComponent(url.pathname);
      const target = path.resolve(root, "." + pathname);
      if (!target.startsWith(root + path.sep) || !fs.existsSync(target) || !fs.statSync(target).isFile()) {
        response.writeHead(404).end("not found");
        return;
      }
      response.writeHead(200, { "content-type": mime[path.extname(target)] || "application/octet-stream" });
      fs.createReadStream(target).pipe(response);
    } catch {
      response.writeHead(400).end("bad request");
    }
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  origin = `http://127.0.0.1:${address.port}`;
  chatUrl = origin + "/iaogpt-gpt.html";
} else {
  const parsed = new URL(chatUrl);
  if (parsed.protocol !== "https:" || !parsed.pathname.endsWith("/iaogpt-gpt.html")) {
    throw new Error("IAOGPT_CHAT_URL_MUST_BE_HTTPS_PUBLIC_CHAT");
  }
  origin = parsed.origin;
}
const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "iaogpt-model-inference-"));
const context = await chromium.launchPersistentContext(profileDir, {
  headless: true,
  args: ["--no-sandbox", "--disable-dev-shm-usage"],
  serviceWorkers: "block"
});
const page = await context.newPage();
const modelResponses = [];
const pageErrors = [];

page.on("pageerror", error => pageErrors.push(error.message));
page.on("response", response => {
  const request = response.request();
  let requestedUrl = request.url();
  for (let previous = request.redirectedFrom(); previous; previous = previous.redirectedFrom()) {
    requestedUrl = previous.url();
  }
  if (requestedUrl.includes("/onnx/model_quantized.onnx")) {
    modelResponses.push({ status: response.status(), url: response.url(), requestedUrl });
  }
});

const federationStub = `
  window.IAOGPTHostlessFederation = class {
    constructor() {
      this.authenticatedPeers = new Set();
      this.peerId = null;
    }
    async start(identity) {
      this.peerId = identity.peerId;
      return { peerId: identity.peerId, automaticDiscovery: false };
    }
    async send() {
      return { state: "QUEUED_OFFLINE", delivered: 0 };
    }
    async sendBinary() {
      return true;
    }
    close() {}
  };
`;
for (const asset of ["hostless-federation.js", "nostr-signaling.js", "nostr-tools.bundle.js", "libp2p-browser.bundle.js"]) {
  page.route(`**/${asset}`, route => route.fulfill({
    status: 200,
    contentType: "application/javascript",
    body: asset === "hostless-federation.js" ? federationStub : ""
  }));
}

try {
  await page.goto(chatUrl, { waitUntil: "domcontentloaded", timeout: 30000 });
  await page.waitForFunction(() => {
    const status = document.querySelector("#status")?.textContent || "";
    return status.includes("Modelo Qwen 2.5 ejecutándose en este dispositivo.") ||
      status.includes("No se pudo cargar el modelo local.");
  }, undefined, { timeout: 900000 });

  const readyStatus = await page.locator("#status").innerText();
  assert.match(readyStatus, /Modelo Qwen 2.5 ejecutándose en este dispositivo\./, readyStatus);
  assert.equal(await page.locator("#send").isDisabled(), false);
  assert.ok(modelResponses.some(item => item.status >= 200 && item.status < 300), "El artefacto ONNX debe descargarse desde su origen fijado: " + JSON.stringify(modelResponses));

  const manifest = await page.evaluate(async () => {
    const response = await fetch(new URL("./iaogpt-model-manifest.json", location.href), { cache: "no-store" });
    if (!response.ok) throw new Error("MODEL_MANIFEST_HTTP_" + response.status);
    return response.json();
  });
  const report = {
    schema: "IAOGPT_BROWSER_MODEL_INFERENCE_EVIDENCE_V1",
    result: "IAOGPT_MODEL_LOADED_SHA256_VERIFIED",
    runId: process.env.GITHUB_RUN_ID || null,
    commitSha: process.env.GITHUB_SHA || null,
    modelId: manifest.model.id,
    modelRevision: manifest.model.revision,
    artifactSha256: manifest.artifacts.find(item => item.path === "onnx/model_quantized.onnx")?.sha256,
    modelReady: true,
    streamingSha256Verification: "PASSED_BEFORE_INFERENCE",
    inference: "PENDING",
    onnxResponses: modelResponses,
    answer: null,
    readyStatus,
    observedAt: new Date().toISOString()
  };
  fs.mkdirSync("artifacts", { recursive: true });
  const writeReport = () => fs.writeFileSync(
    "artifacts/iaogpt-browser-model-inference.json",
    JSON.stringify(report, null, 2) + "\n"
  );
  writeReport();

  await page.locator("#prompt").fill("Responde únicamente con la palabra HOLA.");
  await page.locator("#send").click();
  await page.waitForFunction(() => {
    const messages = document.querySelector("#messages");
    return messages?.querySelector(".assistant")?.textContent?.trim().length > 0 ||
      messages?.querySelector(".notice")?.textContent?.trim().length > 0;
  }, undefined, { timeout: 300000 });

  const assistantMessage = page.locator("#messages .assistant").last();
  if (await assistantMessage.count() === 0) {
    report.inference = "FAILED";
    report.error = "REAL_MODEL_INFERENCE_FAILED:" + await page.locator("#messages").innerText();
    writeReport();
    throw new Error(report.error);
  }
  const answer = (await assistantMessage.innerText()).trim();
  report.answer = answer;
  report.inference = "GENERATED";
  report.observedAt = new Date().toISOString();
  writeReport();
  assert.ok(answer.length > 0, "El modelo local debe producir una respuesta real.");
  assert.match(answer, /hola/i, "El modelo debe responder al prompt de prueba.");
  assert.equal(pageErrors.length, 0, pageErrors.join("\n"));
  const artifactSha256 = manifest.artifacts.find(item => item.path === "onnx/model_quantized.onnx")?.sha256;
  await page.waitForFunction(() => window.__IAOGPT_MODEL_ARTIFACT_VERIFICATION__?.status === "VERIFIED",
    undefined, { timeout: 30000 }).catch(async () => {
      const diagnostic = await page.evaluate(() => ({
        fetchPath: window.__IAOGPT_MODEL_FETCH_PATH__ || null,
        verification: window.__IAOGPT_MODEL_ARTIFACT_VERIFICATION__ || null,
        cache: window.__IAOGPT_P2P_ARTIFACT_CACHE__ || null,
        cacheStorageAvailable: Boolean(globalThis.caches?.open),
        status: document.querySelector("#status")?.textContent || ""
      }));
      throw new Error("MODEL_ARTIFACT_STREAMING_VERIFICATION_NOT_COMPLETED:" + JSON.stringify(diagnostic));
    });
  await page.waitForFunction(() => ["READY", "FAILED", "UNAVAILABLE"].includes(
    window.__IAOGPT_P2P_ARTIFACT_CACHE__?.status
  ), undefined, { timeout: 180000 }).catch(() => {});
  const p2pArtifactCache = await page.evaluate(async sha256 => {
    const state = window.__IAOGPT_P2P_ARTIFACT_CACHE__ || null;
    const verification = window.__IAOGPT_MODEL_ARTIFACT_VERIFICATION__ || null;
    const fetchPath = window.__IAOGPT_MODEL_FETCH_PATH__ || null;
    const cache = await caches.open("iaogpt-p2p-artifacts-v1");
    const key = new Request(new URL("./__iao_p2p_artifacts__/" + sha256, location.href).href);
    const response = await cache.match(key);
    const db = await new Promise((resolve, reject) => {
      const request = indexedDB.open("iaogpt-federation-invitation-v1", 1);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const record = await new Promise((resolve, reject) => {
      const transaction = db.transaction("identity", "readonly");
      const request = transaction.objectStore("identity").get("p2p-artifact:" + sha256);
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error);
      transaction.oncomplete = () => db.close();
    });
    const cachedSha256 = response?.headers.get("x-iao-verified-sha256") || null;
    const indexedDbSha256 = record?.blob instanceof Blob && record.sha256 === sha256
      ? Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", await record.blob.arrayBuffer())), byte => byte.toString(16).padStart(2, "0")).join("")
      : null;
    return {
      state, verification, fetchPath,
      available: Boolean(response || indexedDbSha256 === sha256),
      verifiedSha256: cachedSha256 || indexedDbSha256,
      storage: state?.storage || (response ? "cache-storage" : record ? "indexeddb" : null)
    };
  }, artifactSha256);
  assert.equal(p2pArtifactCache.verification?.status, "VERIFIED", "El hash del artefacto ONNX debe verificarse antes de inferir: " + JSON.stringify(p2pArtifactCache));
  assert.match(p2pArtifactCache.fetchPath || "", /onnx\/model_quantized\.onnx$/);
  assert.equal(p2pArtifactCache.state?.status, "READY", "El modelo verificado debe quedar disponible para servir a peers P2P: " + JSON.stringify(p2pArtifactCache));
  assert.equal(p2pArtifactCache.available, true);
  assert.equal(p2pArtifactCache.verifiedSha256, artifactSha256);
  report.p2pArtifactCache = { status: "VERIFIED_READY_FOR_P2P_SERVING", sha256: artifactSha256 };
  report.result = "IAOGPT_REAL_LOCAL_MODEL_INFERENCE_PASS";
  report.inference = "PASS";
  report.observedAt = new Date().toISOString();
  writeReport();  console.log(JSON.stringify(report));
} finally {
  await context.close();
  fs.rmSync(profileDir, { recursive: true, force: true });
  if (server?.listening) await new Promise(resolve => server.close(resolve));
}
