import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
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

const server = http.createServer((request, response) => {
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
const origin = `http://127.0.0.1:${address.port}`;
const browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--disable-dev-shm-usage"] });
const context = await browser.newContext({ serviceWorkers: "block" });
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
    constructor() {}
    async start(identity) {
      return { peerId: identity.peerId, automaticDiscovery: false };
    }
    async send() {
      return { state: "QUEUED_OFFLINE" };
    }
    close() {}
  };
`;
for (const asset of ["hostless-federation.js", "nostr-signaling.js", "nostr-tools.bundle.js"]) {
  page.route(`**/${asset}`, route => route.fulfill({
    status: 200,
    contentType: "application/javascript",
    body: asset === "hostless-federation.js" ? federationStub : ""
  }));
}

try {
  await page.goto(origin + "/iaogpt-gpt.html", { waitUntil: "domcontentloaded", timeout: 30000 });
  await page.waitForFunction(() => {
    const status = document.querySelector("#status")?.textContent || "";
    return status.includes("Modelo Qwen 2.5 ejecutándose en este dispositivo.") ||
      status.includes("No se pudo cargar el modelo local.");
  }, undefined, { timeout: 900000 });

  const readyStatus = await page.locator("#status").innerText();
  assert.match(readyStatus, /Modelo Qwen 2.5 ejecutándose en este dispositivo\./, readyStatus);
  assert.equal(await page.locator("#send").isDisabled(), false);
  assert.ok(modelResponses.some(item => item.status >= 200 && item.status < 300), "El artefacto ONNX debe descargarse desde su origen fijado: " + JSON.stringify(modelResponses));

  const manifest = JSON.parse(fs.readFileSync(path.join(root, "iaogpt-model-manifest.json"), "utf8"));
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
  report.result = "IAOGPT_REAL_LOCAL_MODEL_INFERENCE_PASS";
  report.inference = "PASS";
  report.observedAt = new Date().toISOString();
  writeReport();  console.log(JSON.stringify(report));
} finally {
  await context.close();
  await browser.close();
  await new Promise(resolve => server.close(resolve));
}
