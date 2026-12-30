import fs from "node:fs";
import http from "node:http";
import { once } from "node:events";
import { chromium } from "playwright";

const manifest = JSON.parse(fs.readFileSync("web/libp2p-browser-bootstrap.json", "utf8"));
const relaySeeds = JSON.parse(fs.readFileSync("web/libp2p-relay-seeds.json", "utf8"));
const bundle = fs.readFileSync("web/libp2p-browser.bundle.js");
const probe = fs.readFileSync("web/libp2p-browser-probe.js");
const html = "<!doctype html><html><head><meta charset='utf-8'></head><body><script src='/libp2p-browser.bundle.js'></script><script src='/libp2p-browser-probe.js'></script></body></html>";
const server = http.createServer((request, response) => {
  const path = new URL(request.url, "http://127.0.0.1").pathname;
  response.writeHead(200, {
    "content-type": path.endsWith(".js") ? "text/javascript; charset=utf-8" :
      path.endsWith(".json") ? "application/json; charset=utf-8" : "text/html; charset=utf-8",
    "cache-control": "no-store"
  });
  if (path === "/libp2p-browser.bundle.js") response.end(bundle);
  else if (path === "/libp2p-browser-probe.js") response.end(probe);
  else if (path === "/libp2p-browser-bootstrap.json") response.end(JSON.stringify(manifest));
  else if (path === "/libp2p-relay-seeds.json") response.end(JSON.stringify(relaySeeds));
  else response.end(html);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const browser = await chromium.launch({headless:true});
const context = await browser.newContext();
const page = await context.newPage();
const diagnostics = [];
page.on("console", message => diagnostics.push({type:"console",text:message.text()}));
page.on("pageerror", error => diagnostics.push({type:"pageerror",text:error.message}));

try {
  await page.goto("http://127.0.0.1:" + server.address().port);
  const result = await page.evaluate(async () => {
    const runtimeReady = Boolean(window.IAOGPT_LIBP2P_BROWSER?.createNode);
    const probeReady = Boolean(window.IAOGPTBrowserLibp2pProbe?.probe);
    const webTransportAvailable = typeof window.WebTransport === "function";
    const webSocketsAvailable = typeof window.WebSocket === "function";
    const response = await fetch("/libp2p-browser-bootstrap.json", {cache:"no-store"});
    const bootstrap = await response.json();
    const seedResponse = await fetch("/libp2p-relay-seeds.json", {cache:"no-store"});
    const seeds = await seedResponse.json();
    const now = Date.now();
    const bootstrapExpiresAt = Date.parse(bootstrap.expiresAt);
    const sourceObservedAt = Date.parse(bootstrap.source?.observedAt);
    if (!bootstrap.source?.reportSha256 || !/^[a-f0-9]{64}$/.test(bootstrap.source.reportSha256) ||
        !Array.isArray(bootstrap.candidates) ||
        !Number.isFinite(bootstrapExpiresAt) || bootstrapExpiresAt <= now ||
        !Number.isFinite(sourceObservedAt) || sourceObservedAt > now ||
        now - sourceObservedAt > 24 * 60 * 60 * 1000) {
      throw new Error("BROWSER_LIBP2P_BOOTSTRAP_EXPIRED_OR_UNVERIFIED");
    }
    if (!runtimeReady || !probeReady || (!webTransportAvailable && !webSocketsAvailable)) {
      return {result:"FAILED",runtimeReady,probeReady,webTransportAvailable,webSocketsAvailable,reason:"BROWSER_LIBP2P_RUNTIME_UNAVAILABLE"};
    }
    const isFreshEvidenceCandidate = candidate =>
      typeof candidate.peerId === "string" && typeof candidate.multiaddr === "string" &&
      Number.isFinite(Date.parse(candidate.expiresAt)) && Date.parse(candidate.expiresAt) > now &&
      candidate.sourceReportSha256 === bootstrap.source.reportSha256;
    const freshBootstrapCandidates = bootstrap.candidates.filter(isFreshEvidenceCandidate);
    const freshSeeds = (seeds.candidates || []).filter(isFreshEvidenceCandidate);
    const candidates = [...freshBootstrapCandidates, ...freshSeeds];
    const uniqueCandidates = [...new Map(candidates.map(candidate => [candidate.peerId, candidate])).values()];
    if (!uniqueCandidates.length) throw new Error("NO_FRESH_AUTHENTICATED_DISCOVERY_CANDIDATES");
    const report = await window.IAOGPTBrowserLibp2pProbe.probe(uniqueCandidates,{timeoutMs:45000});
    return {...report,source:bootstrap.source,expiresAt:bootstrap.expiresAt,seedCandidateCount:(seeds.candidates || []).length};
  });
  const summary = {
    ...result,
    discoveryOnly:true,
    enrollmentPerformed:false,
    applicationMessagesSent:false,
    observedAt:new Date().toISOString()
  };
  fs.mkdirSync("artifacts/browser-libp2p",{recursive:true});
  fs.writeFileSync("artifacts/browser-libp2p/summary.json",JSON.stringify(summary,null,2));
  fs.writeFileSync("artifacts/browser-libp2p/diagnostics.json",JSON.stringify(diagnostics,null,2));
  console.log("IAOGPT_BROWSER_WEBTRANSPORT_PROBE " + JSON.stringify(summary));
  if (summary.result !== "PASS" || !summary.relayReservationEstablished) throw new Error("NO_PUBLIC_CIRCUIT_RELAY_RESERVATION:" + JSON.stringify(summary));
} catch(error) {
  fs.mkdirSync("artifacts/browser-libp2p",{recursive:true});
  fs.writeFileSync("artifacts/browser-libp2p/failure.txt",String(error?.stack || error));
  fs.writeFileSync("artifacts/browser-libp2p/diagnostics.json",JSON.stringify(diagnostics,null,2));
  throw error;
} finally {
  await context.close();
  await browser.close();
  server.close();
}
