import fs from "node:fs";
import http from "node:http";
import { once } from "node:events";
import { chromium } from "playwright";

const manifest = JSON.parse(fs.readFileSync("web/libp2p-browser-bootstrap.json", "utf8"));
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
    if (!bootstrap.source?.reportSha256 || !Array.isArray(bootstrap.candidates) ||
        !Number.isFinite(Date.parse(bootstrap.expiresAt)) || Date.now() >= Date.parse(bootstrap.expiresAt) ||
        Date.now() - Date.parse(bootstrap.source.observedAt) > 24 * 60 * 60 * 1000) {
      throw new Error("BROWSER_LIBP2P_BOOTSTRAP_EXPIRED_OR_UNVERIFIED");
    }
    if (!runtimeReady || !probeReady || (!webTransportAvailable && !webSocketsAvailable)) {
      return {result:"FAILED",runtimeReady,probeReady,webTransportAvailable,webSocketsAvailable,reason:"BROWSER_LIBP2P_RUNTIME_UNAVAILABLE"};
    }
    const report = await window.IAOGPTBrowserLibp2pProbe.probe(bootstrap.candidates,{timeoutMs:45000});
    return {...report,source:bootstrap.source,expiresAt:bootstrap.expiresAt};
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
