import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import { once } from "node:events";
import { chromium } from "playwright";

const hostless = fs.readFileSync("web/hostless-federation.js");
const nostr = fs.readFileSync("web/nostr-signaling.js");
const nostrBundle = fs.readFileSync("web/nostr-tools.bundle.js");
const html = "<!doctype html><html><head><meta charset='utf-8'></head><body><script src='/nostr-tools.bundle.js'></script><script src='/nostr-signaling.js'></script><script src='/hostless-federation.js'></script></body></html>";
const server = http.createServer((request, response) => {
  const path = new URL(request.url, "http://127.0.0.1").pathname;
  response.writeHead(200, { "content-type": path.endsWith(".js") ? "text/javascript; charset=utf-8" : "text/html; charset=utf-8", "cache-control": "no-store" });
  if (path === "/nostr-tools.bundle.js") response.end(nostrBundle);
  else if (path === "/nostr-signaling.js") response.end(nostr);
  else if (path === "/hostless-federation.js") response.end(hostless);
  else response.end(html);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const browser = await chromium.launch({ headless: true, args: ["--disable-features=WebRtcHideLocalIpsWithMdns"] });
const context = await browser.newContext();
const page = await context.newPage();
const logs = [];
page.on("console", message => logs.push({type:"console", text:message.text()}));
page.on("pageerror", error => logs.push({type:"pageerror", text:error.message}));
const room = process.env.IAO_NOSTR_E2E_ROOM;
const slot = process.env.IAO_NOSTR_E2E_SLOT;
const runnerOS = process.env.RUNNER_OS || process.platform;
const runnerImage = process.env.IAO_NOSTR_E2E_RUNNER_IMAGE || "local";
const hostId = os.hostname();
if (!room || !slot) throw new Error("NOSTR_E2E_COORDINATION_ENV_MISSING");

try {
  await page.goto("http://127.0.0.1:" + server.address().port);
  await page.evaluate(() => { window.__events = []; });
  const bundleStatus = await page.evaluate(() => ({
    toolsLoaded: Boolean(window.IAOGPT_NOSTR_TOOLS),
    toolNames: Object.keys(window.IAOGPT_NOSTR_TOOLS || {}),
    hasNip44V2: typeof window.IAOGPT_NOSTR_TOOLS?.nip44?.v2?.encrypt === "function",
    hasSimplePool: typeof window.IAOGPT_NOSTR_TOOLS?.SimplePool === "function",
    signalingClassLoaded: typeof window.IAOGPTNostrSignaling === "function"
  }));
  logs.push({type:"bundle-status", bundleStatus});
  const started = await page.evaluate(async roomId => {
    const identity = await crypto.subtle.generateKey({name:"Ed25519"}, false, ["sign","verify"]);
    const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", identity.publicKey));
    const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
    const peerId = b64(await crypto.subtle.digest("SHA-256", publicBytes));
    const canonical = value => Array.isArray(value) ? "["+value.map(canonical).join(",")+"]" :
      value && typeof value === "object" ? "{"+Object.keys(value).sort().map(k=>JSON.stringify(k)+":"+canonical(value[k])).join(",")+"}" : JSON.stringify(value);
    const issuedAt = Date.now();
    const body = {schema:"IAOGPT_FEDERATION_LOCAL_CONSENT_V1",subjectPeerId:peerId,protocol:"iaogpt-federation-v1",membershipScope:"BASIC",capabilities:["federation.message"],deniedCapabilities:["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"],issuedAt,expiresAt:issuedAt+31536000000,consent:"EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN",trigger:"FIRST_CHAT_SEND"};
    const signature = b64(await crypto.subtle.sign("Ed25519", identity.privateKey, new TextEncoder().encode(canonical(body))));
    const consentRecord = {body,signature,publicKey:b64(publicBytes),storedAt:issuedAt};
    const node = new window.IAOGPTHostlessFederation({
      roomId,
      onMessage: message => window.__events.push({type:"message", message}),
      onStatus: status => window.__events.push({type:"status", status})
    });
    const result = await node.start(identity, consentRecord);
    window.__node = node;
    return {peerId,result};
  }, room);
  const startupEvents = await page.evaluate(() => window.__events);
  logs.push({type:"started",peerId:started.peerId,result:started.result,startupEvents});
  if (started.result.globalDiscoveryActive !== true) {
    throw new Error("NOSTR_GLOBAL_DISCOVERY_NOT_ACTIVE:" + JSON.stringify({bundleStatus,startupEvents,result:started.result}));
  }

  const waitFor = async (predicate, label, timeout = 240000) => {
    const startedAt = Date.now();
    while (Date.now() - startedAt < timeout) {
      const events = await page.evaluate(() => window.__events);
      if (predicate(events)) return events;
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    throw new Error("TIMEOUT_" + label + ":" + JSON.stringify(await page.evaluate(() => window.__events)));
  };

  const authenticated = await waitFor(events =>
    events.some(event => event.type === "status" && event.status.state === "PEER_AUTHENTICATED" &&
      event.status.peerId !== started.peerId),
    "CROSS_RUNNER_PEER_AUTHENTICATION"
  );
  const authEvent = authenticated.find(event =>
    event.type === "status" && event.status.state === "PEER_AUTHENTICATED" &&
    event.status.peerId !== started.peerId
  );
  const remotePeerId = authEvent.status.peerId;
  const sent = await page.evaluate(() => window.__node.send({
    schema:"IAOGPT_CHAT_MESSAGE_V1",
    content:"iaogpt-cross-runner-" + crypto.randomUUID(),
    nonce:crypto.randomUUID()
  }));
  const receivedEvents = await waitFor(events =>
    events.some(event => event.type === "message" && event.message.peerId === remotePeerId),
    "CROSS_RUNNER_SIGNED_MESSAGE"
  );
  const received = receivedEvents.find(event => event.type === "message" && event.message.peerId === remotePeerId);
  if (!received?.message?.id) throw new Error("CROSS_RUNNER_MESSAGE_ID_MISSING");

  const summary = {
    result:"PASS",
    slot,
    runnerOS,
    runnerImage,
    hostId,
    room,
    peerId:started.peerId,
    remotePeerId,
    nostrRelayCount:started.result.nostrRelayCount,
    acceptedRelays:started.result.nostrAcceptedRelays,
    globalDiscoveryActive:started.result.globalDiscoveryActive,
    mutualEd25519Authentication:true,
    bilateralBasicConsent:true,
    applicationTransport:"direct WebRTC DataChannel",
    signaling:"NIP-01 ephemeral events; NIP-44 encrypted SDP/ICE",
    sentMessageId:sent.id,
    receivedMessageId:received.message.id,
    receivedFromPeerId:received.message.peerId,
    observedAt:new Date().toISOString()
  };
  fs.mkdirSync("artifacts/browser-nostr", {recursive:true});
  fs.writeFileSync("artifacts/browser-nostr/summary.json", JSON.stringify(summary,null,2));
  fs.writeFileSync("artifacts/browser-nostr/logs.json", JSON.stringify(logs,null,2));
  console.log("IAOGPT_CROSS_RUNNER_BROWSER_PEER_PASS " + JSON.stringify(summary));
} catch (error) {
  fs.mkdirSync("artifacts/browser-nostr", {recursive:true});
  fs.writeFileSync("artifacts/browser-nostr/failure.txt", String(error?.stack || error));
  const runtimeEvents = await page.evaluate(() => window.__events).catch(() => []);
  logs.push({type:"runtime-events-on-failure",events:runtimeEvents});
  fs.writeFileSync("artifacts/browser-nostr/logs.json", JSON.stringify(logs,null,2));
  throw error;
} finally {
  await page.evaluate(() => window.__node?.close()).catch(() => {});
  await context.close();
  await browser.close();
  server.close();
}
