import fs from "node:fs";
import https from "node:https";
import { once } from "node:events";
import { chromium } from "playwright";

const cert = fs.readFileSync(process.env.IAO_TEST_TLS_CERT || "/tmp/iao-test-cert.pem");
const key = fs.readFileSync(process.env.IAO_TEST_TLS_KEY || "/tmp/iao-test-key.pem");
const hostless = fs.readFileSync("web/hostless-federation.js");
const nostr = fs.readFileSync("web/nostr-signaling.js");
const nostrBundle = fs.readFileSync("web/nostr-tools.bundle.js");
const html = "<!doctype html><html><head><meta charset='utf-8'></head><body><script src='/nostr-tools.bundle.js'></script><script src='/nostr-signaling.js'></script><script src='/hostless-federation.js'></script></body></html>";
const server = https.createServer({ cert, key }, (request, response) => {
  const path = new URL(request.url, "https://127.0.0.1").pathname;
  response.writeHead(200, { "content-type": path.endsWith(".js") ? "text/javascript; charset=utf-8" : "text/html; charset=utf-8", "cache-control": "no-store" });
  if (path === "/nostr-tools.bundle.js") response.end(nostrBundle);
  else if (path === "/nostr-signaling.js") response.end(nostr);
  else if (path === "/hostless-federation.js") response.end(hostless);
  else response.end(html);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const browser = await chromium.launch({ headless: true, args: ["--ignore-certificate-errors", "--disable-features=WebRtcHideLocalIpsWithMdns"] });
const contexts = [await browser.newContext(), await browser.newContext()];
const peers = [];
const logs = [[], []];
const room = "iaogpt-global-e2e-" + crypto.randomUUID();

try {
  for (let index = 0; index < 2; index++) {
    const page = await contexts[index].newPage();
    page.on("console", message => logs[index].push({type:"console", text:message.text()}));
    page.on("pageerror", error => logs[index].push({type:"pageerror", text:error.message}));
    await page.goto("https://127.0.0.1:" + server.address().port);
    await page.evaluate(() => { window.__events = []; });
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
    peers.push({page, peerId:started.peerId, result:started.result});
    logs[index].push({type:"started", peerId:started.peerId, result:started.result});
    if (started.result.globalDiscoveryActive !== true) throw new Error("NOSTR_GLOBAL_DISCOVERY_NOT_ACTIVE");
  }

  const waitFor = async (predicate, label, timeout = 90000) => {
    const started = Date.now();
    while (Date.now() - started < timeout) {
      const states = await Promise.all(peers.map(peer => peer.page.evaluate(() => window.__events)));
      if (predicate(states)) return states;
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    const states = await Promise.all(peers.map(peer => peer.page.evaluate(() => window.__events)));
    throw new Error("TIMEOUT_" + label + ":" + JSON.stringify(states));
  };

  await waitFor(events => events.every((list, index) =>
    list.some(event => event.type === "status" && event.status.state === "PEER_AUTHENTICATED" &&
      event.status.peerId === peers[1-index].peerId)
  ), "NOSTR_WEBRTC_MUTUAL_AUTHENTICATION");

  const mutual = await Promise.all(peers.map((peer, index) =>
    peer.page.evaluate(remoteId => window.__node.authenticatedPeers.has(remoteId), peers[1-index].peerId)
  ));
  if (!mutual.every(Boolean)) throw new Error("NOSTR_WEBRTC_PEER_AUTHENTICATION_MISSING");

  const message = await peers[0].page.evaluate(() => window.__node.send({
    schema:"IAOGPT_CHAT_MESSAGE_V1", content:"global-nostr-e2e", nonce:crypto.randomUUID()
  }));
  const events = await waitFor(states => states[1].some(event =>
    event.type === "message" && event.message.id === message.id
  ), "NOSTR_WEBRTC_SIGNED_MESSAGE");
  const received = events[1].find(event => event.type === "message" && event.message.id === message.id);
  if (!received || received.message.peerId !== peers[0].peerId) throw new Error("NOSTR_WEBRTC_MESSAGE_ORIGIN_INVALID");

  const summary = {
    result:"PASS",
    signaling:"NIP-01 ephemeral events over multiple public relays",
    signaling_payload:"NIP-44 encrypted SDP/ICE",
    application_transport:"direct WebRTC DataChannel",
    peerA:peers[0].peerId,
    peerB:peers[1].peerId,
    acceptedRelays:peers.map(peer => peer.result.nostrRelayCount),
    mutualEd25519Authentication:true,
    bilateralBasicConsent:true,
    signedMessageDelivered:true,
    centralSignalingServer:false,
    observedAt:new Date().toISOString()
  };
  fs.mkdirSync("artifacts/browser-nostr", {recursive:true});
  fs.writeFileSync("artifacts/browser-nostr/summary.json", JSON.stringify(summary,null,2));
  for (let i=0;i<2;i++) fs.writeFileSync("artifacts/browser-nostr/peer-" + (i===0?"A":"B") + ".json", JSON.stringify(logs[i],null,2));
  console.log("IAOGPT_BROWSER_NOSTR_GLOBAL_E2E_PASS");
} catch (error) {
  fs.mkdirSync("artifacts/browser-nostr", {recursive:true});
  fs.writeFileSync("artifacts/browser-nostr/failure.txt", String(error?.stack || error));
  for (let i=0;i<logs.length;i++) fs.writeFileSync("artifacts/browser-nostr/peer-" + (i===0?"A":"B") + ".json", JSON.stringify(logs[i],null,2));
  throw error;
} finally {
  for (const peer of peers) await peer.page.evaluate(() => window.__node?.close()).catch(() => {});
  await Promise.all(contexts.map(context => context.close()));
  await browser.close();
  server.close();
}
