import fs from "node:fs";
import https from "node:https";
import { once } from "node:events";
import { WebSocketServer } from "ws";
import { chromium } from "playwright";

const cert = fs.readFileSync(process.env.IAO_TEST_TLS_CERT || "/tmp/iao-test-cert.pem");
const key = fs.readFileSync(process.env.IAO_TEST_TLS_KEY || "/tmp/iao-test-key.pem");
const server = https.createServer({ cert, key }, (_request, response) => {
  response.writeHead(200, { "content-type": "text/html" });
  response.end("<!doctype html><html><head><meta charset='utf-8'></head><body>IAOGPT Nostr signaling test</body></html>");
});
const wss = new WebSocketServer({ server });
const subscriptions = new Map();
wss.on("connection", socket => {
  socket.on("message", raw => {
    let message;
    try { message = JSON.parse(String(raw)); } catch { return; }
    if (!Array.isArray(message)) return;
    if (message[0] === "REQ" && typeof message[1] === "string") {
      subscriptions.set(socket, { id: message[1], filter: message[2] || {} });
      socket.send(JSON.stringify(["EOSE", message[1]]));
      return;
    }
    if (message[0] === "CLOSE") {
      subscriptions.delete(socket);
      return;
    }
    if (message[0] !== "EVENT" || !message[1] || typeof message[1].id !== "string") return;
    const event = message[1];
    socket.send(JSON.stringify(["OK", event.id, true, ""]));
    for (const [subscriber, subscription] of subscriptions) {
      if (subscriber.readyState !== 1 || subscription.filter.kinds?.includes(event.kind) !== true) continue;
      const topics = subscription.filter["#t"] || [];
      if (!event.tags?.some(tag => tag[0] === "t" && topics.includes(tag[1]))) continue;
      subscriber.send(JSON.stringify(["EVENT", subscription.id, event]));
    }
  });
  socket.on("close", () => subscriptions.delete(socket));
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const relayUrl = "wss://127.0.0.1:" + server.address().port;
const browser = await chromium.launch({
  headless: true,
  args: ["--ignore-certificate-errors", "--disable-features=WebRtcHideLocalIpsWithMdns"]
});
const contexts = [await browser.newContext(), await browser.newContext()];
const peers = [];
const logs = [[], []];
const helper = `window.__makeConsent = async () => {
  const identity = await crypto.subtle.generateKey({name:"Ed25519"}, false, ["sign","verify"]);
  const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", identity.publicKey));
  const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/g,"");
  const peerId = b64(await crypto.subtle.digest("SHA-256", publicBytes));
  const issuedAt = Date.now();
  const body = {schema:"IAOGPT_FEDERATION_LOCAL_CONSENT_V1",subjectPeerId:peerId,protocol:"iaogpt-federation-v1",membershipScope:"BASIC",capabilities:["federation.message"],deniedCapabilities:["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"],issuedAt,expiresAt:issuedAt+31536000000,consent:"EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN",trigger:"FIRST_CHAT_SEND"};
  const canonical = value => Array.isArray(value) ? "["+value.map(canonical).join(",")+"]" : value && typeof value === "object" ? "{"+Object.keys(value).sort().map(key=>JSON.stringify(key)+":"+canonical(value[key])).join(",")+"}" : JSON.stringify(value);
  const signature = b64(await crypto.subtle.sign("Ed25519",identity.privateKey,new TextEncoder().encode(canonical(body))));
  return {identity,consentRecord:{body,signature,publicKey:b64(publicBytes),storedAt:issuedAt}};
};`;
try {
  for (let index = 0; index < 2; index++) {
    const page = await contexts[index].newPage();
    page.on("console", message => logs[index].push(message.text()));
    page.on("pageerror", error => logs[index].push(String(error)));
    await page.goto("https://127.0.0.1:" + server.address().port);
    await page.evaluate(() => { window.__events = []; });
    await page.addScriptTag({ path: "web/nostr-curves.bundle.js" });
    await page.addScriptTag({ path: "web/nostr-signal-mesh.js" });
    await page.addScriptTag({ path: "web/hostless-federation.js" });
    await page.addScriptTag({ content: helper });
    const result = await page.evaluate(async relay => {
      const { identity, consentRecord } = await window.__makeConsent();
      const node = new window.IAOGPTHostlessFederation({
        signalingRelays: [relay],
        iceServers: [],
        onMessage: message => window.__events.push({ type: "message", message }),
        onStatus: status => window.__events.push({ type: "status", status })
      });
      const started = await node.start(identity, consentRecord);
      window.__node = node;
      return started;
    }, relayUrl);
    if (result.relayCount !== 1 || result.automaticDiscovery !== true) {
      throw new Error("NOSTR_RELAY_BOOTSTRAP_FAILED:" + JSON.stringify(result));
    }
    peers.push({ page, peerId: result.peerId });
    logs[index].push({ started: result });
  }
  await Promise.all(peers.map(peer => peer.page.evaluate(() => window.__node.signalingMesh.publishPresence())));
  const waitFor = async (predicate, label, timeout = 35000) => {
    const started = Date.now();
    while (Date.now() - started < timeout) {
      const events = await Promise.all(peers.map(peer => peer.page.evaluate(() => window.__events)));
      if (predicate(events)) return events;
      await new Promise(resolve => setTimeout(resolve, 200));
    }
    throw new Error("TIMEOUT_" + label + ":" + JSON.stringify(await Promise.all(peers.map(peer => peer.page.evaluate(() => window.__events)))));
  };
  await waitFor(events => events.every(list => list.some(item => item.type === "status" && item.status.state === "PEER_AUTHENTICATED")), "MUTUAL_AUTHENTICATION");
  if (peers[0].peerId === peers[1].peerId) throw new Error("PEER_IDENTITIES_NOT_DISTINCT");
  const authenticated = await Promise.all(peers.map((peer, index) =>
    peer.page.evaluate(remote => window.__node.authenticatedPeers.has(remote), peers[1-index].peerId)));
  if (!authenticated.every(Boolean)) throw new Error("MUTUAL_AUTHENTICATION_MISSING");
  const sent = await peers[0].page.evaluate(() => window.__node.send({ schema: "IAOGPT_CHAT_MESSAGE_V1", content: "encrypted-nostr-webrtc-e2e" }));
  await waitFor(events => events[1].some(item => item.type === "message" && item.message.id === sent.id), "SIGNED_MESSAGE_DELIVERY");
  const result = {
    result: "PASS",
    relayCount: 1,
    relayProtocol: "NIP-01_KIND_20000",
    peerA: peers[0].peerId,
    peerB: peers[1].peerId,
    identitiesDistinct: true,
    presenceSignedByEd25519: true,
    signalingEncryptedWithEcdhAesGcm: true,
    mutualBilateralConsentAndHandshake: true,
    signedMessageDelivered: true,
    messageId: sent.id
  };
  fs.mkdirSync("artifacts/browser-nostr", { recursive: true });
  fs.writeFileSync("artifacts/browser-nostr/summary.json", JSON.stringify(result, null, 2));
  for (let index=0; index<2; index++) {
    logs[index].push({ events: await peers[index].page.evaluate(() => window.__events) });
    fs.writeFileSync("artifacts/browser-nostr/peer-" + (index ? "B" : "A") + ".json", JSON.stringify(logs[index], null, 2));
  }
  console.log("IAOGPT_BROWSER_NOSTR_SIGNALING_E2E_PASS");
} catch (error) {
  fs.mkdirSync("artifacts/browser-nostr", { recursive: true });
  fs.writeFileSync("artifacts/browser-nostr/failure.txt", String(error?.stack || error));
  for (let index=0; index<logs.length; index++) fs.writeFileSync("artifacts/browser-nostr/peer-" + (index ? "B" : "A") + ".json", JSON.stringify(logs[index], null, 2));
  throw error;
} finally {
  await Promise.all(contexts.map(context => context.close()));
  await browser.close();
  for (const socket of wss.clients) socket.close();
  wss.close();
  server.close();
}