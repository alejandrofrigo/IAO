import fs from "node:fs";
import https from "node:https";
import { once } from "node:events";
import { WebSocketServer } from "ws";
import { chromium } from "playwright";

const cert = fs.readFileSync(process.env.IAO_TEST_TLS_CERT || "/tmp/iao-test-cert.pem");
const key = fs.readFileSync(process.env.IAO_TEST_TLS_KEY || "/tmp/iao-test-key.pem");
const servers = [];
const relays = [];
function attachRelay() {
  const rooms = new Map();
  const server = https.createServer({ cert, key });
  server.on("request", (_request, response) => { response.writeHead(200, { "content-type": "text/plain" }); response.end("IAOGPT browser federation E2E relay"); });
  const wss = new WebSocketServer({ server });
  wss.on("connection", socket => {
  let room = null;
  let peer = null;
  socket.on("message", raw => {
    let msg;
    try { msg = JSON.parse(String(raw)); } catch { return; }
    if (msg.type === "join") {
      room = msg.room; peer = msg.peerId;
      if (!rooms.has(room)) rooms.set(room, new Map());
      const members = rooms.get(room);
      for (const [other, otherPeerId] of members) {
        if (other.readyState === 1) {
          other.send(JSON.stringify({ type: "peer_join", room, peerId: peer }));
          socket.send(JSON.stringify({ type: "peer_join", room, peerId: otherPeerId }));
        }
      }
      members.set(socket, peer);
      return;
    }
    if (msg.type === "signal" && room && msg.room === room) {
      for (const [other] of rooms.get(room) || []) {
        if (other !== socket && other.readyState === 1) other.send(JSON.stringify(msg));
      }
    }
  });
  socket.on("close", () => { if (room) rooms.get(room)?.delete(socket); });
  });
  server.listen(0, "127.0.0.1");
  return { server, wss };
}
for (let i = 0; i < 2; i++) {
  const relay = attachRelay();
  await once(relay.server, "listening");
  servers.push(relay.server);
  relays.push(relay.wss);
}
const urls = servers.map(server => `wss://127.0.0.1:${server.address().port}`);
const browser = await chromium.launch({ headless: true, args: ["--ignore-certificate-errors", "--disable-features=WebRtcHideLocalIpsWithMdns"] });
const contexts = [await browser.newContext(), await browser.newContext()];
const peers = [];
const logs = [[], []];
const evidenceDir = "artifacts/browser-ab";
const room = "e2e-" + crypto.randomUUID();
const consentHelper = `window.__makeTestConsent = async () => {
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
  const consentProbePage = await contexts[0].newPage();
  await consentProbePage.goto("https://127.0.0.1:" + servers[0].address().port);
  await consentProbePage.addScriptTag({ path: "web/hostless-federation.js" });
  const missingConsentRejected = await consentProbePage.evaluate(async () => {
    const identity = await crypto.subtle.generateKey({name:"Ed25519"}, false, ["sign","verify"]);
    const node = new window.IAOGPTHostlessFederation({});
    try { await node.start(identity); return false; }
    catch (error) { return error.message === "LOCAL_FEDERATION_CONSENT_INVALID"; }
    finally { node.close(); }
  });
  await consentProbePage.close();
  if (!missingConsentRejected) throw new Error("FEDERATION_STARTED_WITHOUT_SIGNED_CONSENT");
  for (let i = 0; i < 2; i++) {
    const page = await contexts[i].newPage();
    page.on("console", msg => logs[i].push({ kind: "console", text: msg.text() }));
    await page.goto("https://127.0.0.1:" + servers[0].address().port);
    await page.evaluate(() => { window.__events = []; });
    await page.addScriptTag({ path: "web/hostless-federation.js" });
    await page.addScriptTag({ content: consentHelper });
    const peer = await page.evaluate(async ({ urls, room, index }) => {
      const node = new window.IAOGPTHostlessFederation({
        signalingUrls: urls,
        roomId: room,
        onMessage: message => { window.__events.push({ type: "message", message }); },
        onStatus: status => { window.__events.push({ type: "status", status }); }
      });
      const { identity, consentRecord } = await window.__makeTestConsent();
      const started = await node.start(identity, consentRecord);
      window.__node = node;
      return started;
    }, { urls, room, index: i });
    peers.push({ page, peerId: peer.peerId });
    logs[i].push({ kind: "peer", peerId: peer.peerId });
  }
  // Discovery and dialing must originate from relay membership, without out-of-band PeerID transfer.
  const waitFor = async (predicate, label, timeout = 25000) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      const values = await Promise.all(peers.map(p => p.page.evaluate(() => window.__events)));
      if (predicate(values)) return values;
      await new Promise(resolve => setTimeout(resolve, 200));
    }
    throw new Error("TIMEOUT_" + label + ":" + JSON.stringify(await Promise.all(peers.map(p => p.page.evaluate(() => window.__events)))));
  };
  await waitFor(events => events.every(list => list.some(e => e.type === "status" && e.status.state === "PEER_AUTHENTICATED")), "MUTUAL_HANDSHAKE");
  if (peers[0].peerId === peers[1].peerId) throw new Error("PEER_IDENTITIES_NOT_INDEPENDENT");
  const mutualAuth = await Promise.all(peers.map((peer, index) => peer.page.evaluate(remoteId =>
    window.__node.authenticatedPeers.has(remoteId), peers[1 - index].peerId)));
  if (!mutualAuth.every(Boolean)) throw new Error("MUTUAL_SIGNED_PEER_AUTHENTICATION_MISSING");
  const consentEvidence = await Promise.all(peers.map((peer, index) => peer.page.evaluate(async remoteId => {
    const event = window.__events.find(item => item.type === "status" && item.status.state === "PEER_AUTHENTICATED" && item.status.peerId === remoteId);
    if (!event?.status?.consentRecord || !event.status.handshake || !event.status.signature || !event.status.publicKey || !event.status.localHandshake) return false;
    const consentValid = await window.__node.verifyConsentRecord(event.status.consentRecord, remoteId, event.status.publicKey);
    const normalized = value => value.replace(/-/g, "+").replace(/_/g, "/");
    const decode = value => Uint8Array.from(atob(normalized(value) + "=".repeat((4-normalized(value).length%4)%4)), c => c.charCodeAt(0));
    const key = await crypto.subtle.importKey("raw", decode(event.status.publicKey), {name:"Ed25519"}, false, ["verify"]);
    const handshakeValid = await crypto.subtle.verify("Ed25519", key, decode(event.status.signature), new TextEncoder().encode(JSON.stringify(event.status.handshake)));
    const local = event.status.localHandshake;
    const localKey = await crypto.subtle.importKey("raw", decode(local.publicKey), {name:"Ed25519"}, false, ["verify"]);
    const localHandshakeValid = await crypto.subtle.verify("Ed25519", localKey, decode(local.signature), new TextEncoder().encode(JSON.stringify(local.body)));
    return consentValid && handshakeValid && localHandshakeValid;
  }, peers[1 - index].peerId)));
  if (!consentEvidence.every(Boolean)) throw new Error("MUTUAL_SIGNED_CONSENT_EVIDENCE_INVALID");
  await peers[0].page.evaluate(id => {
    const channel = window.__node.peers.get(id)._iaoChannel;
    const originalSend = channel.send.bind(channel);
    window.__capturedDataPackets = [];
    channel.send = data => {
      if (typeof data === "string" && JSON.parse(data).type === "data") window.__capturedDataPackets.push(data);
      return originalSend(data);
    };
  }, peers[1].peerId);
  const first = await peers[0].page.evaluate(() => window.__node.send({ test: "first", nonce: "A-to-B" }));
  await waitFor(events => events[1].filter(e => e.type === "message" && e.message.id === first.id).length === 1, "FIRST_DELIVERY");
  await peers[0].page.evaluate(id => {
    const channel = window.__node.peers.get(id)._iaoChannel;
    const packet = window.__capturedDataPackets[0];
    channel.send(packet);
    channel.send(packet);
  }, peers[1].peerId);
  await new Promise(resolve => setTimeout(resolve, 500));
  const duplicateCount = await peers[1].page.evaluate(({ id }) => window.__events.filter(e => e.type === "message" && e.message.id === id).length, { id: first.id });
  if (duplicateCount !== 1) throw new Error("REPLAY_DUPLICATED_DELIVERY:" + duplicateCount);
  await peers[0].page.evaluate(({ id }) => window.__node.peers.get(id).close(), { id: peers[1].peerId });
  await waitFor(events => events[0].some(e => e.type === "status" && e.status.state === "PEER_DISCONNECTED"), "DISCONNECT");
  // Reconnection is initiated autonomously by deterministic peer identity ordering.
  await waitFor(events => events[0].filter(e => e.type === "status" && e.status.state === "PEER_AUTHENTICATED").length >= 2 &&
    events[1].filter(e => e.type === "status" && e.status.state === "PEER_AUTHENTICATED").length >= 2, "RECONNECT");
  const second = await peers[0].page.evaluate(() => window.__node.send({ test: "second", nonce: "after-reconnect" }));
  const finalEvents = await waitFor(events => events[1].some(e => e.type === "message" && e.message.id === second.id), "SECOND_DELIVERY");
  const countFirst = finalEvents[1].filter(e => e.type === "message" && e.message.id === first.id).length;
  const countSecond = finalEvents[1].filter(e => e.type === "message" && e.message.id === second.id).length;
  if (countFirst !== 1 || countSecond !== 1) throw new Error("DUPLICATE_DELIVERY:" + countFirst + ":" + countSecond);
  for (let i = 0; i < 2; i++) logs[i].push({ kind: "events", events: await peers[i].page.evaluate(() => window.__events) });
  fs.mkdirSync(evidenceDir, { recursive: true });
  for (let i = 0; i < 2; i++) fs.writeFileSync(`${evidenceDir}/peer-${i === 0 ? "A" : "B"}.json`, JSON.stringify(logs[i], null, 2));
  fs.writeFileSync(`${evidenceDir}/summary.json`, JSON.stringify({ result: "PASS", consentRequired: true, mutualSignedConsent: true, peerA: peers[0].peerId, peerB: peers[1].peerId, handshake: "mutual", reconnect: true, duplicateReplayCount: 2, duplicateCallbackCount: duplicateCount, deliveries: { first: countFirst, second: countSecond } }, null, 2));
  // Relay-free first contact: peers exchange public cards and SDP out of band.
  const offlinePeers = [];
  for (let i = 0; i < 2; i++) {
    const page = await contexts[i].newPage();
    await page.goto("https://127.0.0.1:" + servers[0].address().port);
    await page.evaluate(() => { window.__offlineEvents = []; });
    await page.addScriptTag({ path: "web/hostless-federation.js" });
    await page.addScriptTag({ content: consentHelper });
    const started = await page.evaluate(async () => {
      const node = new window.IAOGPTHostlessFederation({
        onMessage: message => window.__offlineEvents.push({ type: "message", message }),
        onStatus: status => window.__offlineEvents.push({ type: "status", status })
      });
      const { identity, consentRecord } = await window.__makeTestConsent();
      const result = await node.start(identity, consentRecord);
      window.__offlineNode = node;
      return result;
    });
    if (started.relayCount !== 0 || started.manualFirstContactAvailable !== true) {
      throw new Error("RELAY_FREE_START_FAILED");
    }
    offlinePeers.push({ page, peerId: started.peerId });
  }
  const cards = await Promise.all(offlinePeers.map(peer => peer.page.evaluate(() => window.__offlineNode.createPeerCard())));
  const offer = await offlinePeers[0].page.evaluate(card => window.__offlineNode.createOfflineOffer(card), cards[1]);
  const tampered = structuredClone(offer);
  tampered.body.description.sdp += "tampered";
  const tamperRejected = await offlinePeers[1].page.evaluate(async value => {
    try { await window.__offlineNode.acceptOfflineOffer(value); return false; }
    catch (error) { return error.message === "OFFLINE_INVITATION_SIGNATURE_INVALID"; }
  }, tampered);
  if (!tamperRejected) throw new Error("OFFLINE_INVITATION_TAMPER_NOT_REJECTED");
  const wrongRecipient = await offlinePeers[0].page.evaluate(async ({ value, recipient }) => {
    const envelope = structuredClone(value);
    envelope.body.to = recipient;
    envelope.signature = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign(
      "Ed25519", window.__offlineNode.identity.privateKey,
      new TextEncoder().encode("IAOGPT_OFFLINE_INVITATION_V2\\n" + JSON.stringify(envelope.body))
    )))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    return envelope;
  }, { value: offer, recipient: offlinePeers[0].peerId });
  const wrongRecipientRejected = await offlinePeers[1].page.evaluate(async value => {
    try { await window.__offlineNode.acceptOfflineOffer(value); return false; }
    catch (error) { return error.message === "OFFLINE_INVITATION_INVALID_OR_EXPIRED"; }
  }, wrongRecipient);
  if (!wrongRecipientRejected) throw new Error("OFFLINE_INVITATION_WRONG_RECIPIENT_NOT_REJECTED");
  const identitySubstitution = structuredClone(offer);
  identitySubstitution.publicKey = cards[1].publicKey;
  const identitySubstitutionRejected = await offlinePeers[1].page.evaluate(async value => {
    try { await window.__offlineNode.acceptOfflineOffer(value); return false; }
    catch (error) { return error.message === "OFFLINE_INVITATION_IDENTITY_MISMATCH"; }
  }, identitySubstitution);
  if (!identitySubstitutionRejected) throw new Error("OFFLINE_INVITATION_IDENTITY_SUBSTITUTION_NOT_REJECTED");
  const expired = await offlinePeers[0].page.evaluate(async value => {
    const envelope = structuredClone(value);
    envelope.body.issuedAt = Date.now() - 11 * 60 * 1000;
    envelope.body.expiresAt = Date.now() - 1;
    envelope.signature = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign(
      "Ed25519", window.__offlineNode.identity.privateKey,
      new TextEncoder().encode("IAOGPT_OFFLINE_INVITATION_V2\\n" + JSON.stringify(envelope.body))
    )))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    return envelope;
  }, offer);
  const expiredRejected = await offlinePeers[1].page.evaluate(async value => {
    try { await window.__offlineNode.acceptOfflineOffer(value); return false; }
    catch (error) { return error.message === "OFFLINE_INVITATION_INVALID_OR_EXPIRED"; }
  }, expired);
  if (!expiredRejected) throw new Error("OFFLINE_INVITATION_EXPIRY_NOT_REJECTED");
  const answer = await offlinePeers[1].page.evaluate(value => window.__offlineNode.acceptOfflineOffer(value), offer);
  const replayRejected = await offlinePeers[1].page.evaluate(async value => {
    try { await window.__offlineNode.acceptOfflineOffer(value); return false; }
    catch (error) { return error.message === "OFFLINE_INVITATION_REPLAY"; }
  }, offer);
  if (!replayRejected) throw new Error("OFFLINE_INVITATION_REPLAY_NOT_REJECTED");
  const replayAfterRestartRejected = await offlinePeers[1].page.evaluate(async value => {
    const fresh = new window.IAOGPTHostlessFederation({});
    fresh.db = await fresh.openDb();
    fresh.peerId = window.__offlineNode.peerId;
    try { await fresh.verifyInvitation(value, "offer", value.body.from); return false; }
    catch (error) { return error.message === "OFFLINE_INVITATION_REPLAY"; }
    finally { fresh.close(); }
  }, offer);
  if (!replayAfterRestartRejected) throw new Error("OFFLINE_INVITATION_REPLAY_AFTER_RESTART_NOT_REJECTED");
  await offlinePeers[0].page.evaluate(value => window.__offlineNode.acceptOfflineAnswer(value), answer);
  const waitOffline = async (predicate, label, timeout = 20000) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      const events = await Promise.all(offlinePeers.map(peer => peer.page.evaluate(() => window.__offlineEvents)));
      if (predicate(events)) return events;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error("TIMEOUT_OFFLINE_" + label);
  };
  await waitOffline(events => events.every(list => list.some(event => event.type === "status" && event.status.state === "PEER_AUTHENTICATED")), "SIGNED_HANDSHAKE");
  const offlineMessage = await offlinePeers[0].page.evaluate(() => window.__offlineNode.send({ test: "relay-free-first-contact" }));
  await waitOffline(events => events[1].some(event => event.type === "message" && event.message.id === offlineMessage.id), "SIGNED_MESSAGE");
  fs.writeFileSync(`${evidenceDir}/relay-free-summary.json`, JSON.stringify({
    result: "PASS", relayCount: 0, peerA: offlinePeers[0].peerId, peerB: offlinePeers[1].peerId,
    outOfBandPeerCardExchange: true, outOfBandOfferAnswerExchange: true,
    mutualSignedHandshake: true, mutualSignedConsent: true, signedMessageDelivered: true
  }, null, 2));
  await Promise.all(offlinePeers.map(peer => peer.page.close()));
  console.log("IAOGPT_BROWSER_AB_E2E_PASS");
} catch (error) {
  fs.mkdirSync(evidenceDir, { recursive: true });
  for (let i = 0; i < logs.length; i++) {
    if (peers[i]?.page) logs[i].push({ kind: "events", events: await peers[i].page.evaluate(() => window.__events).catch(() => []) });
    fs.writeFileSync(`${evidenceDir}/peer-${i === 0 ? "A" : "B"}.json`, JSON.stringify(logs[i], null, 2));
  }
  fs.writeFileSync(`${evidenceDir}/failure.txt`, String(error?.stack || error));
  throw error;
} finally {
  await Promise.all(contexts.map(context => context.close()));
  await browser.close();
  for (const relay of relays) {
    for (const socket of relay.clients) socket.close();
    relay.close();
  }
  for (const server of servers) server.close();
}
