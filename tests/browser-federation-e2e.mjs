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
const extraContexts = [];
const peers = [];
const logs = [[], []];
const evidenceDir = "artifacts/browser-ab";
const room = "e2e-" + crypto.randomUUID();
try {
  for (let i = 0; i < 2; i++) {
    const page = await contexts[i].newPage();
    page.on("console", msg => logs[i].push({ kind: "console", text: msg.text() }));
    await page.goto("https://127.0.0.1:" + servers[0].address().port);
    await page.evaluate(() => { window.__events = []; });
    await page.addScriptTag({ path: "web/hostless-federation.js" });
    const peer = await page.evaluate(async ({ urls, room, index }) => {
      const node = new window.IAOGPTHostlessFederation({
        signalingUrls: urls,
        roomId: room,
        onMessage: message => { window.__events.push({ type: "message", message }); },
        onStatus: status => { window.__events.push({ type: "status", status }); }
      });
      const started = await node.start();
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
  const duplicateCount = await peers[1].page.evaluate(id => window.__events.filter(e => e.type === "message" && e.message.id === id).length, first.id);
  if (duplicateCount !== 1) throw new Error("REPLAY_DUPLICATED_DELIVERY:" + duplicateCount);
  await peers[0].page.evaluate(id => window.__node.peers.get(id).close(), peers[1].peerId);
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
  fs.writeFileSync(`${evidenceDir}/summary.json`, JSON.stringify({ result: "PASS", peerA: peers[0].peerId, peerB: peers[1].peerId, handshake: "mutual", reconnect: true, duplicateReplayCount: 2, duplicateCallbackCount: duplicateCount, deliveries: { first: countFirst, second: countSecond } }, null, 2));
  // Relay-free first contact: peers exchange public cards and SDP out of band.
  const offlinePeers = [];
  for (let i = 0; i < 2; i++) {
    const page = await contexts[i].newPage();
    await page.goto("https://127.0.0.1:" + servers[0].address().port);
    await page.evaluate(() => { window.__offlineEvents = []; });
    await page.addScriptTag({ path: "web/hostless-federation.js" });
    const started = await page.evaluate(async () => {
      const node = new window.IAOGPTHostlessFederation({
        onMessage: message => window.__offlineEvents.push({ type: "message", message }),
        onStatus: status => window.__offlineEvents.push({ type: "status", status })
      });
      const result = await node.start();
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
  const answer = await offlinePeers[1].page.evaluate(value => window.__offlineNode.acceptOfflineOffer(value), offer);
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
    mutualSignedHandshake: true, signedMessageDelivered: true
  }, null, 2));
  await Promise.all(offlinePeers.map(peer => peer.page.close()));
  // Automatic BASIC admission: the two browser peers must each sign local
  // consent, verify the other's signed consent, exchange nonce-bound ACKs,
  // persist ADMITTED_SCOPED, and complete a signed application-message receipt.
  const admissionContexts = [await browser.newContext(), await browser.newContext()];
  extraContexts.push(...admissionContexts);
  const admissionPeers = [];
  const admissionRoom = "basic-admission-" + crypto.randomUUID();
  for (let i = 0; i < 2; i++) {
    const page = await admissionContexts[i].newPage();
    await page.goto("https://127.0.0.1:" + servers[0].address().port);
    await page.evaluate(() => { window.__admissionEvents = []; });
    await page.addScriptTag({ path: "web/hostless-federation.js" });
    await page.addScriptTag({ path: "web/iaogpt-automatic-admission.js" });
    admissionPeers.push({ page, index: i });
  }
  const admissionStarts = await Promise.all(admissionPeers.map(peer => peer.page.evaluate(
    async ({ urls, room }) => {
      const node = new window.IAOGPTAutomaticAdmission({
        signalingUrls: urls,
        roomId: room,
        iceServers: [],
        onMessage: message => window.__admissionEvents.push({ type: "message", message }),
        onStatus: status => window.__admissionEvents.push({ type: "status", status })
      });
      window.__admissionNode = node;
      return node.startWithBasicConsent();
    },
    { urls, room: admissionRoom }
  )));
  if (admissionStarts.some(result => result.state !== "AUTOMATIC_DISCOVERY_ACTIVE" || result.relayCount !== 2)) {
    throw new Error("AUTOMATIC_ADMISSION_DISCOVERY_NOT_ACTIVE:" + JSON.stringify(admissionStarts));
  }
  const waitAdmission = async (predicate, label, timeout = 25000) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      const events = await Promise.all(admissionPeers.map(peer => peer.page.evaluate(() => window.__admissionEvents)));
      if (predicate(events)) return events;
      await new Promise(resolve => setTimeout(resolve, 150));
    }
    throw new Error("TIMEOUT_AUTOMATIC_ADMISSION_" + label + ":" +
      JSON.stringify(await Promise.all(admissionPeers.map(peer => peer.page.evaluate(() => window.__admissionEvents)))));
  };
  await waitAdmission(events => events.every(list =>
    list.some(event => event.type === "status" && event.status.state === "ADMITTED_SCOPED")
  ), "BILATERAL_BASIC_ADMISSION");
  const admittedRecords = await Promise.all(admissionPeers.map((peer, index) =>
    peer.page.evaluate(remoteIndex => {
      const remoteId = window.__admissionNode.peerId === window.__admissionNode.peers.keys().next().value
        ? null : [...window.__admissionNode.authenticatedPeers][0];
      const record = remoteId ? window.__admissionNode.admissionResults.get(remoteId) : null;
      return {
        localPeerId: window.__admissionNode.peerId,
        remotePeerId: remoteId,
        authenticated: Boolean(remoteId && window.__admissionNode.authenticatedPeers.has(remoteId)),
        status: record && record.status,
        scope: record && record.scope
      };
    }, 1 - index)
  ));
  if (admittedRecords.some(record => !record.authenticated || record.status !== "ADMITTED_SCOPED" || record.scope !== "BASIC")) {
    throw new Error("AUTOMATIC_ADMISSION_NOT_PERSISTED:" + JSON.stringify(admittedRecords));
  }
  await waitAdmission(events => events.every(list =>
    list.some(event => event.type === "status" && event.status.state === "SIGNED_MESSAGE_RECEIPT_VERIFIED")
  ), "SIGNED_APPLICATION_RECEIPT");
  const admissionLogs = await Promise.all(admissionPeers.map(peer =>
    peer.page.evaluate(() => window.__admissionEvents)
  ));
  fs.writeFileSync(`${evidenceDir}/automatic-admission-peer-A.json`, JSON.stringify(admissionLogs[0], null, 2));
  fs.writeFileSync(`${evidenceDir}/automatic-admission-peer-B.json`, JSON.stringify(admissionLogs[1], null, 2));
  fs.writeFileSync(`${evidenceDir}/automatic-admission-summary.json`, JSON.stringify({
    result: "PASS",
    environment: "two isolated Chromium contexts with two loopback WSS relays",
    admission: "ADMITTED_SCOPED",
    scope: "BASIC",
    mutualSignedConsent: true,
    nonceBoundBilateralAcknowledgements: true,
    localAdmissionRecordsPersisted: true,
    signedApplicationMessageReceipt: true,
    peerA: admittedRecords[0].localPeerId,
    peerB: admittedRecords[1].localPeerId
  }, null, 2));
  await Promise.all(admissionContexts.map(context => context.close()));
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
  await Promise.all([...contexts, ...extraContexts].map(context => context.close()));
  await browser.close();
  for (const relay of relays) {
    for (const socket of relay.clients) socket.close();
    relay.close();
  }
  for (const server of servers) server.close();
}
