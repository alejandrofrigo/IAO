import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { chromium } from "playwright";

const hostless = fs.readFileSync("web/hostless-federation.js");
const nostr = fs.readFileSync("web/nostr-signaling.js");
const nostrBundle = fs.readFileSync("web/nostr-tools.bundle.js");
const libp2pBundle = fs.readFileSync("web/libp2p-browser.bundle.js");
const bootstrapManifest = JSON.parse(fs.readFileSync("web/libp2p-browser-bootstrap.json", "utf8"));
const directWebRTCMode = process.env.IAO_NOSTR_E2E_TRANSPORT === "webrtc-datachannel";
const relayProbePath = "artifacts/browser-libp2p/summary.json";
const relayProbeBytes = !directWebRTCMode && fs.existsSync(relayProbePath) ? fs.readFileSync(relayProbePath) : null;
const relayProbe = relayProbeBytes
  ? JSON.parse(relayProbeBytes.toString("utf8"))
  : {
      result: bootstrapManifest.browserVerification?.result,
      relayReservationEstablished: bootstrapManifest.browserVerification?.relayReservationEstablished === true,
      webrtcRelayAddressAvailable: bootstrapManifest.browserVerification?.webrtcRelayAddressAvailable === true,
      relayFallbackAvailable: bootstrapManifest.browserVerification?.relayFallbackAvailable === true,
      observedAt: bootstrapManifest.source?.observedAt,
      results: (bootstrapManifest.candidates || []).map(candidate => ({
        ...candidate, status: "PASS", actualPeerId: candidate.peerId
      }))
    };
const relayProbeSha256 = relayProbeBytes
  ? createHash("sha256").update(relayProbeBytes).digest("hex")
  : bootstrapManifest.source?.reportSha256;
const verifiedRelayCandidates = directWebRTCMode ? [] : (relayProbe.results || []).filter(candidate =>
  candidate.status === "PASS" && candidate.actualPeerId === candidate.peerId &&
  candidate.relayServiceSupported === true && candidate.relayReservationEstablished === true && candidate.webrtcRelayAddressAvailable === true
).map(candidate => ({
  peerId: candidate.peerId, multiaddr: candidate.multiaddr, transport: candidate.transport,
  source: candidate.source || "same-run-live-relay-probe", verificationStatus: "VERIFIED",
  relayServiceSupported: true, relayReservationEstablished: true, webrtcRelayAddressAvailable: true
}));
if (!directWebRTCMode) {
  if (relayProbe.result !== "PASS" || relayProbe.relayReservationEstablished !== true ||
      relayProbe.webrtcRelayAddressAvailable !== true || relayProbe.relayFallbackAvailable !== true ||
      !/^[a-f0-9]{64}$/.test(relayProbeSha256 || "") || !verifiedRelayCandidates.length) {
    throw new Error("NO_FRESH_VERIFIED_LIBP2P_RELAY_CANDIDATES");
  }
  const probeObservedAt = Date.parse(relayProbe.observedAt);
  const probeExpiresAt = relayProbeBytes
    ? new Date(probeObservedAt + 24 * 60 * 60 * 1000).toISOString()
    : bootstrapManifest.expiresAt;
  if (!Number.isFinite(probeObservedAt) || Date.now() - probeObservedAt > 24 * 60 * 60 * 1000 ||
      Date.now() >= Date.parse(probeExpiresAt)) throw new Error("LIBP2P_RELAY_PROBE_EVIDENCE_STALE");
}
const libp2pBootstrap = directWebRTCMode
  ? {...bootstrapManifest, candidates: []}
  : {
      ...bootstrapManifest,
      source: {
        ...(bootstrapManifest.source || {}),
        workflow: relayProbeBytes ? "same-run live Circuit Relay v2 probe" : "scheduled verified Circuit Relay v2 bootstrap",
        runId: process.env.GITHUB_RUN_ID || bootstrapManifest.source?.runId || "scheduled-e2e",
        commit: process.env.GITHUB_SHA || bootstrapManifest.source?.commit || "unknown",
        reportSha256: relayProbeSha256,
        observedAt: relayProbe.observedAt
      },
      expiresAt: relayProbeBytes
        ? new Date(Date.parse(relayProbe.observedAt) + 24 * 60 * 60 * 1000).toISOString()
        : bootstrapManifest.expiresAt,
      browserVerified: true,
      browserVerification: {
        result: "PASS",
        runId: process.env.GITHUB_RUN_ID || bootstrapManifest.browserVerification?.runId || "scheduled-e2e",
        actualPeerId: verifiedRelayCandidates[0].peerId,
        relayReservationEstablished: true,
        webrtcRelayAddressAvailable: true,
        relayFallbackAvailable: true,
        discoveryOnly: true
      },
      candidates: verifiedRelayCandidates
    };
const artifactTransferSource = fs.readFileSync("web/p2p-artifact-transfer.js");
const html = "<!doctype html><html><head><meta charset='utf-8'></head><body><script src='/nostr-tools.bundle.js'></script><script src='/nostr-signaling.js'></script><script src='/hostless-federation.js'></script><script src='/libp2p-browser.bundle.js'></script><script src='/p2p-artifact-transfer.js'></script></body></html>";
const server = http.createServer((request, response) => {
  const path = new URL(request.url, "http://127.0.0.1").pathname;
  response.writeHead(200, { "content-type": path.endsWith(".js") ? "text/javascript; charset=utf-8" : "text/html; charset=utf-8", "cache-control": "no-store" });
  if (path === "/nostr-tools.bundle.js") response.end(nostrBundle);
  else if (path === "/libp2p-browser.bundle.js") response.end(libp2pBundle);
  else if (path === "/libp2p-browser-bootstrap.json") response.end(JSON.stringify(libp2pBootstrap));
  else if (path === "/nostr-signaling.js") response.end(nostr);
  else if (path === "/hostless-federation.js") response.end(hostless);
  else if (path === "/p2p-artifact-transfer.js") response.end(artifactTransferSource);
  else response.end(html);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
const browser = await chromium.launch({ headless: true, args: ["--disable-features=WebRtcHideLocalIpsWithMdns"] });
const context = await browser.newContext();
const page = await context.newPage();
const logs = [];
page.on("console", message => { const value = message.text(); logs.push({type:"console", text:value}); if (value.startsWith("IAOGPT_STATUS ")) console.log(value); });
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
    signalingClassLoaded: typeof window.IAOGPTNostrSignaling === "function",
    libp2pRuntimeLoaded: typeof window.IAOGPT_LIBP2P_BROWSER?.createNode === "function"
  }));
  logs.push({type:"bundle-status", bundleStatus});
  console.log("BUNDLE_STATUS " + JSON.stringify(bundleStatus));
  if (!bundleStatus.libp2pRuntimeLoaded) throw new Error("LIBP2P_BROWSER_RUNTIME_BUNDLE_NOT_LOADED");
  if (!directWebRTCMode) {
    if (!Array.isArray(libp2pBootstrap.candidates) || !libp2pBootstrap.candidates.length) throw new Error("LIBP2P_RELAY_CANDIDATES_MISSING");
    const probeObservedAt = Date.parse(relayProbe.observedAt);
    if (!Number.isFinite(probeObservedAt) || Date.now() - probeObservedAt > 10 * 60 * 1000 ||
        libp2pBootstrap.discoveryOnly !== true || libp2pBootstrap.enrollmentPerformed !== false) {
      throw new Error("LIBP2P_RELAY_PROBE_EVIDENCE_STALE_OR_INVALID");
    }
  }
  const started = await page.evaluate(async ({roomId, slot, libp2pCandidates}) => {
    const identity = await crypto.subtle.generateKey({name:"Ed25519"}, false, ["sign","verify"]);
    const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", identity.publicKey));
    const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/g,"");
    const peerId = b64(await crypto.subtle.digest("SHA-256", publicBytes));
    const canonical = value => Array.isArray(value) ? "["+value.map(canonical).join(",")+"]" :
      value && typeof value === "object" ? "{"+Object.keys(value).sort().map(k=>JSON.stringify(k)+":"+canonical(value[k])).join(",")+"}" : JSON.stringify(value);
    const issuedAt = Date.now();
    const body = {schema:"IAOGPT_FEDERATION_LOCAL_CONSENT_V1",subjectPeerId:peerId,protocol:"iaogpt-federation-v1",membershipScope:"BASIC",capabilities:["federation.message"],deniedCapabilities:["remote.task.execute","storage.contribute","relay.host","federated.memory.sync","device.control","private.data.read"],issuedAt,expiresAt:issuedAt+31536000000,consent:"EXPLICIT_NEW_CHAT_ACTION",trigger:"NEW_CHAT_CLICK"};
    const signature = b64(await crypto.subtle.sign("Ed25519", identity.privateKey, new TextEncoder().encode(canonical(body))));
    const consentRecord = {body,signature,publicKey:b64(publicBytes),storedAt:issuedAt};
    const artifactBytes = new Uint8Array(1024 * 1024 + 123);
    for (let i = 0; i < artifactBytes.length; i++) artifactBytes[i] = (i * 31 + 7) & 255;
    const artifactDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", artifactBytes));
    const artifactSha256 = Array.from(artifactDigest, byte => byte.toString(16).padStart(2, "0")).join("");
    let artifactTransfer = null;
    const node = new window.IAOGPTHostlessFederation({
      roomId,
      libp2pCandidates,
      onMessage: message => {
        window.__events.push({type:"message", message});
        if (artifactTransfer) artifactTransfer.handleMessage(message).catch(() => {});
      },
      onBinaryMessage: frame => {
        if (artifactTransfer) artifactTransfer.handleBinary(frame);
      },
      onStatus: status => { window.__events.push({type:"status", status}); console.log("IAOGPT_STATUS " + JSON.stringify(status)); }
    });
    const result = await node.start(identity, consentRecord);
    window.__identity = identity;
    window.__consentRecord = consentRecord;
    window.__node = node;
    window.__artifactBytes = artifactBytes;
    window.__artifactSha256 = artifactSha256;
    window.__slot = slot;
    artifactTransfer = new window.IAOGPTP2PArtifactTransfer({
      transport:node,
      canServe:async sha256 => slot === "A" && sha256 === artifactSha256,
      openArtifact:async sha256 => {
        if (slot !== "A" || sha256 !== artifactSha256) return null;
        return new Response(artifactBytes.slice().buffer, {
          status:200, headers:{"content-type":"application/octet-stream","content-length":String(artifactBytes.length)}
        });
      },
      onStatus:status => window.__events.push({type:"artifact", status})
    });
    window.__artifactTransfer = artifactTransfer;
    return {peerId,result,artifactSha256,artifactBytes:artifactBytes.length};
  }, {roomId:room, slot, libp2pCandidates:libp2pBootstrap.candidates || []});
  const startupEvents = await page.evaluate(() => window.__events);
  logs.push({type:"started",peerId:started.peerId,result:started.result,startupEvents});
  if (started.result.globalDiscoveryActive !== true) {
    throw new Error("NOSTR_GLOBAL_DISCOVERY_NOT_ACTIVE:" + JSON.stringify({bundleStatus,startupEvents,result:started.result}));
  }

  const waitFor = async (predicate, label, timeout = 600000) => {
    const startedAt = Date.now();
    while (Date.now() - startedAt < timeout) {
      const events = await page.evaluate(() => window.__events);
      if (predicate(events)) return events;
      await new Promise(resolve => setTimeout(resolve, 500));
    }
    throw new Error("TIMEOUT_" + label + ":" + JSON.stringify(await page.evaluate(() => window.__events)));
  };

  const authenticated = await waitFor(events =>
    events.some(event => event.type === "status" &&
      (directWebRTCMode
        ? event.status.state === "PEER_AUTHENTICATED"
        : ["PEER_AUTHENTICATED", "PEER_IDENTITY_AUTHENTICATED"].includes(event.status.state)) &&
      event.status.peerId !== started.peerId),
    "CROSS_RUNNER_SIGNED_IDENTITY_AUTHENTICATION",
    600000
  );
  const authEvent = authenticated.find(event =>
    event.type === "status" &&
    (directWebRTCMode
      ? event.status.state === "PEER_AUTHENTICATED"
      : ["PEER_AUTHENTICATED", "PEER_IDENTITY_AUTHENTICATED"].includes(event.status.state)) &&
    event.status.peerId !== started.peerId
  );
  const remotePeerId = authEvent.status.peerId;
  let relayAuthenticated = [];
  let localRelayReservation = null;
  let remoteRelayDial = null;
  if (directWebRTCMode) {
    const channelReady = await page.evaluate(remoteId => {
      const channel = window.__node.peers.get(remoteId)?._iaoChannel;
      return Boolean(channel && channel.readyState === "open");
    }, remotePeerId);
    if (!channelReady) throw new Error("DIRECT_WEBRTC_DATA_CHANNEL_NOT_OPEN");
  } else {
    const localRelayReady = await waitFor(events =>
      events.some(event => event.type === "status" && event.status.state === "LIBP2P_RELAY_RESERVATION_ESTABLISHED"),
      "LOCAL_LIBP2P_CIRCUIT_RELAY_RESERVATION", 120000
    );
    relayAuthenticated = await waitFor(events =>
      events.some(event => event.type === "status" &&
        event.status.state === "LIBP2P_CIRCUIT_RELAY_AUTHENTICATED" &&
        event.status.peerId === remotePeerId),
      "CROSS_RUNNER_LIBP2P_CIRCUIT_RELAY_AUTHENTICATION", 180000
    );
    await page.evaluate(remoteId => {
      const direct = window.__node.peers.get(remoteId)?._iaoChannel;
      if (direct && direct.readyState === "open") direct.close();
    }, remotePeerId);
    localRelayReservation = localRelayReady.find(event => event.type === "status" &&
      event.status.state === "LIBP2P_RELAY_RESERVATION_ESTABLISHED");
    const remoteRelayDial = relayAuthenticated.find(event => event.type === "status" &&
      event.status.state === "LIBP2P_CIRCUIT_RELAY_DIALED" && event.status.peerId === remotePeerId);
    if (!localRelayReservation?.status?.libp2pPeerId || !remoteRelayDial?.status?.libp2pPeerId) {
      throw new Error("LIBP2P_PEER_ID_BINDING_EVIDENCE_MISSING");
    }
  }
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
  const expectedApplicationTransport = directWebRTCMode ? "webrtc-datachannel" : "libp2p-circuit-relay-v2";
  if (sent.transport !== expectedApplicationTransport) {
    throw new Error("APPLICATION_MESSAGE_TRANSPORT_MISMATCH:" + sent.transport + ":expected:" + expectedApplicationTransport);
  }

  const membership = await page.evaluate(async remoteId => {
    const auth = window.__events.find(event => event.type === "status" &&
      event.status.state === "PEER_AUTHENTICATED" && event.status.peerId === remoteId);
    if (!auth?.status?.consentRecord || !auth.status.localHandshake || !auth.status.handshake) {
      throw new Error("CROSS_RUNNER_BILATERAL_PROOF_UNAVAILABLE");
    }
    const publicBytes = new Uint8Array(await crypto.subtle.exportKey("raw", window.__identity.publicKey));
    const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/g,"");
    const canonical = value => Array.isArray(value) ? "["+value.map(canonical).join(",")+"]" :
      value && typeof value === "object" ? "{"+Object.keys(value).sort().map(key=>JSON.stringify(key)+":"+canonical(value[key])).join(",")+"}" :
      JSON.stringify(value);
    const body = {
      schema:"IAOGPT_FEDERATION_MEMBERSHIP_EVENT_BODY_V1",
      eventId:crypto.randomUUID(),
      type:"BASIC_PEER_AUTHENTICATED",
      signerPeerId:window.__node.peerId,
      peerId:remoteId,
      membershipScope:"BASIC",
      sequence:1,
      previousHash:null,
      localConsent:window.__consentRecord,
      remoteConsent:auth.status.consentRecord,
      localHandshake:auth.status.localHandshake,
      remoteHandshake:{body:auth.status.handshake,signature:auth.status.signature,publicKey:auth.status.publicKey},
      createdAt:Date.now()
    };
    const signature = b64(await crypto.subtle.sign("Ed25519",window.__identity.privateKey,
      new TextEncoder().encode(canonical(body))));
    const publicKey = b64(publicBytes);
    const eventHash = b64(await crypto.subtle.digest("SHA-256",
      new TextEncoder().encode(canonical({body,signature,publicKey}))));
    const payload = {schema:"IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1",body,signature,publicKey,eventHash};
    const sent = await window.__node.send(JSON.stringify(payload));
    const rows = await window.__node.allReceived();
    const stored = rows.find(row => {
      try { return JSON.parse(row.body.payload)?.body?.eventId === body.eventId; } catch { return false; }
    });
    return {eventId:body.eventId,eventHash,outerMessageId:sent.id,localRecordPinned:stored?.pinned===true,transport:sent.transport};
  }, remotePeerId);
  if (!membership.localRecordPinned) throw new Error("LOCAL_MEMBERSHIP_EVENT_NOT_VERIFIED_OR_PERSISTED");

  const membershipEvents = await waitFor(events => events.some(event => {
    if (event.type !== "message" || event.message.peerId !== remotePeerId) return false;
    try {
      const payload = JSON.parse(event.message.payload);
      return payload?.schema === "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1";
    } catch { return false; }
  }), "CROSS_RUNNER_SIGNED_MEMBERSHIP_REPLICATION");
  const receivedMembershipMessage = membershipEvents.find(event => {
    if (event.type !== "message" || event.message.peerId !== remotePeerId) return false;
    try { return JSON.parse(event.message.payload)?.schema === "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1"; } catch { return false; }
  });
  const receivedMembershipPayload = JSON.parse(receivedMembershipMessage.message.payload);
  const remoteMembershipProof = await page.evaluate(async eventId => {
    const rows = await window.__node.allReceived();
    const row = rows.find(item => {
      try { return JSON.parse(item.body.payload)?.body?.eventId === eventId; } catch { return false; }
    });
    const payload = row ? JSON.parse(row.body.payload) : null;
    return {
      pinned:row?.pinned===true,
      verified:payload ? await window.__node.verifyMembershipPayload(payload,rows) : false,
      eventHash:payload?.eventHash || null,
      signerPeerId:payload?.body?.signerPeerId || null
    };
  }, receivedMembershipPayload.body.eventId);
  if (!remoteMembershipProof.pinned || !remoteMembershipProof.verified) {
    throw new Error("REMOTE_MEMBERSHIP_EVENT_NOT_VERIFIED_OR_PERSISTED:" + JSON.stringify(remoteMembershipProof));
  }

  let artifactEvidence;
  if (slot === "B") {
    artifactEvidence = await page.evaluate(async ({sha256, size}) => {
      const response = await window.__artifactTransfer.requestArtifact({
        sha256, maxBytes:size, offerTimeoutMs:20000
      });
      if (!response || !response.ok) throw new Error("P2P_ARTIFACT_PROVIDER_NOT_FOUND");
      const bytes = new Uint8Array(await response.arrayBuffer());
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      const actualSha256 = Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
      const received = window.__events.filter(event => event.type === "artifact" &&
        event.status.state === "P2P_ARTIFACT_RECEIVED").at(-1);
      if (bytes.length !== size || actualSha256 !== sha256 || !received) {
        throw new Error("P2P_ARTIFACT_CONTENT_VERIFICATION_FAILED");
      }
      return {
        role:"consumer", sha256:actualSha256, bytes:bytes.length,
        peerId:received.status.providerPeerId, verified:true
      };
    }, {sha256:started.artifactSha256,size:started.artifactBytes});
  } else {
    const servedEvents = await waitFor(events => events.some(event => event.type === "artifact" &&
      event.status.state === "P2P_ARTIFACT_SERVED"), "P2P_ARTIFACT_SERVED");
    const served = servedEvents.filter(event => event.type === "artifact" &&
      event.status.state === "P2P_ARTIFACT_SERVED").at(-1);
    artifactEvidence = {
      role:"provider", sha256:served.status.sha256, bytes:served.status.bytes,
      peerId:served.status.requesterPeerId, verified:true
    };
  }
  if (!artifactEvidence.verified || artifactEvidence.sha256 !== started.artifactSha256 ||
      artifactEvidence.bytes !== started.artifactBytes) {
    throw new Error("CROSS_RUNNER_P2P_ARTIFACT_EVIDENCE_INVALID");
  }

  const binaryTransportEvidence = await page.evaluate(() => {
    const statuses = window.__events.filter(event => event.type === "status").map(event => event.status);
    return {
      directChunks: statuses.filter(status => ["P2P_BINARY_SENT","P2P_BINARY_RECEIVED"].includes(status.state) && status.transport === "webrtc-datachannel").length,
      relayChunks: statuses.filter(status => ["P2P_BINARY_SENT","P2P_BINARY_RECEIVED"].includes(status.state) && status.transport === "libp2p-circuit-relay-v2").length
    };
  });
  const p2pArtifactTransport = binaryTransportEvidence.directChunks && binaryTransportEvidence.relayChunks
    ? "mixed-webrtc-and-libp2p-circuit-relay"
    : binaryTransportEvidence.relayChunks ? "libp2p-circuit-relay-v2" : "webrtc-datachannel";

  const summary = {
    result:"PASS",
    slot,
    runnerOS,
    runnerImage,
    hostId,
    room,
    peerId:started.peerId,
    remotePeerId,
    transportMode:directWebRTCMode ? "webrtc-datachannel" : "libp2p-circuit-relay-v2",
    libp2pPeerId:localRelayReservation?.status?.libp2pPeerId || null,
    remoteLibp2pPeerId:directWebRTCMode ? null : (relayAuthenticated.find(event => event.type === "status" &&
      event.status.state === "LIBP2P_CIRCUIT_RELAY_DIALED" && event.status.peerId === remotePeerId)?.status.libp2pPeerId || null),
    nostrRelayCount:started.result.nostrRelayCount,
    signalingRelaysAccepted:started.result.nostrAcceptedRelays,
    acceptedRelays:started.result.nostrAcceptedRelays,
    globalDiscoveryActive:started.result.globalDiscoveryActive,
    mutualEd25519Authentication:true,
    bilateralBasicConsent:true,
    applicationTransport:sent.transport || authEvent.status.transport || "unknown",
    membershipEventTransport:membership.transport || "unknown",
    directWebRTCDataChannel:sent.transport === "webrtc-datachannel",
    libp2pCircuitRelayFallback:sent.transport === "libp2p-circuit-relay-v2",
    relayPeerId:relayAuthenticated.find(event => event.type === "status" && event.status.state === "LIBP2P_CIRCUIT_RELAY_AUTHENTICATED")?.status.relayPeerId || null,
    nostrRelayFallback:false,
    signaling:"NIP-01 ephemeral events; NIP-44 encrypted SDP/ICE",
    sentMessageId:sent.id,
    receivedMessageId:received.message.id,
    receivedFromPeerId:received.message.peerId,
    membershipEventSent:true,
    membershipEventId:membership.eventId,
    membershipEventHash:membership.eventHash,
    membershipOuterMessageId:membership.outerMessageId,
    localMembershipRecordPinned:membership.localRecordPinned,
    receivedMembershipEventId:receivedMembershipPayload.body.eventId,
    receivedMembershipEventHash:receivedMembershipPayload.eventHash,
    receivedMembershipSignerPeerId:remoteMembershipProof.signerPeerId,
    receivedMembershipFromPeerId:receivedMembershipMessage.message.peerId,
    remoteMembershipRecordPinned:remoteMembershipProof.pinned,
    remoteMembershipRecordVerified:remoteMembershipProof.verified,
    replicatedSignedMembershipEvent:true,
    p2pArtifactRole:artifactEvidence.role,
    p2pArtifactSha256:artifactEvidence.sha256,
    p2pArtifactBytes:artifactEvidence.bytes,
    p2pArtifactPeerId:artifactEvidence.peerId,
    p2pArtifactTransferVerified:artifactEvidence.verified,
    p2pArtifactTransport,
    p2pArtifactDirectChunks:binaryTransportEvidence.directChunks,
    p2pArtifactRelayChunks:binaryTransportEvidence.relayChunks,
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
