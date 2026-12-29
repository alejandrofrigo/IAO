import fs from "node:fs";
import path from "node:path";

const root = "artifacts/peers";
const summaries = [];
if (fs.existsSync(root)) {
  for (const entry of fs.readdirSync(root, {withFileTypes:true})) {
    if (!entry.isDirectory()) continue;
    const file = path.join(root, entry.name, "summary.json");
    if (fs.existsSync(file)) summaries.push(JSON.parse(fs.readFileSync(file, "utf8")));
  }
}
if (summaries.length !== 2) throw new Error("EXPECTED_TWO_CROSS_RUNNER_PEERS:" + summaries.length);
const [a,b] = summaries;
const failures = [];
if (a.peerId === b.peerId) failures.push("peer_id_not_independent");
if (a.hostId === b.hostId) failures.push("host_id_not_independent");
if (a.runnerImage === b.runnerImage) failures.push("runner_image_not_independent");
if (a.remotePeerId !== b.peerId || b.remotePeerId !== a.peerId) failures.push("mutual_peer_discovery_mismatch");
if (a.receivedFromPeerId !== b.peerId || b.receivedFromPeerId !== a.peerId) failures.push("message_origin_mismatch");
if (a.receivedMessageId !== b.sentMessageId || b.receivedMessageId !== a.sentMessageId) failures.push("signed_message_exchange_incomplete");
if (!a.replicatedSignedMembershipEvent || !b.replicatedSignedMembershipEvent) failures.push("signed_membership_replication_missing");
if (a.receivedMembershipEventId !== b.membershipEventId || b.receivedMembershipEventId !== a.membershipEventId) failures.push("membership_event_id_mismatch");
if (a.receivedMembershipEventHash !== b.membershipEventHash || b.receivedMembershipEventHash !== a.membershipEventHash) failures.push("membership_event_hash_mismatch");
if (a.receivedMembershipSignerPeerId !== b.peerId || b.receivedMembershipSignerPeerId !== a.peerId) failures.push("membership_event_signer_mismatch");
if (a.receivedMembershipFromPeerId !== b.peerId || b.receivedMembershipFromPeerId !== a.peerId) failures.push("membership_event_transport_origin_mismatch");
if (!a.localMembershipRecordPinned || !b.localMembershipRecordPinned ||
    !a.remoteMembershipRecordPinned || !b.remoteMembershipRecordPinned ||
    !a.remoteMembershipRecordVerified || !b.remoteMembershipRecordVerified) failures.push("membership_record_not_verified_and_persisted");
if (!a.globalDiscoveryActive || !b.globalDiscoveryActive) failures.push("global_discovery_inactive");
const artifactProvider = summaries.find(item => item.p2pArtifactRole === "provider");
const artifactConsumer = summaries.find(item => item.p2pArtifactRole === "consumer");
if (!artifactProvider || !artifactConsumer) failures.push("p2p_artifact_roles_missing");
if (artifactProvider && artifactConsumer) {
  if (!artifactProvider.p2pArtifactTransferVerified || !artifactConsumer.p2pArtifactTransferVerified) failures.push("p2p_artifact_transfer_unverified");
  if (artifactProvider.p2pArtifactPeerId !== artifactConsumer.peerId ||
      artifactConsumer.p2pArtifactPeerId !== artifactProvider.peerId) failures.push("p2p_artifact_peer_identity_mismatch");
  if (artifactProvider.p2pArtifactSha256 !== artifactConsumer.p2pArtifactSha256 ||
      artifactProvider.p2pArtifactBytes !== artifactConsumer.p2pArtifactBytes) failures.push("p2p_artifact_content_mismatch");
  if (artifactProvider.p2pArtifactTransport !== "libp2p-circuit-relay-v2" ||
      !(artifactProvider.p2pArtifactRelayChunks > 0) ||
      artifactConsumer.p2pArtifactTransport !== "libp2p-circuit-relay-v2" ||
      !(artifactConsumer.p2pArtifactRelayChunks > 0)) failures.push("p2p_artifact_data_plane_not_circuit_relay");
}
if (!a.mutualEd25519Authentication || !b.mutualEd25519Authentication) failures.push("ed25519_authentication_missing");
if (!a.bilateralBasicConsent || !b.bilateralBasicConsent) failures.push("basic_consent_missing");
if (a.acceptedRelays < 1 || b.acceptedRelays < 1) failures.push("no_public_relay_accepted");
if (!a.libp2pCircuitRelayFallback || !b.libp2pCircuitRelayFallback ||
    a.applicationTransport !== "libp2p-circuit-relay-v2" ||
    b.applicationTransport !== "libp2p-circuit-relay-v2") failures.push("libp2p_circuit_relay_application_fallback_missing");
if (!a.relayPeerId || !b.relayPeerId) failures.push("libp2p_relay_peer_identity_missing");
if (!a.libp2pPeerId || !b.libp2pPeerId || a.libp2pPeerId === b.libp2pPeerId) failures.push("libp2p_peer_ids_not_distinct");
if (a.remoteLibp2pPeerId !== b.libp2pPeerId || b.remoteLibp2pPeerId !== a.libp2pPeerId) failures.push("libp2p_peer_id_binding_mismatch");
if (failures.length) throw new Error("CROSS_RUNNER_FEDERATION_FAILED:" + failures.join(","));
const directWebRTCDataChannel = Boolean(a.directWebRTCDataChannel && b.directWebRTCDataChannel);
const membershipEventTransport = a.membershipEventTransport === b.membershipEventTransport
  ? a.membershipEventTransport
  : [a.membershipEventTransport, b.membershipEventTransport];
const report = {
  schema:"IAOGPT_CROSS_RUNNER_BROWSER_FEDERATION_V1",
  result:"PASS",
  independentRunners:2,
  peerIds:[a.peerId,b.peerId],
  runnerOS:[a.runnerOS,b.runnerOS],
  runnerImages:[a.runnerImage,b.runnerImage],
  hostIds:[a.hostId,b.hostId],
  mutualEd25519Authentication:true,
  bilateralBasicConsent:true,
  directWebRTCDataChannel,
  libp2pCircuitRelayFallback:true,
  relayPeerIds:[a.relayPeerId,b.relayPeerId],
  libp2pPeerIds:[a.libp2pPeerId,b.libp2pPeerId],
  applicationTransport:[a.applicationTransport,b.applicationTransport],
  bidirectionalSignedMessages:true,
  replicatedSignedMembershipLedger:true,
  p2pArtifactTransfer:true,
  p2pArtifactTransport:artifactProvider?.p2pArtifactTransport || null,
  p2pArtifactDirectChunks:artifactProvider?.p2pArtifactDirectChunks || 0,
  p2pArtifactRelayChunks:artifactProvider?.p2pArtifactRelayChunks || 0,
  p2pArtifactSha256:artifactConsumer?.p2pArtifactSha256 || null,
  p2pArtifactBytes:artifactConsumer?.p2pArtifactBytes || null,
  membershipEventIds:[a.membershipEventId,b.membershipEventId],
  membershipEventHashes:[a.membershipEventHash,b.membershipEventHash],
  membershipEventTransport,
  relayAcceptance:[a.acceptedRelays,b.acceptedRelays],
  observedAt:new Date().toISOString(),
  accreditation: {
    status:"NOT_GRANTED",
    accreditedPeers:0,
    reason:"GitHub-hosted test runners prove cross-runner connectivity, not independent operators or persistent peer runtimes.",
    independentOperators:"NOT_PROVEN",
    persistentRuntime:"NOT_PROVEN",
    durableReplication:"BROWSER_INDEXEDDB_TEST_EVIDENCE_ONLY",
    requiredEvidence:[
      "two independently controlled persistent runtimes",
      "distinct long-lived Ed25519 identities and PeerIDs",
      "operator-signed BASIC consent from each runtime",
      "mutual authenticated application messaging",
      "membership ledger replicated to durable storage on both peers",
      "restart and peer-loss recovery verified from the surviving replica"
    ]
  }
};
fs.mkdirSync("artifacts/verified", {recursive:true});
fs.writeFileSync("artifacts/verified/cross-runner-federation.json", JSON.stringify(report,null,2));
console.log("IAOGPT_CROSS_RUNNER_FEDERATION_VERIFIED " + JSON.stringify(report));
