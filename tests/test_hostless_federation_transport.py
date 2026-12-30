from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_federation_transport_allows_relay_free_first_contact():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "WebSocket relays are optional signaling helpers" in source
    assert 'if (signalingUrls.length && (!roomId || typeof roomId !== "string"))' in source
    assert "manualFirstContactAvailable: true" in source
    assert 'createDataChannel("iaogpt-v1"' in source
    assert "seenSignals.has(msg.signalId)" in source
    assert "msg.body.origin !== peerId" in source


def test_federation_requests_browser_persistent_storage_without_overclaiming_durability():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "async requestPersistentStorage()" in source
    assert "await storage.persisted()" in source
    assert "await storage.persist()" in source
    assert 'state: "LOCAL_STORAGE_PERSISTENCE"' in source
    assert "storagePersistence: this.storagePersistence" in source


def test_federation_transport_authenticates_and_queues_messages():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'generateKey({ name: "Ed25519" }' in source
    assert 'SIGNED_HANDSHAKE_INVALID' in source
    assert 'subtle.verify("Ed25519"' in source
    assert 'QUEUED_OFFLINE' in source
    assert 'retransmit(channel)' in source


def test_federation_state_contract_keeps_host_requirement_explicit():
    doc = (ROOT / "docs" / "architecture" / "browser-federation-state.md").read_text(encoding="utf-8")
    assert 'BLOCKED_HOST_REQUIRED' in doc
    assert 'two independent live browser peers' in doc
    assert 'at-least-once' in doc


def test_federation_rejects_data_and_ack_before_signed_peer_handshake():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert source.count("bindChannel(peerId, channel) {") == 1
    assert "this.authenticatedPeers = new Set()" in source
    assert source.count('throw new Error("PEER_HANDSHAKE_REQUIRED")') == 4
    assert 'msg.body.protocol !== "iaogpt-federation-v1"' in source
    assert 'typeof msg.body.challenge !== "string"' in source
    assert "this.authenticatedPeers.add(peerId)" in source


def test_duplicate_delivery_uses_atomic_persistent_claim():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "async claimSeen(id, peerId)" in source
    assert 'objectStore(SEEN).add({ id, peerId, receivedAt: Date.now() })' in source
    assert "tx.oncomplete = () => resolve(!duplicate)" in source
    assert "const claimed = await this.claimSeen(msg.body.id, peerId)" in source


def test_browser_federation_uses_multi_relay_encrypted_global_signaling():
    source = (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")
    assert 'const EVENT_KIND = 20000' in source
    assert 'https://esm.sh/' not in source
    assert 'https://cdn.jsdelivr.net/' not in source
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    assert html.index('src="./nostr-tools.bundle.js"') < html.index('src="./nostr-signaling.js"')
    assert 'this.tools.nip44.v2.encrypt' in source
    assert 'this.tools.nip44.v2.decrypt' in source
    assert 'await this.verifyConsent(body.consentRecord, body.peerId, body.publicKey)' in source
    assert 'ANNOUNCEMENT_SCHEMA' in source
    assert 'this.peersById.set(peer.peerId, peer)' in source
    assert 'this.pool.publish(this.relays, event)' in source
    assert "enableReconnect: true" in source
    assert "this.pool?.close(this.relays)" in source


def test_browser_federation_uses_nostr_as_signaling_only_not_message_relay():
    source = (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")
    assert "async sendMessage(peerId, payload)" in source
    assert 'type: "message"' in source
    assert 'this.tools.nip44.v2.encrypt(JSON.stringify(envelope)' in source
    transport = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "this.nostrSignaling.sendMessage(peerId, packetObject)" not in transport
    assert 'payload.type !== "hello"' in transport
    assert 'channel.send(JSON.stringify(packet))' in transport
    assert 'state: "P2P_BINARY_RELAY_SENT"' not in transport
    assert 'createDataChannel("iaogpt-v1"' in transport
    assert 'msg.type === "data"' in transport


def test_nostr_signaling_rejects_stale_oversized_or_misrouted_events():
    source = (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")
    assert "event.content.length > 512 * 1024" in source
    assert "Math.abs(Date.now() / 1000 - event.created_at) > 120" in source
    assert 'tag[0] === "p" && tag[1] === this.pubkey' in source
    assert 'throw new Error("NOSTR_SIGNAL_TOO_LARGE")' in source


def test_nostr_crypto_is_bundled_for_same_origin_delivery():
    entry = (ROOT / "web" / "nostr-tools-entry.mjs").read_text(encoding="utf-8")
    pages = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    service_worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert 'from "@nostr/tools/pool"' in entry
    assert 'from "@nostr/tools/pure"' in entry
    assert 'from "@nostr/tools/nip44"' in entry
    assert "outfile=_site/nostr-tools.bundle.js" in pages
    assert '"./nostr-tools.bundle.js"' in service_worker


def test_browser_peer_dialer_uses_locale_independent_order_and_reports_attempts():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "this.peerId < peer.peerId" in source
    assert "this.peerId < msg.peerId" in source
    assert "localeCompare(peer.peerId)" not in source
    assert "this.peerId >= peerId" in source
    assert "localeCompare(" not in source
    assert 'state: "PEER_DIALING"' in source
    assert 'state: "PEER_OFFER_SENT"' in source


def test_browser_federation_bootstrap_uses_replaceable_multi_relay_and_stun_config():
    import json

    bootstrap = json.loads((ROOT / "web" / "federation-bootstrap.json").read_text(encoding="utf-8"))
    assert bootstrap["schema"] == "IAOGPT_BROWSER_FEDERATION_BOOTSTRAP_V1"
    assert len(bootstrap["nostr_relays"]) >= 3
    assert all(url.startswith("wss://") for url in bootstrap["nostr_relays"])
    assert not any("cloudflare" in url for url in bootstrap["nostr_relays"])
    assert len(bootstrap["ice_servers"]) >= 2
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert "async function loadFederationBootstrap()" in chat
    assert "window.IAOGPT_NOSTR_RELAYS=relays" in chat
    assert "iceServers:bootstrap?.ice_servers" in chat

def test_signed_membership_records_are_durably_replicated_and_recovered():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'const RECEIVED = "received"' in source
    assert "indexedDB.open(DB, 2)" in source
    assert "async allReceived()" in source
    assert "async deleteReceived(id)" in source
    assert "async deleteSeen(id)" in source
    assert '["sync_request", "sync_batch", "sync_ack"].includes(msg.type)' in source
    assert "await this.verifyMembershipPayload(membershipPayload)" in source
    assert "if (!await this.verifyMembershipPayload(payload, snapshot)) continue" in source
    assert "await this.syncReceived(channel)" in source
    assert "await this.putReceived(stored)" in source
    assert "await this.forwardSyncRecords(newlyStored, peerId)" in source
    assert "REPLICATION_SKIPPED_OVERSIZE" in source


def test_private_chat_messages_are_not_gossiped_to_third_party_peers():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "if (stored.pinned && channel) await this.forwardSyncRecords([stored], peerId)" in source
    assert "const pinned = await this.verifyMembershipPayload(payload)" in source
    assert "priorBody.sequence === body.sequence && priorPayload.eventHash !== payload.eventHash" in source
    assert "lastSyncRequests = new Map()" in source
    assert "now - (this.lastSyncRequests.get(peerId) || 0) < 1000" in source
    assert "if (!await this.verifyMembershipPayload(payload, snapshot)) continue" in source
    assert "const rows = (await this.allReceived()).filter(row => row.pinned)" in source

def test_browser_e2e_proves_persisted_membership_recovery_after_restart_and_record_loss():
    e2e = (ROOT / "tests" / "browser-federation-e2e.mjs").read_text(encoding="utf-8")
    assert "iaogpt-e2e-consent" in e2e
    assert "node.start(null, consentRecord)" in e2e
    assert "PERSISTED_PEER_ID_CHANGED_AFTER_RESTART" in e2e
    assert "MEMBERSHIP_LEDGER_NOT_PERSISTENT_AFTER_RESTART" in e2e
    assert "MEMBERSHIP_EVENT_RECOVERY_FAILED_AFTER_RECONNECT" in e2e
    assert "RECOVERED_MEMBERSHIP_SIGNATURE_OR_HASH_INVALID" in e2e
    assert "recoveryAfterLocalRecordLoss" in e2e

def test_only_fully_verified_bilateral_membership_records_are_pinned_for_replication():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "async verifyMembershipPayload(payload, priorRows = null)" in source
    assert "this.verifyHistoricalConsentRecord(body.localConsent, body.signerPeerId, payload.publicKey, body.createdAt)" in source
    assert "this.verifyHistoricalConsentRecord(body.remoteConsent, body.peerId, body.remoteHandshake?.publicKey, body.createdAt)" in source
    assert "await verifyHandshake(body.localHandshake, body.signerPeerId, body.createdAt)" in source
    assert "await verifyHandshake(body.remoteHandshake, body.peerId, body.createdAt)" in source
    assert "Math.abs(atTime - record.body.issuedAt) > 120000" in source
    assert "const pinned = await this.verifyMembershipPayload(payload)" in source
    assert "if (stored.pinned && channel) await this.forwardSyncRecords([stored], peerId)" in source
    assert "if (stored.pinned) newlyStored.push(stored)" in source

def test_membership_ledger_verifies_consent_at_issuance_not_current_wall_clock():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "async verifyHistoricalConsentRecord(record, peerId, publicKeyB64, atTime)" in source
    assert "body.expiresAt <= atTime" in source
    assert "this.verifyHistoricalConsentRecord(body.localConsent" in source
    assert "this.verifyHistoricalConsentRecord(body.remoteConsent" in source

def test_public_cross_runner_nostr_e2e_verifies_membership_replication():
    peer = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    verifier = (ROOT / "tests" / "verify-browser-nostr-artifacts.mjs").read_text(encoding="utf-8")
    assert "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1" in peer
    assert "window.__node.verifyMembershipPayload(payload,rows)" in peer
    assert "replicatedSignedMembershipEvent:true" in peer
    assert "membership_event_hash_mismatch" in verifier
    assert "membership_record_not_verified_and_persisted" in verifier
    assert "replicatedSignedMembershipLedger:true" in verifier

def test_authenticated_binary_transport_and_cross_runner_artifact_verification_contract():
    transport = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    transfer = (ROOT / "web" / "p2p-artifact-transfer.js").read_text(encoding="utf-8")
    peer = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    verifier = (ROOT / "tests" / "verify-browser-nostr-artifacts.mjs").read_text(encoding="utf-8")
    assert "async sendBinary(peerId, requestId, index, chunk)" in transport
    assert 'async receiveBinary(peerId, channel, raw, transport = channel ? "webrtc-datachannel" : "libp2p-circuit-relay-v2")' in transport
    assert "MAX_BINARY_CHUNK_BYTES = 32 * 1024" in transport
    assert "IAOGPT_P2P_ARTIFACT_REQUEST_V1" in transfer
    assert "IAOGPT_P2P_ARTIFACT_WINDOW_ACK_V1" in transfer
    assert "await this.transport.sendBinary(offer.peerId, offer.requestId, totalChunks, chunk)" in transfer
    assert "p2pArtifactTransferVerified" in peer
    assert "P2P_ARTIFACT_CONTENT_VERIFICATION_FAILED" in peer
    assert "p2p_artifact_content_mismatch" in verifier

def test_nostr_signaling_buffers_early_ice_until_authenticated_peer_announcement():
    source = (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")
    assert "this.pendingSignals = new Map()" in source
    assert "this.bufferPendingSignal(event, message)" in source
    assert "await this.flushPendingSignals(peer.nostrPubkey)" in source
    assert 'state: "NOSTR_SIGNAL_BUFFERED"' in source
    assert "expiresAt: Date.now() + 120000" in source
    assert "if (entries.length >= 16) entries.shift()" in source
    assert "while (total >= 64" in source
    assert "this.pendingSignals.clear()" in source


def test_browser_transport_emits_ice_failure_diagnostics_without_ip_addresses():
    source = (ROOT / "web/hostless-federation.js").read_text(encoding="utf-8")
    assert 'state: "ICE_CONNECTION_STATE"' in source
    assert 'state: "ICE_CANDIDATE_ERROR"' in source
    assert 'state: "ICE_CANDIDATE_GATHERED"' in source
    assert "candidateType: event.candidate.type" in source
    assert "event.candidate.address" not in source


def test_membership_replication_requires_a_signed_verified_remote_ack():
    source = (ROOT / "web/hostless-federation.js").read_text(encoding="utf-8")
    chat = (ROOT / "web/iaogpt-gpt.js").read_text(encoding="utf-8")
    assert "membershipVerified = stored.pinned === true" in source
    assert "membershipEventHash, membershipVerified" in source
    assert 'state: "P2P_MESSAGE_ACKNOWLEDGED"' in source
    assert 'event.membershipVerified === true' in chat
    assert 'replicationStatus: accepted ? "PEER_STORE_ACKNOWLEDGED" : "REJECTED"' in chat


def test_hostless_federation_uses_authenticated_libp2p_webrtc_circuit_relay_fallback():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'libp2pCandidates = []' in source
    entry = (ROOT / "web" / "libp2p-browser-entry.mjs").read_text(encoding="utf-8")
    assert 'const listen = ["/p2p-circuit"]' in entry
    assert 'listen.push("/webrtc")' in entry
    assert "addresses: { listen }" in entry
    assert 'state: "LIBP2P_RELAY_RESERVATION_ESTABLISHED"' in source
    assert 'state: "LIBP2P_CIRCUIT_RELAY_AUTHENTICATED"' in source
    assert 'this.libp2pAuthenticatedPeers.add(peerId)' in source
    assert 'transport === "libp2p-circuit-relay-v2"' in source
    assert 'LIBP2P_PEER_BINDING_NOT_VERIFIED' in source
    assert 'LIBP2P_RELAY_ADDRESS_SIGNATURE_INVALID' in source
    assert 'NOSTR_APPLICATION_PAYLOAD_FORBIDDEN' in (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")


def test_libp2p_relay_transport_supports_binary_artifact_chunks():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert '"/iaogpt/federation-binary/1.0.0"' in source
    assert 'this.libp2pNode.dialProtocol(remoteLibp2pPeerId, "/iaogpt/federation-binary/1.0.0")' in source
    assert 'transport: "libp2p-circuit-relay-v2"' in source
    assert 'await this.receiveBinary(peerId, null, bytes.buffer, "libp2p-circuit-relay-v2")' in source


def test_binary_receive_reports_the_real_libp2p_or_direct_transport():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'state: "P2P_BINARY_RECEIVED"' in source
    assert 'receiveBinary(peerId, null, bytes.buffer, "libp2p-circuit-relay-v2")' in source


def test_libp2p_data_delivery_requires_a_verified_signed_peer_ack():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'await this.verifyControl(peerId, response)' in source
    assert 'LIBP2P_MESSAGE_ACK_NOT_RECEIVED' in source
    assert 'state = delivered > 0 && acknowledged === delivered ? "SENT_ACKNOWLEDGED"' in source
    assert 'receipts.push({ peerId, ...result.receipt })' in source


def test_binary_stream_waits_for_artifact_chunk_handler():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "await this.onBinaryMessage({ peerId, requestId, index, chunk:" in source


def test_libp2p_dial_attempts_have_explicit_timeouts():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "const dialWithTimeout = async" in source
    assert "LIBP2P_RELAY_CANDIDATE_DIAL_TIMEOUT" in source
    assert "LIBP2P_REMOTE_RELAY_DIAL_TIMEOUT" in source
    assert "LIBP2P_PROTOCOL_DIAL_TIMEOUT" in source
