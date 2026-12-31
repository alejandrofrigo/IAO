import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHAT_HTML = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
CHAT_JS = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")


def test_single_public_chat_explains_new_chat_basic_federation_opt_in():
    assert 'id="new-chat"' in CHAT_HTML
    assert "Al pulsar «Nuevo chat»" in CHAT_HTML
    assert "participación BASIC en la federación IAOGPT" in CHAT_HTML
    assert "handshake criptográfico bilateral" in CHAT_HTML
    assert "puede transmitirse a peers autenticados" in CHAT_HTML
    assert "No autoriza tareas remotas ni acceso a datos privados." in CHAT_HTML
    assert 'type="module" src="./iaogpt-gpt.js"' in CHAT_HTML
    assert 'id="federation-status"' in CHAT_HTML
    assert "federation-invitation.html" not in CHAT_HTML


def test_new_chat_and_first_send_are_explicit_limited_basic_consent_actions():
    assert 'function newChat(){if(busy)return;turns=[];' in CHAT_JS
    assert 'await startFederation(authorization.identity,authorization.consentRecord)' in CHAT_JS
    assert 'consent("NEW_CHAT_CLICK")' in CHAT_JS
    assert 'firstSendOptIn=(async()=>{let authorization=null;' in CHAT_JS
    assert 'if(!authorization)authorization=await consent("FIRST_CHAT_SEND")' in CHAT_JS
    assert 'await startFederation(authorization.identity,authorization.consentRecord)' in CHAT_JS
    assert 'await sendFederatedMessage(text)' in CHAT_JS
    assert 'consent("NEW_CHAT_CLICK")' in CHAT_JS
    assert 'consent:isNewChat?"EXPLICIT_NEW_CHAT_ACTION":"EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN"' in CHAT_JS
    assert 'expiresAt:now+31536000000,consent:isNewChat?"EXPLICIT_NEW_CHAT_ACTION":"EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN",trigger}' in CHAT_JS
    assert 'body?.trigger==="NEW_CHAT_CLICK"' in CHAT_JS
    assert 'consent:isNewChat?"EXPLICIT_NEW_CHAT_ACTION":"EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN"' in CHAT_JS
    assert 'trigger!=="FIRST_CHAT_SEND"' in CHAT_JS
    assert 'crypto.subtle.sign("Ed25519"' in CHAT_JS
    assert 'capabilities:["federation.message"]' in CHAT_JS
    for capability in (
        "remote.task.execute",
        "storage.contribute",
        "relay.host",
        "federated.memory.sync",
        "device.control",
        "private.data.read",
    ):
        assert capability in CHAT_JS
    assert 'status:"CONSENT_SIGNED_CANDIDATE"' in CHAT_JS


def test_chat_does_not_claim_federation_membership_without_handshake():
    assert "handshake criptográfico bilateral" in CHAT_HTML
    assert "Federación: transporte no iniciado." in CHAT_JS
    assert "CONSENT_SIGNED_CANDIDATE" in CHAT_JS
    assert "CONSENT_SIGNED_CANDIDATE" in CHAT_JS
    assert 'status:"MEMBER"' not in CHAT_JS
    assert 'status:"ACCREDITED"' not in CHAT_JS
    assert "body.expiresAt<=now" in CHAT_JS


def test_new_chat_does_not_create_identity_before_explicit_user_action():
    assert "load();}" not in CHAT_JS
    assert 'function newChat()' in CHAT_JS
    assert 'consent("NEW_CHAT_CLICK")' in CHAT_JS
    assert 'load();' in CHAT_JS


def test_federation_identity_uses_non_exportable_ed25519_private_key():
    assert 'generateKey({name:"Ed25519"},false,["sign","verify"])' in CHAT_JS
    assert 'privateKey:pair.privateKey' in CHAT_JS
    assert 'crypto.subtle.exportKey("raw",pair.publicKey)' in CHAT_JS


def test_service_worker_caches_the_single_chat_shell_without_legacy_invitation_pages():
    source = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert 'const CACHE_PREFIX = "iaogpt-chat-shell-"' in source
    assert 'const CACHE = CACHE_PREFIX + "v18"' in source
    assert '"./iaogpt-gpt.html"' in source
    assert '"./iaogpt-gpt.js"' in source
    assert '"./federation-bootstrap.json"' in source
    assert '"./p2p-artifact-transfer.js"' in source
    assert "federation-invitation.html" not in source
    assert "local-chat.html" not in source
    assert '"./index.html"' not in source
    assert '"./"' not in source


def test_new_chat_starts_federation_and_first_send_remains_a_fallback():
    transport = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert '<script src="./hostless-federation.js"></script>' in CHAT_HTML
    assert 'firstSendOptIn=(async()=>{let authorization=null;' in CHAT_JS
    assert 'if(!authorization)authorization=await consent("FIRST_CHAT_SEND")' in CHAT_JS
    assert 'await startFederation(authorization.identity,authorization.consentRecord)' in CHAT_JS
    assert 'await sendFederatedMessage(text)' in CHAT_JS
    assert 'async function startFederation(identity,consentRecord)' in CHAT_JS
    assert 'await instance.start(identity,consentRecord)' in CHAT_JS
    assert "instance=new Transport({" in CHAT_JS
    assert "nostrRelays:bootstrap?.nostr_relays?.length?bootstrap.nostr_relays:undefined" in CHAT_JS
    assert 'async start(providedIdentity, providedConsentRecord)' in transport
    assert 'this.nostrRelays = Array.isArray(nostrRelays)' in transport
    assert 'if (this.nostrRelays) nostrOptions.relays = this.nostrRelays' in transport
    assert 'this.identity = await this.loadIdentity(providedIdentity)' in transport
    assert 'verifyConsentRecord(this.consentRecord, this.peerId, publicKey)' in transport
    assert 'verifyConsentRecord(msg.consent, peerId, msg.publicKey)' in transport
    assert 'consent: this.consentRecord' in transport
    assert 'consentRecord: msg.consent' in transport
    assert 'handshake: msg.body' in transport
    assert 'localHandshake: this.localHandshakes.get(peerId)' in transport
    assert 'SIGNED_FEDERATION_CONSENT_INVALID' in transport
    assert 'LOCAL_FEDERATION_CONSENT_INVALID' in transport
    assert 'status: peerStoreAcknowledged ? "BASIC_PEER_AUTHENTICATED_PEER_STORE_ACKNOWLEDGED" : "BASIC_PEER_AUTHENTICATED_PENDING_REPLICATION"' in CHAT_JS
    assert 'authenticatedPeers: [...peers.filter(peer => peer.peerId !== event.peerId), {' in CHAT_JS
    assert "replicated: false, replicationStatus" in CHAT_JS
    assert 'localHandshake: event.localHandshake' in CHAT_JS
    assert 'federationEvidenceQueue = federationEvidenceQueue.then(async () => {' in CHAT_JS
    assert 'FEDERATION_IDENTITY_KEYPAIR_INVALID' in transport
    assert 'await digest(b64ToBytes(msg.publicKey))' in transport
    assert 'const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey))' in transport
    assert 'this.peerId = await digest(b64ToBytes(publicKey))' in transport
    assert 'await digest(b64ToBytes(card.publicKey))' in transport
    assert '"./hostless-federation.js"' in worker
    assert 'const CACHE = CACHE_PREFIX + "v18"' in worker


def test_chat_messages_are_signed_and_queued_for_federation_after_first_send():
    assert 'async function sendFederatedMessage(content)' in CHAT_JS
    assert 'federation.send({schema:"IAOGPT_CHAT_MESSAGE_V1",conversationId:active,content,createdAt:Date.now()})' in CHAT_JS
    assert 'await sendFederatedMessage(text)' in CHAT_JS
    assert 'if(firstSendConsentReady)federatedSend=sendFederatedMessage(text)' in CHAT_JS
    assert 'Federación: mensaje firmado y guardado en cola local; esperando peer.' in CHAT_JS


def test_authenticated_federation_chat_messages_are_rendered_without_remote_execution():
    assert 'payload?.schema === "IAOGPT_CHAT_MESSAGE_V1"' in CHAT_JS
    assert 'add("peer", payload.content)' in CHAT_JS
    assert 'federationStatus.textContent = "Federación: mensaje firmado recibido de "' in CHAT_JS
    assert '.message.peer{' in CHAT_HTML


def test_browser_federation_peers_must_present_signed_basic_consent():
    e2e = (ROOT / "tests" / "browser-federation-e2e.mjs").read_text(encoding="utf-8")
    assert "missingConsentRejected" in e2e
    assert "FEDERATION_STARTED_WITHOUT_SIGNED_CONSENT" in e2e
    assert "node.start(identity, consentRecord)" in e2e
    assert "mutualSignedConsent: true" in e2e
    assert "MUTUAL_SIGNED_CONSENT_EVIDENCE_INVALID" in e2e
    assert "localHandshakeValid" in e2e

def test_bilateral_membership_events_are_signed_chained_and_verified_before_persistence():
    assert "async function acceptMembershipEvent(payload, transport)" in CHAT_JS
    assert "MEMBERSHIP_EVENT_SIGNATURE_INVALID" in CHAT_JS
    assert "MEMBERSHIP_EVENT_BILATERAL_CONSENT_INVALID" in CHAT_JS
    assert "verifyHistoricalConsentRecord" in CHAT_JS
    assert "MEMBERSHIP_EVENT_HANDSHAKE_INVALID" in CHAT_JS
    assert "Math.abs(atTime - record.body.issuedAt) > 120000" in CHAT_JS
    assert 'type: "BASIC_PEER_AUTHENTICATED"' in CHAT_JS
    assert "sequence:" in CHAT_JS
    assert "previousHash:" in CHAT_JS
    assert "membershipEvent.eventHash" in CHAT_JS
    assert "await transport?.send?.(JSON.stringify(membershipEvent))" in CHAT_JS
    assert "await transport.verifyMembershipPayload(payload, receivedRows)" in CHAT_JS
    assert "const verifiedChain = new Map()" in CHAT_JS
    assert "previousHash: previous?.eventHash || null" in CHAT_JS
    assert 'payload?.schema === "IAOGPT_FEDERATION_MEMBERSHIP_EVENT_V1"' in CHAT_JS
    assert "chainVerified" in CHAT_JS


def test_nostr_identity_hello_does_not_accredit_membership_without_data_channel():
    transport = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'const authenticationState = transport === "libp2p-circuit-relay-v2"' in transport
    assert '? "LIBP2P_PEER_AUTHENTICATED"' in transport
    assert ': channel ? "PEER_AUTHENTICATED" : "PEER_IDENTITY_AUTHENTICATED"' in transport
    assert 'this.authenticatedPeers.add(peerId)' in transport
    assert 'this.libp2pAuthenticatedPeers.add(peerId)' in transport
    assert 'event.state === "PEER_IDENTITY_AUTHENTICATED"' in chat
    assert 'IDENTITY_VERIFIED_WAITING_FOR_DATA_CHANNEL' in chat
    assert 'event.state === "PEER_AUTHENTICATED" && ["webrtc-datachannel","libp2p-circuit-relay-v2"].includes(event.transport)' in chat
    assert 'const replicationStatus = peerStoreAcknowledged ? "PEER_STORE_ACKNOWLEDGED" :' in chat
    assert 'replicated: false' in chat


def test_membership_peer_store_ack_requires_matching_event_hash_and_signer():
    source = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'receipt?.body?.membershipVerified === true' in source
    assert 'receipt.body.membershipEventHash === membershipEvent.eventHash' in source
    assert 'receipt.body.from === event.peerId' in source
    assert 'peerStoreAcknowledged, replicated: false, replicationStatus' in source


def test_first_send_reuses_valid_new_chat_consent_after_transport_retry():
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'const storedIdentity=await read("ed25519"),storedConsent=await read("basic-consent")' in script
    assert 'verifyConsentRecord(storedConsent,storedIdentity)' in script
    assert 'if(!authorization)authorization=await consent("FIRST_CHAT_SEND")' in script


def test_bootstrap_keeps_nostr_as_signaling_and_p2p_as_application_transport():
    bootstrap = json.loads((ROOT / "web" / "federation-bootstrap.json").read_text(encoding="utf-8"))
    policy = bootstrap["policy"]
    assert policy["signaling_relay_role"] == "nostr_ephemeral_discovery_and_signaling_only"
    assert policy["application_messages"] == "authenticated_webrtc_datachannel_or_libp2p_circuit_relay_stream"
    assert policy["transport_fallback_order"] == ["webrtc-datachannel", "libp2p-circuit-relay-v2"]
    assert "relay.host" in policy["denied_capabilities"]
    assert "storage.contribute" in policy["denied_capabilities"]
