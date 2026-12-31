from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHAT_HTML = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
CHAT_JS = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")


def test_single_public_chat_explains_first_send_basic_federation_opt_in():
    assert 'id="new-chat"' in CHAT_HTML
    assert "Al pulsar «Enviar» por primera vez" in CHAT_HTML
    assert "envío del mensaje y la incorporación BASIC" in CHAT_HTML
    assert "handshake criptográfico bilateral" in CHAT_HTML
    assert "puede transmitirse a peers autenticados" in CHAT_HTML
    assert "No autoriza tareas remotas ni acceso a datos privados." in CHAT_HTML
    assert 'type="module" src="./iaogpt-gpt.js"' in CHAT_HTML
    assert 'id="federation-status"' in CHAT_HTML
    assert "federation-invitation.html" not in CHAT_HTML


def test_first_send_is_the_only_action_that_signs_limited_basic_consent():
    assert 'function newChat(){if(busy)return;turns=[];' in CHAT_JS
    assert 'firstSendOptIn=consent().then(async authorization=>{await startFederation(authorization.identity,authorization.consentRecord);firstSendConsentReady=true;updatePeerPairingControls();await sendFederatedMessage(text);return true})' in CHAT_JS
    assert 'consent:"EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN"' in CHAT_JS
    assert 'trigger:"FIRST_CHAT_SEND"' in CHAT_JS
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
    assert "MEMBER" not in CHAT_JS
    assert "body.expiresAt<=now" in CHAT_JS


def test_new_chat_does_not_create_identity_before_explicit_user_action():
    assert "load();}" not in CHAT_JS
    assert 'function newChat()' in CHAT_JS
    assert 'consent().then(' in CHAT_JS
    assert 'load();' in CHAT_JS


def test_federation_identity_uses_non_exportable_ed25519_private_key():
    assert 'generateKey({name:"Ed25519"},false,["sign","verify"])' in CHAT_JS
    assert 'privateKey:pair.privateKey' in CHAT_JS
    assert 'crypto.subtle.exportKey("raw",pair.publicKey)' in CHAT_JS


def test_service_worker_caches_the_single_chat_shell_without_legacy_invitation_pages():
    source = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert 'const CACHE_PREFIX = "iaogpt-chat-shell-"' in source
    assert 'const CACHE = CACHE_PREFIX + "v10"' in source
    assert '"./iaogpt-gpt.html"' in source
    assert '"./iaogpt-gpt.js"' in source
    assert "federation-invitation.html" not in source
    assert "local-chat.html" not in source


def test_first_send_starts_the_federation_transport_with_the_consent_identity():
    transport = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert '<script src="./hostless-federation.js"></script>' in CHAT_HTML
    assert 'firstSendOptIn=consent().then(async authorization=>{await startFederation(authorization.identity,authorization.consentRecord);firstSendConsentReady=true;updatePeerPairingControls();await sendFederatedMessage(text);return true})' in CHAT_JS
    assert 'async function startFederation(identity,consentRecord)' in CHAT_JS
    assert 'await instance.start(identity,consentRecord)' in CHAT_JS
    assert 'new Transport({signalingUrls:[]' in CHAT_JS
    assert 'async start(providedIdentity, providedConsentRecord)' in transport
    assert 'this.identity = await this.loadIdentity(providedIdentity)' in transport
    assert 'verifyConsentRecord(this.consentRecord, this.peerId, publicKey)' in transport
    assert 'verifyConsentRecord(msg.consent, peerId, msg.publicKey)' in transport
    assert 'consent: this.consentRecord' in transport
    assert 'consentRecord: msg.consent' in transport
    assert 'handshake: msg.body' in transport
    assert 'localHandshake: this.localHandshakes.get(peerId)' in transport
    assert 'SIGNED_FEDERATION_CONSENT_INVALID' in transport
    assert 'LOCAL_FEDERATION_CONSENT_INVALID' in transport
    assert 'status:"BASIC_PEER_AUTHENTICATED"' in CHAT_JS
    assert 'authenticatedPeers:[...peers.filter(peer=>peer.peerId!==event.peerId),proof]' in CHAT_JS
    assert 'localHandshake:event.localHandshake' in CHAT_JS
    assert 'federationEvidenceQueue=federationEvidenceQueue.then(async()=>{' in CHAT_JS
    assert 'FEDERATION_IDENTITY_KEYPAIR_INVALID' in transport
    assert 'await digest(b64ToBytes(msg.publicKey))' in transport
    assert 'const publicKey = bytesToB64(await crypto.subtle.exportKey("raw", this.identity.publicKey))' in transport
    assert 'this.peerId = await digest(b64ToBytes(publicKey))' in transport
    assert 'await digest(b64ToBytes(card.publicKey))' in transport
    assert '"./hostless-federation.js"' in worker
    assert 'const CACHE = CACHE_PREFIX + "v10"' in worker


def test_chat_messages_are_signed_and_queued_for_federation_after_first_send():
    assert 'async function sendFederatedMessage(content)' in CHAT_JS
    assert 'federation.send({schema:"IAOGPT_CHAT_MESSAGE_V1",conversationId:active,content,createdAt:Date.now()})' in CHAT_JS
    assert 'await sendFederatedMessage(text)' in CHAT_JS
    assert 'if(firstSendConsentReady)federatedSend=sendFederatedMessage(text)' in CHAT_JS
    assert 'Federación: mensaje firmado y guardado en cola local; esperando peer.' in CHAT_JS


def test_authenticated_federation_chat_messages_are_rendered_without_remote_execution():
    assert 'payload?.schema==="IAOGPT_CHAT_MESSAGE_V1"' in CHAT_JS
    assert 'add("peer",payload.content)' in CHAT_JS
    assert 'federationStatus.textContent="Federación: mensaje firmado y verificado recibido de "' in CHAT_JS
    assert '.message.peer{' in CHAT_HTML


def test_browser_federation_peers_must_present_signed_basic_consent():
    e2e = (ROOT / "tests" / "browser-federation-e2e.mjs").read_text(encoding="utf-8")
    assert "missingConsentRejected" in e2e
    assert "FEDERATION_STARTED_WITHOUT_SIGNED_CONSENT" in e2e
    assert "node.start(identity, consentRecord)" in e2e
    assert "mutualSignedConsent: true" in e2e
    assert "MUTUAL_SIGNED_CONSENT_EVIDENCE_INVALID" in e2e
    assert "localHandshakeValid" in e2e


def test_offline_web_rtc_invitations_are_signed_recipient_bound_and_replay_protected():
    transport = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'protocol: "iaogpt-offline-invitation-v2"' in transport
    assert transport.count("IAOGPT_OFFLINE_INVITATION_V2") >= 2
    assert 'body.to !== this.peerId' in transport
    assert 'body.expiresAt <= now' in transport
    assert 'body.expiresAt - body.issuedAt > 10 * 60 * 1000' in transport
    assert 'body.replyTo !== expectedReplyTo' in transport
    assert 'objectStore(SEEN).add({' in transport
    assert 'OFFLINE_INVITATION_REPLAY' in transport
    assert 'this.pendingInvitations.set(peerId, invitation.body.nonce)' in transport
    assert 'signInvitation("answer", peerId, pc.localDescription, body.nonce)' in transport
    assert 'this.pendingInvitations.delete(peerId)' in transport
    assert 'this.authenticatedPeers.add(peerId)' in transport
    assert 'SIGNED_FEDERATION_CONSENT_INVALID' in transport


def test_browser_e2e_exercises_offline_invitation_tampering_and_persistent_replay():
    e2e = (ROOT / "tests" / "browser-federation-e2e.mjs").read_text(encoding="utf-8")
    assert "OFFLINE_INVITATION_TAMPER_NOT_REJECTED" in e2e
    assert "OFFLINE_INVITATION_WRONG_RECIPIENT_NOT_REJECTED" in e2e
    assert "OFFLINE_INVITATION_EXPIRY_NOT_REJECTED" in e2e
    assert "OFFLINE_INVITATION_REPLAY_NOT_REJECTED" in e2e
    assert "OFFLINE_INVITATION_REPLAY_AFTER_RESTART_NOT_REJECTED" in e2e
