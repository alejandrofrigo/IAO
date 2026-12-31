import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_browser_libp2p_bootstrap_is_discovery_only_and_expiring():
    manifest = json.loads((ROOT / "web" / "libp2p-browser-bootstrap.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "IAOGPT_LIBP2P_BROWSER_BOOTSTRAP_CANDIDATES_V1"
    assert manifest["discoveryOnly"] is True
    assert manifest["candidateOnly"] is True
    assert manifest["browserVerified"] is False
    assert "browserVerification" not in manifest
    assert len(manifest["candidates"]) >= 1
    assert all(peer["verificationStatus"] == "DISCOVERY_RELAY_RESERVATION_OBSERVED" for peer in manifest["candidates"])
    assert all(peer["sourceReportSha256"] == manifest["source"]["reportSha256"] for peer in manifest["candidates"])
    assert all(peer["expiresAt"] == manifest["expiresAt"] for peer in manifest["candidates"])
    assert manifest["enrollmentPerformed"] is False
    assert manifest["applicationMessagesSent"] is False
    assert manifest["expiresAt"] > manifest["source"]["observedAt"]
    assert isinstance(manifest["source"]["runId"], str) and manifest["source"]["runId"]
    assert len(manifest["source"]["reportSha256"]) == 64
    assert len(manifest["candidates"]) >= 1
    for peer in manifest["candidates"]:
        assert peer["transport"] in {"webtransport", "websockets"}
        if peer["transport"] == "webtransport":
            assert "/quic-v1/webtransport/" in peer["multiaddr"]
            assert "/certhash/" in peer["multiaddr"] or peer["multiaddr"].startswith("/dns/")
            assert peer["multiaddr"].startswith(("/ip4/", "/dns/"))
        else:
            assert "/tls/ws" in peer["multiaddr"]
            assert peer["multiaddr"].startswith(("/dns4/", "/dns6/"))
        assert peer["multiaddr"].endswith("/p2p/" + peer["peerId"])


def test_browser_libp2p_runtime_uses_native_webtransport_without_granting_membership():
    entry = (ROOT / "web" / "libp2p-browser-entry.mjs").read_text(encoding="utf-8")
    probe = (ROOT / "web" / "libp2p-browser-probe.js").read_text(encoding="utf-8")
    assert 'from "@libp2p/webtransport"' in entry
    assert 'from "@libp2p/websockets"' in entry
    assert 'from "libp2p"' in entry
    assert 'from "@multiformats/multiaddr"' in entry
    assert "api.multiaddr(candidate.multiaddr)" in probe
    assert "window.IAOGPT_LIBP2P_BROWSER" in entry
    assert "connectionEncrypters: [noise()]" in entry
    assert "connectionEncryption:" not in entry
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    control_handler = hostless.split('await node.handle("/iaogpt/federation/1.0.0"', 1)[1].split(
        'await node.handle("/iaogpt/federation-binary/1.0.0"', 1
    )[0]
    binary_handler = hostless.split('await node.handle("/iaogpt/federation-binary/1.0.0"', 1)[1].split(
        "await node.start();", 1
    )[0]
    assert "async (handlerContext = {}) =>" in control_handler
    assert "LIBP2P_CONTROL_HANDLER_INVOKED" in control_handler
    assert "LIBP2P_CONTROL_HANDLER_CONTEXT_INVALID" in control_handler
    assert control_handler.index("LIBP2P_CONTROL_HANDLER_INVOKED") < control_handler.index("connection.remotePeer.toString()")
    assert "async ({ stream, connection }) =>" in binary_handler
    assert "async (stream, connection) =>" not in hostless
    assert "sendLibp2pStreamChunks" in hostless
    assert "stream.send(" in hostless
    helper = hostless.split("const sendLibp2pStreamChunks", 1)[1].split("};", 1)[0]
    assert "await stream.close()" in helper
    assert "stream.closeWrite" not in helper
    assert "stream.sink(" not in hostless
    assert "stream.source" not in hostless
    assert "window.IAOGPTBrowserLibp2pProbe" in probe
    test = (ROOT / "tests" / "browser-libp2p-webtransport-e2e.mjs").read_text(encoding="utf-8")
    assert "applicationMessagesSent:false" in test
    assert ".send(" not in probe


def test_browser_libp2p_bootstrap_includes_circuit_relay_fallback():
    entry = (ROOT / "web/libp2p-browser-entry.mjs").read_text(encoding="utf-8")
    probe = (ROOT / "web/libp2p-browser-probe.js").read_text(encoding="utf-8")
    workflow = (ROOT / ".github/workflows/browser-libp2p-webtransport-probe.yml").read_text(encoding="utf-8")
    assert "circuitRelayTransport" in entry
    assert "webRTC" in entry
    assert 'typeof WebTransport === "function"' in entry
    assert 'typeof WebSocket === "function"' in entry
    assert 'typeof RTCPeerConnection === "function"' in entry
    assert "LIBP2P_BROWSER_NO_SUPPORTED_BASE_TRANSPORT" in entry
    assert 'from "@libp2p/dcutr"' in entry
    assert "dcutr: dcutr()" in entry
    assert "webSockets" in entry
    assert "libp2p@3.6.2" in workflow
    assert 'listen.push("/webrtc")' in entry
    assert "relayReservationEstablished" in probe
    assert "webrtcRelayAddressAvailable" in probe
    assert "webrtcRelayMultiaddrs" in probe
    assert "relayFallbackAvailable" in probe
    assert "NO_PUBLIC_CIRCUIT_RELAY_RESERVATION" in (ROOT / "tests/browser-libp2p-webtransport-e2e.mjs").read_text(encoding="utf-8")
    assert "@libp2p/circuit-relay-v2@4.2.22" in workflow
    assert "@libp2p/webrtc@8.0.5" in workflow


def test_public_chat_uses_verified_libp2p_relay_candidates_for_fallback_transport():
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    pages = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert '"./libp2p-browser.bundle.js"' in html
    assert 'libp2pCandidates:bootstrap?.libp2p_relays||[]' in chat
    assert 'manifest.browserVerification?.result==="PASS"' in chat
    assert 'manifest.browserVerification?.webrtcRelayAddressAvailable===true' in chat
    assert 'manifest.browserVerification?.relayFallbackAvailable===true' in chat
    assert 'state: "LIBP2P_RELAY_RESERVATION_ESTABLISHED"' in hostless
    assert 'state: "LIBP2P_WEBRTC_RELAY_ADDRESS_READY"' in hostless
    assert 'state: "LIBP2P_CIRCUIT_RELAY_AUTHENTICATED"' in hostless
    assert 'this.sendLibp2pPacket(peerId, JSON.parse(packet))' in hostless
    assert '"./libp2p-browser.bundle.js"' in worker
    assert 'CACHE_PREFIX + "v18"' in worker
    assert 'web/libp2p-browser-entry.mjs --bundle' in pages
    assert "@libp2p/dcutr@3.0.37" in pages


def test_relay_candidate_refresh_is_limited_to_verified_reservations_on_main():
    workflow = (ROOT / ".github" / "workflows" / "browser-libp2p-webtransport-probe.yml").read_text(encoding="utf-8")
    self_review = (ROOT / ".github" / "workflows" / "iaogpt-autonomous-self-review.yml").read_text(encoding="utf-8")
    assert "contents: write" in workflow
    assert "python tools/refresh_libp2p_bootstrap.py" in workflow
    assert "github.ref == 'refs/heads/main'" in workflow
    assert 'else {"contents"} if path == ".github/workflows/browser-libp2p-webtransport-probe.yml"' in self_review


def test_existing_browser_federation_workflow_runs_two_independent_relay_peers():
    workflow = (ROOT / ".github" / "workflows" / "browser-federation-e2e.yml").read_text(encoding="utf-8")
    verifier = (ROOT / "tests" / "verify-browser-nostr-artifacts.mjs").read_text(encoding="utf-8")
    assert "independent-peer:" in workflow
    assert "ubuntu-latest" in workflow and "ubuntu-22.04" in workflow
    assert "node tests/browser-nostr-signaling-e2e.mjs" in workflow
    assert "verify-independent-peers:" in workflow
    assert "node tests/verify-browser-nostr-artifacts.mjs" in workflow
    assert '"libp2p-circuit-relay-v2"' in verifier
    assert "p2p_artifact_data_plane_not_circuit_relay" in verifier


def test_probe_rejects_expired_or_unbound_relay_candidates_before_network_dial():
    probe_e2e = (ROOT / "tests" / "browser-libp2p-webtransport-e2e.mjs").read_text(encoding="utf-8")
    app = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert "bootstrapExpiresAt <= now" in probe_e2e
    assert "now - sourceObservedAt > 24 * 60 * 60 * 1000" in probe_e2e
    assert "candidate.sourceReportSha256 === bootstrap.source.reportSha256" in probe_e2e
    assert "Number.isFinite(Date.parse(candidate.expiresAt))" in probe_e2e
    assert "NO_FRESH_AUTHENTICATED_DISCOVERY_CANDIDATES" in probe_e2e
    assert "Date.now()<Date.parse(manifest.expiresAt)" in app


def test_cross_runner_evidence_binds_transport_specific_peer_identity():
    e2e = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    verifier = (ROOT / "tests" / "verify-browser-nostr-artifacts.mjs").read_text(encoding="utf-8")
    assert 'process.env.IAO_NOSTR_E2E_TRANSPORT === "webrtc-datachannel"' in e2e
    assert "libp2pPeerId:localRelayReservation?.status?.libp2pPeerId || null" in e2e
    assert "remoteLibp2pPeerId:directWebRTCMode ? null" in e2e
    assert "libp2p_peer_ids_not_distinct" in verifier
    assert "libp2p_peer_id_binding_mismatch" in verifier
    assert "direct_webrtc_application_transport_missing" in verifier


def test_cross_runner_relay_probe_emits_live_diagnostics_and_fails_fast_on_no_reservation():
    e2e = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    assert "IAOGPT_STATUS " in e2e
    assert '"LOCAL_LIBP2P_CIRCUIT_RELAY_RESERVATION"' in e2e
    assert '"CROSS_RUNNER_LIBP2P_CIRCUIT_RELAY_AUTHENTICATION"' in e2e


def test_browser_federation_workflows_pin_node_test_runtime_dependencies():
    for path in [
        ".github/workflows/browser-federation-e2e.yml",
        ".github/workflows/browser-global-nostr-discovery.yml",
        ".github/workflows/browser-libp2p-webtransport-probe.yml",
    ]:
        workflow = (ROOT / path).read_text(encoding="utf-8")
        assert "playwright@1.66.1" in workflow
        assert "ws@8.23.4" in workflow


def test_cross_runner_e2e_fails_fast_when_libp2p_bundle_or_candidates_are_missing():
    e2e = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    assert "LIBP2P_BROWSER_RUNTIME_BUNDLE_NOT_LOADED" in e2e
    assert "LIBP2P_RELAY_CANDIDATES_MISSING" in e2e


def test_existing_pr_workflow_runs_real_model_inference_and_streaming_hash_verification():
    workflow = (ROOT / ".github" / "workflows" / "browser-federation-e2e.yml").read_text(encoding="utf-8")
    test = (ROOT / "tests" / "browser-model-inference-smoke.mjs").read_text(encoding="utf-8")
    assert "real-model-inference:" in workflow
    assert "node tests/browser-model-inference-smoke.mjs" in workflow
    assert "IAOGPT_REAL_LOCAL_MODEL_INFERENCE_PASS" in test
    assert "STREAMING_SHA256" in test or "streaming SHA-256" in workflow
    assert '"libp2p-browser.bundle.js"' in test


def test_live_pages_model_inference_runs_after_successful_deployment():
    workflow = (ROOT / ".github" / "workflows" / "browser-model-inference-smoke.yml").read_text(encoding="utf-8")
    test = (ROOT / "tests" / "browser-model-inference-smoke.mjs").read_text(encoding="utf-8")
    assert "workflow_run:" in workflow
    assert 'workflows: ["Publish IAO Pages"]' in workflow
    assert "live-pages-model-inference:" in workflow
    assert "github.event.workflow_run.conclusion == 'success'" in workflow
    assert "IAOGPT_CHAT_URL: https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html" in workflow
    assert "process.env.IAOGPT_CHAT_URL" in test
    assert "MODEL_MANIFEST_HTTP_" in test


def test_public_minip2p_relay_seed_is_probed_before_promotion():
    seeds = json.loads((ROOT / "web" / "libp2p-relay-seeds.json").read_text(encoding="utf-8"))
    assert seeds["schema"] == "IAOGPT_LIBP2P_RELAY_SEEDS_V1"
    assert any(candidate["peerId"] == "12D3KooWNAHhp6rp11SvCDA84zua3hhEYTLNjgKmEDmt1BddtLdf" for candidate in seeds["candidates"])
    app = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert "candidate.expiresAt" in app
    assert "candidate.sourceReportSha256" in app
    probe = (ROOT / "tests" / "browser-libp2p-webtransport-e2e.mjs").read_text(encoding="utf-8")
    assert '"/libp2p-relay-seeds.json"' in probe
    assert "uniqueCandidates" in probe


def test_existing_pr_workflow_runs_live_public_relay_candidate_probe():
    workflow = (ROOT / ".github" / "workflows" / "browser-federation-e2e.yml").read_text(encoding="utf-8")
    probe = (ROOT / "tests" / "browser-libp2p-webtransport-e2e.mjs").read_text(encoding="utf-8")
    refresh = (ROOT / "tools" / "refresh_libp2p_bootstrap.py").read_text(encoding="utf-8")
    assert "relay-candidate-probe:" in workflow
    assert "node tests/browser-libp2p-webtransport-e2e.mjs" in workflow
    assert "web/libp2p-relay-seeds.json" in workflow
    assert "uniqueCandidates" in probe
    assert '"verificationStatus": "VERIFIED"' in refresh


def test_cross_runner_e2e_separates_direct_webrtc_from_verified_relay_mode():
    e2e = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "browser-federation-e2e.yml").read_text(encoding="utf-8")
    app = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'process.env.IAO_NOSTR_E2E_TRANSPORT === "webrtc-datachannel"' in e2e
    assert "if (!directWebRTCMode)" in e2e
    assert "NO_FRESH_VERIFIED_LIBP2P_RELAY_CANDIDATES" in e2e
    assert "relayProbe.webrtcRelayAddressAvailable !== true" in e2e
    assert "candidate.webrtcRelayAddressAvailable === true" in e2e
    assert "relayProbe.relayFallbackAvailable !== true" in e2e
    assert "IAO_NOSTR_E2E_TRANSPORT: webrtc-datachannel" in workflow
    assert "needs: relay-candidate-probe" not in workflow
    independent_peer = workflow.split("  independent-peer:", 1)[1].split(
        "  verify-independent-peers:", 1
    )[0]
    assert "actions/download-artifact@" not in independent_peer
    assert "continue-on-error: true" in workflow
    assert 'candidate.verificationStatus==="VERIFIED"' in app


def test_public_chat_uses_only_live_verified_circuit_relay_candidates():
    app = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    refresh = (ROOT / "tools" / "refresh_libp2p_bootstrap.py").read_text(encoding="utf-8")
    assert 'candidate.verificationStatus==="VERIFIED"' in app
    assert 'candidate.relayServiceSupported===true' in app
    assert 'candidate.relayReservationEstablished===true' in app
    assert '"verificationStatus": "VERIFIED"' in refresh


def test_live_relay_probe_emits_timestamp_for_same_run_peer_evidence():
    probe = (ROOT / "tests" / "browser-libp2p-webtransport-e2e.mjs").read_text(encoding="utf-8")
    peer = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    assert "observedAt:new Date().toISOString()" in probe
    assert "Date.parse(relayProbe.observedAt)" in peer


def test_relay_mode_rebuilds_candidate_manifest_from_fresh_same_run_probe():
    e2e = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    assert 'createHash("sha256")' in e2e
    assert 'workflow: relayProbeBytes ? "same-run live Circuit Relay v2 probe"' in e2e
    assert 'reportSha256: relayProbeSha256' in e2e
    assert 'new Date(Date.parse(relayProbe.observedAt) + 24 * 60 * 60 * 1000).toISOString()' in e2e
    assert "LIBP2P_RELAY_PROBE_EVIDENCE_STALE" in e2e
    assert 'const libp2pBootstrap = directWebRTCMode' in e2e


def test_scheduled_global_federation_e2e_can_use_only_verified_bootstrap_manifest():
    e2e = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    assert 'fs.existsSync(relayProbePath)' in e2e
    assert 'candidate.status === "PASS" && candidate.actualPeerId === candidate.peerId' in e2e
    assert "candidate.relayReservationEstablished === true" in e2e
    assert "candidate.webrtcRelayAddressAvailable === true" in e2e
    assert 'bootstrapManifest.browserVerification?.relayReservationEstablished === true' in e2e
    assert "LIBP2P_RELAY_PROBE_EVIDENCE_STALE" in e2e


def test_scheduled_global_and_relay_probe_workflows_do_not_duplicate_pr_validation():
    global_workflow = (ROOT / ".github" / "workflows" / "browser-global-nostr-discovery.yml").read_text(encoding="utf-8")
    probe = (ROOT / ".github" / "workflows" / "browser-libp2p-webtransport-probe.yml").read_text(encoding="utf-8")
    model = (ROOT / ".github" / "workflows" / "browser-model-inference-smoke.yml").read_text(encoding="utf-8")
    federation = (ROOT / ".github" / "workflows" / "browser-federation-e2e.yml").read_text(encoding="utf-8")
    assert "pull_request:" not in global_workflow
    assert "pull_request:" not in probe
    assert "pull_request:" not in model
    assert '"fix/**"' not in federation


def test_cross_runner_e2e_promotes_candidates_only_from_live_reservation_proof():
    e2e = (ROOT / "tests" / "browser-nostr-signaling-e2e.mjs").read_text(encoding="utf-8")
    assert 'candidate.relayServiceSupported === true && candidate.relayReservationEstablished === true' in e2e
    assert 'verificationStatus: "VERIFIED"' in e2e


def test_browser_libp2p_runtime_listens_for_webrtc_over_circuit_relay_and_enables_dcutr():
    entry = (ROOT / "web" / "libp2p-browser-entry.mjs").read_text(encoding="utf-8")
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    probe = (ROOT / "web" / "libp2p-browser-probe.js").read_text(encoding="utf-8")
    assert 'listen.push("/webrtc")' in entry
    assert 'dcutr: dcutr()' in entry
    assert '"/p2p-circuit/p2p/"' in probe
    assert 'const relayPath = "/p2p/" + actualPeerId + "/p2p-circuit/p2p/" + node.peerId.toString();' in probe
    assert ".filter(address => address.endsWith(relayPath));" in probe
    assert 'const suffix = "/p2p-circuit/p2p/" + body.libp2pPeerId' in hostless
    assert "body.multiaddr" in hostless
    assert "this.authenticatedPeers.has(peerId)" in hostless
    assert "this.libp2pCandidates.find(item =>" not in hostless


def test_browser_uses_unverified_relay_seeds_only_as_live_dial_candidates():
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    transport = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'fetch("./libp2p-relay-seeds.json",{cache:"no-store"})' in chat
    assert 'verificationStatus:"UNVERIFIED_SEED"' in chat
    assert 'connection.remotePeer.toString() !== candidate.peerId' in transport
    assert 'LIBP2P_NODE_READY_WITHOUT_LOCAL_RELAY' in transport


def test_circuit_relay_allows_only_bounded_federation_control_streams():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    control_handler = hostless.split('await node.handle("/iaogpt/federation/1.0.0"', 1)[1].split(
        'await node.handle("/iaogpt/federation-binary/1.0.0"', 1
    )[0]
    binary_handler = hostless.split('await node.handle("/iaogpt/federation-binary/1.0.0"', 1)[1].split(
        "await node.start();", 1
    )[0]
    assert "runOnLimitedConnection: true" in control_handler
    assert "runOnLimitedConnection: true" not in binary_handler
    assert 'dialProtocol(connection.remotePeer, "/iaogpt/federation/1.0.0", { runOnLimitedConnection: true })' in hostless
    assert 'dialProtocol(remoteLibp2pPeerId, "/iaogpt/federation/1.0.0", { runOnLimitedConnection: true })' in hostless
    assert 'dialProtocol(remoteLibp2pPeerId, "/iaogpt/federation-binary/1.0.0")' in hostless
    assert "LIBP2P_FEDERATION_FRAME_TOO_LARGE" in hostless

def test_simultaneous_relay_dials_wait_for_verified_peer_binding_and_ignore_nostr_self_echoes():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    nostr = (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")
    control_handler = hostless.split('await node.handle("/iaogpt/federation/1.0.0"', 1)[1].split(
        'await node.handle("/iaogpt/federation-binary/1.0.0"', 1
    )[0]
    assert "const bindingDeadline = Date.now() + 10000" in control_handler
    assert "this.libp2pPeerBindings.get(remoteLibp2pPeerId)" in control_handler
    assert "this.authenticatedPeers.has(peerId)" in control_handler
    assert "this.nostrDiscoveredPeers.has(peerId)" not in control_handler
    assert "LIBP2P_PEER_BINDING_NOT_VERIFIED" in control_handler
    assert "event.pubkey === this.pubkey" in nostr
    assert "NOSTR_SELF_ECHO_IGNORED" in nostr

def test_circuit_relay_control_handshake_exchanges_signed_hello_in_both_directions():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    inbound = hostless.split('await node.handle("/iaogpt/federation/1.0.0"', 1)[1].split(
        'await node.handle("/iaogpt/federation-binary/1.0.0"', 1
    )[0]
    dial = hostless.split("async acceptLibp2pRelayAddress", 1)[1].split(
        "async sendLibp2pPacket", 1
    )[0]
    assert 'if (packet.type === "hello")' in inbound
    assert 'responses.push(JSON.stringify({ type: "hello", ...signedHello, consent: this.consentRecord }))' in inbound
    assert "responsePackets.length !== 1" in dial
    assert "LIBP2P_REMOTE_HELLO_MISSING" in dial
    assert 'await this.receive(peerId, null, raw, "libp2p-circuit-relay-v2")' in dial
    assert "LIBP2P_CIRCUIT_RELAY_AUTHENTICATED" in dial


def test_libp2p_federation_can_start_and_exchange_relay_addresses_without_nostr_or_static_seeds():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    start = hostless.split("async start(providedIdentity", 1)[1].split("async openDb()", 1)[0]
    relay = hostless.split("async startLibp2pRelay()", 1)[1].split("async announceLibp2pAddress", 1)[0]
    announce = hostless.split("async announceLibp2pAddress", 1)[1].split("async acceptLibp2pRelayAddress", 1)[0]
    accept = hostless.split("async acceptLibp2pRelayAddress", 1)[1].split("async sendLibp2pPacket", 1)[0]
    receive = hostless.split("async receive(peerId", 1)[1].split("async send(payload)", 1)[0]
    assert "if (window.IAOGPT_LIBP2P_BROWSER?.createNode)" in start
    assert "if (this.libp2pNode) return;" in relay
    assert "LIBP2P_NODE_READY_WITHOUT_LOCAL_RELAY" in relay
    assert "for (const peerId of this.authenticatedPeers)" in relay
    assert "this.authenticatedPeers.has(peerId)" in announce
    assert 'type: "libp2p_relay_address"' in announce
    assert 'msg.type === "libp2p_relay_address"' in receive
    assert "this.authenticatedPeers.has(peerId)" in accept
    assert "this.libp2pCandidates.find(item =>" not in accept
    assert "this.nostrDiscoveredPeers.has(peerId)" not in accept


def test_cross_runner_relay_failures_are_observable_in_browser_peer_logs():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'state: "PEER_MESSAGE_REJECTED"' in hostless
    assert 'state: "PEER_BINARY_MESSAGE_REJECTED"' in hostless
    assert 'state: "LIBP2P_RELAY_ADDRESS_RECEIVED"' in hostless
    assert 'state: "LIBP2P_RELAY_DIAL_STARTED"' in hostless
    assert 'state: "LIBP2P_RELAY_DIALED"' in hostless


def test_libp2p_control_stream_half_closes_write_side_and_keeps_response_readable():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    helper = hostless.split("const sendLibp2pStreamChunks", 1)[1].split("};", 1)[0]
    dial = hostless.split("async acceptLibp2pRelayAddress", 1)[1].split("async sendLibp2pPacket", 1)[0]
    assert "await stream.close()" in helper
    assert "stream.closeWrite" not in helper
    assert "for await (const chunk of stream)" in dial
    assert "LIBP2P_REMOTE_HELLO_MISSING" in dial



def test_libp2p_control_handler_records_invocation_context_before_accessing_stream():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    handler = hostless.split('await node.handle("/iaogpt/federation/1.0.0"', 1)[1].split(
        'await node.handle("/iaogpt/federation-binary/1.0.0"', 1
    )[0]
    assert "LIBP2P_CONTROL_HANDLER_INVOKED" in handler
    assert "LIBP2P_CONTROL_HANDLER_CONTEXT_INVALID" in handler
    assert "LIBP2P_CONTROL_STREAM_NEGOTIATED" in hostless
    assert handler.index("LIBP2P_CONTROL_HANDLER_INVOKED") < handler.index("connection.remotePeer.toString()")
