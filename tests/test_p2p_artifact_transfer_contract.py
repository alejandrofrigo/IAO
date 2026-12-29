import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_browser_chat_loads_authenticated_p2p_artifact_transfer_runtime():
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    service_worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert '<script src="./p2p-artifact-transfer.js"></script>' in html
    assert '"./p2p-artifact-transfer.js"' in service_worker
    assert 'const CACHE = CACHE_PREFIX + "v17";' in service_worker


def test_chat_serves_only_streaming_sha256_verified_model_artifacts_to_authenticated_peers():
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    transfer = (ROOT / "web" / "p2p-artifact-transfer.js").read_text(encoding="utf-8")
    assert "new window.IAOGPTP2PArtifactTransfer" in chat
    assert "onBinaryMessage:frame=>artifactTransfer?.handleBinary(frame)" in chat
    assert "artifactTransfer.handleMessage(message)" in chat
    assert 'response.headers.get("x-iao-verified-sha256")===sha256' in chat
    assert "library.verifyModelResponse(response,sha256,actual=>{" in chat
    assert "this.transport.authenticatedPeers?.size" in transfer
    assert "this.transport.authenticatedPeers?.has(message.peerId)" in transfer
    assert "this.transport.sendBinary" in transfer
    assert "P2P_ARTIFACT_CHUNK_INVALID" in transfer
    assert "P2P_ARTIFACT_COMPLETION_MISMATCH" in transfer


def test_model_manifest_declares_peer_distribution_with_pinned_origin_fallback():
    manifest = json.loads((ROOT / "web" / "iaogpt-model-manifest.json").read_text(encoding="utf-8"))
    distribution = manifest["distribution"]
    assert distribution["strategy"] == "authenticated-webrtc-or-libp2p-stream-content-addressed-transfer"
    assert distribution["status"] == "IMPLEMENTED_REQUIRES_LIVE_PEER_QUALIFICATION"
    assert distribution["integrity_enforcement"] == "STREAMING_SHA256_VERIFICATION_BEFORE_CACHE_AND_SERVE"
    assert distribution["fallback"] == "pinned-origin-when-no-verified-peer-is-available"

def test_verified_model_cache_materializes_stream_and_reads_back_sha256_marker():
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert "new Response(cacheBody).blob()" in chat
    assert "await cache.put(artifactCacheKey(sha256),cached)" in chat
    assert "await cache.match(artifactCacheKey(sha256))" in chat
    assert "P2P_ARTIFACT_CACHE_READBACK_VERIFICATION_FAILED" in chat
    assert 'status:"READY",sha256,bytes:cacheBlob.size' in chat
    assert "async function openVerifiedArtifact(sha256)" in chat
    assert 'write("p2p-artifact:"+sha256,record)' in chat
    assert 'read("p2p-artifact:"+sha256)' in chat
    assert "P2P_ARTIFACT_INDEXEDDB_READBACK_VERIFICATION_FAILED" in chat
    assert "verifiedArtifactDigest(storedBlob)!==sha256" in chat
