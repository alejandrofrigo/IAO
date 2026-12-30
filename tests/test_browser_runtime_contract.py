import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_chat_uses_self_hosted_transformers_and_pinned_model_manifest():
    page = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    entry = (ROOT / "web" / "iao-transformers-entry.mjs").read_text(encoding="utf-8")
    manifest = json.loads((ROOT / "web" / "iaogpt-model-manifest.json").read_text(encoding="utf-8"))
    assert '<script src="./iao-transformers.bundle.js"></script>' in page
    assert 'const MODEL_MANIFEST_URL="./iaogpt-model-manifest.json"' in script
    assert "window.IAOGPTTransformers" in script
    assert "https://cdn.jsdelivr.net/npm/@huggingface/transformers" not in script
    assert "https://esm.sh/@huggingface/transformers" not in script
    assert "revision:modelManifest.model.revision" in script
    assert 'device:"wasm",dtype:modelManifest.model.dtype' in script
    assert 'import { verifyModelResponse } from "./iao-model-integrity.mjs"' in entry
    assert manifest["schema"] == "IAOGPT_MODEL_ARTIFACT_MANIFEST_V1"
    assert manifest["model"]["id"] == "onnx-community/Qwen2.5-0.5B-Instruct"
    assert len(manifest["artifacts"][0]["sha256"]) == 64
    assert manifest["distribution"]["strategy"] == "authenticated-webrtc-or-libp2p-stream-content-addressed-transfer"
    assert manifest["distribution"]["status"] == "IMPLEMENTED_REQUIRES_LIVE_PEER_QUALIFICATION"
    assert '<script src="./p2p-artifact-transfer.js"></script>' in page
    assert manifest["distribution"]["integrity_enforcement"] == "STREAMING_SHA256_VERIFICATION_BEFORE_CACHE_AND_SERVE"


def test_model_integrity_is_streaming_and_fails_closed_on_hash_mismatch():
    integrity = (ROOT / "web" / "iao-model-integrity.mjs").read_text(encoding="utf-8")
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert "sha256.create()" in integrity
    assert "TransformStream" in integrity
    assert "MODEL_ARTIFACT_SHA256_MISMATCH" in integrity
    assert "env.fetch=wrapModelFetch(nativeEnvFetch)" in script
    assert "window.fetch=wrapModelFetch(nativeWindowFetch)" in script
    assert "cacheVerifiedArtifact(response,artifact.sha256,library)" in script
    assert "library.verifyModelResponse(response,sha256,actual=>{" in script
    assert "artifactTransfer.requestArtifact" in script
    assert "instanceHasAuthenticatedPeers()" in script
    assert "MODEL_ARTIFACT_STREAMING_VERIFIER_UNAVAILABLE" in script


def test_service_worker_caches_local_runtime_and_wasm_assets():
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert 'const CACHE = CACHE_PREFIX + "v18"' in worker
    assert '"./iaogpt-model-manifest.json"' in worker
    assert '"./p2p-artifact-transfer.js"' in worker
    assert '"./iao-transformers.bundle.js"' in worker
    assert '"./onnxruntime/manifest.json"' in worker
    assert "IAOGPT_ONNX_RUNTIME_MANIFEST_INVALID" in worker
    assert "await cache.addAll(manifest.files)" in worker


def test_real_browser_model_smoke_uses_actual_runtime_not_a_model_stub():
    smoke = (ROOT / "tests" / "browser-model-inference-smoke.mjs").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "browser-model-inference-smoke.yml").read_text(encoding="utf-8")
    assert "IAOGPT_REAL_LOCAL_MODEL_INFERENCE_PASS" in smoke
    assert "IAOGPTHostlessFederation" in smoke
    assert "window.IAOGPTTransformers" not in smoke
    assert "node tools/build_browser_runtime.mjs" in workflow
    assert "node tests/browser-model-inference-smoke.mjs" in workflow
    assert "workflow_dispatch:" in workflow

def test_pages_pipeline_builds_and_publishes_local_model_runtime():
    workflow = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert "@huggingface/transformers@3.8.1" in workflow
    assert "@noble/hashes@1.8.0" in workflow
    assert "node tools/build_browser_runtime.mjs" in workflow
    assert "cp web/iao-transformers.bundle.js _site/iao-transformers.bundle.js" in workflow
    assert "cp -a web/onnxruntime _site/onnxruntime" in workflow
    assert "node tests/browser-runtime-hash-e2e.mjs" in workflow


def test_p2p_model_artifact_serving_supports_indexeddb_without_cache_storage():
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'if(typeof window.IAOGPTP2PArtifactTransfer==="function"){' in script
    assert 'if(typeof window.IAOGPTP2PArtifactTransfer==="function"&&globalThis.caches?.open)' not in script
    assert 'const record=await read("p2p-artifact:"+sha256)' in script


def test_public_relay_seeds_are_revalidated_live_when_the_verified_manifest_is_missing_or_stale():
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert 'fetch("./libp2p-relay-seeds.json",{cache:"no-store"})' in chat
    assert 'verificationStatus:"UNVERIFIED_SEED"' in chat
    assert 'candidate.relayReservationEstablished===true' in chat
    assert 'state: "LIBP2P_RELAY_RESERVATION_ESTABLISHED"' in (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert '"./libp2p-relay-seeds.json"' in worker


def test_model_manifest_documents_peer_distribution_and_bootstrap_fallback():
    manifest = json.loads((ROOT / "web" / "iaogpt-model-manifest.json").read_text(encoding="utf-8"))
    distribution = manifest["distribution"]
    assert distribution["strategy"] == "authenticated-webrtc-or-libp2p-stream-content-addressed-transfer"
    assert distribution["fallback"] == "pinned-origin-when-no-verified-peer-is-available"
    assert distribution["integrity_enforcement"] == "STREAMING_SHA256_VERIFICATION_BEFORE_CACHE_AND_SERVE"
