from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_chat_uses_the_iaogpt_owned_transformers_bundle():
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    assert "window.IAOGPTTransformers" in chat
    assert "IAOGPT_TRANSFORMERS_BUNDLE_UNAVAILABLE" in chat
    assert "env.fetch=async(input,init)" in chat
    assert "library.verifyModelResponse(response,artifact.sha256)" in chat
    assert "MODEL_ARTIFACT_STREAMING_VERIFIER_UNAVAILABLE" in chat
    assert "https://cdn.jsdelivr.net/npm/@huggingface/transformers" not in chat
    assert "https://esm.sh/@huggingface/transformers" not in chat
    assert 'src="./iao-transformers.bundle.js"' in html
    assert html.index('src="./iao-transformers.bundle.js"') < html.index('src="./iaogpt-gpt.js"')


def test_onnx_runtime_is_self_hosted_and_offline_cached():
    entry = (ROOT / "web" / "iao-transformers-entry.mjs").read_text(encoding="utf-8")
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    builder = (ROOT / "tools" / "build_browser_runtime.mjs").read_text(encoding="utf-8")
    assert 'env.backends.onnx.wasm.wasmPaths = "./onnxruntime/"' in entry
    assert 'import { verifyModelResponse } from "./iao-model-integrity.mjs"' in entry
    integrity = (ROOT / "web" / "iao-model-integrity.mjs").read_text(encoding="utf-8")
    assert "sha256.create()" in integrity
    assert "MODEL_ARTIFACT_SHA256_MISMATCH" in integrity
    assert "TransformStream" in integrity
    assert '"./iao-transformers.bundle.js"' in worker
    assert '"./onnxruntime/manifest.json"' in worker
    assert 'cache.addAll(manifest.files)' in worker
    assert "IAOGPT_ONNX_RUNTIME_MANIFEST_INVALID" in worker
    assert "ort-wasm" in builder
    assert "ONNX_RUNTIME_WASM_ASSETS_INCOMPLETE" in builder
    assert "IAOGPT_ONNX_RUNTIME_ASSETS_V1" in builder


def test_pages_and_browser_ci_build_the_same_runtime():
    pages = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    browser = (ROOT / ".github" / "workflows" / "browser-federation-e2e.yml").read_text(encoding="utf-8")
    assert "@huggingface/transformers@3.8.1" in pages
    assert "node tools/build_browser_runtime.mjs" in pages
    assert "@huggingface/transformers@3.8.1" in browser
    assert "node tools/build_browser_runtime.mjs" in browser



def test_model_manifest_pins_an_immutable_q8_artifact_revision():
    import json

    manifest = json.loads((ROOT / "web" / "iaogpt-model-manifest.json").read_text(encoding="utf-8"))
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert manifest["schema"] == "IAOGPT_MODEL_ARTIFACT_MANIFEST_V1"
    assert manifest["model"]["id"] == "onnx-community/Qwen2.5-0.5B-Instruct"
    assert len(manifest["model"]["revision"]) == 40
    artifact = next(item for item in manifest["artifacts"] if item["path"] == "onnx/model_quantized.onnx")
    assert len(artifact["sha256"]) == 64
    assert manifest["distribution"]["integrity_enforcement"] == "RUNTIME_STREAMING_SHA256_VERIFICATION"
    assert "revision:modelManifest.model.revision" in chat
    assert "IAOGPT_MODEL_MANIFEST_INVALID" in chat
    assert '"./iaogpt-model-manifest.json"' in worker

def test_real_browser_model_inference_smoke_uses_the_pinned_runtime_without_model_stub():
    smoke = (ROOT / "tests" / "browser-model-inference-smoke.mjs").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "browser-model-inference-smoke.yml").read_text(encoding="utf-8")
    assert "IAOGPT_REAL_LOCAL_MODEL_INFERENCE_PASS" in smoke
    assert "IAOGPTHostlessFederation" in smoke
    assert "window.IAOGPTTransformers" not in smoke
    assert "page.waitForFunction" in smoke
    assert "MODEL_ARTIFACT_SHA256" not in smoke
    assert "node tools/build_browser_runtime.mjs" in workflow
    assert "node tests/browser-model-inference-smoke.mjs" in workflow
    assert "workflow_dispatch:" in workflow
