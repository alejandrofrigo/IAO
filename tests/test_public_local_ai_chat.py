from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_entry_redirects_to_the_single_approved_chat():
    page = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert "./iaogpt-gpt.html" in page
    assert "./local-chat.html" not in page


def test_single_chat_uses_local_qwen_model_with_explicit_cpu_wasm_backend():
    page = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'type="module" src="./iaogpt-gpt.js"' in page
    assert "local-chat.html" not in page
    assert "local-ai-chat.js" not in page
    assert 'const MODEL_MANIFEST_URL="./iaogpt-model-manifest.json"' in script
    assert 'window.IAOGPTTransformers' in script
    assert './iao-transformers.bundle.js' in page
    assert "https://cdn.jsdelivr.net/npm/@huggingface/transformers" not in script
    assert "https://esm.sh/@huggingface/transformers" not in script
    assert "env.fetch=wrapModelFetch(nativeEnvFetch)" in script
    assert "window.fetch=wrapModelFetch(nativeWindowFetch)" in script
    assert "cacheVerifiedArtifact(response,artifact.sha256,library)" in script
    assert "library.verifyModelResponse(response,sha256,actual=>{" in script
    assert "artifactTransfer.requestArtifact" in script
    assert "revision:modelManifest.model.revision" in script
    assert "MODEL_ARTIFACT_STREAMING_VERIFIER_UNAVAILABLE" in script
    assert 'adapter?.features?.has("shader-f16")' not in script
    assert 'device:"webgpu"' not in script
    assert 'device:"wasm",dtype:modelManifest.model.dtype' in script
    assert "Sigue primero la instrucción concreta del usuario" in script
    assert "devuelve solo esa cadena" in script
    assert "do_sample:false" in script
    assert "get_chat_template()" in script
    assert "apply_chat_template(messages,{tokenize:false,add_generation_prompt:true})" in script
    assert "const messages=[{role:\"system\",content:SYSTEM},...turns.slice(-12)]" in script
    assert "tokenizer.apply_chat_template(messages,{tokenize:false,add_generation_prompt:true})" in script
    assert "model(messages,{max_new_tokens:300,do_sample:false,return_full_text:false})" in script
    assert "model(formattedPrompt" not in script
    assert "return_full_text:false" in script
    assert "model(messages,{max_new_tokens:300,do_sample:false,return_full_text:false})" in script
    assert "model(formattedPrompt" not in script
    assert "Array.isArray(generated)" in script
    assert "message?.role" in script
    assert "max_new_tokens:300" in script
    assert "QWEN_CHAT_TEMPLATE_UNAVAILABLE" in script
    assert "QWEN_CHAT_TEMPLATE_INVALID" in script
    assert 'formattedPrompt.includes("<|im_start|>system\\n")' in script
    assert 'formattedPrompt.includes("<|im_start|>user\\n"+text+"<|im_end|>\\n")' in script
    assert 'formattedPrompt.endsWith("<|im_start|>assistant\\n")' in script
    assert "do_sample:true" not in script
    assert "CPU/WASM compatible" in script
    assert "Authorization" not in script
    assert "IAOGPT está listo. Modelo Qwen 2.5 ejecutándose en este dispositivo." in script


def test_chat_supports_mobile_safe_area_and_accessible_navigation():
    page = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert "env(safe-area-inset-bottom)" in page
    assert 'aria-controls="sidebar"' in page
    assert 'aria-expanded="false"' in page
    assert 'addEventListener("keydown"' in script
    assert 'e.key==="Escape"' in script
    assert 'className="history-empty"' in script
    assert 'id="peer-pairing"' in page
    assert 'id="peer-card"' in page
    assert 'function requirePeerPairing()' in script
    assert 'FIRST_CHAT_SEND_AND_BASIC_CONSENT_REQUIRED' in script


def test_service_worker_cache_update_reloads_the_public_chat_without_losing_draft():
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'const CACHE = CACHE_PREFIX + "v15"' in worker
    assert './iaogpt-model-manifest.json' in worker
    assert './iao-transformers.bundle.js' in worker
    assert './onnxruntime/manifest.json' in worker
    assert 'addEventListener("controllerchange"' in script
    assert 'iaogpt-sw-refresh-v5' in script
    assert 'iaogpt-sw-pending-draft-v5' in script
    assert "location.reload()" in script
