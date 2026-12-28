from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_public_entry_redirects_to_the_single_approved_chat():
    page = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert "./iaogpt-gpt.html" in page
    assert "./local-chat.html" not in page


def test_single_chat_uses_local_qwen_model_without_claiming_remote_inference():
    page = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    script = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'type="module" src="./iaogpt-gpt.js"' in page
    assert "local-chat.html" not in page
    assert "local-ai-chat.js" not in page
    assert "onnx-community/Qwen2.5-0.5B-Instruct" in script
    assert 'importModuleWithTimeout("https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.8.1")' in script
    assert 'importModuleWithTimeout("https://esm.sh/@huggingface/transformers@3.8.1")' in script
    assert 'pipeline("text-generation"' in script
    assert 'const preferredDevice=navigator.gpu?"webgpu":"wasm"' in script
    assert 'device:"wasm"' in script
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
