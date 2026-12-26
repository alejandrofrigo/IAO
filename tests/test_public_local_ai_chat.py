from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_public_chat_has_browser_local_ai_entrypoint():
    page = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert 'href="./local-chat.html"' in page
    assert "Abrir chat IA local" in page


def test_local_chat_uses_real_browser_model_and_no_remote_chat_api():
    page = (ROOT / "web" / "local-chat.html").read_text(encoding="utf-8")
    script = (ROOT / "web" / "local-ai-chat.js").read_text(encoding="utf-8")
    assert 'type="module" src="./local-ai-chat.js"' in page
    assert "Activar IA local" in page
    assert "Qwen2.5-0.5B-Instruct" in script
    assert "await import(" in script
    assert "getTransformersRuntime" in script
    assert 'pipeline("text-generation"' in script
    assert 'createGenerator("webgpu")' in script
    assert 'createGenerator("wasm")' in script
    assert "fetch(" not in script
    assert "Authorization" not in script
    assert "IAOGPT está generando una respuesta en este dispositivo" in script
