"""Mobile Chromium tests for the sole IAOGPT chat and its explicit BASIC consent."""
from __future__ import annotations

import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright
ROOT = Path(__file__).resolve().parents[2]


class QuietHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT / "web"), **kwargs)

    def log_message(self, *_args):
        pass


@pytest.fixture
def web_origin():
    server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _read_identity(page):
    return page.evaluate("""async () => {
      const db = await new Promise((resolve, reject) => {
        const request = indexedDB.open('iaogpt-federation-v1', 2);
        request.onupgradeneeded = () => {
          const store = request.result.objectStoreNames;
          if (!store.contains('outbox')) request.result.createObjectStore('outbox', { keyPath: 'id' });
          if (!store.contains('seen')) request.result.createObjectStore('seen', { keyPath: 'id' });
          if (!store.contains('identity')) request.result.createObjectStore('identity');
          if (!store.contains('admissions')) request.result.createObjectStore('admissions', { keyPath: 'peerId' });
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      const tx = db.transaction('identity', 'readonly');
      const get = key => new Promise((resolve, reject) => {
        const request = tx.objectStore('identity').get(key);
        request.onsuccess = () => resolve(request.result ?? null);
        request.onerror = () => reject(request.error);
      });
      const [identity, consent, state] = await Promise.all([
        get('ed25519'), get('basic-consent'), get('invitation-state')
      ]);
      db.close();
      return {
        identity: identity ? {
          privateKeyPresent: identity.privateKey instanceof CryptoKey,
          privateKeyExtractable: identity.privateKey instanceof CryptoKey ? identity.privateKey.extractable : null,
          publicKeyPresent: identity.publicKey instanceof CryptoKey
        } : null,
        consent,
        state
      };
    }""")

def _open_chat_without_model_network(page, web_origin):
    # The browser test validates UI and consent independently of downloading a 0.5B model.
    page.route("https://cdn.jsdelivr.net/**", lambda route: route.abort())
    page.goto(web_origin + "/iaogpt-gpt.html", wait_until="domcontentloaded")
    page.locator("#new-chat").wait_for(state="visible")
    page.locator(".history-empty").wait_for(state="visible")


def test_mobile_chat_menu_exposes_new_chat_and_history(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"])
        page = context.new_page()
        _open_chat_without_model_network(page, web_origin)
        menu = page.locator("#menu")
        assert menu.is_visible()
        menu.click()
        assert page.locator("#sidebar").evaluate("(el) => el.classList.contains('open')")
        assert page.locator("#new-chat").is_visible()
        assert page.locator("#history").is_visible()
        assert "Tus conversaciones aparecerán aquí." in page.locator("#history").inner_text()
        assert page.locator("#menu").get_attribute("aria-expanded") == "true"
        page.keyboard.press("Escape")
        assert not page.locator("#sidebar").evaluate("(el) => el.classList.contains('open')")
        assert page.locator("#menu").get_attribute("aria-expanded") == "false"
        assert page.locator("#menu").evaluate("(el) => el === document.activeElement")
        menu.click()
        page.locator("#backdrop").click()
        assert not page.locator("#sidebar").evaluate("(el) => el.classList.contains('open')")
        browser.close()


def test_mobile_new_chat_signs_limited_basic_consent_only_after_explicit_action(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"])
        page = context.new_page()
        _open_chat_without_model_network(page, web_origin)

        before = _read_identity(page)
        assert before["identity"] is None
        assert before["consent"] is None
        assert before["state"] is None

        page.get_by_role("button", name="Abrir menú").click()
        page.locator("#new-chat").click()
        page.get_by_text("Consentimiento BASIC firmado", exact=False).wait_for(timeout=15000)

        stored = _read_identity(page)
        identity, consent, state = stored["identity"], stored["consent"], stored["state"]
        assert identity and identity["privateKeyPresent"], stored
        assert identity["privateKeyExtractable"] is False, stored
        assert identity["publicKeyPresent"] and identity["publicKeyB64"], stored
        assert consent and consent["signature"] and consent["body"], stored
        assert consent["body"]["capabilities"] == ["federation.message"], stored
        assert "remote.task.execute" in consent["body"]["deniedCapabilities"], stored
        assert state and state["status"] == "CONSENT_SIGNED_CANDIDATE", stored
        assert state["scope"] == "BASIC", stored
        assert state["peerId"] == consent["body"]["peerId"], stored

        verified = page.evaluate("""async () => {
          const db = await new Promise((resolve, reject) => {
            const request = indexedDB.open('iaogpt-federation-invitation-v1', 1);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const tx = db.transaction('identity', 'readonly');
          const get = key => new Promise((resolve, reject) => {
            const request = tx.objectStore('identity').get(key);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const [identity, consent] = await Promise.all([get('ed25519'), get('basic-consent')]);
          db.close();
          const bytes = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
          const canonical = value => Array.isArray(value) ? '[' + value.map(canonical).join(',') + ']' :
            value && typeof value === 'object' ? '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}' :
            JSON.stringify(value);
          const publicKey = await crypto.subtle.importKey('raw', bytes(consent.publicKey), {name:'Ed25519'}, false, ['verify']);
          return crypto.subtle.verify('Ed25519', publicKey, bytes(consent.signature), new TextEncoder().encode(JSON.stringify(consent.body)));
        }""")
        assert verified is True
        browser.close()


def test_mobile_chat_page_does_not_create_identity_without_new_chat_consent(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"])
        page = context.new_page()
        _open_chat_without_model_network(page, web_origin)
        page.wait_for_timeout(300)
        stored = _read_identity(page)
        assert stored["identity"] is None
        assert stored["consent"] is None
        assert stored["state"] is None
        browser.close()
