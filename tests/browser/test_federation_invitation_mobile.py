"""Mobile Chromium tests for the sole IAOGPT chat and its explicit BASIC consent."""
from __future__ import annotations

import json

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
        const request = indexedDB.open('iaogpt-federation-invitation-v1', 1);
        request.onupgradeneeded = () => { if (!request.result.objectStoreNames.contains('identity')) request.result.createObjectStore('identity'); };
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
          peerId: identity.peerId,
          privateKeyPresent: identity.privateKey instanceof CryptoKey,
          privateKeyExtractable: identity.privateKey instanceof CryptoKey ? identity.privateKey.extractable : null,
          publicKeyPresent: identity.publicKey instanceof CryptoKey,
          publicKeyB64: identity.publicKeyB64
        } : null,
        consent,
        state
      };
    }""") 


def _read_outbox(page):
    return page.evaluate("""async () => {
      const db = await new Promise((resolve, reject) => {
        const request = indexedDB.open('iaogpt-federation-v1', 2);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      const rows = await new Promise((resolve, reject) => {
        const tx = db.transaction('outbox', 'readonly');
        const request = tx.objectStore('outbox').getAll();
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      db.close();
      const decode = value => {
        const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
        return Uint8Array.from(atob(normalized + '='.repeat((4-normalized.length%4)%4)), c => c.charCodeAt(0));
      };
      const canonical = value => JSON.stringify(value);
      return Promise.all(rows.map(async row => {
        const key = await crypto.subtle.importKey('raw', decode(row.publicKey), {name:'Ed25519'}, false, ['verify']);
        const verified = await crypto.subtle.verify('Ed25519', key, decode(row.signature), new TextEncoder().encode(canonical(row.body)));
        return { body: row.body, signature: row.signature, publicKey: row.publicKey, payload: JSON.parse(row.body.payload), verified };
      }));
    }""")

def _open_chat_with_stub_model(page, web_origin):
    module = """
      window.IAOGPTTransformers = {
        env: {
          allowRemoteModels: true,
          allowLocalModels: true,
          useBrowserCache: true,
          backends: { onnx: { wasm: { wasmPaths: "./onnxruntime/" } } },
          fetch: window.fetch.bind(window)
        },
        verifyModelResponse: response => response,
        async pipeline() {
          const generator = async messages => [{
            generated_text: [...messages, {role: "assistant", content: "Respuesta simulada de prueba"}]
          }];
          generator.tokenizer = {
            get_chat_template: () => "qwen-chatml",
            apply_chat_template: messages => {
              const nl = String.fromCharCode(10);
              return "<|im_start|>system" + nl + messages[0].content +
                "<|im_end|>" + nl + "<|im_start|>user" + nl + messages[messages.length - 1].content +
                "<|im_end|>" + nl + "<|im_start|>assistant" + nl;
            }
          };
          return generator;
        }
      };
    """
    page.route("**/iao-transformers.bundle.js", lambda route: route.fulfill(
        status=200, content_type="application/javascript", body=module
    ))
    page.route("https://**/*", lambda route: route.abort())
    page.goto(web_origin + "/iaogpt-gpt.html", wait_until="domcontentloaded")
    page.locator("#new-chat").wait_for(state="visible")
    page.locator("#send").wait_for(state="visible")
    page.wait_for_function("document.querySelector('#send').disabled === false", timeout=15000)


def _open_chat_without_model_network(page, web_origin):
    # The browser test validates UI and consent independently of downloading a 0.5B model.
    page.route("https://**/*", lambda route: route.abort())
    page.goto(web_origin + "/iaogpt-gpt.html", wait_until="domcontentloaded")
    page.locator("#new-chat").wait_for(state="visible")
    page.locator(".history-empty").wait_for(state="visible")


def test_mobile_chat_menu_exposes_new_chat_and_history(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"], service_workers="block")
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


def test_mobile_first_send_signs_limited_basic_consent_and_later_sends_do_not_resign(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"], service_workers="block")
        page = context.new_page()
        _open_chat_with_stub_model(page, web_origin)

        before = _read_identity(page)
        assert before["identity"] is None
        assert before["consent"] is None
        assert before["state"] is None

        assert page.locator("#peer-card").is_disabled()
        assert page.locator("#peer-offer").is_disabled()

        page.locator("#prompt").fill("Primer mensaje de prueba")
        page.locator("#send").click()
        page.wait_for_function("document.querySelector('#messages').children.length >= 2", timeout=15000)
        assert page.locator("#messages .assistant").count() == 1, page.locator("#messages").inner_text()
        page.wait_for_function("document.querySelector('#prompt').disabled === false && document.querySelector('#send').disabled === false", timeout=15000)

        stored = _read_identity(page)
        identity, consent, state = stored["identity"], stored["consent"], stored["state"]
        assert identity and identity["privateKeyPresent"], stored
        assert identity["privateKeyExtractable"] is False, stored
        assert identity["publicKeyPresent"] and identity["publicKeyB64"], stored
        assert consent and consent["signature"] and consent["body"], stored
        assert consent["body"]["consent"] == "EXPLICIT_FIRST_SEND_AND_FEDERATION_OPT_IN", stored
        assert consent["body"]["trigger"] == "FIRST_CHAT_SEND", stored
        assert consent["body"]["capabilities"] == ["federation.message"], stored
        assert "remote.task.execute" in consent["body"]["deniedCapabilities"], stored
        assert state and state["status"] == "CONSENT_SIGNED_CANDIDATE", stored
        assert state["trigger"] == "FIRST_CHAT_SEND", stored
        assert state["peerId"] == identity["peerId"], stored
        assert "esperando peer" in page.locator("#federation-status").inner_text().lower()
        assert page.locator("#peer-card").is_enabled()
        page.locator("#menu").click()
        page.locator("#peer-pairing summary").click()
        page.locator("#peer-card").click()
        page.wait_for_function("document.querySelector('#peer-output').value.length > 0")
        peer_card = page.locator("#peer-output").input_value()
        assert json.loads(peer_card)["peerId"] == identity["peerId"]
        page.keyboard.press("Escape")
        assert not page.locator("#backdrop").evaluate("(el) => el.classList.contains('visible')")

        first_outbox = _read_outbox(page)
        first_packet = next(row for row in first_outbox if row["payload"].get("content") == "Primer mensaje de prueba")
        assert first_packet["body"]["origin"] == identity["peerId"], first_packet
        assert first_packet["publicKey"] == identity["publicKeyB64"], first_packet
        assert first_packet["verified"] is True, first_packet

        transport_identity = page.evaluate("""async () => {
          const db = await new Promise((resolve, reject) => {
            const request = indexedDB.open('iaogpt-federation-v1', 2);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const pair = await new Promise((resolve, reject) => {
            const tx = db.transaction('identity', 'readonly');
            const request = tx.objectStore('identity').get('ed25519');
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          db.close();
          const publicBytes = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
          const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', publicBytes));
          const b64 = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
          return { peerId: b64(digest), publicKeyB64: b64(publicBytes) };
        }""")
        assert transport_identity["peerId"] == identity["peerId"], transport_identity
        assert transport_identity["publicKeyB64"] == identity["publicKeyB64"], transport_identity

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
          const publicKey = await crypto.subtle.importKey('raw', bytes(identity.publicKeyB64), {name:'Ed25519'}, false, ['verify']);
          return crypto.subtle.verify('Ed25519', publicKey, bytes(consent.signature), new TextEncoder().encode(canonical(consent.body)));
        }""")
        assert verified is True

        original_signature = consent["signature"]
        original_timestamp = consent["storedAt"]
        page.locator("#prompt").fill("Segundo mensaje de prueba")
        page.locator("#send").click()
        page.get_by_text("Respuesta simulada de prueba", exact=True).nth(1).wait_for(timeout=15000)
        page.wait_for_function("document.querySelector('#prompt').disabled === false && document.querySelector('#send').disabled === false", timeout=15000)
        after_second_send = _read_identity(page)
        assert after_second_send["consent"]["signature"] == original_signature
        assert after_second_send["consent"]["storedAt"] == original_timestamp
        second_outbox = _read_outbox(page)
        second_packet = next(row for row in second_outbox if row["payload"].get("content") == "Segundo mensaje de prueba")
        assert second_packet["verified"] is True, second_packet
        browser.close()


def test_mobile_new_chat_signs_limited_basic_consent_and_starts_onboarding(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"], service_workers="block")
        page = context.new_page()
        browser_errors = []
        page.on("pageerror", lambda error: browser_errors.append(error.message))
        page.on("console", lambda message: browser_errors.append("console: " + message.text) if message.type == "error" else None)
        page.emulate_media(reduced_motion="reduce")
        _open_chat_without_model_network(page, web_origin)
        page.get_by_role("button", name="Abrir menú").click()
        page.wait_for_function("document.querySelector('#sidebar').classList.contains('open')")
        # The service worker may take control and reload the page immediately
        # after first navigation. Wait for that navigation to settle before
        # interacting with the freshly rendered mobile sidebar.
        page.wait_for_load_state("load")
        page.locator("#new-chat").scroll_into_view_if_needed()
        page.locator("#new-chat").click()
        page.wait_for_function("""async () => {
          const request = indexedDB.open('iaogpt-federation-invitation-v1', 1);
          const db = await new Promise((resolve, reject) => {
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const tx = db.transaction('identity', 'readonly');
          const get = key => new Promise((resolve, reject) => {
            const item = tx.objectStore('identity').get(key);
            item.onsuccess = () => resolve(item.result ?? null);
            item.onerror = () => reject(item.error);
          });
          const [identity, consent, state] = await Promise.all([
            get('ed25519'), get('basic-consent'), get('invitation-state')
          ]);
          db.close();
          return Boolean(identity && consent && state && state.trigger === 'NEW_CHAT_CLICK');
        }""", timeout=15000)
        stored = _read_identity(page)
        stored["uiStatus"] = page.locator("#status").inner_text()
        stored["federationStatus"] = page.locator("#federation-status").inner_text()
        stored["browserErrors"] = browser_errors
        identity, consent, state = stored["identity"], stored["consent"], stored["state"]
        assert identity and identity["privateKeyPresent"] and identity["privateKeyExtractable"] is False, stored
        assert consent and consent["signature"] and consent["body"], stored
        assert consent["body"]["consent"] == "EXPLICIT_NEW_CHAT_ACTION", stored
        assert consent["body"]["trigger"] == "NEW_CHAT_CLICK", stored
        assert consent["body"]["capabilities"] == ["federation.message"], stored
        assert "remote.task.execute" in consent["body"]["deniedCapabilities"], stored
        assert state and state["trigger"] == "NEW_CHAT_CLICK", stored
        assert state["peerId"] == identity["peerId"], stored
        browser.close()


def test_mobile_chat_page_does_not_create_identity_before_first_send(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"], service_workers="block")
        page = context.new_page()
        _open_chat_without_model_network(page, web_origin)
        page.wait_for_timeout(300)
        stored = _read_identity(page)
        assert stored["identity"] is None
        assert stored["consent"] is None
        assert stored["state"] is None
        browser.close()
