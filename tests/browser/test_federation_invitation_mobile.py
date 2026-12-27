"""Mobile Chromium tests for the public IAOGPT federation invitation."""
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


def test_mobile_chromium_can_accept_and_persist_signed_basic_invitation(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"])
        page = context.new_page()
        page.goto(web_origin + "/federation-invitation.html", wait_until="networkidle")
        page.get_by_role("button", name="Aceptar invitación BASIC").click()
        page.get_by_text("AUTORIZACIÓN LOCAL FIRMADA", exact=False).wait_for(timeout=15000)
        stored = page.evaluate("""async () => {
          const db = await new Promise((resolve, reject) => {
            const request = indexedDB.open('iaogpt-federation-invitation-v1', 1);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const tx = db.transaction('identity', 'readonly');
          const identity = await new Promise((resolve, reject) => {
            const request = tx.objectStore('identity').get('ed25519');
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const consent = await new Promise((resolve, reject) => {
            const request = tx.objectStore('identity').get('basic-consent');
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const state = await new Promise((resolve, reject) => {
            const request = tx.objectStore('identity').get('invitation-state');
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          db.close();
          return {
            privateKeyPresent: Boolean(identity && identity.privateKey),
            privateKeyExtractable: identity && identity.privateKey ? identity.privateKey.extractable : null,
            publicKeyPresent: Boolean(identity && identity.publicKeyB64),
            consentPresent: Boolean(consent && consent.signature && consent.body),
            capabilities: consent && consent.body ? consent.body.capabilities : [],
            state: state && state.status
          };
        }""")
        assert stored["privateKeyPresent"], stored
        assert stored["privateKeyExtractable"] is False, stored
        assert stored["publicKeyPresent"], stored
        assert stored["consentPresent"], stored
        assert stored["capabilities"] == ["federation.message"], stored
        assert stored["state"] == "CONSENT_SIGNED_CANDIDATE", stored
        browser.close()


def test_mobile_chromium_can_decline_without_creating_peer_identity(web_origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(**playwright.devices["Pixel 7"])
        page = context.new_page()
        page.goto(web_origin + "/federation-invitation.html", wait_until="networkidle")
        page.get_by_role("button", name="Rechazar").click()
        page.get_by_text("Invitación rechazada", exact=False).wait_for(timeout=5000)
        state = page.evaluate("""async () => {
          const db = await new Promise((resolve, reject) => {
            const request = indexedDB.open('iaogpt-federation-invitation-v1', 1);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const tx = db.transaction('identity', 'readonly');
          const state = await new Promise((resolve, reject) => {
            const request = tx.objectStore('identity').get('invitation-state');
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          const identity = await new Promise((resolve, reject) => {
            const request = tx.objectStore('identity').get('ed25519');
            request.onsuccess = () => resolve(request.result || null);
            request.onerror = () => reject(request.error);
          });
          db.close();
          return {state: state && state.status, identityCreated: Boolean(identity)};
        }""")
        assert state == {"state": "DECLINED", "identityCreated": False}, state
        browser.close()
