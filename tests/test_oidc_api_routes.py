"""HTTP integration tests for the fail-closed OIDC routes."""
import json

import pytest

from starlette.requests import Request

from apps.api import oidc_routes


def request(path="/", *, query=b"", cookie=None):
    headers = []
    if cookie:
        headers.append((b"cookie", cookie.encode("ascii")))
    scope = {
        "type": "http", "asgi": {"version": "3.0"},
        "http_version": "1.1", "method": "GET", "scheme": "https",
        "path": path, "raw_path": path.encode("ascii"),
        "query_string": query, "headers": headers,
        "client": ("127.0.0.1", 1234), "server": ("iao.test", 443),
    }
    return Request(scope)


def post_request(path, body):
    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}
    scope = {
        "type": "http", "asgi": {"version": "3.0"},
        "http_version": "1.1", "method": "POST", "scheme": "https",
        "path": path, "raw_path": path.encode("ascii"),
        "query_string": b"", "headers": [(b"content-type", b"application/json")],
        "client": ("127.0.0.1", 1234), "server": ("iao.test", 443),
    }
    return Request(scope, receive)


def test_start_redirects_to_discovered_provider_and_sets_secure_cookie(monkeypatch):
    class FakeClient:
        def authorization_request(self, metadata, *, browser_binding):
            assert metadata == {"issuer": "https://issuer.test"}
            assert len(browser_binding) >= 32
            return {
                "authorization_url": "https://issuer.test/authorize?state=x",
                "state": "x", "expires_at": 123,
            }

    monkeypatch.setenv("IAO_OIDC_ISSUER", "https://issuer.test")
    monkeypatch.setenv("IAO_OIDC_CLIENT_ID", "iao")
    monkeypatch.setenv("IAO_OIDC_REDIRECT_URI", "https://iao.test/v1/oidc/callback")
    monkeypatch.setenv("IAO_OIDC_RETURN_URI", "https://public.example/IAO/")
    monkeypatch.setattr(
        "omega.oidc_provider.discover_provider",
        lambda *args, **kwargs: {"issuer": "https://issuer.test"},
    )
    monkeypatch.setattr(oidc_routes, "_client", lambda: FakeClient())
    response = oidc_routes.oidc_start(request())
    assert response.status_code == 302
    assert response.headers["location"].startswith("https://issuer.test/")
    cookie = response.headers["set-cookie"].lower()
    assert "__secure-iao_oidc_binding=" in cookie
    assert "secure" in cookie and "httponly" in cookie
    assert "samesite=lax" in cookie and "max-age=300" in cookie
    assert "path=/v1/oidc" in cookie


def test_callback_returns_dual_key_operator_proof_without_exposing_subject(monkeypatch):
    class FakeClient:
        def exchange(self, metadata, **kwargs):
            assert kwargs["code"] == "auth-code"
            assert kwargs["state"] == "state-value"
            assert kwargs["browser_binding"] == "b" * 48
            return {
                "issuer": "https://issuer.test", "subject": "private-subject",
                "authenticated": True, "authority": "OIDC_IDENTITY_ONLY",
            }

    monkeypatch.setenv("IAO_OIDC_ISSUER", "https://issuer.test")
    monkeypatch.setenv("IAO_OIDC_CLIENT_ID", "iao")
    monkeypatch.setenv("IAO_OIDC_REDIRECT_URI", "https://iao.test/v1/oidc/callback")
    monkeypatch.setenv("IAO_OIDC_RETURN_URI", "https://public.example/IAO/")
    monkeypatch.setattr(
        "omega.oidc_provider.discover_provider",
        lambda *args, **kwargs: {"issuer": "https://issuer.test"},
    )
    class FakeAuthority:
        def primary_device_public_key(self):
            return "device-public-key"

        def create_oidc_association_challenge(self, issuer, subject):
            assert issuer == "https://issuer.test"
            assert subject == "private-subject"
            return {
                "challenge": "c" * 43,
                "signing_payload": "c2lnbmluZy1wYXlsb2Fk",
                "expires_at": 123456,
                "protocol": "IAO-OIDC-ROOT-DEVICE-BINDING-V1",
            }

    class FakeDeviceAuthority:
        def verify_active_public_key(self, public_key):
            assert public_key == "device-public-key"

    class FakeService:
        operator_identity_authority = FakeAuthority()
        device_authority = FakeDeviceAuthority()

    monkeypatch.setattr(oidc_routes, "_client", lambda: FakeClient())
    monkeypatch.setattr("apps.api.main._get_service", lambda: FakeService())
    response = oidc_routes.oidc_callback(request(
        "/v1/oidc/callback",
        query=b"code=auth-code&state=state-value",
        cookie="__Secure-iao_oidc_binding=" + "b" * 48,
    ))
    assert response.status_code == 303
    assert response.headers["location"].startswith("https://public.example/IAO/#")
    assert "iao_oidc_challenge=" in response.headers["location"]
    assert "iao_oidc_payload=" in response.headers["location"]
    assert "private-subject" not in response.headers["location"]
    assert "set-cookie" in response.headers
    assert "max-age=0" in response.headers["set-cookie"]


def test_callback_rejects_duplicate_or_unexpected_parameters():
    duplicate = oidc_routes.oidc_callback(request(
        "/v1/oidc/callback", query=b"code=a&code=b&state=c",
    ))
    unexpected = oidc_routes.oidc_callback(request(
        "/v1/oidc/callback", query=b"code=a&state=b&issuer=https://evil.test",
    ))
    assert duplicate.status_code == 400
    assert unexpected.status_code == 400


def test_start_fails_closed_without_provider_configuration(monkeypatch):
    monkeypatch.delenv("IAO_OIDC_ISSUER", raising=False)
    monkeypatch.delenv("IAO_OIDC_CLIENT_ID", raising=False)
    monkeypatch.delenv("IAO_OIDC_REDIRECT_URI", raising=False)
    response = oidc_routes.oidc_start(request())
    assert response.status_code == 503
    assert json.loads(response.body)["error"] == "OIDC_PROVIDER_CONFIGURATION_MISSING"



def test_oidc_complete_issues_session_only_after_dual_signature_verification(monkeypatch):
    import asyncio

    class FakeAuthority:
        def complete_oidc_association(self, challenge, root_signature, device_signature, token_key, **kwargs):
            assert challenge == "c" * 43
            assert root_signature == b"r" * 64
            assert device_signature == b"d" * 64
            assert token_key == "k" * 40
            assert kwargs["ttl_seconds"] == 900
            return {
                "access_token": "opaque-token",
                "token_type": "Bearer",
                "expires_in": 900,
                "authority": "OPERATOR_AUTHENTICATED_READ_ONLY",
                "scopes": [],
                "key_version": 1,
                "oidc_associated": True,
            }

    class FakeStore:
        def audit(self, *args, **kwargs):
            assert args[1] == "OPERATOR_OIDC_SESSION_ISSUED"
            assert kwargs["authority"] == "READ_ONLY"

    class FakeService:
        operator_identity_authority = FakeAuthority()
        device_authority = object()
        token_key = "k" * 40
        store = FakeStore()

    monkeypatch.setattr("apps.api.main._get_service", lambda: FakeService())
    import base64
    body = json.dumps({
        "challenge": "c" * 43,
        "root_signature": base64.urlsafe_b64encode(b"r" * 64).decode().rstrip("="),
        "device_signature": base64.urlsafe_b64encode(b"d" * 64).decode().rstrip("="),
    }).encode()
    response = asyncio.run(oidc_routes.oidc_complete(
        post_request("/v1/oidc/complete", body),
    ))
    payload = json.loads(response.body)
    assert response.status_code == 200
    assert payload["authority"] == "OPERATOR_AUTHENTICATED_READ_ONLY"
    assert payload["scopes"] == []
    assert response.headers["cache-control"] == "no-store"



def test_production_api_requires_dedicated_session_signing_key(monkeypatch):
    from apps.api.main import _runtime_token_key

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("IAO_SESSION_SIGNING_KEY", raising=False)
    with pytest.raises(RuntimeError, match="PRODUCTION_SESSION_SIGNING_KEY_NOT_CONFIGURED"):
        _runtime_token_key()
    monkeypatch.setenv("IAO_SESSION_SIGNING_KEY", "s" * 48)
    assert _runtime_token_key() == "s" * 48
