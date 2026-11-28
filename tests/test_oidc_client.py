"""Regression tests for the provider-neutral OIDC code exchange client."""
import base64
from urllib.parse import parse_qs, urlsplit

import pytest

from omega.oidc_client import (
    OIDCAuthorizationCodeClient,
    OIDCExchangeError,
)
from omega.oidc_provider import OIDCJWKSetCache
from omega.oidc_transactions import OIDCAuthorizationTransactions


ISSUER = "https://login.example.test/tenant"
CLIENT = "iao-client"
REDIRECT = "https://iao.example.test/oidc/callback"
BINDING = "server-issued-browser-binding-" + "x" * 32


def metadata():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": ISSUER + "/authorize",
        "token_endpoint": ISSUER + "/token",
        "jwks_uri": ISSUER + "/keys",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    }


class FakeJWKSCache:
    def __init__(self):
        self.calls = []

    def get(self, provider, *, kid, allowed_endpoint_hosts):
        self.calls.append((provider["issuer"], kid, tuple(allowed_endpoint_hosts)))
        return {"keys": [{"kid": kid}]}


def client(tmp_path, **kwargs):
    return OIDCAuthorizationCodeClient(
        issuer=ISSUER,
        client_id=CLIENT,
        redirect_uri=REDIRECT,
        transactions=OIDCAuthorizationTransactions(
            tmp_path / "oidc-transactions.db",
        ),
        jwks_cache=kwargs.pop("jwks_cache", FakeJWKSCache()),
        **kwargs,
    )


def _jwt_header(kid="test-key"):
    raw = base64.urlsafe_b64encode(
        ('{"alg":"RS256","kid":"' + kid + '","typ":"JWT"}').encode(),
    ).rstrip(b"=").decode()
    return raw + ".e30.c2lnbmF0dXJl"


def test_authorization_request_uses_code_pkce_s256_nonce_and_state(tmp_path):
    oidc = client(tmp_path)
    result = oidc.authorization_request(metadata(), browser_binding=BINDING)
    parsed = urlsplit(result["authorization_url"])
    query = parse_qs(parsed.query)
    assert parsed.scheme == "https"
    assert parsed.netloc == "login.example.test"
    assert parsed.path == "/tenant/authorize"
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [CLIENT]
    assert query["redirect_uri"] == [REDIRECT]
    assert query["scope"] == ["openid"]
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) == 43
    assert len(query["state"][0]) >= 32
    assert len(query["nonce"][0]) >= 32
    assert result["state"] == query["state"][0]


def test_exchange_posts_pkce_form_and_returns_identity_only(monkeypatch, tmp_path):
    import omega.federation_transport as transport
    import omega.oidc_client as oidc_module

    oidc = client(tmp_path)
    start = oidc.authorization_request(metadata(), browser_binding=BINDING)
    seen = {}

    def fake_post(url, form, *, timeout, max_bytes):
        seen.update(url=url, form=dict(form), timeout=timeout, max_bytes=max_bytes)
        return 200, {
            "id_token": _jwt_header(),
            "access_token": "must-not-be-returned",
            "refresh_token": "must-not-be-returned",
            "token_type": "Bearer",
        }

    monkeypatch.setattr(transport, "post_public_form", fake_post)
    monkeypatch.setattr(
        oidc_module, "verify_id_token",
        lambda token, jwks, **kwargs: {
            "sub": "provider-user-123", "iss": ISSUER, "nonce": kwargs["nonce"],
        },
    )
    result = oidc.exchange(
        metadata(), code="authorization-code-123", state=start["state"],
        browser_binding=BINDING, now=1_800_000_000,
    )
    assert seen["url"] == ISSUER + "/token"
    assert seen["form"]["grant_type"] == "authorization_code"
    assert seen["form"]["code"] == "authorization-code-123"
    assert seen["form"]["redirect_uri"] == REDIRECT
    assert seen["form"]["client_id"] == CLIENT
    assert len(seen["form"]["code_verifier"]) >= 43
    assert "client_secret" not in seen["form"]
    assert result["subject"] == "provider-user-123"
    assert result["authority"] == "OIDC_IDENTITY_ONLY"
    assert "access_token" not in result
    assert "refresh_token" not in result


def test_confidential_client_secret_is_sent_only_to_token_endpoint(monkeypatch, tmp_path):
    import omega.federation_transport as transport
    import omega.oidc_client as oidc_module

    oidc = client(tmp_path, client_secret="deployment-secret")
    start = oidc.authorization_request(metadata(), browser_binding=BINDING)
    captured = {}
    monkeypatch.setattr(
        transport, "post_public_form",
        lambda url, form, **kwargs: (
            captured.update(url=url, form=dict(form)) or
            (200, {"id_token": _jwt_header()})
        ),
    )
    monkeypatch.setattr(
        oidc_module, "verify_id_token",
        lambda *_args, **_kwargs: {"sub": "subject"},
    )
    oidc.exchange(
        metadata(), code="code", state=start["state"],
        browser_binding=BINDING,
    )
    assert captured["form"]["client_secret"] == "deployment-secret"
    assert "client_secret" not in start["authorization_url"]


def test_wrong_browser_binding_and_replay_are_rejected(monkeypatch, tmp_path):
    import omega.federation_transport as transport

    oidc = client(tmp_path)
    start = oidc.authorization_request(metadata(), browser_binding=BINDING)
    monkeypatch.setattr(
        transport, "post_public_form",
        lambda *_args, **_kwargs: pytest.fail("network must not be reached"),
    )
    with pytest.raises(OIDCExchangeError, match="OIDC_BROWSER_BINDING_MISMATCH"):
        oidc.exchange(
            metadata(), code="code", state=start["state"],
            browser_binding="attacker-browser-binding-" + "y" * 32,
        )
    # The mismatch does not consume the legitimate browser transaction.
    with pytest.raises(OIDCExchangeError, match="OIDC_TOKEN_ENDPOINT_UNAVAILABLE"):
        oidc.exchange(
            metadata(), code="code", state=start["state"],
            browser_binding=BINDING,
        )
    with pytest.raises(OIDCExchangeError, match="OIDC_TRANSACTION_NOT_FOUND"):
        oidc.exchange(
            metadata(), code="code", state=start["state"],
            browser_binding=BINDING,
        )


def test_provider_metadata_and_redirect_configuration_are_bound(tmp_path):
    oidc = client(tmp_path)
    with pytest.raises(OIDCExchangeError, match="OIDC_REDIRECT_URI_CONFIGURATION_INVALID"):
        OIDCAuthorizationCodeClient(
            issuer=ISSUER, client_id=CLIENT,
            redirect_uri="http://iao.example.test/callback",
            transactions=OIDCAuthorizationTransactions(tmp_path / "other.db"),
            jwks_cache=FakeJWKSCache(),
        )
    with pytest.raises(OIDCExchangeError, match="OIDC_DISCOVERY_ISSUER_MISMATCH"):
        oidc.authorization_request(
            {**metadata(), "issuer": "https://attacker.example"},
            browser_binding=BINDING,
        )


def test_token_endpoint_failure_consumes_transaction(monkeypatch, tmp_path):
    import omega.federation_transport as transport
    from omega.federation_transport import FederationTransportError

    oidc = client(tmp_path)
    start = oidc.authorization_request(metadata(), browser_binding=BINDING)

    def fail(*_args, **_kwargs):
        raise FederationTransportError("DNS_RESOLUTION_FAILED")

    monkeypatch.setattr(transport, "post_public_form", fail)
    with pytest.raises(OIDCExchangeError, match="OIDC_TOKEN_ENDPOINT_UNAVAILABLE"):
        oidc.exchange(
            metadata(), code="code", state=start["state"],
            browser_binding=BINDING,
        )
    with pytest.raises(OIDCExchangeError, match="OIDC_TRANSACTION_NOT_FOUND"):
        oidc.exchange(
            metadata(), code="code", state=start["state"],
            browser_binding=BINDING,
        )
