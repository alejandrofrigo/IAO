"""Security tests for configured OIDC discovery metadata validation."""
import pytest

from omega.oidc_provider import (
    OIDCProviderError,
    discovery_url_for_issuer,
    validate_configured_issuer,
    validate_provider_metadata,
)


ISSUER = "https://login.example.test/tenant"
CLIENT = "iao-production-client"


def valid_metadata():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": "https://login.example.test/tenant/authorize",
        "token_endpoint": "https://login.example.test/tenant/token",
        "jwks_uri": "https://login.example.test/tenant/keys",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "code_challenge_methods_supported": ["S256"],
    }


def test_discovery_url_is_derived_from_exact_configured_issuer():
    assert discovery_url_for_issuer(ISSUER) == (
        "https://login.example.test/tenant/.well-known/openid-configuration"
    )
    assert validate_configured_issuer(ISSUER) == ISSUER


@pytest.mark.parametrize(
    "issuer",
    [
        "http://login.example.test",
        "https://login.example.test?issuer=attacker",
        "https://user@login.example.test",
        "https://login.example.test:8443",
        "https://login.example.test/",
        "https://login.example.test#fragment",
    ],
)
def test_issuer_configuration_must_be_exact_safe_https(issuer):
    with pytest.raises(OIDCProviderError, match="OIDC_ISSUER_CONFIGURATION_INVALID"):
        validate_configured_issuer(issuer)


def test_valid_metadata_requires_explicitly_configured_client_and_hosts():
    result = validate_provider_metadata(
        valid_metadata(), issuer=ISSUER, client_id=CLIENT,
    )
    assert result["issuer"] == ISSUER
    assert result["client_id"] == CLIENT
    assert result["jwks_uri"] == "https://login.example.test/tenant/keys"


def test_endpoint_on_other_host_requires_exact_allowlist_entry():
    metadata = valid_metadata()
    metadata["jwks_uri"] = "https://keys.example.test/tenant/jwks"
    with pytest.raises(
        OIDCProviderError, match="OIDC_DISCOVERY_ENDPOINT_HOST_NOT_ALLOWED",
    ):
        validate_provider_metadata(metadata, issuer=ISSUER, client_id=CLIENT)
    result = validate_provider_metadata(
        metadata,
        issuer=ISSUER,
        client_id=CLIENT,
        allowed_endpoint_hosts=("keys.example.test",),
    )
    assert result["jwks_uri"] == "https://keys.example.test/tenant/jwks"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("issuer", "https://attacker.example/tenant"),
        ("authorization_endpoint", "http://login.example.test/authorize"),
        ("token_endpoint", "https://attacker.example/token"),
        ("jwks_uri", "https://127.0.0.1/keys"),
        ("jwks_uri", "https://login.example.test:8443/keys"),
        ("jwks_uri", "https://user@login.example.test/keys"),
        ("jwks_uri", "https://login.example.test/keys#fragment"),
    ],
)
def test_discovery_issuer_and_endpoints_cannot_be_substituted(field, value):
    metadata = valid_metadata()
    metadata[field] = value
    with pytest.raises(OIDCProviderError):
        validate_provider_metadata(metadata, issuer=ISSUER, client_id=CLIENT)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("response_types_supported", ["id_token"]),
        ("subject_types_supported", ["pairwise"]),
        ("id_token_signing_alg_values_supported", ["HS256"]),
        ("code_challenge_methods_supported", ["plain"]),
        ("code_challenge_methods_supported", None),
    ],
)
def test_provider_must_support_code_public_subject_rs256_and_pkce_s256(field, value):
    metadata = valid_metadata()
    metadata[field] = value
    with pytest.raises(
        OIDCProviderError, match="OIDC_DISCOVERY_CAPABILITIES_INSUFFICIENT",
    ):
        validate_provider_metadata(metadata, issuer=ISSUER, client_id=CLIENT)


def test_invalid_document_and_client_configuration_fail_closed():
    with pytest.raises(OIDCProviderError, match="OIDC_DISCOVERY_DOCUMENT_INVALID"):
        validate_provider_metadata([], issuer=ISSUER, client_id=CLIENT)
    with pytest.raises(OIDCProviderError, match="OIDC_CLIENT_ID_CONFIGURATION_INVALID"):
        validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id="")
    with pytest.raises(OIDCProviderError, match="OIDC_ENDPOINT_ALLOWLIST_INVALID"):
        validate_provider_metadata(
            valid_metadata(), issuer=ISSUER, client_id=CLIENT,
            allowed_endpoint_hosts=("https://attacker.example",),
        )


def test_discover_provider_uses_derived_url_and_pinned_transport(monkeypatch):
    import omega.federation_transport as transport
    from omega.oidc_provider import discover_provider

    seen = {}

    def fake_fetch(url, *, timeout, max_bytes):
        seen.update(url=url, timeout=timeout, max_bytes=max_bytes)
        return valid_metadata()

    monkeypatch.setattr(transport, "fetch_public_json", fake_fetch)
    result = discover_provider(ISSUER, client_id=CLIENT)
    assert seen == {
        "url": "https://login.example.test/tenant/.well-known/openid-configuration",
        "timeout": 8.0,
        "max_bytes": 65_536,
    }
    assert result["issuer"] == ISSUER


def test_discovery_transport_failure_is_fail_closed(monkeypatch):
    import omega.federation_transport as transport
    from omega.federation_transport import FederationTransportError
    from omega.oidc_provider import discover_provider

    def fail_fetch(*_args, **_kwargs):
        raise FederationTransportError("DNS_RESOLUTION_FAILED")

    monkeypatch.setattr(transport, "fetch_public_json", fail_fetch)
    with pytest.raises(OIDCProviderError, match="OIDC_DISCOVERY_TRANSPORT_FAILED"):
        discover_provider(ISSUER, client_id=CLIENT)


def test_discovery_transport_limits_are_bounded():
    from omega.oidc_provider import discover_provider

    with pytest.raises(
        OIDCProviderError, match="OIDC_DISCOVERY_TRANSPORT_LIMIT_INVALID",
    ):
        discover_provider(ISSUER, client_id=CLIENT, timeout=30)


def _jwks_for_test(kid):
    import base64
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def enc(number):
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return {
        "keys": [{
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": enc(numbers.n), "e": enc(numbers.e),
        }]
    }


def test_jwks_cache_fetches_only_validated_discovery_endpoint(monkeypatch):
    import omega.federation_transport as transport
    from omega.oidc_provider import OIDCJWKSetCache

    seen = []
    document = _jwks_for_test("key-a")

    def fake_fetch(url, *, timeout, max_bytes):
        seen.append((url, timeout, max_bytes))
        return document

    monkeypatch.setattr(transport, "fetch_public_json", fake_fetch)
    cache = OIDCJWKSetCache()
    result = cache.get(
        validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id=CLIENT),
        kid="key-a",
    )
    assert result["keys"][0]["kid"] == "key-a"
    assert seen == [("https://login.example.test/tenant/keys", 8.0, 65_536)]


def test_jwks_cache_returns_detached_copy(monkeypatch):
    import omega.federation_transport as transport
    from omega.oidc_provider import OIDCJWKSetCache

    monkeypatch.setattr(
        transport, "fetch_public_json", lambda *_args, **_kwargs: _jwks_for_test("key-a"),
    )
    cache = OIDCJWKSetCache()
    metadata = validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id=CLIENT)
    first = cache.get(metadata)
    first["keys"][0]["kid"] = "tampered"
    assert cache.get(metadata)["keys"][0]["kid"] == "key-a"


def test_unknown_kid_forces_one_refresh_for_key_rotation(monkeypatch):
    import omega.federation_transport as transport
    from omega.oidc_provider import OIDCJWKSetCache

    responses = [_jwks_for_test("old-key"), _jwks_for_test("new-key")]
    calls = []

    def fake_fetch(*_args, **_kwargs):
        calls.append(True)
        return responses.pop(0)

    monkeypatch.setattr(transport, "fetch_public_json", fake_fetch)
    cache = OIDCJWKSetCache()
    metadata = validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id=CLIENT)
    assert cache.get(metadata, kid="old-key")["keys"][0]["kid"] == "old-key"
    assert cache.get(metadata, kid="new-key")["keys"][0]["kid"] == "new-key"
    assert len(calls) == 2


def test_unknown_kid_after_refresh_fails_closed(monkeypatch):
    import omega.federation_transport as transport
    from omega.oidc_provider import OIDCJWKSError, OIDCJWKSetCache

    calls = []
    document = _jwks_for_test("known-key")

    def fake_fetch(*_args, **_kwargs):
        calls.append(True)
        return document

    monkeypatch.setattr(transport, "fetch_public_json", fake_fetch)
    cache = OIDCJWKSetCache()
    metadata = validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id=CLIENT)
    with pytest.raises(OIDCJWKSError, match="OIDC_SIGNING_KEY_NOT_FOUND"):
        cache.get(metadata, kid="unknown-key")
    assert len(calls) == 2


def test_jwks_cache_expiry_refetches_and_clock_is_bounded(monkeypatch):
    import omega.federation_transport as transport
    from omega.oidc_provider import OIDCJWKSetCache, OIDCProviderError

    clock = [100.0]
    calls = []
    document = _jwks_for_test("key-a")

    def fake_fetch(*_args, **_kwargs):
        calls.append(True)
        return document

    monkeypatch.setattr(transport, "fetch_public_json", fake_fetch)
    cache = OIDCJWKSetCache(ttl_seconds=10, clock=lambda: clock[0])
    metadata = validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id=CLIENT)
    cache.get(metadata)
    cache.get(metadata)
    assert len(calls) == 1
    clock[0] = 111.0
    cache.get(metadata)
    assert len(calls) == 2

    broken = OIDCJWKSetCache(clock=lambda: float("nan"))
    with pytest.raises(OIDCProviderError, match="OIDC_JWKS_CACHE_CLOCK_INVALID"):
        broken.get(metadata)


def test_invalid_or_private_jwks_never_enters_cache(monkeypatch):
    import omega.federation_transport as transport
    from omega.oidc_provider import OIDCJWKSError, OIDCJWKSetCache

    invalid = _jwks_for_test("key-a")
    invalid["keys"][0]["d"] = "private"
    monkeypatch.setattr(
        transport, "fetch_public_json", lambda *_args, **_kwargs: invalid,
    )
    cache = OIDCJWKSetCache()
    metadata = validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id=CLIENT)
    with pytest.raises(OIDCJWKSError, match="OIDC_JWKS_FETCH_OR_VALIDATION_FAILED"):
        cache.get(metadata)
    assert not cache._entries


def test_jwks_cache_rejects_untrusted_or_noncanonical_endpoint():
    from omega.oidc_provider import OIDCJWKSError, OIDCJWKSetCache

    metadata = validate_provider_metadata(valid_metadata(), issuer=ISSUER, client_id=CLIENT)
    metadata["jwks_uri"] = "https://attacker.example/keys"
    with pytest.raises(OIDCJWKSError, match="OIDC_JWKS_PROVIDER_METADATA_INVALID"):
        OIDCJWKSetCache().get(metadata)
