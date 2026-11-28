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
