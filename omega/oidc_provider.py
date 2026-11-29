"""Strict validation of configured OpenID Provider discovery metadata.

Network retrieval is deliberately separate: callers must derive the discovery
URL from deployment configuration and fetch it with the pinned public HTTPS
transport. No URL or issuer supplied by a browser is trusted here.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit


class OIDCProviderError(ValueError):
    """Stable, non-sensitive provider-configuration failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_REQUIRED_ALGORITHMS = ("RS256",)


def _https_url(value: object, code: str) -> tuple[str, str]:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise OIDCProviderError(code)
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise OIDCProviderError(code) from None
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.query
        or parsed.fragment
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
    ):
        raise OIDCProviderError(code)
    try:
        normalized_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        raise OIDCProviderError(code) from None
    if (
        not normalized_host
        or len(normalized_host) > 253
        or any(not _HOST_LABEL.fullmatch(label) for label in normalized_host.split("."))
    ):
        raise OIDCProviderError(code)
    path = parsed.path or "/"
    return normalized_host, urlunsplit(("https", normalized_host, path, "", ""))


def validate_configured_issuer(issuer: str) -> str:
    """Validate and return the canonical configured HTTPS issuer."""
    _host, canonical = _https_url(issuer, "OIDC_ISSUER_CONFIGURATION_INVALID")
    # The root slash is not interchangeable with the configured issuer ID.
    # Preserve exact issuer matching instead of silently canonicalizing it.
    if urlsplit(issuer).path == "/" or canonical != issuer:
        raise OIDCProviderError("OIDC_ISSUER_CONFIGURATION_INVALID")
    return issuer


def discovery_url_for_issuer(issuer: str) -> str:
    """Derive the discovery URL solely from a configured issuer."""
    validate_configured_issuer(issuer)
    parsed = urlsplit(issuer)
    path = parsed.path.rstrip("/") + "/.well-known/openid-configuration"
    return urlunsplit(("https", parsed.netloc, path, "", ""))


def _host_allowlist(issuer: str, allowed_endpoint_hosts: Iterable[str]) -> set[str]:
    issuer_host, _canonical = _https_url(
        issuer, "OIDC_ISSUER_CONFIGURATION_INVALID",
    )
    hosts = {issuer_host}
    for item in allowed_endpoint_hosts:
        if not isinstance(item, str) or not item:
            raise OIDCProviderError("OIDC_ENDPOINT_ALLOWLIST_INVALID")
        try:
            parsed = urlsplit("//" + item)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            raise OIDCProviderError("OIDC_ENDPOINT_ALLOWLIST_INVALID") from None
        if (
            not host or parsed.username is not None or parsed.password is not None
            or port is not None or parsed.path or parsed.query or parsed.fragment
        ):
            raise OIDCProviderError("OIDC_ENDPOINT_ALLOWLIST_INVALID")
        try:
            normalized = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise OIDCProviderError("OIDC_ENDPOINT_ALLOWLIST_INVALID") from None
        if (
            not normalized or len(normalized) > 253
            or any(not _HOST_LABEL.fullmatch(label) for label in normalized.split("."))
        ):
            raise OIDCProviderError("OIDC_ENDPOINT_ALLOWLIST_INVALID")
        hosts.add(normalized)
    return hosts


def validate_provider_metadata(
    metadata: object,
    *,
    issuer: str,
    client_id: str,
    allowed_endpoint_hosts: Iterable[str] = (),
) -> dict[str, object]:
    """Validate discovery metadata against fixed deployment configuration.

    Endpoint hosts must be the issuer host or explicitly allowlisted. The
    returned object is a shallow copy; callers should use only these validated
    endpoint values and must never re-read URLs from an untrusted source.
    """
    validate_configured_issuer(issuer)
    if not isinstance(client_id, str) or not client_id or len(client_id) > 512:
        raise OIDCProviderError("OIDC_CLIENT_ID_CONFIGURATION_INVALID")
    if not isinstance(metadata, dict) or len(metadata) > 128:
        raise OIDCProviderError("OIDC_DISCOVERY_DOCUMENT_INVALID")
    if metadata.get("issuer") != issuer:
        raise OIDCProviderError("OIDC_DISCOVERY_ISSUER_MISMATCH")

    allowed_hosts = _host_allowlist(issuer, allowed_endpoint_hosts)
    endpoints: dict[str, str] = {}
    for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        host, canonical = _https_url(
            metadata.get(field), "OIDC_DISCOVERY_ENDPOINT_INVALID",
        )
        if host not in allowed_hosts:
            raise OIDCProviderError("OIDC_DISCOVERY_ENDPOINT_HOST_NOT_ALLOWED")
        endpoints[field] = canonical

    response_types = metadata.get("response_types_supported")
    subject_types = metadata.get("subject_types_supported")
    signing_algs = metadata.get("id_token_signing_alg_values_supported")
    challenge_methods = metadata.get("code_challenge_methods_supported")
    if (
        not isinstance(response_types, list)
        or "code" not in response_types
        or not isinstance(subject_types, list)
        or "public" not in subject_types
        or not isinstance(signing_algs, list)
        or not any(item in signing_algs for item in _REQUIRED_ALGORITHMS)
        or not isinstance(challenge_methods, list)
        or "S256" not in challenge_methods
    ):
        raise OIDCProviderError("OIDC_DISCOVERY_CAPABILITIES_INSUFFICIENT")

    result = dict(metadata)
    result.update(endpoints)
    result["issuer"] = issuer
    result["client_id"] = client_id
    return result



def discover_provider(
    issuer: str,
    *,
    client_id: str,
    allowed_endpoint_hosts: Iterable[str] = (),
    timeout: float = 8.0,
    max_bytes: int = 65_536,
) -> dict[str, object]:
    """Fetch and validate discovery using IAO's pinned, no-redirect HTTPS GET."""
    if (
        isinstance(timeout, bool) or not isinstance(timeout, (int, float))
        or not 0 < timeout <= 15
        or isinstance(max_bytes, bool) or not isinstance(max_bytes, int)
        or not 1 <= max_bytes <= 262_144
    ):
        raise OIDCProviderError("OIDC_DISCOVERY_TRANSPORT_LIMIT_INVALID")
    url = discovery_url_for_issuer(issuer)
    try:
        # Import lazily so metadata validation remains independently testable.
        from omega.federation_transport import (
            FederationTransportError,
            fetch_public_json,
        )

        metadata = fetch_public_json(url, timeout=float(timeout), max_bytes=max_bytes)
    except FederationTransportError as exc:
        raise OIDCProviderError("OIDC_DISCOVERY_TRANSPORT_FAILED") from exc
    except (OSError, TimeoutError):
        raise OIDCProviderError("OIDC_DISCOVERY_TRANSPORT_FAILED") from None
    return validate_provider_metadata(
        metadata,
        issuer=issuer,
        client_id=client_id,
        allowed_endpoint_hosts=allowed_endpoint_hosts,
    )


class OIDCJWKSError(OIDCProviderError):
    """Trusted-provider JWKS retrieval or validation failure."""


class OIDCJWKSetCache:
    """Bounded in-memory JWKS cache with one forced refresh for unknown kids.

    Cache keys are the exact validated (issuer, jwks_uri) pair. The cache is
    process-local and intentionally does not persist provider keys or tokens.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = 300.0,
        timeout: float = 8.0,
        max_bytes: int = 65_536,
        clock=None,
    ) -> None:
        import threading
        import time

        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not 1 <= ttl_seconds <= 900
            or isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0 < timeout <= 15
            or isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or not 1 <= max_bytes <= 262_144
        ):
            raise OIDCProviderError("OIDC_JWKS_CACHE_CONFIGURATION_INVALID")
        self._ttl = float(ttl_seconds)
        self._timeout = float(timeout)
        self._max_bytes = max_bytes
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, str], tuple[float, dict[str, object]]] = {}

    def _fetch(self, issuer: str, jwks_uri: str) -> dict[str, object]:
        try:
            from omega.federation_transport import (
                FederationTransportError,
                fetch_public_json,
            )
            from omega.oidc import OIDCVerificationError, validate_jwks_document

            raw = fetch_public_json(
                jwks_uri, timeout=self._timeout, max_bytes=self._max_bytes,
            )
            return validate_jwks_document(raw)
        except (FederationTransportError, OIDCVerificationError, OSError, TimeoutError, ValueError):
            raise OIDCJWKSError("OIDC_JWKS_FETCH_OR_VALIDATION_FAILED") from None

    def get(
        self,
        metadata: dict[str, object],
        *,
        kid: str | None = None,
        allowed_endpoint_hosts: Iterable[str] = (),
    ) -> dict[str, object]:
        issuer = metadata.get("issuer")
        jwks_uri = metadata.get("jwks_uri")
        if (
            not isinstance(issuer, str)
            or not isinstance(jwks_uri, str)
            or not isinstance(metadata.get("client_id"), str)
        ):
            raise OIDCJWKSError("OIDC_JWKS_PROVIDER_METADATA_INVALID")
        # Revalidate the endpoint shape and issuer binding at the cache boundary.
        validate_configured_issuer(issuer)
        host, canonical = _https_url(jwks_uri, "OIDC_JWKS_PROVIDER_METADATA_INVALID")
        if (
            canonical != jwks_uri
            or host not in _host_allowlist(issuer, allowed_endpoint_hosts)
            or (kid is not None and (
                not isinstance(kid, str) or not kid or len(kid) > 256
            ))
        ):
            raise OIDCJWKSError("OIDC_JWKS_PROVIDER_METADATA_INVALID")
        key = (issuer, jwks_uri)
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not 0 <= now < float("inf"):
            raise OIDCJWKSError("OIDC_JWKS_CACHE_CLOCK_INVALID")
        with self._lock:
            cached = self._entries.get(key)
            had_cached_entry = cached is not None
            fresh = cached is not None and now < cached[0]
            if fresh and kid is not None:
                known = any(item.get("kid") == kid for item in cached[1]["keys"])
                if not known:
                    fresh = False
            if not fresh:
                document = self._fetch(issuer, jwks_uri)
                self._entries[key] = (now + self._ttl, document)
                cached = self._entries[key]
            document = cached[1]
            if kid is not None and not any(
                item.get("kid") == kid for item in document["keys"]
            ) and not had_cached_entry:
                # A cold-cache miss may coincide with provider key rotation;
                # make one bounded refresh before rejecting the unknown kid.
                document = self._fetch(issuer, jwks_uri)
                self._entries[key] = (now + self._ttl, document)
            if kid is not None and not any(
                item.get("kid") == kid for item in document["keys"]
            ):
                raise OIDCJWKSError("OIDC_SIGNING_KEY_NOT_FOUND")
            # Return a detached copy so callers cannot mutate trusted cache data.
            import copy
            return copy.deepcopy(document)

    def invalidate(self, *, issuer: str, jwks_uri: str) -> None:
        """Remove one exact issuer/JWKS cache entry."""
        with self._lock:
            self._entries.pop((issuer, jwks_uri), None)

