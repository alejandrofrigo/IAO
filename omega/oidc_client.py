"""Provider-neutral OIDC Authorization Code + PKCE client.

The client accepts only deployment-configured issuer/client/redirect values and
validated discovery metadata. It never creates IAO sessions or grants authority.
"""
from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable
from urllib.parse import urlencode, urlsplit, urlunsplit

from omega.oidc import OIDCVerificationError, verify_id_token
from omega.oidc_provider import (
    OIDCJWKSetCache,
    OIDCProviderError,
    validate_configured_issuer,
    validate_provider_metadata,
)
from omega.oidc_transactions import (
    OIDCAuthorizationError,
    OIDCAuthorizationTransactions,
)


class OIDCExchangeError(ValueError):
    """Stable, non-sensitive authorization-code exchange failure."""

    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


def _validate_redirect_uri(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise OIDCExchangeError("OIDC_REDIRECT_URI_CONFIGURATION_INVALID", 500)
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise OIDCExchangeError("OIDC_REDIRECT_URI_CONFIGURATION_INVALID", 500) from None
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or port not in (None, 443) or parsed.query or parsed.fragment
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
    ):
        raise OIDCExchangeError("OIDC_REDIRECT_URI_CONFIGURATION_INVALID", 500)
    return value


def _token_header_kid(token: str) -> str:
    if not isinstance(token, str) or len(token) > 16_384:
        raise OIDCExchangeError("OIDC_ID_TOKEN_INVALID")
    parts = token.split(".")
    if len(parts) != 3 or not re.fullmatch(r"[A-Za-z0-9_-]+", parts[0]):
        raise OIDCExchangeError("OIDC_ID_TOKEN_INVALID")
    try:
        raw = base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
        header = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise OIDCExchangeError("OIDC_ID_TOKEN_INVALID") from None
    kid = header.get("kid") if isinstance(header, dict) else None
    if not isinstance(kid, str) or not kid or len(kid) > 256:
        raise OIDCExchangeError("OIDC_ID_TOKEN_INVALID")
    return kid


class OIDCAuthorizationCodeClient:
    """Exchange one browser-bound PKCE transaction and verify its ID token.

    `browser_binding` is a high-entropy, server-issued cookie value supplied by
    the HTTP adapter. Cookie creation, SameSite/HttpOnly/Secure attributes,
    callback routing, and IAO session issuance deliberately remain outside.
    """

    def __init__(
        self,
        *,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        transactions: OIDCAuthorizationTransactions,
        jwks_cache: OIDCJWKSetCache,
        allowed_endpoint_hosts: Iterable[str] = (),
        client_secret: str | None = None,
        timeout: float = 8.0,
        max_response_bytes: int = 65_536,
    ) -> None:
        validate_configured_issuer(issuer)
        if not isinstance(client_id, str) or not client_id or len(client_id) > 512:
            raise OIDCExchangeError("OIDC_CLIENT_ID_CONFIGURATION_INVALID", 500)
        if client_secret is not None and (
            not isinstance(client_secret, str) or not 1 <= len(client_secret) <= 4096
        ):
            raise OIDCExchangeError("OIDC_CLIENT_SECRET_CONFIGURATION_INVALID", 500)
        if (
            isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not 0 < timeout <= 15
            or isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or not 1 <= max_response_bytes <= 262_144
        ):
            raise OIDCExchangeError("OIDC_EXCHANGE_LIMIT_CONFIGURATION_INVALID", 500)
        self.issuer = issuer
        self.client_id = client_id
        self.redirect_uri = _validate_redirect_uri(redirect_uri)
        self.transactions = transactions
        self.jwks_cache = jwks_cache
        self.allowed_endpoint_hosts = tuple(allowed_endpoint_hosts)
        self.client_secret = client_secret
        self.timeout = float(timeout)
        self.max_response_bytes = max_response_bytes

    def authorization_request(
        self,
        metadata: dict[str, object],
        *,
        browser_binding: str,
    ) -> dict[str, str | int | float]:
        """Create the authorization URL and one-use state/nonce/PKCE transaction."""
        try:
            trusted = validate_provider_metadata(
                metadata,
                issuer=self.issuer,
                client_id=self.client_id,
                allowed_endpoint_hosts=self.allowed_endpoint_hosts,
            )
            transaction = self.transactions.create(browser_binding)
        except (OIDCProviderError, OIDCAuthorizationError) as exc:
            raise OIDCExchangeError(getattr(exc, "code", "OIDC_AUTHORIZATION_SETUP_FAILED"),
                                    getattr(exc, "status", 400)) from None
        query = urlencode({
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": "openid",
            "state": transaction["state"],
            "nonce": transaction["nonce"],
            "code_challenge": transaction["code_challenge"],
            "code_challenge_method": "S256",
        })
        endpoint = str(trusted["authorization_endpoint"])
        parts = urlsplit(endpoint)
        authorization_url = urlunsplit((
            parts.scheme, parts.netloc, parts.path, query, "",
        ))
        return {
            "authorization_url": authorization_url,
            "state": transaction["state"],
            "expires_at": transaction["expires_at"],
        }

    def exchange(
        self,
        metadata: dict[str, object],
        *,
        code: str,
        state: str,
        browser_binding: str,
        now: float | None = None,
    ) -> dict[str, object]:
        """Consume state once, exchange the code, and return verified ID claims.

        The authorization code and tokens are never persisted or returned.
        The transaction is consumed before network I/O, so a timeout cannot
        make a callback replayable; the user must restart authorization.
        """
        if (
            not isinstance(code, str) or not 1 <= len(code) <= 4096
            or any(ord(char) < 33 or ord(char) == 127 for char in code)
        ):
            raise OIDCExchangeError("OIDC_AUTHORIZATION_CODE_INVALID")
        try:
            trusted = validate_provider_metadata(
                metadata,
                issuer=self.issuer,
                client_id=self.client_id,
                allowed_endpoint_hosts=self.allowed_endpoint_hosts,
            )
            transaction = self.transactions.consume(state, browser_binding)
        except (OIDCProviderError, OIDCAuthorizationError) as exc:
            raise OIDCExchangeError(getattr(exc, "code", "OIDC_TRANSACTION_INVALID"),
                                    getattr(exc, "status", 400)) from None

        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.client_id,
            "code_verifier": transaction["code_verifier"],
        }
        if self.client_secret is not None:
            # OIDC client_secret_post; deployments should prefer a public PKCE
            # client where possible and load this secret from a secret manager.
            form["client_secret"] = self.client_secret
        try:
            from omega.federation_transport import (
                FederationTransportError,
                post_public_form,
            )
            status, payload = post_public_form(
                str(trusted["token_endpoint"]),
                form,
                timeout=self.timeout,
                max_bytes=self.max_response_bytes,
            )
        except (FederationTransportError, OSError, TimeoutError):
            raise OIDCExchangeError("OIDC_TOKEN_ENDPOINT_UNAVAILABLE", 503) from None
        if status != 200 or not isinstance(payload, dict) or len(payload) > 64:
            raise OIDCExchangeError("OIDC_TOKEN_RESPONSE_REJECTED", 401)
        id_token = payload.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise OIDCExchangeError("OIDC_ID_TOKEN_MISSING", 401)
        try:
            kid = _token_header_kid(id_token)
            jwks = self.jwks_cache.get(
                trusted, kid=kid,
                allowed_endpoint_hosts=self.allowed_endpoint_hosts,
            )
            claims = verify_id_token(
                id_token,
                jwks,
                issuer=self.issuer,
                audience=self.client_id,
                nonce=transaction["nonce"],
                now=now,
            )
        except (OIDCExchangeError, OIDCVerificationError, OIDCProviderError):
            raise OIDCExchangeError("OIDC_ID_TOKEN_VERIFICATION_FAILED", 401) from None
        # Do not return/store access_token, refresh_token, or provider response.
        return {
            "issuer": self.issuer,
            "subject": claims["sub"],
            "claims": claims,
            "authenticated": True,
            "authority": "OIDC_IDENTITY_ONLY",
        }
