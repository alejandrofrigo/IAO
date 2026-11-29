"""HTTP boundary for browser-bound OIDC identity verification.

This router verifies an external identity only. It deliberately does not mint
IAO sessions, associate an IdP subject with an operator root, or grant device
authority. Those actions remain behind the independent root/device proof.
"""
from __future__ import annotations

import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, RedirectResponse

router = APIRouter()
_COOKIE = "__Secure-iao_oidc_binding"
_COOKIE_VALUE = re.compile(r"^[A-Za-z0-9_-]{32,512}$")
_ALLOWED_CALLBACK_FIELDS = {"code", "state", "error", "error_description"}


def _configuration():
    issuer = os.environ.get("IAO_OIDC_ISSUER", "").strip()
    client_id = os.environ.get("IAO_OIDC_CLIENT_ID", "").strip()
    redirect_uri = os.environ.get("IAO_OIDC_REDIRECT_URI", "").strip()
    if not issuer or not client_id or not redirect_uri:
        raise ValueError("OIDC_PROVIDER_CONFIGURATION_MISSING")
    parsed = urlsplit(redirect_uri)
    if parsed.scheme != "https" or not parsed.hostname or parsed.query or parsed.fragment:
        raise ValueError("OIDC_REDIRECT_URI_CONFIGURATION_INVALID")
    allowed = tuple(
        item.strip().lower()
        for item in os.environ.get("IAO_OIDC_ALLOWED_ENDPOINT_HOSTS", "").split(",")
        if item.strip()
    )
    return issuer, client_id, redirect_uri, allowed


def _client():
    from omega.oidc_client import OIDCAuthorizationCodeClient
    from omega.oidc_provider import OIDCJWKSetCache
    from omega.oidc_transactions import OIDCAuthorizationTransactions

    issuer, client_id, redirect_uri, allowed = _configuration()
    state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    if not state_dir.is_absolute():
        raise ValueError("OIDC_STATE_DIRECTORY_MUST_BE_ABSOLUTE")
    transaction_store = OIDCAuthorizationTransactions(
        state_dir / "identity" / "oidc-transactions.sqlite3",
        ttl_seconds=300,
        max_active=1000,
    )
    return OIDCAuthorizationCodeClient(
        issuer=issuer,
        client_id=client_id,
        redirect_uri=redirect_uri,
        transactions=transaction_store,
        jwks_cache=OIDCJWKSetCache(),
        allowed_endpoint_hosts=allowed,
    )


def _failure(code: str, status: int):
    return JSONResponse(
        status_code=status,
        content={"error": code},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@router.get("/v1/oidc/start")
def oidc_start(request: Request):
    """Start a server-side PKCE transaction and set its browser-binding cookie."""
    binding = request.cookies.get(_COOKIE, "")
    issue_cookie = not bool(_COOKIE_VALUE.fullmatch(binding))
    if issue_cookie:
        binding = secrets.token_urlsafe(48)
    try:
        from omega.oidc_provider import discover_provider
        issuer, client_id, _redirect_uri, allowed = _configuration()
        metadata = discover_provider(
            issuer, client_id=client_id, allowed_endpoint_hosts=allowed,
        )
        result = _client().authorization_request(
            metadata, browser_binding=binding,
        )
    except Exception as exc:
        code = getattr(exc, "code", "OIDC_AUTHORIZATION_UNAVAILABLE")
        status = getattr(exc, "status", 503)
        if status < 400 or status > 599:
            status = 503
        return _failure(code, status)
    response = RedirectResponse(
        result["authorization_url"], status_code=302,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache",
                 "Referrer-Policy": "no-referrer"},
    )
    if issue_cookie:
        response.set_cookie(
            _COOKIE, binding, max_age=300, path="/v1/oidc",
            secure=True, httponly=True, samesite="lax",
        )
    return response


@router.get("/v1/oidc/callback")
def oidc_callback(request: Request):
    """Verify the provider identity; intentionally grant no IAO authority."""
    pairs = list(request.query_params.multi_items())
    names = [name for name, _value in pairs]
    if (
        len(names) != len(set(names))
        or any(name not in _ALLOWED_CALLBACK_FIELDS for name in names)
    ):
        return _failure("OIDC_CALLBACK_PARAMETERS_INVALID", 400)
    values = dict(pairs)
    if "error" in values:
        return _failure("OIDC_PROVIDER_AUTHORIZATION_DENIED", 401)
    if set(values) != {"code", "state"}:
        return _failure("OIDC_CALLBACK_PARAMETERS_INVALID", 400)
    binding = request.cookies.get(_COOKIE, "")
    if not _COOKIE_VALUE.fullmatch(binding):
        return _failure("OIDC_BROWSER_BINDING_REQUIRED", 403)
    try:
        from omega.oidc_provider import discover_provider
        issuer, client_id, _redirect_uri, allowed = _configuration()
        metadata = discover_provider(
            issuer, client_id=client_id, allowed_endpoint_hosts=allowed,
        )
        identity = _client().exchange(
            metadata, code=values["code"], state=values["state"],
            browser_binding=binding,
        )
    except Exception as exc:
        code = getattr(exc, "code", "OIDC_CALLBACK_FAILED")
        status = getattr(exc, "status", 503)
        if status < 400 or status > 599:
            status = 503
        return _failure(code, status)
    # The IdP subject is intentionally not exposed or promoted to an operator.
    # A separate root-signature + primary-device association is still required.
    response = JSONResponse(
        status_code=202,
        content={
            "status": "identity_verified",
            "authority": identity["authority"],
            "operator_association": "required",
            "device_proof": "required",
            "iao_session_issued": False,
        },
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )
    response.delete_cookie(
        _COOKIE, path="/v1/oidc", secure=True, httponly=True, samesite="lax",
    )
    return response
