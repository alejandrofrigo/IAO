"""Browser-bound OIDC authentication with independent root/device proof.

Provider authentication alone grants no IAO authority. A read-only IAO
operator session is issued only after the active root and primary device
approve the exact provider identity using a one-time dual-signature challenge.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlencode, urlsplit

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



def _return_uri():
    value = os.environ.get("IAO_OIDC_RETURN_URI", "").strip()
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username or parsed.password or parsed.query or parsed.fragment
    ):
        raise ValueError("OIDC_RETURN_URI_CONFIGURATION_INVALID")
    return value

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
    # Provider identity alone grants no authority. Require the already enrolled
    # root and primary device to approve this exact issuer/subject association.
    try:
        from apps.api.main import _get_service
        service = _get_service()
        authority = service.operator_identity_authority
        device_authority = service.device_authority
        if authority is None or device_authority is None:
            return _failure("OPERATOR_IDENTITY_UNAVAILABLE", 503)
        primary_device = authority.primary_device_public_key()
        device_authority.verify_active_public_key(primary_device)
        challenge = authority.create_oidc_association_challenge(
            identity["issuer"], identity["subject"],
        )
    except Exception as exc:
        code = getattr(exc, "code", "OPERATOR_IDENTITY_UNAVAILABLE")
        status = getattr(exc, "status", 503)
        if status < 400 or status > 599:
            status = 503
        return _failure(code, status)
    try:
        return_uri = _return_uri()
    except ValueError:
        return _failure("OIDC_RETURN_URI_CONFIGURATION_INVALID", 503)
    fragment = urlencode({
        "iao_oidc_challenge": challenge["challenge"],
        "iao_oidc_payload": challenge["signing_payload"],
    })
    response = RedirectResponse(
        return_uri + "#" + fragment,
        status_code=303,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache",
                 "Referrer-Policy": "no-referrer"},
    )
    response.delete_cookie(
        _COOKIE, path="/v1/oidc", secure=True, httponly=True, samesite="lax",
    )
    return response



@router.post("/v1/oidc/complete")
async def oidc_complete(request: Request):
    """Issue a read-only operator session only after OIDC + root + device proofs."""
    try:
        raw = await request.body()
        if len(raw) > 16384:
            return _failure("PAYLOAD_TOO_LARGE", 413)
        data = json.loads(raw or b"{}")
        if not isinstance(data, dict) or set(data) != {
            "challenge", "root_signature", "device_signature",
        }:
            return _failure("INVALID_OIDC_OPERATOR_PROOF", 400)
        challenge = data["challenge"]
        root_encoded = data["root_signature"]
        device_encoded = data["device_signature"]
        if (
            not isinstance(challenge, str)
            or not isinstance(root_encoded, str)
            or not isinstance(device_encoded, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{80,120}", root_encoded)
            or not re.fullmatch(r"[A-Za-z0-9_-]{80,120}", device_encoded)
        ):
            return _failure("INVALID_OIDC_OPERATOR_PROOF", 400)
        root_signature = base64.b64decode(
            root_encoded + "=" * (-len(root_encoded) % 4),
            altchars=b"-_", validate=True,
        )
        device_signature = base64.b64decode(
            device_encoded + "=" * (-len(device_encoded) % 4),
            altchars=b"-_", validate=True,
        )
    except (ValueError, TypeError, binascii.Error):
        return _failure("INVALID_OIDC_OPERATOR_PROOF", 400)
    try:
        from apps.api.main import _get_service
        service = _get_service()
        authority = service.operator_identity_authority
        device_authority = service.device_authority
        if authority is None or device_authority is None:
            return _failure("OPERATOR_IDENTITY_UNAVAILABLE", 503)
        result = authority.complete_oidc_association(
            challenge, root_signature, device_signature, service.token_key,
            ttl_seconds=900,
            device_owner_binding=lambda subject, public_key: (
                device_authority.bind_active_key_to_operator(
                    public_key, owner_subject=subject,
                )
            ),
        )
        service.store.audit(
            "operator_oidc", "OPERATOR_OIDC_SESSION_ISSUED",
            "operator_identity", decision="ALLOW",
            authority="READ_ONLY", key_version=result["key_version"],
            expires_in=result["expires_in"],
        )
    except Exception as exc:
        code = getattr(exc, "code", "OIDC_OPERATOR_AUTHENTICATION_FAILED")
        status = getattr(exc, "status", 503)
        if status < 400 or status > 599:
            status = 503
        return _failure(code, status)
    return JSONResponse(
        status_code=200,
        content=result,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )
