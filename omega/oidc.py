"""Strict OIDC ID-token verification primitives for IAO.

This module verifies RS256 ID tokens against an already trusted JWKS document.
JWKS retrieval, authorization-code exchange and operator-root association are
separate integration steps; this verifier never grants IAO capabilities.
"""
from __future__ import annotations

import base64
import hmac
import json
import math
import re
import time
from typing import Any, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

MAX_TOKEN_BYTES = 16_384
MAX_JWKS_KEYS = 64
MAX_JWK_INTEGER_BYTES = 1_024
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class OIDCVerificationError(ValueError):
    """Stable, non-sensitive OIDC validation failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _json_object(raw: bytes, code: str) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise OIDCVerificationError(code)
            result[key] = value
        return result

    def reject_constant(_value: str) -> NoReturn:
        raise OIDCVerificationError(code)

    def bounded_integer(value: str) -> int:
        if len(value.lstrip("-")) > 20:
            raise OIDCVerificationError(code)
        return int(value)

    def finite_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise OIDCVerificationError(code)
        return number

    try:
        value = json.loads(
            raw, object_pairs_hook=no_duplicates, parse_constant=reject_constant,
            parse_int=bounded_integer, parse_float=finite_float,
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise OIDCVerificationError(code) from None
    if not isinstance(value, dict):
        raise OIDCVerificationError(code)
    return value


def _b64url_decode(value: Any, code: str, *, max_bytes: int = MAX_JWK_INTEGER_BYTES) -> bytes:
    if not isinstance(value, str) or not value or not _B64URL_RE.fullmatch(value):
        raise OIDCVerificationError(code)
    if len(value) > ((max_bytes + 2) // 3) * 4:
        raise OIDCVerificationError(code)
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True,
        )
    except (ValueError, TypeError):
        raise OIDCVerificationError(code) from None
    if not decoded or len(decoded) > max_bytes:
        raise OIDCVerificationError(code)
    return decoded


def _load_rsa_key(jwk: dict[str, Any]) -> rsa.RSAPublicKey:
    if any(name in jwk for name in ("d", "p", "q", "dp", "dq", "qi", "oth")):
        raise OIDCVerificationError("OIDC_JWKS_PRIVATE_MATERIAL_REJECTED")
    if jwk.get("kty") != "RSA" or jwk.get("use", "sig") != "sig":
        raise OIDCVerificationError("OIDC_JWKS_KEY_TYPE_REJECTED")
    if "key_ops" in jwk and (
        not isinstance(jwk["key_ops"], list) or "verify" not in jwk["key_ops"]
    ):
        raise OIDCVerificationError("OIDC_JWKS_KEY_OPERATION_REJECTED")
    if jwk.get("alg", "RS256") != "RS256":
        raise OIDCVerificationError("OIDC_JWKS_KEY_ALGORITHM_REJECTED")
    modulus = int.from_bytes(_b64url_decode(jwk.get("n"), "OIDC_JWKS_MODULUS_INVALID"), "big")
    exponent = int.from_bytes(_b64url_decode(jwk.get("e"), "OIDC_JWKS_EXPONENT_INVALID"), "big")
    if modulus.bit_length() < 2048 or modulus.bit_length() > 8192:
        raise OIDCVerificationError("OIDC_JWKS_RSA_SIZE_REJECTED")
    if exponent < 3 or exponent % 2 == 0:
        raise OIDCVerificationError("OIDC_JWKS_RSA_EXPONENT_REJECTED")
    try:
        return rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError:
        raise OIDCVerificationError("OIDC_JWKS_RSA_KEY_INVALID") from None


def verify_id_token(
    token: str,
    jwks: dict[str, Any],
    *,
    issuer: str,
    audience: str,
    nonce: str,
    now: float | None = None,
    leeway_seconds: int = 60,
) -> dict[str, Any]:
    """Verify a provider-signed RS256 ID token and its OIDC security claims.

    jwks must come from a separately trusted, HTTPS-discovered issuer
    configuration. No network retrieval or trust-on-first-use occurs here.
    """
    if (
        not isinstance(token, str) or not token
        or len(token.encode("utf-8")) > MAX_TOKEN_BYTES
    ):
        raise OIDCVerificationError("OIDC_TOKEN_INVALID")
    if (
        not isinstance(issuer, str) or not issuer.startswith("https://")
        or not isinstance(audience, str) or not audience
        or not isinstance(nonce, str) or not nonce
        or isinstance(leeway_seconds, bool) or not isinstance(leeway_seconds, int)
        or not 0 <= leeway_seconds <= 300
    ):
        raise OIDCVerificationError("OIDC_VERIFIER_CONFIGURATION_INVALID")
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise OIDCVerificationError("OIDC_JWKS_INVALID")
    keys = jwks["keys"]
    if not 1 <= len(keys) <= MAX_JWKS_KEYS:
        raise OIDCVerificationError("OIDC_JWKS_INVALID")

    parts = token.split(".")
    if len(parts) != 3:
        raise OIDCVerificationError("OIDC_TOKEN_INVALID")
    header = _json_object(
        _b64url_decode(parts[0], "OIDC_TOKEN_HEADER_INVALID", max_bytes=4096),
        "OIDC_TOKEN_HEADER_INVALID",
    )
    claims = _json_object(
        _b64url_decode(parts[1], "OIDC_TOKEN_CLAIMS_INVALID", max_bytes=12_288),
        "OIDC_TOKEN_CLAIMS_INVALID",
    )
    if (
        header.get("alg") != "RS256"
        or ("typ" in header and header["typ"] != "JWT")
        or "crit" in header
        or header.get("b64") is False
    ):
        raise OIDCVerificationError("OIDC_TOKEN_ALGORITHM_REJECTED")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid or len(kid) > 256:
        raise OIDCVerificationError("OIDC_TOKEN_KEY_ID_INVALID")

    matches = [
        item for item in keys
        if isinstance(item, dict) and item.get("kid") == kid
    ]
    if len(matches) != 1:
        raise OIDCVerificationError("OIDC_SIGNING_KEY_NOT_FOUND")
    public_key = _load_rsa_key(matches[0])
    signature = _b64url_decode(parts[2], "OIDC_TOKEN_SIGNATURE_INVALID", max_bytes=1024)
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError, TypeError):
        raise OIDCVerificationError("OIDC_TOKEN_SIGNATURE_INVALID") from None

    clock = time.time() if now is None else now
    if (
        isinstance(clock, bool) or not isinstance(clock, (int, float))
        or not math.isfinite(clock)
    ):
        raise OIDCVerificationError("OIDC_VERIFIER_CLOCK_INVALID")
    if claims.get("iss") != issuer:
        raise OIDCVerificationError("OIDC_ISSUER_MISMATCH")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise OIDCVerificationError("OIDC_SUBJECT_INVALID")
    token_audience = claims.get("aud")
    if isinstance(token_audience, str):
        audiences = [token_audience]
    elif (
        isinstance(token_audience, list) and token_audience
        and all(isinstance(item, str) and item for item in token_audience)
        and len(token_audience) <= 16
        and len(set(token_audience)) == len(token_audience)
    ):
        audiences = token_audience
    else:
        raise OIDCVerificationError("OIDC_AUDIENCE_INVALID")
    if audience not in audiences:
        raise OIDCVerificationError("OIDC_AUDIENCE_MISMATCH")
    authorized_party = claims.get("azp")
    if len(audiences) > 1 and authorized_party != audience:
        raise OIDCVerificationError("OIDC_AUTHORIZED_PARTY_MISMATCH")
    if authorized_party is not None and authorized_party != audience:
        raise OIDCVerificationError("OIDC_AUTHORIZED_PARTY_MISMATCH")

    for claim_name in ("exp", "iat"):
        value = claims.get(claim_name)
        if (
            isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise OIDCVerificationError("OIDC_REQUIRED_TIME_CLAIM_INVALID")
    exp, issued_at = claims["exp"], claims["iat"]
    if exp <= clock - leeway_seconds:
        raise OIDCVerificationError("OIDC_TOKEN_EXPIRED")
    if issued_at > clock + leeway_seconds or exp <= issued_at:
        raise OIDCVerificationError("OIDC_TOKEN_TIME_INVALID")
    if "nbf" in claims:
        not_before = claims["nbf"]
        if (
            isinstance(not_before, bool) or not isinstance(not_before, (int, float))
            or not math.isfinite(not_before)
        ):
            raise OIDCVerificationError("OIDC_NOT_BEFORE_INVALID")
        if not_before > clock + leeway_seconds:
            raise OIDCVerificationError("OIDC_TOKEN_NOT_YET_VALID")
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, nonce):
        raise OIDCVerificationError("OIDC_NONCE_MISMATCH")
    return claims


def validate_jwks_document(jwks: object) -> dict[str, Any]:
    """Validate a complete provider JWKS before it enters a trusted cache."""
    if (
        not isinstance(jwks, dict)
        or set(jwks) - {"keys"}
        or not isinstance(jwks.get("keys"), list)
        or not 1 <= len(jwks["keys"]) <= MAX_JWKS_KEYS
    ):
        raise OIDCVerificationError("OIDC_JWKS_INVALID")
    seen: set[str] = set()
    validated: list[dict[str, Any]] = []
    for item in jwks["keys"]:
        if not isinstance(item, dict):
            raise OIDCVerificationError("OIDC_JWKS_INVALID")
        kid = item.get("kid")
        if not isinstance(kid, str) or not kid or len(kid) > 256 or kid in seen:
            raise OIDCVerificationError("OIDC_JWKS_KEY_ID_INVALID")
        seen.add(kid)
        # A JWK without its key type is structurally malformed; preserve a
        # stable document-level error rather than exposing a key parser detail.
        if "kty" not in item:
            raise OIDCVerificationError("OIDC_JWKS_INVALID")
        # Validate every published key, not only the key selected by a token.
        _load_rsa_key(item)
        validated.append(dict(item))
    return {"keys": validated}
