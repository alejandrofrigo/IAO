"""Security regression tests for the provider-neutral OIDC ID-token verifier."""
import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from omega.oidc import OIDCVerificationError, validate_jwks_document, verify_id_token


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.fixture(scope="module")
def signing_material():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": "test-key-1",
        "n": b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }
    return private_key, {"keys": [jwk]}


def make_token(private_key, claims, *, algorithm="RS256", kid="test-key-1"):
    header = {"alg": algorithm, "typ": "JWT", "kid": kid}
    encoded_header = b64url(json.dumps(header, separators=(",", ":")).encode())
    encoded_claims = b64url(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = (encoded_header + "." + encoded_claims).encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return encoded_header + "." + encoded_claims + "." + b64url(signature)


def valid_claims(now):
    return {
        "iss": "https://identity.example.test",
        "sub": "subject-123",
        "aud": "iao-client",
        "iat": now - 10,
        "exp": now + 300,
        "nonce": "nonce-from-auth-request",
    }


def verify(token, jwks, **overrides):
    arguments = {
        "issuer": "https://identity.example.test",
        "audience": "iao-client",
        "nonce": "nonce-from-auth-request",
        "now": 2_000_000_000,
        "leeway_seconds": 0,
    }
    arguments.update(overrides)
    return verify_id_token(token, jwks, **arguments)


def test_valid_rs256_id_token_returns_verified_claims(signing_material):
    private_key, jwks = signing_material
    claims = valid_claims(2_000_000_000)
    token = make_token(private_key, claims)
    assert verify(token, jwks) == claims


@pytest.mark.parametrize(
    ("claim", "value", "expected"),
    [
        ("iss", "https://attacker.example", "OIDC_ISSUER_MISMATCH"),
        ("aud", "another-client", "OIDC_AUDIENCE_MISMATCH"),
        ("nonce", "different-nonce", "OIDC_NONCE_MISMATCH"),
        ("exp", 1_999_999_000, "OIDC_TOKEN_EXPIRED"),
        ("sub", "", "OIDC_SUBJECT_INVALID"),
    ],
)
def test_security_claim_mismatches_are_rejected(signing_material, claim, value, expected):
    private_key, jwks = signing_material
    claims = valid_claims(2_000_000_000)
    claims[claim] = value
    token = make_token(private_key, claims)
    with pytest.raises(OIDCVerificationError) as error:
        verify(token, jwks)
    assert error.value.code == expected


def test_multiple_audiences_require_matching_authorized_party(signing_material):
    private_key, jwks = signing_material
    claims = valid_claims(2_000_000_000)
    claims["aud"] = ["iao-client", "other-client"]
    token = make_token(private_key, claims)
    with pytest.raises(OIDCVerificationError, match="OIDC_AUTHORIZED_PARTY_MISMATCH"):
        verify(token, jwks)


def test_unknown_or_ambiguous_signing_key_is_rejected(signing_material):
    private_key, jwks = signing_material
    claims = valid_claims(2_000_000_000)
    token = make_token(private_key, claims, kid="untrusted-key")
    with pytest.raises(OIDCVerificationError, match="OIDC_SIGNING_KEY_NOT_FOUND"):
        verify(token, jwks)


def test_duplicate_jwks_kid_is_rejected(signing_material):
    private_key, jwks = signing_material
    duplicated = {"keys": [jwks["keys"][0], dict(jwks["keys"][0])]}
    token = make_token(private_key, valid_claims(2_000_000_000))
    with pytest.raises(OIDCVerificationError, match="OIDC_SIGNING_KEY_NOT_FOUND"):
        verify(token, duplicated)


def test_algorithm_confusion_and_bad_signature_are_rejected(signing_material):
    private_key, jwks = signing_material
    claims = valid_claims(2_000_000_000)
    token = make_token(private_key, claims, algorithm="none")
    with pytest.raises(OIDCVerificationError, match="OIDC_TOKEN_ALGORITHM_REJECTED"):
        verify(token, jwks)

    valid = make_token(private_key, claims)
    token_parts = valid.split(".")
    signature = token_parts[2]
    token_parts[2] = ("A" if signature[0] != "A" else "B") + signature[1:]
    altered = ".".join(token_parts)
    with pytest.raises(OIDCVerificationError, match="OIDC_TOKEN_SIGNATURE_INVALID"):
        verify(altered, jwks)


def test_jwks_key_must_be_signing_key_and_have_sufficient_strength(signing_material):
    private_key, jwks = signing_material
    token = make_token(private_key, valid_claims(2_000_000_000))
    wrong_use = {"keys": [{**jwks["keys"][0], "use": "enc"}]}
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_KEY_TYPE_REJECTED"):
        verify(token, wrong_use)
    weak_key = {"keys": [{**jwks["keys"][0], "n": b64url(bytes([1]) * 128)}]}
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_RSA_SIZE_REJECTED"):
        verify(token, weak_key)


def test_boolean_numeric_claims_and_malformed_tokens_are_rejected(signing_material):
    private_key, jwks = signing_material
    claims = valid_claims(2_000_000_000)
    claims["iat"] = True
    token = make_token(private_key, claims)
    with pytest.raises(OIDCVerificationError, match="OIDC_REQUIRED_TIME_CLAIM_INVALID"):
        verify(token, jwks)
    with pytest.raises(OIDCVerificationError, match="OIDC_TOKEN_INVALID"):
        verify("not-a-jwt", jwks)



def test_nonstandard_critical_headers_and_nonfinite_claims_are_rejected(signing_material):
    private_key, jwks = signing_material
    claims = valid_claims(2_000_000_000)
    claims["iat"] = float("nan")
    token = make_token(private_key, claims)
    with pytest.raises(OIDCVerificationError, match="OIDC_TOKEN_CLAIMS_INVALID"):
        verify(token, jwks)

    header = {"alg": "RS256", "typ": "JWT", "kid": "test-key-1", "crit": ["b64"]}
    encoded_header = b64url(json.dumps(header, separators=(",", ":")).encode())
    encoded_claims = b64url(json.dumps(valid_claims(2_000_000_000)).encode())
    signing_input = (encoded_header + "." + encoded_claims).encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    token = encoded_header + "." + encoded_claims + "." + b64url(signature)
    with pytest.raises(OIDCVerificationError, match="OIDC_TOKEN_ALGORITHM_REJECTED"):
        verify(token, jwks)


def test_jwks_private_rsa_material_is_rejected(signing_material):
    private_key, jwks = signing_material
    token = make_token(private_key, valid_claims(2_000_000_000))
    leaked_private = {"keys": [{**jwks["keys"][0], "d": b64url(bytes([1]) * 256)}]}
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_PRIVATE_MATERIAL_REJECTED"):
        verify(token, leaked_private)



def test_complete_jwks_validation_rejects_duplicate_kids_and_private_material(signing_material):
    _private, jwks = signing_material
    assert validate_jwks_document(jwks) == jwks
    duplicate = {"keys": [jwks["keys"][0], dict(jwks["keys"][0])]}
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_KEY_ID_INVALID"):
        validate_jwks_document(duplicate)
    private = {"keys": [{**jwks["keys"][0], "d": b64url(bytes([1]) * 256)}]}
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_PRIVATE_MATERIAL_REJECTED"):
        validate_jwks_document(private)


def test_complete_jwks_validation_rejects_unsupported_or_malformed_keys():
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_INVALID"):
        validate_jwks_document({"keys": []})
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_INVALID"):
        validate_jwks_document({"keys": [{"kid": "only"}]})
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_KEY_ID_INVALID"):
        validate_jwks_document({"keys": [{"kty": "RSA"}]})


def test_complete_jwks_validation_rejects_extra_top_level_material(signing_material):
    _private, jwks = signing_material
    with pytest.raises(OIDCVerificationError, match="OIDC_JWKS_INVALID"):
        validate_jwks_document({**jwks, "private": "not-allowed"})
