#!/usr/bin/env python3
"""Verify two-operator evidence for durable replica recovery after source loss.

The verifier is deliberately offline: it performs no network calls and never
promotes a candidate peer. Both operators sign the same challenge/content
binding. The source operator also signs the expected and recovered plaintext
digests so those claims cannot be changed in the enclosing JSON document.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"IAOGPT_INDEPENDENT_REPLICATION_ATTESTATION_V2\0"
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_EVENTS = {
    "source": "source_unavailable_and_plaintext_recovered",
    "replica": "replica_restarted_and_served",
}


def _fail(code: str) -> None:
    raise ValueError(code)


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode()


def _verify_attestation(
    att: Any, *, role: str, binding: dict[str, Any],
) -> str:
    if not isinstance(att, dict):
        _fail(f"{role.upper()}_ATTESTATION_MISSING")
    required = {
        "schema", "version", "operator_id", "peer_id", "event",
        "challenge_id", "challenge_nonce", "manifest_id", "shard_sha256",
        "expected_plaintext_sha256", "observed_at", "public_key", "signature",
    }
    if role == "source":
        required.add("recovered_plaintext_sha256")
    if set(att) != required:
        _fail(f"{role.upper()}_ATTESTATION_FIELDS_INVALID")
    if (
        att["schema"] != "iaogpt-independent-operator-attestation"
        or att["version"] != 2
    ):
        _fail(f"{role.upper()}_ATTESTATION_SCHEMA_INVALID")
    if att["event"] != REQUIRED_EVENTS[role]:
        _fail(f"{role.upper()}_ATTESTATION_EVENT_INVALID")
    for key in (
        "challenge_id", "challenge_nonce", "manifest_id", "shard_sha256",
        "expected_plaintext_sha256",
    ):
        if att[key] != binding[key]:
            _fail(f"{role.upper()}_ATTESTATION_BINDING_MISMATCH:{key}")
    if role == "source":
        recovered = att["recovered_plaintext_sha256"]
        if not isinstance(recovered, str) or not HEX_64.fullmatch(recovered):
            _fail("SOURCE_RECOVERED_CONTENT_HASH_INVALID")
        if recovered != binding["expected_plaintext_sha256"]:
            _fail("SOURCE_RECOVERED_CONTENT_HASH_MISMATCH")
    if not isinstance(att["operator_id"], str) or not att["operator_id"].strip():
        _fail(f"{role.upper()}_OPERATOR_ID_INVALID")
    if att["peer_id"] != binding[f"{role}_peer_id"]:
        _fail(f"{role.upper()}_PEER_ID_MISMATCH")
    if (
        not isinstance(att["observed_at"], int)
        or isinstance(att["observed_at"], bool)
        or att["observed_at"] <= 0
    ):
        _fail(f"{role.upper()}_OBSERVED_AT_INVALID")
    for key in (
        "challenge_nonce", "manifest_id", "shard_sha256",
        "expected_plaintext_sha256",
    ):
        if not isinstance(att[key], str) or not HEX_64.fullmatch(att[key]):
            _fail(f"{key.upper()}_INVALID")
    try:
        public = bytes.fromhex(att["public_key"])
        signature = bytes.fromhex(att["signature"])
        if len(public) != 32 or len(signature) != 64:
            _fail(f"{role.upper()}_SIGNATURE_ENCODING_INVALID")
        unsigned = {k: v for k, v in att.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(public).verify(
            signature, DOMAIN + _canonical(unsigned),
        )
    except (TypeError, ValueError, InvalidSignature):
        _fail(f"{role.upper()}_SIGNATURE_INVALID")
    return att["operator_id"]


def verify_document(document: Any) -> dict[str, Any]:
    if (
        not isinstance(document, dict)
        or document.get("schema") != "iaogpt-independent-source-loss-proof"
        or document.get("version") != 2
    ):
        _fail("PROOF_SCHEMA_INVALID")
    binding = {
        "challenge_id": document.get("challenge_id"),
        "challenge_nonce": document.get("challenge_nonce"),
        "manifest_id": document.get("manifest_id"),
        "shard_sha256": document.get("shard_sha256"),
        "expected_plaintext_sha256": document.get("expected_plaintext_sha256"),
        "source_peer_id": document.get("source_peer_id"),
        "replica_peer_id": document.get("replica_peer_id"),
    }
    if any(not isinstance(v, str) or not v for v in binding.values()):
        _fail("PROOF_BINDING_MISSING")
    for key in (
        "challenge_nonce", "manifest_id", "shard_sha256",
        "expected_plaintext_sha256",
    ):
        if not HEX_64.fullmatch(binding[key]):
            _fail(f"PROOF_BINDING_INVALID:{key}")
    if binding["source_peer_id"] == binding["replica_peer_id"]:
        _fail("INDEPENDENT_PEERS_REQUIRED")
    source_attestation = document.get("source_attestation")
    replica_attestation = document.get("replica_attestation")
    source_operator = _verify_attestation(
        source_attestation, role="source", binding=binding,
    )
    replica_operator = _verify_attestation(
        replica_attestation, role="replica", binding=binding,
    )
    if source_operator == replica_operator:
        _fail("INDEPENDENT_OPERATORS_REQUIRED")
    recovery = document.get("source_loss_recovery")
    if not isinstance(recovery, dict):
        _fail("SOURCE_LOSS_RECOVERY_MISSING")
    if recovery.get("source_was_unavailable") is not True:
        _fail("SOURCE_UNAVAILABILITY_NOT_ATTESTED")
    if recovery.get("replica_restarted") is not True:
        _fail("REPLICA_RESTART_NOT_ATTESTED")
    if recovery.get("manifest_and_ciphertext_fetched_from_replica") is not True:
        _fail("POST_RESTART_REMOTE_FETCH_NOT_ATTESTED")
    recovered_hash = recovery.get("recovered_plaintext_sha256")
    if recovered_hash != source_attestation.get("recovered_plaintext_sha256"):
        _fail("RECOVERED_CONTENT_HASH_NOT_SIGNED")
    if recovered_hash != binding["expected_plaintext_sha256"]:
        _fail("RECOVERED_CONTENT_HASH_MISMATCH")
    return {
        "result": "INDEPENDENT_SOURCE_LOSS_PROOF_VALID",
        "source_peer_id": binding["source_peer_id"],
        "replica_peer_id": binding["replica_peer_id"],
        "source_operator": source_operator,
        "replica_operator": replica_operator,
        "manifest_id": binding["manifest_id"],
        "shard_sha256": binding["shard_sha256"],
        "recovered_plaintext_sha256": recovered_hash,
        "worldwide_autonomy_proven": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path, help="offline JSON proof document")
    args = parser.parse_args()
    try:
        result = verify_document(json.loads(args.proof.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        code = str(exc) or "PROOF_INVALID"
        print(json.dumps({"result": "BLOCKED", "reason": code}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
