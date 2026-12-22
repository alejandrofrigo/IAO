from __future__ import annotations

import hashlib
import json
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.independent_peer_recovery import (
    IndependentRecoveryProofStore, count_verified_recovery_proofs,
    create_recovery_challenge, create_recovery_response,
)


def test_cycle_gate_counts_only_signed_recovery_from_admitted_fetch_peer(tmp_path):
    db_path = tmp_path / "peer-ledger.sqlite3"
    requester = Ed25519PrivateKey.generate()
    responder = Ed25519PrivateKey.generate()
    requester_id, responder_id, source_id = "requester-peer", "replica-peer", "source-peer"
    ciphertext = b"persisted encrypted shard"
    manifest_id = hashlib.sha256(b"manifest").hexdigest()
    digest = hashlib.sha256(ciphertext).hexdigest()
    with sqlite3.connect(db_path) as db:
        db.execute("""CREATE TABLE admissions (
            peer_id TEXT PRIMARY KEY, public_key TEXT NOT NULL,
            capabilities_json TEXT NOT NULL, expires_at INTEGER NOT NULL,
            status TEXT NOT NULL
        )""")
        db.execute("INSERT INTO admissions VALUES (?, ?, ?, ?, ?)", (
            responder_id, responder.public_key().public_bytes_raw().hex(),
            json.dumps(["edge.shard.fetch"]), 5000, "ADMITTED_SCOPED",
        ))
    challenge = create_recovery_challenge(
        requester, requester_peer_id=requester_id, source_peer_id=source_id,
        manifest_id=manifest_id, shard_index=0, shard_sha256=digest,
        source_unreachable_observed=True, now=1000,
    )
    response = create_recovery_response(
        responder, challenge,
        requester_public_key=requester.public_key().public_bytes_raw(),
        responder_peer_id=responder_id, ciphertext=ciphertext, now=1010,
    )
    store = IndependentRecoveryProofStore(db_path)
    store.record(
        challenge, response, requester_key=requester,
        expected_responder_public_key=responder.public_key().public_bytes_raw(),
        expected_responder_peer_id=responder_id, now=1010,
    )
    assert count_verified_recovery_proofs(db_path, now=2000) == 1


def test_cycle_gate_rejects_unverified_or_unadmitted_recovery_rows(tmp_path):
    db_path = tmp_path / "peer-ledger.sqlite3"
    store = IndependentRecoveryProofStore(db_path)
    with sqlite3.connect(db_path) as db:
        db.execute("""INSERT INTO independent_recovery_proofs
            VALUES ('fake', 'source-peer', 'replica-peer', ?, 0, '{}', 1000)""",
            (hashlib.sha256(b"manifest").hexdigest(),))
    assert store.verified_count() == 1
    assert count_verified_recovery_proofs(db_path, now=2000) == 0


def test_recovery_protocol_registers_on_live_peer_host():
    from omega.independent_peer_recovery_transport import (
        RECOVERY_PROTOCOL_ID, register_recovery_protocol,
    )

    class Host:
        def __init__(self):
            self.handlers = {}

        def get_id(self):
            return "local-peer"

        def set_stream_handler(self, protocol, handler):
            self.handlers[protocol] = handler

    host = Host()
    register_recovery_protocol(host, Ed25519PrivateKey.generate(), object(), object(), consent=True)
    assert callable(host.handlers[RECOVERY_PROTOCOL_ID])
