from __future__ import annotations

import stat

from omega.xandita_runtime import (
    create_signed_status,
    load_or_create_signing_key,
    verify_signed_status,
    write_signed_status,
)


def test_xandita_signing_identity_survives_runtime_restarts(tmp_path):
    key_path = tmp_path / "state" / "xandita-ed25519.key"
    first = load_or_create_signing_key(key_path)
    second = load_or_create_signing_key(key_path)

    first_public = first.public_key().public_bytes_raw()
    second_public = second.public_key().public_bytes_raw()
    assert first_public == second_public
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.parent.stat().st_mode) == 0o700


def test_xandita_status_is_signed_and_does_not_claim_membership():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    status = create_signed_status(
        signing_key,
        peer_id="12D3KooWExamplePersistentPeer",
        runtime_state="RUNNING",
        listen_addresses=[],
        updated_at=1_800_000_000,
    )
    assert verify_signed_status(status, now=1_800_000_000) is True
    assert status["membership_status"] == "NOT_ADMITTED"
    assert status["consent_status"] == "NOT_ESTABLISHED"
    assert status["granted_capabilities"] == []
    assert status["chatgpt_session_dependency"] is False

    tampered = dict(status)
    tampered["membership_status"] = "BASIC_MEMBER"
    assert verify_signed_status(tampered, now=1_800_000_000) is False


def test_xandita_status_is_persisted_atomically_without_private_key(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    signing_key = Ed25519PrivateKey.generate()
    status = create_signed_status(
        signing_key,
        peer_id="12D3KooWExamplePersistentPeer",
        runtime_state="RUNNING",
        listen_addresses=[],
        updated_at=1_800_000_000,
    )
    path = tmp_path / "private" / "runtime-status.json"
    write_signed_status(path, status)

    assert verify_signed_status(status, now=1_800_000_000) is True
    assert "private_key" not in path.read_text(encoding="utf-8")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_xandita_bilateral_consent_is_reciprocal_and_message_only(tmp_path):
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import (
        create_scoped_consent, persist_bilateral_consent_lease,
        verify_bilateral_consent,
    )

    left = Ed25519PrivateKey.generate()
    right = Ed25519PrivateKey.generate()
    left_public = left.public_key().public_bytes_raw()
    right_public = right.public_key().public_bytes_raw()
    left_id = hashlib.sha256(left_public).hexdigest()[:16]
    right_id = hashlib.sha256(right_public).hexdigest()[:16]
    issued, expires = 1_800_000_000, 1_800_003_600
    lease_id = "a" * 32
    first = create_scoped_consent(
        left, remote_node_id=right_id, remote_public_key=right_public.hex(),
        local_peer_id="peer-left", remote_peer_id="peer-right",
        lease_id=lease_id, issued_at=issued, expires_at=expires,
    )
    second = create_scoped_consent(
        right, remote_node_id=left_id, remote_public_key=left_public.hex(),
        local_peer_id="peer-right", remote_peer_id="peer-left",
        lease_id=lease_id, issued_at=issued, expires_at=expires,
    )

    lease = verify_bilateral_consent(
        [first, second], expected_peer_ids=("peer-left", "peer-right"),
        now=issued,
    )
    assert lease["capabilities"] == ["federation.message"]
    assert lease["consent_status"] == "BILATERAL_VERIFIED"
    assert lease["membership_status"] == "NOT_ADMITTED"

    path = tmp_path / "private" / "consent-lease.json"
    persisted = persist_bilateral_consent_lease(
        path, [first, second], expected_peer_ids=("peer-left", "peer-right"),
        now=issued,
    )
    assert persisted == lease
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_xandita_bilateral_consent_rejects_missing_or_modified_signature():
    import pytest
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import create_scoped_consent, verify_bilateral_consent

    left, right = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    lp, rp = left.public_key().public_bytes_raw(), right.public_key().public_bytes_raw()
    import hashlib
    li, ri = hashlib.sha256(lp).hexdigest()[:16], hashlib.sha256(rp).hexdigest()[:16]
    a = create_scoped_consent(
        left, remote_node_id=ri, remote_public_key=rp.hex(),
        local_peer_id="left", remote_peer_id="right",
        lease_id="b" * 32, issued_at=1000, expires_at=2000,
    )
    b = create_scoped_consent(
        right, remote_node_id=li, remote_public_key=lp.hex(),
        local_peer_id="right", remote_peer_id="left",
        lease_id="b" * 32, issued_at=1000, expires_at=2000,
    )
    altered = dict(b)
    altered["capabilities"] = ["federation.message", "device.admin"]
    with pytest.raises(ValueError, match="XANDITA_CONSENT_SIGNATURE_INVALID"):
        verify_bilateral_consent(
            [a, altered], expected_peer_ids=("left", "right"), now=1000,
        )
    with pytest.raises(ValueError, match="XANDITA_BILATERAL_CONSENT_REQUIRED"):
        verify_bilateral_consent([a], expected_peer_ids=("left", "right"), now=1000)


def test_xandita_bilateral_consent_rejects_expired_or_wrong_peer_binding():
    import pytest
    import hashlib
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import create_scoped_consent, verify_bilateral_consent

    left, right = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    lp, rp = left.public_key().public_bytes_raw(), right.public_key().public_bytes_raw()
    li, ri = hashlib.sha256(lp).hexdigest()[:16], hashlib.sha256(rp).hexdigest()[:16]
    a = create_scoped_consent(
        left, remote_node_id=ri, remote_public_key=rp.hex(),
        local_peer_id="left", remote_peer_id="right",
        lease_id="c" * 32, issued_at=1000, expires_at=2000,
    )
    b = create_scoped_consent(
        right, remote_node_id=li, remote_public_key=lp.hex(),
        local_peer_id="right", remote_peer_id="left",
        lease_id="c" * 32, issued_at=1000, expires_at=2000,
    )
    with pytest.raises(ValueError, match="XANDITA_CONSENT_SCOPE_OR_EXPIRY_INVALID"):
        verify_bilateral_consent(
            [a, b], expected_peer_ids=("left", "right"), now=2000,
        )
    with pytest.raises(ValueError, match="XANDITA_CONSENT_RECIPROCITY_INVALID"):
        verify_bilateral_consent(
            [a, b], expected_peer_ids=("left", "other"), now=1000,
        )

def test_xandita_transport_peer_id_is_bound_to_application_identity():
    import pytest
    libp2p = pytest.importorskip("libp2p")
    from libp2p.identity_utils import create_identity_from_seed
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import (
        create_transport_identity_binding,
        verify_transport_identity_binding,
    )

    transport_key = create_identity_from_seed(b"xandita-transport-seed-000000000")
    peer_id = str(libp2p.generate_peer_id_from(transport_key))
    transport_public = transport_key.public_key.serialize()
    app_key = Ed25519PrivateKey.generate()
    binding = create_transport_identity_binding(
        app_key, peer_id=peer_id, transport_public_key=transport_public,
        created_at=1_800_000_000,
    )

    assert verify_transport_identity_binding(binding, now=1_800_000_000) is True
    altered = dict(binding)
    altered["transport_public_key"] = (b"y" * len(transport_public)).hex()
    assert verify_transport_identity_binding(altered, now=1_800_000_000) is False


def test_xandita_signed_runtime_status_covers_transport_binding():
    import pytest
    libp2p = pytest.importorskip("libp2p")
    from libp2p.identity_utils import create_identity_from_seed
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import (
        create_signed_status, create_transport_identity_binding,
        verify_signed_status,
    )

    transport_key = create_identity_from_seed(b"xandita-status-seed-000000000000")
    peer_id = str(libp2p.generate_peer_id_from(transport_key))
    app_key = Ed25519PrivateKey.generate()
    binding = create_transport_identity_binding(
        app_key, peer_id=peer_id,
        transport_public_key=transport_key.public_key.serialize(),
        created_at=1_800_000_000,
    )
    status = create_signed_status(
        app_key, peer_id=peer_id, runtime_state="RUNNING",
        listen_addresses=[], updated_at=1_800_000_000,
        transport_identity_binding=binding,
    )
    assert verify_signed_status(status, now=1_800_000_000) is True
    tampered = dict(status)
    tampered_binding = dict(binding)
    tampered_binding["libp2p_peer_id"] = "12D3KooWNotTheSamePeerId"
    tampered["transport_identity_binding"] = tampered_binding
    assert verify_signed_status(tampered, now=1_800_000_000) is False



def test_xandita_nonce_challenge_authenticates_expected_peer_and_rejects_replay_tampering():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import (
        create_auth_challenge, create_auth_response, verify_auth_response,
    )

    initiator = Ed25519PrivateKey.generate()
    responder = Ed25519PrivateKey.generate()
    responder_public = responder.public_key().public_bytes_raw()
    responder_id = __import__("hashlib").sha256(responder_public).hexdigest()[:16]
    challenge = create_auth_challenge(
        initiator, local_peer_id="peer-initiator",
        remote_node_id=responder_id, remote_public_key=responder_public.hex(),
        remote_peer_id="peer-responder", issued_at=1_800_000_000,
        lifetime_seconds=60,
    )
    response = create_auth_response(
        responder, challenge, local_peer_id="peer-responder", now=1_800_000_030,
    )
    assert verify_auth_response(
        challenge, response, expected_responder_node_id=responder_id,
        expected_responder_peer_id="peer-responder", now=1_800_000_030,
    )
    assert not verify_auth_response(
        challenge, response, expected_responder_node_id=responder_id,
        expected_responder_peer_id="peer-impostor", now=1_800_000_030,
    )
    altered = dict(response)
    altered["nonce"] = "0" * 64
    assert not verify_auth_response(
        challenge, altered, expected_responder_node_id=responder_id,
        expected_responder_peer_id="peer-responder", now=1_800_000_030,
    )


def test_xandita_nonce_challenge_rejects_wrong_recipient_and_expiry():
    import pytest
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import create_auth_challenge, create_auth_response

    initiator = Ed25519PrivateKey.generate()
    responder = Ed25519PrivateKey.generate()
    wrong = Ed25519PrivateKey.generate()
    responder_public = responder.public_key().public_bytes_raw()
    responder_id = __import__("hashlib").sha256(responder_public).hexdigest()[:16]
    challenge = create_auth_challenge(
        initiator, local_peer_id="peer-a", remote_node_id=responder_id,
        remote_public_key=responder_public.hex(), remote_peer_id="peer-b",
        issued_at=1_800_000_000,
    )
    with pytest.raises(ValueError, match="XANDITA_AUTH_CHALLENGE_NOT_FOR_THIS_PEER"):
        create_auth_response(wrong, challenge, local_peer_id="peer-b", now=1_800_000_010)
    with pytest.raises(ValueError, match="XANDITA_AUTH_CHALLENGE_EXPIRED_OR_INVALID"):
        create_auth_response(responder, challenge, local_peer_id="peer-b", now=1_800_000_061)


def test_xandita_auth_response_is_durably_consumed_only_once(tmp_path):
    import hashlib
    import json
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.xandita_runtime import (
        consume_auth_response_once, create_auth_challenge, create_auth_response,
    )

    initiator, responder = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    responder_public = responder.public_key().public_bytes_raw()
    responder_id = hashlib.sha256(responder_public).hexdigest()[:16]
    challenge = create_auth_challenge(
        initiator, local_peer_id="peer-origin",
        remote_node_id=responder_id, remote_public_key=responder_public.hex(),
        remote_peer_id="peer-target", issued_at=1_800_000_000,
    )
    response = create_auth_response(
        responder, challenge, local_peer_id="peer-target", now=1_800_000_010,
    )
    store = tmp_path / "receipts"
    assert consume_auth_response_once(
        store, challenge, response, expected_responder_node_id=responder_id,
        expected_responder_peer_id="peer-target", now=1_800_000_010,
    )
    assert not consume_auth_response_once(
        store, challenge, response, expected_responder_node_id=responder_id,
        expected_responder_peer_id="peer-target", now=1_800_000_010,
    )
    receipt = json.loads((store / challenge["challenge_id"] / "receipt.json").read_text())
    assert receipt["challenge_id"] == challenge["challenge_id"]
    assert "private_key" not in receipt


def test_xandita_basic_admission_requires_both_explicit_local_flags():
    from omega.xandita_runtime import basic_admission_opt_in

    assert basic_admission_opt_in({}) is False
    assert basic_admission_opt_in({"IAO_LIBP2P_FEDERATION_CONSENT": "true"}) is False
    assert basic_admission_opt_in({"IAO_LIBP2P_AUTO_ADMIT_BASIC": "true"}) is False
    assert basic_admission_opt_in({
        "IAO_LIBP2P_FEDERATION_CONSENT": "true",
        "IAO_LIBP2P_AUTO_ADMIT_BASIC": "true",
    }) is True
    assert basic_admission_opt_in({
        "IAO_LIBP2P_FEDERATION_CONSENT": "true",
        "IAO_LIBP2P_AUTO_ADMIT_BASIC": "false",
    }) is False


def test_xandita_registers_existing_bilateral_protocol_with_message_only_scope(monkeypatch):
    import omega.sovereign_libp2p_transport as transport
    from omega.xandita_runtime import register_xandita_admission_protocol

    calls = {}

    def capture(host, key, ledger, capabilities, **kwargs):
        calls.update({
            "host": host, "key": key, "ledger": ledger,
            "capabilities": capabilities, **kwargs,
        })

    monkeypatch.setattr(transport, "register_sovereign_protocol", capture)
    host, key, ledger = object(), object(), object()
    register_xandita_admission_protocol(
        host, key, ledger, basic_consent_enabled=True,
    )

    assert calls["host"] is host
    assert calls["key"] is key
    assert calls["ledger"] is ledger
    assert calls["capabilities"] == []
    assert calls["consent"] is False
    assert calls["basic_auto_admit"] is True


def test_xandita_protocol_registration_is_fail_closed_without_local_opt_in(monkeypatch):
    import omega.sovereign_libp2p_transport as transport
    from omega.xandita_runtime import register_xandita_admission_protocol

    calls = {}
    monkeypatch.setattr(
        transport, "register_sovereign_protocol",
        lambda host, key, ledger, capabilities, **kwargs: calls.update(kwargs),
    )
    register_xandita_admission_protocol(
        object(), object(), object(), basic_consent_enabled=False,
    )
    assert calls == {"consent": False, "basic_auto_admit": False}
