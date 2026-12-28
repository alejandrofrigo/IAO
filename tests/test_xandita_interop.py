import time

import pytest

from omega.xandita_interop import (
    AdapterRegistry, VerifiedIdentity, XanditaIdentity, XanditaProfile,
    describe_accreditation_boundary,
)


class NativeAdapter:
    adapter_id = "native-test"
    supported_identity_schemes = frozenset({"xandita-native"})
    supported_transports = frozenset({"https-outbound"})
    supported_protocols = frozenset({"xandita-json-v1"})

    def connect(self, profile, match):
        return {"connected_via": match.transport, "protocol": match.protocol,
                "subject": profile.identity.subject}

    def verify_identity(self, identity, connection, match):
        assert connection["connected_via"] == match.transport
        assert connection["protocol"] == match.protocol
        return VerifiedIdentity(
            identity.scheme, identity.subject, identity.public_key,
            "test-verifier", "sha256:proof", "challenge-123",
            time.time(), "tls-exporter:sha256:channel",
        )


def _profile():
    return XanditaProfile(
        identity=XanditaIdentity("xandita-native", "xandita:world", "pubkey", "native-proof"),
        transports=("https-outbound",),
        protocols=("xandita-json-v1",),
    )


def test_iao_adapts_to_xandita_native_stack_without_libp2p():
    verified, connection, match = AdapterRegistry((NativeAdapter(),)).verify_and_connect(_profile())
    assert verified.subject == "xandita:world"
    assert verified.challenge_id == "challenge-123"
    assert verified.connection_binding == "tls-exporter:sha256:channel"
    assert connection["connected_via"] == match.transport == "https-outbound"
    assert connection["protocol"] == match.protocol == "xandita-json-v1"
    assert match.adapter_id == "native-test"


def test_adapter_success_advances_only_to_protocol_negotiated():
    verified, connection, match, assessment = AdapterRegistry(
        (NativeAdapter(),)
    ).verify_connect_and_assess(_profile())
    assert verified.subject == "xandita:world"
    assert connection["connected_via"] == "https-outbound"
    assert match.protocol == "xandita-json-v1"
    assert assessment["level"] == "PROTOCOL_NEGOTIATED"
    assert assessment["next_requirement"] == "bilateral_consent_verified"
    assert assessment["membership_established"] is False
    assert assessment["capabilities"] == []


def test_remote_profile_cannot_supply_or_install_adapter():
    profile = XanditaProfile(
        identity=XanditaIdentity("unknown", "xandita:world"),
        transports=("remote-custom-transport",),
        protocols=("remote-custom-protocol",),
    )
    assert AdapterRegistry((NativeAdapter(),)).candidates(profile) == ()


def test_adapter_cannot_substitute_another_identity_key():
    class KeySubstitutionAdapter(NativeAdapter):
        def verify_identity(self, identity, connection, match):
            verified = super().verify_identity(identity, connection, match)
            return VerifiedIdentity(
                verified.scheme, verified.subject, "attacker-key",
                verified.verifier, verified.proof_digest, verified.challenge_id,
                verified.verified_at, verified.connection_binding,
            )

    with pytest.raises(ConnectionError, match="native-test:ValueError"):
        AdapterRegistry((KeySubstitutionAdapter(),)).verify_and_connect(
            XanditaProfile(
                identity=XanditaIdentity("xandita-native", "xandita:world", "expected-key"),
                transports=("https-outbound",),
                protocols=("xandita-json-v1",),
            )
        )


def test_stale_native_identity_proof_is_rejected_and_connection_closed():
    class ClosableConnection(dict):
        closed = False

        def close(self):
            self.closed = True

    class StaleProofAdapter(NativeAdapter):
        last_connection = None

        def connect(self, profile, match):
            self.last_connection = ClosableConnection(super().connect(profile, match))
            return self.last_connection

        def verify_identity(self, identity, connection, match):
            verified = super().verify_identity(identity, connection, match)
            return VerifiedIdentity(
                verified.scheme, verified.subject, verified.public_key,
                verified.verifier, verified.proof_digest, verified.challenge_id,
                time.time() - 300, verified.connection_binding,
            )

    adapter = StaleProofAdapter()
    with pytest.raises(ConnectionError, match="native-test:ValueError"):
        AdapterRegistry((adapter,)).verify_and_connect(_profile())
    assert adapter.last_connection.closed is True


def test_connection_and_discovery_do_not_grant_membership_or_consent():
    boundary = describe_accreditation_boundary()
    assert boundary["direction"] == "IAOGPT_ADAPTS_TO_XANDITA"
    assert boundary["requires_libp2p"] is False
    assert boundary["requires_xandita_runtime_change"] is False
    assert boundary["connection_implies_consent"] is False
    assert boundary["consent_implies_membership"] is False
    assert boundary["identity_proof_requires_live_channel_binding"] is True
    assert boundary["basic_scope"] == ["federation.message"]
