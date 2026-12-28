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

    def verify_identity(self, identity):
        return VerifiedIdentity(identity.scheme, identity.subject,
                                identity.public_key, "test-verifier", "sha256:proof")

    def connect(self, profile, match):
        return {"connected_via": match.transport, "protocol": match.protocol,
                "subject": profile.identity.subject}


def test_iao_adapts_to_xandita_native_stack_without_libp2p():
    profile = XanditaProfile(
        identity=XanditaIdentity("xandita-native", "xandita:world", "pubkey", "native-proof"),
        transports=("https-outbound",),
        protocols=("xandita-json-v1",),
    )
    verified, connection, match = AdapterRegistry((NativeAdapter(),)).verify_and_connect(profile)
    assert verified.subject == "xandita:world"
    assert connection["connected_via"] == match.transport == "https-outbound"
    assert connection["protocol"] == match.protocol == "xandita-json-v1"
    assert match.adapter_id == "native-test"


def test_remote_profile_cannot_supply_or_install_adapter():
    profile = XanditaProfile(
        identity=XanditaIdentity("unknown", "xandita:world"),
        transports=("remote-custom-transport",),
        protocols=("remote-custom-protocol",),
    )
    assert AdapterRegistry((NativeAdapter(),)).candidates(profile) == ()


def test_adapter_cannot_substitute_another_identity_key():
    class KeySubstitutionAdapter(NativeAdapter):
        def verify_identity(self, identity):
            return VerifiedIdentity(identity.scheme, identity.subject,
                                    "attacker-key", "test-verifier", "sha256:proof")

    profile = XanditaProfile(
        identity=XanditaIdentity("xandita-native", "xandita:world", "expected-key"),
        transports=("https-outbound",),
        protocols=("xandita-json-v1",),
    )
    with pytest.raises(ConnectionError, match="native-test:ValueError"):
        AdapterRegistry((KeySubstitutionAdapter(),)).verify_and_connect(profile)


def test_connection_and_discovery_do_not_grant_membership_or_consent():
    boundary = describe_accreditation_boundary()
    assert boundary["direction"] == "IAOGPT_ADAPTS_TO_XANDITA"
    assert boundary["requires_libp2p"] is False
    assert boundary["requires_xandita_runtime_change"] is False
    assert boundary["connection_implies_consent"] is False
    assert boundary["consent_implies_membership"] is False
    assert boundary["basic_scope"] == ["federation.message"]
