from __future__ import annotations

import trio

from omega.universal_peer_interop import PeerTransportRegistry, communicate_with_peer


class FakeAdapter:
    transport_id = "fake-native"

    def __init__(self, *, succeeds=True, peer_id="peer-a"):
        self.succeeds = succeeds
        self.peer_id = peer_id
        self.closed = 0

    def supports(self, endpoint):
        return endpoint.get("transport") == self.transport_id

    async def connect(self, endpoint):
        if not self.succeeds:
            raise OSError("dial failed")
        return {"endpoint": endpoint}

    async def authenticate(self, channel, *, expected_peer_id, local_membership_consent=False):
        return {
            "authenticated": self.succeeds,
            "key_binding_verified": self.succeeds,
            "peer_id": self.peer_id,
            "federation_consent_verified": False,
        }

    async def exchange(self, channel, message):
        return {"type": "hello.accepted", "echo": message["type"]}

    async def close(self, channel):
        self.closed += 1


def test_native_adapter_registry_performs_real_authenticated_exchange():
    async def scenario():
        registry = PeerTransportRegistry()
        adapter = FakeAdapter()
        registry.register(adapter)
        result = await communicate_with_peer(
            {
                "peer_id": "peer-a",
                "endpoints": [{"transport": "fake-native", "address": "native://peer-a"}],
            },
            registry=registry,
            message={"type": "interop.hello"},
            local_consent=True,
        )
        assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED"
        assert result["authenticated"] is True
        assert result["member"] is False
        assert result["application_message_sent"] is False
        assert result["accreditation"]["level"] == "TRANSPORT_AUTHENTICATED"
        assert result["accreditation"]["granted_capabilities"] == []
        assert adapter.closed == 1
    trio.run(scenario)


def test_failed_transport_does_not_prevent_fallback_to_another_adapter():
    class Fallback(FakeAdapter):
        transport_id = "fallback-native"

    async def scenario():
        registry = PeerTransportRegistry()
        first = FakeAdapter(succeeds=False)
        second = Fallback()
        registry.register(first, priority=1)
        registry.register(second, priority=2)
        result = await communicate_with_peer(
            {
                "peer_id": "peer-a",
                "endpoints": [
                    {"transport": "fake-native", "address": "native://first"},
                    {"transport": "fallback-native", "address": "native://second"},
                ],
            },
            registry=registry,
            message={"type": "interop.hello"},
            local_consent=True,
        )
        assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED"
        assert result["transport"] == "fallback-native"
        assert result["attempted"] == 2
    trio.run(scenario)


def test_untrusted_or_mismatched_identity_is_never_reported_as_connected():
    async def scenario():
        registry = PeerTransportRegistry()
        registry.register(FakeAdapter(peer_id="attacker"))
        result = await communicate_with_peer(
            {
                "peer_id": "peer-a",
                "endpoints": [{"transport": "fake-native", "address": "native://peer-a"}],
            },
            registry=registry,
            message={"type": "interop.hello"},
            local_consent=True,
        )
        assert result["status"] == "NO_AUTHENTICATED_TRANSPORT_EXCHANGE"
        assert result["authenticated"] is False
        assert result["member"] is False
    trio.run(scenario)


def test_transport_negotiation_is_allowed_without_membership_consent():
    async def scenario():
        registry = PeerTransportRegistry()
        adapter = FakeAdapter()
        registry.register(adapter)
        result = await communicate_with_peer(
            {
                "peer_id": "peer-a",
                "endpoints": [{"transport": "fake-native", "address": "native://peer-a"}],
            },
            registry=registry,
            message={"type": "interop.hello"},
            local_consent=False,
        )
        assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED"
        assert result["authenticated"] is True
        assert result["member"] is False
        assert result["local_membership_consent"] is False
        assert result["negotiation_allowed_without_membership_consent"] is True
        assert adapter.closed == 1
    trio.run(scenario)


def test_application_operation_still_requires_membership_consent():
    async def scenario():
        registry = PeerTransportRegistry()
        adapter = FakeAdapter()
        registry.register(adapter)
        result = await communicate_with_peer(
            {
                "peer_id": "peer-a",
                "endpoints": [{"transport": "fake-native", "address": "native://peer-a"}],
            },
            registry=registry,
            message={"type": "replica.write", "payload": "private"},
        )
        assert result["status"] == "MEMBERSHIP_CONSENT_REQUIRED_FOR_APPLICATION_OPERATION"
        assert result["attempted"] == 0
        assert adapter.closed == 0
    trio.run(scenario)


def test_attempt_all_transports_preserves_each_authenticated_result():
    class SecondAdapter(FakeAdapter):
        transport_id = "second-native"

    async def scenario():
        registry = PeerTransportRegistry()
        first = FakeAdapter()
        second = SecondAdapter()
        registry.register(first, priority=1)
        registry.register(second, priority=2)
        result = await communicate_with_peer(
            {
                "peer_id": "peer-a",
                "endpoints": [
                    {"transport": "fake-native", "address": "native://first"},
                    {"transport": "second-native", "address": "native://second"},
                ],
            },
            registry=registry,
            message={"type": "interop.hello"},
            local_consent=False,
            attempt_all_transports=True,
        )
        assert result["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED"
        assert result["authenticated"] is True
        assert result["member"] is False
        assert result["successful_transports"] == ["fake-native", "second-native"]
        assert result["transport_attempts"] == 2
        assert len([item for item in result["results"]
                    if item["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED"]) == 2
        assert first.closed == 1
        assert second.closed == 1
    trio.run(scenario)
