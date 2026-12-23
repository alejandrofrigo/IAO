from omega.interoperability import (
    DEFAULT_REGISTRY,
    build_capability_manifest,
)
from omega.sovereign_network_readiness import build_network_capability_contract


def test_daemon_contract_distinguishes_local_adapters_from_remote_negotiation():
    manifest = build_capability_manifest(DEFAULT_REGISTRY)
    contract = build_network_capability_contract({"interop_manifest": manifest})
    capability = contract["capabilities"]["cross_platform_protocol_interoperability"]
    assert capability["status"] == "LOCAL_ADAPTERS_AVAILABLE"
    assert capability["evidence"]["verified_remote_negotiations_this_cycle"] == 0
    assert capability["blocker"] == "REMOTE_PROTOCOL_NEGOTIATION_NOT_OBSERVED"


def test_daemon_contract_marks_remote_negotiation_only_with_observed_evidence():
    manifest = build_capability_manifest(DEFAULT_REGISTRY)
    contract = build_network_capability_contract({
        "interop_manifest": manifest,
        "interop_negotiations_verified_this_cycle": 2,
    })
    capability = contract["capabilities"]["cross_platform_protocol_interoperability"]
    assert capability["status"] == "NEGOTIATION_OBSERVED"
    assert capability["evidence"]["verified_remote_negotiations_this_cycle"] == 2
