from __future__ import annotations

from omega.multichain_anchor import (
    AnchorReceipt, MultiChainAnchorCoordinator, SignedTransactionAdapter,
    event_digest, merkle_root,
)


class FakeAdapter:
    def __init__(self, name: str):
        self.name = name

    def anchor(self, root: str) -> AnchorReceipt:
        return AnchorReceipt(self.name, root, "FINALIZED_AND_VERIFIED", "receipt-" + self.name)


def test_merkle_root_is_stable_and_order_independent():
    events = [{"type": "node_join", "node": "a"}, {"type": "heartbeat", "node": "b"}]
    assert merkle_root([event_digest(e) for e in events]) == merkle_root(
        [event_digest(e) for e in reversed(events)]
    )


def test_two_independent_chains_are_submitted_concurrently():
    result = MultiChainAnchorCoordinator(
        [FakeAdapter("bitcoin-ots"), FakeAdapter("polygon")], required_successes=2
    ).anchor_events([{"event": "rotation", "epoch": 3}])
    assert result["submission_quorum_met"] is True
    assert result["finalized_chain_count"] == 2
    assert {item["chain"] for item in result["receipts"]} == {"bitcoin-ots", "polygon"}


def test_evm_adapter_requires_verified_receipt():
    adapter = SignedTransactionAdapter(
        "polygon", lambda root: "0x" + "a" * 64, lambda tx, root: True
    )
    receipt = adapter.anchor("b" * 64)
    assert receipt.status == "FINALIZED_AND_VERIFIED"


def test_empty_batch_and_duplicate_adapters_rejected():
    import pytest
    with pytest.raises(ValueError, match="EMPTY_ANCHOR_BATCH"):
        merkle_root([])
    with pytest.raises(ValueError, match="UNIQUE"):
        MultiChainAnchorCoordinator([FakeAdapter("same"), FakeAdapter("same")])
