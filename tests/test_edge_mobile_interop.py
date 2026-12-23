from __future__ import annotations

import json
from pathlib import Path

from omega.edge_admission import verify_resource_offer


def test_mobile_ed25519_storage_offer_matches_python_admission_contract():
    fixture = Path(__file__).parents[1] / "mobile" / "protocol" / "edge-resource-offer-v1.json"
    offer = json.loads(fixture.read_text(encoding="utf-8"))
    checked = verify_resource_offer(offer, now=1_800_000_000)
    assert checked["ok"] is True
    assert checked["role"] == "storage"
    assert checked["granted_resources"] == {
        "storage_bytes": 500_000,
        "memory_bytes": 0,
        "cpu_percent": 0,
        "bandwidth_bps": 0,
        "battery_min_percent": 35,
        "battery_opt_in": False,
        "network_opt_in": False,
    }
    assert checked["compute_opt_in"] is False
