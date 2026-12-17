from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_http_replica_adapter_requires_https_and_peer_identity():
    source = (ROOT / "web" / "hostless-replica-http-adapter.js").read_text(encoding="utf-8")
    assert 'url.protocol !== "https:"' in source
    assert 'REPLICA_PEER_ID_REQUIRED' in source
    assert 'credentials: "omit"' in source
    assert 'redirect: "error"' in source


def test_http_replica_adapter_exposes_store_and_readback_contract():
    source = (ROOT / "web" / "hostless-replica-http-adapter.js").read_text(encoding="utf-8")
    assert '"/v1/replica/blocks"' in source
    assert '"/v1/replica/blocks/"' in source
    assert 'REPLICA_RECEIPT_IDENTITY_MISMATCH' in source
    assert 'REPLICA_BLOCK_CID_MISMATCH' in source
    assert "window.IAOGPTHttpReplicaAdapter" in source
