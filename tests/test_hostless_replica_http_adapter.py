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
    assert 'REPLICA_BLOCK_CONTENT_HASH_MISMATCH' in source
    assert "window.IAOGPTHttpReplicaAdapter" in source


def test_http_replica_adapter_verifies_content_hash_and_signed_durable_receipts():
    source = (ROOT / "web" / "hostless-replica-http-adapter.js").read_text(encoding="utf-8")
    assert 'const actual = encode64(await digest(decode64(block.bytes)))' in source
    assert 'receipt.durable !== true' in source
    assert 'REPLICA_RECEIPT_CLAIM_INVALID' in source
    assert 'REPLICA_RECEIPT_SIGNATURE_INVALID' in source
    assert 'REPLICA_RECEIPT_IDENTITY_MISMATCH' in source
    assert 'receipt.retentionUntil < (retentionUntil || 0)' in source
    assert 'const canonical = encoder.encode(JSON.stringify(body))' in source


def test_http_replica_adapter_wire_format_matches_sqlite_replica_server():
    adapter = (ROOT / "web" / "hostless-replica-http-adapter.js").read_text(encoding="utf-8")
    server = (ROOT / "omega" / "replica_server.py").read_text(encoding="utf-8")
    store = (ROOT / "web" / "hostless-replicated-store.js").read_text(encoding="utf-8")
    assert '"/v1/replica/blocks"' in adapter
    assert '"/v1/replica/blocks/{cid:path}"' in server
    assert 'PRAGMA synchronous=FULL' in server
    assert 'receipt.durable !== true' in store
    assert 'receipt.retentionUntil < minRetentionUntil' in store
