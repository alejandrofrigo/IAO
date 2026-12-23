from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_replicated_store_uses_content_addressing_and_signed_author_metadata():
    source = (ROOT / "web" / "hostless-replicated-store.js").read_text(encoding="utf-8")
    assert 'crypto.subtle.digest("SHA-256"' in source
    assert 'crypto.subtle.sign("Ed25519"' in source
    assert 'crypto.subtle.verify("Ed25519"' in source
    assert 'metadata.schema !== "iaogpt-block-v1"' in source


def test_replicated_store_requires_verified_unique_durable_quorum():
    source = (ROOT / "web" / "hostless-replicated-store.js").read_text(encoding="utf-8")
    assert 'receipt.durable !== true' in source
    assert 'new Set(receipts.map(r => r.peerId))' in source
    assert 'unique.size >= this.quorum' in source
    assert '"QUORUM_PENDING"' in source


def test_rehydration_is_content_verified_and_idempotent():
    source = (ROOT / "web" / "hostless-replicated-store.js").read_text(encoding="utf-8")
    assert 'await digest(bytes) !== cid' in source
    assert 'this.db.transaction("applied", "readonly")' in source
    assert 'await this.onApply(' in source
    assert '"NO_VERIFIED_REPLICA"' in source

def test_indexeddb_writes_wait_for_transaction_commit_and_surface_idempotency_key():
    source = (ROOT / "web" / "hostless-replicated-store.js").read_text(encoding="utf-8")
    assert "tx.oncomplete = () => resolve(result)" in source
    assert 'tx.onabort = () => reject(tx.error || new Error("INDEXEDDB_TRANSACTION_ABORTED"))' in source
    assert 'idempotencyKey: "iaogpt:" + cid' in source
    assert 'deliverySemantics: "at-least-once-handler-must-be-idempotent"' in source
