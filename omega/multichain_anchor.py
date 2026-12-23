"""Concurrent multi-chain anchoring for IAOGPT audit batches.

Bitcoin anchoring uses OpenTimestamps. Other chains are pluggable adapters;
transaction signing must be delegated to an operator-controlled signer/HSM.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def event_digest(event: dict[str, object]) -> str:
    return hashlib.sha256(canonical_json(event)).hexdigest()


def merkle_root(digests: list[str]) -> str:
    if not digests:
        raise ValueError("EMPTY_ANCHOR_BATCH")
    layer = [bytes.fromhex(item) for item in sorted(digests)]
    if any(len(item) != 32 for item in layer):
        raise ValueError("INVALID_EVENT_DIGEST")
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [
            hashlib.sha256(b"IAOGPT-MERKLE-V1" + layer[i] + layer[i + 1]).digest()
            for i in range(0, len(layer), 2)
        ]
    return layer[0].hex()


@dataclass(frozen=True)
class AnchorReceipt:
    chain: str
    root: str
    status: str
    receipt: str
    detail: str = ""


class AnchorAdapter(Protocol):
    name: str

    def anchor(self, root: str) -> AnchorReceipt: ...


class OpenTimestampsAdapter:
    name = "bitcoin-opentimestamps"

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)

    def anchor(self, root: str) -> AnchorReceipt:
        if len(root) != 64:
            raise ValueError("INVALID_MERKLE_ROOT")
        executable = shutil.which("ots")
        if not executable:
            raise RuntimeError("OPENTIMESTAMPS_CLIENT_NOT_INSTALLED")
        self.directory.mkdir(parents=True, exist_ok=True)
        digest_file = self.directory / (root + ".sha256")
        proof_file = self.directory / (root + ".sha256.ots")
        digest_file.write_text(root + "\n", encoding="ascii")
        result = subprocess.run(
            [executable, "stamp", str(digest_file)],
            capture_output=True, text=True, timeout=180, check=False,
        )
        if result.returncode or not proof_file.is_file():
            raise RuntimeError("OPENTIMESTAMPS_STAMP_FAILED:" + (result.stderr or "")[-1000:])
        return AnchorReceipt(self.name, root, "SUBMITTED_PENDING_BITCOIN_CONFIRMATION",
                             str(proof_file), "OTS proof created; upgrade/verify after calendar publication")

    def verify(self, proof_file: str | Path) -> AnchorReceipt:
        executable = shutil.which("ots")
        if not executable:
            raise RuntimeError("OPENTIMESTAMPS_CLIENT_NOT_INSTALLED")
        proof = Path(proof_file)
        result = subprocess.run(
            [executable, "verify", str(proof)],
            capture_output=True, text=True, timeout=180, check=False,
        )
        status = "BITCOIN_TIMESTAMP_VERIFIED" if result.returncode == 0 else "PENDING_OR_UNVERIFIED"
        return AnchorReceipt(self.name, "", status, str(proof), (result.stdout + result.stderr)[-2000:])


class SignedTransactionAdapter:
    """EVM adapter using an external signer and pre-deployed anchor contract."""

    def __init__(
        self,
        name: str,
        submit_signed: Callable[[str], str],
        verify_receipt: Callable[[str, str], bool],
    ):
        if not name or name == "bitcoin-opentimestamps":
            raise ValueError("INVALID_CHAIN_ADAPTER_NAME")
        self.name = name
        self._submit_signed = submit_signed
        self._verify_receipt = verify_receipt

    def anchor(self, root: str) -> AnchorReceipt:
        tx_hash = self._submit_signed(root)
        if not isinstance(tx_hash, str) or not tx_hash.startswith("0x") or len(tx_hash) != 66:
            raise RuntimeError("INVALID_CHAIN_TRANSACTION_HASH:" + self.name)
        verified = self._verify_receipt(tx_hash, root)
        return AnchorReceipt(
            self.name, root,
            "FINALIZED_AND_VERIFIED" if verified else "SUBMITTED_NOT_FINAL",
            tx_hash,
            "Receipt verified by configured chain adapter" if verified else "Awaiting configured finality verifier",
        )


class MultiChainAnchorCoordinator:
    def __init__(self, adapters: list[AnchorAdapter], *, required_successes: int = 1):
        names = [adapter.name for adapter in adapters]
        if not adapters or len(set(names)) != len(names):
            raise ValueError("ANCHOR_ADAPTERS_MUST_BE_NONEMPTY_AND_UNIQUE")
        if not 1 <= required_successes <= len(adapters):
            raise ValueError("INVALID_ANCHOR_QUORUM")
        self.adapters = adapters
        self.required_successes = required_successes

    def anchor_events(self, events: list[dict[str, object]]) -> dict[str, object]:
        digests = [event_digest(event) for event in events]
        root = merkle_root(digests)
        receipts: list[dict[str, str]] = []
        with ThreadPoolExecutor(max_workers=len(self.adapters)) as pool:
            futures = {pool.submit(adapter.anchor, root): adapter.name for adapter in self.adapters}
            for future in as_completed(futures):
                name = futures[future]
                try:
                    receipt = future.result()
                    receipts.append({
                        "chain": receipt.chain, "root": receipt.root, "status": receipt.status,
                        "receipt": receipt.receipt, "detail": receipt.detail,
                    })
                except Exception as exc:
                    receipts.append({
                        "chain": name, "root": root, "status": "FAILED",
                        "receipt": "", "detail": str(exc)[:1000],
                    })
        completed = sum(item["status"] in {
            "SUBMITTED_PENDING_BITCOIN_CONFIRMATION", "FINALIZED_AND_VERIFIED",
            "SUBMITTED_NOT_FINAL",
        } for item in receipts)
        verified = sum(item["status"] == "FINALIZED_AND_VERIFIED" for item in receipts)
        return {
            "schema": "iaogpt.multichain-anchor.v1",
            "merkle_root": root,
            "event_count": len(events),
            "event_digests": sorted(digests),
            "required_successes": self.required_successes,
            "submission_quorum_met": completed >= self.required_successes,
            "finalized_chain_count": verified,
            "receipts": sorted(receipts, key=lambda item: item["chain"]),
        }
