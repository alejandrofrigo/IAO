"""SQLite-backed monotonic fencing ledger for federated execution.

The quorum certificate is verified by QuorumFencingAuthority; this ledger
adds crash-durable, cross-process replay/rollback protection. It is a local
durable safety layer, not a replicated consensus implementation.
"""
from __future__ import annotations
import hashlib
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from omega.federated_execution import ContractError, canonical_json, verify_checkpoint, verify_lease

class DurableFencingError(ContractError):
    """A verified fencing certificate conflicts with durable local state."""

class SQLiteDurableFencingAuthority:
    """Persist accepted (epoch, fencing token, revocation epoch) tuples."""
    crash_durable = True
    def __init__(self, path: str | Path, *, quorum: Any):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise DurableFencingError("DURABLE_FENCING_DB_SYMLINK_REFUSED")
        self.quorum = quorum
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS fencing_state (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    highest_epoch INTEGER NOT NULL,
                    revocation_epoch INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO fencing_state VALUES (1, 0, 0);
                CREATE TABLE IF NOT EXISTS accepted_fencing_tokens (
                    task_id TEXT PRIMARY KEY,
                    membership_epoch INTEGER NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    revocation_epoch INTEGER NOT NULL,
                    certificate_digest TEXT NOT NULL,
                    accepted_at_ms INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS accepted_checkpoint_commits (
                    task_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    checkpoint_digest TEXT NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    certificate_digest TEXT NOT NULL,
                    PRIMARY KEY(task_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS federated_checkpoints (
                    task_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    checkpoint_digest TEXT NOT NULL,
                    content BLOB NOT NULL,
                    signed_checkpoint TEXT NOT NULL,
                    signed_lease TEXT NOT NULL,
                    retention_receipts TEXT NOT NULL,
                    commit_certificate TEXT NOT NULL,
                    membership_epoch INTEGER NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    revocation_epoch INTEGER NOT NULL,
                    certificate_digest TEXT NOT NULL,
                    PRIMARY KEY(task_id, sequence),
                    UNIQUE(task_id, checkpoint_digest)
                );
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        for attempt in range(40):
            try:
                db.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or attempt == 39:
                    db.close()
                    raise
                time.sleep(0.025 * (attempt + 1))
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def verify_and_accept(self, certificate: dict[str, Any], *, task_id: str,
                          expected_holder: str, expected_revocation_epoch: int | None = None,
                          now_ms: int | None = None) -> dict[str, Any]:
        if not isinstance(task_id, str) or not task_id or not isinstance(expected_holder, str) or not expected_holder:
            raise DurableFencingError("DURABLE_FENCING_SUBJECT_INVALID")
        body = certificate.get("body") if isinstance(certificate, dict) else None
        if not isinstance(body, dict):
            raise DurableFencingError("DURABLE_FENCING_CERTIFICATE_INVALID")
        epoch, token, revocation = (body.get("epoch"), body.get("fencingToken"), body.get("revocationEpoch"))
        for name, value in (("epoch", epoch), ("token", token), ("revocation", revocation)):
            if isinstance(value, bool) or not isinstance(value, int) or value < (1 if name != "revocation" else 0):
                raise DurableFencingError("DURABLE_FENCING_COUNTER_INVALID")
        if body.get("taskId") != task_id or body.get("holderPeerId") != expected_holder:
            raise DurableFencingError("DURABLE_FENCING_CERTIFICATE_BINDING_INVALID")
        if expected_revocation_epoch is not None and revocation != expected_revocation_epoch:
            raise DurableFencingError("DURABLE_FENCING_REVOCATION_MISMATCH")
        verified = self.quorum.verify_and_accept(
            certificate, task_id=task_id, expected_holder=expected_holder,
            expected_revocation_epoch=expected_revocation_epoch, now_ms=now_ms,
        )
        digest = hashlib.sha256(canonical_json(certificate)).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute(
                "SELECT highest_epoch,revocation_epoch FROM fencing_state WHERE singleton=1"
            ).fetchone()
            if epoch < state["highest_epoch"]:
                db.rollback()
                raise DurableFencingError("DURABLE_FENCING_EPOCH_ROLLBACK")
            if revocation < state["revocation_epoch"]:
                db.rollback()
                raise DurableFencingError("DURABLE_FENCING_REVOCATION_ROLLBACK")
            previous = db.execute(
                "SELECT membership_epoch,fencing_token FROM accepted_fencing_tokens WHERE task_id=?",
                (task_id,),
            ).fetchone()
            if previous is not None and (
                epoch < previous["membership_epoch"]
                or (epoch == previous["membership_epoch"] and token <= previous["fencing_token"])
            ):
                db.rollback()
                raise DurableFencingError("DURABLE_FENCING_STALE_OR_REPLAYED_TOKEN")
            db.execute(
                """INSERT INTO accepted_fencing_tokens VALUES (?,?,?,?,?,?)
                   ON CONFLICT(task_id) DO UPDATE SET
                     membership_epoch=excluded.membership_epoch,
                     fencing_token=excluded.fencing_token,
                     revocation_epoch=excluded.revocation_epoch,
                     certificate_digest=excluded.certificate_digest,
                     accepted_at_ms=excluded.accepted_at_ms""",
                (task_id, epoch, token, revocation, digest,
                 int(time.time() * 1000) if now_ms is None else now_ms),
            )
            db.execute(
                "UPDATE fencing_state SET highest_epoch=?,revocation_epoch=? WHERE singleton=1",
                (max(epoch, state["highest_epoch"]), max(revocation, state["revocation_epoch"])),
            )
            db.commit()
        return verified

    def verify_commit_certificate(self, certificate: dict[str, Any], *,
                                   task_id: str, expected_holder: str,
                                   epoch: int, fencing_token: int,
                                   revocation_epoch: int, checkpoint_digest: str,
                                   sequence: int) -> dict[str, Any]:
        """Verify a certificate without mutating durable state.

        Persistence is deliberately deferred to commit_checkpoint_atomically so
        certificate acceptance and checkpoint bytes share one SQLite transaction.
        """
        accepted = self.quorum.verify_commit_certificate(
            certificate, task_id=task_id, expected_holder=expected_holder,
            epoch=epoch, fencing_token=fencing_token,
            revocation_epoch=revocation_epoch,
            checkpoint_digest=checkpoint_digest, sequence=sequence,
        )
        with closing(self._connect()) as db:
            fencing = db.execute(
                "SELECT membership_epoch,fencing_token,revocation_epoch "
                "FROM accepted_fencing_tokens WHERE task_id=?", (task_id,)
            ).fetchone()
        if (fencing is None or fencing["membership_epoch"] != epoch
                or fencing["fencing_token"] != fencing_token
                or fencing["revocation_epoch"] != revocation_epoch):
            raise DurableFencingError("BFT_COMMIT_FENCING_STATE_MISMATCH")
        return accepted

    def commit_checkpoint_atomically(self, *, signed_lease: dict[str, Any],
                                     signed_checkpoint: dict[str, Any],
                                     content: bytes, receipts: list[dict[str, Any]],
                                     commit_certificate: dict[str, Any],
                                     epoch: int, revocation_epoch: int,
                                     issuer_public_key: str, holder_public_key: str,
                                     now_ms: int | None = None) -> dict[str, Any]:
        """Atomically persist checkpoint bytes, signed evidence and fencing snapshot.

        This is a crash-durable local transaction. The 2f+1 certificate is the
        externally generated quorum proof; SQLite does not itself replicate state.
        """
        lease = signed_lease.get("body") if isinstance(signed_lease, dict) else None
        checkpoint = signed_checkpoint.get("body") if isinstance(signed_checkpoint, dict) else None
        if (not isinstance(lease, dict) or not isinstance(checkpoint, dict)
                or not isinstance(content, bytes) or not isinstance(receipts, list)):
            raise DurableFencingError("ATOMIC_CHECKPOINT_INPUT_INVALID")
        verified_lease = verify_lease(
            signed_lease, trusted_issuer_public_key=issuer_public_key,
            expected_holder_peer_id=lease.get("holderPeerId"), now_ms=now_ms,
        )
        verified_checkpoint = verify_checkpoint(
            signed_checkpoint, holder_public_key=holder_public_key,
            lease=verified_lease, now_ms=now_ms,
        )
        task_id = verified_lease.get("taskId")
        holder = verified_lease.get("holderPeerId")
        token = verified_lease.get("fencingToken")
        sequence = verified_checkpoint.get("sequence")
        digest = hashlib.sha256(content).hexdigest()
        if (not isinstance(task_id, str) or not task_id
                or checkpoint.get("taskId") != task_id
                or checkpoint.get("holderPeerId") != holder
                or checkpoint.get("fencingToken") != token
                or checkpoint.get("stateDigest") != digest
                or checkpoint.get("stateCid") != "sha256:" + digest
                or isinstance(token, bool) or not isinstance(token, int)
                or isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1):
            raise DurableFencingError("ATOMIC_CHECKPOINT_CONTENT_OR_LEASE_MISMATCH")
        accepted = self.quorum.verify_commit_certificate(
            commit_certificate, task_id=task_id, expected_holder=holder,
            epoch=epoch, fencing_token=token, revocation_epoch=revocation_epoch,
            checkpoint_digest=digest, sequence=sequence,
        )
        certificate_digest = hashlib.sha256(canonical_json(commit_certificate)).hexdigest()
        serialized_checkpoint = canonical_json(signed_checkpoint).decode("utf-8")
        serialized_lease = canonical_json(signed_lease).decode("utf-8")
        serialized_certificate = canonical_json(commit_certificate).decode("utf-8")
        serialized_receipts = canonical_json(receipts).decode("utf-8")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            fencing = db.execute(
                "SELECT membership_epoch,fencing_token,revocation_epoch "
                "FROM accepted_fencing_tokens WHERE task_id=?", (task_id,)
            ).fetchone()
            if (fencing is None or fencing["membership_epoch"] != epoch
                    or fencing["fencing_token"] != token
                    or fencing["revocation_epoch"] != revocation_epoch):
                db.rollback()
                raise DurableFencingError("BFT_COMMIT_FENCING_STATE_MISMATCH")
            latest = db.execute(
                "SELECT MAX(sequence) AS sequence FROM federated_checkpoints WHERE task_id=?",
                (task_id,),
            ).fetchone()["sequence"]
            if sequence != (1 if latest is None else latest + 1):
                db.rollback()
                raise DurableFencingError("ATOMIC_CHECKPOINT_SEQUENCE_CONFLICT")
            try:
                db.execute(
                    "INSERT INTO accepted_checkpoint_commits VALUES (?,?,?,?,?)",
                    (task_id, sequence, digest, token, certificate_digest),
                )
                db.execute(
                    """INSERT INTO federated_checkpoints
                       (task_id,sequence,checkpoint_digest,content,signed_checkpoint,
                        signed_lease,retention_receipts,commit_certificate,
                        membership_epoch,fencing_token,revocation_epoch,certificate_digest)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (task_id, sequence, digest, content, serialized_checkpoint,
                     serialized_lease, serialized_receipts, serialized_certificate,
                     epoch, token, revocation_epoch, certificate_digest),
                )
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise DurableFencingError("ATOMIC_CHECKPOINT_REPLAY_OR_CONFLICT") from exc
        return {"committed": True, "task_id": task_id, "sequence": sequence,
                "checkpoint_digest": digest, "certificate_digest": certificate_digest}

    def latest_checkpoint(self, task_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT signed_checkpoint FROM federated_checkpoints "
                "WHERE task_id=? ORDER BY sequence DESC LIMIT 1", (task_id,)
            ).fetchone()
        if row is None:
            return None
        import json
        return json.loads(row["signed_checkpoint"])

    def checkpoint_content(self, task_id: str, sequence: int) -> bytes:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT content,checkpoint_digest FROM federated_checkpoints "
                "WHERE task_id=? AND sequence=?", (task_id, sequence)
            ).fetchone()
        if row is None:
            raise KeyError("FEDERATED_CHECKPOINT_NOT_FOUND")
        content = bytes(row["content"])
        if hashlib.sha256(content).hexdigest() != row["checkpoint_digest"]:
            raise DurableFencingError("DURABLE_CHECKPOINT_CONTENT_CORRUPT")
        return content

    def state(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT highest_epoch,revocation_epoch FROM fencing_state WHERE singleton=1").fetchone()
        return {"highest_epoch": row["highest_epoch"], "revocation_epoch": row["revocation_epoch"]}

    def task_state(self, task_id: str) -> dict[str, int] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT membership_epoch,fencing_token,revocation_epoch FROM accepted_fencing_tokens WHERE task_id=?",
                (task_id,),
            ).fetchone()
        if row is None:
            return None
        return {"membership_epoch": row["membership_epoch"], "fencing_token": row["fencing_token"],
                "revocation_epoch": row["revocation_epoch"]}
