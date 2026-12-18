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
from omega.federated_execution import ContractError, canonical_json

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
        accepted = self.quorum.verify_commit_certificate(
            certificate, task_id=task_id, expected_holder=expected_holder,
            epoch=epoch, fencing_token=fencing_token,
            revocation_epoch=revocation_epoch,
            checkpoint_digest=checkpoint_digest, sequence=sequence,
        )
        certificate_digest = hashlib.sha256(canonical_json(certificate)).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            fencing = db.execute(
                "SELECT membership_epoch,fencing_token,revocation_epoch "
                "FROM accepted_fencing_tokens WHERE task_id=?", (task_id,)
            ).fetchone()
            if (fencing is None or fencing["membership_epoch"] != epoch
                    or fencing["fencing_token"] != fencing_token
                    or fencing["revocation_epoch"] != revocation_epoch):
                db.rollback()
                raise DurableFencingError("BFT_COMMIT_FENCING_STATE_MISMATCH")
            prior = db.execute(
                "SELECT checkpoint_digest,fencing_token,certificate_digest "
                "FROM accepted_checkpoint_commits WHERE task_id=? AND sequence=?",
                (task_id, sequence),
            ).fetchone()
            if prior is not None:
                if (prior["checkpoint_digest"] != checkpoint_digest
                        or prior["fencing_token"] != fencing_token
                        or prior["certificate_digest"] != certificate_digest):
                    db.rollback()
                    raise DurableFencingError("BFT_COMMIT_REPLAY_CONFLICT")
            else:
                db.execute(
                    "INSERT INTO accepted_checkpoint_commits VALUES (?,?,?,?,?)",
                    (task_id, sequence, checkpoint_digest, fencing_token, certificate_digest),
                )
            db.commit()
        return accepted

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
