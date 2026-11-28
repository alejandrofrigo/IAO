"""Short-lived, one-use OIDC Authorization Code + PKCE transactions.

This module deliberately does not perform HTTP requests, exchange codes, trust
issuer metadata, or create IAO sessions. It stores only the server-side PKCE
verifier and nonce needed by the later callback exchange. State and browser
binding are stored as SHA-256 digests.
"""
from __future__ import annotations

import base64
import hashlib
import math
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable


class OIDCAuthorizationError(ValueError):
    """Stable OIDC authorization-transaction error."""

    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


class OIDCAuthorizationTransactions:
    """Persistent, bounded, browser-bound, one-use OIDC transactions."""

    def __init__(
        self,
        database: str | Path,
        *,
        ttl_seconds: int = 300,
        max_active: int = 1000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if (
            isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int)
            or not 60 <= ttl_seconds <= 600
            or isinstance(max_active, bool) or not isinstance(max_active, int)
            or not 1 <= max_active <= 100_000
        ):
            raise OIDCAuthorizationError("OIDC_TRANSACTION_CONFIG_INVALID", 500)
        self.database = Path(database)
        if not self.database.is_absolute():
            raise OIDCAuthorizationError("OIDC_TRANSACTION_PATH_MUST_BE_ABSOLUTE", 500)
        parent = self.database.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if parent.is_symlink() or self.database.is_symlink():
            raise OIDCAuthorizationError("OIDC_TRANSACTION_SYMLINK_REFUSED", 500)
        os.chmod(parent, 0o700)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self.database), flags, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OIDCAuthorizationError(
                        "OIDC_TRANSACTION_PATH_NOT_REGULAR_FILE", 500,
                    )
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        except OSError:
            raise OIDCAuthorizationError("OIDC_TRANSACTION_STORAGE_UNAVAILABLE", 503) from None
        self.ttl_seconds = ttl_seconds
        self.max_active = max_active
        self.clock = clock
        self.lock = threading.RLock()
        try:
            with closing(self._connect()) as db:
                db.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS oidc_authorization_transactions (
                        state_digest TEXT PRIMARY KEY,
                        browser_binding_digest TEXT NOT NULL,
                        nonce TEXT NOT NULL,
                        code_verifier TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS oidc_transaction_expiry
                        ON oidc_authorization_transactions(expires_at);
                    """
                )
        except sqlite3.DatabaseError:
            raise OIDCAuthorizationError("OIDC_TRANSACTION_STORAGE_INVALID", 503) from None

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @staticmethod
    def _digest(value: str) -> str:
        return hashlib.sha256(value.encode("ascii")).hexdigest()

    @staticmethod
    def _validate_secret(value: Any, code: str) -> str:
        if (
            not isinstance(value, str) or not 32 <= len(value) <= 512
            or not re.fullmatch(r"[A-Za-z0-9_-]{32,512}", value)
        ):
            raise OIDCAuthorizationError(code)
        return value

    def _now(self) -> float:
        value = self.clock()
        if (
            isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise OIDCAuthorizationError("OIDC_TRANSACTION_CLOCK_INVALID", 500)
        return float(value)

    def create(self, browser_binding: str) -> dict[str, Any]:
        """Create a transaction; browser_binding is a server-issued secret cookie."""
        self._validate_secret(browser_binding, "OIDC_BROWSER_BINDING_INVALID")
        now = self._now()
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        state_digest = self._digest(state)
        binding_digest = self._digest(browser_binding)
        try:
            with self.lock, closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute(
                        "DELETE FROM oidc_authorization_transactions WHERE expires_at<=?",
                        (now,),
                    )
                    count = db.execute(
                        "SELECT COUNT(*) FROM oidc_authorization_transactions"
                    ).fetchone()[0]
                    if count >= self.max_active:
                        raise OIDCAuthorizationError(
                            "OIDC_TRANSACTION_CAPACITY", 429,
                        )
                    db.execute(
                        """
                        INSERT INTO oidc_authorization_transactions(
                            state_digest,browser_binding_digest,nonce,code_verifier,
                            created_at,expires_at
                        ) VALUES(?,?,?,?,?,?)
                        """,
                        (
                            state_digest, binding_digest, nonce, verifier,
                            now, now + self.ttl_seconds,
                        ),
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.DatabaseError:
            raise OIDCAuthorizationError("OIDC_TRANSACTION_STORAGE_UNAVAILABLE", 503) from None
        return {
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "code_verifier": verifier,
            "expires_at": now + self.ttl_seconds,
        }

    def consume(self, state: str, browser_binding: str) -> dict[str, Any]:
        """Atomically consume a matching state+browser transaction exactly once."""
        self._validate_secret(state, "OIDC_STATE_INVALID")
        self._validate_secret(browser_binding, "OIDC_BROWSER_BINDING_INVALID")
        now = self._now()
        try:
            with self.lock, self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    row = db.execute(
                        """
                        SELECT browser_binding_digest,nonce,code_verifier,expires_at
                        FROM oidc_authorization_transactions WHERE state_digest=?
                        """,
                        (self._digest(state),),
                    ).fetchone()
                    if row is None:
                        raise OIDCAuthorizationError("OIDC_TRANSACTION_NOT_FOUND", 400)
                    if row["expires_at"] <= now:
                        db.execute(
                            "DELETE FROM oidc_authorization_transactions WHERE state_digest=?",
                            (self._digest(state),),
                        )
                        db.execute("COMMIT")
                        raise OIDCAuthorizationError("OIDC_TRANSACTION_EXPIRED", 400)
                    supplied_binding = self._digest(browser_binding)
                    if not secrets.compare_digest(
                        row["browser_binding_digest"], supplied_binding,
                    ):
                        raise OIDCAuthorizationError(
                            "OIDC_BROWSER_BINDING_MISMATCH", 403,
                        )
                    result = {
                        "nonce": row["nonce"],
                        "code_verifier": row["code_verifier"],
                    }
                    db.execute(
                        "DELETE FROM oidc_authorization_transactions WHERE state_digest=?",
                        (self._digest(state),),
                    )
                    db.execute("COMMIT")
                    return result
                except OIDCAuthorizationError as exc:
                    if exc.code not in ("OIDC_TRANSACTION_EXPIRED",):
                        db.execute("ROLLBACK")
                    raise
                except Exception:
                    db.execute("ROLLBACK")
                    raise
        except sqlite3.DatabaseError:
            raise OIDCAuthorizationError("OIDC_TRANSACTION_STORAGE_UNAVAILABLE", 503) from None
