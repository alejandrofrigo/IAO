"""Durable intake for customer service requests.

Requests are leads, never paid orders or executable tasks. Only an authenticated
operator may review or decline them; payment and task authorization remain separate.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

CATALOG = {
    "repository-audit": {"name": "Auditoría técnica de repositorio", "price": "49.00", "currency": "EUR"},
    "api-tests": {"name": "Pruebas de API", "price": "39.00", "currency": "EUR"},
    "csv-cleanup": {"name": "Limpieza y análisis CSV", "price": "29.00", "currency": "EUR"},
}
EMAIL_RE = re.compile(r"^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$")
IDEM_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")


def _connect() -> sqlite3.Connection:
    state = Path(os.environ.get("IAO_STATE_DIR", ".state"))
    state.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(state / "customer-orders.sqlite3", timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("""
        CREATE TABLE IF NOT EXISTS customer_orders (
            request_id TEXT PRIMARY KEY,
            idempotency_key TEXT NOT NULL UNIQUE,
            service_id TEXT NOT NULL,
            service_name TEXT NOT NULL,
            quoted_price TEXT NOT NULL,
            currency TEXT NOT NULL,
            customer_email TEXT NOT NULL,
            description TEXT NOT NULL,
            state TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
    """)
    db.commit()
    return db


def create_request(service_id: Any, email: Any, description: Any,
                   idempotency_key: Any) -> tuple[dict[str, Any], bool]:
    if not isinstance(service_id, str) or service_id not in CATALOG:
        raise ValueError("UNKNOWN_SERVICE")
    if not isinstance(email, str) or len(email) > 254 or not EMAIL_RE.fullmatch(email.strip()):
        raise ValueError("INVALID_CUSTOMER_EMAIL")
    if not isinstance(description, str) or not 10 <= len(description.strip()) <= 4000:
        raise ValueError("INVALID_REQUEST_DESCRIPTION")
    if not isinstance(idempotency_key, str) or not IDEM_RE.fullmatch(idempotency_key):
        raise ValueError("INVALID_IDEMPOTENCY_KEY")
    service = CATALOG[service_id]
    now = int(time.time())
    with _connect() as db:
        row = db.execute(
            "SELECT * FROM customer_orders WHERE idempotency_key=?",
            (idempotency_key,),
        ).fetchone()
        if row:
            return dict(row), False
        request_id = secrets.token_urlsafe(18)
        db.execute(
            """INSERT INTO customer_orders
               (request_id,idempotency_key,service_id,service_name,quoted_price,currency,
                customer_email,description,state,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,'REQUESTED',?,?)""",
            (request_id, idempotency_key, service_id, service["name"], service["price"],
             service["currency"], email.strip().lower(), description.strip(), now, now),
        )
        row = db.execute("SELECT * FROM customer_orders WHERE request_id=?",
                         (request_id,)).fetchone()
    return dict(row), True


def list_requests(limit: int = 100) -> list[dict[str, Any]]:
    if isinstance(limit, bool) or not 1 <= limit <= 200:
        raise ValueError("INVALID_LIMIT")
    with _connect() as db:
        rows = db.execute(
            """SELECT request_id,service_id,service_name,quoted_price,currency,
                      customer_email,description,state,created_at,updated_at
               FROM customer_orders ORDER BY created_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def set_request_state(request_id: str, state: str) -> dict[str, Any] | None:
    if state not in {"REVIEWED", "DECLINED"}:
        raise ValueError("INVALID_ORDER_REVIEW_STATE")
    now = int(time.time())
    with _connect() as db:
        changed = db.execute(
            """UPDATE customer_orders SET state=?,updated_at=?
               WHERE request_id=? AND state='REQUESTED'""",
            (state, now, request_id),
        ).rowcount
        row = db.execute(
            """SELECT request_id,service_id,service_name,quoted_price,currency,
                      customer_email,state,created_at,updated_at
               FROM customer_orders WHERE request_id=?""",
            (request_id,),
        ).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["changed"] = changed == 1
    return result
