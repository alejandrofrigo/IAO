"""Idempotent Binance Pay merchant-wallet to the owner's Spot wallet transfer.

This is an internal Binance wallet transfer only (TO_MAIN), not an external
withdrawal. It is disabled unless BINANCE_PAY_AUTO_TRANSFER_TO_SPOT=true.
"""
from __future__ import annotations

import os
import re
import sqlite3
from decimal import Decimal
from typing import Any

from omega import binance_pay

TRANSFER_PATH = "/binancepay/openapi/wallet/transfer"
QUERY_PATH = "/binancepay/openapi/wallet/transfer/query"
TRADE_NO_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")


def _enabled() -> bool:
    return os.environ.get("BINANCE_PAY_AUTO_TRANSFER_TO_SPOT", "").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _db() -> sqlite3.Connection:
    db = binance_pay._connect()
    db.execute("""
        CREATE TABLE IF NOT EXISTS binance_pay_transfers (
            request_id TEXT PRIMARY KEY,
            merchant_trade_no TEXT NOT NULL UNIQUE,
            amount TEXT NOT NULL,
            currency TEXT NOT NULL,
            state TEXT NOT NULL,
            response_json TEXT,
            updated_at INTEGER NOT NULL
        )
    """)
    db.commit()
    return db


def _save(request_id: str, trade_no: str, amount: str, currency: str,
          state: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    import json
    import time
    with _db() as db:
        db.execute(
            """INSERT INTO binance_pay_transfers
               (request_id, merchant_trade_no, amount, currency, state, response_json, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(request_id) DO UPDATE SET
                 state=excluded.state, response_json=excluded.response_json,
                 updated_at=excluded.updated_at""",
            (request_id, trade_no, amount, currency, state,
             json.dumps(data, separators=(",", ":")) if data is not None else None,
             int(time.time())),
        )
    return {"request_id": request_id, "merchant_trade_no": trade_no,
            "amount": amount, "currency": currency, "state": state}


def _existing(request_id: str) -> dict[str, Any] | None:
    with _db() as db:
        row = db.execute(
            """SELECT request_id, merchant_trade_no, amount, currency, state
               FROM binance_pay_transfers WHERE request_id=?""", (request_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def _query(request_id: str) -> dict[str, Any] | None:
    result = binance_pay._post_api(QUERY_PATH, {"tranId": request_id},
                                   *binance_pay._config()[:2])
    data = result.get("data")
    return data if isinstance(data, dict) else None


def transfer_paid_payment_to_spot(merchant_trade_no: str) -> dict[str, Any]:
    """Move exactly one verified paid merchant order into the same account's Spot wallet.

    The merchantTradeNo is also Binance's idempotent requestId. Unknown network
    outcomes remain SUBMITTING and are queried before any resubmission.
    """
    if not _enabled():
        return {"state": "DISABLED"}
    if not isinstance(merchant_trade_no, str) or not TRADE_NO_RE.fullmatch(merchant_trade_no):
        raise binance_pay.BinancePayError("BINANCE_TRANSFER_INVALID_ORDER")
    payment = binance_pay.get_payment(merchant_trade_no)
    if payment is None or payment.get("state") != "PAID":
        raise binance_pay.BinancePayError("BINANCE_TRANSFER_PAYMENT_NOT_CONFIRMED")
    amount = str(payment["amount"])
    currency = str(payment["currency"]).upper()
    if Decimal(amount) <= 0 or not re.fullmatch(r"[A-Z0-9]{2,12}", currency):
        raise binance_pay.BinancePayError("BINANCE_TRANSFER_INVALID_PAYMENT")
    request_id = merchant_trade_no[:32]
    existing = _existing(request_id)
    if existing and existing["state"] == "SUCCESS":
        return existing

    # Resolve uncertain previous attempts before considering a new request.
    if existing and existing["state"] in {"SUBMITTING", "PROCESS"}:
        remote = _query(request_id)
        remote_state = str((remote or {}).get("status", "")).upper()
        if remote_state == "SUCCESS":
            return _save(request_id, merchant_trade_no, amount, currency, "SUCCESS", remote)
        if remote_state == "PROCESS":
            return _save(request_id, merchant_trade_no, amount, currency, "PROCESS", remote)
        if remote_state == "FAILURE":
            return _save(request_id, merchant_trade_no, amount, currency, "FAILURE", remote)
        # No transfer record at Binance: safe to submit the same idempotent request.

    _save(request_id, merchant_trade_no, amount, currency, "SUBMITTING")
    result = binance_pay._post_api(
        TRANSFER_PATH,
        {"requestId": request_id, "currency": currency,
         "amount": amount, "transferType": "TO_MAIN"},
        *binance_pay._config()[:2],
    )
    data = result.get("data")
    if not isinstance(data, dict):
        raise binance_pay.BinancePayError("BINANCE_TRANSFER_INVALID_RESPONSE")
    remote_state = str(data.get("status", "")).upper()
    if (str(data.get("tranId", "")) != request_id
            or str(data.get("currency", "")).upper() != currency
            or Decimal(str(data.get("amount", "0"))) != Decimal(amount)
            or data.get("transferType") != "TO_MAIN"):
        raise binance_pay.BinancePayError("BINANCE_TRANSFER_RESPONSE_MISMATCH")
    if remote_state not in {"SUCCESS", "PROCESS", "FAILURE"}:
        raise binance_pay.BinancePayError("BINANCE_TRANSFER_INVALID_STATE")
    return _save(request_id, merchant_trade_no, amount, currency, remote_state, data)
