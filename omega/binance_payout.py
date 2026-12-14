"""Idempotent Binance Pay Batch Payout to the owner's Binance account."""
from __future__ import annotations

import os
import re
import time
import json
from decimal import Decimal
from typing import Any

from omega import binance_pay

PAYOUT_PATH = "/binancepay/openapi/payout/transfer"
QUERY_PATH = "/binancepay/openapi/payout/query"
OWNER_EMAIL = "alejandrofrigo@gmail.com"
TRADE_NO_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")


def _enabled() -> bool:
    return os.environ.get("BINANCE_PAY_AUTO_PAYOUT_ENABLED", "").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _recipient() -> str:
    value = os.environ.get("BINANCE_PAY_PAYOUT_EMAIL", OWNER_EMAIL).strip().lower()
    if value != OWNER_EMAIL:
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_RECIPIENT_MISMATCH")
    return value


def _db():
    db = binance_pay._connect()
    db.execute("""
        CREATE TABLE IF NOT EXISTS binance_pay_payouts (
            request_id TEXT PRIMARY KEY,
            merchant_trade_no TEXT NOT NULL UNIQUE,
            recipient TEXT NOT NULL,
            amount TEXT NOT NULL,
            currency TEXT NOT NULL,
            state TEXT NOT NULL,
            response_json TEXT,
            updated_at INTEGER NOT NULL
        )
    """)
    db.commit()
    return db


def _save(request_id: str, trade_no: str, recipient: str, amount: str,
          currency: str, state: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    with _db() as db:
        db.execute(
            """INSERT INTO binance_pay_payouts
               (request_id, merchant_trade_no, recipient, amount, currency, state, response_json, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(request_id) DO UPDATE SET
                 state=excluded.state, response_json=excluded.response_json,
                 updated_at=excluded.updated_at""",
            (request_id, trade_no, recipient, amount, currency, state,
             json.dumps(data, separators=(",", ":")) if data is not None else None,
             int(time.time())),
        )
    return {"request_id": request_id, "merchant_trade_no": trade_no,
            "recipient": recipient, "amount": amount, "currency": currency, "state": state}


def _existing(request_id: str) -> dict[str, Any] | None:
    with _db() as db:
        row = db.execute(
            """SELECT request_id, merchant_trade_no, recipient, amount, currency, state
               FROM binance_pay_payouts WHERE request_id=?""", (request_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def _query(request_id: str, expected: dict[str, Any]) -> dict[str, Any] | None:
    result = binance_pay._post_api(QUERY_PATH, {"requestId": request_id},
                                   *binance_pay._config()[:2])
    data = result.get("data")
    if not isinstance(data, dict):
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_INVALID")
    batch_status = str(data.get("batchStatus", "")).upper()
    details = data.get("transferDetailList")
    if not isinstance(details, list) or not details:
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_DETAILS_MISSING")
    matched = [item for item in details if isinstance(item, dict)
               and item.get("merchantSendId") == request_id]
    if len(matched) != 1:
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_ID_MISMATCH")
    item = matched[0]
    if (str(item.get("receiver", "")).lower() != expected["recipient"]
            or str(item.get("receiveType", "")).upper() != "EMAIL"
            or str(item.get("transferMethod", "")).upper() != "SPOT_WALLET"
            or str(item.get("currency", expected["currency"])).upper() != expected["currency"]
            or Decimal(str(item.get("amount", item.get("transferAmount", "0")))) != Decimal(expected["amount"])):
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_MISMATCH")
    item_status = str(item.get("status", batch_status)).upper()
    if item_status in {"SUCCESS", "PROCESSING", "ACCEPTED", "FAILED", "CANCELED"}:
        state = item_status
    elif batch_status in {"SUCCESS", "PROCESSING", "ACCEPTED", "FAILED", "CANCELED", "PART_SUCCESS"}:
        state = batch_status
    else:
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_STATE_INVALID")
    return _save(request_id, expected["merchant_trade_no"], expected["recipient"],
                 expected["amount"], expected["currency"], state, data)


def payout_paid_payment_to_owner(merchant_trade_no: str) -> dict[str, Any]:
    """Pay only the exact amount of one locally confirmed, successful customer payment."""
    if not _enabled():
        return {"state": "DISABLED"}
    if not isinstance(merchant_trade_no, str) or not TRADE_NO_RE.fullmatch(merchant_trade_no):
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_INVALID_ORDER")
    payment = binance_pay.get_payment(merchant_trade_no)
    if payment is None or payment.get("state") != "PAID":
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_PAYMENT_NOT_CONFIRMED")
    recipient = _recipient()
    amount = str(payment["amount"])
    currency = str(payment["currency"]).upper()
    if Decimal(amount) <= 0 or not re.fullmatch(r"[A-Z0-9]{2,12}", currency):
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_INVALID_PAYMENT")

    request_id = merchant_trade_no[:32]
    expected = {"merchant_trade_no": merchant_trade_no, "recipient": recipient,
                "amount": amount, "currency": currency}
    existing = _existing(request_id)
    if existing:
        if any(existing[key] != expected[key] for key in ("merchant_trade_no", "recipient", "amount", "currency")):
            raise binance_pay.BinancePayError("BINANCE_PAYOUT_IDEMPOTENCY_CONFLICT")
        if existing["state"] in {"SUCCESS", "FAILED", "CANCELED", "PART_SUCCESS"}:
            return existing
        try:
            return _query(request_id, expected) or existing
        except binance_pay.BinancePayError:
            # Unknown outcome: never create a second payout automatically.
            return {**existing, "state": "QUERY_REQUIRED"}

    _save(request_id, merchant_trade_no, recipient, amount, currency, "SUBMITTING")
    payload = {
        "requestId": request_id,
        "batchName": "IAOGPT settlement",
        "currency": currency,
        "totalAmount": amount,
        "totalNumber": 1,
        "bizScene": "SETTLEMENT",
        "transferDetailList": [{
            "merchantSendId": request_id,
            "transferAmount": amount,
            "receiveType": "EMAIL",
            "transferMethod": "SPOT_WALLET",
            "receiver": recipient,
            "remark": "IAOGPT verified customer payment",
        }],
    }
    result = binance_pay._post_api(PAYOUT_PATH, payload, *binance_pay._config()[:2])
    data = result.get("data")
    if (not isinstance(data, dict) or data.get("requestId") != request_id
            or str(data.get("status", "")).upper() != "ACCEPTED"):
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_INVALID_ACCEPTANCE")
    return _save(request_id, merchant_trade_no, recipient, amount, currency, "ACCEPTED", data)
