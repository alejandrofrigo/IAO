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
    raw_amount = item.get("amount")
    if raw_amount is None:
        raw_amount = item.get("transferAmount")
    raw_currency = item.get("currency")
    raw_status = item.get("status")
    if (not isinstance(item.get("receiver"), str)
            or not isinstance(item.get("receiveType"), str)
            or not isinstance(item.get("transferMethod"), str)
            or not isinstance(raw_currency, str)
            or raw_amount is None
            or not isinstance(raw_status, str)):
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_FIELDS_MISSING")
    try:
        queried_amount = Decimal(str(raw_amount))
        expected_amount = Decimal(expected["amount"])
    except Exception:
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_AMOUNT_INVALID") from None
    if (item["receiver"].lower() != expected["recipient"]
            or item["receiveType"].upper() != "EMAIL"
            or item["transferMethod"].upper() != "SPOT_WALLET"
            or raw_currency.upper() != expected["currency"]
            or queried_amount != expected_amount):
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_MISMATCH")
    item_status = raw_status.upper()
    allowed = {"SUCCESS", "PROCESSING", "ACCEPTED", "FAILED", "CANCELED"}
    if item_status not in allowed:
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_STATE_INVALID")
    if batch_status not in allowed | {"PART_SUCCESS"}:
        raise binance_pay.BinancePayError("BINANCE_PAYOUT_QUERY_BATCH_STATE_INVALID")
    # For a single-recipient batch, completion requires BOTH levels to agree.
    # PART_SUCCESS is never treated as a completed payout.
    if item_status == "SUCCESS" and batch_status != "SUCCESS":
        state = "PART_SUCCESS" if batch_status == "PART_SUCCESS" else "PROCESSING"
    elif batch_status == "SUCCESS" and item_status != "SUCCESS":
        state = item_status
    else:
        state = item_status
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
        if existing["state"] in {"SUCCESS", "FAILED", "CANCELED"}:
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
