"""Binance Pay v2 checkout integration.

Runtime-only credentials; no trading, withdrawals, or secret persistence.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.request
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

API_HOST = "https://bpay.binanceapi.com"
ORDER_PATH = "/binancepay/openapi/v2/order"
TRADE_NO_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")


class BinancePayError(RuntimeError):
    """Safe integration error without credentials or upstream payloads."""


def _config() -> tuple[str, str, str, str]:
    api_key = os.environ.get("BINANCE_PAY_API_KEY", "").strip()
    secret = os.environ.get("BINANCE_PAY_SECRET_KEY", "").strip()
    cert_sn = os.environ.get("BINANCE_PAY_CERT_SN", "").strip()
    webhook = os.environ.get("BINANCE_PAY_WEBHOOK_URL", "").strip()
    if not all((api_key, secret, cert_sn, webhook)):
        raise BinancePayError("BINANCE_PAY_NOT_CONFIGURED")
    if not webhook.startswith("https://") or len(webhook) > 256:
        raise BinancePayError("BINANCE_PAY_WEBHOOK_URL_INVALID")
    return api_key, secret, cert_sn, webhook


def _connect() -> sqlite3.Connection:
    path = Path(os.environ.get("IAO_STATE_DIR", ".state")) / "binance-pay.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("""
        CREATE TABLE IF NOT EXISTS payments (
            merchant_trade_no TEXT PRIMARY KEY,
            amount TEXT NOT NULL,
            currency TEXT NOT NULL,
            product_name TEXT NOT NULL,
            state TEXT NOT NULL,
            prepay_id TEXT,
            checkout_url TEXT,
            created_at INTEGER NOT NULL,
            paid_at INTEGER,
            transaction_id TEXT
        )
    """)
    db.commit()
    return db


def _signature(timestamp: str, nonce: str, body: str, secret: str) -> str:
    payload = f"{timestamp}\n{nonce}\n{body}\n".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha512).hexdigest().upper()


def _signed_headers(body: str, api_key: str, secret: str, cert_sn: str) -> dict[str, str]:
    timestamp = str(int(time.time() * 1000))
    nonce = secrets.token_hex(16)
    return {
        "Content-Type": "application/json",
        "BinancePay-Timestamp": timestamp,
        "BinancePay-Nonce": nonce,
        "BinancePay-Certificate-SN": cert_sn,
        "BinancePay-Signature": _signature(timestamp, nonce, body, secret),
    }


def create_order(amount: str, product_name: str, product_detail: str = "") -> dict[str, Any]:
    """Create one Binance Pay v2 hosted checkout."""
    api_key, secret, cert_sn, webhook = _config()
    try:
        value = Decimal(amount)
    except (InvalidOperation, TypeError):
        raise BinancePayError("INVALID_PAYMENT_AMOUNT") from None
    if not value.is_finite() or value <= 0 or value.as_tuple().exponent < -8:
        raise BinancePayError("INVALID_PAYMENT_AMOUNT")
    name = " ".join(str(product_name).split())[:120]
    detail = " ".join(str(product_detail).split())[:240]
    if not name or any(ord(char) < 32 for char in name):
        raise BinancePayError("INVALID_PRODUCT_NAME")

    trade_no = secrets.token_hex(16)
    currency = os.environ.get("BINANCE_PAY_CURRENCY", "USDT").strip().upper()
    if currency not in {"USDT", "BUSD", "MBOX"}:
        raise BinancePayError("UNSUPPORTED_BINANCE_PAY_CURRENCY")
    terminal = os.environ.get("BINANCE_PAY_TERMINAL_TYPE", "WEB").strip().upper()
    if terminal not in {"WEB", "APP", "WAP", "OTHERS"}:
        raise BinancePayError("INVALID_BINANCE_PAY_TERMINAL_TYPE")
    payload: dict[str, Any] = {
        "env": {"terminalType": terminal},
        "merchantTradeNo": trade_no,
        "orderAmount": format(value, "f"),
        "currency": currency,
        "goods": {
            "goodsType": "02",
            "goodsCategory": "Z000",
            "referenceGoodsId": trade_no,
            "goodsName": name,
            "goodsDetail": detail or name,
        },
        "webhookUrl": webhook,
    }
    return_url = os.environ.get("BINANCE_PAY_RETURN_URL", "").strip()
    if return_url:
        if not return_url.startswith("https://") or len(return_url) > 256:
            raise BinancePayError("BINANCE_PAY_RETURN_URL_INVALID")
        payload["returnUrl"] = return_url
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    headers = _signed_headers(body, api_key, secret, cert_sn)
    request = urllib.request.Request(
        API_HOST + ORDER_PATH, data=body.encode("utf-8"), headers=headers, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            result = json.loads(response.read(256_000).decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError):
        raise BinancePayError("BINANCE_PAY_UPSTREAM_UNAVAILABLE") from None
    if not isinstance(result, dict) or result.get("status") != "SUCCESS" or result.get("code") != "000000":
        raise BinancePayError("BINANCE_PAY_ORDER_REJECTED")
    data = result.get("data")
    if not isinstance(data, dict):
        raise BinancePayError("BINANCE_PAY_INVALID_RESPONSE")
    checkout = data.get("checkoutUrl")
    prepay = data.get("prepayId")
    if (not isinstance(checkout, str) or not checkout.startswith("https://pay.binance.com/")
            or not isinstance(prepay, str)):
        raise BinancePayError("BINANCE_PAY_INVALID_CHECKOUT")
    with _connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, prepay_id,
                checkout_url, created_at)
               VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?)""",
            (trade_no, format(value, "f"), currency, name, prepay, checkout, int(time.time())),
        )
    return {
        "merchant_trade_no": trade_no, "prepay_id": prepay,
        "amount": format(value, "f"), "currency": currency,
        "checkout_url": checkout, "expires_at_ms": data.get("expireTime"),
        "state": "PENDING",
    }


def verify_notification(raw_body: bytes, headers: dict[str, str]) -> dict[str, Any]:
    """Verify signed Binance callback using the configured merchant secret."""
    _, secret, cert_sn, _ = _config()
    normalized = {key.lower(): value for key, value in headers.items()}
    timestamp = normalized.get("binancepay-timestamp", "")
    nonce = normalized.get("binancepay-nonce", "")
    signature = normalized.get("binancepay-signature", "")
    callback_cert = normalized.get("binancepay-certificate-sn", "")
    if not timestamp.isdigit() or len(nonce) != 32 or callback_cert != cert_sn:
        raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_HEADERS")
    if abs(int(time.time() * 1000) - int(timestamp)) > 5 * 60 * 1000:
        raise BinancePayError("BINANCE_PAY_STALE_NOTIFICATION")
    try:
        body = raw_body.decode("utf-8")
        payload = json.loads(body)
    except (UnicodeDecodeError, ValueError):
        raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_BODY") from None
    expected = _signature(timestamp, nonce, body, secret)
    if not hmac.compare_digest(expected, signature.upper()):
        raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_SIGNATURE")
    if not isinstance(payload, dict):
        raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_BODY")
    return payload


def accept_notification(payload: dict[str, Any]) -> dict[str, Any]:
    """Record only a signed success matching the exact stored order amount/currency."""
    trade_no = payload.get("merchantTradeNo")
    status = payload.get("bizStatus", payload.get("status"))
    if not isinstance(trade_no, str) or not TRADE_NO_RE.fullmatch(trade_no):
        raise BinancePayError("BINANCE_PAY_NOTIFICATION_ORDER_INVALID")
    if status not in {"PAY_SUCCESS", "PAID"}:
        return {"accepted": True, "state": "IGNORED_NON_SUCCESS"}
    amount = payload.get("totalFee", payload.get("orderAmount"))
    currency = payload.get("currency")
    transaction_id = payload.get("transactionId")
    if not isinstance(amount, (str, int, float)) or not isinstance(currency, str):
        raise BinancePayError("BINANCE_PAY_NOTIFICATION_FIELDS_INVALID")
    try:
        paid_amount = Decimal(str(amount))
    except InvalidOperation:
        raise BinancePayError("BINANCE_PAY_NOTIFICATION_FIELDS_INVALID") from None
    with _connect() as db:
        row = db.execute(
            "SELECT amount, currency, state FROM payments WHERE merchant_trade_no=?",
            (trade_no,),
        ).fetchone()
        if row is None:
            raise BinancePayError("BINANCE_PAY_UNKNOWN_ORDER")
        if paid_amount != Decimal(row["amount"]) or currency.upper() != row["currency"]:
            raise BinancePayError("BINANCE_PAY_PAYMENT_MISMATCH")
        if row["state"] != "PAID":
            db.execute(
                """UPDATE payments SET state='PAID', paid_at=?, transaction_id=?
                   WHERE merchant_trade_no=? AND state='PENDING'""",
                (int(time.time()), str(transaction_id or "")[:64], trade_no),
            )
    return {"accepted": True, "state": "PAID", "merchant_trade_no": trade_no}


def get_payment(trade_no: str) -> dict[str, Any] | None:
    if not TRADE_NO_RE.fullmatch(trade_no):
        return None
    with _connect() as db:
        row = db.execute(
            """SELECT merchant_trade_no, amount, currency, product_name, state,
                      prepay_id, checkout_url, created_at, paid_at, transaction_id
               FROM payments WHERE merchant_trade_no=?""",
            (trade_no,),
        ).fetchone()
    return dict(row) if row is not None else None
