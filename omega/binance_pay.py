"""Binance Pay v3 checkout and signed webhook reconciliation.

Merchant credentials are runtime-only. This integration collects payments only:
it does not trade, transfer, or withdraw funds.
"""
from __future__ import annotations

import base64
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

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

API_HOST = "https://bpay.binanceapi.com"
ORDER_PATH = "/binancepay/openapi/v3/order"
TRADE_NO_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")
CERT_SERIAL_RE = re.compile(r"^[A-F0-9]{32}$")


class BinancePayError(RuntimeError):
    """Safe integration error without credentials or upstream payloads."""


def _config() -> tuple[str, str, str]:
    secret = os.environ.get("BINANCE_PAY_SECRET_KEY", "").strip()
    cert_sn = os.environ.get("BINANCE_PAY_CERT_SN", "").strip()
    webhook = os.environ.get("BINANCE_PAY_WEBHOOK_URL", "").strip()
    if not all((secret, cert_sn, webhook)):
        raise BinancePayError("BINANCE_PAY_NOT_CONFIGURED")
    if not webhook.startswith("https://") or len(webhook) > 256:
        raise BinancePayError("BINANCE_PAY_WEBHOOK_URL_INVALID")
    return secret, cert_sn, webhook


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
    db.execute("""
        CREATE TABLE IF NOT EXISTS certificate_cache (
            cache_kind TEXT NOT NULL,
            cert_serial TEXT NOT NULL,
            cert_public TEXT NOT NULL,
            refreshed_at INTEGER NOT NULL,
            PRIMARY KEY (cache_kind, cert_serial)
        )
    """)
    db.commit()
    return db


def _request_signature(timestamp: str, nonce: str, body: str, secret: str) -> str:
    payload = f"{timestamp}\n{nonce}\n{body}\n".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), payload, hashlib.sha512).hexdigest().upper()


def _signed_headers(body: str, secret: str, cert_sn: str) -> dict[str, str]:
    timestamp = str(int(time.time() * 1000))
    nonce = secrets.token_hex(16)
    return {
        "Content-Type": "application/json",
        "BinancePay-Timestamp": timestamp,
        "BinancePay-Nonce": nonce,
        "BinancePay-Certificate-SN": cert_sn,
        "BinancePay-Signature": _request_signature(timestamp, nonce, body, secret),
    }


def _post_api(path: str, payload: dict[str, Any], secret: str, cert_sn: str) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    request = urllib.request.Request(
        API_HOST + path,
        data=body.encode("utf-8"),
        headers=_signed_headers(body, secret, cert_sn),
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            result = json.loads(response.read(256_000).decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError):
        raise BinancePayError("BINANCE_PAY_UPSTREAM_UNAVAILABLE") from None
    if not isinstance(result, dict):
        raise BinancePayError("BINANCE_PAY_INVALID_RESPONSE")
    status = result.get("status")
    code = result.get("code")
    # Binance may acknowledge a repeated idempotent wallet transfer with
    # REPEAT_REQ_SUCCESS / 000001 and return the original transfer result.
    # Preserve the response so the caller can validate the original tranId,
    # amount, currency and transferType before recording success.
    if not (
        (status == "SUCCESS" and code == "000000")
        or (status == "REPEAT_REQ_SUCCESS" and code == "000001"
            and isinstance(result.get("data"), dict))
    ):
        raise BinancePayError("BINANCE_PAY_UPSTREAM_REJECTED")
    return result


def create_catalog_order(product_id: str) -> dict[str, Any]:
    """Create checkout for an allowlisted catalog item using server-only pricing."""
    catalog = {
        "repo_audit": (
            "IAO_BINANCE_PRICE_REPO_AUDIT_USDT",
            "Repository technical audit",
            "Review of one public repository or supplied ZIP up to 20 MB.",
        ),
        "api_testing": (
            "IAO_BINANCE_PRICE_API_TESTING_USDT",
            "API testing",
            "Basic test pass for up to five documented API endpoints.",
        ),
        "csv_cleaning": (
            "IAO_BINANCE_PRICE_CSV_CLEANING_USDT",
            "CSV cleaning",
            "Cleaning of one CSV file up to ten thousand rows.",
        ),
    }
    if not isinstance(product_id, str) or product_id not in catalog:
        raise BinancePayError("PAYMENT_PRODUCT_NOT_ALLOWED")
    price_key, product_name, detail = catalog[product_id]
    amount = os.environ.get(price_key, "").strip()
    if not amount:
        raise BinancePayError("PAYMENT_PRODUCT_NOT_PRICED")
    return create_order(amount, product_name, detail)


def create_order(amount: str, product_name: str, product_detail: str = "") -> dict[str, Any]:
    """Create one Binance Pay v3 hosted checkout."""
    secret, cert_sn, webhook = _config()
    try:
        value = Decimal(amount)
    except (InvalidOperation, TypeError):
        raise BinancePayError("INVALID_PAYMENT_AMOUNT") from None
    if not value.is_finite() or value <= 0 or value.as_tuple().exponent < -8:
        raise BinancePayError("INVALID_PAYMENT_AMOUNT")
    name = re.sub(r"[^A-Za-z0-9 -]", "", " ".join(str(product_name).split()))[:120].strip()
    detail = " ".join(str(product_detail).split())[:240]
    if not name or any(ord(char) < 32 for char in name):
        raise BinancePayError("INVALID_PRODUCT_NAME")

    trade_no = secrets.token_hex(16)
    currency = os.environ.get("BINANCE_PAY_CURRENCY", "USDT").strip().upper()
    if not re.fullmatch(r"[A-Z0-9]{2,12}", currency):
        raise BinancePayError("INVALID_BINANCE_PAY_CURRENCY")
    terminal = os.environ.get("BINANCE_PAY_TERMINAL_TYPE", "WEB").strip().upper()
    if terminal not in {"WEB", "APP", "WAP", "MINI_PROGRAM", "OTHERS"}:
        raise BinancePayError("INVALID_BINANCE_PAY_TERMINAL_TYPE")
    description = detail or name
    payload: dict[str, Any] = {
        "env": {"terminalType": terminal},
        "merchantTradeNo": trade_no,
        "orderAmount": format(value, "f"),
        "currency": currency,
        "description": description,
        "goodsDetails": [{
            "goodsType": "02",
            "goodsCategory": "Z000",
            "referenceGoodsId": trade_no,
            "goodsName": name,
            "goodsDetail": detail or name,
        }],
        "webhookUrl": webhook,
    }
    return_url = os.environ.get("BINANCE_PAY_RETURN_URL", "").strip()
    if return_url:
        if not return_url.startswith("https://") or len(return_url) > 256:
            raise BinancePayError("BINANCE_PAY_RETURN_URL_INVALID")
        payload["returnUrl"] = return_url
    result = _post_api(ORDER_PATH, payload, secret, cert_sn)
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


def _refresh_certificates(cache_kind: str) -> None:
    secret, cert_sn, _ = _config()
    path = (
        "/binancepay/openapi/certificates-new"
        if cache_kind == "new" else "/binancepay/openapi/certificates"
    )
    result = _post_api(path, {}, secret, cert_sn)
    certificates = result.get("data")
    if not isinstance(certificates, list):
        raise BinancePayError("BINANCE_PAY_CERTIFICATE_LIST_INVALID")
    refreshed_at = int(time.time())
    validated: list[tuple[str, str]] = []
    for item in certificates:
        if not isinstance(item, dict):
            continue
        serial, public_key = item.get("certSerial"), item.get("certPublic")
        if (isinstance(serial, str) and isinstance(public_key, str)
                and (cache_kind == "legacy" or CERT_SERIAL_RE.fullmatch(serial))):
            validated.append((serial, public_key))
    with _connect() as db:
        db.execute("DELETE FROM certificate_cache WHERE cache_kind=?", (cache_kind,))
        db.executemany(
            """INSERT INTO certificate_cache
               (cache_kind, cert_serial, cert_public, refreshed_at)
               VALUES (?, ?, ?, ?)""",
            [(cache_kind, serial, public_key, refreshed_at)
             for serial, public_key in validated],
        )
        # Store refresh time even when Binance has not enabled the new certificate.
        db.execute(
            """INSERT OR REPLACE INTO certificate_cache
               (cache_kind, cert_serial, cert_public, refreshed_at)
               VALUES (?, '__REFRESHED__', '', ?)""",
            (cache_kind, refreshed_at),
        )


def _public_key_for_serial(cache_kind: str, serial: str) -> str:
    now = int(time.time())
    with _connect() as db:
        row = db.execute(
            """SELECT cert_public, refreshed_at FROM certificate_cache
               WHERE cache_kind=? AND cert_serial=?""",
            (cache_kind, serial),
        ).fetchone()
        refresh = db.execute(
            """SELECT refreshed_at FROM certificate_cache
               WHERE cache_kind=? AND cert_serial='__REFRESHED__'""",
            (cache_kind,),
        ).fetchone()
    refreshed_at = int(refresh["refreshed_at"]) if refresh else 0
    if row is not None and now - refreshed_at < 86_400:
        return str(row["cert_public"])
    if row is None and refreshed_at and now - refreshed_at < 60:
        raise BinancePayError("BINANCE_PAY_UNKNOWN_CERTIFICATE")
    _refresh_certificates(cache_kind)
    with _connect() as db:
        row = db.execute(
            """SELECT cert_public FROM certificate_cache
               WHERE cache_kind=? AND cert_serial=?""",
            (cache_kind, serial),
        ).fetchone()
    if row is None:
        raise BinancePayError("BINANCE_PAY_UNKNOWN_CERTIFICATE")
    return str(row["cert_public"])


def verify_notification(raw_body: bytes, headers: dict[str, str]) -> dict[str, Any]:
    """Verify Binance's RSA webhook signature with a dynamically fetched certificate."""
    # Fail closed on missing merchant configuration before parsing callback headers.
    _config()
    normalized = {key.lower(): value for key, value in headers.items()}
    timestamp = normalized.get("binancepay-timestamp", "")
    nonce = normalized.get("binancepay-nonce", "")
    new_serial = normalized.get("binancepay-certificate-sn-new", "")
    new_signature = normalized.get("binancepay-signature-new", "")
    legacy_serial = normalized.get("binancepay-certificate-sn", "")
    legacy_signature = normalized.get("binancepay-signature", "")
    if not timestamp.isdigit() or len(nonce) != 32:
        raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_HEADERS")
    if abs(int(time.time() * 1000) - int(timestamp)) > 86_400_000:
        raise BinancePayError("BINANCE_PAY_STALE_NOTIFICATION")
    if new_serial or new_signature:
        if not new_serial or not new_signature or not CERT_SERIAL_RE.fullmatch(new_serial):
            raise BinancePayError("BINANCE_PAY_INVALID_NEW_SIGNATURE_HEADERS")
        serial, signature, cache_kind = new_serial, new_signature, "new"
    else:
        if not legacy_serial or not legacy_signature:
            raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_HEADERS")
        serial, signature, cache_kind = legacy_serial, legacy_signature, "legacy"
    try:
        body = raw_body.decode("utf-8")
        payload = json.loads(body)
        public_key_pem = _public_key_for_serial(cache_kind, serial)
        public_key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
        signed = f"{timestamp}\n{nonce}\n{body}\n".encode("utf-8")
        public_key.verify(
            base64.b64decode(signature, validate=True),
            signed,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except BinancePayError:
        raise
    except Exception:
        raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_SIGNATURE") from None
    if not isinstance(payload, dict):
        raise BinancePayError("BINANCE_PAY_INVALID_NOTIFICATION_BODY")
    return payload


def accept_notification(payload: dict[str, Any]) -> dict[str, Any]:
    """Record a signed successful payment matching the stored order amount/currency."""
    if payload.get("bizType") != "PAY":
        return {"accepted": True, "state": "IGNORED_NON_PAYMENT"}
    status = payload.get("bizStatus")
    raw_data = payload.get("data")
    if isinstance(raw_data, str):
        try:
            data = json.loads(raw_data)
        except ValueError:
            raise BinancePayError("BINANCE_PAY_NOTIFICATION_DATA_INVALID") from None
    else:
        data = raw_data
    if not isinstance(data, dict):
        raise BinancePayError("BINANCE_PAY_NOTIFICATION_DATA_INVALID")
    trade_no = data.get("merchantTradeNo")
    if not isinstance(trade_no, str) or not TRADE_NO_RE.fullmatch(trade_no):
        raise BinancePayError("BINANCE_PAY_NOTIFICATION_ORDER_INVALID")
    if status != "PAY_SUCCESS":
        return {"accepted": True, "state": "IGNORED_NON_SUCCESS"}
    amount, currency = data.get("totalFee"), data.get("currency")
    transaction_id = data.get("transactionId")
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
    payout = None
    if os.environ.get("BINANCE_PAY_AUTO_PAYOUT_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}:
        from omega.binance_payout import payout_paid_payment_to_owner
        payout = payout_paid_payment_to_owner(trade_no)
    result = {"accepted": True, "state": "PAID", "merchant_trade_no": trade_no}
    if payout is not None:
        result["payout"] = payout
    return result


def reconcile_payment(trade_no: str) -> dict[str, Any] | None:
    """Query Binance directly and reconcile a locally pending order."""
    if not TRADE_NO_RE.fullmatch(trade_no):
        return None
    local = get_payment(trade_no)
    if local is None or local["state"] == "PAID":
        return local
    secret, cert_sn, _ = _config()
    result = _post_api(
        "/binancepay/openapi/v2/order/query",
        {"merchantTradeNo": trade_no},
        secret,
        cert_sn,
    )
    remote = result.get("data")
    if not isinstance(remote, dict):
        raise BinancePayError("BINANCE_PAY_QUERY_INVALID_RESPONSE")
    status = remote.get("status")
    if status == "PAID":
        try:
            remote_amount = Decimal(str(remote.get("orderAmount")))
        except InvalidOperation:
            raise BinancePayError("BINANCE_PAY_QUERY_AMOUNT_INVALID") from None
        if (remote_amount != Decimal(local["amount"])
                or str(remote.get("currency", "")).upper() != local["currency"]):
            raise BinancePayError("BINANCE_PAY_QUERY_PAYMENT_MISMATCH")
        with _connect() as db:
            db.execute(
                """UPDATE payments SET state='PAID', paid_at=?, transaction_id=?
                   WHERE merchant_trade_no=? AND state='PENDING'""",
                (int(time.time()), str(remote.get("transactionId") or "")[:64], trade_no),
            )
        refreshed = get_payment(trade_no)
        if os.environ.get("BINANCE_PAY_AUTO_PAYOUT_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}:
            from omega.binance_payout import payout_paid_payment_to_owner
            payout_paid_payment_to_owner(trade_no)
        return refreshed
    return local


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
