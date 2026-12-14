from __future__ import annotations

import json
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from omega import binance_pay


def configure(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BINANCE_PAY_SECRET_KEY", "test-secret")
    monkeypatch.setenv("BINANCE_PAY_CERT_SN", "merchant-cert-serial")
    monkeypatch.setenv(
        "BINANCE_PAY_WEBHOOK_URL", "https://payments.example.invalid/v1/payments/binance/webhook"
    )


def test_order_creation_uses_v3_and_persists_checkout(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return json.dumps({
                "status": "SUCCESS",
                "code": "000000",
                "data": {
                    "prepayId": "123456789",
                    "checkoutUrl": "https://pay.binance.com/checkout/test",
                    "expireTime": 1900000000000,
                },
            }).encode()

    def fake_urlopen(request, timeout):
        assert request.full_url.endswith("/binancepay/openapi/v3/order")
        assert timeout == 15
        body = request.data.decode()
        payload = json.loads(body)
        assert payload["currency"] == "USDT"
        assert isinstance(payload["goodsDetails"], list)
        assert payload["goodsDetails"][0]["goodsType"] == "02"
        expected = binance_pay._request_signature(
            request.get_header("Binancepay-timestamp"),
            request.get_header("Binancepay-nonce"),
            body,
            "test-secret",
        )
        assert request.get_header("Binancepay-signature") == expected
        return Response()

    monkeypatch.setattr(binance_pay.urllib.request, "urlopen", fake_urlopen)
    result = binance_pay.create_order("12.50", "IAOGPT research report", "Digital service")

    assert result["state"] == "PENDING"
    assert result["checkout_url"] == "https://pay.binance.com/checkout/test"
    saved = binance_pay.get_payment(result["merchant_trade_no"])
    assert saved is not None
    assert saved["amount"] == "12.50"
    assert saved["state"] == "PENDING"


def _signed_webhook(private_key, payload):
    body = json.dumps(payload, separators=(",", ":"))
    timestamp = str(int(time.time() * 1000))
    nonce = "n" * 32
    signed = f"{timestamp}\n{nonce}\n{body}\n".encode()
    signature = private_key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    headers = {
        "BinancePay-Timestamp": timestamp,
        "BinancePay-Nonce": nonce,
        "BinancePay-Certificate-SN-New": "A" * 32,
        "BinancePay-Signature-New": __import__("base64").b64encode(signature).decode(),
    }
    return body.encode(), headers


def test_signed_success_callback_confirms_matching_order(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)
    trade_no = "a" * 32
    with binance_pay._connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, created_at)
               VALUES (?, ?, ?, ?, 'PENDING', ?)""",
            (trade_no, "5.25", "USDT", "IAOGPT task", int(time.time())),
        )
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    monkeypatch.setattr(
        binance_pay, "_public_key_for_serial", lambda _kind, _serial: public_pem
    )
    body, headers = _signed_webhook(private_key, {
        "bizType": "PAY",
        "bizId": "123",
        "bizStatus": "PAY_SUCCESS",
        "data": json.dumps({
            "merchantTradeNo": trade_no, "totalFee": 5.25, "currency": "USDT",
            "transactionId": "tx-001",
        }, separators=(",", ":")),
    })

    payload = binance_pay.verify_notification(body, headers)
    result = binance_pay.accept_notification(payload)
    assert result["state"] == "PAID"
    assert binance_pay.get_payment(trade_no)["state"] == "PAID"


def test_invalid_signature_is_rejected(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    monkeypatch.setattr(
        binance_pay, "_public_key_for_serial", lambda _kind, _serial: public_pem
    )
    body = b'{"bizType":"PAY","bizStatus":"PAY_SUCCESS","data":"{}"}'
    timestamp = str(int(time.time() * 1000))
    headers = {
        "BinancePay-Timestamp": timestamp,
        "BinancePay-Nonce": "n" * 32,
        "BinancePay-Certificate-SN-New": "A" * 32,
        "BinancePay-Signature-New": "invalid",
    }
    with pytest.raises(binance_pay.BinancePayError, match="INVALID_NOTIFICATION_SIGNATURE"):
        binance_pay.verify_notification(body, headers)


def test_amount_mismatch_never_marks_payment_paid(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)
    trade_no = "b" * 32
    with binance_pay._connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, created_at)
               VALUES (?, ?, ?, ?, 'PENDING', ?)""",
            (trade_no, "5.25", "USDT", "IAOGPT task", int(time.time())),
        )
    with pytest.raises(binance_pay.BinancePayError, match="PAYMENT_MISMATCH"):
        binance_pay.accept_notification({
            "bizType": "PAY", "bizStatus": "PAY_SUCCESS",
            "data": json.dumps({
                "merchantTradeNo": trade_no, "totalFee": "50.25", "currency": "USDT",
            }),
        })
    assert binance_pay.get_payment(trade_no)["state"] == "PENDING"


def test_missing_credentials_fail_closed(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    for name in ("BINANCE_PAY_SECRET_KEY", "BINANCE_PAY_CERT_SN", "BINANCE_PAY_WEBHOOK_URL"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(binance_pay.BinancePayError, match="NOT_CONFIGURED"):
        binance_pay.create_order("1.00", "IAOGPT task")


def test_invalid_amount_is_rejected_before_network(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)
    with pytest.raises(binance_pay.BinancePayError, match="INVALID_PAYMENT_AMOUNT"):
        binance_pay.create_order("-1", "IAOGPT task")
    with pytest.raises(binance_pay.BinancePayError, match="INVALID_PAYMENT_AMOUNT"):
        binance_pay.create_order("0.000000001", "IAOGPT task")


def test_pending_order_reconciles_against_binance_query(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)
    trade_no = "c" * 32
    with binance_pay._connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, created_at)
               VALUES (?, ?, ?, ?, 'PENDING', ?)""",
            (trade_no, "7.00", "USDT", "IAOGPT task", int(time.time())),
        )

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _limit):
            return json.dumps({
                "status": "SUCCESS", "code": "000000",
                "data": {
                    "status": "PAID", "orderAmount": "7.00", "currency": "USDT",
                    "transactionId": "tx-reconciled",
                },
            }).encode()

    def fake_urlopen(request, timeout):
        assert request.full_url.endswith("/binancepay/openapi/v2/order/query")
        assert json.loads(request.data.decode()) == {"merchantTradeNo": trade_no}
        return Response()

    monkeypatch.setattr(binance_pay.urllib.request, "urlopen", fake_urlopen)
    result = binance_pay.reconcile_payment(trade_no)
    assert result is not None
    assert result["state"] == "PAID"
    assert result["transaction_id"] == "tx-reconciled"
