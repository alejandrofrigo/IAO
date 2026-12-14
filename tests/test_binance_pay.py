from __future__ import annotations

import json
import time

import pytest

from omega import binance_pay


def configure(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BINANCE_PAY_API_KEY", "test-api-key")
    monkeypatch.setenv("BINANCE_PAY_SECRET_KEY", "test-secret")
    monkeypatch.setenv("BINANCE_PAY_CERT_SN", "test-cert")
    monkeypatch.setenv(
        "BINANCE_PAY_WEBHOOK_URL", "https://payments.example.invalid/v1/payments/binance/webhook"
    )


def test_order_creation_uses_v2_and_persists_checkout(monkeypatch, tmp_path):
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
        assert request.full_url.endswith("/binancepay/openapi/v2/order")
        assert timeout == 15
        body = request.data.decode()
        payload = json.loads(body)
        assert payload["currency"] == "USDT"
        assert payload["goods"]["goodsType"] == "02"
        expected = binance_pay._signature(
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

    body = json.dumps({
        "merchantTradeNo": trade_no,
        "bizStatus": "PAY_SUCCESS",
        "totalFee": "5.25",
        "currency": "USDT",
        "transactionId": "tx-001",
    }, separators=(",", ":"))
    timestamp = str(int(time.time() * 1000))
    nonce = "n" * 32
    headers = {
        "BinancePay-Timestamp": timestamp,
        "BinancePay-Nonce": nonce,
        "BinancePay-Certificate-SN": "test-cert",
        "BinancePay-Signature": binance_pay._signature(
            timestamp, nonce, body, "test-secret"
        ),
    }

    payload = binance_pay.verify_notification(body.encode(), headers)
    result = binance_pay.accept_notification(payload)
    assert result["state"] == "PAID"
    assert binance_pay.get_payment(trade_no)["state"] == "PAID"


def test_invalid_signature_is_rejected(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)
    body = b'{"merchantTradeNo":"abc","bizStatus":"PAY_SUCCESS"}'
    timestamp = str(int(time.time() * 1000))
    headers = {
        "BinancePay-Timestamp": timestamp,
        "BinancePay-Nonce": "n" * 32,
        "BinancePay-Certificate-SN": "test-cert",
        "BinancePay-Signature": "0" * 128,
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
            "merchantTradeNo": trade_no, "bizStatus": "PAY_SUCCESS",
            "totalFee": "50.25", "currency": "USDT",
        })
    assert binance_pay.get_payment(trade_no)["state"] == "PENDING"


def test_missing_credentials_fail_closed(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    for name in (
        "BINANCE_PAY_API_KEY", "BINANCE_PAY_SECRET_KEY",
        "BINANCE_PAY_CERT_SN", "BINANCE_PAY_WEBHOOK_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(binance_pay.BinancePayError, match="NOT_CONFIGURED"):
        binance_pay.create_order("1.00", "IAOGPT task")


def test_invalid_amount_is_rejected_before_network(monkeypatch, tmp_path):
    configure(monkeypatch, tmp_path)
    with pytest.raises(binance_pay.BinancePayError, match="INVALID_PAYMENT_AMOUNT"):
        binance_pay.create_order("-1", "IAOGPT task")
    with pytest.raises(binance_pay.BinancePayError, match="INVALID_PAYMENT_AMOUNT"):
        binance_pay.create_order("0.000000001", "IAOGPT task")
