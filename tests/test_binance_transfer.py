from __future__ import annotations

import time

from omega import binance_pay, binance_transfer


def _configure(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BINANCE_PAY_SECRET_KEY", "merchant-secret")
    monkeypatch.setenv("BINANCE_PAY_CERT_SN", "merchant-cert")
    monkeypatch.setenv("BINANCE_PAY_WEBHOOK_URL", "https://merchant.example.invalid/v1/payments/binance/webhook")
    monkeypatch.setenv("BINANCE_PAY_AUTO_TRANSFER_TO_SPOT", "true")


def _paid_order(tmp_path, trade_no="d" * 32):
    with binance_pay._connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, created_at)
               VALUES (?, ?, ?, ?, 'PAID', ?)""",
            (trade_no, "8.75", "USDT", "IAOGPT service", int(time.time())),
        )
    return trade_no


def test_paid_order_transfers_exact_amount_to_spot(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = _paid_order(tmp_path)
    calls = []

    def fake_post(path, payload, secret, cert_sn):
        calls.append((path, payload, secret, cert_sn))
        return {
            "status": "SUCCESS", "code": "000000",
            "data": {
                "tranId": trade_no, "status": "SUCCESS",
                "currency": "USDT", "amount": "8.75", "transferType": "TO_MAIN",
            },
        }

    monkeypatch.setattr(binance_pay, "_post_api", fake_post)
    result = binance_transfer.transfer_paid_payment_to_spot(trade_no)

    assert result["state"] == "SUCCESS"
    assert calls == [(
        binance_transfer.TRANSFER_PATH,
        {"requestId": trade_no, "currency": "USDT", "amount": "8.75", "transferType": "TO_MAIN"},
        "merchant-secret", "merchant-cert",
    )]


def test_successful_transfer_is_idempotent(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = _paid_order(tmp_path)
    monkeypatch.setattr(binance_pay, "_post_api", lambda *_args: {
        "status": "SUCCESS", "code": "000000",
        "data": {
            "tranId": trade_no, "status": "SUCCESS",
            "currency": "USDT", "amount": "8.75", "transferType": "TO_MAIN",
        },
    })
    first = binance_transfer.transfer_paid_payment_to_spot(trade_no)
    second = binance_transfer.transfer_paid_payment_to_spot(trade_no)
    assert first["state"] == second["state"] == "SUCCESS"


def test_unpaid_order_cannot_be_transferred(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = "e" * 32
    with binance_pay._connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, created_at)
               VALUES (?, ?, ?, ?, 'PENDING', ?)""",
            (trade_no, "8.75", "USDT", "IAOGPT service", int(time.time())),
        )
    monkeypatch.setattr(binance_pay, "_post_api", lambda *_args: (_ for _ in ()).throw(AssertionError("network call")))
    try:
        binance_transfer.transfer_paid_payment_to_spot(trade_no)
    except binance_pay.BinancePayError as exc:
        assert str(exc) == "BINANCE_TRANSFER_PAYMENT_NOT_CONFIRMED"
    else:
        raise AssertionError("unpaid order was transferred")


def test_transfer_is_disabled_by_default(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    monkeypatch.delenv("BINANCE_PAY_AUTO_TRANSFER_TO_SPOT", raising=False)
    result = binance_transfer.transfer_paid_payment_to_spot("f" * 32)
    assert result == {"state": "DISABLED"}


def test_repeated_request_acknowledgement_is_accepted_and_validated(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = _paid_order(tmp_path)
    monkeypatch.setattr(binance_pay, "_post_api", lambda *_args: {
        "status": "REPEAT_REQ_SUCCESS", "code": "000001",
        "data": {
            "tranId": trade_no, "status": "SUCCESS",
            "currency": "USDT", "amount": "8.75", "transferType": "TO_MAIN",
        },
    })
    result = binance_transfer.transfer_paid_payment_to_spot(trade_no)
    assert result["state"] == "SUCCESS"
