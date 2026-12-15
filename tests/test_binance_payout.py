from __future__ import annotations

import time

from omega import binance_pay, binance_payout


def _configure(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("BINANCE_PAY_SECRET_KEY", "merchant-secret")
    monkeypatch.setenv("BINANCE_PAY_CERT_SN", "merchant-cert")
    monkeypatch.setenv("BINANCE_PAY_WEBHOOK_URL", "https://merchant.example.invalid/v1/payments/binance/webhook")
    monkeypatch.setenv("BINANCE_PAY_AUTO_PAYOUT_ENABLED", "true")


def _paid_order():
    trade_no = "a" * 32
    with binance_pay._connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, created_at)
               VALUES (?, ?, ?, ?, 'PAID', ?)""",
            (trade_no, "12.50", "USDT", "IAOGPT service", int(time.time())),
        )
    return trade_no


def test_paid_order_pays_exact_amount_to_configured_owner_email(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = _paid_order()
    calls = []

    def fake_post(path, payload, secret, cert_sn):
        calls.append((path, payload, secret, cert_sn))
        return {"status": "SUCCESS", "code": "000000",
                "data": {"requestId": trade_no, "status": "ACCEPTED"}}

    monkeypatch.setattr(binance_pay, "_post_api", fake_post)
    result = binance_payout.payout_paid_payment_to_owner(trade_no)
    assert result["state"] == "ACCEPTED"
    assert result["recipient"] == "alejandrofrigo@gmail.com"
    assert calls == [(
        binance_payout.PAYOUT_PATH,
        {
            "requestId": trade_no,
            "batchName": "IAOGPT settlement",
            "currency": "USDT",
            "totalAmount": "12.50",
            "totalNumber": 1,
            "bizScene": "SETTLEMENT",
            "transferDetailList": [{
                "merchantSendId": trade_no,
                "transferAmount": "12.50",
                "receiveType": "EMAIL",
                "transferMethod": "SPOT_WALLET",
                "receiver": "alejandrofrigo@gmail.com",
                "remark": "IAOGPT verified customer payment",
            }],
        },
        "merchant-secret", "merchant-cert",
    )]


def test_unpaid_order_never_calls_binance(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = "b" * 32
    with binance_pay._connect() as db:
        db.execute(
            """INSERT INTO payments
               (merchant_trade_no, amount, currency, product_name, state, created_at)
               VALUES (?, ?, ?, ?, 'PENDING', ?)""",
            (trade_no, "12.50", "USDT", "IAOGPT service", int(time.time())),
        )
    monkeypatch.setattr(binance_pay, "_post_api", lambda *_: (_ for _ in ()).throw(AssertionError("network call")))
    try:
        binance_payout.payout_paid_payment_to_owner(trade_no)
    except binance_pay.BinancePayError as exc:
        assert str(exc) == "BINANCE_PAYOUT_PAYMENT_NOT_CONFIRMED"
    else:
        raise AssertionError("unpaid order was paid out")


def test_unknown_previous_result_is_queried_not_resent(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = _paid_order()
    binance_payout._save(trade_no, trade_no, "alejandrofrigo@gmail.com",
                         "12.50", "USDT", "SUBMITTING")
    calls = []

    def fake_post(path, payload, *_):
        calls.append((path, payload))
        return {"status": "SUCCESS", "code": "000000", "data": {
            "requestId": trade_no, "batchStatus": "SUCCESS",
            "transferDetailList": [{
                "merchantSendId": trade_no, "receiver": "alejandrofrigo@gmail.com",
                "receiveType": "EMAIL", "transferMethod": "SPOT_WALLET",
                "currency": "USDT", "amount": "12.50", "status": "SUCCESS",
            }],
        }}

    monkeypatch.setattr(binance_pay, "_post_api", fake_post)
    result = binance_payout.payout_paid_payment_to_owner(trade_no)
    assert result["state"] == "SUCCESS"
    assert calls == [(binance_payout.QUERY_PATH, {"requestId": trade_no})]


def test_recipient_override_mismatch_fails_closed(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    monkeypatch.setenv("BINANCE_PAY_PAYOUT_EMAIL", "attacker@example.com")
    trade_no = _paid_order()
    monkeypatch.setattr(binance_pay, "_post_api", lambda *_: (_ for _ in ()).throw(AssertionError("network call")))
    try:
        binance_payout.payout_paid_payment_to_owner(trade_no)
    except binance_pay.BinancePayError as exc:
        assert str(exc) == "BINANCE_PAYOUT_RECIPIENT_MISMATCH"
    else:
        raise AssertionError("recipient override was accepted")


def test_payout_disabled_by_default(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    monkeypatch.delenv("BINANCE_PAY_AUTO_PAYOUT_ENABLED", raising=False)
    assert binance_payout.payout_paid_payment_to_owner("z" * 32) == {"state": "DISABLED"}


def test_partial_batch_success_is_not_reported_as_completed(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = _paid_order()
    binance_payout._save(trade_no, trade_no, "alejandrofrigo@gmail.com",
                         "12.50", "USDT", "SUBMITTING")

    def fake_post(path, payload, *_):
        assert path == binance_payout.QUERY_PATH
        return {"status": "SUCCESS", "code": "000000", "data": {
            "requestId": trade_no, "batchStatus": "PART_SUCCESS",
            "transferDetailList": [{
                "merchantSendId": trade_no, "receiver": "alejandrofrigo@gmail.com",
                "receiveType": "EMAIL", "transferMethod": "SPOT_WALLET",
                "currency": "USDT", "amount": "12.50", "status": "SUCCESS",
            }],
        }}

    monkeypatch.setattr(binance_pay, "_post_api", fake_post)
    result = binance_payout.payout_paid_payment_to_owner(trade_no)
    assert result["state"] == "PART_SUCCESS"


def test_missing_currency_in_payout_query_fails_closed(monkeypatch, tmp_path):
    _configure(monkeypatch, tmp_path)
    trade_no = _paid_order()
    binance_payout._save(trade_no, trade_no, "alejandrofrigo@gmail.com",
                         "12.50", "USDT", "SUBMITTING")

    def fake_post(path, payload, *_):
        return {"status": "SUCCESS", "code": "000000", "data": {
            "requestId": trade_no, "batchStatus": "SUCCESS",
            "transferDetailList": [{
                "merchantSendId": trade_no, "receiver": "alejandrofrigo@gmail.com",
                "receiveType": "EMAIL", "transferMethod": "SPOT_WALLET",
                "amount": "12.50", "status": "SUCCESS",
            }],
        }}

    monkeypatch.setattr(binance_pay, "_post_api", fake_post)
    result = binance_payout.payout_paid_payment_to_owner(trade_no)
    assert result["state"] == "QUERY_REQUIRED"
