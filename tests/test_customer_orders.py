from __future__ import annotations

import pytest

from omega import customer_orders


def test_public_request_is_persisted_and_idempotent(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    first, created = customer_orders.create_request(
        "repository-audit", "client@example.com",
        "Please review this public repository and identify security and quality risks.",
        "customer-request-0001",
    )
    again, created_again = customer_orders.create_request(
        "repository-audit", "client@example.com",
        "Please review this public repository and identify security and quality risks.",
        "customer-request-0001",
    )
    assert created is True
    assert created_again is False
    assert first["request_id"] == again["request_id"]
    assert first["state"] == "REQUESTED"
    assert first["quoted_price"] == "49.00"
    assert first["currency"] == "EUR"
    assert customer_orders.list_requests()[0]["request_id"] == first["request_id"]


@pytest.mark.parametrize(
    ("service_id", "email", "description", "key", "error"),
    [
        ("unknown", "client@example.com", "A sufficiently long request description.", "customer-request-0002", "UNKNOWN_SERVICE"),
        ("api-tests", "not-an-email", "A sufficiently long request description.", "customer-request-0003", "INVALID_CUSTOMER_EMAIL"),
        ("api-tests", "client@example.com", "short", "customer-request-0004", "INVALID_REQUEST_DESCRIPTION"),
        ("api-tests", "client@example.com", "A sufficiently long request description.", "x", "INVALID_IDEMPOTENCY_KEY"),
    ],
)
def test_public_request_rejects_invalid_input(
    monkeypatch, tmp_path, service_id, email, description, key, error
):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    with pytest.raises(ValueError, match=error):
        customer_orders.create_request(service_id, email, description, key)


def test_request_review_is_operator_scoped_state_transition(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    request, _ = customer_orders.create_request(
        "csv-cleanup", "client@example.com",
        "Clean this anonymized CSV and report duplicates and missing values.",
        "customer-request-0005",
    )
    reviewed = customer_orders.set_request_state(request["request_id"], "REVIEWED")
    assert reviewed is not None
    assert reviewed["changed"] is True
    assert reviewed["state"] == "REVIEWED"
    repeated = customer_orders.set_request_state(request["request_id"], "DECLINED")
    assert repeated is not None
    assert repeated["changed"] is False
    assert repeated["state"] == "REVIEWED"
    assert customer_orders.set_request_state("missing-request-id", "REVIEWED") is None
