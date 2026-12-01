"""Regression tests for persistent, browser-bound OIDC PKCE transactions."""
import base64
import hashlib
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest

from omega.oidc_transactions import (
    OIDCAuthorizationError,
    OIDCAuthorizationTransactions,
)


def make_store(tmp_path, **kwargs):
    return OIDCAuthorizationTransactions(tmp_path / "oidc-transactions.db", **kwargs)


def test_pkce_transaction_round_trip_and_server_side_secrets(tmp_path):
    store = make_store(tmp_path)
    binding = "browser-session-binding-" + "x" * 32
    transaction = store.create(binding)

    assert transaction["code_challenge_method"] == "S256"
    expected = base64.urlsafe_b64encode(
        hashlib.sha256(transaction["code_verifier"].encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    assert transaction["code_challenge"] == expected
    assert len(transaction["state"]) >= 32
    assert len(transaction["nonce"]) >= 32

    # Re-instantiation proves that the callback can consume after process restart.
    callback_store = make_store(tmp_path)
    consumed = callback_store.consume(transaction["state"], binding)
    assert consumed == {
        "nonce": transaction["nonce"],
        "code_verifier": transaction["code_verifier"],
    }
    with pytest.raises(OIDCAuthorizationError, match="OIDC_TRANSACTION_NOT_FOUND"):
        store.consume(transaction["state"], binding)


def test_browser_binding_mismatch_does_not_consume_valid_transaction(tmp_path):
    store = make_store(tmp_path)
    transaction = store.create("correct-browser-binding-" + "a" * 32)
    with pytest.raises(OIDCAuthorizationError) as error:
        store.consume(
            transaction["state"], "attacker-browser-binding-" + "b" * 32,
        )
    assert error.value.code == "OIDC_BROWSER_BINDING_MISMATCH"
    assert store.consume(
        transaction["state"], "correct-browser-binding-" + "a" * 32,
    )["nonce"] == transaction["nonce"]


def test_expired_transaction_is_deleted_and_rejected(tmp_path):
    current = [10_000.0]
    store = make_store(tmp_path, ttl_seconds=60, clock=lambda: current[0])
    transaction = store.create("browser-binding-" + "c" * 32)
    current[0] += 61
    with pytest.raises(OIDCAuthorizationError) as error:
        store.consume(transaction["state"], "browser-binding-" + "c" * 32)
    assert error.value.code == "OIDC_TRANSACTION_EXPIRED"
    with pytest.raises(OIDCAuthorizationError, match="OIDC_TRANSACTION_NOT_FOUND"):
        store.consume(transaction["state"], "browser-binding-" + "c" * 32)


def test_transaction_capacity_is_bounded_and_expired_rows_are_pruned(tmp_path):
    current = [20_000.0]
    store = make_store(
        tmp_path, ttl_seconds=60, max_active=1, clock=lambda: current[0],
    )
    store.create("browser-binding-" + "d" * 32)
    with pytest.raises(OIDCAuthorizationError, match="OIDC_TRANSACTION_CAPACITY"):
        store.create("browser-binding-" + "e" * 32)
    current[0] += 61
    next_transaction = store.create("browser-binding-" + "f" * 32)
    assert next_transaction["state"]


def test_only_one_concurrent_callback_can_consume_a_transaction(tmp_path):
    store = make_store(tmp_path)
    binding = "browser-binding-" + "g" * 32
    transaction = store.create(binding)

    independent_stores = [
        make_store(tmp_path) for _index in range(8)
    ]

    def consume_with_store(index):
        try:
            return independent_stores[index].consume(transaction["state"], binding)
        except OIDCAuthorizationError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(consume_with_store, range(8)))
    successes = [item for item in results if isinstance(item, dict)]
    failures = [item for item in results if isinstance(item, str)]
    assert len(successes) == 1
    assert failures == ["OIDC_TRANSACTION_NOT_FOUND"] * 7


def test_storage_permissions_and_input_validation(tmp_path):
    store = make_store(tmp_path)
    assert stat.S_IMODE(store.database.stat().st_mode) == 0o600
    with pytest.raises(OIDCAuthorizationError, match="OIDC_BROWSER_BINDING_INVALID"):
        store.create("short")
    with pytest.raises(OIDCAuthorizationError, match="OIDC_STATE_INVALID"):
        store.consume("short", "browser-binding-" + "h" * 32)


def test_configuration_and_clock_fail_closed(tmp_path):
    with pytest.raises(OIDCAuthorizationError, match="OIDC_TRANSACTION_CONFIG_INVALID"):
        make_store(tmp_path / "bad-ttl", ttl_seconds=30)
    store = make_store(
        tmp_path / "bad-clock", clock=lambda: float("nan"),
    )
    with pytest.raises(OIDCAuthorizationError, match="OIDC_TRANSACTION_CLOCK_INVALID"):
        store.create("browser-binding-" + "i" * 32)



def test_relative_storage_path_is_rejected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(
        OIDCAuthorizationError, match="OIDC_TRANSACTION_PATH_MUST_BE_ABSOLUTE",
    ):
        OIDCAuthorizationTransactions("relative-oidc.db")
