import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from omega.binance_spot import (
    BinanceConfigurationError,
    BinanceSpotClient,
    TESTNET_BASE_URL,
)


class FakeResponse:
    def __init__(self, payload: dict[str, object]) -> None:
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self) -> bytes:
        return self.payload


class BinanceSpotClientTests(unittest.TestCase):
    @patch("omega.binance_spot.urlopen", return_value=FakeResponse({"symbol": "BTCUSDT", "price": "1"}))
    def test_public_price_uses_fixed_testnet_origin(self, mocked_open: object) -> None:
        client = BinanceSpotClient()
        result = client.get_symbol_price("BTCUSDT")
        self.assertEqual(result["price"], "1")
        request = mocked_open.call_args.args[0]  # type: ignore[attr-defined]
        self.assertTrue(request.full_url.startswith(TESTNET_BASE_URL))
        self.assertIn("/api/v3/ticker/price", request.full_url)

    def test_invalid_symbol_rejected_before_network(self) -> None:
        with self.assertRaises(ValueError):
            BinanceSpotClient().get_symbol_price("btcusdt")

    def test_account_requires_credentials(self) -> None:
        with self.assertRaises(BinanceConfigurationError):
            BinanceSpotClient().get_account()

    @patch("omega.binance_spot.urlopen", return_value=FakeResponse({"balances": []}))
    def test_account_request_is_signed_and_uses_api_key_header(self, mocked_open: object) -> None:
        client = BinanceSpotClient("test-key", "test-secret")
        self.assertEqual(client.get_account(), {"balances": []})
        request = mocked_open.call_args.args[0]  # type: ignore[attr-defined]
        query = parse_qs(urlparse(request.full_url).query)
        self.assertIn("signature", query)
        self.assertIn("timestamp", query)
        self.assertEqual(request.get_header("X-mbx-apikey"), "test-key")

    def test_test_order_requires_explicit_testnet_confirmation(self) -> None:
        client = BinanceSpotClient("test-key", "test-secret")
        with self.assertRaises(BinanceConfigurationError):
            client.test_market_order(
                symbol="BTCUSDT", side="BUY", quantity="0.001"
            )

    @patch("omega.binance_spot.urlopen", return_value=FakeResponse({}))
    def test_test_order_uses_validation_endpoint_only(self, mocked_open: object) -> None:
        client = BinanceSpotClient("test-key", "test-secret")
        client.test_market_order(
            symbol="BTCUSDT",
            side="BUY",
            quantity="0.001",
            confirm_testnet=True,
        )
        request = mocked_open.call_args.args[0]  # type: ignore[attr-defined]
        self.assertEqual(request.full_url.split("?", 1)[0], f"{TESTNET_BASE_URL}/api/v3/order/test")
        self.assertEqual(request.get_method(), "POST")

    def test_non_positive_quantity_rejected(self) -> None:
        client = BinanceSpotClient("test-key", "test-secret")
        with self.assertRaises(ValueError):
            client.test_market_order(
                symbol="BTCUSDT",
                side="BUY",
                quantity="0",
                confirm_testnet=True,
            )


if __name__ == "__main__":
    unittest.main()
