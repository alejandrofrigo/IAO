"""Safe Binance Spot Testnet adapter.

This module deliberately has no production/live-trading endpoint. It supports
public market data, authenticated read-only account inspection, and Binance
Spot Testnet validation orders only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping
from urllib.parse import urlencode
from urllib.request import Request, urlopen

TESTNET_BASE_URL = "https://testnet.binance.vision"
API_PREFIX = "/api/v3"
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_RECV_WINDOW_MS = 5_000


class BinanceConfigurationError(ValueError):
    """Raised when required credentials or safe configuration are missing."""


class BinanceSpotClient:
    """Minimal Spot Testnet client; it cannot submit real-market orders."""

    def __init__(
        self,
        api_key: str | None = None,
        api_secret: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        if timeout <= 0 or timeout > 30:
            raise ValueError("timeout must be between 0 and 30 seconds")
        self._api_key = api_key.strip() if api_key else None
        self._api_secret = api_secret.strip() if api_secret else None
        self._timeout = timeout

    @classmethod
    def from_env(cls) -> "BinanceSpotClient":
        """Load optional Testnet credentials without printing or persisting them."""
        return cls(
            api_key=os.environ.get("BINANCE_TESTNET_API_KEY"),
            api_secret=os.environ.get("BINANCE_TESTNET_API_SECRET"),
        )

    @property
    def base_url(self) -> str:
        """Fixed Testnet origin; callers cannot override it to a live endpoint."""
        return TESTNET_BASE_URL

    def get_symbol_price(self, symbol: str) -> dict[str, Any]:
        self._validate_symbol(symbol)
        return self._request("GET", f"{API_PREFIX}/ticker/price", {"symbol": symbol})

    def get_exchange_info(self, symbol: str | None = None) -> dict[str, Any]:
        params: dict[str, str] = {}
        if symbol is not None:
            self._validate_symbol(symbol)
            params["symbol"] = symbol
        return self._request("GET", f"{API_PREFIX}/exchangeInfo", params)

    def get_account(self) -> dict[str, Any]:
        """Read account balances on Testnet; requires a USER_DATA-enabled key."""
        self._require_credentials()
        return self._signed_request("GET", f"{API_PREFIX}/account", {})

    def test_market_order(
        self,
        *,
        symbol: str,
        side: str,
        quantity: str,
        confirm_testnet: bool = False,
    ) -> dict[str, Any]:
        """Validate a MARKET order on Testnet; this endpoint does not execute it."""
        if confirm_testnet is not True:
            raise BinanceConfigurationError(
                "Set confirm_testnet=True to explicitly validate a Testnet order"
            )
        self._require_credentials()
        self._validate_symbol(symbol)
        if side not in {"BUY", "SELL"}:
            raise ValueError("side must be BUY or SELL")
        try:
            amount = Decimal(quantity)
        except (InvalidOperation, TypeError) as exc:
            raise ValueError("quantity must be a positive decimal string") from exc
        if not amount.is_finite() or amount <= 0:
            raise ValueError("quantity must be a positive finite decimal")
        params = {
            "symbol": symbol,
            "side": side,
            "type": "MARKET",
            "quantity": format(amount, "f"),
        }
        return self._signed_request("POST", f"{API_PREFIX}/order/test", params)

    def _require_credentials(self) -> tuple[str, str]:
        if not self._api_key or not self._api_secret:
            raise BinanceConfigurationError(
                "Set BINANCE_TESTNET_API_KEY and BINANCE_TESTNET_API_SECRET"
            )
        return self._api_key, self._api_secret

    @staticmethod
    def _validate_symbol(symbol: str) -> None:
        if not re.fullmatch(r"[A-Z0-9]{5,20}", symbol):
            raise ValueError("symbol must contain 5-20 uppercase letters or digits")

    def _signed_request(
        self, method: str, path: str, params: Mapping[str, str]
    ) -> dict[str, Any]:
        api_key, api_secret = self._require_credentials()
        signed_params = dict(params)
        signed_params["recvWindow"] = str(MAX_RECV_WINDOW_MS)
        signed_params["timestamp"] = str(int(time.time() * 1000))
        payload = urlencode(signed_params)
        signature = hmac.new(
            api_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        signed_params["signature"] = signature
        return self._request(method, path, signed_params, api_key=api_key)

    def _request(
        self,
        method: str,
        path: str,
        params: Mapping[str, str],
        *,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        if not path.startswith(f"{API_PREFIX}/"):
            raise ValueError("unsupported Binance API path")
        query = urlencode(dict(params))
        url = f"{TESTNET_BASE_URL}{path}"
        data: bytes | None = None
        if method == "GET":
            if query:
                url = f"{url}?{query}"
        elif method == "POST":
            data = query.encode("ascii")
        else:
            raise ValueError("unsupported HTTP method")
        headers = {"Accept": "application/json"}
        if api_key:
            headers["X-MBX-APIKEY"] = api_key
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        request = Request(url, data=data, headers=headers, method=method)
        with urlopen(request, timeout=self._timeout) as response:
            decoded = json.loads(response.read().decode("utf-8"))
        if not isinstance(decoded, dict):
            raise ValueError("unexpected Binance response shape")
        return decoded
