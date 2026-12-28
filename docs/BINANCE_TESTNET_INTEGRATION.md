# Binance Spot integration — safe qualification stage

## Scope implemented

IAO now has a minimal Binance Spot **Testnet-only** adapter in
`omega/binance_spot.py`:

- Public Testnet market price and exchange metadata.
- Authenticated account-balance read using a Testnet key.
- Explicitly confirmed MARKET order validation through
  `POST /api/v3/order/test`; this endpoint validates an order and does not
  execute it.
- HMAC-SHA256 request signing and a fixed Testnet origin.

The adapter intentionally exposes no production base URL, live order endpoint,
withdrawal endpoint, transfer endpoint, margin endpoint, or futures endpoint.
It does not implement an automated trading strategy and cannot guarantee
profit.

## Credentials

Use a Binance Spot Testnet account and set these environment variables in the
runtime's secret manager:

- `BINANCE_TESTNET_API_KEY`
- `BINANCE_TESTNET_API_SECRET`

Never commit credentials, paste them into source files, or put them in CI logs.
Use the least privilege needed. For balance inspection, enable only the
appropriate read permission. Test-order validation requires the Testnet
trading permission. Revoke any key that has been exposed.

## Minimal use

```python
from omega.binance_spot import BinanceSpotClient

client = BinanceSpotClient.from_env()
price = client.get_symbol_price("BTCUSDT")
account = client.get_account()  # requires Testnet USER_DATA permission

# Explicit Testnet validation only; does not execute a real trade.
client.test_market_order(
    symbol="BTCUSDT",
    side="BUY",
    quantity="0.001",
    confirm_testnet=True,
)
```

## Verification boundary

Unit tests mock the HTTP boundary and verify request signing, fixed Testnet
routing, credential requirements, input validation, and the explicit
Testnet-only order-validation path. They do not prove that a Binance account is
connected. A successful CI run does not prove live exchange access, profitability,
continuous operation, or real-money trading.

Before considering any live trading integration, the project must separately
complete account-owner controlled credential provisioning, Testnet end-to-end
verification, strategy backtesting, risk limits, monitoring, kill switch,
audit/reconciliation, and an explicit review of live-trading permissions.
