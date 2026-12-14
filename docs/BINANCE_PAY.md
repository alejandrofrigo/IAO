# Binance Pay integration

IAOGPT uses the Binance Pay Merchant API v3 checkout flow. This is a payment
collection integration only: it does not use Spot/Futures trading APIs, move
funds out, or expose withdrawal permissions.

## Runtime configuration

Supply these values through the deployment's secret manager/environment, never
through source files or chat:

- `BINANCE_PAY_SECRET_KEY`: Binance Pay API secret.
- `BINANCE_PAY_CERT_SN`: Binance-issued certificate serial number.
- `BINANCE_PAY_WEBHOOK_URL`: public HTTPS URL ending in
  `/v1/payments/binance/webhook`.
- `IAO_STATE_DIR`: persistent writable directory for `binance-pay.sqlite3`.
- Optional `BINANCE_PAY_CURRENCY` (default `USDT`; it must be enabled for the
  merchant account), `BINANCE_PAY_TERMINAL_TYPE` (default WEB), and
  `BINANCE_PAY_RETURN_URL` (HTTPS only).

The Binance Pay Merchant account must be approved and its certificate serial
number and secret must be provisioned in Binance Merchant Dashboard. A normal Binance user ID is not a
Binance Pay merchant credential and cannot be substituted for these values.

## API

- `POST /v1/payments/binance/order` — operator-authenticated order creation.
  JSON: `{"amount":"12.50","product_name":"IAOGPT research report","product_detail":"Digital service"}`.
  Returns a Binance-hosted checkout URL and a local pending order ID.
- `POST /v1/payments/binance/webhook` — Binance callback endpoint. It verifies
  the RSA-SHA256 signature against the dynamically queried and cached Binance Pay
  platform certificate (new certificate headers, with legacy fallback), then
  checks the exact amount and currency before marking the order PAID.
- `GET /v1/payments/binance/{merchant_trade_no}` — operator-only status. Pending
  orders are reconciled against Binance's authenticated Query Order API before
  the local status is returned.

Payment rows are stored in SQLite under `IAO_STATE_DIR`. The runtime must mount
that path persistently; ephemeral filesystems do not provide durable accounting.

## Safety boundary

- No secret values are committed to Git.
- No Spot/Futures orders, transfers, or withdrawals are implemented.
- Payment creation is operator-only; callback is signature-verified.
- A browser redirect is not proof of payment. Only a verified RSA-signed callback can change a pending order to PAID.
- Test suite uses a mocked Binance response. It does not prove merchant approval,
  live credentials, public webhook reachability, or a successful real payment.
