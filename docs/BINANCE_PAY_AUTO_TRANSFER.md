# IAOGPT automatic Binance Pay owner payout

The payout integration is opt-in and disabled by default. It runs only after a Binance-signed successful payment notification or successful order reconciliation, and only for the exact amount and currency recorded for that paid customer order.

## Destination and API

The destination is fixed to `alejandrofrigo@gmail.com`. The adapter uses Binance Pay Merchant Batch Payout:

- `POST /binancepay/openapi/payout/transfer`
- `receiveType=EMAIL`
- `receiver=alejandrofrigo@gmail.com`
- `transferMethod=SPOT_WALLET`
- `bizScene=SETTLEMENT`

This sends a payout to the recipient's Binance account; it is not the merchant's internal `TO_MAIN` wallet transfer. Binance must enable Payout for the specific Merchant API key in Merchant Management Platform. Email payouts may require merchant whitelisting and recipient eligibility/KYC. A verified recipient's payout wallet handling is ultimately subject to Binance's current product rules.

## Private runtime configuration

Required:
- `BINANCE_PAY_SECRET_KEY`
- `BINANCE_PAY_CERT_SN`
- `BINANCE_PAY_WEBHOOK_URL` (public HTTPS)
- `BINANCE_PAY_AUTO_PAYOUT_ENABLED=true`

Optional explicit destination assertion:
- `BINANCE_PAY_PAYOUT_EMAIL=alejandrofrigo@gmail.com`

The code rejects any different payout email. Never put API keys or secrets in Git, logs, browser code, or chat. Any API key disclosed in chat must be revoked and replaced privately.

## Safety and reconciliation

Each paid order uses its merchant trade number as the deterministic payout request ID and detail ID. Payout state is stored in the same durable `IAO_STATE_DIR` SQLite database. Repeated calls query Binance's payout status before considering any action; uncertain outcomes are never blindly submitted a second time. An API acceptance is recorded as `ACCEPTED`, not as completed payment. Only a Binance query response with matching recipient, amount, currency, receive type, transfer method, and final status can establish the final result.

This integration does not create revenue. It transfers only real customer payments that Binance confirms as paid. Production requires approved Merchant access, Payout enabled for the key, secure credentials, a live HTTPS webhook, durable storage, green CI, and a controlled low-value end-to-end payout verified in Binance.


## Public checkout endpoint

The API exposes `POST /v1/payments/binance/order`. The caller supplies only one allowlisted `product_id`:
- `repo_audit`
- `api_testing`
- `csv_cleaning`

The amount is never accepted from the browser. Configure the merchant's agreed USDT prices privately on the API runtime:
- `IAO_BINANCE_PRICE_REPO_AUDIT_USDT`
- `IAO_BINANCE_PRICE_API_TESTING_USDT`
- `IAO_BINANCE_PRICE_CSV_CLEANING_USDT`

The endpoint is limited to three order attempts per minute per socket peer and returns a Binance-hosted `checkout_url`. It returns `503 PAYMENT_PRODUCT_NOT_PRICED` until the corresponding server-side price is configured. The HTTP server must overwrite `x-omega-client-ip` from the actual socket peer; never trust a client-supplied forwarding header. This endpoint creates a checkout only: the customer must voluntarily confirm payment in Binance.

The static services page now creates an order through `window.iaoApiUrl("/v1/payments/binance/order")` and redirects only to an HTTPS `pay.binance.com` checkout URL. GitHub Pages generates `api-config.js` from the repository Actions variable `IAO_API_BASE_URL`; if it is empty, checkout remains unavailable and the page reports that the backend is not connected. Merchant credentials, server-side prices, webhook reachability, durable writable state, and an end-to-end live payment/payout remain production prerequisites.
