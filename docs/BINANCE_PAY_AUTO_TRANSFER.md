# Binance Pay automatic settlement to Spot

Automatic settlement is disabled by default. Enable only with `BINANCE_PAY_AUTO_TRANSFER_TO_SPOT=true` after Binance Pay Merchant approval, secure credential provisioning, and a public HTTPS webhook at `/v1/payments/binance/webhook`.

IAO verifies Binance's signed payment webhook and matches the exact stored order amount and currency before transferring. The merchant trade number is the idempotent transfer request ID. Transfers use Binance Pay Merchant `POST /binancepay/openapi/wallet/transfer` with `transferType=TO_MAIN`, which moves funds from the merchant wallet to the same account's Spot/main wallet. This is not an external withdrawal and does not use withdrawal permission.

Required private runtime settings: `BINANCE_PAY_SECRET_KEY`, `BINANCE_PAY_CERT_SN`, `BINANCE_PAY_WEBHOOK_URL`, and `BINANCE_PAY_AUTO_TRANSFER_TO_SPOT=true`. Never store keys in Git, source, logs, browser code, or chat. Revoke any key disclosed in chat and provision a new uncompromised credential privately.

The runtime must have durable writable `IAO_STATE_DIR`. Only completed customer payments are swept; this does not create revenue or move unrelated balances. Production status requires green CI, approved Merchant access, a live HTTPS webhook, and a controlled low-value end-to-end transfer verified in Binance.