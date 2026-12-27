# IAOGPT email invitations

The public API supports a double-opt-in invitation flow. It does **not** scrape
addresses, import third-party contact lists, or send unsolicited bulk email.

## Flow

1. A person enters their own email address and explicitly requests an IAOGPT invitation.
2. The API sends one confirmation email to that address.
3. Opening the confirmation link displays a confirmation page; a deliberate POST records confirmation and redirects to the public IAOGPT chat. GET requests alone never change subscription state.
4. Every email includes an unsubscribe link; opening it displays a confirmation page and a deliberate POST performs the cancellation. Unsubscribed addresses are not eligible for future invitations.

Only SHA-256 digests of confirmation and unsubscribe tokens are stored. The subscriber address and consent timestamps are stored in the persistent invitation database. Rate limits apply per source IP and normalized email address.

## Runtime configuration

Configure these values only on the persistent API runtime; never commit credentials:

- `IAO_INVITATION_EMAIL_ENABLED=true` enables the feature.
- `IAO_INVITATION_SMTP_HOST`, `IAO_INVITATION_SMTP_PORT` configure the mail transport.
- `IAO_INVITATION_SMTP_USERNAME` and `IAO_INVITATION_SMTP_PASSWORD` configure SMTP authentication when required.
- `IAO_INVITATION_FROM` is the verified sender address.
- `IAO_INVITATION_SMTP_SSL=true` selects implicit TLS; otherwise STARTTLS is enabled by default and can be disabled with `IAO_INVITATION_SMTP_STARTTLS=false`.
- `IAO_INVITATION_PUBLIC_BASE_URL` is the HTTPS origin serving the API invitation routes.
- `IAO_INVITATION_CHAT_URL` optionally overrides the HTTPS chat destination.
- `IAO_STATE_DIR` must point to persistent storage, or `IAO_INVITATIONS_DB` may specify a persistent SQLite file directly.

The API returns `INVITATION_EMAIL_DISABLED` or `INVITATION_MAIL_TRANSPORT_NOT_CONFIGURED` until the operator has configured the mail transport. The GitHub Pages chat currently has no verified persistent API origin, so merging this code alone does not activate email delivery.

## Public endpoint

`POST /v1/public/invitations/subscribe`

JSON body:

```json
{
  "email": "person@example.com",
  "consent": true
}
```

A successful request returns HTTP 202 and sends a confirmation email. This endpoint only sends to the address submitted by its owner; it is not a bulk-send interface.
