# IAO OIDC authentication boundary

## Implemented in this change

The module omega.oidc.verify_id_token verifies an RS256 OpenID Connect ID token
against a JWKS document supplied by a separately trusted issuer-discovery layer.
It checks the token signature, unique key identifier, RSA key strength and
purpose, issuer, audience, authorized party, subject, expiry, issued-at,
not-before, and the request nonce. It rejects unsupported critical JOSE
headers, duplicate JSON members, non-finite JSON/time values, duplicate JWKS
key IDs, and private RSA key material in the supplied JWKS.

The module has no network access, does not discover or trust an issuer, does
not exchange authorization codes, does not mint IAO bearer tokens, and does
not grant IAO scopes. Its input JWKS must not be accepted from an untrusted
token header or caller-controlled URL.

## Required integration before production

1. Configure one exact HTTPS issuer, client ID/audience, and exact callback URI
   from deployment secrets/configuration. Do not accept issuer or JWKS URLs
   from browser requests.
2. Fetch the issuer's OIDC discovery document and JWKS only over HTTPS with
   hostname and certificate validation, bounded response sizes/timeouts, no
   redirects, and an issuer value that exactly matches configuration.
3. Implement Authorization Code flow with PKCE S256, cryptographically random
   state and nonce, short-lived one-use server-side transaction storage, and
   exact redirect URI validation. Bind the transaction to the initiating
   browser session; never put provider access tokens in browser storage.
4. Exchange the code server-side. Verify the ID token using verify_id_token,
   then validate any required provider-specific policy such as email/tenant
   verification only if explicitly configured. Never treat an access token
   as an ID token.
5. Map the validated provider identity to the existing IAO operator identity.
   A provider subject alone must not create an operator root, replace a root,
   bind a primary device, or grant privileged access. The existing IAO root-key
   challenge/signature and primary-device proof remain mandatory.
6. Mint only a short-lived IAO session after the provider identity has been
   associated with the existing operator root and the primary device has
   completed its existing cryptographic login proof. Keep guest sessions
   separate and read-only.
7. Add replay, state/nonce mismatch, PKCE downgrade, issuer substitution,
   JWKS key rotation, key revocation, duplicate-subject, provider outage,
   root/device mismatch, and session-revocation integration tests.
8. Update readiness to report OIDC as ready only after the entire flow above
   is configured and exercised. Keep production fail-closed until then.

## Current status

OIDC token verification primitives and focused security tests are committed
on the open IAO pull request. The authorization flow, trusted discovery/JWKS
transport, operator-root association, and production API integration are not
implemented yet. The existing FastAPI and stdlib production gates must remain
in force. No production authentication or deployment is claimed.
