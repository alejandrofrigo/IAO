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

## Authorization transaction primitive now implemented

The module omega.oidc_transactions.OIDCAuthorizationTransactions now creates
short-lived server-side Authorization Code + PKCE transactions. It generates
independent cryptographically random state, nonce and verifier values; derives
the S256 challenge; binds the transaction to a server-issued browser secret;
and atomically consumes the state exactly once. State and browser-binding
values are persisted only as SHA-256 digests. The PKCE verifier and nonce are
retained server-side for the callback exchange, with a bounded lifetime and
active-transaction cap. SQLite storage is restricted to mode 0600, refuses
symlink paths, and uses serialized write transactions. Expired records are
purged during creation and rejected on callback. A browser-binding mismatch
does not consume a legitimate pending transaction.

This primitive does not create or set the browser cookie, construct an
authorization URL, exchange an authorization code, fetch discovery/JWKS, or
mint an IAO session. The caller must keep the browser-binding secret in a
Secure, HttpOnly, SameSite cookie with an appropriate path and lifetime; it
must never expose the PKCE verifier to browser JavaScript or return it in an
HTTP response. Do not persist provider access or refresh tokens in this store.

## Required integration before production

1. Configure one exact HTTPS issuer, client ID/audience, and exact callback URI
   from deployment secrets/configuration. Do not accept issuer or JWKS URLs
   from browser requests.
2. Fetch the issuer's OIDC discovery document and JWKS only over HTTPS with
   hostname and certificate validation, bounded response sizes/timeouts, no
   redirects, and an issuer value that exactly matches configuration.
3. Wire the implemented Authorization Code + PKCE S256 client to HTTP start
   and callback routes. Issue the browser-binding secret in a Secure, HttpOnly,
   SameSite cookie with a narrow Path and bounded lifetime. Reject duplicate,
   missing, or unexpected callback parameters and provider error responses.
4. Use the implemented server-side code exchange and verify the ID token using
   verify_id_token. Validate provider-specific policy such as email/tenant
   verification only if explicitly configured. Never treat an access token as
   an ID token.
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


## Current implementation boundary

The token verifier and one-use PKCE transaction store are implemented as
isolated security primitives with regression tests. They are not yet wired
into FastAPI or the framework-agnostic service. No OIDC endpoints are exposed,
no provider network request is made, and no OIDC session can be issued. The
production HMAC-authentication gate remains closed.


## Configured provider discovery validation

The module `omega.oidc_provider` now derives the discovery URL only from an
exact deployment-configured HTTPS issuer. It retrieves discovery JSON through
the existing pinned public HTTPS transport (public DNS validation, TLS
hostname/certificate verification, bounded response, no ambient proxy, and
redirect rejection), then validates the exact issuer and the authorization,
token, and JWKS endpoint origins. Endpoints must use HTTPS on port 443 and
their host must be the issuer host or an explicitly configured exact host
allowlist entry. Wildcards and browser-provided issuer/endpoint URLs are not
accepted.

The provider must advertise Authorization Code response type, public subject
identifiers, RS256 ID-token signing, and PKCE S256. Discovery retrieval is
bounded to a 15-second timeout and 262144 response bytes maximum (defaults:
8 seconds and 65536 bytes). This validates metadata only; it does not yet
download/validate/rotate JWKS, exchange an authorization code, or authenticate
an operator. The configured client ID and issuer still need deployment
configuration. Production remains fail-closed.


## Trusted JWKS retrieval, validation, cache, and rotation

The current implementation adds `validate_jwks_document` and
`OIDCJWKSetCache`.

- JWKS is fetched only from the discovery metadata's HTTPS `jwks_uri`, using
  IAO's pinned public HTTPS GET transport, with no redirects, bounded timeout,
  and bounded response size.
- The cache boundary revalidates the exact HTTPS issuer and endpoint host.
  The issuer host is allowed by default; a different host must be supplied
  explicitly through the deployment's exact `allowed_endpoint_hosts`
  configuration. No wildcard host matching is supported.
- A JWKS document is validated in full before caching: bounded non-empty key
  set, unique bounded `kid` values, RSA signing keys only, RS256, verify
  operation, RSA modulus strength, and no private RSA parameters. Unknown or
  malformed key material prevents the entire document from entering cache.
- Cache entries are process-local, keyed by the exact issuer and JWKS URI,
  returned as detached copies, and expire after a bounded TTL (default 300
  seconds, maximum 900). They contain public signing keys only.
- If a token references an unknown `kid`, the cache performs one immediate
  forced fetch for that issuer/JWKS URI. If the key remains unknown, lookup
  fails closed. This supports ordinary provider key rotation without trusting
  token-supplied URLs or algorithms.
- `invalidate(issuer, jwks_uri)` provides an explicit cache invalidation hook.

This is not yet a full provider session flow. There is no scheduled background
refresh, provider-specific revocation feed, FastAPI callback, root-key binding,
or IAO session issuance. Cache expiry and explicit invalidation limit stale-key
exposure; they do not substitute for a provider revocation protocol.
Production remains fail-closed.


## Authorization Code + PKCE exchange client

The module `omega.oidc_client.OIDCAuthorizationCodeClient` now implements the
provider-neutral server-side exchange layer:

- It accepts only a fixed configured HTTPS issuer, client ID, and exact HTTPS
  redirect URI. Discovery metadata is revalidated against the configured
  issuer and exact endpoint-host allowlist at both authorization and callback.
- `authorization_request` creates a browser-bound one-use transaction and
  builds an Authorization Code request with `response_type=code`,
  `scope=openid`, independent state and nonce, and PKCE S256 challenge.
- `exchange` validates the authorization code, consumes the state and browser
  binding atomically before network I/O, and sends the code, exact redirect URI,
  client ID, and server-held PKCE verifier to the configured token endpoint.
- The token request uses `post_public_form`, a pinned public HTTPS transport
  that sends URL-encoded form data, verifies TLS, rejects non-public DNS,
  redirects and oversized responses, and requires a JSON response.
- The client selects the signing key by `kid` from the trusted JWKS cache and
  verifies the ID token signature, issuer, audience, time claims, and original
  transaction nonce. Access and refresh tokens are neither persisted nor
  returned. The result is explicitly marked `OIDC_IDENTITY_ONLY` and contains only the
  configured issuer and provider subject; it grants no IAO role, scope, root
  identity, or device authority.
- This integration currently uses a public PKCE client and does not accept or
  store a client secret.

Regression tests cover authorization URL construction, PKCE form exchange,
identity-only output, browser-binding mismatch, callback replay, provider
issuer substitution, redirect URI rejection, token endpoint failure, and
pinned form transport behavior.

## Remaining production integration boundary

The HTTP adapter must still issue and validate the browser-binding cookie with
Secure, HttpOnly, SameSite and narrow Path attributes; expose authorization
start/callback routes with strict callback query/error handling; map provider
subject to an already bootstrapped IAO root;
require the existing primary-device cryptographic proof; and only then mint a
short-lived IAO session. The callback must reject provider error parameters,
duplicate or missing query parameters, and unexpected methods/content types.
Provider-specific tenant/email policy must be explicit and must not replace
root-key proof. The existing production guard stays closed until this complete
chain and its integration tests are in place. No provider issuer/client has
been configured, and no live provider login has been performed.


## FastAPI browser-flow integration

The API now mounts \`apps.api.oidc_routes\` and exposes:

- \`GET /v1/oidc/start\`: loads the issuer/client/callback only from deployment
  environment, fetches validated discovery metadata, creates a one-use
  Authorization Code + PKCE S256 transaction, and redirects to the trusted
  authorization endpoint.
- \`GET /v1/oidc/callback\`: rejects duplicate and unexpected query parameters,
  provider error responses, missing browser binding, and invalid/replayed
  transactions; then exchanges the code and verifies the ID token using the
  configured issuer and trusted JWKS cache.
- The browser binding is a random server-issued \`__Secure-\` cookie with
  Secure, HttpOnly, SameSite=Lax, a narrow \`/v1/oidc\` path, and a 300-second
  lifetime. The callback clears it. Responses are no-store and the provider
  subject is not returned to the browser.

Required deployment variables are \`IAO_OIDC_ISSUER\`,
\`IAO_OIDC_CLIENT_ID\`, \`IAO_OIDC_REDIRECT_URI\`, and optionally the exact
comma-separated \`IAO_OIDC_ALLOWED_ENDPOINT_HOSTS\`. The redirect URI must be
HTTPS and must exactly match the identity-provider registration. Transaction
storage is under the persistent \`IAO_STATE_DIR/identity\` directory.

**Authority boundary:** the callback itself grants no IAO authority. It
creates a short-lived, one-use challenge only after validating the provider
identity and checking the enrolled primary device. The public chat must then
obtain signatures from the existing root and primary-device keys and submit
them to `POST /v1/oidc/complete`. Only that endpoint can bind the exact
issuer/subject pair and issue a 15-minute read-only session with no scopes.
Production still fails closed when deployment secrets, provider configuration,
root/device enrollment, or persistent state are absent. Privileged device
commands remain disabled.


## Dual-key operator association and OIDC session issuance

The FastAPI flow now continues after the provider callback:

1. The callback verifies the OIDC authorization response and ID token, then
   checks that the existing primary-device public key is still active.
2. It creates a short-lived, one-use association challenge containing keyed
   digests of the exact issuer and subject, the active root-key version, and
   fingerprints of the already enrolled root and primary-device keys. The raw
   issuer subject is never returned to the browser.
3. The client must sign the canonical challenge payload with both the current
   P-256 root key and the current primary-device key. The signatures use
   separate domain prefixes.
4. \`POST /v1/oidc/complete\` atomically verifies and consumes the challenge,
   prevents a provider identity from being rebound to another root, binds the
   device owner in DeviceAuthority, records only keyed identity digests, and
   issues a 15-minute IAO bearer session with no scopes.
5. The normal API authentication path verifies the exact issued session against
   the active root version and stored session digest. Root rotation, revocation,
   or a different bearer token invalidates the association.
6. The legacy non-OIDC operator login challenge/completion endpoints are
   explicitly blocked when \`APP_ENV=production\`. Production sessions require
   \`IAO_SESSION_SIGNING_KEY\` (at least 32 characters); the development token
   key is never used as a production fallback.

New persistent tables hold keyed issuer/subject digests and short-lived
dual-signature challenges. They do not store raw provider subjects, access
tokens, or refresh tokens. The OIDC subject association is unique and bound to
the active root key version. The resulting operator session is read-only:
scopes are empty and privileged device commands remain disabled.

## Deployment and acceptance requirements still outstanding

Set \`APP_ENV=production\`, \`IAO_SESSION_SIGNING_KEY\` (32+ random characters),
\`IAO_OIDC_ISSUER\`, \`IAO_OIDC_CLIENT_ID\`, \`IAO_OIDC_REDIRECT_URI\`,
\`AUDIT_HMAC_KEY\`, and persistent \`IAO_STATE_DIR\`. Register the exact
HTTPS callback URI with the selected OIDC provider. Configure the existing
one-time operator-root bootstrap and device-enrollment process out of band
before attempting login. Never put private keys or bootstrap codes in GitHub
source files or public Pages.

The implementation remains fail-closed if the provider, signing key, root,
device, or audit configuration is missing. A successful local test is not a
live provider acceptance test. Production acceptance still requires running
the full test suite and GitHub Actions, configuring the real issuer/client,
performing an actual browser login on the authorized phone, verifying session
revocation/root rotation and audit events, and confirming the deployed
readiness report. No production deployment or live IdP login is claimed.


## Public chat browser handoff

The provider callback now redirects only to the exact deployment-configured
\`IAO_OIDC_RETURN_URI\` (HTTPS, with no query or fragment). It places the
short-lived opaque challenge handle and its signed payload in the URL fragment,
which is not sent in the subsequent HTTP request. The public chat's
\`web/operator-identity.js\` removes the fragment from browser history, signs
the payload with the non-exportable root key in IndexedDB, asks
\`web/device-authority.js\` to sign it with the non-exportable primary-device
key, posts both signatures to \`/v1/oidc/complete\`, and activates the returned
read-only session through the existing session manager. The UI exposes a
dedicated OIDC login action; the legacy local login action is labeled
development-only and its API endpoints reject requests in production.

\`IAO_OIDC_RETURN_URI\` must be the exact public chat page origin/path where the
operator root and device keys were originally enrolled, so the browser can
access the same-origin IndexedDB keys. It must be explicitly configured and
must never be accepted from a callback query parameter. The API readiness
gate now includes this return URI and the dedicated production signing key.
