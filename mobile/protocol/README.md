# Mobile edge admission interoperability vector v1

This deterministic Ed25519 vector is shared by Android (Kotlin/Bouncy Castle),
iOS (Swift CryptoKit), and the Python admission verifier. It uses a test-only
seed and nonce; neither is a production identity or credential.

- Domain separator: `IAOGPT_EDGE_RESOURCE_OFFER_V1\0`
- Canonical JSON: UTF-8, recursively sorted keys, compact separators, no ASCII escaping.
- Role: storage only.
- Storage ceiling: 500,000 bytes.
- CPU and memory: zero.
- Compute opt-in: false.
- Remote code execution and private-data access: false.

The signature and public key are checked by the mobile unit tests. The Python
test passes this exact document through `verify_resource_offer`. Production
devices generate independent random Ed25519 identities, nonces, and leases.


## Signed owner revocation v1

Android, iOS and Python now share a signed revocation document:

- Domain separator: `IAOGPT_EDGE_RESOURCE_REVOCATION_V1\\0`
- Schema: `iaogpt-edge-resource-revocation`, version 1.
- Fields: full SHA-256 node ID, Ed25519 public key, 32-hex request ID, issue timestamp, 64-hex nonce and Ed25519 signature.
- The authenticated peer checks that the public key equals the identity established during the libp2p handshake before updating its local admission registry.
- A peer returns a signed acknowledgement bound to the subject and request ID.

A valid acknowledgement confirms revocation at that peer only. Mobile signing is implemented; physical delivery awaits the native mobile libp2p transport.
