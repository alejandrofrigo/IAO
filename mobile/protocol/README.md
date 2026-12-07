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
