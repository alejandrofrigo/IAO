# ADR-020: Bind reward participants to authenticated libp2p PeerIDs

- **Status:** Proposed; protocol primitive implemented, runtime integration pending
- **Date:** 2026-12-07

## Context

The Android reward issuer identifies a participant as SHA-256(Ed25519 public key),
while the Rust/libp2p transport routes requests by libp2p PeerID. These identifiers
must not be treated as interchangeable strings. If an assignment names a storage
node but a verifier dials an unrelated PeerID, a successful retrieval would not
prove retrieval from the assigned participant.

## Decision

1. Derive the canonical libp2p Ed25519 PeerID from the exact Ed25519 public key
   used for the participant's reward identity.
2. Keep the reward `node_id` as SHA-256(public_key); do not redefine it as PeerID.
3. Require a nonce-bound Ed25519-signed peer-binding document before a participant
   may be used as a reward target or independent verifier.
4. Verify the binding's schema, node_id, derived PeerID, nonce, timestamp and
   Ed25519 signature. Reject mismatches and replayed challenges.
5. The assignment/challenge protocol must carry the verified target PeerID, and
   Android must dial that PeerID through the native libp2p transport before it
   hashes retrieved ciphertext and signs a placement attestation.
6. A reward receipt remains unavailable until two distinct, enrolled verifier
   identities have independently fetched the exact ciphertext from the bound
   target PeerID and their attestations pass backend verification.

## Implemented in this change

- Python derivation of the libp2p identity-multihash PeerID from a raw Ed25519
  public key.
- Signed binding document with nonce, timestamp, node_id, public key and PeerID.
- Strict verification for schema, identity derivation, nonce, clock skew and
  signature.
- Unit tests for valid binding, PeerID substitution, replay, tampering and clock skew.

## Remaining integration gates

- Add the binding challenge/registration endpoint and persist verified PeerIDs in
  the reward participant registry.
- Include target PeerID in assignments and verifier challenges.
- Extend the Android signed storage offer / native Rust bridge to publish and
  prove the same identity key is used by libp2p.
- Connect the verifier worker to `RustEdgeP2PTransport.fetchShard`, then submit
  only the post-fetch attestation.
- Test with two physical Android devices on independent networks. CI/loopback
  tests do not establish this evidence.

No Android node is admitted or rewarded merely because it announces a PeerID.
No deployment, physical-device transfer or live reward issuance is claimed by
this ADR.
