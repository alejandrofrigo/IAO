# ADR-016: Signed peer-to-peer mobile edge revocation

Status: protocol and cross-platform signing primitives implemented; live mobile transport delivery remains pending.

## Objective

When a device owner pauses or revokes storage participation, IAOGPT must be able to propagate an authenticated revocation to peers that previously admitted the device. A local UI toggle is not evidence that remote peers have received it.

## Protocol

- Android and iOS create an Ed25519-signed revocation document using the same domain separator and canonical JSON contract as the Python federation implementation.
- The document binds the full 32-byte public-key-derived node ID, public key, request ID, issue timestamp and random nonce.
- The receiving peer accepts the request only on a mutually authenticated `/iao/federation/1.0.0` stream, when `edge.resource.revoke` was negotiated and the document public key matches the authenticated peer identity.
- The receiver verifies signature, identity binding, nonce/request formats and a bounded clock window, then marks the node REVOKED in its local admission registry.
- The receiver returns a signed acknowledgement bound to the exact subject and request ID. The sender must verify the acknowledgement against the authenticated peer before reporting remote revocation confirmed.

## Safety and semantics

- Revocation never requires a central authority.
- The shard-placement sender now checks its local admission registry for the target peer's full public-key-derived identity, ACTIVE_LIMITED status, storage role and offered byte ceiling before sending a new shard. A revoked or expired target is rejected before the ciphertext frame is sent.
- It does not erase ciphertext replicas automatically; replica deletion requires a separate authenticated deletion protocol.
- Acknowledgement from one peer proves only that peer's local registry was updated. It does not prove that every peer in the network has received the revocation.
- Offline peers learn about revocation only when the device or another trusted peer can deliver the signed document. Existing leases still bound stale admission.
- Mobile clients currently expose signing primitives only. The Android/iOS transport seam is not connected to a production native libp2p host, so this commit does not claim delivery from a physical phone.

## Verification

Python tests cover signature tampering, authenticated peer identity binding, local registry revocation, signed acknowledgement, and rejection of new shard assignments to revoked or unadmitted peers. Android and iOS unit tests validate that each platform produces verifiable documents using the shared protocol domain separator and canonical JSON.
