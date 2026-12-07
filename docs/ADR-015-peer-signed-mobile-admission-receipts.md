# ADR-015: Peer-signed mobile admission receipts

Status: implementation added to the Python federation protocol; CI and live peer interoperability pending.

## Purpose

A mobile device's signed resource offer is only a request. A local toggle, a generated offer file, a successful transport handshake, or an unsigned server response must never be counted as an enrolled edge node.

## Admission exchange

1. The device owner explicitly activates storage participation in the mobile client.
2. The device creates a bounded, expiring Ed25519-signed storage offer (maximum 500,000 bytes; CPU and memory zero; compute disabled).
3. The client submits the offer over the mutually authenticated `/iao/federation/1.0.0` stream.
4. The receiving peer validates the offer signature, device identity binding, consent, lease and replay nonce, then records it in its local admission registry.
5. The receiving peer returns an Ed25519-signed admission receipt. The receipt binds the issuer node identity, subject device identity, SHA-256 digest of the exact offer, request ID, storage role, status, lease expiry, issue time and a unique receipt nonce.
6. The submitting client verifies the receipt signature and all bindings against the authenticated peer and its exact submitted offer. Only then may the client mark remote admission as verified.

The receipt is independently verifiable and portable as evidence. Admission state remains replicated/local to peers; no central enrollment authority is introduced.

## Revocation and expiry

The owner can pause participation locally at any time. A future transport release must send a signed revocation when connectivity is available, and every receiving peer must immediately stop assigning new shards after validating it. Until that network revocation protocol is implemented, a local pause must not be represented as proof that all remote copies of the admission record were revoked. Leases expire automatically and bound the maximum stale authorization window.

## Evidence boundary

This change signs and verifies peer-issued admission receipts in the Python federation protocol and adds tests for exact-offer binding and tamper rejection. It does not implement a native Android/iOS libp2p host, mobile relay/NAT traversal, background transfer, signed iOS application packaging, or physical-phone transfer. It is not evidence of worldwide enrollment or rollout.
