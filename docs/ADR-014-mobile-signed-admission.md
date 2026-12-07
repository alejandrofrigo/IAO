# ADR-014: Cross-platform signed mobile admission offers

Status: Android and iOS signed storage-offer generation implemented; cross-language golden vector added; native mobile P2P transport remains unqualified.

## Decision

A mobile node must not merely toggle a local boolean and claim participation. After an explicit owner action, it creates a signed, expiring Ed25519 resource offer that exactly matches `omega.edge_admission.verify_resource_offer`.

The offer is local until submitted over an authenticated libp2p stream. Creating an offer is not evidence that the node has joined the federation or stored a remote replica.

## Platform identity storage

- Android generates a random 32-byte Ed25519 seed, encrypts it with an AES-256-GCM key held by Android Keystore, and stores only the wrapped seed in app-private no-backup storage.
- iOS stores the raw Ed25519 seed in Keychain with `AfterFirstUnlockThisDeviceOnly` accessibility.
- Public identity is derived from the Ed25519 key. The node ID is SHA-256(public key), matching Python.
- The private seed is never exported in the offer, logs, or protocol payload.

## Signed offer contract

Both clients sign the exact Python domain separator `IAOGPT_EDGE_RESOURCE_OFFER_V1\\0` plus canonical UTF-8 JSON with sorted keys and compact separators. The storage profile fixes:

- `role=storage`, `storage_bytes<=500000`
- `memory_bytes=0`, `cpu_percent=0`, `compute_opt_in=false`
- `remote_code_execution=false`, `private_data_access=false`
- random 256-bit nonce and bounded expiring lease
- explicit owner consent

The shared deterministic vector at `mobile/protocol/edge-resource-offer-v1.json` is checked by Android and Swift unit tests and by Python's real `verify_resource_offer` admission verifier. Its seed and nonce are test-only.

## Revocation and transport boundary

The owner can pause participation locally. The current mobile app does not yet transmit a signed remote revocation, and it does not yet have a production-qualified native libp2p host. A local offer file is not a network admission receipt. The client must remain visibly not connected until the offer is submitted to a mutually authenticated peer and a verified admission response is received.

## Evidence boundary

This ADR establishes cross-language cryptographic compatibility for storage admission offers. It does not claim a running Android/iOS P2P node, automatic discovery, relay/hole punching, background shard exchange, signed installable iOS app, physical-device interoperability, or worldwide rollout. Those remain separate release gates under ADR-012.
