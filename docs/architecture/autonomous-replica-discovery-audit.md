# Autonomous peer discovery and replica audits

## Discovery without a coordinator

A peer record is an Ed25519-signed, short-lived statement containing peer identity, an HTTPS endpoint, supported capabilities, issue time, and expiry. Its PeerID uses the same derivation as the replica service.

The discovery merge accepts results from independent adapters such as multiple DHT gateways, independently operated HTTPS seed lists, or a local cache of signed peer records. No source is authoritative. Invalid signatures, expired records, HTTP endpoints, credentials in URLs, and malformed records are rejected. Records are deduplicated by PeerID while source provenance is retained; callers may require a minimum number of independent sources.

This library does not pretend to implement a DHT or create public seed infrastructure. Adapters must connect to real sources and be configured with independently reachable endpoints. Loss of one source does not invalidate records obtained from another source.

## Challenge-bound retention audit

The replica API exposes a nonce-bound, Ed25519-signed audit statement for a block only after reading it back from SQLite and verifying its content address and author signature. The statement includes the current retention lease and audit timestamp. The verifier checks peer identity, CID, nonce, signature, and that the lease has not expired.

The audit proves availability and a signed retention declaration at audit time; it does not prove that storage will remain available until the future lease deadline. Repeated scheduled audits and independent external observers are required for elapsed-time retention evidence.

## Security and evidence boundaries

- HTTPS clients must retain normal certificate-chain and hostname validation.
- Discovery records are hints, not authorization. Replica write policy and opt-in remain enforced by the peer.
- A signed record does not prove that its endpoint is reachable; the challenge audit does.
- Multiple sources must be operationally independent to provide meaningful diversity.
- CI tests can verify cryptographic logic and local integration, but same-runner peers do not satisfy cross-host evidence.
- NO_AUTHORIZED_DURABLE_PEER remains active until two independently administered, persistent peers on compatible devices are externally reachable and pass cross-network write, recovery, failover, and elapsed-time retention audits. No Linux host, SSH, Docker, or centralized deployment controller is required.
