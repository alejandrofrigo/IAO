# Strict TLS replica recovery audit

The workflow `.github/workflows/replica-tls-e2e.yml` creates a short-lived test CA and a localhost server certificate with DNS/IP subject alternative names. Two separate Uvicorn processes use separate SQLite state directories and expose the existing replica API over HTTPS.

The Node 22 test uses the real `IAOGPTHttpReplicaAdapter` and `IAOGPTReplicatedStore` with native `fetch`. The test CA is trusted through Node's `NODE_EXTRA_CA_CERTS`, loaded at process startup. There is no fetch shim, URL rewriting, custom TLS agent, disabled certificate verification, or redirect following. The normal TLS hostname and certificate-chain checks remain enabled.

The workflow checks:
- HTTPS status and read/write against two distinct Ed25519 replica identities.
- A two-peer quorum of signed receipts, verified by the browser store.
- Rejection of an altered author signature.
- Deletion of the browser IndexedDB store, restart of both Uvicorn processes, and stable replica identities.
- Recovery and idempotent application from peer B.
- Post-restart reads from both peers while the requested retention lease remains valid.

The test CA and server key are ephemeral CI fixtures, not production credentials. Both HTTPS processes still run on one GitHub-hosted runner and share its network/host failure domain. The test therefore proves strict TLS behavior and process-level recovery, not cross-host Internet reachability, independent administrative domains, long-term retention, or 24/7 service.

A passing result must not clear `BLOCKED_HOST_REQUIRED`. That gate remains until independently administered nodes with persistent storage are reachable over an external network and pass retention/readback audits after a meaningful elapsed interval and node/host failure.
