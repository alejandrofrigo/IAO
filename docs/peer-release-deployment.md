# Opt-in decentralized peer release deployment

This flow has no deployment coordinator or central control plane. Each node owns
its Ed25519 identity, grant store, release store, process supervisor, and status
receipts.

## Local node enrollment

1. The receiving node operator enables both `IAO_LIBP2P_CONSENT=true` and
   `IAO_PEER_INSTALL_ENABLED=true` in that node's `/etc/iao/worker.env`.
   The latter is deliberately disabled by default.
2. The receiving operator obtains the sending peer's Ed25519 application public
   key from its authenticated peer identity and issues a local grant:

   `python tools/peer_install_grant.py issue --peer-public-key <64-hex-key>`

3. The grant output is delivered to the sending peer operator over an
   authenticated channel. It is not published as a public DHT record.
4. The sending operator pins the receiving peer in its local
   `federation/trusted-peer-keys.json` and imports the grant:

   `python tools/peer_install_grant.py import --grant-file <grant.json>`

5. The receiving node's local trust store must independently pin the release
   signer and the two or more peers whose signed isolated-test attestations
   accompany the release.

## Autonomous operation after enrollment

The libp2p node periodically discovers authenticated peers, reads only imported
remote grants, transfers signed immutable releases, and records signed staging
receipts. The receiving node verifies its locally issued grant, signer identity,
manifest digest, every file digest, and the embedded independent test receipts
before atomically adding the release to its local release store.

The node-local process supervisor observes that store, verifies the signed
release again, activates it using its local active-release pointer, starts the
candidate process, and waits for a fresh federation health report. Failed
activation rolls back to the prior pointer and process. The supervisor status
file is signed by the node identity; the sender can request it using the
separately granted `release.receipt.read` capability.

## Grant scope and revocation

The default issued grant covers `release.install`, `release.activate`,
`release.restart`, and `release.receipt.read`, is time-limited, binds one
specific grantee key, and limits artifact size. Revoke it locally with:

`python tools/peer_install_grant.py revoke --peer-node-id <16-hex-node-id>`

A public DHT record, onion address, or successful handshake alone never grants
installation rights. Every node can refuse enrollment, revoke a grant, or stop
its own supervisor. A peer counts as deployed only after its signed status
shows the exact release digest in `RUNNING`.

## Evidence boundary

CI tests exercise authorization, release validation, and protocol handling.
They do not establish that any public onion peer or physical Android device has
enrolled, received a release, restarted, or passed live network qualification.
