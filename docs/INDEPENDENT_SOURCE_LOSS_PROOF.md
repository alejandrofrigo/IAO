# Independent two-operator source-loss proof

This verifier closes an evidence-contract gap; it does not manufacture peer evidence and does not turn GitHub Actions into a peer.

## What must happen on two independently controlled peers

1. Operator A publishes an encrypted shard to Operator B using the existing libp2p authenticated transport and signed storage-consent protocol.
2. Operator B confirms the exact manifest and ciphertext are on its durable local store, then restarts its peer process.
3. Operator A shuts down or isolates the source peer so it cannot answer requests.
4. Operator A fetches the manifest and ciphertext from B after B's restart, decrypts locally with the owner-held recovery key, and checks the expected plaintext SHA-256.
5. Each operator independently signs an attestation for the same challenge, manifest ID, shard hash and nonce. Operator A attests that the source was unavailable; Operator B attests that its peer restarted and served the data after restart.
6. The operators exchange the attestations and build the proof document described below. Anyone can verify it offline.

No operator may sign for the other. The two operator IDs and the two peer IDs must be distinct. Consent is opt-in, quota-bounded and revocable; only opaque ciphertext is stored by the replica. Never include the recovery key or plaintext in the proof.

## Attestation signing

The Ed25519 signing payload is the JSON object containing all attestation fields except `signature`, serialized as UTF-8 JSON with sorted keys and compact separators. Prefix those bytes with:

```text
IAOGPT_INDEPENDENT_REPLICATION_ATTESTATION_V1\0
```

The signature and 32-byte public key are lowercase hexadecimal. The verifier checks both signatures and exact shared content/challenge bindings. Keep operator private keys on their respective machines; never place them in repository secrets or workflow artifacts.

Each attestation has exactly these fields:

- `schema`: `iaogpt-independent-operator-attestation`
- `version`: `1`
- `operator_id`: independently assigned operator identity
- `peer_id`: the operator's own libp2p Peer ID
- `event`: `source_unavailable` for A or `replica_restarted_and_served` for B
- `challenge_id`, `challenge_nonce`, `manifest_id`, `shard_sha256`: identical values in both attestations and the enclosing proof
- `observed_at`: Unix seconds
- `public_key`, `signature`: Ed25519 public key and signature in hex

## Proof document

The enclosing JSON uses schema `iaogpt-independent-source-loss-proof`, version `1`, and contains the shared binding fields, `source_peer_id`, `replica_peer_id`, `expected_plaintext_sha256`, `source_attestation`, `replica_attestation`, and:

```json
{
  "source_loss_recovery": {
    "source_was_unavailable": true,
    "replica_restarted": true,
    "manifest_and_ciphertext_fetched_from_replica": true,
    "recovered_plaintext_sha256": "<same digest as expected_plaintext_sha256>"
  }
}
```

Run the offline verifier:

```sh
python tools/verify_independent_replication_proof.py path/to/proof.json
```

A successful result means the two operator signatures and the proof's declared event/content bindings validate. It is still an evidence statement, not a cryptographic proof of physical separation, operator honesty, or worldwide network autonomy. Independent operator procedures and the underlying signed libp2p peer protocol remain necessary.

## Current implementation boundary

The existing Rust qualification client still performs immediate read-after-write while the source is online. This new verifier does not silently upgrade that result: it requires a separate two-operator source-unavailable/restarted-replica proof. The live daemon does not yet automatically emit these operator attestations, orchestrate remote restarts, or perform the source-offline recovery sequence. Until two independent operators run that procedure and produce a valid proof, the replication audit must continue to report zero verified source-loss replicas.

The existing hourly discovery schedule remains `17 * * * *`; this change only adds paths and a test step. It does not change the schedule, triggers, concurrency, cancellation behavior, or runtime deployment.
