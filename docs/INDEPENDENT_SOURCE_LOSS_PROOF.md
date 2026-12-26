# Independent two-operator source-loss proof

This verifier closes an evidence-contract gap; it does not manufacture peer
evidence and does not turn GitHub Actions into a peer.

## What must happen on two independently controlled peers

1. Operator A publishes an encrypted shard to Operator B using the existing
   authenticated libp2p transport and signed storage-consent protocol.
2. Operator B confirms the exact manifest and ciphertext are on its durable
   local store, then restarts its peer process.
3. Operator A makes the source peer unavailable.
4. Operator A fetches the manifest and ciphertext from B after B's restart,
   decrypts locally with the owner-held recovery key, and checks the expected
   plaintext SHA-256.
5. Operator A signs an attestation that binds source unavailability and the
   recovered plaintext digest. Operator B independently signs that its peer
   restarted and served the exact manifest/ciphertext under the same challenge.
6. The operators exchange attestations and build the proof document below.
   Anyone can verify it offline.

No operator may sign for the other. The two operator IDs and peer IDs must be
distinct. Consent is opt-in, quota-bounded, leased, and revocable. Only opaque
ciphertext is stored by the replica. Never include the recovery key or
plaintext in the proof.

## Attestation signing — version 2

The Ed25519 signing payload is the JSON object containing all attestation
fields except `signature`, serialized as UTF-8 JSON with sorted keys and
compact separators. Prefix those bytes with:

```text
IAOGPT_INDEPENDENT_REPLICATION_ATTESTATION_V2\0
```

Both attestations use schema `iaogpt-independent-operator-attestation` and
version `2`. Shared signed fields are:

- `operator_id`, `peer_id`, `event`
- `challenge_id`, `challenge_nonce`, `manifest_id`, `shard_sha256`
- `expected_plaintext_sha256`
- `observed_at`, `public_key`, `signature`

The source operator's event is
`source_unavailable_and_plaintext_recovered` and its attestation also
includes `recovered_plaintext_sha256`. The verifier requires that digest to
equal the signed `expected_plaintext_sha256`. The replica operator's event is
`replica_restarted_and_served`; it signs the same expected plaintext digest
as part of the challenge binding but does not claim to decrypt the shard.

The signature and 32-byte public key are lowercase hexadecimal. Keep operator
private keys on their respective machines; never place them in repository
secrets or workflow artifacts.

## Creating the two attestations on the actual peers

After the replica has restarted and the source has recovered the expected
plaintext from that replica, each operator signs only their own observation.
Run the command separately on each peer, using that peer's own persistent
`IAO_STATE_DIR` and the exact same challenge and content binding.

Replica operator (after restart and successful remote fetch):

```sh
python tools/iao_sign_operator_attestation.py \
  --state-dir "$IAO_STATE_DIR" --role replica \
  --challenge-id "$CHALLENGE_ID" --challenge-nonce "$CHALLENGE_NONCE" \
  --manifest-id "$MANIFEST_ID" --shard-sha256 "$SHARD_SHA256" \
  --expected-plaintext-sha256 "$EXPECTED_PLAINTEXT_SHA256" \
  --confirm-observation --output replica-attestation.json
```

Source operator (only after the source was unavailable and the original
plaintext was recovered from the restarted replica):

```sh
python tools/iao_sign_operator_attestation.py \
  --state-dir "$IAO_STATE_DIR" --role source \
  --challenge-id "$CHALLENGE_ID" --challenge-nonce "$CHALLENGE_NONCE" \
  --manifest-id "$MANIFEST_ID" --shard-sha256 "$SHARD_SHA256" \
  --expected-plaintext-sha256 "$EXPECTED_PLAINTEXT_SHA256" \
  --recovered-plaintext-sha256 "$RECOVERED_PLAINTEXT_SHA256" \
  --confirm-observation --output source-attestation.json
```

The command refuses to generate a new peer identity, uses the already-persisted
node key plus the separate operator-control key, and creates output files
without overwriting existing evidence. Exchange only the public attestation
JSON files; never exchange or upload private keys. Assemble and verify the
proof document automatically:

```sh
python tools/iao_assemble_independent_source_loss_proof.py \
  --source-attestation source-attestation.json \
  --replica-attestation replica-attestation.json \
  --output source-loss-proof.json

python tools/verify_independent_replication_proof.py source-loss-proof.json
```

The assembler rejects mismatched challenge bindings and invalid signatures.
It creates a proof file with exclusive creation and mode 0600; it never
overwrites an earlier proof.

`--confirm-observation` is an operator declaration, not a hardware or network
oracle. The signatures prove which cryptographic keys made the statements and
that the statements were not altered; they do not independently prove physical
source outage, physical endpoint separation, or unique human identity. Those
facts still require independent operational observation.

## Proof document

The enclosing JSON uses schema `iaogpt-independent-source-loss-proof`,
version `2`, and contains the shared binding fields, `source_peer_id`,
`replica_peer_id`, `expected_plaintext_sha256`, both attestations, and:

```json
{
  "source_loss_recovery": {
    "source_was_unavailable": true,
    "replica_restarted": true,
    "manifest_and_ciphertext_fetched_from_replica": true,
    "recovered_plaintext_sha256": "<same digest as the source-signed digest>"
  }
}
```

The verifier rejects a proof if the recovered digest is changed in the
unsigned outer document. It must match the digest signed by the source
operator and the shared expected digest.

Run the offline verifier:

```sh
python tools/verify_independent_replication_proof.py path/to/proof.json
```

## Continuous-cycle integration

The persistent libp2p federation daemon already runs its bounded discovery,
bilateral consent, encrypted shard replication, and independent recovery
subtasks inside its existing recurring cycle when the corresponding local
consent and storage opt-ins are enabled.

This integration adds a separate proof-ingestion gate to every existing
daemon cycle. Operators place exchanged v2 proof documents in:

```text
$IAO_STATE_DIR/federation/source-loss-proof-inbox/*.json
```

Each cycle verifies up to 16 bounded JSON documents offline and reports the
verified/rejected counts under
`independent_recovery.two_operator_source_loss_proof_gate` in the local
federation report. Invalid files are reported, not promoted. The inbox is not
a coordinator or shared registry; each node verifies its own local evidence.
This gate does not generate the two operator attestations, restart remote
peers, or turn ordinary signed message receipts into source-loss proofs.

## Evidence boundary

A successful verification means both Ed25519 signatures and the signed
challenge/content bindings validate. It is still not cryptographic proof of
physical separation, operator honesty, or worldwide network autonomy.
Independent operator procedures and the underlying signed libp2p protocol
remain necessary.

The existing recurring schedules, daemon interval, workflow triggers,
concurrency, and cancellation behavior are unchanged. GitHub Actions remains
ephemeral evidence infrastructure, not a persistent peer or authority.
