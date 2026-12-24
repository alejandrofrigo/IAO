# Signed GossipSub federation candidate exchange

IAOGPT uses the pinned py-libp2p GossipSub v1.1 router to disseminate bounded
candidate observations over the same persistent libp2p host identity.

## Security model

- Pubsub strict signing is enabled. The libp2p PeerID and host key authenticate
  the announcing peer; the topic validator checks the candidate schema, content
  hash, time window, and payload bounds.
- Only `PEER_CANDIDATE_BATCH` events are accepted on the versioned topic.
- Received candidates enter the durable evidence inbox as
  `DISCOVERED_UNVERIFIED`; normal public-address validation, authenticated
  dialing, interoperability negotiation, and bilateral Ed25519 admission
  remain separate gates.
- GossipSub does not grant membership, capabilities, storage, compute, or
  remote execution. A relayed or forwarded candidate announcement is never
  proof that the announcing peer owns the candidate.
- Messages expire after ten minutes, contain at most 16 candidates and at most
  8 addresses per candidate, and are limited to 64 KiB.
- Peer exchange is used only to improve topic mesh connectivity. No peer is a
  coordinator or permanent bootstrap authority.

## Operational evidence

Runtime metrics separate published batches/candidates from received
batches/candidates and rejected messages. These are message propagation
measurements, not counts of admitted operators or verified independent nodes.
