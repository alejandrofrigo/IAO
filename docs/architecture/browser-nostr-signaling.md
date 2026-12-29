# Browser peer discovery and encrypted signaling

The public IAOGPT browser chat now attempts automatic first-contact discovery through
a redundant pool of independent Nostr relays. It uses the NIP-01 WebSocket relay
protocol and ephemeral kind 20000 events. Ephemeral events are forwarded to
live subscribers rather than retained as durable federation records.

## Flow

1. Each browser keeps its existing Ed25519 federation identity and creates a
   short-lived secp256k1 key for Nostr event signatures and ECDH signaling.
2. The browser publishes a short-lived presence event. The event is Nostr-signed
   and its identity binding is separately signed by the browser's Ed25519
   federation key. This prevents a relay or another Nostr account from replacing
   the ECDH key associated with a claimed IAOGPT PeerID.
3. Peers listening on any common relay verify the NIP-01 event and Ed25519
   identity binding. Discovery does not admit the peer.
4. SDP offers, answers and ICE candidates are encrypted with an ECDH-derived
   AES-GCM key before publication. A relay sees routing metadata but not the
   signaling payload.
5. WebRTC attempts a direct data channel. STUN candidates improve NAT traversal.
   The existing Ed25519 challenge, bilateral BASIC consent and signed-message
   checks remain the only path to peer authentication and admission.

## Trust and failure behavior

- Relays are untrusted, replaceable message couriers. They cannot grant
  membership, capabilities, storage, compute, or device access.
- Multiple independent relays are used for availability; no single relay is
  authoritative. Operators can replace or add relay URLs in
  web/federation-bootstrap.json.
- Each Ed25519-signed presence and signaling envelope advertises the peer's
  own relay hints. Peers can connect to those additional relays, so the network
  is not restricted to one hard-coded relay set. Connections are capped to
  bound resource use.
- NIP-01 kind 20000 events are ephemeral. They are not the durable ledger,
  message store, or replication mechanism.
- If all relays or the cryptographic module are unavailable, the existing
  manually transferred peer-card / offer / answer path remains available.
- Direct WebRTC may fail behind restrictive NAT/firewalls. The protocol does
  not silently promote a relay to an admitted peer or claim a direct connection.
- Public STUN endpoints are address-discovery helpers only; they do not carry
  IAOGPT chat messages. The WebRTC data channel carries application traffic
  after the signed bilateral handshake.

## Evidence boundary

The implementation and automated browser tests prove protocol behavior against
controlled relay fixtures. Public relay availability, live worldwide peer
counts, independent operator consent, durable replication and recovery must be
measured separately. A GitHub-hosted CI process is not a persistent federation
node.
