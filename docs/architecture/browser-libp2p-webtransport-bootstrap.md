# Browser libp2p WebTransport bootstrap

## Purpose

Add a browser-native libp2p transport path for public WebTransport peers discovered by IAOGPT's existing public DHT discovery cycle. This is a discovery/transport qualification step; it does not enroll third-party peers or send IAOGPT application messages.

## Evidence source

The initial candidate snapshot comes from public DHT discovery run [52403593854](https://github.com/alejandrofrigo/IAO/actions/runs/52388576026), observed at `2026-12-28T22:59:19.791614+00:00`. The source report SHA-256 is recorded in `web/libp2p-browser-bootstrap.json`.

Two advertised WebTransport multiaddrs were extracted from that report. They remain candidates until a real browser verifies the WebTransport handshake and the remote PeerID. The manifest expires after 24 hours; certificate hashes and addresses must be refreshed from new discovery evidence rather than treated as permanent endpoints.

## Browser transport probe

The pinned browser stack uses:

- `libp2p@2.7.4`
- `@libp2p/webtransport@5.0.33`
- `@libp2p/identify@3.0.23`
- Noise and Yamux stream negotiation

The browser creates an ephemeral libp2p identity, dials candidate WebTransport multiaddrs, and checks that each returned remote PeerID matches the PeerID embedded in the multiaddr.

The probe is intentionally restricted:
- no BASIC membership request;
- no application-level message;
- no storage, relay, compute, or device-control capability;
- a successful transport handshake is not federation accreditation.

## Next integration stage

After the browser transport is qualified, integrate the DHT peer-routing service so the browser can resolve stable PeerIDs to current multiaddrs. Keep the existing multi-relay Nostr WebRTC path as a fallback during rollout. A DHT-discovered transport endpoint is only a route; IAOGPT identity, bilateral consent, handshake, and membership remain separate cryptographic checks.

## Reference material

- [libp2p browser connectivity documentation](https://libp2p.io/docs/browser-connectivity/)
- [libp2p universal-connectivity reference project](https://github.com/libp2p/universal-connectivity)
