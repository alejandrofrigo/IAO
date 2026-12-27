# Autonomous admission of discovered federation peers

IAOGPT's external-network discovery remains untrusted input. A repository,
directory, HTTPS feed, Tor directory or libp2p DHT result is only a candidate;
it does not establish identity, consent, membership or permission.

## Automatic BASIC admission

The periodic `omega.federation_autojoin` worker now reads the existing
`external-network/registry.json` candidate inventory and attempts admission
for at most 32 compatible candidates per cycle. The worker is enabled by
default and can be disabled locally with
`IAO_FEDERATION_AUTOJOIN_DISCOVERED=false`.

A candidate is admitted only if all checks pass:

1. The candidate advertises the IAO federation protocol and has a valid
   16-character node identifier and safe HTTPS or v3 onion origin.
2. The remote publication is fetched without redirects using the selected
   transport (HTTPS, Tor-routed HTTPS in Tor-only mode, or Tor onion).
3. The Ed25519 publication signature is valid and its signed `consent` field
   is exactly `true`.
4. The publication node ID matches the discovery candidate and its signed
   message endpoint matches the discovered origin.
5. A fresh random 256-bit nonce is returned in a valid Ed25519 challenge
   response bound to both node identities and the request timestamp.
6. The local node's `auto_enroll_open_publication` policy calculates the
   intersection of the peer's signed capability offer and local READ_ONLY
   capabilities.

No manual pin or operator approval is required for this narrowly scoped BASIC
admission. The peer is never granted shell access, arbitrary code execution,
write capabilities or private-data access by this path. Failed candidates are
quarantined and retried in later cycles; discovery data itself is never
promoted to trusted membership.

## Evidence boundaries

Unit tests validate the candidate filter, consent rejection, origin checks,
transport selection and auto-admission path. They do not prove that a public
peer exists, that another operator has consented, or that a persistent public
runtime is online. Those claims require live signed exchange with a genuinely
independent operator and retained evidence from both sides.

The worker runs inside the API process. Its continuity therefore depends on
the actual runtime staying alive; a GitHub Actions runner is not a 24/7 node.
