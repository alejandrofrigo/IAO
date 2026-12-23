# Elastic decentralized node capacity

IAOGPT peer inventory and handshake work no longer depend on a fixed global
peer-count ceiling. Each node recomputes its local working budget from the
memory and CPU resources visible to that process. Optional
`IAO_LOCAL_PEER_CAPACITY` and `IAO_LOCAL_HANDSHAKE_CAPACITY` settings are
operator-local reductions; they cannot enlarge the computed budget.

The standalone Rust server-node storage offer is no longer capped at an
arbitrary 10 GiB. The operator explicitly opts in to storage and selects the
amount offered through `IAO_EDGE_STORAGE_QUOTA_BYTES`. Mobile builds retain
their conservative device quota. Actual disk capacity, permissions, and
operator consent remain authoritative; a numeric representation ceiling is
not a promise of infinite physical storage.

This policy does not create a central coordinator or mandatory bootstrap
provider. Discovery candidates remain untrusted until the existing libp2p
identity, signed admission, capability, and consent checks succeed. Network
frames, cryptographic validation, address parsing, and bounded per-message
processing remain protected against malformed or resource-exhaustion traffic.
Existing cycle intervals and GitHub Actions schedules are not changed.
