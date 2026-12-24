# IAOGPT capability-driven public resource scout

## Purpose

The scout extends external-network discovery from peer advertisements to public
software and infrastructure resources relevant to current capability gaps.
It queries independent public catalogs: GitHub, Codeberg, GitLab, npm, crates.io
and Hugging Face. Search is capability-driven and refreshes the inventory inside
the existing external-network worker; it does not create a new scheduler or change
existing workflow schedules.

This catalog layer is not the whole Internet and is not a global crawler. The
separate external-network subsystem provides protocol-specific discovery surfaces:
public HTTPS feeds and signed directories, Tor onion directories, local P2P
inventory and libp2p DHT (when the runtime and bootstrap configuration are
available). Browser WebRTC peer exchange is a separate transport path. These
surfaces are complementary; none alone proves worldwide coverage.

## Evidence model

Each result stores registry, project URL, project metadata, capability need,
observation timestamps and a SHA-256 digest of normalized metadata. Results are
untrusted leads with status `DISCOVERED_REVIEW_REQUIRED`. Missing license data
is recorded as `UNKNOWN`; a declared license is not treated as legal approval.
The scout does not claim complete Internet coverage: public registries are
independent search surfaces and may be incomplete, rate-limited, unavailable, or partitioned.

## Activation boundary

Discovery is read-only. No result is installed, imported, executed, deployed,
enrolled as a peer, or granted permissions. Before any source or binary can be
used, a separate promotion workflow must verify repository ownership and
immutable revision, license compatibility, provenance/signature, dependency
and vulnerability posture, sandboxed tests, resource limits and a human
approval for consequential integration/deployment. An advertised compute
provider is not a running node and does not imply operator consent.

## State and operation

Inventory: `OMEGA_STATE_DIR/external-network/resources.json`.
Audit: `OMEGA_STATE_DIR/external-network/resource-events.jsonl`.
The scout runs after each existing external-network discovery cycle. Its errors
are isolated and do not stop peer discovery, federation, or other cycles.
A cycle's successful search only proves that public registry metadata was
retrieved and recorded, not that a resource is usable or trusted.
