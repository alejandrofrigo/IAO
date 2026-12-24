# IAOGPT capability-driven public resource scout

## Purpose

The scout extends external-network discovery from peer advertisements to public
software and infrastructure resources relevant to current capability gaps.
It queries independent public registries (GitHub, Codeberg and GitLab) for
libp2p transport, distributed storage, volunteer compute, browser P2P and
open model runtimes. Search is capability-driven and refreshes the inventory
inside the existing external-network worker; it does not create a new scheduler
or change existing workflow schedules.

## Evidence model

Each result stores registry, project URL, project metadata, capability need,
observation timestamps and a SHA-256 digest of normalized metadata. Results are
untrusted leads with status `DISCOVERED_REVIEW_REQUIRED`. Missing license data
is recorded as `UNKNOWN`; a declared license is not treated as legal approval.
The scout does not claim complete Internet coverage: public registries are
independent search surfaces and may be incomplete, rate-limited or unavailable.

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
