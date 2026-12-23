# IAOGPT Information-Flow Engine

## Purpose

IAOGPT's logical server is the governed information flow, not a fixed machine
or a federation made up of equipment. Internet endpoints are sources of
information. They are not IAOGPT nodes and do not become trusted merely because
they are discoverable.

## Implemented engine boundary

`omega.information_flow.InformationFlowEngine` provides a local SQLite
reference implementation for the information lifecycle:

1. **Discovery** records a candidate URL and metadata. It performs no network
   request and grants no permission.
2. **Authorization** is a separate explicit operation with a recorded basis.
   Only sources in AUTHORIZED state can be ingested or appear in search results.
3. **Ingestion** accepts content supplied by a separately governed fetch
   adapter. This module does not crawl, scrape, bypass access controls, or
   fetch URLs itself.
4. **Provenance** binds each immutable content version to its canonical source,
   SHA-256 digest, media type, language and acquisition timestamp.
5. **Verification** recomputes the digest and reports integrity only. A valid
   digest does not establish that a claim is true.
6. **Knowledge relations** connect document identifiers with an explicit
   predicate, evidence and confidence value. They are evidence-bearing
   assertions, not automatically established facts.
7. **Continuous updates** are represented by repeatable, idempotent ingestion
   of new content versions. A scheduler and authorized network adapters must
   call this engine; no always-on crawler is claimed here.

External text is always labeled UNTRUSTED_EXTERNAL_CONTENT. It cannot grant
permissions, alter operator authority, or become executable instructions.
The event log is hash chained for tamper evidence within this database; it is
not a distributed consensus log or an external timestamp.

## Limits and production gates

This implementation is a local durable prototype, not a globally replicated
cloud. SQLite does not provide multi-region consensus. There is no automatic
Internet-wide crawl, universal access, external source permission inference,
semantic truth oracle, autonomous personalization, or live global update loop.
Those require separately accredited components, source-specific authorization,
persistent replicated storage, independent validation, and operational
evidence. Respect robots policies, licenses, rate limits, privacy, copyright,
and source terms before enabling any fetch adapter.
