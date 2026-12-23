# IAOGPT sovereign decentralization invariant

**Status: mandatory architectural invariant. Applies from IAOGPT's origin to every component, release, PR, deployment path, and future change.**

IAOGPT MUST NEVER depend on centralized infrastructure, authority, provider, platform, operating system, hosted service, or single point of control or failure. Decentralization is a prerequisite for accepting a change, not a future milestone or optional operating mode.

## Non-negotiable requirements

1. **No mandatory centralized dependency.** No central server, cloud account, hosted database, relay, registry, coordinator, secret store, vendor API, or company-controlled service may be required to start, discover peers, authenticate participants, exchange data, replicate state, recover, or continue operating.
2. **No mandatory operating system or host.** Linux, Windows, macOS, Android, and other compatible digital environments are optional execution targets. Linux, systemd, SSH, a particular machine, and any named hosting provider must never be prerequisites.
3. **No central authority.** No operator, peer, organization, signing service, repository, or platform has unilateral sovereign control over the network. Trust and admission are explicit, cryptographically verifiable, and governed by distributed protocol rules.
4. **Open, interoperable protocols.** Peer discovery, identity, transport, messaging, replication, and recovery must use documented open protocols and independently implementable interfaces. Bootstrap hints are replaceable, untrusted discovery information, never trust roots.
5. **Independent persistence and recovery.** Identity and replica state belong to independently operated peers and their chosen durable storage. A peer or provider disappearing must not invalidate the network's identities or make a central service necessary for recovery.
6. **Consent and bounded autonomy.** Nodes join, expose resources, relay, and store data only with explicit operator consent. Self-programming, replication, improvement, and expansion must be policy-bounded, auditable, and unable to silently grant themselves privileges or enroll third parties.
7. **No false decentralization claims.** CI success, compiled binaries, candidate discovery, loopback tests, a single peer, or a GitHub workflow do not prove a decentralized production mesh. Claims require signed evidence from independently controlled peers, authenticated communication, durable state, restart continuity, and recovery tests.

## Transitional tools

GitHub, CI runners, repositories, and artifact hosting may be used temporarily to develop, review, distribute, and verify source code. They are not IAOGPT runtime, identity authority, network coordinator, mandatory bootstrap, or sovereign control plane. IAOGPT must remain operable independently of them. Existing development workflows must not be represented as proof of a 24/7 decentralized runtime.

## Platform support policy

A platform-specific binary or service file is an optional convenience only. The Linux build target and optional systemd unit in this PR do not make Linux mandatory. Equivalent operation must remain possible on other supported platforms, without requiring systemd or SSH. Build runners are compilation infrastructure, not network peers.

## Pull request acceptance gate

Every PR must be rejected, revised, or explicitly blocked if it introduces:
- a mandatory centralized service, provider, account, registry, coordinator, relay, or secret store;
- a mandatory operating system, host, deployment controller, or vendor-specific runtime;
- a single point of control/failure for identity, trust, discovery, messaging, persistence, or recovery;
- automatic participation, resource use, replication, or enrollment without explicit consent;
- claims of real-world decentralization unsupported by independent peer evidence.

Reviewers must inspect both code and operational documentation. A statement that a dependency is "optional" is insufficient if the default path, required configuration, tests, or runtime behavior still requires it.

## Verification

For every release, report separately:
- decentralized properties implemented and the tests that verify them;
- optional platform/build/distribution conveniences;
- external prerequisites that remain (hardware, connectivity, durable storage, operator consent);
- real independent-peer evidence, or the exact missing evidence.

This invariant is permanent and applies to PR #269 and all subsequent IAOGPT work.
