# Ephemeral GitHub Actions qualification (CI only)

This workflow is a build-and-test job, not an IAOGPT peer, runtime node,
coordinator, discovery service, member, or federation authority.

It checks out a source revision, runs tests and local runtime qualification,
builds container images, and uploads a run-scoped evidence artifact. The
GitHub-hosted runner is temporary and is destroyed when the job ends.

The job does not:
- join the IAOGPT federation or receive a PeerID membership grant;
- publish a persistent API, onion service, or P2P endpoint;
- own durable federation state or count as an independent operator;
- publish a candidate directory or grant admission;
- replace peer-to-peer discovery, storage, scheduling, or recovery.

The scheduled execution is retained only as CI evidence. Its successful
completion proves only that the recorded tests and builds passed on that
ephemeral runner and commit. It is never proof of a live peer or a 24/7
service.
