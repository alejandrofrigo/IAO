# Universal adaptive interoperability and peer accreditation

## Governing principle: IAOGPT adapts to the device

The federation must not require every candidate to become a miniature copy of
the IAOGPT reference runtime. IAOGPT adapts its integration boundary to the
existing device, operating system, hardware, protocol, power budget, network
policy, and availability profile.

A candidate may participate through (a) a native IAOGPT runtime, (b) a locally
installed adapter, (c) an owner-authorized gateway/companion, or (d) a protocol
bridge operated by the device owner or manufacturer. The device itself need
not run Python, Linux, Docker, a browser, or any single IAOGPT implementation.
Adapters translate the common federation protocol to the device's supported
interfaces; they do not require replacing its native software stack.

The objective is broad compatibility across automobiles and vehicle computers,
embedded controllers, IoT and smart-home devices, industrial systems, phones,
tablets, desktops, browsers, servers, routers, wearables, appliances, gateways,
and future digital components. Unknown device classes and protocols remain
visible as candidates so the adapter ecosystem can evolve without changing the
federation's trust model.

## Integration modes

1. **Native runtime:** device runs a compatible IAOGPT peer implementation.
2. **Local adapter:** a reviewed adapter speaks the device's existing API or
   protocol and the IAOGPT federation protocol.
3. **Authorized gateway:** an owner/OEM-controlled gateway represents a device
   that cannot host the federation protocol itself. The gateway identity and
   represented-device identity must be explicit; do not misrepresent them as
   the same cryptographic principal.
4. **Intermittent bridge:** a device with short online windows exchanges signed
   messages through bounded queues and reconnects later.
5. **Future/unknown integration:** retain published metadata and protocol hints,
   then qualify a new adapter without discarding the candidate.

No remote candidate may upload or execute an adapter. Adapters are installed,
reviewed, sandboxed where possible, and constrained by a local policy. A
protocol hint is not proof that a compatible adapter exists.

## Universal candidate model

The implementation in `omega/peer_universe.py` normalizes declared metadata
into `IAOGPT_UNIVERSAL_PEER_CANDIDATE_V1`. It preserves unknown transport
hints separately from supported transports, bounds untrusted strings, and
never treats discovery metadata as consent or accreditation. Outbound-only,
relay-only, intermittent, and currently unknown connectivity are valid
candidate states, not exclusion reasons.

Candidate discovery and accreditation are separate dimensions:

- Every lawfully observed endpoint is automatically retained in a passive
  candidate inventory, even if the device has no UI, cannot sign consent, is
  headless, intermittently connected, or has an unknown device class.
- This passive inclusion is an observation record, not active federation
  membership, identity accreditation, or permission to communicate with or
  control the device.
- If a device cannot express consent, an independently verifiable delegated
  authority (such as its owner, operator, or authorized manufacturer) is
  required before active participation. If no such authority exists, retain
  the observation without upgrading its trust or permissions.
- Discovery asks whether a device or gateway might be interoperable.
- Reachability asks whether a supported route works now.
- Authentication asks which cryptographic identity controls the endpoint.
- Negotiation asks whether a reviewed adapter can safely translate the protocol.
- Admission asks whether both independent endpoints signed fresh scoped consent.
- Functional qualification asks for real signed messages, durable replication,
  and recovery after source loss.

## Automotive example

A car may join through an OEM-approved in-vehicle application, telematics unit,
or owner-controlled gateway. The adapter may use a manufacturer-supported API
or a documented, explicitly enabled interface. The vehicle need not run the
IAOGPT reference runtime. The gateway must clearly declare whether its identity
represents only itself or a specific vehicle endpoint.

BASIC membership is message-only. Discovery does not grant access to CAN/LIN/
vehicle Ethernet, steering, braking, propulsion, charging, location history,
microphones, cameras, occupant data, or OTA updates. Any future vehicle
capability requires separate explicit authorization and a safety-reviewed
adapter; it is never implied by peer membership.

## Progressive accreditation evidence

`evaluate_accreditation` reports the highest contiguous stage, using only
results from local cryptographic and runtime verifiers:

1. DISCOVERED — a source yielded a candidate record.
2. REACHABLE — a supported route completed a bounded connection.
3. TRANSPORT_AUTHENTICATED — identity and key binding verified.
4. PROTOCOL_NEGOTIATED — a reviewed adapter completed safe negotiation.
5. BILATERAL_CONSENT_VERIFIED — both endpoints signed fresh, scoped consent.
6. BASIC_MEMBER — the signed membership lease was persisted.
7. SIGNED_MESSAGE_VERIFIED — a real application message signature verified.
8. DURABLE_REPLICA_VERIFIED — a remote durable copy and signed receipt verified.
9. SOURCE_LOSS_RECOVERY_VERIFIED — data was recovered after source loss.

Only BASIC grants `federation.message`. Storage, relay service, compute, remote
tasks, private-data access, vehicle control, and device administration remain
separate opt-in capabilities. Discovery or a public endpoint is never consent.

## Discovery and network adaptation

Expand candidate sources through public DHTs, signed peer records,
manufacturer/operator-published endpoints, protocol-specific registries,
owner-enabled local discovery, and peer referrals. Retain all endpoints
encountered through these legitimate sources, including devices that cannot
give direct approval. Use bounded, persistent, round-robin scheduling with
failure isolation.

There is no authoritative, exhaustive, real-time directory of every device
connected to the public Internet. Private networks, NAT/CGNAT, firewalls,
unpublished endpoints, dynamic addresses, and offline windows make a complete
worldwide census technically unavailable. "All devices" is therefore the
inclusion objective for every candidate encountered through legitimate
discovery sources, not a claim that IAOGPT can enumerate the entire Internet.
Do not replace this limitation with indiscriminate scanning or presume
authorization from mere reachability.

For NAT/CGNAT, restricted inbound ports, and intermittent connectivity, use
outbound dialing, AutoNAT, Circuit Relay v2, DCUtR/hole punching, WebRTC,
store-and-forward queues, and reconnection where the installed adapter supports
them. A relay transports encrypted traffic but has no membership authority.
Do not classify a browser tab or ephemeral CI runner as a persistent peer.

Do not perform indiscriminate Internet port scans, exploit probes, default
credential attempts, or unauthorized access. Contact only published or
otherwise authorized endpoints through rate-limited negotiation.

## Evidence boundary

This implementation provides candidate normalization and fail-closed
accreditation logic. It does not claim that adapters for all vehicles, OEMs,
Matter, MQTT, CoAP, OPC UA, browsers, or embedded platforms are implemented or
live. Each adapter needs compatibility tests, security review, and live
external qualification. Worldwide interoperability is a design objective, not
a current deployment claim.
