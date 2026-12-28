# Universal device and system peer discovery

## Objective

IAOGPT treats every compatible digital system as a potential peer candidate:
automobiles and vehicle computers, embedded controllers, IoT and smart-home
devices, industrial systems, phones, tablets, desktops, browsers, servers,
routers, wearables, appliances, gateways, and future device classes.

This is a universal compatibility objective, not a claim that every physical
device already runs an IAOGPT adapter. An unsupported device remains visible as
an unknown candidate and can be reconsidered when a safe adapter becomes
available. No device is excluded merely because it lacks a public IP address,
inbound listener, stable power, or continuous connectivity.

## Two independent axes

1. **Reachability:** bidirectional, outbound-only, relay-only, intermittent,
   or currently unknown.
2. **Trust and authorization:** discovered, reachable, transport-authenticated,
   adapter-negotiated, bilateral-consent-verified, BASIC member, signed-message
   verified, durable-replica verified, and source-loss-recovery verified.

A device can be a useful candidate even when it is outbound-only or intermittent.
Reachability never grants trust; trust never grants unrequested capabilities.

## Candidate and adapter contract

Discovery sources and locally installed adapters normalize candidate metadata
to `IAOGPT_UNIVERSAL_PEER_CANDIDATE_V1`. The first implementation is in
`omega/peer_universe.py`. It accepts declared device class, runtime,
connectivity profile, and bounded transport hints. Unknown classes and
transports are retained rather than silently filtered.

Adapters are local, reviewed, bounded implementations. A remote candidate
cannot upload executable adapters or code. Adapters must expose only the
minimum operations needed for discovery, transport authentication, and
protocol negotiation; they must not read vehicle controls, private files,
sensors, or industrial control interfaces as a side effect of discovery.

Initial adapter families to qualify independently:

- Native libp2p for desktop, server, gateway, embedded Linux/RTOS bridges.
- Browser libp2p over WebRTC, WebSocket, or WebTransport where supported.
- Vehicle gateway adapters using an OEM-approved application, telematics
  gateway, or explicitly installed companion runtime.
- IoT adapters for explicitly enabled Matter, MQTT, and CoAP endpoints.
- Industrial adapters for explicitly configured OPC UA or MQTT gateways.
- Intermittent/low-bandwidth adapters that queue signed messages and resume
  after reconnection.

The presence of a protocol hint is not proof that an adapter is installed or
that the endpoint is safe to use. Unsupported transports stay in the candidate
inventory with a reason and retry status.

## Automotive example

A connected car can become an IAOGPT peer through an authorized in-vehicle
application, telematics unit, or owner-controlled gateway that runs a compatible
adapter and holds its own persistent cryptographic identity. The vehicle or
gateway must complete bilateral signed BASIC admission. The initial scope is
message exchange only.

Discovery does not grant access to CAN/LIN/Ethernet vehicle buses, steering,
braking, propulsion, charging, location history, microphones, cameras, or
occupant data. Any later capability would require a separate, explicit,
narrowly scoped authorization and a safety-reviewed adapter. No remote control
or OTA update is part of BASIC membership.

## Accreditation gates

`evaluate_accreditation` reports the highest contiguous evidence stage. Its
input must come from local verifiers, not remote self-assertions:

1. DISCOVERED — a discovery source yielded a candidate record.
2. REACHABLE — a supported adapter completed a bounded connection.
3. TRANSPORT_AUTHENTICATED — the transport identity and key binding verified.
4. PROTOCOL_NEGOTIATED — a locally installed adapter completed safe negotiation.
5. BILATERAL_CONSENT_VERIFIED — both sides signed fresh, scoped consent.
6. BASIC_MEMBER — the signed membership lease was persisted locally.
7. SIGNED_MESSAGE_VERIFIED — a real signed application message was verified.
8. DURABLE_REPLICA_VERIFIED — a remote durable copy and signed receipt verified.
9. SOURCE_LOSS_RECOVERY_VERIFIED — content was recovered after source loss.

Only BASIC membership grants `federation.message`. Storage, relay service,
compute, remote tasks, private-data access, vehicle control, and device
administration remain separate opt-in capabilities. A later-stage claim cannot
skip a missing earlier stage.

## Discovery scope and safety

Expand discovery through public DHTs, signed peer records, protocol-specific
opt-in registries, manufacturer/operator-published endpoints, local network
discovery where the owner enables it, and peer referrals. Keep discovery
round-robin, bounded, persistent, and failure-isolated so candidates beyond a
single batch are not starved.

Do not perform indiscriminate Internet-wide port scans, exploit probes, default
credential attempts, device fingerprinting beyond published metadata, or
unauthorized access. A publicly reachable endpoint is not an invitation to
join. An advertised endpoint can be contacted only through a supported,
rate-limited negotiation path; it is not admitted without bilateral signed
consent.

For NAT/CGNAT and restricted networks, prefer outbound dialing, AutoNAT,
Circuit Relay v2, DCUtR/hole punching, WebRTC, and store-and-forward queues
where the installed adapter supports them. A relay forwards encrypted traffic;
it does not become a membership authority. Browser tabs and ephemeral CI
runners are not represented as persistent peers.

## Evidence boundary

The module and tests establish classification and fail-closed accreditation
logic only. They do not establish that vehicle, Matter, MQTT, CoAP, OPC UA,
browser, or arbitrary embedded adapters have been implemented or connected.
Each adapter requires separate compatibility, security, and live external
qualification evidence. A real federation claim still requires independent
operators, signed messages, durable replication, and source-loss recovery.
