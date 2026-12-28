"""IAOGPT-side interoperability boundary for adapting to Xandita.

Remote profiles are descriptive input only. They never install or execute adapters,
grant consent, or imply federation membership.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from math import isfinite
from typing import Protocol, runtime_checkable


MAX_IDENTITY_PROOF_AGE_SECONDS = 120


@dataclass(frozen=True)
class XanditaIdentity:
    scheme: str
    subject: str
    public_key: str | None = None
    proof_format: str | None = None


@dataclass(frozen=True)
class XanditaProfile:
    """Capabilities Xandita already exposes; IAOGPT adapts to this profile."""
    identity: XanditaIdentity
    transports: tuple[str, ...] = ()
    protocols: tuple[str, ...] = ()
    features: frozenset[str] = field(default_factory=frozenset)
    profile_version: str = "1"


@dataclass(frozen=True)
class AdapterMatch:
    adapter_id: str
    transport: str
    protocol: str
    score: int


@dataclass(frozen=True)
class VerifiedIdentity:
    """Adapter-verified native identity proof tied to one live connection."""
    scheme: str
    subject: str
    public_key: str | None
    verifier: str
    proof_digest: str
    challenge_id: str
    verified_at: float
    connection_binding: str


@runtime_checkable
class XanditaAdapter(Protocol):
    """Locally installed IAOGPT adapter; never loaded from a remote profile."""

    adapter_id: str
    supported_identity_schemes: frozenset[str]
    supported_transports: frozenset[str]
    supported_protocols: frozenset[str]

    def connect(self, profile: XanditaProfile, match: AdapterMatch) -> object:
        """Open this exact negotiated transport/protocol; do not admit or grant scopes."""
        ...

    def verify_identity(
        self, identity: XanditaIdentity, connection: object, match: AdapterMatch,
    ) -> VerifiedIdentity:
        """Verify a fresh native challenge over this live connection.

        The returned proof must cryptographically bind the native identity,
        challenge nonce/ID, selected transport/protocol and this connection.
        The adapter implementation is local trusted code and owns the
        protocol-specific cryptographic verification.
        """
        ...


class AdapterRegistry:
    """Selects an installed adapter without imposing a canonical Xandita stack."""

    def __init__(self, adapters: tuple[XanditaAdapter, ...] = ()) -> None:
        self._adapters: dict[str, XanditaAdapter] = {}
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: XanditaAdapter) -> None:
        if not adapter.adapter_id or adapter.adapter_id in self._adapters:
            raise ValueError("XANDITA_ADAPTER_ID_INVALID_OR_DUPLICATE")
        if not adapter.supported_identity_schemes:
            raise ValueError("XANDITA_ADAPTER_IDENTITY_SCHEMES_REQUIRED")
        if not adapter.supported_transports or not adapter.supported_protocols:
            raise ValueError("XANDITA_ADAPTER_TRANSPORT_AND_PROTOCOL_REQUIRED")
        self._adapters[adapter.adapter_id] = adapter

    def candidates(self, profile: XanditaProfile) -> tuple[tuple[AdapterMatch, XanditaAdapter], ...]:
        matches: list[tuple[AdapterMatch, XanditaAdapter]] = []
        for adapter in self._adapters.values():
            if profile.identity.scheme not in adapter.supported_identity_schemes:
                continue
            transports = sorted(set(profile.transports) & adapter.supported_transports)
            protocols = sorted(set(profile.protocols) & adapter.supported_protocols)
            for transport in transports:
                for protocol in protocols:
                    score = len(set(profile.transports) & adapter.supported_transports)
                    score += len(set(profile.protocols) & adapter.supported_protocols)
                    matches.append((AdapterMatch(adapter.adapter_id, transport, protocol, score), adapter))
        matches.sort(key=lambda item: (-item[0].score, item[0].adapter_id,
                                       item[0].transport, item[0].protocol))
        return tuple(matches)

    @staticmethod
    def _validate_verified_identity(
        identity: XanditaIdentity, verified: VerifiedIdentity, *, now: float,
    ) -> None:
        verified_at = verified.verified_at
        if (
            verified.scheme != identity.scheme
            or verified.subject != identity.subject
            or verified.public_key != identity.public_key
            or not verified.verifier.strip()
            or not verified.proof_digest.strip()
            or not verified.challenge_id.strip()
            or not verified.connection_binding.strip()
            or isinstance(verified_at, bool)
            or not isinstance(verified_at, (int, float))
            or not isfinite(float(verified_at))
            or abs(now - float(verified_at)) > MAX_IDENTITY_PROOF_AGE_SECONDS
        ):
            raise ValueError("XANDITA_IDENTITY_PROOF_BINDING_OR_FRESHNESS_INVALID")

    @staticmethod
    def _close_failed_connection(connection: object | None) -> None:
        close = getattr(connection, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    def verify_and_connect(self, profile: XanditaProfile) -> tuple[VerifiedIdentity, object, AdapterMatch]:
        """Connect first, then authenticate the native identity on that same channel."""
        candidates = self.candidates(profile)
        if not candidates:
            raise LookupError("XANDITA_NO_COMPATIBLE_LOCAL_ADAPTER")
        failures: list[str] = []
        for match, adapter in candidates:
            connection: object | None = None
            try:
                connection = adapter.connect(profile, match)
                verified = adapter.verify_identity(profile.identity, connection, match)
                self._validate_verified_identity(
                    profile.identity, verified, now=time.time(),
                )
                return verified, connection, match
            except Exception as exc:
                self._close_failed_connection(connection)
                failures.append(f"{match.adapter_id}:{type(exc).__name__}")
        raise ConnectionError("XANDITA_ADAPTER_ATTEMPTS_FAILED:" + ",".join(failures))

    def verify_connect_and_assess(
        self, profile: XanditaProfile,
    ) -> tuple[VerifiedIdentity, object, AdapterMatch, dict[str, object]]:
        """Feed verified adapter evidence into the progressive accreditation evaluator.

        A successful adapter connection establishes only the contiguous stages
        through protocol negotiation. Consent, membership and later capabilities
        remain false until their independent evidence is supplied.
        """
        verified, connection, match = self.verify_and_connect(profile)
        from omega.peer_universe import evaluate_accreditation

        assessment = evaluate_accreditation({
            "discovered": True,
            "transport_reachable": True,
            "transport_identity_verified": True,
            "adapter_negotiated": True,
        })
        return verified, connection, match, assessment


def describe_accreditation_boundary() -> dict[str, object]:
    """Machine-readable guardrails for callers and evidence producers."""
    return {
        "direction": "IAOGPT_ADAPTS_TO_XANDITA",
        "requires_libp2p": False,
        "requires_xandita_runtime_change": False,
        "remote_adapter_installation": False,
        "discovery_implies_identity": False,
        "connection_implies_consent": False,
        "consent_implies_membership": False,
        "identity_proof_requires_live_channel_binding": True,
        "identity_proof_max_age_seconds": MAX_IDENTITY_PROOF_AGE_SECONDS,
        "basic_scope": ["federation.message"],
        "identity_and_transport_are_adapter_specific": True,
    }
