"""IAOGPT-side interoperability boundary for adapting to Xandita.

Remote profiles are descriptive input only. They never install or execute adapters,
grant consent, or imply federation membership.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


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
    scheme: str
    subject: str
    public_key: str | None
    verifier: str
    proof_digest: str


@runtime_checkable
class XanditaAdapter(Protocol):
    """Locally installed IAOGPT adapter; never loaded from a remote profile."""

    adapter_id: str
    supported_identity_schemes: frozenset[str]
    supported_transports: frozenset[str]
    supported_protocols: frozenset[str]

    def verify_identity(self, identity: XanditaIdentity) -> VerifiedIdentity:
        """Cryptographically verify native identity evidence and freshness."""
        ...

    def connect(self, profile: XanditaProfile, match: AdapterMatch) -> object:
        """Use this exact negotiated transport/protocol; never admit or grant scopes."""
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

    def verify_and_connect(self, profile: XanditaProfile) -> tuple[VerifiedIdentity, object, AdapterMatch]:
        candidates = self.candidates(profile)
        if not candidates:
            raise LookupError("XANDITA_NO_COMPATIBLE_LOCAL_ADAPTER")
        failures: list[str] = []
        for match, adapter in candidates:
            try:
                verified = adapter.verify_identity(profile.identity)
                if (
                    verified.scheme != profile.identity.scheme
                    or verified.subject != profile.identity.subject
                    or verified.public_key != profile.identity.public_key
                    or not verified.verifier.strip()
                    or not verified.proof_digest.strip()
                ):
                    raise ValueError("XANDITA_IDENTITY_PROOF_BINDING_MISMATCH")
                connection = adapter.connect(profile, match)
                return verified, connection, match
            except Exception as exc:
                failures.append(f"{match.adapter_id}:{type(exc).__name__}")
        raise ConnectionError("XANDITA_ADAPTER_ATTEMPTS_FAILED:" + ",".join(failures))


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
        "basic_scope": ["federation.message"],
        "identity_and_transport_are_adapter_specific": True,
    }
