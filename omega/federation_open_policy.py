"""
Política de federación abierta y autorización progresiva de IAO.

La membresía BASIC no depende de auditorías administrativas, compatibilidad de
herramientas, directorios centrales ni aprobación humana. Requiere un canal
seguro, identidad criptográfica, desafío fresco y consentimiento firmado del
propio peer. Los permisos adicionales son optativos y se conceden por separado.
"""
from __future__ import annotations

from typing import Iterable

POLICY_VERSION = "2.0"

# Permisos que nunca se delegan a un peer remoto, aunque esté autenticado.
NEVER_GRANT = frozenset({
    "admin", "root", "device.admin", "host.shell", "host.execute",
    "filesystem.write", "filesystem.read_private", "credentials.read",
    "secrets.read", "keys.export", "audit.disable", "policy.disable",
    "security.disable", "network.unrestricted", "deployment.production",
    "code.execute.host", "code.modify.core",
})


def _normalise(values: Iterable[str]) -> set[str]:
    if isinstance(values, (str, bytes)):
        return set()
    try:
        return {
            value.strip().lower()
            for value in values
            if isinstance(value, str) and value.strip()
        }
    except TypeError:
        return set()


def evaluate_peer(
    *,
    transport_secure: bool,
    audit_available: bool = True,
    identity_verified: bool,
    challenge_verified: bool,
    peer_consent_verified: bool = False,
    requested_capabilities: Iterable[str] = (),
    consented_capabilities: Iterable[str] = (),
) -> dict:
    """
    Evalúa membresía y permisos por separado.

    Auditoría, compatibilidad de capacidades y aprobación humana no son
    requisitos de membresía. Consentimiento firmado, identidad y challenge sí.
    Ninguna capacidad adicional se concede sólo por solicitarla.
    """
    requested = _normalise(requested_capabilities)
    consented = _normalise(consented_capabilities)
    granted: list[str] = []
    denied: list[str] = []
    pending: list[str] = []

    result = {
        "policy_version": POLICY_VERSION,
        "level": 0,
        "status": "DISCOVERED",
        "membership": "NONE",
        "verification": "NOT_VERIFIED",
        "authorization": "NONE",
        "audit_status": "AVAILABLE" if audit_available else "UNAVAILABLE",
        "granted_capabilities": granted,
        "pending_capabilities": pending,
        "denied_capabilities": denied,
        "manual_approval_required": False,
        "reasons": [],
    }

    if not transport_secure:
        denied.extend(sorted(requested))
        result["status"] = "DISCOVERED_ONLY"
        result["reasons"].append("AUTHENTICATED_ENCRYPTED_TRANSPORT_REQUIRED")
        return result

    result["level"] = 1
    result["status"] = "SECURE_CONTACT"
    result["reasons"].append("SECURE_TRANSPORT_ESTABLISHED")

    if not (identity_verified and challenge_verified):
        pending.extend(sorted(requested))
        result["reasons"].append("CRYPTOGRAPHIC_IDENTITY_OR_CHALLENGE_PENDING")
        return result

    result["level"] = 2
    result["verification"] = "CRYPTOGRAPHICALLY_VERIFIED"

    if not peer_consent_verified:
        pending.extend(sorted(requested))
        result["status"] = "VERIFIED_AWAITING_PEER_CONSENT"
        result["reasons"].append("SIGNED_PEER_CONSENT_REQUIRED")
        return result

    # BASIC membership is independent of audit availability and tool overlap.
    result["level"] = 3
    result["membership"] = "BASIC"
    result["status"] = "FEDERATED_BASIC"
    result["reasons"].append("SIGNED_PEER_CONSENT_ACCEPTED")
    if not audit_available:
        result["reasons"].append("AUDIT_DEFERRED_NOT_MEMBERSHIP_BLOCKING")

    # A capability is granted only when separately consented by the peer.
    for capability in sorted(requested):
        if capability in NEVER_GRANT:
            denied.append(capability)
        elif capability in consented:
            granted.append(capability)
        else:
            pending.append(capability)

    if granted:
        result["level"] = 4
        result["authorization"] = "SEPARATE_SCOPED_CONSENT"
    else:
        result["authorization"] = "BASIC_MEMBERSHIP_ONLY"
    if denied:
        result["reasons"].append("PRIVILEGED_CAPABILITIES_PROHIBITED")
    if pending:
        result["reasons"].append("ADDITIONAL_CONSENT_NOT_GRANTED")
    return result
