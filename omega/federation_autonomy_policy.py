"""Fail-closed policy for autonomous BASIC federation admission."""
from __future__ import annotations

from collections.abc import Mapping

_TRUE = frozenset({"1", "true", "yes", "on"})


def _enabled(value: object, *, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in _TRUE


def basic_federation_admission_enabled(environ: Mapping[str, str]) -> bool:
    """Enable unattended message-only admission only after local authorization.

    A local owner may authorize BASIC federation participation once through
    IAO_LIBP2P_FEDERATION_CONSENT. The broader IAO_LIBP2P_CONSENT also implies
    BASIC participation. Remote membership still requires a fresh, valid,
    bilateral signed-consent handshake. Privileged capabilities remain gated
    by the separate broader consent and their own opt-ins.
    """
    local_consent = (
        _enabled(environ.get("IAO_LIBP2P_FEDERATION_CONSENT"))
        or _enabled(environ.get("IAO_LIBP2P_CONSENT"))
    )
    automatic_mode = _enabled(
        environ.get("IAO_LIBP2P_AUTO_ADMIT_BASIC"),
        default=True,
    )
    return local_consent and automatic_mode
