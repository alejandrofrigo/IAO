"""Disabled legacy HTTP/GitHub package mirror.

IAOGPT software distribution is peer-to-peer only. Packages are requested from
authenticated peers over the native libp2p release protocol; this compatibility
entrypoint never downloads from GitHub, arbitrary HTTPS, onion HTTP, or a hosted
artifact service.
"""
from __future__ import annotations


DISABLED_REASON = "CENTRAL_HTTP_PACKAGE_MIRROR_DISABLED_USE_LIBP2P_RELEASE_STREAM"


def _allowed_url(_value: str) -> bool:
    """No URL is a valid source of sovereign release packages."""
    return False


def mirror_once(*_args, **_kwargs):
    raise RuntimeError(DISABLED_REASON)


def main() -> int:
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
