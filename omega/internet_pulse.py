"""Continuous outbound Internet liveness pulse, independent of peer availability.

This is a connectivity signal, not a claim that the whole Internet is reachable.
It probes several independently operated public network endpoints and remains
useful when the IAO peer set is empty. No endpoint is a required dependency:
one successful probe is enough to report outbound connectivity.
"""
from __future__ import annotations

import socket
import threading
import time
from dataclasses import asdict, dataclass
from typing import Callable, Iterable

# Independent network operators; these are probes, not service dependencies.
DEFAULT_TARGETS: tuple[tuple[str, int], ...] = (
    ("1.1.1.1", 443),
    ("8.8.8.8", 443),
    ("9.9.9.9", 443),
)
Probe = Callable[[str, int, float], bool]


def _tcp_probe(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclass(frozen=True)
class InternetPulseSnapshot:
    state: str
    sequence: int
    checked_at: float
    successful_targets: int
    total_targets: int
    consecutive_failures: int


class InternetPulse:
    """Small stoppable monitor; no peer, coordinator, or single endpoint required."""

    def __init__(
        self,
        *,
        targets: Iterable[tuple[str, int]] = DEFAULT_TARGETS,
        interval_seconds: float = 20.0,
        timeout_seconds: float = 2.0,
        probe: Probe = _tcp_probe,
    ) -> None:
        self._targets = tuple(targets)
        if not self._targets:
            raise ValueError("AT_LEAST_ONE_TARGET_REQUIRED")
        if any(not host or not isinstance(port, int) or not 1 <= port <= 65535
               for host, port in self._targets):
            raise ValueError("INVALID_TARGET")
        if not 1.0 <= interval_seconds <= 3600.0:
            raise ValueError("INVALID_INTERVAL")
        if not 0.1 <= timeout_seconds <= 10.0:
            raise ValueError("INVALID_TIMEOUT")
        self._interval = interval_seconds
        self._timeout = timeout_seconds
        self._probe = probe
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._snapshot = InternetPulseSnapshot(
            state="UNKNOWN", sequence=0, checked_at=0.0,
            successful_targets=0, total_targets=len(self._targets),
            consecutive_failures=0,
        )

    def tick(self) -> InternetPulseSnapshot:
        successes = sum(
            1 for host, port in self._targets
            if self._probe(host, port, self._timeout)
        )
        with self._lock:
            failures = 0 if successes else self._snapshot.consecutive_failures + 1
            self._snapshot = InternetPulseSnapshot(
                state="ONLINE" if successes else "OFFLINE",
                sequence=self._snapshot.sequence + 1,
                checked_at=time.time(),
                successful_targets=successes,
                total_targets=len(self._targets),
                consecutive_failures=failures,
            )
            return self._snapshot

    def snapshot(self) -> dict[str, int | float | str]:
        with self._lock:
            return asdict(self._snapshot)

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run, name="iao-internet-pulse", daemon=True
            )
            self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                # A faulty probe must not kill the liveness loop.
                with self._lock:
                    self._snapshot = InternetPulseSnapshot(
                        state="DEGRADED",
                        sequence=self._snapshot.sequence + 1,
                        checked_at=time.time(),
                        successful_targets=0,
                        total_targets=len(self._targets),
                        consecutive_failures=self._snapshot.consecutive_failures + 1,
                    )
            self._stop.wait(self._interval)

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=max(0.0, timeout))
