"""Signed peer gossip, expiring deduplication, availability scoring and failover."""
from __future__ import annotations
import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from omega.replica_discovery import canonical, verify_peer_record

@dataclass
class PeerState:
    peer_id: str
    record: dict[str, Any]
    sources: set[str] = field(default_factory=set)
    score: float = 0.5
    successes: int = 0
    failures: int = 0
    last_success_ms: int = 0
    last_failure_ms: int = 0

    @property
    def endpoint(self) -> str:
        return str(self.record["body"]["endpoint"]).rstrip("/")

    @property
    def expires_at(self) -> int:
        return int(self.record["body"]["expiresAt"])

class PeerRotation:
    """Coordinator-free directory with signed-record validation and gossip deduplication."""
    def __init__(self, *, now_ms: Callable[[], int] | None = None, dedup_ttl_ms: int = 900000):
        self._now = now_ms or (lambda: int(time.time() * 1000))
        self._dedup_ttl_ms = dedup_ttl_ms
        self.peers: dict[str, PeerState] = {}
        self.seen: dict[str, int] = {}
        self.source_health: dict[str, float] = {}

    @staticmethod
    def announcement_id(record: dict[str, Any]) -> str:
        return hashlib.sha256(canonical(record)).hexdigest()

    def prune(self) -> None:
        now = self._now()
        self.peers = {pid: state for pid, state in self.peers.items() if state.expires_at > now}
        self.seen = {key: expiry for key, expiry in self.seen.items() if expiry > now}

    def ingest(self, record: dict[str, Any], *, source: str) -> tuple[bool, str]:
        self.prune()
        if not verify_peer_record(record, now_ms=self._now()):
            return False, "INVALID_OR_EXPIRED_SIGNED_ANNOUNCEMENT"
        body = record["body"]
        peer_id = body["peerId"]
        current = self.peers.get(peer_id)
        if current is None:
            self.peers[peer_id] = PeerState(peer_id=peer_id, record=record, sources={source})
            return True, "PEER_ADDED"
        current.sources.add(source)
        if int(body["issuedAt"]) > int(current.record["body"]["issuedAt"]):
            current.record = record
            return True, "PEER_ROUTE_ROTATED"
        return False, "DUPLICATE_OR_OLDER_ANNOUNCEMENT"

    def should_propagate(self, record: dict[str, Any]) -> bool:
        self.prune()
        key = self.announcement_id(record)
        if key in self.seen:
            return False
        self.seen[key] = min(int(record["body"]["expiresAt"]), self._now() + self._dedup_ttl_ms)
        return True

    def propagate(self, record: dict[str, Any], neighbours: list[dict[str, Any]],
                  send: Callable[[str, dict[str, Any], int], bool], *, hop_limit: int = 4) -> dict[str, int]:
        if hop_limit <= 0 or not verify_peer_record(record, now_ms=self._now()):
            return {"sent": 0, "failed": 0, "skipped": len(neighbours)}
        if not self.should_propagate(record):
            return {"sent": 0, "failed": 0, "skipped": len(neighbours)}
        sent = failed = 0
        for neighbour in neighbours:
            endpoint = str(neighbour.get("endpoint", "")).rstrip("/")
            if not endpoint:
                failed += 1
                continue
            try:
                if send(endpoint, record, hop_limit - 1): sent += 1
                else: failed += 1
            except Exception:
                failed += 1
        if sent == 0:
            self.seen.pop(self.announcement_id(record), None)
        return {"sent": sent, "failed": failed, "skipped": 0}

    def propagate_over_https(self, record: dict[str, Any], neighbours: list[dict[str, Any]], *, hop_limit: int = 4) -> dict[str, int]:
        """Send to independently signed neighbour records over DNS-pinned HTTPS/TLS."""
        from omega.replica_discovery_http import post_json_https

        targets = [
            {"endpoint": peer["body"]["endpoint"]}
            for peer in neighbours
            if verify_peer_record(peer, now_ms=self._now())
        ]

        def send(endpoint: str, announcement: dict[str, Any], hops: int) -> bool:
            response = post_json_https(
                endpoint.rstrip("/") + "/v1/peers/announce",
                {"record": announcement, "hopLimit": hops},
            )
            return isinstance(response, dict) and response.get("accepted") is True

        return self.propagate(record, targets, send, hop_limit=hop_limit)

    def observe(self, peer_id: str, *, available: bool) -> float:
        state = self.peers.get(peer_id)
        if state is None: raise KeyError("UNKNOWN_PEER")
        now = self._now()
        state.score = 0.7 * state.score + 0.3 * (1.0 if available else 0.0)
        if available:
            state.successes += 1
            state.last_success_ms = now
        else:
            state.failures += 1
            state.last_failure_ms = now
        return state.score

    def available_peers(self) -> list[PeerState]:
        self.prune()
        return sorted(self.peers.values(), key=lambda p: (-p.score, -p.last_success_ms, p.peer_id))

    def failover(self, failed_peer_id: str) -> PeerState | None:
        return next((p for p in self.available_peers() if p.peer_id != failed_peer_id), None)

    def rotate_sources(self, sources: dict[str, str]) -> list[tuple[str, str]]:
        return sorted(sources.items(), key=lambda item: (-self.source_health.get(item[0], 0.5), item[0]))

    def observe_source(self, source: str, *, available: bool) -> float:
        old = self.source_health.get(source, 0.5)
        score = 0.7 * old + 0.3 * (1.0 if available else 0.0)
        self.source_health[source] = score
        return score
