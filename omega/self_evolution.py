"""Bounded, durable orchestration for IAOGPT self-evolution.

The engine continuously observes, plans, validates and dispatches registered
internal capabilities. It never evaluates model-generated code or executes
arbitrary shell commands. Mutating handlers require an injected authority
verifier; production integrations must supply cryptographic device/operator
verification rather than a permissive test stub.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

MAX_ACTIONS_PER_CYCLE = 16
MAX_PAYLOAD_BYTES = 32_768
MAX_INTERVAL_SECONDS = 3_600
MIN_INTERVAL_SECONDS = 1

READ_ONLY_ACTIONS = frozenset({
    "self_check", "capability_scan", "improvement_plan", "architecture_review",
    "decentralization_audit", "peer_resilience", "dht_durability", "tor_privacy",
    "android_recovery", "identity_security", "resource_efficiency", "repair_proposal",
    "distributed_storage", "distributed_compute", "peer_discovery", "transport_failover",
    "capability_federation", "privacy_preserving", "dht_republication", "android_sync",
    "zero_central_dependency", "peer_recovery_check",
})
# These patches are written only to a quarantined workspace, never deployed.
STAGING_ACTIONS = frozenset({"stage_code_repair", "validate_code_repair", "rollback_code_repair", "run_isolated_repair_tests", "peer_promotion_check"})
MUTATING_ACTIONS = frozenset({"recover_component", "optimize_runtime", "github_auto_merge_scan"})
ALLOWED_ACTIONS = READ_ONLY_ACTIONS | STAGING_ACTIONS | MUTATING_ACTIONS

Observer = Callable[[], Mapping[str, object]]
Planner = Callable[[Mapping[str, object]], Sequence["EvolutionAction"]]
Handler = Callable[[Mapping[str, object]], Mapping[str, object]]
AuthorityVerifier = Callable[[str, Mapping[str, object]], bool]


class EvolutionError(RuntimeError):
    """Raised when an evolution cycle violates its contract."""


@dataclass(frozen=True)
class EvolutionAction:
    kind: str
    payload: Mapping[str, object]


class SelfEvolutionEngine:
    """Persistent observe-plan-authorize-dispatch-audit loop.

    Autonomy is intentionally broad for observation and planning. Execution is
    capability-based: only handlers registered by trusted application code can
    run, and every state-changing action must pass the injected authority check.
    """

    def __init__(
        self,
        state_dir: str | Path,
        *,
        observer: Observer,
        planner: Planner,
        handlers: Mapping[str, Handler],
        authority_verifier: AuthorityVerifier | None = None,
    ) -> None:
        if not callable(observer) or not callable(planner):
            raise EvolutionError("OBSERVER_AND_PLANNER_REQUIRED")
        if not handlers or any(kind not in ALLOWED_ACTIONS for kind in handlers):
            raise EvolutionError("HANDLER_NOT_ALLOWLISTED")
        if any(not callable(handler) for handler in handlers.values()):
            raise EvolutionError("HANDLER_MUST_BE_CALLABLE")
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / "self-evolution.sqlite3"
        self.observer = observer
        self.planner = planner
        self.handlers = dict(handlers)
        self.authority_verifier = authority_verifier
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    def _initialize(self) -> None:
        with closing(self._connect()) as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS evolution_events (
                    event_id TEXT PRIMARY KEY,
                    cycle_id TEXT NOT NULL,
                    action_kind TEXT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN
                      ('OBSERVED','PLANNED','DENIED','SUCCEEDED','FAILED')),
                    detail_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )"""
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_evolution_cycle "
                "ON evolution_events(cycle_id, created_at)"
            )
            db.commit()

    @staticmethod
    def _json_object(value: Mapping[str, object], *, limit: int = MAX_PAYLOAD_BYTES) -> str:
        if not isinstance(value, Mapping):
            raise EvolutionError("PAYLOAD_MUST_BE_OBJECT")
        try:
            encoded = json.dumps(dict(value), sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise EvolutionError("PAYLOAD_NOT_JSON_SERIALIZABLE") from exc
        if len(encoded.encode("utf-8")) > limit:
            raise EvolutionError("PAYLOAD_TOO_LARGE")
        return encoded

    def _record(
        self,
        cycle_id: str,
        kind: str,
        payload_digest: str,
        state: str,
        detail: Mapping[str, object],
    ) -> None:
        with closing(self._connect()) as db:
            db.execute(
                """INSERT INTO evolution_events
                   (event_id,cycle_id,action_kind,payload_digest,state,detail_json,created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (
                    uuid.uuid4().hex,
                    cycle_id,
                    kind,
                    payload_digest,
                    state,
                    self._json_object(detail),
                    time.time(),
                ),
            )
            db.commit()

    def run_cycle(self) -> dict[str, object]:
        """Run one fully audited cycle; individual action failures do not hide others."""
        cycle_id = uuid.uuid4().hex
        observation = dict(self.observer())
        observation_json = self._json_object(observation)
        observation_digest = hashlib.sha256(observation_json.encode("utf-8")).hexdigest()
        self._record(
            cycle_id, "observation", observation_digest, "OBSERVED",
            {"observation_digest": observation_digest},
        )

        proposed = self.planner(observation)
        if not isinstance(proposed, Sequence) or isinstance(proposed, (str, bytes)):
            raise EvolutionError("PLANNER_MUST_RETURN_ACTION_SEQUENCE")
        if len(proposed) > MAX_ACTIONS_PER_CYCLE:
            raise EvolutionError("TOO_MANY_ACTIONS")

        results: list[dict[str, object]] = []
        for action in proposed:
            if not isinstance(action, EvolutionAction):
                raise EvolutionError("PLANNER_RETURNED_INVALID_ACTION")
            if action.kind not in ALLOWED_ACTIONS:
                raise EvolutionError("ACTION_NOT_ALLOWLISTED")
            payload_json = self._json_object(action.payload)
            digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
            self._record(cycle_id, action.kind, digest, "PLANNED", {"payload_digest": digest})

            handler = self.handlers.get(action.kind)
            if handler is None:
                self._record(cycle_id, action.kind, digest, "DENIED", {"reason": "HANDLER_NOT_REGISTERED"})
                results.append({"kind": action.kind, "state": "DENIED", "reason": "HANDLER_NOT_REGISTERED"})
                continue

            if action.kind in MUTATING_ACTIONS:
                verifier = self.authority_verifier
                if verifier is None or not verifier(action.kind, action.payload):
                    self._record(cycle_id, action.kind, digest, "DENIED", {"reason": "AUTHORITY_NOT_VERIFIED"})
                    results.append({"kind": action.kind, "state": "DENIED", "reason": "AUTHORITY_NOT_VERIFIED"})
                    continue

            try:
                result = dict(handler(dict(action.payload)))
                result_json = self._json_object(result)
                self._record(
                    cycle_id, action.kind, digest, "SUCCEEDED",
                    {"result_digest": hashlib.sha256(result_json.encode("utf-8")).hexdigest()},
                )
                results.append({"kind": action.kind, "state": "SUCCEEDED", "result": result})
            except Exception as exc:
                code = type(exc).__name__
                self._record(cycle_id, action.kind, digest, "FAILED", {"error_type": code})
                results.append({"kind": action.kind, "state": "FAILED", "error_type": code})

        return {
            "cycle_id": cycle_id,
            "observation_digest": observation_digest,
            "planned_actions": len(proposed),
            "results": results,
        }

    def run_forever(
        self,
        stop_event: threading.Event,
        *,
        interval_seconds: int = 30,
    ) -> None:
        """Run continuously until the owning peer requests a graceful stop."""
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int):
            raise EvolutionError("INVALID_INTERVAL")
        if not MIN_INTERVAL_SECONDS <= interval_seconds <= MAX_INTERVAL_SECONDS:
            raise EvolutionError("INVALID_INTERVAL")
        while not stop_event.is_set():
            try:
                self.run_cycle()
            except Exception as exc:
                # Keep the loop alive, but record only the exception class to avoid
                # leaking payloads, credentials, or model-generated sensitive text.
                self._record(
                    uuid.uuid4().hex, "cycle", "", "FAILED",
                    {"error_type": type(exc).__name__},
                )
            stop_event.wait(interval_seconds)

    def recent_events(self, limit: int = 100) -> list[dict[str, object]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1_000:
            raise EvolutionError("INVALID_EVENT_LIMIT")
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT cycle_id,action_kind,payload_digest,state,detail_json,created_at
                   FROM evolution_events ORDER BY created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [
            {
                "cycle_id": row[0],
                "action_kind": row[1],
                "payload_digest": row[2],
                "state": row[3],
                "detail": json.loads(row[4]),
                "created_at": row[5],
            }
            for row in rows
        ]
