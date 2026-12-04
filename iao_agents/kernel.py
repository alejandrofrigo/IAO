"""Policy-first agent routing; never executes model output or shell code."""
from __future__ import annotations
import hashlib, json, os, time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable
from iao_build.supervisor import Queue
@dataclass(frozen=True)
class AgentProfile:
    agent_id: str
    role: str
    task_kinds: frozenset[str]
    capabilities: frozenset[str]
    privileged: bool = False
DEFAULT_AGENTS = (
    AgentProfile("architect", "architecture and planning", frozenset({"plan"}), frozenset({"inspect", "plan"})),
    AgentProfile("builder", "bounded implementation and packaging", frozenset({"build_container"}), frozenset({"package"}), True),
    AgentProfile("test_engineer", "tests and regression verification", frozenset({"run_tests"}), frozenset({"test", "verify"})),
    AgentProfile("reviewer", "independent change review", frozenset({"review"}), frozenset({"review", "inspect"})),
    AgentProfile("security_auditor", "security and policy audit", frozenset({"security_audit"}), frozenset({"audit", "inspect"})),
    AgentProfile("recovery_operator", "checkpoint and recovery operations", frozenset({"checkpoint"}), frozenset({"checkpoint", "recover"})),
)
class DirectiveRejected(ValueError):
    pass
class AgentKernel:
    """Routes signed directives to bounded roles and the durable queue.
    device_verifier must validate canonical bytes using the enrolled primary-device
    signature scheme. There is deliberately no shared-secret or unsigned fallback.
    """
    def __init__(self, queue: Queue, *, device_verifier: Callable[[bytes, str], bool],
                 approval_verifier: Callable[[bytes, str], bool] | None = None,
                 agents: Iterable[AgentProfile] = DEFAULT_AGENTS) -> None:
        self.queue, self.device_verifier, self.approval_verifier = queue, device_verifier, approval_verifier
        self.agents = tuple(agents)
    @staticmethod
    def canonical_directive(kind: str, payload: dict[str, Any], dedupe_key: str) -> bytes:
        envelope = {"dedupe_key": dedupe_key, "kind": kind, "payload": payload, "protocol": "IAO-AGENT-DIRECTIVE-V1"}
        return json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    @staticmethod
    def _validate_payload(payload: dict[str, Any]) -> None:
        forbidden = {"secret", "token", "password", "private_key", "signature", "api_key", "credential"}
        def walk(value: Any, depth: int = 0) -> None:
            if depth > 8:
                raise DirectiveRejected("DIRECTIVE_TOO_DEEP")
            if isinstance(value, dict):
                for key, child in value.items():
                    if not isinstance(key, str) or any(part in key.lower() for part in forbidden):
                        raise DirectiveRejected("SENSITIVE_FIELD_FORBIDDEN")
                    walk(child, depth + 1)
            elif isinstance(value, list):
                for child in value:
                    walk(child, depth + 1)
            elif not isinstance(value, (str, int, float, bool, type(None))):
                raise DirectiveRejected("NON_JSON_DIRECTIVE_VALUE")
        walk(payload)
        try:
            encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        except (TypeError, ValueError):
            raise DirectiveRejected("INVALID_DIRECTIVE") from None
        if len(encoded.encode("utf-8")) > 65536:
            raise DirectiveRejected("DIRECTIVE_TOO_LARGE")

    def route(self, kind: str) -> AgentProfile:
        matches = [agent for agent in self.agents if kind in agent.task_kinds]
        if len(matches) != 1:
            raise DirectiveRejected("TASK_KIND_NOT_UNIQUELY_ROUTABLE")
        return matches[0]
    def submit(self, kind: str, payload: dict[str, Any], dedupe_key: str, *, device_signature: str,
               approval_signature: str | None = None) -> tuple[str, bool, str]:
        if not isinstance(payload, dict) or not isinstance(dedupe_key, str) or not dedupe_key or len(dedupe_key) > 200:
            raise DirectiveRejected("INVALID_DIRECTIVE")
        self._validate_payload(payload)
        agent = self.route(kind)
        canonical = self.canonical_directive(kind, payload, dedupe_key)
        try: authorized = self.device_verifier(canonical, device_signature)
        except Exception: authorized = False
        if not authorized: raise DirectiveRejected("PRIMARY_DEVICE_SIGNATURE_REQUIRED")
        if agent.privileged:
            if self.approval_verifier is None or not isinstance(approval_signature, str):
                raise DirectiveRejected("HUMAN_APPROVAL_REQUIRED")
            try: approved = self.approval_verifier(canonical, approval_signature)
            except Exception: approved = False
            if not approved: raise DirectiveRejected("HUMAN_APPROVAL_INVALID")
        task_id, created = self.queue.enqueue(kind, payload, dedupe_key)
        return task_id, created, agent.agent_id
class LearningJournal:
    """Append-only metadata-only journal; payloads and secrets are never persisted."""
    ALLOWED_FIELDS = frozenset({"agent_id", "skill_id", "outcome", "duration_ms", "test_count", "failure_class", "commit_sha"})
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path); self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink() or (self.path.exists() and not self.path.is_file()): raise RuntimeError("LEARNING_JOURNAL_PATH_REFUSED")
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600); os.close(fd)
        os.chmod(self.path, 0o600)
    def append(self, event: dict[str, Any]) -> str:
        safe = {key: event[key] for key in self.ALLOWED_FIELDS if key in event}
        if not safe or any(not isinstance(value, (str, int, float, bool, type(None))) for value in safe.values()): raise ValueError("INVALID_LEARNING_EVENT")
        encoded = json.dumps({"ts": int(time.time()), **safe}, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(encoded + "\n"); stream.flush(); os.fsync(stream.fileno())
        return digest
