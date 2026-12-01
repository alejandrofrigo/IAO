"""Scoped read-only tool bridge for the logical ChatGPT cognitive node.

This is an authenticated IAO tool surface, not a persistent ChatGPT process or
a claim that ChatGPT itself owns a cryptographic P2P identity.
"""
from __future__ import annotations

import re
from typing import Any

from omega.policy import authorize

NODE_ID = "chatgpt-session-bridge"
NODE_PROTOCOL = "iao-cognitive/1"
MAX_ARGUMENTS = 16


class CognitiveBridgeError(ValueError):
    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


class CognitiveBridge:
    """Expose a small allowlist of owner-scoped, read-only IAO tools."""

    def __init__(self, store: Any, *, clock: Any) -> None:
        self.store = store
        self.clock = clock

    @staticmethod
    def _require(principal: Any, capability: str) -> None:
        decision = authorize(
            capability,
            authenticated=True,
            approved_capabilities=set(principal.scopes),
        )
        if not decision.allowed:
            raise CognitiveBridgeError(decision.reason, 403)

    def descriptor(self, principal: Any) -> dict[str, Any]:
        self._require(principal, "cognitive.read")
        return {
            "protocol": NODE_PROTOCOL,
            "node_id": NODE_ID,
            "node_type": "interactive_cognitive_bridge",
            "transport": "authenticated_iao_api",
            "session_subject": principal.subject,
            "authority": "READ_ONLY",
            "availability": "SESSION_BOUND",
            "tools": ["iao.status", "iao.task.get", "iao.memory.list"],
        }

    def tools(self, principal: Any) -> dict[str, Any]:
        self._require(principal, "cognitive.read")
        return {
            "tools": [
                {
                    "name": "iao.status",
                    "description": "Read IAO database, audit-chain and registered tool status.",
                    "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                    "required_scope": "cognitive.read",
                    "effect": "READ_ONLY",
                },
                {
                    "name": "iao.task.get",
                    "description": "Read one task owned by the authenticated session subject.",
                    "input_schema": {
                        "type": "object",
                        "properties": {"task_id": {"type": "string", "maxLength": 64}},
                        "required": ["task_id"],
                        "additionalProperties": False,
                    },
                    "required_scope": "cognitive.read",
                    "effect": "READ_ONLY",
                },
                {
                    "name": "iao.memory.list",
                    "description": "List unexpired memories belonging to the authenticated subject.",
                    "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                    "required_scope": "memory.read",
                    "effect": "READ_ONLY",
                },
            ]
        }

    def call(self, principal: Any, name: Any, arguments: Any) -> dict[str, Any]:
        if not isinstance(name, str):
            raise CognitiveBridgeError("INVALID_TOOL_NAME")
        if not isinstance(arguments, dict) or len(arguments) > MAX_ARGUMENTS:
            raise CognitiveBridgeError("INVALID_TOOL_ARGUMENTS")
        if name == "iao.status":
            self._require(principal, "cognitive.read")
            if arguments:
                raise CognitiveBridgeError("INVALID_TOOL_ARGUMENTS")
            result = {
                "database": bool(self.store.ping()),
                "audit": self.store.audit_status(),
            }
            # This bridge intentionally reports only the core store status.
            self.store.audit(
                principal.subject, "COGNITIVE_TOOL_READ", NODE_ID,
                tool=name, decision="ALLOW",
            )
            return result
        if name == "iao.task.get":
            self._require(principal, "cognitive.read")
            if set(arguments) != {"task_id"}:
                raise CognitiveBridgeError("INVALID_TOOL_ARGUMENTS")
            task_id = arguments.get("task_id")
            if not isinstance(task_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", task_id):
                raise CognitiveBridgeError("INVALID_TASK_ID")
            task = self.store.get_task(task_id, principal.subject)
            if task is None:
                raise CognitiveBridgeError("NOT_FOUND", 404)
            result = {
                "id": task["id"],
                "state": task["state"],
                "created_at": task["created_at"],
                "updated_at": task["updated_at"],
                "result": task.get("result_json"),
            }
        elif name == "iao.memory.list":
            self._require(principal, "memory.read")
            if arguments:
                raise CognitiveBridgeError("INVALID_TOOL_ARGUMENTS")
            from datetime import datetime, timezone
            now = datetime.fromtimestamp(self.clock(), timezone.utc).isoformat()
            result = {"memories": self.store.memory_list(principal.subject, now)[:100]}
        else:
            raise CognitiveBridgeError("TOOL_NOT_FOUND", 404)

        self.store.audit(
            principal.subject, "COGNITIVE_TOOL_READ", NODE_ID,
            tool=name, decision="ALLOW",
        )
        return result
