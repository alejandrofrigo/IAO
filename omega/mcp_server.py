"""Minimal, read-only Model Context Protocol server over Streamable HTTP.

Implements JSON-RPC initialization, ping, tools/list and tools/call. The
exposed tool surface is deliberately read-only; no repository, shell, secrets,
or privileged runtime operations are exposed through MCP.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

router = APIRouter(tags=["mcp"])
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26")
SERVER_INFO = {"name": "iaogpt-mcp", "version": "1.0.0"}
MAX_REQUEST_BYTES = 64 * 1024

TOOLS = [
    {
        "name": "iao.health.live",
        "description": (
            "Return IAOGPT API liveness; this does not imply production readiness "
            "or peer connectivity."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    }
]


def _error(request_id: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}},
        headers={"Cache-Control": "no-store"},
    )


def _result(request_id: Any, result: dict[str, Any]) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={"jsonrpc": "2.0", "id": request_id, "result": result},
        headers={"Cache-Control": "no-store"},
    )


def _tool_result(name: str, arguments: Any) -> dict[str, Any]:
    if name != "iao.health.live":
        raise KeyError("UNKNOWN_TOOL")
    if not isinstance(arguments, dict) or arguments:
        raise ValueError("INVALID_TOOL_ARGUMENTS")
    payload = {"status": "live", "service": "iaogpt-api", "readiness": "not_asserted"}
    return {
        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
        "isError": False,
    }


@router.post("/mcp")
async def mcp_streamable_http(request: Request):
    """Handle one JSON-RPC message per Streamable HTTP POST."""
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        return JSONResponse(status_code=415, content={"error": "CONTENT_TYPE_MUST_BE_JSON"})
    raw = await request.body()
    if len(raw) > MAX_REQUEST_BYTES:
        return JSONResponse(status_code=413, content={"error": "MCP_REQUEST_TOO_LARGE"})
    try:
        message = json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        return _error(None, -32700, "Parse error")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, -32600, "Invalid Request")

    request_id = message.get("id")
    is_notification = "id" not in message
    method = message.get("method")
    params = message.get("params", {})
    if not isinstance(method, str) or not isinstance(params, dict):
        return (
            Response(status_code=202)
            if is_notification
            else _error(request_id, -32600, "Invalid Request")
        )
    if not is_notification and (
        isinstance(request_id, bool) or not isinstance(request_id, (str, int, float, type(None)))
    ):
        return _error(None, -32600, "Invalid Request")

    if is_notification:
        # MCP notifications (including notifications/initialized) have no JSON-RPC response.
        return Response(status_code=202)

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return _result(request_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": (
                "IAOGPT exposes read-only liveness inspection only. "
                "Liveness is not production readiness."
            ),
        })
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str):
            return _error(request_id, -32602, "Invalid params")
        try:
            return _result(request_id, _tool_result(name, arguments))
        except KeyError:
            return _result(request_id, {
                "content": [{"type": "text", "text": "Unknown tool"}],
                "isError": True,
            })
        except ValueError:
            return _result(request_id, {
                "content": [{"type": "text", "text": "Invalid tool arguments"}],
                "isError": True,
            })
    return _error(request_id, -32601, "Method not found")
