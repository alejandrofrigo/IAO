import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from omega.mcp_server import router


def _client():
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_mcp_initialize_and_tools_list():
    client = _client()
    initialized = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        },
    )
    assert initialized.status_code == 200
    payload = initialized.json()
    assert payload["result"]["protocolVersion"] == "2025-06-18"
    assert payload["result"]["capabilities"]["tools"]["listChanged"] is False

    listed = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = listed.json()["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["iao.health.live"]
    assert tools[0]["annotations"]["readOnlyHint"] is True


def test_mcp_tool_call_is_read_only_and_does_not_claim_readiness():
    response = _client().post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": "call-1",
            "method": "tools/call",
            "params": {"name": "iao.health.live", "arguments": {}},
        },
    )
    result = response.json()["result"]
    payload = json.loads(result["content"][0]["text"])
    assert payload == {
        "status": "live",
        "service": "iaogpt-api",
        "readiness": "not_asserted",
    }
    assert result["isError"] is False


def test_mcp_rejects_unknown_tools_and_invalid_arguments():
    client = _client()
    unknown = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "shell.exec", "arguments": {}},
        },
    )
    assert unknown.json()["result"]["isError"] is True
    assert unknown.json()["result"]["content"][0]["text"] == "Unknown tool"

    invalid = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "iao.health.live", "arguments": {"command": "id"}},
        },
    )
    assert invalid.json()["result"]["isError"] is True
    assert invalid.json()["result"]["content"][0]["text"] == "Invalid tool arguments"


def test_mcp_notifications_return_no_jsonrpc_response():
    response = _client().post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert response.status_code == 202
    assert response.content == b""


def test_mcp_rejects_non_json_content_type():
    response = _client().post("/mcp", content="{}", headers={"content-type": "text/plain"})
    assert response.status_code == 415


def test_mcp_unknown_tool_returns_tool_level_error():
    response = _client().post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "unknown.tool", "arguments": {}},
        },
    )
    payload = response.json()["result"]
    assert payload["isError"] is True
    assert payload["content"][0]["text"] == "Unknown tool"
