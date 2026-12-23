from omega import federation_transport
from tools import iao_node_network_engine


def test_node_network_get_uses_tor_when_required(monkeypatch):
    calls = []
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(
        federation_transport,
        "fetch_tor_https_json",
        lambda url, **kwargs: calls.append((url, kwargs)) or {"nodes": []},
    )
    monkeypatch.setattr(
        federation_transport,
        "fetch_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("node discovery must not fall back to clearnet")
        ),
    )

    status, payload = iao_node_network_engine.http_request(
        "https://directory.example/v1/directory"
    )

    assert status == 200
    assert payload == {"nodes": []}
    assert calls[0][0] == "https://directory.example/v1/directory"


def test_node_network_authenticated_post_uses_tor_and_preserves_hmac(monkeypatch):
    captured = {}
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")

    def fake_post(url, payload, **kwargs):
        captured.update(url=url, payload=payload, kwargs=kwargs)
        return 200, {"ok": True}

    monkeypatch.setattr(
        federation_transport, "post_tor_https_json", fake_post,
    )
    monkeypatch.setattr(
        federation_transport,
        "post_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("node messages must not fall back to clearnet")
        ),
    )

    body = {"node_id": "node-a", "timestamp": 123}
    key = "k" * 48
    status, payload = iao_node_network_engine.http_request(
        "https://peer.example/v1/heartbeat",
        "POST",
        body,
        key,
        "0123456789abcdef",
    )

    headers = captured["kwargs"]["headers"]
    expected_body = __import__("json").dumps(
        body, sort_keys=True, separators=(",", ":")
    ).encode()
    assert status == 200
    assert payload == {"ok": True}
    assert headers["X-IAO-Node"] == "0123456789abcdef"
    assert headers["X-IAO-Signature"] == iao_node_network_engine.signature(
        key, headers["X-IAO-Time"], expected_body
    )
    assert captured["url"] == "https://peer.example/v1/heartbeat"


def test_node_network_uses_pinned_public_transport_when_tor_only_disabled(monkeypatch):
    calls = []
    monkeypatch.delenv("IAO_FEDERATION_TOR_ONLY", raising=False)
    monkeypatch.setattr(
        federation_transport,
        "post_public_json",
        lambda url, payload, **kwargs: calls.append((url, payload, kwargs)) or (200, {"ok": True}),
    )
    monkeypatch.setattr(
        federation_transport,
        "post_tor_https_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor must not be selected when disabled")
        ),
    )

    result = iao_node_network_engine.http_request(
        "https://peer.example/v1/tasks", "POST", {"task_type": "health_check"}
    )

    assert result == (200, {"ok": True})
    assert calls[0][0] == "https://peer.example/v1/tasks"
