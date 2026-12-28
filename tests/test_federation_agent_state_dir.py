import json

from tools.iao_federation_agent import load_nodes


def test_federation_agent_reads_authorized_nodes_from_persistent_state_dir(
    monkeypatch, tmp_path
):
    (tmp_path / "iao-external-nodes.json").write_text(
        json.dumps({
            "nodes": [{
                "authorized": True,
                "url": "https://peer.example",
                "id": "0123456789abcdef",
                "auto_accept": True,
                "auto_grants": ["federation.message"],
            }]
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))

    result = load_nodes()

    assert result["status"] == "VALID"
    assert result["nodes"] == [{
        "url": "https://peer.example",
        "id": "0123456789abcdef",
        "precheck": "URL_ACCEPTED",
        "auto_accept": True,
        "auto_grants": ["federation.message"],
    }]
