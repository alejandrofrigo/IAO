from tools.iao_federation_agent import load_nodes, verify_node


def test_legacy_https_agent_never_reads_node_directory(monkeypatch, tmp_path):
    (tmp_path / "iao-external-nodes.json").write_text(
        '{"nodes":[{"authorized":true,"url":"https://peer.example","id":"0123456789abcdef"}]}',
        encoding="utf-8",
    )
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    result = load_nodes()
    assert result["status"] == "DISABLED_BY_SOVEREIGN_POLICY"
    assert result["nodes"] == []
    assert verify_node({"url": "https://peer.example"})["verdict"] == "REJECTED"
