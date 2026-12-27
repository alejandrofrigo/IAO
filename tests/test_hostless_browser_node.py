from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_hostless_browser_runtime_is_integrated_into_public_chat():
    html = (ROOT / "web" / "local-chat.html").read_text(encoding="utf-8")
    assert 'id="hostless-node"' in html
    assert 'src="./hostless-node.js"' in html
    assert 'id="hostless-status"' in html
    assert 'id="hostless-add"' in html


def test_browser_node_uses_bounded_local_persistent_storage_and_tab_gossip():
    source = (ROOT / "web" / "hostless-node.js").read_text(encoding="utf-8")
    assert 'indexedDB.open(DB_NAME, 1)' in source
    assert 'BroadcastChannel(CHANNEL)' in source
    assert "const MAX_ITEMS = 256" in source
    assert "const MAX_BYTES = 256 * 1024" in source
    assert 'state: "STORED_LOCAL_ONLY"' in source
    assert 'state: "RECEIVED_FROM_LOCAL_TAB"' in source
    assert "IAO_LOCAL_ITEM_ANNOUNCED" in source


def test_offline_shell_does_not_cache_api_responses():
    source = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert 'cache.addAll(SHELL)' in source
    assert 'url.pathname.includes("/v1/")' in source
    assert "request.method !== \"GET\"" in source
    assert "self.clients.claim()" in source
