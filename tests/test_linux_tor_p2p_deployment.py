from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_linux_node_installer_is_syntax_valid_and_host_scoped() -> None:
    source = (ROOT / "scripts/install_linux_p2p_node.py").read_text(encoding="utf-8")
    ast.parse(source)
    assert 'Path("/opt/iao")' in source
    assert 'Path("/var/lib/tor/iao")' in source
    assert 'HiddenServiceVersion 3' in source
    assert 'HiddenServicePort 4001 127.0.0.1:4001' in source
    assert 'iaogpt-p2p-node.service' in source


def test_deployment_docs_do_not_equate_onion_creation_with_reachability() -> None:
    docs = (ROOT / "docs/LINUX_TOR_P2P_DEPLOYMENT.md").read_text(encoding="utf-8")
    assert "does NOT prove" in docs
    assert "independent Tor client" in docs
    assert "signed IAOGPT protocol handshake" in docs


def test_installer_refuses_to_delete_a_nested_source_checkout() -> None:
    source = (ROOT / "scripts/install_linux_p2p_node.py").read_text(encoding="utf-8")
    assert 'SOURCE_MUST_NOT_BE_NESTED_INSIDE_INSTALL_ROOT' in source
    assert 'INSTALL_ROOT.is_symlink()' in source
