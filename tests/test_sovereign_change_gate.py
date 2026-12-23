from __future__ import annotations

import pytest

from omega.sovereign_change_gate import (
    SovereignChangeRejected,
    validate_change_proposal,
)


def proposal(path="omega/tools/example.py", content="VALUE = 1\n"):
    return {"files": {path: {"expected_sha256": "", "content": content}}}


def test_valid_proposal_gets_deterministic_digest():
    first = validate_change_proposal(proposal())
    second = validate_change_proposal(proposal())
    assert first["status"] == "SOVEREIGN_CHANGE_GATE_PASSED"
    assert first["proposal_digest"] == second["proposal_digest"]
    assert first["live_activation"] == "DENIED"


@pytest.mark.parametrize("path", [
    "../../outside.py",
    "omega/self_evolution_runtime.py",
    "omega/tools/.hidden.py",
    "deploy/entrypoint.py",
    "/tmp/evil.py",
])
def test_rejects_paths_outside_unprivileged_repair_scope(path):
    with pytest.raises(SovereignChangeRejected):
        validate_change_proposal(proposal(path=path))


@pytest.mark.parametrize("source", [
    "import subprocess\n",
    "from subprocess import run\n",
    "eval('1 + 1')\n",
    "exec('x = 1')\n",
    "import os\nos.system('touch /tmp/unsafe')\n",
    "import os\nos.popen('id')\n",
])
def test_rejects_process_and_dynamic_code_execution(source):
    with pytest.raises(SovereignChangeRejected):
        validate_change_proposal(proposal(content=source))


def test_rejects_syntax_errors_and_oversized_content():
    with pytest.raises(SovereignChangeRejected, match="PYTHON_SYNTAX_INVALID"):
        validate_change_proposal(proposal(content="def broken(:\n"))
    with pytest.raises(SovereignChangeRejected, match="CHANGE_SIZE_LIMIT_EXCEEDED"):
        validate_change_proposal(proposal(content="X = '" + ("x" * 17_000) + "'\n"))


def test_rejects_invalid_base_digest():
    with pytest.raises(SovereignChangeRejected, match="BASE_DIGEST_FORMAT_INVALID"):
        validate_change_proposal({
            "files": {"omega/tools/example.py": {
                "expected_sha256": "not-a-sha256", "content": "VALUE = 1\n"
            }}
        })
