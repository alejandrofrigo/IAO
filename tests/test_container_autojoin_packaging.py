from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def test_api_container_includes_tools_package_required_by_federation_autojoin():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY tools ./tools" in dockerfile
    assert (ROOT / "tools" / "iao_federation_agent.py").is_file()


def test_container_qualification_requires_federation_autojoin_cycle():
    workflow = (ROOT / ".github" / "workflows" / "container-build.yml").read_text(
        encoding="utf-8"
    )
    assert "IAO_FEDERATION_AUTOJOIN_ERROR" in workflow
    assert "IAO_FEDERATION_AUTOJOIN " in workflow


def test_self_review_explicitly_checks_container_build_and_dockerfile():
    self_review = (
        ROOT / ".github" / "workflows" / "iaogpt-autonomous-self-review.yml"
    ).read_text(encoding="utf-8")
    assert '".github/workflows/container-build.yml"' in self_review
    assert 'infrastructure_review_paths = {"Dockerfile"}' in self_review
    assert "dedicated non-root iao user is required" in self_review
    assert "secret material must not be baked into the image" in self_review


def test_container_workflow_actions_are_sha_pinned_and_jobs_are_bounded():
    workflow = (
        ROOT / ".github" / "workflows" / "container-build.yml"
    ).read_text(encoding="utf-8")
    actions = re.findall(r"(?m)^\s*uses:\s*([^#\s]+)@([0-9a-f]{40})\s*$", workflow)
    assert {name for name, _sha in actions} >= {
        "actions/checkout", "actions/setup-python"
    }
    assert workflow.count("timeout-minutes:") >= 2
    assert workflow.count("persist-credentials: false") == 2
    assert 'Path("web/iaogpt-gpt.html")' in workflow
    assert 'node --check web/iaogpt-gpt.js' in workflow
    assert 'Path("web/index.html")' not in workflow
