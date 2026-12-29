from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def test_api_container_includes_the_native_peer_runtime_tools():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY tools ./tools" in dockerfile
    assert (ROOT / "tools" / "iao_libp2p_federation_node.py").is_file()
    assert "LEGACY_HTTPS_FEDERATION_AGENT_DISABLED_P2P_ONLY" in (ROOT / "tools" / "iao_federation_agent.py").read_text(encoding="utf-8")


def test_container_qualification_prohibits_legacy_central_discovery_workers():
    workflow = (ROOT / ".github" / "workflows" / "container-build.yml").read_text(
        encoding="utf-8"
    )
    assert "legacy_central_discovery_workers=DISABLED" in workflow
    assert "IAO_FEDERATION_AUTOJOIN_ERROR" not in workflow
    assert "IAO_FEDERATION_AUTOJOIN " not in workflow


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


def test_root_page_redirects_to_the_new_iaogpt_chat():
    index = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert 'window.location.replace("./iaogpt-gpt.html"' in index
    assert 'href="./iaogpt-gpt.html"' in index
    assert "legacy" not in index.lower()


def test_public_shell_and_api_image_package_only_the_new_chat_entrypoint():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    service_worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert "COPY web/iaogpt-gpt.html ./public/iaogpt-gpt.html" in dockerfile
    assert "COPY web/iaogpt-gpt.js ./public/iaogpt-gpt.js" in dockerfile
    assert "COPY web/hostless-federation.js ./public/hostless-federation.js" in dockerfile
    assert '"./index.html"' not in service_worker
    assert '"./iaogpt-gpt.html"' in service_worker
    assert 'CACHE_PREFIX + "v10"' in service_worker
