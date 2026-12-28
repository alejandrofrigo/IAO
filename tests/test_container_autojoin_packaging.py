from pathlib import Path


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
