from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_accreditation_includes_triggering_merged_pr_outside_configured_range(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "alejandrofrigo/IAO")
    monkeypatch.setenv("PR_RANGE_START", "391")
    monkeypatch.setenv("PR_RANGE_END", "395")
    monkeypatch.setenv("PR_NUMBER", "416")
    monkeypatch.setenv("ACCREDITATION_OUT", str(tmp_path))

    spec = importlib.util.spec_from_file_location(
        "accredit_merged_prs_under_test", ROOT / "tools" / "accredit_merged_prs.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    def fake_api(path):
        if path == "pulls/416":
            return {
                "merged_at": "2026-12-28T17:03:25Z",
                "title": "Integrate first-send federation consent and signed chat transport",
                "html_url": "https://github.com/alejandrofrigo/IAO/pull/416",
                "head": {"sha": "head-sha-416"},
                "merge_commit_sha": "merge-sha-416",
                "base": {"ref": "main"},
            }
        if path == "commits/head-sha-416/check-runs":
            return {
                "check_runs": [
                    {"name": "CI", "status": "completed", "conclusion": "success", "html_url": "https://example.test/ci"}
                ]
            }
        if path == "commits/head-sha-416/status":
            return {"statuses": []}
        return None

    monkeypatch.setattr(module, "api", fake_api)
    monkeypatch.setattr(module, "paged", lambda _path: [])

    module.main()

    report = json.loads((tmp_path / "accreditation.json").read_text(encoding="utf-8"))
    numbers = [item["number"] for item in report["pull_requests"]]
    assert numbers == [391, 392, 393, 394, 395, 416]
    assert report["range"]["additional_prs"] == [416]
    assert report["counts"]["numbers_examined"] == 6
    assert report["counts"]["merged_ci_pass"] == 1
    markdown = (tmp_path / "accreditation.md").read_text(encoding="utf-8")
    assert "# IAOGPT merged PR accreditation: #391–#395 + #416" in markdown
