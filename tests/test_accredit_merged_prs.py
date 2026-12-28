from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_accreditation_includes_triggering_merged_pr_outside_configured_range(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "alejandrofrigo/IAO")
    monkeypatch.setenv("PR_RANGE_START", "391")
    monkeypatch.setenv("PR_RANGE_END", "395")
    monkeypatch.setenv("PR_NUMBERS", "416,417")
    monkeypatch.setenv("ACCREDITATION_OUT", str(tmp_path))

    spec = importlib.util.spec_from_file_location(
        "accredit_merged_prs_under_test", ROOT / "tools" / "accredit_merged_prs.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    def fake_api(path):
        if path in ("pulls/416", "pulls/417"):
            number = int(path.rsplit("/", 1)[1])
            return {
                "merged_at": "2026-12-28T17:03:25Z",
                "title": f"Test merged PR #{number}",
                "html_url": f"https://github.com/alejandrofrigo/IAO/pull/{number}",
                "head": {"sha": f"head-sha-{number}"},
                "merge_commit_sha": f"merge-sha-{number}",
                "base": {"ref": "main"},
            }
        if path in ("commits/head-sha-416/check-runs", "commits/head-sha-417/check-runs"):
            return {
                "check_runs": [
                    {"name": "CI", "status": "completed", "conclusion": "success", "html_url": "https://example.test/ci"},
                    {"name": "merged-pr-accreditation-report", "status": "in_progress", "conclusion": None, "html_url": "https://example.test/accredit"}
                ]
            }
        if path in ("commits/head-sha-416/status", "commits/head-sha-417/status"):
            return {"statuses": []}
        return None

    monkeypatch.setattr(module, "api", fake_api)
    monkeypatch.setattr(module, "paged", lambda _path: [])

    module.main()

    report = json.loads((tmp_path / "accreditation.json").read_text(encoding="utf-8"))
    numbers = [item["number"] for item in report["pull_requests"]]
    assert numbers == [391, 392, 393, 394, 395, 416, 417]
    assert report["range"]["additional_prs"] == [416, 417]
    assert report["counts"]["numbers_examined"] == 7
    assert report["counts"]["merged_ci_pass"] == 2
    markdown = (tmp_path / "accreditation.md").read_text(encoding="utf-8")
    assert "# IAOGPT merged PR accreditation: #391–#395 + #416, #417" in markdown
    assert module.classify([
        {"name": "merged-pr-accreditation-report", "status": "in_progress", "conclusion": None},
        {"name": "Python 3.12", "status": "completed", "conclusion": "success"},
    ], []) == "PASS"
