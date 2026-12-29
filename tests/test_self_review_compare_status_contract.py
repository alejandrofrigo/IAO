from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_self_review_accepts_diverged_compare_status_for_mergeable_prs():
    workflow = (ROOT / ".github" / "workflows" / "iaogpt-autonomous-self-review.yml").read_text(
        encoding="utf-8"
    )
    assert 'comparison.get("status") not in {"ahead", "identical", "diverged"}' in workflow


def test_self_review_uses_deterministic_security_checks_for_elevated_workflow_and_docker_paths():
    workflow = (ROOT / ".github" / "workflows" / "iaogpt-autonomous-self-review.yml").read_text(encoding="utf-8")
    assert "reviewed_elevated = workflow_review_paths | infrastructure_review_paths" in workflow
    assert "unreviewed_elevated = [path for path in elevated if path not in reviewed_elevated]" in workflow
    assert "elevated paths without deterministic in-repository security checks" in workflow
    assert "sensitive workflow, infrastructure, identity, authorization, dependency or deployment paths require expanded review" not in workflow
