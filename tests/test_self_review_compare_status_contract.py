from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_self_review_accepts_diverged_compare_status_for_mergeable_prs():
    workflow = (ROOT / ".github" / "workflows" / "iaogpt-autonomous-self-review.yml").read_text(
        encoding="utf-8"
    )
    assert 'comparison.get("status") not in {"ahead", "identical", "diverged"}' in workflow
