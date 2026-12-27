from tools.accredit_merged_prs import classify, summarize_self_review

MERGED_AT = "2026-12-27T02:00:00Z"

def gh(name="tests", conclusion="success", status="completed", completed_at="2026-12-27T01:00:00Z"):
    return {"name": name, "status": status, "conclusion": conclusion,
            "completed_at": completed_at, "started_at": "2026-12-27T00:59:00Z",
            "app": {"slug": "github-actions"}}

def test_all_internal_checks_success_is_pass():
    assert classify([gh("tests")], [], MERGED_AT) == "PASS"

def test_real_internal_failure_before_merge_blocks_accreditation():
    assert classify([gh(conclusion="failure")], [], MERGED_AT) == "FAILED"

def test_cancelled_retry_does_not_override_an_earlier_success():
    assert classify([
        gh(conclusion="cancelled", completed_at="2026-12-27T01:59:00Z"),
        gh(conclusion="success", completed_at="2026-12-27T01:30:00Z"),
    ], [], MERGED_AT) == "PASS"

def test_external_cloudflare_and_vercel_failures_do_not_block_internal_ci():
    cloudflare = {**gh("Workers Builds: iao", "failure"),
                  "app": {"slug": "cloudflare-workers-and-pages"}}
    vercel = {"context": "Vercel", "state": "failure",
              "created_at": "2026-12-27T01:00:00Z"}
    assert classify([gh(), cloudflare], [vercel], MERGED_AT) == "PASS"

def test_post_merge_failure_does_not_rewrite_pre_merge_result():
    assert classify([
        gh(conclusion="success", completed_at="2026-12-27T01:00:00Z"),
        gh(conclusion="failure", completed_at="2026-12-27T02:01:00Z"),
    ], [], MERGED_AT) == "PASS"

def test_pending_internal_check_remains_pending():
    assert classify([gh(status="in_progress", conclusion=None)], [], MERGED_AT) == "PENDING"

def test_external_only_evidence_is_not_internal_ci_evidence():
    external = {**gh("Workers Builds: iao", "success"),
                "app": {"slug": "cloudflare-workers-and-pages"}}
    assert classify([external], [], MERGED_AT) == "NO_CHECK_EVIDENCE"

def test_skipped_only_internal_checks_are_incomplete_not_pass():
    assert classify([gh(conclusion="skipped")], [], MERGED_AT) == "INCOMPLETE_OR_NON_SUCCESS"

def test_skipped_optional_job_does_not_override_successful_tests():
    assert classify([gh("tests"), gh("deploy", "skipped")], [], MERGED_AT) == "PASS"

def test_internal_legacy_status_failure_blocks_accreditation():
    status = {"context": "internal-contract", "state": "failure",
              "created_at": "2026-12-27T01:00:00Z"}
    assert classify([], [status], MERGED_AT) == "FAILED"

def test_self_review_failure_is_recorded_separately_from_technical_ci():
    blocked = gh("IAOGPT self-review evidence (read-only)", "failure")
    assert classify([gh("tests"), blocked], [], MERGED_AT) == "PASS"
    assert summarize_self_review([blocked], MERGED_AT)["status"] == "BLOCKED_OR_REVIEW_ERROR"

def test_self_review_success_is_not_misrepresented_as_approval():
    success = gh("IAOGPT self-review evidence (read-only)", "success")
    assert summarize_self_review([success], MERGED_AT)["status"] == "EVALUATION_COMPLETED_DECISION_REQUIRES_ARTIFACT"
