from tools.accredit_merged_prs import classify


def test_all_reported_checks_success_is_pass():
    assert classify(
        [{"status": "completed", "conclusion": "success"}],
        [{"state": "success"}],
    ) == "PASS"


def test_any_failed_required_check_blocks_accreditation():
    assert classify(
        [{"name": "required", "status": "completed", "conclusion": "failure"}],
        [],
    ) == "FAILED"


def test_successful_rerun_supersedes_cancelled_duplicate():
    assert classify(
        [
            {"name": "Python 3.12", "status": "completed", "conclusion": "cancelled"},
            {"name": "Python 3.12", "status": "completed", "conclusion": "success"},
        ],
        [],
    ) == "PASS"


def test_optional_cloudflare_and_policy_review_do_not_block_core_ci():
    assert classify(
        [
            {"name": "Workers Builds: iao", "status": "completed", "conclusion": "failure"},
            {"name": "IAOGPT self-review evidence (read-only)", "status": "completed", "conclusion": "failure"},
            {"name": "Python 3.12", "status": "completed", "conclusion": "success"},
        ],
        [{"state": "failure"}],
    ) == "PASS"


def test_skipped_deployment_job_is_not_a_core_failure():
    assert classify(
        [
            {"name": "Python 3.12", "status": "completed", "conclusion": "success"},
            {"name": "deploy", "status": "completed", "conclusion": "skipped"},
        ],
        [],
    ) == "PASS"


def test_running_check_is_pending():
    assert classify(
        [{"status": "in_progress", "conclusion": None}],
        [],
    ) == "PENDING"


def test_missing_check_evidence_is_not_a_pass():
    assert classify([], []) == "NO_CHECK_EVIDENCE"


def test_cancelled_only_required_check_is_incomplete():
    assert classify(
        [{"name": "required", "status": "completed", "conclusion": "cancelled"}],
        [],
    ) == "INCOMPLETE_OR_NON_SUCCESS"


def test_neutral_only_required_check_is_incomplete():
    assert classify(
        [{"name": "required", "status": "completed", "conclusion": "neutral"}],
        [],
    ) == "INCOMPLETE_OR_NON_SUCCESS"

def test_skipped_only_required_check_is_incomplete_not_pass():
    assert classify(
        [{"name": "required", "status": "completed", "conclusion": "skipped"}],
        [],
    ) == "INCOMPLETE_OR_NON_SUCCESS"


def test_optional_deployment_and_publish_jobs_are_not_core_ci_gates():
    assert classify(
        [
            {"name": "Python 3.12", "status": "completed", "conclusion": "success"},
            {"name": "deploy", "status": "completed", "conclusion": "skipped"},
            {"name": "publish", "status": "completed", "conclusion": "skipped"},
            {"name": "Build and publish production OCI images", "status": "completed", "conclusion": "skipped"},
        ],
        [],
    ) == "PASS"
