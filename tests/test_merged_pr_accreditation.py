from tools.accredit_merged_prs import classify


def test_all_reported_checks_success_is_pass():
    assert classify(
        [{"status": "completed", "conclusion": "success"}],
        [{"state": "success"}],
    ) == "PASS"


def test_any_failed_check_blocks_accreditation():
    assert classify(
        [{"status": "completed", "conclusion": "failure"}],
        [{"state": "success"}],
    ) == "FAILED"


def test_running_check_is_pending():
    assert classify(
        [{"status": "in_progress", "conclusion": None}],
        [],
    ) == "PENDING"


def test_missing_check_evidence_is_not_a_pass():
    assert classify([], []) == "NO_CHECK_EVIDENCE"


def test_neutral_or_skipped_checks_are_not_misreported_as_pass():
    assert classify(
        [{"status": "completed", "conclusion": "neutral"}],
        [],
    ) == "INCOMPLETE_OR_NON_SUCCESS"
