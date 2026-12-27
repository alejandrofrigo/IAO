from omega.github_auto_merge import BRANCH_PREFIX, evaluate_candidate

def candidate():
    return {"state":"open","draft":False,"node_id":"PR_node","base":{"ref":"main"},"head":{"ref":BRANCH_PREFIX+"repair-1","sha":"a"*40}}

def test_successful_bounded_auto_evolution_pr_is_eligible():
    ok,reasons=evaluate_candidate(candidate(),[{"filename":"omega/tools/repair.py","status":"added"}],[{"status":"completed","conclusion":"success"}])
    assert ok and reasons==[]

def test_unrelated_branch_is_blocked():
    pr=candidate(); pr["head"]["ref"]="feature/unrelated"
    ok,reasons=evaluate_candidate(pr,[{"filename":"README.md","status":"modified"}],[{"status":"completed","conclusion":"success"}])
    assert not ok and "NOT_AN_IAOGPT_AUTO_EVOLUTION_BRANCH" in reasons

def test_pending_checks_block():
    ok,reasons=evaluate_candidate(candidate(),[{"filename":"README.md","status":"modified"}],[{"status":"in_progress","conclusion":None}])
    assert not ok and "CHECKS_NOT_ALL_SUCCESSFUL" in reasons

def test_protected_workflow_change_blocks():
    ok,reasons=evaluate_candidate(candidate(),[{"filename":".github/workflows/ci.yml","status":"modified"}],[{"status":"completed","conclusion":"success"}])
    assert not ok and "PROTECTED_PATH_REQUIRES_FEDERATED_AUTHORIZATION" in reasons

def test_empty_checks_block():
    ok,reasons=evaluate_candidate(candidate(),[{"filename":"README.md","status":"modified"}],[])
    assert not ok and "NO_CHECK_RUNS_REPORTED" in reasons
