import json
import sys

from omega.continuity import ContinuityJournal
from tools.iao_continuity_supervisor import supervise


def test_supervisor_restarts_crashed_runtime_and_records_recovery(tmp_path):
    marker = tmp_path / "starts.json"
    code = (
        "import json, pathlib, sys; "
        "p=pathlib.Path(sys.argv[1]); "
        "n=json.loads(p.read_text()) if p.exists() else 0; "
        "p.write_text(json.dumps(n+1)); "
        "sys.exit(1 if n == 0 else 0)"
    )
    result = supervise(
        [sys.executable, "-c", code, str(marker)],
        tmp_path / "state",
        max_restarts=2,
        min_backoff=0.001,
        max_backoff=0.002,
    )

    assert result == 0
    assert json.loads(marker.read_text()) == 2
    journal = ContinuityJournal(tmp_path / "state" / "supervisor")
    verified = journal.verify()
    assert verified["valid"] is True
    events = [json.loads(line) for line in journal.events_path.read_text().splitlines()]
    assert any(event["event_type"] == "SUPERVISOR_CHILD_CRASHED" for event in events)
    assert any(event["event_type"] == "SUPERVISOR_CHILD_EXITED_CLEANLY" for event in events)
