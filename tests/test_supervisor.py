import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from omega.supervisor import supervise


def _launch_supervisor(child_code: str, shutdown_grace: float = 5.0):
    supervisor_code = (
        "import subprocess,sys;from omega.supervisor import supervise;"
        "raise SystemExit(supervise([sys.executable,'-c',sys.argv[1]], "
        "shutdown_grace=float(sys.argv[2])))"
    )
    return subprocess.Popen(
        [sys.executable, "-c", supervisor_code, child_code, str(shutdown_grace)],
        stdout=subprocess.PIPE, text=True,
        env={**os.environ, "PYTHONPATH": "."},
    )


class SupervisorTests(unittest.TestCase):
    def test_halts_after_restart_limit(self) -> None:
        t0 = time.time()
        self.assertEqual(supervise([sys.executable, "-c", "raise SystemExit(3)"], max_restarts=2, window=60), 1)
        self.assertLess(time.time() - t0, 10)


    def test_unlimited_restart_policy_recovers_after_transient_exit(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "first-run"
            # First launch creates the marker and fails; the next launch succeeds.
            child = (
                "from pathlib import Path;import sys;"
                "p=Path(sys.argv[1]);"
                "sys.exit(0) if p.exists() else (p.touch(),sys.exit(3))"
            )
            self.assertEqual(
                supervise([sys.executable, "-c", child, str(marker)], max_restarts=None),
                0,
            )

    def test_sigterm_stops_child_no_orphans(self) -> None:
        child_code = "import os,time;print(os.getpid(),flush=True);time.sleep(60)"
        p = _launch_supervisor(child_code)
        assert p.stdout is not None
        child = int(p.stdout.readline())
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(10), 0)
        time.sleep(0.1)
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)

    def test_sigterm_kills_child_that_ignores_terminate(self) -> None:
        child_code = (
            "import os,signal,time;"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN);"
            "print(os.getpid(),flush=True);time.sleep(60)"
        )
        p = _launch_supervisor(child_code, shutdown_grace=0.2)
        assert p.stdout is not None
        child = int(p.stdout.readline())
        p.send_signal(signal.SIGTERM)
        self.assertEqual(p.wait(5), 0)
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)

    def test_rejects_invalid_shutdown_grace(self) -> None:
        with self.assertRaises(ValueError):
            supervise([sys.executable, "-c", "pass"], shutdown_grace=0)

    def test_cli_accepts_explicit_command_without_shell(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "omega.supervisor", "--",
             sys.executable, "-c", "raise SystemExit(0)"],
            check=False, timeout=5,
        )
        self.assertEqual(result.returncode, 0)

    def test_restart_events_are_line_delimited_json(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            result = supervise(
                [sys.executable, "-c", "raise SystemExit(3)"],
                max_restarts=0,
                window=60,
            )
        self.assertEqual(result, 1)
        events = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([event["event"] for event in events], ["runtime_exit", "HALT"])


    def test_preserves_operator_llm_router_setting(self) -> None:
        with patch.dict(os.environ, {"IAO_LLM_ROUTER": "0"}):
            with patch("omega.supervisor.subprocess.Popen") as popen:
                popen.return_value.poll.return_value = 0
                popen.return_value.wait.return_value = 0
                self.assertEqual(
                    supervise([sys.executable, "-c", "pass"]), 0
                )
                child_env = popen.call_args.kwargs["env"]
                self.assertEqual(child_env["IAO_LLM_ROUTER"], "0")


    def test_durable_supervisor_state_and_event_log(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            result = supervise(
                [sys.executable, "-c", "raise SystemExit(0)"],
                state_dir=directory,
            )
            self.assertEqual(result, 0)
            status = json.loads((Path(directory) / "status.json").read_text())
            events = [
                json.loads(line)
                for line in (Path(directory) / "events.jsonl").read_text().splitlines()
            ]
            self.assertEqual(status["state"], "STOPPED")
            self.assertTrue(any(event["state"] == "CHILD_STARTED" for event in events))
            self.assertTrue(any(event["state"] == "STOPPED" for event in events))

    def test_supervisor_rejects_second_instance_for_same_state_dir(self) -> None:
        import tempfile
        from omega.supervisor import _DurableState, SupervisorAlreadyRunning

        with tempfile.TemporaryDirectory() as directory:
            first = _DurableState(directory)
            try:
                with self.assertRaises(SupervisorAlreadyRunning):
                    _DurableState(directory)
            finally:
                first.close()
            second = _DurableState(directory)
            second.close()

    def test_supervisor_records_restart_budget_exhaustion(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            result = supervise(
                [sys.executable, "-c", "raise SystemExit(4)"],
                max_restarts=0,
                state_dir=directory,
            )
            self.assertEqual(result, 1)
            status = json.loads((Path(directory) / "status.json").read_text())
            self.assertEqual(status["state"], "HALTED")
            self.assertEqual(status["reason"], "restart_limit")
