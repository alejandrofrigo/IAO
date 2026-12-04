import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from omega.federation_autojoin import run_cycle


class NoImplicitFederationEnrollmentTests(unittest.TestCase):
    def test_authorized_candidate_still_requires_local_acceptance_on_both_nodes(self):
        class MustNotEnroll:
            def enroll(self, *_args, **_kwargs):
                raise AssertionError("discovery must never enroll a peer")

        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            configured = {
                "status": "VALID",
                "nodes": [{
                    "precheck": "URL_ACCEPTED",
                    "node_id": "0123456789abcdef",
                    "url": "https://peer.example.test",
                }],
            }
            with patch("tools.iao_federation_agent.load_nodes", return_value=configured):
                result = run_cycle(MustNotEnroll(), state)

            self.assertEqual(result["status"], "MANUAL_ACCEPTANCE_REQUIRED")
            self.assertEqual(result["enrolled"], 0)
            self.assertEqual(result["pending_acceptance"], 1)
            events = [json.loads(line) for line in (state / "federation-autojoin.jsonl").read_text().splitlines()]
            self.assertIn("AUTOJOIN_MANUAL_ACCEPTANCE_REQUIRED", {item["event"] for item in events})


if __name__ == "__main__":
    unittest.main()
