import tempfile, unittest
from pathlib import Path
from iao_build.supervisor import Queue
from iao_agents.kernel import AgentKernel, DirectiveRejected, LearningJournal
class AgentKernelTests(unittest.TestCase):
    def test_requires_primary_device_signature(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(Path(td) / "queue.db"); kernel = AgentKernel(q, device_verifier=lambda data, sig: sig == "valid")
            with self.assertRaisesRegex(DirectiveRejected, "PRIMARY_DEVICE_SIGNATURE_REQUIRED"):
                kernel.submit("run_tests", {}, "same", device_signature="bad")
            self.assertEqual(q.metrics().get("queued", 0), 0)
    def test_routes_signed_task_to_durable_queue(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(Path(td) / "queue.db"); kernel = AgentKernel(q, device_verifier=lambda data, sig: sig == "device-proof")
            task_id, created, agent_id = kernel.submit("run_tests", {"suite": "unit"}, "tests-1", device_signature="device-proof")
            self.assertTrue(created); self.assertEqual(agent_id, "test_engineer"); self.assertEqual(q.claim("worker").task_id, task_id)
    def test_privileged_task_requires_human_approval(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(Path(td) / "queue.db"); kernel = AgentKernel(q, device_verifier=lambda data, sig: True)
            with self.assertRaisesRegex(DirectiveRejected, "HUMAN_APPROVAL_REQUIRED"):
                kernel.submit("build_container", {}, "build-1", device_signature="device-proof")
            kernel = AgentKernel(q, device_verifier=lambda data, sig: True, approval_verifier=lambda data, sig: sig == "approved")
            _, created, agent_id = kernel.submit("build_container", {}, "build-1", device_signature="device-proof", approval_signature="approved")
            self.assertTrue(created); self.assertEqual(agent_id, "builder")
    def test_secret_fields_are_rejected_before_queueing(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(Path(td) / "queue.db")
            kernel = AgentKernel(q, device_verifier=lambda data, sig: True)
            with self.assertRaisesRegex(DirectiveRejected, "SENSITIVE_FIELD_FORBIDDEN"):
                kernel.submit("run_tests", {"api_key": "do-not-store"}, "secret-1", device_signature="proof")
            self.assertEqual(q.metrics().get("queued", 0), 0)
    def test_agent_roles_have_unique_routes(self):
        with tempfile.TemporaryDirectory() as td:
            kernel = AgentKernel(Queue(Path(td) / "queue.db"), device_verifier=lambda data, sig: True)
            self.assertEqual(kernel.route("plan").agent_id, "architect")
            self.assertEqual(kernel.route("review").agent_id, "reviewer")
            self.assertEqual(kernel.route("security_audit").agent_id, "security_auditor")
    def test_learning_journal_only_keeps_allowlisted_metadata(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "learning.jsonl"
            LearningJournal(path).append({"agent_id": "reviewer", "outcome": "pass", "payload": "do-not-store", "token": "secret"})
            content = path.read_text(encoding="utf-8")
            self.assertIn("reviewer", content); self.assertNotIn("do-not-store", content); self.assertNotIn("secret", content)
if __name__ == "__main__": unittest.main()
