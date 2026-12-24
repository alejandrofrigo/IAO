import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.remote_task_executor import (
    RemoteTaskExecutor,
    create_task_envelope,
    verify_execution_receipt,
)


class RemoteTaskExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.requester = Ed25519PrivateKey.generate()
        self.worker = Ed25519PrivateKey.generate()
        self.executor = RemoteTaskExecutor(
            Path(self.tmp.name) / "worker.db", self.worker
        )
        self.executor.register(
            "math.add",
            lambda payload: {"sum": payload["left"] + payload["right"]},
        )

    def tearDown(self):
        self.tmp.cleanup()

    def envelope(self, **kwargs):
        return create_task_envelope(
            self.requester, task_id="task-001", capability="math.add",
            payload={"left": 2, "right": 3}, now=1000, **kwargs
        )

    def test_signed_opted_in_task_executes_and_returns_signed_receipt(self):
        receipt = self.executor.execute(self.envelope(), now=1001)
        self.assertEqual(receipt["result"], {"sum": 5})
        self.assertTrue(verify_execution_receipt(receipt, self.worker.public_key()))

    def test_replay_is_rejected(self):
        envelope = self.envelope()
        self.executor.execute(envelope, now=1001)
        with self.assertRaisesRegex(PermissionError, "REPLAY"):
            self.executor.execute(envelope, now=1001)

    def test_unregistered_capability_is_rejected(self):
        envelope = create_task_envelope(
            self.requester, task_id="task-002", capability="shell.exec",
            payload={"command": "whoami"}, now=1000,
        )
        with self.assertRaisesRegex(PermissionError, "NOT_OPTED_IN"):
            self.executor.execute(envelope, now=1001)

    def test_modified_payload_or_signature_is_rejected(self):
        envelope = self.envelope()
        envelope["payload"]["left"] = 900
        with self.assertRaisesRegex(PermissionError, "SIGNATURE_INVALID"):
            self.executor.execute(envelope, now=1001)

    def test_expired_task_is_rejected_before_handler(self):
        envelope = self.envelope(ttl_seconds=1)
        with self.assertRaisesRegex(PermissionError, "EXPIRED"):
            self.executor.execute(envelope, now=1002)

    def test_receipt_tampering_is_detected(self):
        receipt = self.executor.execute(self.envelope(), now=1001)
        receipt["result"]["sum"] = 99
        self.assertFalse(verify_execution_receipt(receipt, self.worker.public_key()))


if __name__ == "__main__":
    unittest.main()
