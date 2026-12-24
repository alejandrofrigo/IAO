import sqlite3
import tempfile
import unittest
from pathlib import Path

from omega.remote_task_runtime import (
    REMOTE_TASK_STATUS_CAPABILITY,
    build_status_task_result,
    record_verified_remote_task_receipt,
)


class RemoteTaskRuntimeTests(unittest.TestCase):
    def test_status_handler_returns_only_bounded_local_status(self):
        result = build_status_task_result(
            {"request": "status"}, node_id="node-123",
            capabilities=[REMOTE_TASK_STATUS_CAPABILITY, "federation.message"],
            now=1234,
        )
        self.assertEqual(result["schema"], "IAOGPT_REMOTE_STATUS_TASK_V1")
        self.assertEqual(result["node_id"], "node-123")
        self.assertEqual(result["observed_at"], 1234)
        self.assertEqual(result["execution_scope"], "LOCAL_STATUS_ONLY")
        self.assertEqual(result["capabilities"], [
            "federation.message", REMOTE_TASK_STATUS_CAPABILITY,
        ])
        self.assertNotIn("private_key", result)

    def test_status_handler_rejects_other_requests_and_payload_fields(self):
        for payload in ({"request": "shell"}, {"request": "status", "path": "/etc"}):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(ValueError, "PAYLOAD_INVALID"):
                    build_status_task_result(payload, node_id="node-123", capabilities=[])

    def test_receipt_persistence_requires_verified_transport_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "federation" / "receipts.sqlite3"
            result = {
                "status": "REMOTE_TASK_RECEIPT_VERIFIED",
                "peer_id": "peer-abc",
                "task_id": "status-001",
                "receipt": {"signature": "signed", "result": {"status": "OK"}},
            }
            record_verified_remote_task_receipt(db_path, result, recorded_at=99)
            with sqlite3.connect(db_path) as db:
                row = db.execute(
                    "SELECT peer_id, receipt_json, recorded_at "
                    "FROM verified_remote_task_receipts WHERE task_id=?",
                    ("status-001",),
                ).fetchone()
            self.assertEqual(row[0], "peer-abc")
            self.assertIn('"status":"OK"', row[1])
            self.assertEqual(row[2], 99)

    def test_receipt_persistence_rejects_unverified_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "NOT_VERIFIED"):
                record_verified_remote_task_receipt(
                    Path(tmp) / "receipts.sqlite3",
                    {"status": "REMOTE_TASK_REJECTED", "peer_id": "peer", "task_id": "x", "receipt": {}},
                )


if __name__ == "__main__":
    unittest.main()
