import tempfile
import time
import unittest

from iao_build.supervisor import Authorizer, Queue, Supervisor, build_hmac_signature

class SupervisorTests(unittest.TestCase):
    def test_dedupe_and_recovery(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(f"{td}/queue.db", lease_seconds=1)
            key = b"test-key"
            payload = {"ref": "feat/test"}
            sig = build_hmac_signature(key, "self_check", payload)
            self.assertTrue(Authorizer(key).verify("self_check", payload, sig))
            task_id, created = q.enqueue_authorized(Authorizer(key), "self_check", payload, "same", sig)
            self.assertTrue(created)
            same_id, created_again = q.enqueue_authorized(Authorizer(key), "self_check", payload, "same", sig)
            self.assertEqual(task_id, same_id)
            self.assertFalse(created_again)
            with self.assertRaises(PermissionError):
                q.enqueue_authorized(Authorizer(key), "self_check", payload, "bad", "invalid")
            claimed = q.claim("w1")
            self.assertIsNotNone(claimed)
            time.sleep(1.1)
            self.assertEqual(q.recover_expired(), 1)
            self.assertEqual(q.claim("w2").task_id, task_id)

    def test_checkpoint_finish_and_metrics(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(f"{td}/queue.db")
            task_id, _ = q.enqueue("checkpoint", {}, "cp")
            t = q.claim("w")
            self.assertEqual(t.task_id, task_id)
            self.assertTrue(q.checkpoint(task_id, "w", {"step": 2}))
            self.assertTrue(q.finish(task_id, "w", ok=True))
            self.assertEqual(q.metrics()["done"], 1)

if __name__ == "__main__":
    unittest.main()
