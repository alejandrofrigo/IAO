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


    def test_expired_lease_fences_heartbeat_checkpoint_and_finish(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(f"{td}/queue.db", lease_seconds=30)
            task_id, _ = q.enqueue("self_check", {"target": "repo"}, "expired-lease")
            claimed = q.claim("worker-a")
            self.assertEqual(claimed.task_id, task_id)

            # Simulate a worker pause beyond its lease without sleeping.
            with q._lock:
                q.db.execute(
                    "UPDATE tasks SET lease_until=? WHERE task_id=?",
                    (time.time() - 1, task_id),
                )
                q.db.commit()

            self.assertFalse(q.heartbeat(task_id, "worker-a"))
            self.assertFalse(q.checkpoint(task_id, "worker-a", {"phase": "late"}))
            self.assertFalse(q.finish(task_id, "worker-a", ok=True))
            self.assertEqual(q.recover_expired(), 1)
            self.assertEqual(q.claim("worker-b").task_id, task_id)
            q.db.close()

    def test_checkpoint_finish_and_metrics(self):
        with tempfile.TemporaryDirectory() as td:
            q = Queue(f"{td}/queue.db")
            task_id, _ = q.enqueue("checkpoint", {}, "cp")
            t = q.claim("w")
            self.assertEqual(t.task_id, task_id)
            self.assertTrue(q.checkpoint(task_id, "w", {"step": 2}))
            self.assertTrue(q.finish(task_id, "w", ok=True))
            self.assertEqual(q.metrics()["done"], 1)


    def test_two_queue_instances_cannot_claim_the_same_task(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as td:
            path = f"{td}/shared-queue.db"
            first = Queue(path, lease_seconds=30)
            second = Queue(path, lease_seconds=30)
            task_id, created = first.enqueue("self_check", {}, "cross-process-dedupe")
            self.assertTrue(created)
            barrier = threading.Barrier(2)

            def claim(queue, worker):
                barrier.wait(timeout=5)
                return queue.claim(worker)

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = [
                    pool.submit(claim, first, "worker-a"),
                    pool.submit(claim, second, "worker-b"),
                ]
                claims = [future.result(timeout=10) for future in results]

            successful = [claim for claim in claims if claim is not None]
            self.assertEqual(len(successful), 1)
            self.assertEqual(successful[0].task_id, task_id)
            self.assertIn(successful[0].lease_owner, {"worker-a", "worker-b"})
            self.assertEqual(first.metrics()["running"], 1)
            first.db.close()
            second.db.close()

if __name__ == "__main__":
    unittest.main()
