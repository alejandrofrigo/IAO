import hashlib
import tempfile
import unittest
from pathlib import Path

from omega.decentralized_cooperation import DecentralizedCooperation

PEER_A = "12D3KooWIAOGPTClientPeerIdentity"
PEER_CANDIDATE = "12D3KooWIAOGPTCandidateIdentity"


class DecentralizedCooperationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = DecentralizedCooperation(Path(self.tmp.name) / "cooperation.db")

    def tearDown(self):
        self.tmp.cleanup()

    @staticmethod
    def address(peer_id):
        return f"/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}"

    def enroll(self, participant_id=PEER_A, capabilities=("reasoning",)):
        self.engine.discover(participant_id, self.address(participant_id), capabilities)
        self.engine.present(participant_id)
        self.engine.begin_evaluation(participant_id)
        invitation = self.engine.invite(participant_id)
        credential = self.engine.accept_invitation(participant_id, invitation)
        self.engine.mark_available(participant_id, credential)
        return credential

    def test_discovery_and_presentation_do_not_enroll(self):
        self.engine.discover(PEER_CANDIDATE, self.address(PEER_CANDIDATE), ["reasoning"])
        self.assertEqual(self.engine.status()["participants_discovered"], 1)
        self.engine.present(PEER_CANDIDATE)
        self.assertEqual(self.engine.status()["participants_presented"], 1)
        self.assertEqual(self.engine.status()["participants_enrolled"], 0)

    def test_acceptance_requires_one_time_invitation(self):
        self.engine.discover(PEER_CANDIDATE, self.address(PEER_CANDIDATE), ["reasoning"])
        self.engine.present(PEER_CANDIDATE)
        self.engine.begin_evaluation(PEER_CANDIDATE)
        invitation = self.engine.invite(PEER_CANDIDATE)
        with self.assertRaises(PermissionError):
            self.engine.accept_invitation(PEER_CANDIDATE, "wrong-token")
        credential = self.engine.accept_invitation(PEER_CANDIDATE, invitation)
        with self.assertRaises(PermissionError):
            self.engine.accept_invitation(PEER_CANDIDATE, invitation)
        self.assertEqual(
            self.engine.mark_available(PEER_CANDIDATE, credential)["state"],
            "AVAILABLE",
        )

    def test_idempotent_task_claim_and_response_review(self):
        credential = self.enroll()
        digest = hashlib.sha256(b"prompt").hexdigest()
        task = self.engine.create_task(
            capability="reasoning", requester_id="iao",
            input_digest=digest, authorization_scope="public-test-only",
            idempotency_key="task-001",
        )
        duplicate = self.engine.create_task(
            capability="reasoning", requester_id="iao",
            input_digest=digest, authorization_scope="public-test-only",
            idempotency_key="task-001",
        )
        self.assertTrue(task["inserted"])
        self.assertFalse(duplicate["inserted"])
        claim = self.engine.claim_task(PEER_A, credential)
        self.assertEqual(claim["task_id"], task["task_id"])
        response = self.engine.submit_response(
            task["task_id"], PEER_A, credential, "Independent reasoning",
            provenance={"transport": "test-adapter", "participant": PEER_A},
            limitations="Test fixture; not a real remote peer exchange",
        )
        self.assertEqual(response["state"], "RECEIVED")
        self.assertEqual(self.engine.task_status(task["task_id"])["state"], "RECEIVED")
        reviewed = self.engine.review_response(
            task["task_id"], accepted=True, reviewer="test-reviewer",
            evidence="Deterministic test review",
        )
        self.assertEqual(reviewed["state"], "VALIDATED")

    def test_only_capability_matching_available_participant_can_claim(self):
        credential = self.enroll(capabilities=("translation",))
        task = self.engine.create_task(
            capability="reasoning", requester_id="iao",
            input_digest=hashlib.sha256(b"x").hexdigest(),
            authorization_scope="test", idempotency_key="task-capability",
        )
        self.assertIsNone(self.engine.claim_task(PEER_A, credential))
        self.assertEqual(self.engine.task_status(task["task_id"])["state"], "QUEUED")

    def test_revocation_blocks_claim_and_response(self):
        credential = self.enroll()
        task = self.engine.create_task(
            capability="reasoning", requester_id="iao",
            input_digest=hashlib.sha256(b"x").hexdigest(),
            authorization_scope="test", idempotency_key="task-revoked",
        )
        self.engine.set_participant_state(PEER_A, "REVOKED")
        with self.assertRaises(PermissionError):
            self.engine.claim_task(PEER_A, credential)
        self.assertEqual(self.engine.task_status(task["task_id"])["state"], "QUEUED")

    def test_http_endpoints_and_mismatched_peer_addresses_are_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.discover(PEER_A, "https://participant.example/action", ["reasoning"])
        with self.assertRaises(ValueError):
            self.engine.discover(PEER_A, "/ip4/8.8.8.8/tcp/4001/p2p/another-peer", ["reasoning"])
        with self.assertRaises(ValueError):
            self.engine.discover("bad", "file:///etc/passwd", ["reasoning"])

    def test_invalid_task_fields_fail_closed(self):
        with self.assertRaises(ValueError):
            self.engine.create_task(
                capability="reasoning", requester_id="iao", input_digest="not-a-hash",
                authorization_scope="test", idempotency_key="bad",
            )


if __name__ == "__main__":
    unittest.main()
