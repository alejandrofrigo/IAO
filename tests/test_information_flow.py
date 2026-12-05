import tempfile
import unittest
from pathlib import Path

from omega.information_flow import InformationFlowEngine


class InformationFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.engine = InformationFlowEngine(Path(self.tmp.name) / "flow.db")
        self.source = self.engine.discover_source("https://example.org/research?utm=x#top", title="Research")
        self.sid = self.source["source_id"]

    def tearDown(self):
        self.tmp.cleanup()

    def test_discovery_does_not_fetch_or_authorize(self):
        self.assertFalse(self.source["network_accessed"])
        self.assertEqual(self.source["state"], "DISCOVERED")
        with self.assertRaises(PermissionError):
            self.engine.ingest(self.sid, "not authorized")

    def test_authorization_is_explicit_and_ingestion_idempotent(self):
        with self.assertRaises(PermissionError):
            self.engine.authorize_source(self.sid, basis="user approval", approved=False)
        self.engine.authorize_source(self.sid, basis="public terms permit indexing", approved=True)
        first = self.engine.ingest(self.sid, "A verified text about distributed information.")
        second = self.engine.ingest(self.sid, "A verified text about distributed information.")
        self.assertTrue(first["inserted"])
        self.assertFalse(second["inserted"])
        self.assertEqual(first["sha256"], second["sha256"])

    def test_provenance_and_integrity_verification(self):
        self.engine.authorize_source(self.sid, basis="explicit permission", approved=True)
        item = self.engine.ingest(self.sid, "Source text.", media_type="text/plain")
        result = self.engine.verify_document(item["document_id"])
        self.assertTrue(result["valid"])
        self.assertEqual(result["verification"], "INTEGRITY_ONLY_NOT_FACTUAL_TRUTH")
        self.assertEqual(result["source_id"], self.sid)

    def test_suspended_or_revoked_sources_stop_ingestion_and_search(self):
        self.engine.authorize_source(self.sid, basis="permission", approved=True)
        item = self.engine.ingest(self.sid, "Persistent knowledge source.")
        self.engine.set_source_state(self.sid, "SUSPENDED")
        self.assertEqual(self.engine.search("persistent"), [])
        with self.assertRaises(PermissionError):
            self.engine.ingest(self.sid, "new content")
        self.assertTrue(self.engine.verify_document(item["document_id"])["valid"])

    def test_relations_require_existing_documents_and_evidence(self):
        self.engine.authorize_source(self.sid, basis="permission", approved=True)
        a = self.engine.ingest(self.sid, "Alpha is related to beta.")
        b = self.engine.ingest(self.sid, "Beta is a separate document.")
        with self.assertRaises(ValueError):
            self.engine.relate(a["document_id"], "related_to", b["document_id"], evidence="", confidence=.8)
        relation = self.engine.relate(a["document_id"], "related_to", b["document_id"], evidence="Shared named concept", confidence=.72)
        self.assertTrue(relation["recorded"])
        self.assertEqual(len(self.engine.relations(a["document_id"])), 1)

    def test_invalid_urls_and_content_are_rejected(self):
        for url in ("file:///etc/passwd", "https://user:pass@example.org", "ftp://example.org"):
            with self.assertRaises(ValueError):
                self.engine.discover_source(url)
        self.engine.authorize_source(self.sid, basis="permission", approved=True)
        with self.assertRaises(ValueError):
            self.engine.ingest(self.sid, " ")


if __name__ == "__main__":
    unittest.main()
