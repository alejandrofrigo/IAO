"""Safety and completeness tests for the sovereign nuclei inventory."""
import unittest

from omega.sovereign_nuclei import NUCLEI, POLICY_VERSION, inventory


class SovereignNucleiInventoryTests(unittest.TestCase):
    def test_all_twelve_nuclei_are_registered_once(self):
        report = inventory()
        ids = [item["id"] for item in report["nuclei"]]
        self.assertEqual(report["count"], 12)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(NUCLEI), 12)
        self.assertEqual(report["policy"], POLICY_VERSION)

    def test_inventory_never_claims_live_or_global_operation(self):
        report = inventory()
        self.assertFalse(report["global_mesh_claim"])
        self.assertEqual(report["execution"], "DISABLED")
        self.assertEqual(report["capability_grants"], "NONE")
        for item in report["nuclei"]:
            self.assertEqual(item["operational_verification"], "NOT_ATTESTED")
            self.assertEqual(item["multi_node_verification"], "NOT_VERIFIED")

    def test_partial_and_gated_nuclei_expose_specific_limits(self):
        report = inventory()
        by_id = {item["id"]: item for item in report["nuclei"]}
        for nucleus_id in ("autonomous_replication", "self_improvement",
                           "self_expansion", "federated_intelligence",
                           "distributed_compute"):
            self.assertTrue(by_id[nucleus_id]["limits"])
        self.assertEqual(by_id["governed_execution"]["maturity"], "GATED")


if __name__ == "__main__":
    unittest.main()
