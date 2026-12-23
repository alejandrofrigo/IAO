import os
import unittest
from unittest.mock import patch

from omega import elastic_capacity


class ElasticCapacityTests(unittest.TestCase):
    def test_peer_capacity_scales_with_memory_and_cpu(self):
        with patch.object(elastic_capacity, "_available_memory_bytes", return_value=8 * 1024**3), patch.object(
            elastic_capacity, "_cpu_count", return_value=8
        ):
            self.assertEqual(elastic_capacity.peer_capacity(), 8 * 16 * 64 + 8 * 32)

    def test_operator_override_can_reduce_but_not_expand_capacity(self):
        with patch.object(elastic_capacity, "_available_memory_bytes", return_value=1024**3), patch.object(
            elastic_capacity, "_cpu_count", return_value=4
        ), patch.dict(os.environ, {"IAO_LOCAL_PEER_CAPACITY": "12"}):
            self.assertEqual(elastic_capacity.peer_capacity(), 12)

    def test_invalid_override_does_not_disable_capacity(self):
        with patch.object(elastic_capacity, "_available_memory_bytes", return_value=1024**3), patch.object(
            elastic_capacity, "_cpu_count", return_value=4
        ), patch.dict(os.environ, {"IAO_LOCAL_PEER_CAPACITY": "invalid"}):
            self.assertGreaterEqual(elastic_capacity.peer_capacity(), 16)

    def test_handshake_capacity_is_local_and_never_exceeds_peer_budget(self):
        with patch.object(elastic_capacity, "_available_memory_bytes", return_value=2 * 1024**3), patch.object(
            elastic_capacity, "_cpu_count", return_value=4
        ):
            self.assertLessEqual(elastic_capacity.handshake_capacity(), elastic_capacity.peer_capacity())


if __name__ == "__main__":
    unittest.main()
