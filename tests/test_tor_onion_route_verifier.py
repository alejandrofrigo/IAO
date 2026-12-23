import unittest
from unittest.mock import patch

from scripts.verify_tor_onion_route import verify_onion_route


class FakeSocket:
    def __init__(self):
        self.responses = bytearray(
            b"\x05\x00"          # SOCKS5 no-auth method selection
            + b"\x05\x00\x00\x01"  # successful CONNECT reply, IPv4
            + b"\x7f\x00\x00\x01\x23\x28"
        )
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def settimeout(self, _timeout):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        data = bytes(self.responses[:size])
        del self.responses[:size]
        return data


class TorOnionRouteVerifierTests(unittest.TestCase):
    def test_verifies_explicit_v3_onion_tcp_route(self):
        fake = FakeSocket()
        with patch("scripts.verify_tor_onion_route.socket.create_connection", return_value=fake):
            result = verify_onion_route("a" * 56 + ".onion", 4001)
        self.assertTrue(result["tcp_route_verified"])
        self.assertFalse(result["application_handshake_verified"])
        self.assertFalse(result["remote_code_executed"])
        self.assertEqual(len(fake.sent), 2)

    def test_rejects_non_v3_onion_hostname_before_network_access(self):
        with patch("scripts.verify_tor_onion_route.socket.create_connection") as connect:
            with self.assertRaises(ValueError):
                verify_onion_route("example.onion", 4001)
        connect.assert_not_called()

    def test_rejects_invalid_v3_base32_label(self):
        with patch("scripts.verify_tor_onion_route.socket.create_connection") as connect:
            with self.assertRaises(ValueError):
                verify_onion_route("!" * 56 + ".onion", 4001)
        connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
