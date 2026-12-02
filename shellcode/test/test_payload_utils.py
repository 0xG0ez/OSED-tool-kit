import unittest
from contextlib import redirect_stdout
from io import StringIO

from shellcode.payload_utils import (
    NetworkEndpoint,
    format_bad_byte_list,
    to_network_endpoint_bytes,
)


class NetworkEndpointTests(unittest.TestCase):
    def test_reports_bad_bytes_in_address_and_port(self):
        # 10.13.140.50 -> 0x0a 0x0d 0x8c 0x32; both 0x0a and 0x0d are forbidden.
        endpoint = NetworkEndpoint.from_address(
            "10.13.140.50", "443", {0x00, 0x0A, 0x0D, 0x25, 0x26, 0x3D}
        )

        self.assertEqual(endpoint.bad_bytes, (0x0A, 0x0D))
        self.assertEqual(endpoint.ip_bytes, bytes([0x0A, 0x0D, 0x8C, 0x32]))
        self.assertEqual(endpoint.port_bytes, bytes([0x01, 0xBB]))

    def test_reports_bad_byte_in_port_only(self):
        # 443 -> 0x01 0xbb (big-endian); 0xbb is forbidden.
        endpoint = NetworkEndpoint.from_address("127.0.0.1", "443", {0xBB})

        self.assertEqual(endpoint.bad_bytes, (0xBB,))

    def test_drops_duplicate_bad_bytes(self):
        endpoint = NetworkEndpoint.from_address("10.10.10.10", "443", {0x0A})

        self.assertEqual(endpoint.bad_bytes, (0x0A,))

    def test_returns_no_bad_bytes_when_endpoint_is_clean(self):
        # 192.168.56.1 -> 0xc0 0xa8 0x38 0x01, none of which are forbidden.
        endpoint = NetworkEndpoint.from_address(
            "192.168.56.1", "443", {0x00, 0x0A, 0x0D}
        )

        self.assertEqual(endpoint.bad_bytes, ())

    def test_reports_bad_byte_in_sin_family(self):
        endpoint = NetworkEndpoint.from_address(
            "192.168.56.1", "443", {0x02}
        )

        self.assertEqual(endpoint.bad_bytes, (0x02,))

    def test_zero_bytes_are_not_reported(self):
        # 0x00 is always written by the pre-zeroed buffer, never as an immediate.
        endpoint = NetworkEndpoint.from_address("0.0.0.0", "443", {0x00})

        self.assertEqual(endpoint.bad_bytes, ())

    def test_builds_sockaddr_in_data(self):
        endpoint = NetworkEndpoint.from_address("10.13.140.50", "443")

        self.assertEqual(endpoint.family_bytes, bytes([0x02, 0x00]))
        self.assertEqual(
            endpoint.sockaddr_in_data,
            bytes([0x02, 0x00, 0x01, 0xBB, 0x0A, 0x0D, 0x8C, 0x32]),
        )

    def test_handles_missing_bad_byte_set(self):
        endpoint = NetworkEndpoint.from_address("127.0.0.1", "443", None)

        self.assertEqual(endpoint.bad_bytes, ())

    def test_report_prints_when_bad_bytes_are_present(self):
        endpoint = NetworkEndpoint.from_address("10.13.140.50", "443", {0x0A})

        output = StringIO()
        with redirect_stdout(output):
            endpoint.report("Endpoint 10.13.140.50:443")

        self.assertEqual(
            output.getvalue(),
            "[*] Endpoint 10.13.140.50:443 contains bad byte(s) 0x0a; "
            "writing them without literal immediates.\n",
        )

    def test_report_is_silent_when_endpoint_is_clean(self):
        endpoint = NetworkEndpoint.from_address("192.168.56.1", "443", {0x00})

        output = StringIO()
        with redirect_stdout(output):
            endpoint.report("Endpoint 192.168.56.1:443")

        self.assertEqual(output.getvalue(), "")


class FormatBadByteListTests(unittest.TestCase):
    def test_formats_bytes_as_hex(self):
        self.assertEqual(format_bad_byte_list([0x0A, 0xBB]), "0x0a, 0xbb")
        self.assertEqual(format_bad_byte_list([]), "")


class NetworkEndpointBytesTests(unittest.TestCase):
    def test_uses_big_endian_port(self):
        ip_bytes, port_bytes = to_network_endpoint_bytes("10.13.140.50", "443")

        self.assertEqual(ip_bytes, bytes([0x0A, 0x0D, 0x8C, 0x32]))
        self.assertEqual(port_bytes, bytes([0x01, 0xBB]))

    def test_rejects_out_of_range_port(self):
        with self.assertRaises(ValueError):
            to_network_endpoint_bytes("127.0.0.1", "65536")


if __name__ == "__main__":
    unittest.main()
