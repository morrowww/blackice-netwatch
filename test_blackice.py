import struct
import unittest

from blackice import (
    BlackIceDetector,
    compute_ja3_from_client_hello,
    extract_dns_qname,
    generate_simulated_telemetry,
    shannon_entropy,
)


class TestBlackIceNetwatch(unittest.TestCase):
    def test_shannon_entropy_distinguishes_dga_from_benign(self):
        self.assertLess(shannon_entropy("www"), 1.0)
        self.assertGreater(shannon_entropy("a9f4k2m8x1q7z3p6w0v5r9t2y8u1n4b7"), 4.2)

    def test_dns_qname_parser(self):
        # Minimal DNS query header (12 bytes) + qname "test.example.com" + QTYPE/QCLASS
        hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        qname = b"\x04test\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
        self.assertEqual(extract_dns_qname(hdr + qname), "test.example.com")

    def test_detector_flags_c2_dns_ja3_and_recon(self):
        pkts = generate_simulated_telemetry(seed=42)
        alerts = BlackIceDetector().analyze(pkts)
        categories = {a.category for a in alerts}
        self.assertIn("DNS_TUNNEL_DGA", categories)
        self.assertIn("JA3_THREAT_MATCH", categories)
        self.assertIn("TCP_SYN_RECON", categories)
        self.assertIn("C2_BEACON_PERIODICITY", categories)

    def test_ja3_parser_rejects_non_tls(self):
        self.assertIsNone(compute_ja3_from_client_hello(b"GET / HTTP/1.1\r\n\r\n"))


if __name__ == "__main__":
    unittest.main()
