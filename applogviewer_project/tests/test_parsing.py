"""AI Disclosure: Tests written by Claude Sonnet 5.5"""
import unittest

from applogviewer.collectors import parse_line
from applogviewer.models import Endpoint, five_tuple, make_endpoint, normalize_ip

# Lines copied from a real tshark 4.2 capture on the loopback interface.
HTTP_LINE = ("1795468934.117334673\t127.0.0.1\t\t127.0.0.1\t\t43550\t\t50555\t\tHTTP\t113\tGET /banner HTTP/1.1 \t"
             "474554202f62616e6e657220485454502f312e310d0a486f73743a206164732e6578616d706c652e6e65740d0a0d0a\t")
SYN_LINE = ("1795468934.117261833\t127.0.0.1\t\t127.0.0.1\t\t43550\t\t50555\t\tTCP\t74\t"
            "43550 \u2192 50555 [SYN] Seq=0 Win=65495 Len=0\t\t")
UDP_LINE = "1795468934.117470068\t127.0.0.1\t\t127.0.0.1\t\t\t42674\t\t50556\tUDP\t59\t42674 \u2192 50556 Len=17\t\t68656c6c6f"
ARP_LINE = "1795468934.5\t\t\t\t\t\t\t\t\tARP\t42\tWho has 10.0.0.1? Tell 10.0.0.9\t\t"


class ParseLineTests(unittest.TestCase):
    def test_http_packet_keeps_payload_and_protocol(self):
        p = parse_line(HTTP_LINE)
        self.assertEqual(p.transport, "TCP")
        self.assertEqual(p.src, Endpoint("127.0.0.1", 43550))
        self.assertEqual(p.dst, Endpoint("127.0.0.1", 50555))
        self.assertEqual(p.length, 113)
        self.assertTrue(p.summary.startswith("HTTP: GET /banner"))
        self.assertIn(b"Host: ads.example.net", p.payload_preview)

    def test_plain_tcp_summary_has_no_prefix(self):
        p = parse_line(SYN_LINE)
        self.assertTrue(p.summary.startswith("43550 \u2192 50555 [SYN]"))
        self.assertEqual(p.payload_preview, b"")

    def test_udp_ports_come_from_udp_columns(self):
        p = parse_line(UDP_LINE)
        self.assertEqual((p.transport, p.src.port, p.dst.port), ("UDP", 42674, 50556))
        self.assertEqual(p.payload_preview, b"hello")

    def test_packets_without_ip_are_skipped(self):
        self.assertIsNone(parse_line(ARP_LINE))
        self.assertIsNone(parse_line("garbage"))

    def test_payload_cut_to_256_bytes(self):
        line = HTTP_LINE.rsplit("\t", 2)[0] + "\t" + ("ab" * 400) + "\t"
        self.assertEqual(len(parse_line(line).payload_preview), 256)

    def test_colon_separated_hex_is_accepted(self):
        line = HTTP_LINE.rsplit("\t", 2)[0] + "\t48:49\t"
        self.assertEqual(parse_line(line).payload_preview, b"HI")


class AddressTests(unittest.TestCase):
    def test_normalize_ip(self):
        self.assertEqual(normalize_ip("::ffff:10.0.0.5"), "10.0.0.5")
        self.assertEqual(normalize_ip("fe80::1%eth0"), "fe80::1")
        self.assertEqual(normalize_ip("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8::1")

    def test_five_tuple_is_order_independent(self):
        a, b = make_endpoint("10.0.0.1", 5000), make_endpoint("10.0.0.2", 443)
        self.assertEqual(five_tuple("TCP", a, b), five_tuple("TCP", b, a))
        self.assertNotEqual(five_tuple("TCP", a, b), five_tuple("UDP", a, b))


if __name__ == "__main__":
    unittest.main()
