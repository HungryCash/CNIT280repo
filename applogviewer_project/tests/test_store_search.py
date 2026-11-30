"""AI Disclosure: Tests written by Claude Sonnet 5.5"""
import os
import tempfile
import time
import unittest

from applogviewer.models import AppInfo, Connection, Endpoint, PacketRecord
from applogviewer.search import Rule, SearchEngine
from applogviewer.store import Store


def make_packet(summary="TLS Client Hello", payload=b"", t=None, src=("10.0.0.5", 50000), dst=("203.0.113.9", 443)):
    return PacketRecord(t or time.time(), "TCP", "TLSv1.3", Endpoint(*src), Endpoint(*dst), 120, summary, payload)


def make_conn(app):
    now = time.time()
    local, remote = Endpoint("10.0.0.5", 50000), Endpoint("203.0.113.9", 443)
    from applogviewer.models import five_tuple
    return Connection(five_tuple("TCP", local, remote), app, app.pid, "TCP", local, remote, now, now)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "t.db"))
        self.app = AppInfo("/opt/photo", "photo", 4120)

    def tearDown(self):
        self.store.close()

    def test_round_trip_keeps_direction_and_addresses(self):
        conn = make_conn(self.app)
        cid = self.store.upsert_connection(conn)
        self.store.save_packet(make_packet("out packet", t=1000.0), cid, "out")
        self.store.save_packet(make_packet("in packet", t=1001.0, src=("203.0.113.9", 443), dst=("10.0.0.5", 50000)), cid, "in")
        rows = self.store.recent_packets(self.store.application_id(self.app.key), 10)
        self.assertEqual([r.packet.summary for r in rows], ["out packet", "in packet"])      # oldest first
        self.assertEqual(rows[0].packet.src, Endpoint("10.0.0.5", 50000))
        self.assertEqual(rows[1].packet.src, Endpoint("203.0.113.9", 443))

    def test_limit_returns_the_newest_rows(self):
        cid = self.store.upsert_connection(make_conn(self.app))
        for i in range(10):
            self.store.save_packet(make_packet(f"p{i}", t=1000.0 + i), cid, "out")
        rows = self.store.recent_packets(self.store.application_id(self.app.key), 3)
        self.assertEqual([r.packet.summary for r in rows], ["p7", "p8", "p9"])

    def test_other_applications_are_not_returned(self):
        other = AppInfo("/opt/chat", "chat", 77)
        c1, c2 = make_conn(self.app), make_conn(other)
        self.store.save_packet(make_packet("mine"), self.store.upsert_connection(c1), "out")
        self.store.save_packet(make_packet("theirs"), self.store.upsert_connection(c2), "out")
        rows = self.store.recent_packets(self.store.application_id(other.key), 10)
        self.assertEqual([r.packet.summary for r in rows], ["theirs"])

    def test_unknown_app_gives_no_rows(self):
        self.assertEqual(self.store.recent_packets(self.store.application_id("nope"), 10), [])

    def test_matches_come_back_with_history(self):
        rule_id = self.store.save_rule(Rule(0, "ads", "#fff176"))
        cid = self.store.upsert_connection(make_conn(self.app))
        pid = self.store.save_packet(make_packet("GET ads.example.net"), cid, "out")
        self.store.save_matches(pid, [rule_id, -1])             # negative ids are unsaved quick keywords
        rows = self.store.recent_packets(self.store.application_id(self.app.key), 10)
        self.assertEqual(rows[0].hits, [rule_id])
        self.store.delete_rule(rule_id)                          # cascades to packet_match
        self.assertEqual(self.store.recent_packets(self.store.application_id(self.app.key), 10)[0].hits, [])

    def test_prune_keeps_database_under_the_cap(self):
        cid = self.store.upsert_connection(make_conn(self.app))
        for i in range(3000):
            self.store.save_packet(make_packet("x" * 150, payload=b"z" * 200, t=1000.0 + i), cid, "out")
        self.store.flush()
        before = self.store._used_bytes()
        removed = self.store.prune(max_bytes=before // 3)
        self.assertGreater(removed, 0)
        self.assertLessEqual(self.store._used_bytes(), before // 3 + 4096 * 2)
        rows = self.store.recent_packets(self.store.application_id(self.app.key), 5000)
        self.assertGreater(rows[0].packet.time, 1000.0)          # the oldest rows went first

    def test_settings_and_rules_persist(self):
        self.store.save_setting("hotkey", "Alt+F9")
        rid = self.store.save_rule(Rule(0, "salary", "#a5d6a7", False))
        path = self.store.path
        self.store.close()
        reopened = Store(path)
        try:
            self.assertEqual(reopened.load_settings()["hotkey"], "Alt+F9")
            self.assertEqual(reopened.load_settings()["history_mb"], "10")      # default
            self.assertEqual(reopened.load_rules(), [Rule(rid, "salary", "#a5d6a7", False)])
        finally:
            reopened.close()
        self.store = Store(path)                                  # so tearDown has something to close


class SearchTests(unittest.TestCase):
    def setUp(self):
        self.engine = SearchEngine()

    def test_matches_summary_payload_and_address_ignoring_case(self):
        self.engine.set_keywords([Rule(1, "ADS.example.net"), Rule(2, "salary"), Rule(3, "203.0.113.9"), Rule(4, "absent")])
        p = make_packet("GET ads.example.net/banner", payload=b"... Salary report ...")
        self.assertEqual(self.engine.match(p), [1, 2, 3])

    def test_disabled_and_blank_rules_are_ignored(self):
        self.engine.set_keywords([Rule(1, "ads", enabled=False), Rule(2, "   ")])
        self.assertEqual(self.engine.match(make_packet("ads")), [])

    def test_binary_payload_does_not_crash(self):
        self.engine.set_keywords([Rule(1, "zzzz")])
        self.assertEqual(self.engine.match(make_packet("hello", payload=bytes(range(256)))), [])

    def test_color_lookup(self):
        self.engine.set_keywords([Rule(7, "a", "#123456")])
        self.assertEqual(self.engine.color_of(7), "#123456")


if __name__ == "__main__":
    unittest.main()
