"""AI Disclosure: Tests written by Claude Sonnet 5.5"""
import os
import queue
import tempfile
import time
import unittest

from applogviewer.correlator import ConnectionTable, Correlator
from applogviewer.models import AppInfo, ConnEvent, Endpoint, PacketRecord
from applogviewer.process_info import register_app
from applogviewer.search import Rule, SearchEngine
from applogviewer.store import Store

PHOTO = AppInfo("/demo/PhotoEditor", "PhotoEditor", 4120)
CHAT = AppInfo("/demo/ChatApp", "ChatApp", 6310)
LOCAL = Endpoint("10.0.0.5", 50001)
REMOTE = Endpoint("203.0.113.9", 80)


class FakeFocus:
    def __init__(self, app):
        self.app = app

    def get_focused_app(self):
        return self.app


def packet(summary="GET ads.example.net", src=LOCAL, dst=REMOTE, transport="TCP", t=None):
    return PacketRecord(t or time.time(), transport, transport, src, dst, 100, summary, b"")


def start_event(app, local=LOCAL, remote=REMOTE, transport="TCP"):
    return ConnEvent("start", app.pid, transport, local, remote, time.time())


class CorrelatorTests(unittest.TestCase):
    def setUp(self):
        register_app(PHOTO)
        register_app(CHAT)
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "c.db"))
        self.search = SearchEngine()
        self.packets, self.events, self.ui = queue.Queue(), queue.Queue(), queue.Queue()
        self.focus = FakeFocus(PHOTO)
        self.snapshot = []                       # what the fake socket table returns
        self.corr = Correlator(self.packets, self.events, self.ui, self.store, self.search, self.focus,
                               pending_timeout=0.2, snapshot_fn=lambda: list(self.snapshot))

    def tearDown(self):
        self.store.close()

    def test_known_connection_is_attributed_and_shown_for_the_focused_app(self):
        self.search.set_keywords([Rule(1, "ads.example.net")])
        self.events.put(start_event(PHOTO))
        self.packets.put(packet())
        self.corr.step()
        row = self.ui.get_nowait()
        self.assertEqual(row.hits, [1])
        self.assertEqual(row.direction, "out")
        self.assertEqual(self.corr.stats, {"attributed": 1, "unattributed": 0})

    def test_reply_packets_match_the_same_connection_and_are_inbound(self):
        self.events.put(start_event(PHOTO))
        self.packets.put(packet(src=REMOTE, dst=LOCAL))
        self.corr.step()
        self.assertEqual(self.ui.get_nowait().direction, "in")

    def test_packets_of_other_applications_are_stored_but_not_shown(self):
        self.events.put(start_event(CHAT, local=Endpoint("10.0.0.5", 50002)))
        self.packets.put(packet(src=Endpoint("10.0.0.5", 50002)))
        self.corr.step()
        self.assertTrue(self.ui.empty())
        self.assertEqual(len(self.store.recent_packets(self.store.application_id(CHAT.key), 10)), 1)

    def test_packet_that_arrives_before_its_event_is_held_then_released(self):
        self.packets.put(packet())
        self.corr.step()
        self.assertEqual(len(self.corr.pending), 1)
        self.assertTrue(self.ui.empty())
        self.events.put(start_event(PHOTO))
        self.corr.step()
        self.assertEqual(len(self.corr.pending), 0)
        self.assertEqual(self.ui.qsize(), 1)

    def test_expired_packet_falls_back_to_the_socket_table(self):
        self.packets.put(packet())
        self.corr.step()
        self.snapshot = [start_event(PHOTO)]
        time.sleep(0.25)
        self.corr.housekeeping()
        self.assertEqual(self.ui.qsize(), 1)
        self.assertEqual(self.corr.stats["attributed"], 1)

    def test_packet_with_no_owner_is_marked_unattributed(self):
        self.packets.put(packet())
        self.corr.step()
        time.sleep(0.25)
        self.corr.housekeeping()
        self.assertEqual(self.corr.stats, {"attributed": 0, "unattributed": 1})
        self.assertTrue(self.ui.empty())

    def test_unconnected_udp_socket_owns_its_traffic(self):
        dns_local = Endpoint("10.0.0.5", 53211)
        self.events.put(ConnEvent("start", PHOTO.pid, "UDP", dns_local, None, time.time()))
        self.packets.put(packet("DNS query", src=dns_local, dst=Endpoint("198.51.100.4", 53), transport="UDP"))
        self.corr.step()
        self.assertEqual(self.ui.qsize(), 1)

    def test_listener_owns_accepted_connections(self):
        listen = Endpoint("0.0.0.0", 8080)
        self.events.put(ConnEvent("start", PHOTO.pid, "TCP", listen, None, time.time()))
        self.packets.put(packet("request", src=Endpoint("127.0.0.1", 8080), dst=Endpoint("127.0.0.1", 41000)))
        self.corr.step()
        self.assertEqual(self.ui.qsize(), 1)

    def test_remote_server_port_is_not_mistaken_for_a_local_listener(self):
        listen = Endpoint("0.0.0.0", 443)                       # a local service on 443 ...
        self.events.put(ConnEvent("start", CHAT.pid, "TCP", listen, None, time.time()))
        self.packets.put(packet(src=LOCAL, dst=Endpoint("203.0.113.9", 443)))   # ... and traffic to a remote 443
        self.corr.step()
        self.assertEqual(len(self.corr.pending), 1)             # not attributed to the local listener

    def test_ended_connections_are_cleaned_up_after_their_ttl(self):
        table = ConnectionTable(ended_ttl=1.0)
        table.upsert(start_event(PHOTO))
        table.upsert(ConnEvent("end", PHOTO.pid, "TCP", LOCAL, REMOTE, 100.0))
        table.cleanup(100.5)
        self.assertEqual(len(table.conns), 1)
        table.cleanup(102.0)
        self.assertEqual(len(table.conns), 0)


if __name__ == "__main__":
    unittest.main()
