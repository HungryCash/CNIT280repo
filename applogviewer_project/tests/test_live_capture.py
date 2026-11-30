"""End-to-end check with real tshark and the real socket table (Linux only; needs capture rights)."""
"""AI Disclosure: Tests written by Claude Sonnet 5.5"""
import os
import queue
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

from applogviewer.collectors import CaptureService, FocusMonitor, SocketPoller, find_tshark
from applogviewer.correlator import Correlator
from applogviewer.process_info import resolve_app
from applogviewer.search import Rule, SearchEngine
from applogviewer.store import Store

CHILD = textwrap.dedent("""
    import socket, threading, time
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(1); port = srv.getsockname()[1]
    def serve():
        c, _ = srv.accept()
        while True:
            data = c.recv(4096)
            if not data: break
            c.sendall(b"HTTP/1.1 200 OK\\r\\n\\r\\nreply for ads.example.net")
    threading.Thread(target=serve, daemon=True).start()
    cli = socket.create_connection(("127.0.0.1", port))
    end = time.time() + 5
    while time.time() < end:
        cli.sendall(b"GET /banner HTTP/1.1\\r\\nHost: ads.example.net\\r\\n\\r\\n")
        cli.recv(4096)
        time.sleep(0.3)
""")


@unittest.skipUnless(sys.platform.startswith("linux") and find_tshark(), "needs Linux and tshark")
class LiveCaptureTest(unittest.TestCase):
    def test_capture_attribute_store_and_search(self):
        tmp = tempfile.mkdtemp()
        statuses = {}
        packets, events, ui = queue.Queue(), queue.Queue(), queue.Queue()
        store = Store(os.path.join(tmp, "live.db"))
        search = SearchEngine()
        search.set_keywords([Rule(1, "ads.example.net")])
        child = subprocess.Popen([sys.executable, "-c", CHILD])
        try:
            app = resolve_app(child.pid)
            focus = FocusMonitor(source=lambda: app)
            focus.poll_once()
            capture = CaptureService(packets, lambda k, m: statuses.update({k: m}), restart_delay=1.0)
            poller = SocketPoller(events, interval=0.1)
            corr = Correlator(packets, events, ui, store, search, focus, tick=0.2)
            for w in (capture, poller, corr):
                w.start()
            time.sleep(6.5)
            for w in (capture, poller, corr):
                w.stop()
            capture.join(3)
        finally:
            child.kill()
            child.wait()
        if statuses.get("capture", "").startswith("Capture"):
            self.skipTest(statuses["capture"])
        rows = []
        while not ui.empty():
            rows.append(ui.get_nowait())
        self.assertGreater(corr.stats["attributed"], 5, corr.stats)
        self.assertTrue(rows, "no rows reached the UI queue")
        self.assertTrue(any(1 in r.hits for r in rows), "keyword highlight never fired")
        self.assertTrue(any(b"ads.example.net" in r.packet.payload_preview for r in rows))
        stored = store.recent_packets(store.application_id(app.key), 1000)
        self.assertGreater(len(stored), 5)
        store.close()


if __name__ == "__main__":
    unittest.main()
