"""Demo mode: fake applications and traffic, so the UI can be tried without Wireshark or admin rights."""
from __future__ import annotations

import queue
import random
import threading
import time
from typing import Dict, List, Optional

from .models import AppInfo, ConnEvent, Endpoint, PacketRecord
from .process_info import register_app

LOCAL_IP = "192.168.1.20"

DEMO_APPS: Dict[str, AppInfo] = {
    "PhotoEditor.exe": AppInfo(r"C:\Demo\PhotoEditor.exe", "PhotoEditor.exe", 4120),
    "Browser.exe": AppInfo(r"C:\Demo\Browser.exe", "Browser.exe", 5200),
    "ChatApp.exe": AppInfo(r"C:\Demo\ChatApp.exe", "ChatApp.exe", 6310),
}

# (transport, protocol, summary, remote port, payload text)
_TEMPLATES = {
    "PhotoEditor.exe": [
        ("TCP", "TLSv1.3", "Client Hello", 443, b"\x16\x03\x01 sni=cdn.photoeditor.example"),
        ("TCP", "TLSv1.3", "Application Data", 443, b"\x17\x03\x03 encrypted"),
        ("TCP", "HTTP", "GET ads.example.net/banner", 80, b"GET /banner HTTP/1.1\r\nHost: ads.example.net\r\n\r\n"),
        ("UDP", "DNS", "Standard query A ads.example.net", 53, b"\x00\x01ads.example.net"),
    ],
    "Browser.exe": [
        ("TCP", "TLSv1.3", "Client Hello", 443, b"\x16\x03\x01 sni=news.example.org"),
        ("TCP", "HTTP", "GET /index.html", 80, b"GET /index.html HTTP/1.1\r\nHost: news.example.org\r\n\r\n"),
        ("UDP", "QUIC", "Initial", 443, b"quic initial"),
        ("UDP", "DNS", "Standard query A news.example.org", 53, b"\x00\x01news.example.org"),
    ],
    "ChatApp.exe": [
        ("UDP", "UDP", "Voice frame", 3478, b"voice frame"),
        ("TCP", "TLSv1.2", "Application Data", 443, b"\x17\x03\x03 message salary report"),
        ("TCP", "TLSv1.2", "Client Hello", 443, b"\x16\x03\x01 sni=chat.example.com"),
    ],
}


class DemoTraffic(threading.Thread):
    """Emits connection events and packets for three fake applications."""

    def __init__(self, packet_queue: "queue.Queue", event_queue: "queue.Queue",
                 packets_per_second: float = 8.0, seed: Optional[int] = None) -> None:
        super().__init__(name="DemoTraffic", daemon=True)
        self.packet_queue, self.event_queue = packet_queue, event_queue
        self.interval = 1.0 / packets_per_second
        self.rng = random.Random(seed)
        self._stop_event = threading.Event()
        self._focused = DEMO_APPS["PhotoEditor.exe"]
        self._ports: Dict[tuple, int] = {}
        for app in DEMO_APPS.values():
            register_app(app)

    @property
    def app_names(self) -> List[str]:
        return list(DEMO_APPS)

    def set_focus(self, name: str) -> None:
        self._focused = DEMO_APPS[name]

    def focus_source(self) -> AppInfo:
        return self._focused

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        sent_start = set()
        while not self._stop_event.is_set():
            # Mostly the focused app talks, so the log has something to show.
            name = self._focused.name if self.rng.random() < 0.7 else self.rng.choice(list(DEMO_APPS))
            app = DEMO_APPS[name]
            transport, proto, summary, rport, payload = self.rng.choice(_TEMPLATES[name])
            remote = Endpoint(f"203.0.113.{10 + rport % 40}", rport)
            local = Endpoint(LOCAL_IP, self._local_port(name, transport, rport))
            if (name, transport, rport) not in sent_start:
                sent_start.add((name, transport, rport))
                self.event_queue.put(ConnEvent("start", app.pid, transport, local, remote, time.time()))
            outgoing = self.rng.random() < 0.6
            src, dst = (local, remote) if outgoing else (remote, local)
            length = 60 + int(self.rng.random() * 1400)
            text = summary if proto in ("TCP", "UDP") else f"{proto}: {summary}"
            self.packet_queue.put(PacketRecord(time.time(), transport, proto, src, dst, length, text, payload))
            self._stop_event.wait(self.interval * (0.5 + self.rng.random()))

    def _local_port(self, name: str, transport: str, rport: int) -> int:
        key = (name, transport, rport)
        if key not in self._ports:
            self._ports[key] = 50000 + len(self._ports) * 7
        return self._ports[key]
