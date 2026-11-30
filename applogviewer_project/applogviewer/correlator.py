"""Correlator: decides which application each packet belongs to.

One worker thread reads packets and connection events, so the ConnectionTable
needs no locks. Finished packets go to the Store, the SearchEngine and the UI.

AI Disclosure: mostly written by Claude Sonnet 5.5
"""
from __future__ import annotations

import collections
import queue
import threading
import time
from typing import Callable, Dict, List, Optional

import psutil

from .collectors import socket_snapshot_events
from .models import AppInfo, ConnEvent, Connection, Endpoint, PacketRecord, UiRow, five_tuple
from .process_info import resolve_app
from .search import SearchEngine
from .store import Store

WILDCARDS = ("0.0.0.0", "::")


class ConnectionTable:
    """Live connections keyed by an order-independent five-tuple. Private to this module."""

    def __init__(self, ended_ttl: float = 60.0) -> None:
        self.conns: Dict[tuple, Connection] = {}
        self.local_sockets: Dict[tuple, AppInfo] = {}      # listeners and unconnected UDP sockets
        self.ended_ttl = ended_ttl
        self._local_ips: set = set()
        self._local_ips_at = 0.0

    def _is_local_ip(self, ip: str) -> bool:
        now = time.time()
        if now - self._local_ips_at > 30:
            ips = {"127.0.0.1", "::1"}
            try:
                for addrs in psutil.net_if_addrs().values():
                    ips.update(a.address.split("%")[0] for a in addrs if a.family.name in ("AF_INET", "AF_INET6"))
            except OSError:
                pass
            self._local_ips, self._local_ips_at = ips, now
        return ip in self._local_ips

    def upsert(self, e: ConnEvent) -> Optional[Connection]:
        if e.remote is None:                                # a socket with no peer yet
            if e.kind == "end":
                self.local_sockets.pop((e.transport, e.local), None)
                return None
            app = resolve_app(e.pid)
            if app:
                self.local_sockets[(e.transport, e.local)] = app
            return None
        key = five_tuple(e.transport, e.local, e.remote)
        conn = self.conns.get(key)
        if e.kind == "end":
            if conn:
                conn.ended_at = e.time
            return conn
        app = resolve_app(e.pid)
        if app is None:
            return conn
        if conn is None or conn.app.key != app.key:
            conn = Connection(key, app, e.pid, e.transport, e.local, e.remote, e.time, e.time)
            self.conns[key] = conn
        else:
            conn.last_seen, conn.ended_at = e.time, None
        return conn

    def lookup(self, p: PacketRecord) -> Optional[Connection]:
        conn = self.conns.get(p.key)
        if conn:
            return conn
        for mine, other in ((p.src, p.dst), (p.dst, p.src)):    # listener or UDP socket owns the flow
            app = self.local_sockets.get((p.transport, mine))
            if app is None and self._is_local_ip(mine.ip):
                for wildcard in WILDCARDS:
                    app = self.local_sockets.get((p.transport, Endpoint(wildcard, mine.port)))
                    if app:
                        break
            if app:
                now = time.time()
                conn = Connection(p.key, app, app.pid, p.transport, mine, other, now, now)
                self.conns[p.key] = conn
                return conn
        return None

    def cleanup(self, now: float) -> None:
        stale = [k for k, c in self.conns.items() if c.ended_at and now - c.ended_at > self.ended_ttl]
        for k in stale:
            del self.conns[k]


class Correlator(threading.Thread):
    def __init__(self, packet_queue: "queue.Queue", event_queue: "queue.Queue", ui_queue: "queue.Queue",
                 store: Store, search: SearchEngine, focus,
                 pending_timeout: float = 2.0, tick: float = 0.5,
                 snapshot_fn: Callable[[], List[ConnEvent]] = socket_snapshot_events) -> None:
        super().__init__(name="Correlator", daemon=True)
        self.packet_queue, self.event_queue, self.ui_queue = packet_queue, event_queue, ui_queue
        self.store, self.search, self.focus = store, search, focus
        self.pending_timeout, self.tick, self.snapshot_fn = pending_timeout, tick, snapshot_fn
        self.table = ConnectionTable()
        self.pending: "collections.deque" = collections.deque()      # (deadline, packet)
        self.stats = {"attributed": 0, "unattributed": 0}
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    # -------------------------------------------------------------- main loop
    def run(self) -> None:
        last_tick = time.monotonic()
        while not self._stop_event.is_set():
            self.step()
            if time.monotonic() - last_tick >= self.tick:
                self.housekeeping()
                last_tick = time.monotonic()

    def step(self, wait: float = 0.05) -> None:
        got_event = False
        for _ in range(500):
            try:
                self.table.upsert(self.event_queue.get_nowait())
                got_event = True
            except queue.Empty:
                break
        if got_event and self.pending:
            self._release_pending()
        try:
            self._on_packet(self.packet_queue.get(timeout=wait))
        except queue.Empty:
            return
        for _ in range(300):
            try:
                self._on_packet(self.packet_queue.get_nowait())
            except queue.Empty:
                break

    def _on_packet(self, p: PacketRecord) -> None:
        conn = self.table.lookup(p)
        if conn is None:
            self.pending.append((time.monotonic() + self.pending_timeout, p))
            while len(self.pending) > 5000:                   # bound memory under heavy traffic
                self._publish(self.pending.popleft()[1], None)
        else:
            self._publish(p, conn)

    def _release_pending(self) -> None:
        waiting = collections.deque()
        while self.pending:
            deadline, p = self.pending.popleft()
            conn = self.table.lookup(p)
            if conn:
                self._publish(p, conn)
            else:
                waiting.append((deadline, p))
        self.pending = waiting

    def housekeeping(self) -> None:
        now = time.monotonic()
        if self.pending and self.pending[0][0] <= now:
            for ev in self.snapshot_fn():                      # fall back to the socket table
                self.table.upsert(ev)
            waiting = collections.deque()
            while self.pending:
                deadline, p = self.pending.popleft()
                conn = self.table.lookup(p)
                if conn or deadline <= now:
                    self._publish(p, conn)
                else:
                    waiting.append((deadline, p))
            self.pending = waiting
        self.table.cleanup(time.time())
        self.store.flush()

    # -------------------------------------------------------------- hand-off
    def _publish(self, p: PacketRecord, conn: Optional[Connection]) -> None:
        conn_id, direction = None, "out"
        if conn:
            now = time.time()
            conn.last_seen = now
            if conn.conn_id is None or now - conn.last_saved > 5:
                self.store.upsert_connection(conn)
            conn_id = conn.conn_id
            direction = "out" if p.src == conn.local else "in"
            self.stats["attributed"] += 1
        else:
            self.stats["unattributed"] += 1
        packet_id = self.store.save_packet(p, conn_id, direction)
        hits = self.search.match(p)
        if packet_id is not None:
            self.store.save_matches(packet_id, hits)
        focused = self.focus.get_focused_app()
        if conn and focused and conn.app.key == focused.key:
            try:
                self.ui_queue.put_nowait(UiRow(p, hits, direction, conn.app.key))
            except queue.Full:
                pass
