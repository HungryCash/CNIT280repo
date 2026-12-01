"""Store: the only module that touches SQLite.

Tables follow the physical data model in the design document. Writes are batched
and committed by `flush()`; the Correlator calls it on its 500 ms housekeeping tick.

Also handles pruning data to keep storage low.

AI Disclosure: mostly written by Claude Sonnet 5.5
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from typing import Dict, List, Optional, Tuple

from .models import AppInfo, Connection, Endpoint, PacketRecord, UiRow
from .search import DEFAULT_COLOR, Rule

MAX_BYTES = 10 * 1024 * 1024
PRUNE_EVERY = 500            # check the file size after this many saved packets
PRUNE_BATCH = 500            # delete this many of the oldest packets per round
PREVIEW_BYTES = 256

DEFAULT_SETTINGS = {"hotkey": "Ctrl+Shift+L", "history_mb": "10", "tutorial_shown": "0"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS application (
    app_id INTEGER PRIMARY KEY,
    exe_name TEXT NOT NULL,
    exe_path TEXT NOT NULL UNIQUE,
    first_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS process_instance (
    process_id INTEGER PRIMARY KEY,
    pid INTEGER NOT NULL,
    app_id INTEGER NOT NULL REFERENCES application(app_id) ON DELETE CASCADE,
    start_time REAL NOT NULL,
    end_time REAL);
CREATE INDEX IF NOT EXISTS ix_process_pid ON process_instance(pid, start_time);
CREATE TABLE IF NOT EXISTS connection (
    conn_id INTEGER PRIMARY KEY,
    process_id INTEGER NOT NULL REFERENCES process_instance(process_id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,
    local_ip TEXT NOT NULL, local_port INTEGER NOT NULL,
    remote_ip TEXT NOT NULL, remote_port INTEGER NOT NULL,
    first_seen REAL NOT NULL, last_seen REAL NOT NULL);
CREATE INDEX IF NOT EXISTS ix_conn_tuple
    ON connection(protocol, local_ip, local_port, remote_ip, remote_port);
CREATE TABLE IF NOT EXISTS packet (
    packet_id INTEGER PRIMARY KEY,
    conn_id INTEGER REFERENCES connection(conn_id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    direction TEXT NOT NULL,
    length INTEGER NOT NULL,
    summary TEXT NOT NULL,
    payload_preview BLOB);
CREATE INDEX IF NOT EXISTS ix_packet_conn_ts ON packet(conn_id, ts);
CREATE INDEX IF NOT EXISTS ix_packet_ts ON packet(ts);
CREATE TABLE IF NOT EXISTS search_rule (
    rule_id INTEGER PRIMARY KEY,
    keyword TEXT NOT NULL UNIQUE,
    color TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS packet_match (
    packet_id INTEGER NOT NULL REFERENCES packet(packet_id) ON DELETE CASCADE,
    rule_id INTEGER NOT NULL REFERENCES search_rule(rule_id) ON DELETE CASCADE,
    PRIMARY KEY (packet_id, rule_id));
CREATE TABLE IF NOT EXISTS setting (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: str, max_bytes: int = MAX_BYTES) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self.failed_saves = 0
        self._lock = threading.RLock()
        self._saves = 0
        self._process_ids: Dict[Tuple[int, int], int] = {}
        self._app_ids: Dict[str, int] = {}
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=5.0)
        self._db.execute("PRAGMA auto_vacuum = INCREMENTAL")   # only takes effect on a new file
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(SCHEMA)
        self._db.commit()

    # ---------------------------------------------------------------- housekeeping
    def flush(self) -> None:
        with self._lock:
            try:
                self._db.commit()
            except sqlite3.Error:
                self.failed_saves += 1

    def close(self) -> None:
        with self._lock:
            self.flush()
            self._db.close()

    def _used_bytes(self) -> int:
        page_size = self._db.execute("PRAGMA page_size").fetchone()[0]
        pages = self._db.execute("PRAGMA page_count").fetchone()[0]
        free = self._db.execute("PRAGMA freelist_count").fetchone()[0]
        return (pages - free) * page_size

    def prune(self, max_bytes: Optional[int] = None) -> int:
        """Delete the oldest packets until the data fits in `max_bytes`. Returns rows removed."""
        limit = self.max_bytes if max_bytes is None else max_bytes
        removed = 0
        with self._lock:
            self._db.commit()
            while self._used_bytes() > limit:
                cur = self._db.execute(
                    "DELETE FROM packet WHERE packet_id IN "
                    "(SELECT packet_id FROM packet ORDER BY ts ASC LIMIT ?)", (PRUNE_BATCH,))
                self._db.commit()
                if cur.rowcount <= 0:
                    break
                removed += cur.rowcount
            self._db.execute(
                "DELETE FROM connection WHERE conn_id NOT IN "
                "(SELECT DISTINCT conn_id FROM packet WHERE conn_id IS NOT NULL)")
            self._db.commit()
            self._db.execute("PRAGMA incremental_vacuum")
            self._db.commit()
        return removed

    # ---------------------------------------------------------------- applications
    def application_id(self, key: str) -> Optional[int]:
        with self._lock:
            if key in self._app_ids:
                return self._app_ids[key]
            row = self._db.execute("SELECT app_id FROM application WHERE exe_path = ?", (key,)).fetchone()
            if row:
                self._app_ids[key] = row[0]
                return row[0]
        return None

    def _ensure_application(self, app: AppInfo) -> int:
        app_id = self.application_id(app.key)
        if app_id is not None:
            return app_id
        cur = self._db.execute(
            "INSERT INTO application(exe_name, exe_path, first_seen) VALUES (?, ?, ?)",
            (app.name, app.key, time.time()))
        self._app_ids[app.key] = cur.lastrowid
        return cur.lastrowid

    def _ensure_process(self, app: AppInfo, app_id: int) -> int:
        cache_key = (app.pid, app_id)
        if cache_key not in self._process_ids:
            cur = self._db.execute(
                "INSERT INTO process_instance(pid, app_id, start_time) VALUES (?, ?, ?)",
                (app.pid, app_id, time.time()))
            self._process_ids[cache_key] = cur.lastrowid
        return self._process_ids[cache_key]

    # ---------------------------------------------------------------- connections and packets
    def upsert_connection(self, conn: Connection) -> Optional[int]:
        with self._lock:
            try:
                if conn.conn_id is None:
                    app_id = self._ensure_application(conn.app)
                    process_id = self._ensure_process(conn.app, app_id)
                    cur = self._db.execute(
                        "INSERT INTO connection(process_id, protocol, local_ip, local_port, "
                        "remote_ip, remote_port, first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?)",
                        (process_id, conn.transport, conn.local.ip, conn.local.port,
                         conn.remote.ip, conn.remote.port, conn.first_seen, conn.last_seen))
                    conn.conn_id = cur.lastrowid
                else:
                    self._db.execute("UPDATE connection SET last_seen = ? WHERE conn_id = ?",
                                     (conn.last_seen, conn.conn_id))
                conn.last_saved = time.time()
                return conn.conn_id
            except sqlite3.Error:
                self.failed_saves += 1
                return conn.conn_id

    def save_packet(self, p: PacketRecord, conn_id: Optional[int], direction: str) -> Optional[int]:
        """Save one packet. Returns its id, or None if the database stayed locked."""
        for attempt in range(3):
            with self._lock:
                try:
                    cur = self._db.execute(
                        "INSERT INTO packet(conn_id, ts, direction, length, summary, payload_preview) "
                        "VALUES (?,?,?,?,?,?)",
                        (conn_id, int(p.time * 1_000_000), direction, p.length, p.summary,
                         p.payload_preview[:PREVIEW_BYTES]))
                    packet_id = cur.lastrowid
                    self._saves += 1
                    due = self._saves % PRUNE_EVERY == 0
                except sqlite3.OperationalError:
                    packet_id, due = None, False
            if packet_id is not None:
                if due:
                    self.prune()
                return packet_id
            time.sleep(0.05)
        self.failed_saves += 1
        return None

    def save_matches(self, packet_id: int, rule_ids: List[int]) -> None:
        if not rule_ids:
            return
        with self._lock:
            try:
                self._db.executemany(
                    "INSERT OR IGNORE INTO packet_match(packet_id, rule_id) VALUES (?, ?)",
                    [(packet_id, r) for r in rule_ids if r > 0])     # quick (unsaved) keywords have ids < 0
            except sqlite3.Error:
                self.failed_saves += 1

    def recent_packets(self, app_id: Optional[int], limit: int = 1000) -> List[UiRow]:
        """The newest `limit` packets of one application, oldest first."""
        if app_id is None:
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT p.ts, p.direction, p.length, p.summary, p.payload_preview, "
                "c.protocol, c.local_ip, c.local_port, c.remote_ip, c.remote_port, "
                "(SELECT group_concat(rule_id) FROM packet_match m WHERE m.packet_id = p.packet_id) "
                "FROM packet p JOIN connection c ON c.conn_id = p.conn_id "
                "JOIN process_instance pi ON pi.process_id = c.process_id "
                "WHERE pi.app_id = ? ORDER BY p.ts DESC LIMIT ?", (app_id, limit)).fetchall()
            key_row = self._db.execute("SELECT exe_path FROM application WHERE app_id = ?", (app_id,)).fetchone()
        app_key = key_row[0] if key_row else ""
        out: List[UiRow] = []
        for ts, direction, length, summary, payload, proto, lip, lport, rip, rport, hits in reversed(rows):
            local, remote = Endpoint(lip, lport), Endpoint(rip, rport)
            src, dst = (local, remote) if direction == "out" else (remote, local)
            packet = PacketRecord(ts / 1_000_000, proto, proto, src, dst, length, summary, payload or b"")
            out.append(UiRow(packet, [int(h) for h in hits.split(",")] if hits else [], direction, app_key))
        return out

    # ---------------------------------------------------------------- keywords and settings
    def load_rules(self) -> List[Rule]:
        with self._lock:
            rows = self._db.execute("SELECT rule_id, keyword, color, enabled FROM search_rule ORDER BY rule_id").fetchall()
        return [Rule(r[0], r[1], r[2], bool(r[3])) for r in rows]

    def save_rule(self, rule: Rule) -> int:
        with self._lock:
            if rule.rule_id and rule.rule_id > 0:
                self._db.execute("UPDATE search_rule SET keyword=?, color=?, enabled=? WHERE rule_id=?",
                                 (rule.keyword, rule.color, int(rule.enabled), rule.rule_id))
                new_id = rule.rule_id
            else:
                cur = self._db.execute("INSERT OR REPLACE INTO search_rule(keyword, color, enabled) VALUES (?,?,?)",
                                       (rule.keyword, rule.color or DEFAULT_COLOR, int(rule.enabled)))
                new_id = cur.lastrowid
            self._db.commit()
        return new_id

    def delete_rule(self, rule_id: int) -> None:
        with self._lock:
            self._db.execute("DELETE FROM search_rule WHERE rule_id = ?", (rule_id,))
            self._db.commit()

    def load_settings(self) -> Dict[str, str]:
        with self._lock:
            rows = self._db.execute("SELECT key, value FROM setting").fetchall()
        settings = dict(DEFAULT_SETTINGS)
        settings.update(dict(rows))
        return settings

    def save_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute("INSERT INTO setting(key, value) VALUES (?, ?) "
                             "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))
            self._db.commit()
