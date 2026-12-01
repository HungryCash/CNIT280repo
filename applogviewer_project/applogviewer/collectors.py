"""Collectors: read raw data from outside the program and publish small records.

* CaptureService  - runs tshark and turns each output line into a PacketRecord
* SocketPoller    - watches the OS socket table and reports connections (ConnEvent)
* EtwListener     - optional, Windows only: real-time ETW network events (ConnEvent)
* FocusMonitor    - tracks which application window the user is working in

AI Disclosure: almost entirely written by Claude Sonnet 5.5
"""
from __future__ import annotations

import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Callable, List, Optional

import psutil

from .models import AppInfo, ConnEvent, PacketRecord, make_endpoint
from .process_info import resolve_app

IS_WINDOWS = sys.platform == "win32"
PREVIEW_BYTES = 256

# Field order must match TSHARK_FIELDS below.
TSHARK_FIELDS = [
    "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
    "tcp.srcport", "udp.srcport", "tcp.dstport", "udp.dstport",
    "_ws.col.protocol", "frame.len", "_ws.col.info", "tcp.payload", "udp.payload",
]
_SKIP_INTERFACES = re.compile(
    r"(?i)remote capture|random packet|event tracing|usbpcap|etwdump|ciscodump|sshdump|"
    r"udpdump|wifidump|androiddump|dbus|nflog|nfqueue|bluetooth")


def parse_line(line: str) -> Optional[PacketRecord]:
    """Turn one tab-separated tshark line into a PacketRecord (None if it has no IP header)."""
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) < 12:
        return None
    parts += [""] * (len(TSHARK_FIELDS) - len(parts))
    (t, s4, s6, d4, d6, tsp, usp, tdp, udp_dp, proto, length, info, tpay, upay) = parts[:14]
    src_ip, dst_ip = s4 or s6, d4 or d6
    if not src_ip or not dst_ip:
        return None                                  # ARP and similar: nothing to attribute
    if tsp or tdp:
        transport, sp, dp = "TCP", tsp, tdp
    elif usp or udp_dp:
        transport, sp, dp = "UDP", usp, udp_dp
    else:
        transport, sp, dp = "OTHER", 0, 0
    try:
        payload = bytes.fromhex((tpay or upay).replace(":", ""))[:PREVIEW_BYTES] #payload size
    except ValueError:
        payload = b""
    protocol = proto or transport
    summary = info if protocol in (transport, "TCP", "UDP") else f"{protocol}: {info}"
    try:
        return PacketRecord(float(t), transport, protocol, make_endpoint(src_ip, sp),
                            make_endpoint(dst_ip, dp), int(length or 0), summary, payload)
    except ValueError:
        return None


def find_tshark(explicit: Optional[str] = None) -> Optional[str]:
    if explicit and os.path.exists(explicit):
        return explicit
    found = shutil.which("tshark")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
        if base:
            candidate = os.path.join(base, "Wireshark", "tshark.exe")
            if os.path.exists(candidate):
                return candidate
    return None


def _no_window() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0


#uses tshark to find interfaces
def list_capture_interfaces(tshark: str) -> List[str]:
    """Interface numbers to capture on: every real interface, or just 'any' where it exists."""
    try:
        out = subprocess.run([tshark, "-D"], capture_output=True, text=True, timeout=15,
                             creationflags=_no_window()).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    entries = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\.\s+(.*)", line)
        if m and not _SKIP_INTERFACES.search(m.group(2)):
            entries.append((m.group(1), m.group(2)))
    for number, name in entries:
        if name.split()[0] == "any":
            return [number]
    return [number for number, _ in entries]


class CaptureService(threading.Thread):
    """Runs tshark and queues one PacketRecord per captured packet."""

    def __init__(self, packet_queue: "queue.Queue", status: Callable[[str, str], None],
                 tshark_path: Optional[str] = None, interfaces: Optional[List[str]] = None,
                 restart_delay: float = 5.0) -> None:
        super().__init__(name="CaptureService", daemon=True)
        self.packet_queue = packet_queue
        self.status = status
        self.tshark_path = tshark_path
        self.interfaces = interfaces
        self.restart_delay = restart_delay
        self.dropped = 0
        self._stop_event = threading.Event()
        self._proc: Optional[subprocess.Popen] = None
        self._last_error = ""

    def stop(self) -> None:
        self._stop_event.set()
        proc = self._proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    #function to start the tshark process, called by run function at ~152
    def _command(self, tshark: str) -> Optional[List[str]]:
        interfaces = self.interfaces or list_capture_interfaces(tshark)
        if not interfaces:
            return None
        cmd = [tshark, "-l", "-n", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
        for field in TSHARK_FIELDS:
            cmd += ["-e", field]
        for number in interfaces:
            cmd += ["-i", number]
        return cmd

    def _read_stderr(self, proc: subprocess.Popen) -> None:
        for raw in iter(proc.stderr.readline, b""):
            text = raw.decode("utf-8", "replace").strip()
            if text and not text.startswith(("Capturing on", "Running as user")):
                self._last_error = text

    def run(self) -> None:
        tshark = find_tshark(self.tshark_path)
        if not tshark:
            self.status("capture", "Capture unavailable: install Wireshark and Npcap (tshark not found).")
            return
        while not self._stop_event.is_set():
            cmd = self._command(tshark)
            if cmd is None:
                self.status("capture", "Capture unavailable: no capture interface found. Is Npcap installed?")
            else:
                self._run_once(cmd)
            if self._stop_event.wait(self.restart_delay):          # restart within 5 seconds
                break

    def _run_once(self, cmd: List[str]) -> None:
        try:
            self._proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                          creationflags=_no_window())
        except OSError as exc:
            self.status("capture", f"Capture unavailable: {exc}")
            return
        threading.Thread(target=self._read_stderr, args=(self._proc,), daemon=True).start()
        self.status("capture", "")
        for raw in iter(self._proc.stdout.readline, b""):
            packet = parse_line(raw.decode("utf-8", "replace"))
            if packet is not None:
                try:
                    self.packet_queue.put_nowait(packet)
                except queue.Full:
                    self.dropped += 1
        try:
            self._proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self._proc.kill()
        for pipe in (self._proc.stdout, self._proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        if not self._stop_event.is_set():
            time.sleep(0.2)                       # let the stderr reader catch the exit reason
            reason = self._last_error or "tshark stopped"
            self.status("capture", f"Capture stopped ({reason}). Restarting...")


# ---------------------------------------------------------------------- socket table
"""AI Disclosure: code written beyond this point is by Claude Sonnet 5.5"""
def socket_snapshot_events(now: Optional[float] = None) -> List[ConnEvent]:
    """Every inet socket the OS reports, as 'start' events (the socket-table fallback)."""
    now = time.time() if now is None else now
    events: List[ConnEvent] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return events
    for c in conns:
        if not c.pid or not c.laddr:
            continue
        transport = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        local = make_endpoint(c.laddr.ip, c.laddr.port)
        remote = make_endpoint(c.raddr.ip, c.raddr.port) if c.raddr else None
        events.append(ConnEvent("start", c.pid, transport, local, remote, now))
    return events


class SocketPoller(threading.Thread):
    """Polls the socket table and emits an event when a connection appears or disappears."""

    def __init__(self, event_queue: "queue.Queue", interval: float = 0.25) -> None:
        super().__init__(name="SocketPoller", daemon=True)
        self.event_queue = event_queue
        self.interval = interval
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        seen = {}
        while not self._stop_event.is_set():
            now = time.time()
            current = {}
            for ev in socket_snapshot_events(now):
                current[(ev.pid, ev.transport, ev.local, ev.remote)] = ev
            for key, ev in current.items():
                if key not in seen:
                    self._put(ev)
            for key, ev in seen.items():
                if key not in current:
                    self._put(ConnEvent("end", ev.pid, ev.transport, ev.local, ev.remote, now))
            seen = current
            self._stop_event.wait(self.interval)

    def _put(self, ev: ConnEvent) -> None:
        try:
            self.event_queue.put_nowait(ev)
        except queue.Full:
            pass


# ---------------------------------------------------------------------- ETW (Windows only)
ETW_KERNEL_NETWORK = "{7DD42A49-5329-4832-8DFD-43D979153A88}" 


class EtwListener(threading.Thread):
    """Real-time Microsoft-Windows-Kernel-Network events (needs administrator rights).

    It only copies each event onto a queue; a slow consumer can lose ETW events.
    Requires the optional `pywintrace` package. If it is missing or fails, the
    SocketPoller keeps attribution working and the status line says so.
    """

    def __init__(self, event_queue: "queue.Queue", status: Callable[[str, str], None]) -> None:
        super().__init__(name="EtwListener", daemon=True)
        self.event_queue = event_queue
        self.status = status
        self._job = None
        self._stop_event = threading.Event()

    @staticmethod
    def available() -> bool:
        if not IS_WINDOWS:
            return False
        try:
            import etw  # noqa: F401  (pywintrace)
            return True
        except Exception:
            return False

    def stop(self) -> None:
        self._stop_event.set()
        if self._job is not None:
            try:
                self._job.stop()
            except Exception:
                pass

    def run(self) -> None:
        try:
            import etw
            provider = etw.ProviderInfo("Microsoft-Windows-Kernel-Network", etw.GUID(ETW_KERNEL_NETWORK))
            self._job = etw.ETW(providers=[provider], event_callback=self._on_event)
            self._job.start()
            self.status("etw", "")
        except Exception as exc:
            self.status("etw", f"Limited accuracy: ETW unavailable ({exc}). Using the socket table instead.")
            return
        self._stop_event.wait()

    def _on_event(self, item) -> None:
        try:
            event_id, data = item
            pid = int(data.get("PID", 0))
            daddr, saddr = str(data.get("daddr", "")), str(data.get("saddr", ""))
            if not pid or not daddr or not saddr:
                return
            # Event ids: 10-16 TCP over IPv4, 26-31 TCP over IPv6, 42-43 and 58-59 UDP.
            if event_id in (10, 11, 12, 15, 16, 26, 27, 28, 31):
                transport = "TCP"
            elif event_id in (42, 43, 58, 59):
                transport = "UDP"
            else:
                return
            ev = ConnEvent("start", pid, transport, make_endpoint(saddr, data.get("sport", 0)),
                           make_endpoint(daddr, data.get("dport", 0)), time.time())
            self.event_queue.put_nowait(ev)
        except Exception:
            pass                                # never let a bad event stop the session


# ---------------------------------------------------------------------- focus
def windows_foreground_pid() -> Optional[int]:
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return None
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return pid.value or None


class FocusMonitor(threading.Thread):
    """Keeps the application the user is working in. Ignores AppLogViewer's own window."""

    def __init__(self, source: Optional[Callable[[], Optional[AppInfo]]] = None,
                 poll_interval: float = 0.3) -> None:
        super().__init__(name="FocusMonitor", daemon=True)
        self._source = source or self._default_source
        self.poll_interval = poll_interval
        self._current: Optional[AppInfo] = None
        self._stop_event = threading.Event()

    @staticmethod
    def _default_source() -> Optional[AppInfo]:
        if not IS_WINDOWS:
            return None
        pid = windows_foreground_pid()
        return resolve_app(pid) if pid else None

    def get_focused_app(self) -> Optional[AppInfo]:
        return self._current

    def poll_once(self) -> None:
        try:
            app = self._source()
        except Exception:
            return
        if app is not None and app.pid != os.getpid():      # keep the last *other* application
            self._current = app

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval)
