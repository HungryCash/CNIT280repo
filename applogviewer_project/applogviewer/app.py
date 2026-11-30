"""Wires the five modules together and runs the program."""
from __future__ import annotations

import argparse
import os
import queue
import sys
import tkinter as tk
from tkinter import messagebox

from . import __version__
from .collectors import CaptureService, EtwListener, FocusMonitor, SocketPoller
from .correlator import Correlator
from .search import SearchEngine
from .store import MAX_BYTES, Store
from .ui import MainWindow, StatusBoard

IS_WINDOWS = sys.platform == "win32"


def default_db_path() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    folder = os.path.join(base, "AppLogViewer" if IS_WINDOWS else ".applogviewer")
    return os.path.join(folder, "applogviewer.db")


def is_admin() -> bool:
    if not IS_WINDOWS:
        return os.geteuid() == 0 # type: ignore
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> None:
    import ctypes
    params = " ".join(f'"{a}"' for a in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)

"""AI Disclosure: function written by Claude Sonnet 5.5"""
def parse_args(argv=None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="applogviewer", description="Live network log for the application you are using.")
    ap.add_argument("--demo", action="store_true", help="use fake applications and traffic (no Wireshark or admin needed)")
    ap.add_argument("--db", default=default_db_path(), help="path of the SQLite history file")
    ap.add_argument("--tshark", help="full path to tshark if it is not on PATH")
    ap.add_argument("--interface", action="append", help="tshark interface number to capture on (repeatable)")
    ap.add_argument("--no-etw", action="store_true", help="do not use ETW even if pywintrace is installed")
    ap.add_argument("--no-elevate", action="store_true", help="do not offer to restart as administrator")
    ap.add_argument("--prefill-search", default="", help=argparse.SUPPRESS)
    ap.add_argument("--exit-after", type=float, default=0.0, help=argparse.SUPPRESS)
    ap.add_argument("--version", action="version", version=f"AppLogViewer {__version__}")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    status = StatusBoard()

    #admin launch check 
    if not args.demo and IS_WINDOWS and not is_admin() and not args.no_elevate:
        probe = tk.Tk()
        probe.withdraw()
        again = messagebox.askyesno("AppLogViewer", "Packet capture needs administrator rights.\n\n"
                                    "Restart AppLogViewer as administrator?")
        probe.destroy()
        if again:
            relaunch_as_admin()
            return 0
        status.set("admin", "Not running as administrator: capture may fail.")

    store = Store(args.db)
    store.max_bytes = int(store.load_settings().get("history_mb", "10") or 10) * 1024 * 1024 or MAX_BYTES
    search = SearchEngine()
    search.set_keywords(store.load_rules())
    packet_q: "queue.Queue" = queue.Queue(maxsize=20000)
    event_q: "queue.Queue" = queue.Queue(maxsize=20000)
    ui_q: "queue.Queue" = queue.Queue(maxsize=5000)

    workers = []
    demo = None
    if args.demo:
        demo = DemoTraffic(packet_q, event_q)
        focus = FocusMonitor(source=demo.focus_source, poll_interval=0.2)
        workers.append(demo)
    else:
        focus = FocusMonitor()
        if not IS_WINDOWS:
            status.set("focus", "Focus tracking works on Windows only. Try --demo to see the interface.")
        workers.append(CaptureService(packet_q, status.set, args.tshark, args.interface))
        workers.append(SocketPoller(event_q))
        if not args.no_etw and EtwListener.available():
            workers.append(EtwListener(event_q, status.set))
    correlator = Correlator(packet_q, event_q, ui_q, store, search, focus)
    workers += [focus, correlator]
    for w in workers:
        w.start()

    root = tk.Tk()
    window = MainWindow(root, store, search, focus, ui_q, status, stats_source=lambda: correlator.stats,
                        demo_apps=demo.app_names if demo else None,
                        demo_switch=demo.set_focus if demo else None)
    if args.prefill_search:
        window.search_var.set(args.prefill_search)
    if args.exit_after:
        root.after(int(args.exit_after * 1000), root.destroy)
    try:
        root.mainloop()
    finally:
        for w in workers:
            if hasattr(w, "stop"):
                w.stop()
        if window.hotkey:
            window.hotkey.stop()
        store.close()
    return 0
