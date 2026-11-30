"""UI: the log window, search bar, Settings dialog, first-run tutorial and global hotkey.

AI Disclosure: Used Claude Sonnet 5.5 for UI
"""
from __future__ import annotations

import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Dict, List, Optional, Tuple

from .models import UiRow
from .search import DEFAULT_COLOR, Rule, SearchEngine
from .store import Store

IS_WINDOWS = sys.platform == "win32"
MAX_ROWS = 1000
REFRESH_MS = 200
PALETTE = {"yellow": "#fff176", "green": "#a5d6a7", "orange": "#ffcc80", "blue": "#90caf9", "pink": "#f48fb1"}
COLUMNS = (("time", "Time", 100), ("proto", "Proto", 52), ("src", "Source", 170),
           ("dst", "Destination", 170), ("size", "Size", 60), ("summary", "Summary", 320))


# ---------------------------------------------------------------------- hotkey helpers
_MODS = {"alt": 0x1, "ctrl": 0x2, "control": 0x2, "shift": 0x4, "win": 0x8}
MOD_NOREPEAT = 0x4000


def parse_hotkey(spec: str) -> Tuple[int, int]:
    """'Ctrl+Shift+L' -> (modifier flags, virtual-key code) for RegisterHotKey."""
    parts = [p.strip() for p in spec.split("+") if p.strip()]
    if not parts:
        raise ValueError("empty hotkey")
    *mods, key = parts
    flags = MOD_NOREPEAT
    for m in mods:
        if m.lower() not in _MODS:
            raise ValueError(f"unknown modifier {m!r}")
        flags |= _MODS[m.lower()]
    if len(key) == 1 and key.isalnum():
        return flags, ord(key.upper())
    if key.upper().startswith("F") and key[1:].isdigit() and 1 <= int(key[1:]) <= 24:
        return flags, 0x70 + int(key[1:]) - 1
    raise ValueError(f"unsupported key {key!r}")


def tk_sequence(spec: str) -> str:
    """'Ctrl+Shift+L' -> '<Control-Shift-Key-L>' (in-window fallback binding)."""
    parts = [p.strip() for p in spec.split("+") if p.strip()]
    *mods, key = parts
    names = {"ctrl": "Control", "control": "Control", "shift": "Shift", "alt": "Alt", "win": "Mod4"}
    return "<" + "-".join([names[m.lower()] for m in mods] + ["Key", key.upper() if len(key) == 1 else key]) + ">"


class HotkeyManager(threading.Thread):
    """Windows global hotkey (RegisterHotKey). Puts 'toggle' on a queue when pressed."""

    def __init__(self, spec: str, commands: "queue.Queue") -> None:
        super().__init__(name="HotkeyManager", daemon=True)
        self.spec, self.commands = spec, commands
        self.error: Optional[str] = None
        self._thread_id = 0
        self.ready = threading.Event()

    def run(self) -> None:
        import ctypes
        from ctypes import wintypes
        user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
        self._thread_id = kernel32.GetCurrentThreadId()
        try:
            mods, vk = parse_hotkey(self.spec)
        except ValueError as exc:
            self.error = str(exc)
            self.ready.set()
            return
        if not user32.RegisterHotKey(None, 1, mods, vk):
            self.error = f"Hotkey {self.spec} is already in use by another program."
            self.ready.set()
            return
        self.ready.set()
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) != 0:
            if msg.message == 0x0312:                          # WM_HOTKEY
                self.commands.put("toggle")
        user32.UnregisterHotKey(None, 1)

    def stop(self) -> None:
        if IS_WINDOWS and self._thread_id:
            import ctypes
            ctypes.windll.user32.PostThreadMessageW(self._thread_id, 0x0012, 0, 0)   # WM_QUIT


class StatusBoard:
    """Short notices from the collectors, shown in the footer (for example 'tshark missing')."""

    def __init__(self) -> None:
        self._notes: Dict[str, str] = {}
        self._lock = threading.Lock()

    def set(self, key: str, message: str) -> None:
        with self._lock:
            if message:
                self._notes[key] = message
            else:
                self._notes.pop(key, None)

    def text(self) -> str:
        with self._lock:
            return "  |  ".join(self._notes.values())


# ---------------------------------------------------------------------- main window
class MainWindow:
    def __init__(self, root: tk.Tk, store: Store, search: SearchEngine, focus, ui_queue: "queue.Queue",
                 status: StatusBoard, stats_source: Optional[Callable[[], Dict[str, int]]] = None,
                 demo_apps: Optional[List[str]] = None,
                 demo_switch: Optional[Callable[[str], None]] = None) -> None:
        self.root, self.store, self.search, self.focus = root, store, search, focus
        self.ui_queue, self.status, self.stats_source = ui_queue, status, stats_source
        self.commands: "queue.Queue" = queue.Queue()
        self.settings = store.load_settings()
        self.saved_rules: List[Rule] = store.load_rules()
        self.quick_rules: List[Rule] = []
        self.visible = True
        self._current_key: Optional[str] = None
        self._rows: List[Tuple[str, UiRow]] = []
        self._tags: set = set()
        self._search_after = None
        self._build(demo_apps, demo_switch)
        self._apply_keywords()
        self.hotkey: Optional[HotkeyManager] = None
        self._start_hotkey()
        root.protocol("WM_DELETE_WINDOW", self.hide)
        root.after(REFRESH_MS, self._tick)
        if self.settings.get("tutorial_shown") != "1":
            root.after(400, self.show_tutorial)

    # ---- layout
    def _build(self, demo_apps, demo_switch) -> None:
        r = self.root
        r.title("AppLogViewer")
        r.geometry("820x460")
        r.minsize(640, 320)
        try:
            r.attributes("-topmost", True)                     # stay above the application being watched
        except tk.TclError:
            pass
        style = ttk.Style(r)
        # Work around a Tk 8.6.9 bug where Treeview tag colours do not show.
        for opt in ("foreground", "background"):
            fixed = [e for e in style.map("Treeview", query_opt=opt) if e[:2] != ("!disabled", "!selected")]
            style.map("Treeview", **{opt: fixed})

        head = ttk.Frame(r, padding=(10, 8, 10, 2))
        head.pack(fill="x")
        self.header_var = tk.StringVar(value="Focused application: (waiting for a window)")
        ttk.Label(head, textvariable=self.header_var, font=("Segoe UI", 11, "bold")).pack(side="left")
        ttk.Button(head, text="Help", width=6, command=self.show_tutorial).pack(side="right")
        ttk.Button(head, text="Settings", command=self.open_settings).pack(side="right", padx=6)

        bar = ttk.Frame(r, padding=(10, 4))
        bar.pack(fill="x")
        ttk.Label(bar, text="Search").pack(side="left")
        self.search_var = tk.StringVar()
        entry = ttk.Entry(bar, textvariable=self.search_var)
        entry.pack(side="left", fill="x", expand=True, padx=6)
        ttk.Label(bar, text="keywords, separated by commas; matches are highlighted",
                  foreground="gray40").pack(side="left")
        self.search_var.trace_add("write", lambda *_: self._schedule_search())
        self.search_entry = entry

        body = ttk.Frame(r, padding=(10, 4))
        body.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(body, columns=[c[0] for c in COLUMNS], show="headings", selectmode="browse")
        for cid, title, width in COLUMNS:
            self.tree.heading(cid, text=title)
            self.tree.column(cid, width=width, anchor="w", stretch=(cid == "summary"))
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        if demo_apps and demo_switch:
            demo = ttk.Frame(r, padding=(10, 2))
            demo.pack(fill="x")
            ttk.Label(demo, text="Demo mode: switch the focused application to").pack(side="left")
            self.demo_var = tk.StringVar(value=demo_apps[0])
            box = ttk.Combobox(demo, textvariable=self.demo_var, values=demo_apps, state="readonly", width=18)
            box.pack(side="left", padx=8)
            box.bind("<<ComboboxSelected>>", lambda _e: demo_switch(self.demo_var.get()))
        foot = ttk.Frame(r, padding=(10, 2, 10, 8))
        foot.pack(fill="x")
        self.hint_var = tk.StringVar(value=f"Hotkey: {self.settings['hotkey']}")
        ttk.Label(foot, textvariable=self.hint_var, foreground="gray30").pack(side="right")
        self.status_var = tk.StringVar()
        ttk.Label(foot, textvariable=self.status_var, foreground="gray30").pack(side="left")

    def _start_hotkey(self) -> None:
        spec = self.settings["hotkey"]
        if IS_WINDOWS:
            self.hotkey = HotkeyManager(spec, self.commands)
            self.hotkey.start()
            self.hotkey.ready.wait(2.0)
            if self.hotkey.error:
                self.status.set("hotkey", self.hotkey.error)
        else:                                                   # development fallback: works while focused
            try:
                self.root.bind(tk_sequence(spec), lambda _e: self.toggle())
            except (tk.TclError, ValueError):
                pass

    # ---- show and hide
    def toggle(self) -> None:
        self.hide() if self.visible else self.show()

    def show(self) -> None:
        self._refresh_app(force=True)
        self.root.deiconify()
        self.root.lift()
        self.visible = True

    def hide(self) -> None:
        self.root.withdraw()
        self.visible = False

    # ---- rows
    def _text_row(self, row: UiRow) -> Tuple[str, ...]:
        p = row.packet
        stamp = time.strftime("%H:%M:%S", time.localtime(p.time)) + f".{int(p.time * 1000) % 1000:03d}"
        # stamp = time.time() - p.time
        #TODO possibly live update of the time in seconds??
        return (stamp, p.transport, str(p.src), str(p.dst), f"{p.length} B", p.summary)

    def _tag_for(self, hits: List[int]) -> Tuple[str, ...]:
        if not hits:
            return ()
        color = self.search.color_of(hits[0])
        tag = "c_" + color.lstrip("#")
        if tag not in self._tags:
            self.tree.tag_configure(tag, background=color, foreground="black")
            self._tags.add(tag)
        return (tag,)

    def _append(self, row: UiRow) -> None:
        iid = self.tree.insert("", "end", values=self._text_row(row), tags=self._tag_for(row.hits))
        self._rows.append((iid, row))
        if len(self._rows) > MAX_ROWS:
            old_iid, _ = self._rows.pop(0)
            self.tree.delete(old_iid)

    def _replace(self, rows: List[UiRow]) -> None:
        self.tree.delete(*self.tree.get_children())
        self._rows = []
        for row in rows[-MAX_ROWS:]:
            self._append(row)
        self._scroll_to_end()

    def _scroll_to_end(self) -> None:
        children = self.tree.get_children()
        if children:
            self.tree.see(children[-1])

    def _retag(self) -> None:
        for iid, row in self._rows:
            row.hits = self.search.match(row.packet)
            self.tree.item(iid, tags=self._tag_for(row.hits))

    # ---- keywords
    def _schedule_search(self) -> None:
        if self._search_after:
            self.root.after_cancel(self._search_after)
        self._search_after = self.root.after(250, self._apply_keywords)

    def _apply_keywords(self) -> None:
        self._search_after = None
        words = [w.strip() for w in self.search_var.get().split(",") if w.strip()] if hasattr(self, "search_var") else []
        colors = list(PALETTE.values())
        self.quick_rules = [Rule(-(i + 1), w, colors[i % len(colors)]) for i, w in enumerate(words)]
        self.search.set_keywords(self.saved_rules + self.quick_rules)
        if hasattr(self, "tree"):
            self._retag()

    def set_saved_rules(self, rules: List[Rule]) -> None:
        self.saved_rules = rules
        self._apply_keywords()

    # ---- timer
    def _refresh_app(self, force: bool = False) -> None:
        app = self.focus.get_focused_app()
        key = app.key if app else None
        if not force and key == self._current_key:
            return
        self._current_key = key
        if app is None:
            self.header_var.set("Focused application: (waiting for a window)")
            self._replace([])
            return
        self.header_var.set(f"Focused application: {app.name} (PID {app.pid})")
        history = self.store.recent_packets(self.store.application_id(app.key), MAX_ROWS)
        for row in history:
            row.hits = self.search.match(row.packet)
        self._replace(history)

    def _tick(self) -> None:
        try:
            while True:
                if self.commands.get_nowait() == "toggle":
                    self.toggle()
        except queue.Empty:
            pass
        self._refresh_app()
        added = 0
        try:
            while added < 500:
                row = self.ui_queue.get_nowait()
                if row.app_key == self._current_key:
                    self._append(row)
                    added += 1
        except queue.Empty:
            pass
        if added:
            self._scroll_to_end()
        stats = self.stats_source() if self.stats_source else {}
        pieces = [f"{len(self._rows)} rows shown"]
        if stats:
            pieces.append(f"{stats.get('attributed', 0)} packets attributed, {stats.get('unattributed', 0)} not")
        note = self.status.text()
        self.status_var.set("  |  ".join(pieces + ([note] if note else [])))
        self.root.after(REFRESH_MS, self._tick)

    # ---- dialogs
    def open_settings(self) -> None:
        SettingsDialog(self)

    def show_tutorial(self) -> None:
        TutorialOverlay(self)


# ---------------------------------------------------------------------- Settings dialog
def center_over(top: tk.Toplevel, root: tk.Tk) -> None:
    top.update_idletasks()
    x = root.winfo_rootx() + max(0, (root.winfo_width() - top.winfo_reqwidth()) // 2)
    y = root.winfo_rooty() + max(0, (root.winfo_height() - top.winfo_reqheight()) // 3)
    top.geometry(f"+{x}+{y}")


class SettingsDialog:
    def __init__(self, win: MainWindow) -> None:
        self.win = win
        self.rules: List[Rule] = [Rule(r.rule_id, r.keyword, r.color, r.enabled) for r in win.saved_rules]
        top = self.top = tk.Toplevel(win.root)
        top.title("Settings")
        top.transient(win.root)
        top.resizable(False, False)
        pad = {"padx": 10, "pady": 4}
        grid = ttk.Frame(top, padding=10)
        grid.pack(fill="both")

        ttk.Label(grid, text="Hotkey").grid(row=0, column=0, sticky="w", **pad)
        self.hotkey_var = tk.StringVar(value=win.settings["hotkey"])
        ttk.Entry(grid, textvariable=self.hotkey_var, width=22).grid(row=0, column=1, sticky="w", **pad)
        ttk.Label(grid, text="(restart to apply)", foreground="gray40").grid(row=0, column=2, sticky="w")

        ttk.Label(grid, text="History size (MB)").grid(row=1, column=0, sticky="w", **pad)
        self.mb_var = tk.IntVar(value=int(win.settings.get("history_mb", "10") or 10))
        ttk.Spinbox(grid, from_=1, to=20, textvariable=self.mb_var, width=6).grid(row=1, column=1, sticky="w", **pad)

        ttk.Label(grid, text="Keywords").grid(row=2, column=0, sticky="nw", **pad)
        self.list = ttk.Treeview(grid, columns=("keyword", "color", "on"), show="headings", height=6)
        for cid, title, w in (("keyword", "Keyword", 170), ("color", "Color", 90), ("on", "On", 40)):
            self.list.heading(cid, text=title)
            self.list.column(cid, width=w)
        self.list.grid(row=2, column=1, columnspan=2, sticky="w", **pad)

        add = ttk.Frame(grid)
        add.grid(row=3, column=1, columnspan=2, sticky="w", **pad)
        self.new_var = tk.StringVar()
        ttk.Entry(add, textvariable=self.new_var, width=18).pack(side="left")
        self.color_var = tk.StringVar(value="yellow")
        ttk.Combobox(add, textvariable=self.color_var, values=list(PALETTE), state="readonly", width=8).pack(side="left", padx=4)
        ttk.Button(add, text="Add", command=self.add).pack(side="left")
        ttk.Button(add, text="Remove", command=self.remove).pack(side="left", padx=4)
        ttk.Button(add, text="On/Off", command=self.toggle).pack(side="left")

        buttons = ttk.Frame(grid)
        buttons.grid(row=4, column=0, columnspan=3, sticky="e", **pad)
        ttk.Button(buttons, text="Cancel", command=top.destroy).pack(side="right", padx=4)
        ttk.Button(buttons, text="Save", command=self.save).pack(side="right")
        self._fill()
        center_over(top, win.root)

    def _fill(self) -> None:
        self.list.delete(*self.list.get_children())
        names = {v: k for k, v in PALETTE.items()}
        for i, r in enumerate(self.rules):
            self.list.insert("", "end", iid=str(i), values=(r.keyword, names.get(r.color, r.color), "on" if r.enabled else "off"))

    def add(self) -> None:
        word = self.new_var.get().strip()
        if word and all(r.keyword.lower() != word.lower() for r in self.rules):
            self.rules.append(Rule(0, word, PALETTE.get(self.color_var.get(), DEFAULT_COLOR), True))
            self.new_var.set("")
            self._fill()

    def remove(self) -> None:
        sel = self.list.selection()
        if sel:
            del self.rules[int(sel[0])]
            self._fill()

    def toggle(self) -> None:
        sel = self.list.selection()
        if sel:
            rule = self.rules[int(sel[0])]
            rule.enabled = not rule.enabled
            self._fill()

    def save(self) -> None:
        try:
            parse_hotkey(self.hotkey_var.get())
        except ValueError as exc:
            messagebox.showerror("Hotkey", f"{exc}\nExample: Ctrl+Shift+L", parent=self.top)
            return
        win, store = self.win, self.win.store
        keep = {r.rule_id for r in self.rules if r.rule_id > 0}
        for old in win.saved_rules:
            if old.rule_id not in keep:
                store.delete_rule(old.rule_id)
        for rule in self.rules:
            rule.rule_id = store.save_rule(rule)
        store.save_setting("hotkey", self.hotkey_var.get())
        store.save_setting("history_mb", str(self.mb_var.get()))
        store.max_bytes = int(self.mb_var.get()) * 1024 * 1024
        win.settings = store.load_settings()
        win.hint_var.set(f"Hotkey: {win.settings['hotkey']} (restart to apply changes)")
        win.set_saved_rules(store.load_rules())
        self.top.destroy()


# ---------------------------------------------------------------------- first-run tutorial
class TutorialOverlay:
    def __init__(self, win: MainWindow) -> None:
        self.win, self.step = win, 0
        hotkey = win.settings["hotkey"]
        self.steps = [
            f"Press {hotkey} to show or hide this window from any program.",
            "The log shows traffic for the program you are using. Click another program and the log follows it.",
            "Type keywords in the search bar, separated by commas. Rows that match are highlighted.",
            "Open Settings to save keywords with colors, change the hotkey and set the history size.",
        ]
        top = self.top = tk.Toplevel(win.root)
        top.title("Welcome to AppLogViewer")
        top.transient(win.root)
        top.resizable(False, False)
        frame = ttk.Frame(top, padding=16)
        frame.pack()
        self.step_var = tk.StringVar()
        self.text_var = tk.StringVar()
        ttk.Label(frame, textvariable=self.step_var, foreground="gray40").pack(anchor="w")
        ttk.Label(frame, textvariable=self.text_var, wraplength=360, font=("Segoe UI", 11)).pack(anchor="w", pady=12)
        self.never_var = tk.IntVar(value=0)
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(8, 0))
        ttk.Checkbutton(row, text="Do not show again", variable=self.never_var).pack(side="left")
        self.next_btn = ttk.Button(row, text="Next", command=self.next)
        self.next_btn.pack(side="right")
        ttk.Button(row, text="Skip", command=self.close).pack(side="right", padx=6)
        self._render()
        center_over(top, win.root)

    def _render(self) -> None:
        self.step_var.set(f"Step {self.step + 1} of {len(self.steps)}")
        self.text_var.set(self.steps[self.step])
        self.next_btn.configure(text="Done" if self.step == len(self.steps) - 1 else "Next")

    def next(self) -> None:
        if self.step >= len(self.steps) - 1:
            self.close()
        else:
            self.step += 1
            self._render()

    def close(self) -> None:
        if self.never_var.get():
            self.win.store.save_setting("tutorial_shown", "1")
            self.win.settings["tutorial_shown"] = "1"
        self.top.destroy()
