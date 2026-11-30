"""AI Disclosure: Tests written by Claude Sonnet 5.5"""
import os
import unittest

from applogviewer.collectors import FocusMonitor
from applogviewer.models import AppInfo
from applogviewer.ui import parse_hotkey, tk_sequence


class HotkeyTests(unittest.TestCase):
    def test_parse_hotkey(self):
        mods, vk = parse_hotkey("Ctrl+Shift+L")
        self.assertEqual(mods & 0xF, 0x2 | 0x4)
        self.assertTrue(mods & 0x4000)                     # no auto-repeat
        self.assertEqual(vk, ord("L"))
        self.assertEqual(parse_hotkey("Alt+F9")[1], 0x78)

    def test_bad_hotkeys_are_rejected(self):
        for spec in ("", "Ctrl+", "Hyper+L", "Ctrl+Shift+Enter"):
            with self.assertRaises(ValueError):
                parse_hotkey(spec)

    def test_tk_sequence(self):
        self.assertEqual(tk_sequence("Ctrl+Shift+L"), "<Control-Shift-Key-L>")


class FocusTests(unittest.TestCase):
    def test_own_window_never_becomes_the_focused_app(self):
        other = AppInfo("/x/other", "other", os.getpid() + 1)
        mine = AppInfo("/x/self", "self", os.getpid())
        current = {"app": other}
        monitor = FocusMonitor(source=lambda: current["app"])
        monitor.poll_once()
        self.assertEqual(monitor.get_focused_app(), other)
        current["app"] = mine                              # the log window takes focus
        monitor.poll_once()
        self.assertEqual(monitor.get_focused_app(), other)  # still the last other application

    def test_failing_source_is_ignored(self):
        def boom():
            raise RuntimeError("nope")
        monitor = FocusMonitor(source=boom)
        monitor.poll_once()
        self.assertIsNone(monitor.get_focused_app())


if __name__ == "__main__":
    unittest.main()
