# AppLogViewer

Live, packet-level network log for **the application you are using**. Press one hotkey, see only that
program's traffic, and highlight keywords as new packets arrive. Built from the design document
(five modules: Collectors, Correlator, Store, SearchEngine, UI).

## Run it

1. Install Python 3.10+ (includes Tkinter) and `pip install -r requirements.txt`.
2. Install **Wireshark** (includes `tshark`) and **Npcap**. Tick "Install Npcap" in the Wireshark installer.
3. Start from an **administrator** terminal (or accept the "restart as administrator" prompt):

       python run.py

To try the interface without Wireshark or admin rights, use fake applications and traffic:

       python run.py --demo

| Option | Meaning |
|---|---|
| `--demo` | fake apps and traffic; a drop-down switches the "focused" app |
| `--tshark PATH` | tshark location if it is not on PATH |
| `--interface N` | capture only on tshark interface number N (repeatable; see `tshark -D`) |
| `--no-etw` | do not use ETW even if `pywintrace` is installed |
| `--db PATH` | SQLite history file (default `%LOCALAPPDATA%\AppLogViewer\applogviewer.db`) |

## Use it

* **Ctrl+Shift+L** shows or hides the window (change it in Settings; restart to apply).
* The header names the application in focus; the table follows it when you switch programs.
* Type keywords in the search bar (comma separated). Matches are highlighted in the live log and in
  the rows already on screen. **Settings** saves keywords with colours.
* Matching looks at the summary, both addresses and the first 256 bytes of payload, ignoring case.
* History is kept in one SQLite file, capped at 10 MB (oldest packets are deleted first).

## Layout

| File | Module in the design |
|---|---|
| `applogviewer/collectors.py` | Collectors: `CaptureService` (tshark), `SocketPoller`, `EtwListener`, `FocusMonitor` |
| `applogviewer/correlator.py` | Correlator + `ConnectionTable` |
| `applogviewer/store.py` | Store (SQLite, tables as in Section 8) |
| `applogviewer/search.py` | SearchEngine |
| `applogviewer/ui.py` | UI: window, search bar, Settings, tutorial, hotkey |
| `applogviewer/simulator.py` | demo traffic |
| `applogviewer/app.py` | wiring and start-up |

## Tests

    python -m unittest discover -s tests -t .

`tests/test_live_capture.py` runs real tshark on Linux (needs capture rights) and is skipped elsewhere.

## Known limits

* **Windows-only pieces were not run on Windows while this was written**: the global hotkey
  (`RegisterHotKey`), foreground-window tracking (`GetForegroundWindow`) and the optional ETW listener.
  Everything else, including real tshark capture and socket-table attribution, was tested on Linux.
* ETW is optional. The socket table (polled every 0.25 s) already attributes traffic, and packets that
  wait 2 seconds without an owner get one more socket-table lookup. If ETW ports or addresses turn out
  to be byte-swapped on your machine, run with `--no-etw`.
* Focus is checked by polling every 0.3 s rather than by a window-event hook.
* Store apps hosted by `ApplicationFrameHost.exe` are reported as that host process.
* Traffic between two programs on the same computer (loopback) has two owners; one of them is shown.
* tshark field names assume Wireshark 4.x (`_ws.col.protocol`, `_ws.col.info`).
* Traffic that is not IP (for example ARP) and packets that never find an owner are saved but not shown.
