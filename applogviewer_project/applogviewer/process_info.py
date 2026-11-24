"""Turn a process ID into an AppInfo (executable path and name)."""
from __future__ import annotations

import threading
import time
from typing import Dict, Optional, Tuple

import psutil

from .models import AppInfo

_TTL = 60.0
_cache: Dict[int, Tuple[AppInfo, float]] = {}
_lock = threading.Lock()


def resolve_app(pid: int) -> Optional[AppInfo]:
    """Return the application that owns `pid`, or None if the process is gone."""
    if not pid or pid < 0:
        return None
    now = time.time()
    with _lock:
        hit = _cache.get(pid)
        if hit and now - hit[1] < _TTL:
            return hit[0]
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        try:
            exe = proc.exe() or name
        except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
            exe = name                      # protected process: fall back to its name
    except psutil.NoSuchProcess:
        return None
    except (psutil.AccessDenied, OSError):
        name, exe = f"pid {pid}", f"<pid {pid}>"
    info = AppInfo(exe_path=exe, name=name, pid=pid)
    with _lock:
        _cache[pid] = (info, now)
    return info


def register_app(info: AppInfo) -> None:
    """Pin an AppInfo for a pid (used by the demo traffic generator, which has no real processes)."""
    with _lock:
        _cache[info.pid] = (info, float("inf"))
