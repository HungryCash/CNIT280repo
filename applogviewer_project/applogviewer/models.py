"""Small record types shared by every module.

Modules talk to each other only through these records (data coupling), never by
reading each other's internals.
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from typing import List, NamedTuple, Optional, Tuple


class Endpoint(NamedTuple):
    ip: str
    port: int

    def __str__(self) -> str:
        if ":" in self.ip:                      # IPv6 needs brackets around the address
            return f"[{self.ip}]:{self.port}" if self.port else self.ip
        return f"{self.ip}:{self.port}" if self.port else self.ip

#ip parsing
def normalize_ip(text: str) -> str:
    """Canonical text for an IP so tshark, psutil and ETW agree on the same address."""
    text = (text or "").strip().split("%")[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return text
    if ip.version == 6 and ip.ipv4_mapped is not None: 
        ip = ip.ipv4_mapped 
    return str(ip)


def make_endpoint(ip: str, port) -> Endpoint:
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    return Endpoint(normalize_ip(ip), port)


FiveTuple = Tuple[str, Endpoint, Endpoint]


def five_tuple(transport: str, a: Endpoint, b: Endpoint) -> FiveTuple:
    """Order-independent key, so both directions of a flow map to the same entry."""
    first, second = sorted([tuple(a), tuple(b)])
    return (transport, Endpoint(*first), Endpoint(*second))


@dataclass
class PacketRecord:
    time: float                  # seconds since the epoch
    transport: str               # "TCP", "UDP" or "OTHER"
    protocol: str                # highest protocol tshark recognised, e.g. "TLSv1.3"
    src: Endpoint
    dst: Endpoint
    length: int
    summary: str
    payload_preview: bytes = b""

    @property
    def key(self) -> FiveTuple:
        return five_tuple(self.transport, self.src, self.dst)


@dataclass(frozen=True)
class AppInfo:
    exe_path: str
    name: str
    pid: int

    @property
    def key(self) -> str:
        """Identity of an application: all processes of one executable are one app."""
        return os.path.normcase(self.exe_path)


@dataclass
class ConnEvent:
    kind: str                    # "start" or "end"
    pid: int
    transport: str
    local: Endpoint
    remote: Optional[Endpoint]   # None for listening and unconnected UDP sockets
    time: float


@dataclass
class Connection:
    key: FiveTuple
    app: AppInfo
    pid: int
    transport: str
    local: Endpoint
    remote: Endpoint
    first_seen: float
    last_seen: float
    ended_at: Optional[float] = None
    conn_id: Optional[int] = None        # filled in by the Store
    last_saved: float = 0.0


@dataclass
class UiRow:
    """One table row: a packet, the keyword rules it matched, and its direction."""
    packet: PacketRecord
    hits: List[int] = field(default_factory=list)
    direction: str = "out"
    app_key: str = ""
