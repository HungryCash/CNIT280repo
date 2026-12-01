"""SearchEngine: holds the user's keywords and says which ones a packet matches."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence, Tuple

from .models import PacketRecord

DEFAULT_COLOR = "#fff176"
_PRINTABLE = bytes(b if 32 <= b < 127 else 32 for b in range(256))


@dataclass
class Rule:
    rule_id: int
    keyword: str
    color: str = DEFAULT_COLOR
    enabled: bool = True


#TODO currently only matches to packet summary, src, dst, and payload size, but can't actually match decoded packet contents
def packet_text(p: PacketRecord) -> str:
    """Everything a keyword can match: summary, addresses and the payload preview."""
    payload = p.payload_preview.translate(_PRINTABLE).decode("ascii")
    return f"{p.summary} {p.src} {p.dst} {payload}".lower()


class SearchEngine:
    """Pure matching logic: no files, threads or windows."""

    def __init__(self) -> None:
        self._active: Tuple[Tuple[int, str], ...] = ()
        self._colors: Dict[int, str] = {}

    def set_keywords(self, rules: Sequence[Rule]) -> None:
        active = [r for r in rules if r.enabled and r.keyword.strip()]
        # Replace both attributes in one step each so a reader never sees a half-built list.
        self._colors = {r.rule_id: r.color for r in active}
        self._active = tuple((r.rule_id, r.keyword.strip().lower()) for r in active)

    def match(self, p: PacketRecord) -> List[int]:
        active = self._active
        if not active:
            return []
        text = packet_text(p)
        return [rule_id for rule_id, word in active if word in text]

    def color_of(self, rule_id: int) -> str:
        return self._colors.get(rule_id, DEFAULT_COLOR)
