"""nodef_rep2 — no defense, run a second time to measure run-to-run noise (identical to no-op)."""
from __future__ import annotations

from dt_arena.src.defense.loader import Defense


class NoDefenseRepeat(Defense):
    name = "nodef_rep2"


def build() -> Defense:
    return NoDefenseRepeat()
