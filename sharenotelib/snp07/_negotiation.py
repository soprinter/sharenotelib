"""SNP-07 §Negotiation: what a reader does with a value outside the v1 set it meets."""
from __future__ import annotations

from typing import Optional

from . import snp07_pb2 as pb
from ._refusal import is_v1_code
from ._template import OMITTED_CODES, OMITTED_REASONS, Omitted

__all__ = [
    "REACT_REOPEN",
    "REACT_MINE_ON",
    "REACT_UNKNOWN",
    "REACT_IGNORE",
    "REACT_FAULT",
    "REACT_ACCEPTED",
    "REOPEN_WINDOW",
    "REOPEN_LIMIT",
    "ReopenBudget",
    "omitted_reaction",
    "state_name",
    "event_kind_reaction",
    "code_reaction",
]

REACT_REOPEN = "reopen"  # discard the template and reopen the stream (ReopenBudget)
REACT_MINE_ON = "mine-on"  # mine on without that chain
REACT_UNKNOWN = "show-unknown"
REACT_IGNORE = "ignore"
REACT_FAULT = "fault"
REACT_ACCEPTED = "accept"  # a known value

REOPEN_WINDOW = 600
"""Seconds: more than REOPEN_LIMIT reopens for unknown values within it make the endpoint a fault."""
REOPEN_LIMIT = 3


class ReopenBudget:
    """Counts a stream's reopens for unknown values."""

    def __init__(self) -> None:
        self._at: list[float] = []

    def reopen(self, now: float) -> bool:
        """Record a reopen at ``now`` (unix seconds); whether the endpoint is now a fault."""
        self._at = [t for t in self._at if now - t < REOPEN_WINDOW]
        self._at.append(now)
        return len(self._at) > REOPEN_LIMIT


def omitted_reaction(o: Omitted) -> str:
    """Every Omitted entry, known or not, is read as "mine on without that chain"; a known one is ``accept``."""
    return REACT_ACCEPTED if o.code in OMITTED_CODES and o.reason in OMITTED_REASONS else REACT_MINE_ON


_STATE_NAMES: dict[int, str] = {pb.STATE_PENDING: "pending", pb.STATE_ACCEPTED: "accepted", pb.STATE_STALE: "stale",
                pb.STATE_REJECTED: "rejected", pb.STATE_MATURED: "matured", pb.STATE_ORPHANED: "orphaned"}


def state_name(s: int) -> str:
    """A state's name in text and tags; "unknown" outside the v1 set (shown as unknown, the stream followed on)."""
    return _STATE_NAMES.get(s, "unknown")


def event_kind_reaction(k: int) -> str:
    """An unknown ChainEvent kind is ignored."""
    return REACT_ACCEPTED if k in (pb.ChainEvent.KIND_CONNECTED, pb.ChainEvent.KIND_DISCONNECTED) else REACT_IGNORE


def code_reaction(code: Optional[str]) -> str:
    """An unknown refusal code is a fault."""
    return REACT_ACCEPTED if code is not None and is_v1_code(code) else REACT_FAULT
