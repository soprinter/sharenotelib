"""SNP-07 §Negotiation: what a reader does with a value outside the v1 set it meets."""
from __future__ import annotations

from typing import Optional

from sharenote.snp07.v1 import snp07_pb2 as pb
from ._block import reason_known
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
    "REACT_NEEDS_NEWER",
    "REACT_NOT_PAID",
    "REACT_DISPLAY",
    "MANUAL_REASONS",
    "ADJUSTMENT_REASONS",
    "entitlement_reaction",
    "credit_source_reaction",
    "held_reason_reaction",
    "credit_reason_reaction",
    "block_reason_reaction",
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


# More reactions of the negotiation table: the money-bearing unknowns of Account.
REACT_NEEDS_NEWER = "needs-newer-client"
"""An entitlement case the client does not know (or none set): show "needs a newer client"; no order, no auto-renew,
no Renew for that group; mine only while WorkStream admits the key."""
REACT_NOT_PAID = "show-unknown-not-paid"
"""An unknown credit source or held reason: shown as unknown, the rest kept, never counted as paid time."""
REACT_DISPLAY = "display-only"
"""An unknown credit reason: display only."""

MANUAL_REASONS = ("outage", "unassigned", "own", "correction")
ADJUSTMENT_REASONS = ("decrease", "transfer")


def entitlement_reaction(info: pb.AccountInfo) -> str:
    """AccountInfo.entitlement: Prepaid and FeeOnlyAccess are known; unset or another case needs a newer client."""
    return REACT_ACCEPTED if info.WhichOneof("entitlement") in ("prepaid", "fee_only") else REACT_NEEDS_NEWER


def credit_source_reaction(c: pb.CreditEntry) -> str:
    """A CreditEntry's source: zap, manual and adjustment are known."""
    return REACT_ACCEPTED if c.WhichOneof("source") in ("zap", "manual", "adjustment") else REACT_NOT_PAID


def held_reason_reaction(r: int) -> str:
    """A HeldPayment's reason: the v1 values but UNSPECIFIED and the reserved UNMAPPABLE (never sent) are known."""
    known = (pb.HELD_REASON_VERSION_SUPERSEDED, pb.HELD_REASON_OVER_CAP, pb.HELD_REASON_NEXT_PENDING,
             pb.HELD_REASON_OVERPAID)
    return REACT_ACCEPTED if r in known else REACT_NOT_PAID


def credit_reason_reaction(reason: str, adjustment: bool) -> str:
    """A manual or adjustment credit's reason: an unknown one is display only."""
    return REACT_ACCEPTED if reason in (ADJUSTMENT_REASONS if adjustment else MANUAL_REASONS) else REACT_DISPLAY


def block_reason_reaction(reason: str) -> str:
    """A ChainResult or BlockState reason: a code outside the v1 reason list is shown as unknown, never as node
    text."""
    return REACT_ACCEPTED if reason_known(reason) else REACT_UNKNOWN
