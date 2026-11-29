"""The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): :func:`heartbeat_bytes` writes one,
``Stream.read`` reads one, :class:`Freshness` applies the rules."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ._errors import HeartbeatError, StaleStreamError, StreamOwedError, StreamSilentError, TipAgeError

__all__ = [
    "HEARTBEAT_EVERY_MS", "STALE_AFTER_MS", "TIP_AGE_INTERVALS", "TIP_AGE_FLOOR_S",
    "Heartbeat", "heartbeat_bytes", "tip_age_bound", "Freshness",
]

#: When an NSP sends a heartbeat: this long after the stream's last Full or Heartbeat (ms), never sooner.
HEARTBEAT_EVERY_MS = 10_000
#: How long a stream may go without a Full or Heartbeat, or owe a template, before it is stale (ms).
STALE_AFTER_MS = 30_000
#: A chain's normal tip-age bound: max(TIP_AGE_INTERVALS x its target interval, TIP_AGE_FLOOR_S) seconds.
TIP_AGE_INTERVALS = 12
TIP_AGE_FLOOR_S = 600


@dataclass(frozen=True)
class Heartbeat:
    """A decoded heartbeat: the template the stream serves and the NSP's parent tip, with its age on the NSP's node
    in seconds."""

    template_id: bytes
    height: int
    tip: bytes
    tip_age: int


def _varint(v: int, out: bytearray) -> None:
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)


def heartbeat_bytes(h: Heartbeat) -> bytes:
    """The stream message of ``h`` — a Template whose only field is the heartbeat — in its canonical protobuf (field
    order, no default written): the bytes ``pb.Template`` serializes for it. ``tip`` must be 32 bytes."""
    if len(h.tip) != 32:
        raise HeartbeatError("tip is not 32 bytes")
    inner = bytearray()
    if h.template_id:
        inner.append(0x0A)
        _varint(len(h.template_id), inner)
        inner += h.template_id
    if h.height:
        inner.append(0x10)
        _varint(h.height, inner)
    inner += b"\x1a\x20" + h.tip
    if h.tip_age:
        inner.append(0x20)
        _varint(h.tip_age, inner)
    out = bytearray(b"\x2a")
    _varint(len(inner), out)
    return bytes(out + inner)


def tip_age_bound(interval_seconds: int) -> int:
    """A chain's normal tip-age bound in seconds, for its target interval in seconds."""
    return max(TIP_AGE_INTERVALS * interval_seconds, TIP_AGE_FLOOR_S)


class Freshness:
    """SNP-07 §Heartbeat's stale rules for one stream: feed every Full (:meth:`template`), heartbeat and confirmed
    parent tip learned from another source (:meth:`tip`) in arrival order, then ask :meth:`stale`. Pure: every time
    (unix ms) is the caller's. An AuxDelta needs no call."""

    def __init__(self, interval_seconds: int, opened_ms: int) -> None:
        self._interval = interval_seconds
        self._live = opened_ms
        self._served = 0
        self._known = 0
        self._owed_since: Optional[int] = None
        self._aged: Optional[int] = None  # the aged heartbeat's tip height

    def _owe(self, at: int) -> None:
        if self._served > 0 and self._known >= self._served and self._owed_since is None:
            self._owed_since = at

    def template(self, height: int, at: int) -> None:
        """A Full of height ``height`` (its parent tip + 1): one on every known tip or newer settles the debt; one on
        a tip newer than an aged heartbeat's clears the tip age; one on an older tip settles nothing."""
        self._live, self._served = at, height
        if height > self._known:
            self._owed_since = None
        if self._aged is not None and height > self._aged + 1:
            self._aged = None
        self._owe(at)

    def heartbeat(self, height: int, tip_age: int, at: int) -> None:
        """A heartbeat at ``at``."""
        self._live = at
        self._known = max(self._known, height)
        self._aged = height if tip_age > tip_age_bound(self._interval) else None
        self._owe(at)

    def tip(self, height: int, at: int) -> None:
        """A confirmed parent tip at ``height`` the client learned at ``at`` from another source."""
        self._known = max(self._known, height)
        self._owe(at)

    def stale(self, now: int) -> Optional[StaleStreamError]:
        """Why the stream is stale at ``now`` — the first rule that holds — or None while it is fresh."""
        if now - self._live >= STALE_AFTER_MS:
            return StreamSilentError("no Full or Heartbeat for 30 s")
        if self._owed_since is not None and now - self._owed_since >= STALE_AFTER_MS:
            return StreamOwedError("a template owed for 30 s")
        if self._aged is not None:
            return TipAgeError("the parent tip is older than the chain's normal bound")
        return None
