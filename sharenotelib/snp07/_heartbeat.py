"""The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): :func:`heartbeat_bytes` writes one,
``Stream.read`` reads one, :class:`Freshness` applies the rules."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import types
from ._errors import (HeartbeatError, Snp07Error, StaleStreamError, StreamOwedError, StreamSilentError, StreamUnprovenError,
                      TipAgeError)

__all__ = [
    "HEARTBEAT_EVERY_MS", "STALE_AFTER_MS", "TIP_AGE_INTERVALS", "TIP_AGE_FLOOR_S",
    "FAILBACK_FLOOR_MS", "BLIND_REOPENS", "REOPEN_BACKOFF_FLOOR_MS", "REOPEN_BACKOFF_CAP_MS", "Heartbeat", "heartbeat_bytes", "tip_age_bound", "failback_hold", "Freshness",
]

#: When an NSP sends a heartbeat: this long after the stream's last Heartbeat, its first Full or a Full on a new tip
#: (ms), never sooner; a fee refresh does not count.
HEARTBEAT_EVERY_MS = 10_000
#: How long a stream may go without a Heartbeat or a Full on a new tip, or owe a template, before it is stale (ms).
STALE_AFTER_MS = 30_000
#: A chain's normal tip-age bound: max(TIP_AGE_INTERVALS x its target interval, TIP_AGE_FLOOR_S) seconds.
TIP_AGE_INTERVALS = 12
TIP_AGE_FLOOR_S = 600
#: The least failback hold: a source that was stream-owed is returned to only after max(its target interval, this)
#: owing nothing (:func:`failback_hold`).
FAILBACK_FLOOR_MS = 60_000
#: After BLIND_REOPENS reopens of a source with no proof since, the client waits REOPEN_BACKOFF_FLOOR_MS before the
#: next, doubling per reopen up to REOPEN_BACKOFF_CAP_MS (:meth:`Freshness.reopen_backoff`).
BLIND_REOPENS = 3
REOPEN_BACKOFF_FLOOR_MS = 30_000
REOPEN_BACKOFF_CAP_MS = 600_000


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


def failback_hold(interval_s: int) -> int:
    """How long (ms) a source that was stream-owed must owe nothing before the client returns to it: max(one target
    interval, FAILBACK_FLOOR_MS). A builder late on every block owes again before it ends, so the group stays put."""
    return max(interval_s * 1000, FAILBACK_FLOOR_MS)


class Freshness:
    """SNP-07 §Heartbeat's stale rules for one source (an endpoint): one per source, kept across its reopens
    (:meth:`reopen`). Feed every Full (:meth:`template`) and heartbeat in arrival order; ask :meth:`stale` (leave),
    :meth:`unproven` (failover rank: fresh > unproven > stale) and :meth:`clean` (return). Pure: every time (unix ms)
    is the caller's. An AuxDelta needs no call. v1 checks the source's own stream only: a source whose heartbeats and
    templates lie consistently is not caught (one sending only Fulls on one tip, never a heartbeat, is
    stream-unproven); the independent tip check is SPEC-2's header follower in the family drivers."""

    def __init__(self, chain: "types.Chain", opened_ms: int) -> None:
        self._chain = chain
        self._live = opened_ms
        self._since: Optional[int] = None  # the unproven clock: the first Full while unproven, kept across an unproven reopen
        self._held: Optional[int] = None  # the end of a debt that reached stream-owed
        self._opening = True  # a new stream: its first Full is life even on the served tip
        self._blind = 0  # reopens since the last proof
        self._served, self._prev = 0, bytes(32)
        self._own: Optional[tuple[int, bytes]] = None  # the latest heartbeat speaking for the served tip
        self._proven = False
        self._aged: Optional[int] = None
        self._owed_since: Optional[int] = None

    def reopen(self, at: int) -> None:
        """Every new stream to the same source at ``at`` (after stream-silent, or after the stream ended): unproven and
        silent from ``at``, its first Full is life even on the served tip; debts, tip age and failback hold kept. The
        unproven clock restarts (at the next Full) only when the stream was proven."""
        if self._proven:
            self._since = None
        self._live = at
        self._opening = True
        self._blind += 1
        self._proven = False

    def reopen_backoff(self) -> int:
        """How long (ms) the client waits, once the source is stream-silent, before it reopens: none for the first
        BLIND_REOPENS reopens with no proof since, then REOPEN_BACKOFF_FLOOR_MS doubling up to REOPEN_BACKOFF_CAP_MS; a
        proof resets it."""
        if self._blind < BLIND_REOPENS:
            return 0
        return min(REOPEN_BACKOFF_FLOOR_MS << min(self._blind - BLIND_REOPENS, 16), REOPEN_BACKOFF_CAP_MS)

    def _owes(self) -> bool:
        return bool(self._served) and self._own is not None and self._own != (self._served - 1, self._prev)

    def _update(self, at: int) -> None:
        if not self._owes():
            if self._owed_since is not None and at - self._owed_since >= STALE_AFTER_MS:
                self._held = at
            self._owed_since = None
        elif self._owed_since is None:
            self._owed_since = at

    def template(self, height: int, prev: bytes, at: int) -> None:
        """A Full of height ``height`` (its parent's + 1) on ``prev``: one on another tip proves the stream and leaves the
        old heartbeat; a fee refresh keeps it and its debt."""
        if (height, bytes(prev)) != (self._served, self._prev):
            if self._served:
                self._proven, self._blind = True, 0
            self._own = None
            self._live = at  # a fee refresh is no sign of life: the NSP's heartbeats run through it
        if self._opening:
            self._live, self._opening = at, False  # a new stream's first Full is life even on the served tip
        if not self._proven and self._since is None:
            self._since = at
        self._served, self._prev = height, bytes(prev)
        if self._aged is not None and height > self._aged + 1:
            self._aged = None
        self._update(at)

    def heartbeat(self, height: int, tip: bytes, tip_age: int, at: int) -> None:
        """The stream's heartbeat: compared with the served template's parent; a tip age within the bound proves."""
        self._live, self._own = at, (height, bytes(tip))
        self._aged = height if tip_age > tip_age_bound(self._chain.target_interval) else None
        if self._aged is None:
            self._proven, self._blind = True, 0
        self._update(at)

    def stale(self, now: int) -> Optional[StaleStreamError]:
        """Why the client leaves the source at ``now`` — the first rule that holds — or None."""
        if now - self._live >= STALE_AFTER_MS:
            return StreamSilentError("no Heartbeat, first Full nor Full on a new tip for 30 s")
        if self._owed_since is not None and now - self._owed_since >= STALE_AFTER_MS:
            return StreamOwedError("a template owed for 30 s")
        if self._aged is not None:
            return TipAgeError("the parent tip is older than the chain's normal bound")
        if not self._proven and self._since is not None and now - self._since >= STALE_AFTER_MS:
            return StreamUnprovenError("unproven for 30 s since the stream's first Full")
        return None

    def unproven(self) -> Optional[Snp07Error]:
        """StreamUnprovenError while the stream has no proof since it (re)opened, else None."""
        return None if self._proven else StreamUnprovenError("no heartbeat within the bound nor a template on a new tip")

    def clean(self, now: int) -> bool:
        """Whether the client may return to the source at ``now`` (failback): not stale, proven, owing nothing, and
        past the failback hold after a debt that reached stream-owed."""
        return (self.stale(now) is None and self._proven and self._owed_since is None
                and (self._held is None or now - self._held >= failback_hold(self._chain.target_interval)))
