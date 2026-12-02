"""The late rule (SNP-07 §Late): a source that named a parent tip and has served no template on it."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import types
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import StaleStreamError, TemplateLateError
from ._heartbeat import STALE_AFTER_MS
from ._tip import TipTracker

__all__ = ["LATE_GRACE_MS", "LATE_GRACE_CAP_MS", "late_grace", "LateWork", "Lateness"]

#: How long a source may be late before the client may leave it (ms), doubling per flap up to LATE_GRACE_CAP_MS.
LATE_GRACE_MS = 1_000
LATE_GRACE_CAP_MS = 30_000


def late_grace(flaps: int) -> int:
    """The late grace (ms) of a source with ``flaps`` flaps in the client's memory."""
    return min(LATE_GRACE_MS << min(max(flaps, 0), 10), LATE_GRACE_CAP_MS)


@dataclass(frozen=True)
class LateWork:
    """What a source has to mine, as its present streams say."""
    tip: bytes
    tip_prev: bytes
    prev_block: bytes


class Lateness:
    """SNP-07 §Late for one source (an endpoint), kept across its reopens. A source is late from the moment its own
    ChainEvents make the newest template it served unmineable (the tip rule) until it serves a template the tip rule lets
    be mined. Only its own parent events and templates are read; a template ahead of its event is not late. Feed it every
    parent ChainEvent and every Full taken, in arrival order. Times are unix milliseconds. Memory: the tip rule's."""

    def __init__(self, parent: str, registry: Optional[types.Registry] = None) -> None:
        self._parent = parent
        self._reg = registry or types.default()
        self._tips = TipTracker(parent, "", self._reg)
        self._view: Optional[tuple[bytes, bytes]] = None  # the viewed tip and its parent
        self._prev: Optional[bytes] = None  # the session's newest template
        self._due = False  # a template mineable, or not judged yet, came since the debt began
        self._since: Optional[int] = None
        self._grace = 0
        self._tip: Optional[bytes] = None

    def reopen(self) -> None:
        """A new session of the source (both streams): the debt is kept, a template on the new session's own view ends
        it."""
        self.resync()
        self._prev, self._due = None, False

    def resync(self) -> None:
        """ChainEvents alone was reopened: the view is forgotten, the debt kept."""
        self._tips.reset()
        self._view = None

    def event(self, ev: pb.ChainEvent, flaps: int, at: int) -> None:
        """One ChainEvent at ``at``, the source's ``flaps`` then; another chain's, or an unknown kind, is ignored; a bad
        block size raises :class:`EventShapeError`."""
        if ev.chain != self._parent or ev.kind not in (pb.ChainEvent.KIND_CONNECTED, pb.ChainEvent.KIND_DISCONNECTED):
            return
        if self._reg.lookup(ev.chain) is None:
            return
        self._tips.apply(ev, at)
        if ev.kind == pb.ChainEvent.KIND_CONNECTED:
            self._view = (bytes(ev.block), bytes(ev.prev_block))
        else:
            self._view = (bytes(ev.prev_block), bytes(32))
        self._update(flaps, at)

    def template(self, prev: bytes, flaps: int, at: int) -> None:
        """A Full on ``prev`` at ``at`` (an AuxDelta keeps its base's parent: no call)."""
        self._prev = bytes(prev)
        self._due = self._view is None or self._tips.mineable(self._parent, self._prev)
        self._update(flaps, at)

    def _update(self, flaps: int, at: int) -> None:
        if self._view is None or self._prev is None:
            return
        if not self._tips.mineable(self._parent, self._prev):
            if self._since is None:
                self._since, self._grace = at, late_grace(flaps)
            self._due = False  # a later return of the view to it brings no work back: the client dropped it
            self._tip = self._view[0]
        elif self._since is not None and self._due:
            self._since, self._grace, self._tip = None, 0, None
        elif self._since is not None:
            self._tip = self._view[0]

    def late(self) -> Optional[tuple[int, bytes]]:
        """Since when the source is late and the tip it named without a template on it, or None."""
        return None if self._since is None or self._tip is None else (self._since, self._tip)

    @property
    def grace(self) -> int:
        """The running debt's grace (ms), fixed when it began; 0: none runs."""
        return self._grace

    def overdue(self, now: int) -> bool:
        """Whether the source is late past its grace: the client may leave it for a source on the tip it named, or on a
        child of it."""
        return self._since is not None and now - self._since >= self._grace

    def stale(self, now: int) -> Optional[StaleStreamError]:
        """TemplateLateError once the source has been late for 30 s, else None."""
        if self._since is not None and now - self._since >= STALE_AFTER_MS:
            return TemplateLateError("no template on the tip the source named for 30 s")
        return None

    def work(self) -> Optional[LateWork]:
        """What the source has to mine; None while it is late or its streams have not both said theirs."""
        if self._view is None or self._prev is None or self._since is not None:
            return None
        return LateWork(self._view[0], self._view[1], self._prev)
