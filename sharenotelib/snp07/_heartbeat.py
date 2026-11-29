"""The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): :func:`heartbeat_bytes` writes one,
``Stream.read`` reads one, :class:`Freshness` applies the rules."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import types
from ..snp02 import bits_to_target, parent_hash
from ._errors import (HeartbeatError, Snp07Error, StaleStreamError, StreamOwedError, StreamSilentError, StreamUnprovenError,
                      TipAgeError, TipUnlinkedError, TipWorkError)

__all__ = [
    "HEARTBEAT_EVERY_MS", "STALE_AFTER_MS", "TIP_AGE_INTERVALS", "TIP_AGE_FLOOR_S",
    "Heartbeat", "heartbeat_bytes", "tip_age_bound", "Freshness", "MAX_KNOWN_BLOCKS",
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


#: How many blocks Freshness keeps to link another source's tip to (served parents, counted tips), oldest first out.
MAX_KNOWN_BLOCKS = 16


class Freshness:
    """SNP-07 §Heartbeat's stale rules for one source (an endpoint): one per source, kept across its reopens
    (:meth:`reopen`). Feed every Full (:meth:`template`), heartbeat, tip of another source (:meth:`tip`, checked here)
    and disconnected block in arrival order, then ask :meth:`stale` (leave) and :meth:`clean` (return). Pure: every
    time (unix ms) is the caller's. An AuxDelta needs no call."""

    def __init__(self, chain: "types.Chain", algorithm: str, opened_ms: int) -> None:
        self._chain, self._algorithm = chain, algorithm
        self._live = opened_ms
        self._served, self._prev, self._bits = 0, bytes(32), 0
        self._own: Optional[tuple[int, bytes]] = None
        self._proven = False
        self._aged: Optional[int] = None
        self._known: dict[bytes, int] = {}
        self._tips: dict[bytes, int] = {}
        self._owed_since: Optional[int] = None

    def reopen(self, at: int) -> None:
        """A new stream to the same source at ``at``: unproven and silent from ``at``; debts, tips and tip age kept."""
        self._live, self._proven = at, False

    def _know(self, h: bytes, height: int) -> None:
        if h in self._known:
            return
        if len(self._known) == MAX_KNOWN_BLOCKS:
            self._known.pop(next(iter(self._known)))
        self._known[h] = height

    def _owes(self) -> bool:
        if not self._served:
            return False
        o = self._own
        if o is not None and (o[0] >= self._served or (o[0] + 1 == self._served and o[1] != self._prev)):
            return True
        return any(h >= self._served for h in self._tips.values())

    def _update(self, at: int) -> None:
        if not self._owes():
            self._owed_since = None
        elif self._owed_since is None:
            self._owed_since = at

    def template(self, height: int, prev: bytes, bits: int, at: int) -> None:
        """A Full of height ``height`` (its parent's + 1) on ``prev`` with ``bits``."""
        self._live, self._served, self._prev, self._bits = at, height, bytes(prev), bits
        if height > 0:
            self._know(bytes(prev), height - 1)
        if self._aged is not None and height > self._aged + 1:
            self._aged = None
        self._update(at)

    def heartbeat(self, height: int, tip: bytes, tip_age: int, at: int) -> None:
        """The stream's heartbeat: its tip replaces the last one; a tip age within the bound proves the stream."""
        self._live, self._own = at, (height, bytes(tip))
        self._aged = height if tip_age > tip_age_bound(self._chain.target_interval) else None
        if self._aged is None:
            self._proven = True
        self._update(at)

    def tip(self, header: bytes, at: int) -> Optional[Snp07Error]:
        """A parent tip of another source, by its 80-byte header: it counts only with the served bits and their work
        (else :class:`TipWorkError`) on a block the client knows (else :class:`TipUnlinkedError`); None: counted."""
        if len(header) != 80 or not self._served or int.from_bytes(header[72:76], "little") != self._bits:
            return TipWorkError("not the served bits")
        if int.from_bytes(parent_hash(self._algorithm, header), "big") > bits_to_target(self._bits) or not bits_to_target(self._bits):
            return TipWorkError("the work does not meet the served bits")
        prev = bytes(header[4:36])
        if prev not in self._known:
            return TipUnlinkedError("no known block")
        b = self._chain.block_hash(header)
        self._know(b, self._known[prev] + 1)
        if b in self._tips:
            return None
        if len(self._tips) == MAX_KNOWN_BLOCKS:
            self._tips.pop(next(iter(self._tips)))
        self._tips[b] = self._known[prev] + 1
        self._update(at)
        return None

    def disconnect(self, block: bytes, at: int) -> None:
        """``block`` was disconnected: a tip of it counts no more."""
        self._tips.pop(bytes(block), None)
        self._known.pop(bytes(block), None)
        self._update(at)

    def stale(self, now: int) -> Optional[StaleStreamError]:
        """Why the client leaves the source at ``now`` — the first rule that holds — or None."""
        if now - self._live >= STALE_AFTER_MS:
            return StreamSilentError("no Full or Heartbeat for 30 s")
        if self._owed_since is not None and now - self._owed_since >= STALE_AFTER_MS:
            return StreamOwedError("a template owed for 30 s")
        if self._aged is not None:
            return TipAgeError("the parent tip is older than the chain's normal bound")
        if not self._proven:
            return StreamUnprovenError("no heartbeat within the bound since the open")
        return None

    def clean(self, now: int) -> bool:
        """Whether the client may return to the source at ``now`` (failback): not stale and owing nothing."""
        return self.stale(now) is None and self._owed_since is None
