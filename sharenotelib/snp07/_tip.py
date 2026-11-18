"""SNP-07 §Chain events: a client's viewed tip per chain from a ChainEvents stream, and the tip rule (check 7)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .. import _chains
from ..snp02 import bits_to_target, parent_hash
from . import snp07_pb2 as pb
from ._errors import EventShapeError
from ._template import HEADER_SIZE, header_bits, header_prev_block

__all__ = ["UNCONFIRMED_REOPEN", "TipTracker"]

UNCONFIRMED_REOPEN = 10
"""Seconds a tip may stay unconfirmed before a client reopens ChainEvents."""


@dataclass
class _Tip:
    block: bytes
    confirmed: bool
    since: float
    known: set[bytes] = field(default_factory=set)


class TipTracker:
    """Keeps a client's viewed tip per chain and answers the tip rule: a template is mined at once when its
    prev_block for a chain is the viewed tip or a block the tracker does not know, never on a known block that is
    not the viewed tip. ``parent_alg`` is the group's SNP-02 algorithm ("scrypt-aux")."""

    def __init__(self, parent: str, parent_alg: str, registry: Optional[_chains.Registry] = None) -> None:
        self._reg = registry or _chains.default_registry()
        self._parent = parent
        self._alg = parent_alg
        self._chains: dict[str, _Tip] = {}

    def apply(self, ev: pb.ChainEvent, now: float) -> None:
        """Take one event received at ``now`` (unix seconds). An unknown kind, or a chain the registry lacks, is
        ignored; a block or prev_block not 32 bytes raises :class:`EventShapeError`."""
        c = self._reg.lookup(ev.chain)
        if c is None:
            return
        if ev.kind not in (pb.ChainEvent.KIND_CONNECTED, pb.ChainEvent.KIND_DISCONNECTED):
            return
        if len(ev.block) != 32 or len(ev.prev_block) != 32:
            raise EventShapeError("a ChainEvent's block or prev_block is not 32 bytes")
        block, prev = bytes(ev.block), bytes(ev.prev_block)
        t = self._chains.get(c.id)
        if t is None:
            t = self._chains[c.id] = _Tip(b"", False, now)
        t.known.update((block, prev))
        if ev.kind == pb.ChainEvent.KIND_DISCONNECTED:
            t.block, t.confirmed, t.since = prev, True, now
            return
        t.block, t.since = block, now
        t.confirmed = self._confirms(c, bytes(ev.header), block, prev)

    def _confirms(self, c: _chains.Chain, header: bytes, block: bytes, prev: bytes) -> bool:
        if len(header) != HEADER_SIZE:
            return False
        try:
            if c.block_hash(header) != block:
                return False
        except _chains.GroupError:
            return False
        if header_prev_block(header) != prev:
            return False
        if c.id == self._parent:
            try:
                h = parent_hash(self._alg, header)
            except (KeyError, ValueError):
                return False
            t = bits_to_target(header_bits(header))
            return t > 0 and int.from_bytes(h, "big") <= t
        return True

    def mineable(self, chain: str, prev: bytes) -> bool:
        """The tip rule."""
        t = self._chains.get(chain)
        if t is None or prev == t.block:
            return True
        return bytes(prev) not in t.known

    def needs_reopen(self, now: float) -> bool:
        """Whether some tip has stayed unconfirmed for 10 s: the client reopens ChainEvents once, after a 0–2 s
        jitter, and the resync replaces the view (:meth:`reset`). A quiet stream is never reopened."""
        return any(not t.confirmed and now - t.since >= UNCONFIRMED_REOPEN for t in self._chains.values())

    def reset(self) -> None:
        """Forget the view, for a reopened stream whose first events are each chain's tip."""
        self._chains.clear()
