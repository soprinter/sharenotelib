"""SNP-07 §Chain events: a client's viewed tip per chain from a ChainEvents stream, and the tip rule (check 7)."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Optional

from .. import types
from ..snp02 import bits_to_target, parent_hash
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import EventShapeError
from ._template import HEADER_SIZE, header_bits, header_prev_block

__all__ = ["UNCONFIRMED_REOPEN", "KNOWN_BLOCKS", "TipTracker"]

UNCONFIRMED_REOPEN = 10
"""Seconds a tip may stay unconfirmed before a client reopens ChainEvents."""

KNOWN_BLOCKS = 1024
"""How many blocks a client remembers per chain for the tip rule: the last ones it learned from events, oldest
forgotten first. A forgotten block counts as one it does not know."""


@dataclass
class _Tip:
    block: bytes
    confirmed: bool
    since: float
    height: int = 0
    has_height: bool = False
    prev: bytes = b""
    header: bytes = b""  # the tip's header, checked when first asked (checked set)
    checked: bool = True
    known: "OrderedDict[bytes, int]" = field(default_factory=OrderedDict)  # block -> height, oldest first

    def learn(self, block: bytes, height: int) -> None:
        if block in self.known:
            self.known[block] = height
            return
        if len(self.known) == KNOWN_BLOCKS:
            self.known.popitem(last=False)
        self.known[block] = height


class TipTracker:
    """Keeps a client's viewed tip per chain and answers the tip rule: a template is mined at once when its
    prev_block for a chain is the viewed tip or a block the tracker does not know, never on a known block that is
    not the viewed tip. ``parent_alg`` is the group's SNP-02 algorithm ("scrypt-aux"). Its memory is bounded
    (KNOWN_BLOCKS per chain, chains the registry holds), and a tip's header is checked lazily — once, when
    :meth:`needs_reopen` first asks — so a flood of events costs no proof-of-work hash each."""

    def __init__(self, parent: str, parent_alg: str, registry: Optional[types.Registry] = None) -> None:
        self._reg = registry or types.default()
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
        h = ev.height
        if h > 0:
            t.learn(prev, h - 1)
        t.learn(block, h)
        if ev.kind == pb.ChainEvent.KIND_DISCONNECTED:
            t.block, t.prev, t.header, t.checked, t.confirmed, t.since = prev, b"", b"", True, True, now
            t.height, t.has_height = max(h - 1, 0), h > 0
            return
        # since is when the chain's view became unchecked: set when a tip replaces a checked one (or is the first),
        # never moved by later unchecked tips — so a churn of fabricated tips still ages into the lazy check, at most
        # one proof-of-work hash per chain per UNCONFIRMED_REOPEN (P3R2-LAT-06).
        if t.checked:
            t.since = now
        t.block, t.prev = block, prev
        t.height, t.has_height = h, True
        t.header, t.checked, t.confirmed = bytes(ev.header), False, False

    def _confirms(self, chain: str, header: bytes, block: bytes, prev: bytes) -> bool:
        if len(header) != HEADER_SIZE:
            return False
        c = self._reg.lookup(chain)
        if c is None:
            return False
        try:
            if c.block_hash(header) != block:
                return False
        except types.TypesError:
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

    def next_height(self, chain: str, prev: bytes) -> Optional[int]:
        """The height a template on ``prev`` must carry for ``chain`` (:class:`TipHeights`): the viewed tip's height
        + 1 when ``prev`` is the viewed tip; None when the tracker cannot tell."""
        t = self._chains.get(chain)
        if t is None or bytes(prev) != t.block or not t.has_height:
            return None
        return t.height + 1

    def needs_reopen(self, now: float) -> bool:
        """Whether some tip has stayed unconfirmed for 10 s: the client reopens ChainEvents once, after a 0–2 s
        jitter, and the resync replaces the view (:meth:`reset`). A quiet stream is never reopened. A tip's header is
        checked here, once per tip, and only when the tip is old enough to matter."""
        for cid, t in self._chains.items():
            if now - t.since < UNCONFIRMED_REOPEN:
                continue
            if not t.checked:
                t.confirmed, t.checked, t.header = self._confirms(cid, t.header, t.block, t.prev), True, b""
            if not t.confirmed:
                return True
        return False

    def reset(self) -> None:
        """Forget the view, for a reopened stream whose first events are each chain's tip."""
        self._chains.clear()
