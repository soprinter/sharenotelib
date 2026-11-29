"""The heartbeat of a template stream and its stale rules (SNP-07 §Heartbeat): :func:`heartbeat_bytes` writes one,
``Stream.read`` reads one, :class:`Freshness` applies the rules."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import types
from ..snp02 import bits_to_target, parent_hash
from ._errors import (HeartbeatError, Snp07Error, StaleStreamError, StreamOwedError, StreamSilentError, StreamUnprovenError,
                      TipAgeError, TipWorkError)

__all__ = [
    "HEARTBEAT_EVERY_MS", "STALE_AFTER_MS", "TIP_AGE_INTERVALS", "TIP_AGE_FLOOR_S",
    "Heartbeat", "heartbeat_bytes", "tip_age_bound", "Freshness", "Tips", "MAX_TIPS", "TIP_QUORUM",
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


#: How many blocks a Tips view keeps, oldest forgotten first.
MAX_TIPS = 64
#: How many distinct NSPs must report a block before it counts against another source.
TIP_QUORUM = 2


class Tips:
    """The client's view of the parent tips other NSPs report (their ChainEvents), shared by every source's Freshness
    on one parent chain (SNP-07 §Heartbeat, rule 2): a block counts against a source only once TIP_QUORUM distinct NSPs
    report it, at or above the source's served template's height, with the served bits and their work — the bits
    first, the work hashed once per block and only after its quorum. No link is needed."""

    def __init__(self, chain: "types.Chain") -> None:
        self._chain = chain
        self._blocks: dict[bytes, list] = {}  # hash -> [height, header, reporters, met or None]
        self._checks = 0

    def report(self, nsp: str, height: int, header: bytes) -> Optional[Snp07Error]:
        """The NSP ``nsp`` (its announcer) reports a tip at ``height`` by its 80-byte header (TipWorkError else)."""
        if len(header) != 80:
            return TipWorkError("a reported header is not 80 bytes")
        k = self._chain.block_hash(header)
        b = self._blocks.get(k)
        if b is None:
            if len(self._blocks) == MAX_TIPS:
                self._blocks.pop(next(iter(self._blocks)))
            b = self._blocks[k] = [height, bytes(header), [], None]
        if nsp not in b[2]:
            b[2].append(nsp)
        return None

    def disconnect(self, nsp: str, block: bytes) -> None:
        """``nsp`` disconnected ``block``: its report no longer counts."""
        b = self._blocks.get(bytes(block))
        if b is not None and nsp in b[2]:
            b[2].remove(nsp)

    def pow_checks(self) -> int:
        """How many proofs of work the view hashed (each block at most once)."""
        return self._checks

    def _ahead(self, algorithm: str, served: int, bits: int) -> bool:
        for b in self._blocks.values():
            if len(b[2]) < TIP_QUORUM or b[0] < served or int.from_bytes(b[1][72:76], "little") != bits:
                continue
            if b[3] is None:
                self._checks += 1
                t = bits_to_target(bits)
                b[3] = bool(t) and int.from_bytes(parent_hash(algorithm, b[1]), "big") <= t
            if b[3]:
                return True
        return False


class Freshness:
    """SNP-07 §Heartbeat's stale rules for one source (an endpoint): one per source, kept across its reopens
    (:meth:`reopen`). Feed every Full (:meth:`template`) and heartbeat in arrival order, and :meth:`refresh` after the
    shared :class:`Tips` view changed; ask :meth:`stale` (leave), :meth:`unproven` (failover rank: fresh > unproven >
    stale) and :meth:`clean` (return). Pure: every time (unix ms) is the caller's. An AuxDelta needs no call."""

    def __init__(self, chain: "types.Chain", algorithm: str, opened_ms: int) -> None:
        self._chain, self._algorithm = chain, algorithm
        self._live = opened_ms
        self._served, self._prev, self._bits = 0, bytes(32), 0
        self._own: Optional[tuple[int, bytes]] = None  # the latest heartbeat after the served template
        self._proven = False
        self._aged: Optional[int] = None
        self._tips: Optional[Tips] = None
        self._owed_since: Optional[int] = None

    def watch(self, tips: Tips, at: int) -> None:
        """Share the view of other NSPs' tips with this source's rules."""
        self._tips = tips
        self._update(at)

    def reopen(self, at: int) -> None:
        """A new stream to the same source at ``at``: unproven and silent from ``at``; debts and tip age kept."""
        self._live, self._proven = at, False

    def _owes(self) -> bool:
        if not self._served:
            return False
        if self._own is not None and self._own != (self._served - 1, self._prev):
            return True
        return self._tips is not None and self._tips._ahead(self._algorithm, self._served, self._bits)

    def _update(self, at: int) -> None:
        if not self._owes():
            self._owed_since = None
        elif self._owed_since is None:
            self._owed_since = at

    def template(self, height: int, prev: bytes, bits: int, at: int) -> None:
        """A Full of height ``height`` (its parent's + 1) on ``prev`` with ``bits``."""
        self._live, self._served, self._prev, self._bits, self._own = at, height, bytes(prev), bits, None
        if self._aged is not None and height > self._aged + 1:
            self._aged = None
        self._update(at)

    def heartbeat(self, height: int, tip: bytes, tip_age: int, at: int) -> None:
        """The stream's heartbeat: compared with the served template's parent; a tip age within the bound proves."""
        self._live, self._own = at, (height, bytes(tip))
        self._aged = height if tip_age > tip_age_bound(self._chain.target_interval) else None
        if self._aged is None:
            self._proven = True
        self._update(at)

    def refresh(self, at: int) -> None:
        """Re-read the shared Tips view at ``at`` (after a report or disconnect)."""
        self._update(at)

    def stale(self, now: int) -> Optional[StaleStreamError]:
        """Why the client leaves the source at ``now`` — the first rule that holds — or None."""
        if now - self._live >= STALE_AFTER_MS:
            return StreamSilentError("no Full or Heartbeat for 30 s")
        if self._owed_since is not None and now - self._owed_since >= STALE_AFTER_MS:
            return StreamOwedError("a template owed for 30 s")
        if self._aged is not None:
            return TipAgeError("the parent tip is older than the chain's normal bound")
        return None

    def unproven(self) -> Optional[Snp07Error]:
        """StreamUnprovenError while no heartbeat within the bound came since the stream opened, else None: not stale."""
        return None if self._proven else StreamUnprovenError("no heartbeat within the bound since the open")

    def clean(self, now: int) -> bool:
        """Whether the client may return to the source at ``now`` (failback): not stale, proven, owing nothing."""
        return self.stale(now) is None and self._proven and self._owed_since is None
