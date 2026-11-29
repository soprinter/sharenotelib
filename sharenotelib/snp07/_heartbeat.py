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
    "Heartbeat", "heartbeat_bytes", "tip_age_bound", "Freshness", "Tips", "DEFAULT_RETARGET_STEP", "TIP_WINDOW", "CHAIN_EVENTS_BACKFILL",
    "TIP_QUORUM",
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


#: How many of each NSP's latest headers a Tips view keeps.
TIP_WINDOW = 16
#: How many of each chain's last blocks an NSP sends, oldest first, when a ChainEvents stream opens or resyncs.
CHAIN_EVENTS_BACKFILL = 6
#: The per-block retarget factor a tip's target may differ from the served one by where the registry gives none.
DEFAULT_RETARGET_STEP = 4
#: How many distinct other NSPs' latest tips must be one block before it counts against a source.
TIP_QUORUM = 2


class Tips:
    """The client's view of the parent headers the NSPs it follows report (their ChainEvents), shared by every
    source's Freshness on one parent chain (SNP-07 §Heartbeat, rule 2): one entry per NSP (by announcer), its last
    TIP_WINDOW headers, the latest its tip — a flood overwrites only its own entry. No height is read. A source on
    prev_block P owes when the latest tips of TIP_QUORUM distinct other NSPs are one block B ≠ P outside the source's
    known ancestry (P and the ancestors its own NSP's entry links), with the served bits (first) and their work
    (hashed once per held header, the verdict kept with it). An NSP whose tip has the served bits and no work lies and
    never counts again (until :meth:`forget`)."""

    def __init__(self, chain: "types.Chain", algorithm: str) -> None:
        self._chain, self._algorithm = chain, algorithm
        self._nsps: dict[str, list[tuple[bytes, bytes]]] = {}  # nsp -> [(hash, header)] oldest first
        self._pool: dict[bytes, list] = {}  # hash -> [header, refs, met or None]
        self._liars: set[str] = set()
        self._checks = 0
        self._step = DEFAULT_RETARGET_STEP

    def set_retarget_step(self, step: int) -> None:
        """The chain's per-block retarget factor (at least 1): a tip's target may be at most the served one × step."""
        self._step = max(1, step)

    def _hold(self, k: bytes, h: bytes) -> None:
        p = self._pool.get(k)
        if p is None:
            self._pool[k] = [h, 1, None]
        else:
            p[1] += 1

    def _drop(self, k: bytes) -> None:
        p = self._pool.get(k)
        if p is not None:
            p[1] -= 1
            if p[1] == 0:
                del self._pool[k]

    def _remove(self, w: list, k: bytes) -> None:
        for i, (h, _) in enumerate(w):
            if h == k:
                del w[i]
                self._drop(k)
                return

    def report(self, nsp: str, header: bytes) -> Optional[Snp07Error]:
        """A KIND_CONNECTED header of the NSP ``nsp`` (a backfilled block or a new tip; a block reported again moves to
        the top); TipWorkError for another size."""
        if len(header) != 80:
            return TipWorkError("a reported header is not 80 bytes")
        k = self._chain.block_hash(header)
        w = self._nsps.setdefault(nsp, [])
        self._remove(w, k)
        if len(w) == TIP_WINDOW:
            self._drop(w.pop(0)[0])
        w.append((k, bytes(header)))
        self._hold(k, bytes(header))
        return None

    def disconnect(self, nsp: str, block: bytes) -> None:
        """``nsp`` disconnected ``block``: the header leaves its entry."""
        w = self._nsps.get(nsp)
        if w is not None:
            self._remove(w, bytes(block))

    def forget(self, nsp: str) -> None:
        """Drop ``nsp``'s entry: its ChainEvents stream closed or the NSP is no longer followed."""
        w = self._nsps.pop(nsp, None)
        if w is not None:
            for h, _ in w:
                self._drop(h)
        self._liars.discard(nsp)

    def pow_checks(self) -> int:
        """How many proofs of work the view hashed (each header at most once while held)."""
        return self._checks

    def pooled(self) -> int:
        """How many distinct headers the view holds (at most TIP_WINDOW per NSP)."""
        return len(self._pool)

    def _aux_pow(self, hd: bytes) -> bool:
        flag = self._chain.auxpow_flag
        return bool(flag) and int.from_bytes(hd[0:4], "little") & flag != 0

    def _worked(self, k: bytes) -> bool:
        """Whether the pooled header meets its own bits and is no AuxPoW header: hashed once while held."""
        p = self._pool.get(k)
        if p is None or self._aux_pow(p[0]):
            return False
        if p[2] is None:
            self._checks += 1
            t = bits_to_target(int.from_bytes(p[0][72:76], "little"))
            p[2] = bool(t) and int.from_bytes(parent_hash(self._algorithm, p[0]), "big") <= t
        return p[2]

    def _in_ancestry(self, me: str, prev: bytes, b: bytes) -> bool:
        if b == prev:
            return True
        w = self._nsps.get(me)
        if w is None:
            return False
        cur = prev
        for _ in range(len(w)):
            hd = next((h for k, h in w if k == cur), None)
            if hd is None or not self._worked(cur):
                return False
            cur = hd[4:36]
            if cur == b:
                return True
        return False

    def has(self, nsp: str) -> bool:
        return nsp in self._nsps

    def empty(self) -> bool:
        return not self._nsps

    def _ahead(self, me: str, prev: bytes, bits: int) -> bool:
        if me not in self._nsps:
            return False
        cands: dict[bytes, list[str]] = {}
        for n, w in self._nsps.items():
            if n == me or n in self._liars or not w:
                continue
            cands.setdefault(w[-1][0], []).append(n)
        owed = False
        st = bits_to_target(bits)
        for b, who in cands.items():
            if len(who) < TIP_QUORUM or self._in_ancestry(me, prev, b):
                continue
            hd = self._pool[b][0]
            if self._aux_pow(hd):
                continue
            t = bits_to_target(int.from_bytes(hd[72:76], "little"))
            if not t or not st or t > st * self._step:
                continue
            if self._worked(b):
                owed = True
            else:  # a tip without the work of its own bits: its NSPs lie
                self._liars.update(who)
        return owed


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
        self._me = ""  # the source's own NSP in tips
        self._owed_since: Optional[int] = None

    def self_nsp(self, nsp: str) -> None:
        """Name the source's own NSP (its announcer) in the watched Tips: its entry gives the served prev_block's
        ancestry, its tip never counts against it."""
        self._me = nsp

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
        return self._tips is not None and self._tips._ahead(self._me, self._prev, self._bits)

    def _update(self, at: int) -> None:
        if not self._owes():
            self._owed_since = None
        elif self._owed_since is None:
            self._owed_since = at

    def template(self, height: int, prev: bytes, bits: int, at: int) -> None:
        """A Full of height ``height`` (its parent's + 1) on ``prev`` with ``bits``."""
        if (height, bytes(prev)) != (self._served, self._prev):  # a fee refresh on the same tip keeps the heartbeat
            self._own = None
        self._live, self._served, self._prev, self._bits = at, height, bytes(prev), bits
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
        own = self._tips is None or self._tips.empty() or self._tips.has(self._me)
        return None if self._proven and own else StreamUnprovenError("no heartbeat proof yet, or no own ChainEvents entry")

    def clean(self, now: int) -> bool:
        """Whether the client may return to the source at ``now`` (failback): not stale, proven, owing nothing."""
        return self.stale(now) is None and self.unproven() is None and self._owed_since is None
