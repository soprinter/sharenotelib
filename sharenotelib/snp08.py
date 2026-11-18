"""SNP-08 Ask: the ``kind:1728`` ask, ``1729`` status and ``1730`` report rumors, and the rig's state machine.

* :class:`Ask`, :class:`Status`, :class:`ReportRequest`, :class:`Report` — build rumors (``rumor``) and parse them
  (``from_rumor``). Rumors travel as NIP-59 gift wraps: :func:`send` / :func:`open_wrap`, or with a
  :class:`~sharenotelib.giftwrap.Sealer` that keeps its secret, :func:`send_with` / :func:`open_wrap_with`.
* :class:`Rig` — versions, lifecycle, queue (rank, priority, arrival), expiration and the statuses a rig sends.
* :func:`count_progress` — the owner's own count of an ask's notes (§Checking).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from enum import Enum
from typing import Iterable, Mapping, Optional, Protocol, Sequence

from . import giftwrap, secp256k1, snp01, snp02
from .errors import SharenoteError
from .nostr import CREATED_AT_RANGE, Event, created_at_in_range, is_hex64, is_lower_hex
from .snp01 import Registry, Tally, ZBit
from .snp03 import is_decimal, is_relay_url

__all__ = [
    "ASK_KIND",
    "STATUS_KIND",
    "REPORT_KIND",
    "MIN_EVERY",
    "MAX_EXPIRATION",
    "MAX_NUMBER",
    "MAX_BINDING",
    "parse_expiration",
    "parse_number",
    "State",
    "FINAL",
    "Reason",
    "InvalidAsk",
    "Ask",
    "Status",
    "ReportRequest",
    "Worker",
    "Report",
    "Mining",
    "RigEntry",
    "RigStore",
    "MemoryRigStore",
    "Rig",
    "send",
    "send_with",
    "open_wrap",
    "open_wrap_with",
    "progress_filter",
    "count_progress",
]

ASK_KIND, STATUS_KIND, REPORT_KIND = 1728, 1729, 1730
MIN_EVERY = 60
MAX_EXPIRATION = 2**53 - 1
"""The largest valid expiration, of an ask or a report request: exact in every common integer type (SNP-08
§Expiration)."""
MAX_NUMBER = 2**53 - 1
"""The largest number SNP-08 allows (an expiration, priority, every, queue, workers, last share, part, progress
notes): exact in every common integer type. Rates are unbounded."""
MAX_BINDING = 65535
"""The largest ``b`` of an ask, in bytes (the record's binding length is two bytes)."""


def parse_number(s: Optional[str]) -> Optional[int]:
    """An SNP-08 number: a decimal without sign or leading zeros, at most :data:`MAX_NUMBER`; else None."""
    if s is None or not is_decimal(s) or len(s) > 16:  # 2^53 - 1 has 16 digits; longer is never parsed
        return None
    n = int(s)
    return n if n <= MAX_NUMBER else None


def parse_expiration(s: Optional[str]) -> Optional[int]:
    """An ``expiration`` tag value: Unix seconds as a number (:func:`parse_number`); else None."""
    return parse_number(s)


def _number(n: object) -> bool:
    return isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= MAX_NUMBER


def _valid_expiration(n: object) -> bool:
    return isinstance(n, int) and not isinstance(n, bool) and 0 <= n <= MAX_EXPIRATION


class State(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    EXPIRED = "expired"
    FAILED = "failed"
    REFUSED = "refused"


FINAL = frozenset({State.DONE, State.EXPIRED, State.FAILED})


class Reason(str, Enum):
    UNSUPPORTED_ALGORITHM = "unsupported-algorithm"
    AMBIGUOUS_ALGORITHM = "ambiguous-algorithm"
    IMMUTABLE = "immutable"
    INVALID_TAG = "invalid-tag"
    QUEUE_FULL = "queue-full"
    OVER_LIMIT = "over-limit"
    UNAVAILABLE = "unavailable"
    STOPPED = "stopped"

    def valid_for(self, state: "State") -> bool:
        """Whether this is a code of ``state``: refusal codes for ``refused``, ``unavailable``/``stopped`` for
        ``failed``."""
        return state is (State.FAILED if self in (Reason.UNAVAILABLE, Reason.STOPPED) else State.REFUSED)


class InvalidAsk(SharenoteError):
    """An ask whose tags break SNP-08 §The ask (refused ``invalid-tag``)."""


# ------------------------------------------------------------------------------------------------ rumors


def _single(r: Event, name: str, required: bool) -> Optional[str]:
    vals = r.all(name)
    if len(vals) > 1 or any(len(v) < 1 for v in vals):
        raise InvalidAsk(f"at most one {name} tag, with a value")
    if not vals:
        if required:
            raise InvalidAsk(f"{name} is required")
        return None
    return vals[0][0]


def _zbit(s: Optional[str]) -> Optional[ZBit]:
    if s is None:
        return None
    try:
        return ZBit.parse(s)
    except ValueError:
        raise InvalidAsk(f"{s!r} is not a Z-bit") from None


@dataclass(frozen=True)
class Ask:
    """An ask (``kind:1728``). Optional fields are None when the ask leaves them to the rig's defaults."""

    d: str
    expiration: int
    binding: str
    relays: tuple[str, ...] = ()
    want: Optional[ZBit] = None
    z: Optional[ZBit] = None
    g: Optional[str] = None
    identity: Optional[str] = None
    priority: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "relays", tuple(self.relays))
        if not is_hex64(self.d):
            raise InvalidAsk("d is 64 lowercase hex")
        if not _valid_expiration(self.expiration):
            raise InvalidAsk("expiration is Unix seconds, at most 2^53 - 1")
        if not is_lower_hex(self.binding) or len(self.binding) > 2 * MAX_BINDING:
            raise InvalidAsk("b is lowercase hex of even length, at most 65535 bytes")
        if not all(is_relay_url(r) for r in self.relays):
            raise InvalidAsk("relay is a wss:// URL")
        if self.g is not None and (not self.g or self.g != self.g.lower() or not self.g.isascii()):
            raise InvalidAsk("g is an algorithm id")
        if self.identity is not None and not (is_hex64(self.identity) and secp256k1.is_valid_xonly(bytes.fromhex(self.identity))):
            raise InvalidAsk("identity is an x-only key in lowercase hex")
        if not _number(self.priority):
            raise InvalidAsk("priority is a number: 0 to 2^53 - 1")

    def tags(self) -> list[list[str]]:
        t = [["d", self.d], ["expiration", str(self.expiration)], ["b", self.binding]]
        t += [["relay", r] for r in self.relays]
        for name, v in (("want", self.want), ("z", self.z), ("g", self.g), ("identity", self.identity)):
            if v is not None:
                t.append([name, str(v)])
        if self.priority:
            t.append(["priority", str(self.priority)])
        return t

    def rumor(self, owner: str, created_at: int) -> Event:
        return giftwrap.rumor(owner, ASK_KIND, self.tags(), "", created_at)

    @classmethod
    def from_rumor(cls, r: Event) -> "Ask":
        """Parse an ask rumor. Raises :class:`InvalidAsk`."""
        if r.kind != ASK_KIND:
            raise InvalidAsk("not kind 1728")
        if not created_at_in_range(r):
            raise InvalidAsk(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
        d = _single(r, "d", True)
        exp = _single(r, "expiration", True)
        b = _single(r, "b", True)
        if parse_expiration(exp) is None:
            raise InvalidAsk("expiration is decimal Unix seconds, at most 2^53 - 1")
        prio = _single(r, "priority", False)
        if prio is not None and parse_number(prio) is None:
            raise InvalidAsk("priority is a number: a decimal without sign or leading zeros, at most 2^53 - 1")
        relays = tuple(v[0] for v in r.all("relay") if v)
        if len(relays) != r.count("relay"):
            raise InvalidAsk("relay needs a value")
        return cls(
            d,  # type: ignore[arg-type]
            int(exp),  # type: ignore[arg-type]
            b,  # type: ignore[arg-type]
            relays,
            _zbit(_single(r, "want", False)),
            _zbit(_single(r, "z", False)),
            _single(r, "g", False),
            _single(r, "identity", False),
            int(prio) if prio is not None else 0,
        )


@dataclass(frozen=True)
class Status:
    """A status (``kind:1729``) about one ask."""

    d: str
    e: str
    state: State
    g: Optional[str] = None
    z: Optional[ZBit] = None
    queue: Optional[int] = None
    progress: Optional[tuple[int, ZBit]] = None
    rate: Optional[int] = None
    reason: Optional[Reason] = None

    def tags(self) -> list[list[str]]:
        t = [["d", self.d], ["e", self.e], ["state", self.state.value]]
        if self.g is not None:
            t.append(["g", self.g])
        if self.z is not None:
            t.append(["z", str(self.z)])
        if self.queue is not None:
            t.append(["queue", str(self.queue)])
        if self.progress is not None:
            t.append(["progress", str(self.progress[0]), str(self.progress[1])])
        if self.rate is not None:
            t.append(["rate", str(self.rate)])
        if self.reason is not None:
            t.append(["reason", self.reason.value])
        return t

    def rumor(self, rig: str, created_at: int) -> Event:
        return giftwrap.rumor(rig, STATUS_KIND, self.tags(), "", created_at)

    @classmethod
    def from_rumor(cls, r: Event) -> "Status":
        """Parse a status rumor, enforcing its shape (SNP-08 §Status): ``d``, ``e`` (64 hex) and ``state`` required;
        ``g`` and ``z`` present exactly while queued or running; ``queue`` (≥ 1) exactly while queued; ``progress``
        in any state, with at least one note and a Z-bit; ``rate`` only while running; ``reason`` exactly for
        refused and failed, a code of that state. Raises :class:`SharenoteError`."""
        if r.kind != STATUS_KIND:
            raise SharenoteError("not kind 1729")
        if not created_at_in_range(r):
            raise SharenoteError(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")

        def bad(why: str) -> SharenoteError:
            return SharenoteError(f"malformed status: {why}")

        def one(name: str) -> Optional[str]:
            return r.first(name) if r.count(name) == 1 else None

        for name in ("g", "z", "queue", "progress", "rate", "reason"):
            if r.count(name) > 1:
                raise bad(f"{name} repeated")
        d, e, st = one("d"), one("e"), one("state")
        if d is None:
            raise bad("d")
        if e is None or not is_hex64(e):
            raise bad("e")
        try:
            state = State(st)
        except ValueError:
            raise bad("state") from None
        live = state in (State.QUEUED, State.RUNNING)
        g, zs = one("g"), one("z")
        if (g is not None) != live or (zs is not None) != live:
            raise bad("g and z are sent exactly while queued or running")
        z = None
        if live:
            assert g is not None and zs is not None
            if not g or not snp01.valid_algorithm_id(g):
                raise bad("g")
            try:
                z = ZBit.parse(zs)
            except ValueError:
                raise bad("z") from None
        q = one("queue")
        if (q is not None) != (state is State.QUEUED):
            raise bad("queue is sent exactly while queued")
        if q is not None and (parse_number(q) or 0) < 1:
            raise bad("queue")
        progress = None
        prog = r.all("progress")
        if prog:
            if len(prog[0]) < 2:
                raise bad("progress")
            if (parse_number(prog[0][0]) or 0) < 1:
                raise bad("progress: at least one note, a number")
            try:
                progress = (int(prog[0][0]), ZBit.parse(prog[0][1]))
            except ValueError:
                raise bad("progress Z-bit") from None
        if r.count("rate") and state is not State.RUNNING:
            raise bad("rate is sent only while running")
        rate = one("rate")
        if rate is not None and not is_decimal(rate):
            raise bad("rate")
        rs = one("reason")
        if (rs is not None) != (state in (State.REFUSED, State.FAILED)):
            raise bad("reason is sent exactly when refused or failed")
        reason = None
        if rs is not None:
            try:
                reason = Reason(rs)
            except ValueError:
                raise bad("reason") from None
            if not reason.valid_for(state):
                raise bad(f"reason {rs} is not a code of {state.value}")
        return cls(d, e, state, g, z, int(q) if q is not None else None, progress, int(rate) if rate is not None else None, reason)

    def to_dict(self) -> dict:
        """A plain dict of the fields that are set (``z`` and ``progress`` as text)."""
        out: dict = {"d": self.d, "e": self.e, "state": self.state.value}
        for k in ("g", "z", "queue", "rate"):
            v = getattr(self, k)
            if v is not None:
                out[k] = str(v) if k == "z" else v
        if self.progress is not None:
            out["progress"] = [self.progress[0], str(self.progress[1])]
        if self.reason is not None:
            out["reason"] = self.reason.value
        return out


@dataclass(frozen=True)
class ReportRequest:
    """An owner's report request (``kind:1730`` to the rig)."""

    expiration: int
    every: Optional[int] = None

    def __post_init__(self) -> None:
        if not _valid_expiration(self.expiration):
            raise SharenoteError("expiration is Unix seconds, at most 2^53 - 1")
        if self.every is not None and (not _number(self.every) or self.every < MIN_EVERY):
            raise SharenoteError("every is a number of at least 60 seconds")

    def tags(self) -> list[list[str]]:
        t = [["expiration", str(self.expiration)]]
        if self.every is not None:
            t.append(["every", str(self.every)])
        return t

    def rumor(self, owner: str, created_at: int) -> Event:
        return giftwrap.rumor(owner, REPORT_KIND, self.tags(), "", created_at)

    @classmethod
    def from_rumor(cls, r: Event) -> "ReportRequest":
        """Read a request: one valid expiration, at most one ``every`` (a number of at least 60), and no ``e`` tag
        (that marks a report). A request received expired is still well-formed. Raises :class:`SharenoteError`."""
        exp, every = r.all("expiration"), r.all("every")
        if not created_at_in_range(r):
            raise SharenoteError(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
        if r.kind != REPORT_KIND or r.count("e") or len(exp) != 1 or len(every) > 1 or not exp[0] or parse_expiration(exp[0][0]) is None:
            raise SharenoteError("a report request has one valid expiration, at most one every and no e")
        ev = parse_number(every[0][0]) if every and every[0] else None
        if every and (ev is None or ev < MIN_EVERY):
            raise SharenoteError("every is a number of seconds, at least 60")
        return cls(int(exp[0][0]), ev)


class Mining(str, Enum):
    ASK = "ask"
    USUAL = "usual"
    STANDBY = "standby"


@dataclass(frozen=True)
class Worker:
    name: str
    algorithm: str
    rate: int
    last_share: int

    def tag(self) -> list[str]:
        return ["worker", self.name, self.algorithm, str(self.rate), str(self.last_share)]


@dataclass(frozen=True)
class Report:
    """A rig's report (``kind:1730`` to the owner). ``worker_count`` is the rig's total number of workers (it
    differs from ``len(workers)`` only in a part of a split report)."""

    e: str
    rates: tuple[tuple[str, int], ...]
    workers: tuple[Worker, ...]
    mining: Mining
    queue: int
    d: Optional[str] = None
    part: Optional[tuple[int, int]] = None
    worker_count: Optional[int] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "rates", tuple(self.rates))
        object.__setattr__(self, "workers", tuple(self.workers))
        if self.worker_count is None:
            object.__setattr__(self, "worker_count", len(self.workers))

    def _globals(self) -> list[list[str]]:
        t = [["e", self.e]] + [["rate", a, str(r)] for a, r in self.rates]
        t += [["workers", str(self.worker_count)], ["mining", self.mining.value]]
        if self.d is not None:
            t.append(["d", self.d])
        return t + [["queue", str(self.queue)]]

    def tags(self) -> list[list[str]]:
        t = self._globals() + [w.tag() for w in self.workers]
        if self.part is not None:
            t.append(["part", str(self.part[0]), str(self.part[1])])
        return t

    def rumor(self, rig: str, created_at: int) -> Event:
        return giftwrap.rumor(rig, REPORT_KIND, self.tags(), "", created_at)

    def split(self, max_bytes: int) -> list["Report"]:
        """Split into parts whose tags fit ``max_bytes`` (as JSON), each repeating the global tags and carrying
        ``part``; one report when it fits."""
        def size(tags: list[list[str]]) -> int:
            return len(json.dumps(tags, separators=(",", ":")))

        if size(self.tags()) <= max_bytes:
            return [self]
        base = size(self._globals() + [["part", "9999", "9999"]])
        groups: list[list[Worker]] = [[]]
        used = base
        for w in self.workers:
            ws = size([w.tag()]) + 1
            if base + ws > max_bytes:
                raise SharenoteError("a single worker does not fit")
            if used + ws > max_bytes and groups[-1]:
                groups.append([])
                used = base
            groups[-1].append(w)
            used += ws
        n = len(groups)
        return [replace(self, workers=tuple(g), part=(i + 1, n)) for i, g in enumerate(groups)]

    @classmethod
    def from_rumor(cls, r: Event) -> "Report":
        """Read a report: one ``e`` (64 lowercase hex); ``rate`` tags (algorithm, a rate), one per algorithm; one
        ``workers``; ``worker`` tags (name, algorithm, rate, last share); one ``mining``; at most one ``d``; one
        ``queue``; at most one ``["part", i, n]`` with 1 ≤ i ≤ n. Numbers follow SNP-08 (:func:`parse_number`),
        rates are decimals without an upper bound; ``workers`` equals the worker tags, or is at least them in a part
        of a split report. Raises :class:`SharenoteError`."""
        def bad(why: str) -> SharenoteError:
            return SharenoteError(f"malformed report: {why}")

        if not created_at_in_range(r):
            raise bad(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")

        def one(name: str) -> Optional[str]:
            vals = r.all(name)
            return vals[0][0] if len(vals) == 1 and vals[0] else None

        if r.kind != REPORT_KIND:
            raise bad("not kind 1730")
        e = one("e")
        if e is None or not is_hex64(e):
            raise bad("e")
        rates = []
        for x in r.all("rate"):
            if len(x) < 2 or not snp01.valid_algorithm_id(x[0]) or not x[0] or not is_decimal(x[1]):
                raise bad("rate")
            rates.append((x[0], int(x[1])))
        if len({a for a, _ in rates}) != len(rates):
            raise bad("one rate per algorithm")
        workers = []
        for w in r.all("worker"):
            last = parse_number(w[3]) if len(w) >= 4 else None
            if last is None or not snp01.valid_algorithm_id(w[1]) or not is_decimal(w[2]):
                raise bad("worker")
            workers.append(Worker(w[0], w[1], int(w[2]), last))
        wc, q = parse_number(one("workers")), parse_number(one("queue"))
        if wc is None or q is None:
            raise bad("workers and queue are one number each")
        try:
            mining = Mining(one("mining"))
        except ValueError:
            raise bad("mining") from None
        if r.count("d") > 1:
            raise bad("d repeated")
        part = r.all("part")
        p: Optional[tuple[int, int]] = None
        if part:
            i, n = (parse_number(part[0][0]), parse_number(part[0][1])) if len(part[0]) >= 2 else (None, None)
            if len(part) != 1 or i is None or n is None or not 1 <= i <= n:
                raise bad("part is one [i, n] with 1 <= i <= n")
            p = (i, n)
        if (wc < len(workers)) if p is not None and p[1] > 1 else wc != len(workers):
            raise bad("workers does not count the worker tags")
        return cls(e, tuple(rates), tuple(workers), mining, q, r.first("d"), p, wc)


# ------------------------------------------------------------------------------------------------ the rig


@dataclass
class RigEntry:
    owner: str
    d: str
    arrival: Optional[int]
    state: State
    version: tuple[int, str]  # (created_at, rumor id) of the version applied
    ask: Optional[Ask] = None
    g: Optional[str] = None
    z: Optional[ZBit] = None
    identity: Optional[str] = None
    progress_weight: int = 0
    progress_notes: int = 0
    reason: Optional[Reason] = None
    expiration: int = 0  # the rig keeps the ask until then, a refused first version too

    @property
    def progress(self) -> Optional[tuple[int, ZBit]]:
        """The progress tag: notes mined and their total read back as a Z-bit; none before the first note."""
        return (self.progress_notes, ZBit.from_weight(self.progress_weight)) if self.progress_notes else None


_MIN_NOTE_WEIGHT = ZBit(1, 0).weight  # 1z00, the smallest note (SNP-01: z >= 1)


class RigStore(Protocol):
    """Where a :class:`Rig` keeps its asks, so a restarted rig resumes them (and a replayed wrap of an earlier
    version still does nothing): every entry, saved after each change and deleted when forgotten. Report requests
    are not kept: an owner sends them again."""

    def load(self) -> list[RigEntry]:
        """Every entry held."""
        ...

    def save(self, entry: RigEntry) -> None:
        """Insert or replace ``entry`` (by its owner and ``d``)."""
        ...

    def delete(self, owner: str, d: str) -> None:
        """Forget the entry of (``owner``, ``d``)."""
        ...


class MemoryRigStore:
    """An in-process :class:`RigStore`: keeps copies of the entries."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], RigEntry] = {}

    def load(self) -> list[RigEntry]:
        return [replace(e) for e in self._entries.values()]

    def save(self, entry: RigEntry) -> None:
        self._entries[(entry.owner, entry.d)] = replace(entry)

    def delete(self, owner: str, d: str) -> None:
        self._entries.pop((owner, d), None)


class Rig:
    """A rig's handling of asks (SNP-08 §Lifecycle, §Queue, §Expiration).

    ``owners`` maps owner keys to ranks; ``algorithms`` are what the rig mines (the first is its default when it
    mines one); ``default_z`` is its share size. ``max_queue`` bounds the live asks (``queue-full``; None, 0 or less: no bound, SNP-08 §Queue) and
    ``max_ahead`` the seconds an expiration may lie ahead (``over-limit``; None, 0 or less: no bound, SNP-08 §Expiration). ``usual`` is what it mines with no ask.
    ``store`` (default :class:`MemoryRigStore`) keeps the asks: a rig over a store another one used resumes them,
    the running ask and the arrival order included.

    Every input returns the statuses the rig sends, in order.
    """

    def __init__(
        self,
        owners: Mapping[str, int],
        algorithms: Sequence[str],
        default_z: ZBit,
        max_queue: Optional[int] = None,
        max_ahead: Optional[int] = None,
        usual: Mining = Mining.USUAL,
        store: Optional[RigStore] = None,
    ):
        if not algorithms:
            raise ValueError("a rig mines at least one algorithm")
        self.owners = dict(owners)
        self.algorithms = tuple(algorithms)
        self.default_z = default_z
        self.max_queue = max_queue
        self.max_ahead = max_ahead
        self.usual = usual
        self.store: RigStore = MemoryRigStore() if store is None else store
        self._asks: dict[tuple[str, str], RigEntry] = {(e.owner, e.d): e for e in self.store.load()}
        self._arrivals = max((e.arrival or 0 for e in self._asks.values()), default=0)
        self.head: Optional[RigEntry] = next((e for e in self._asks.values() if e.state is State.RUNNING), None)
        self._dirty: set[tuple[str, str]] = set()
        self._reports: dict[str, tuple[str, ReportRequest, int, Optional[int]]] = {}

    # -- views
    def queue(self) -> list[RigEntry]:
        """Live asks in queue order: owner rank, then priority (both higher first), then arrival."""
        live = [a for a in self._asks.values() if a.state in (State.QUEUED, State.RUNNING)]
        return sorted(live, key=lambda a: (-self.owners.get(a.owner, 0), -(a.ask.priority if a.ask else 0), a.arrival or 0))

    def state(self, owner: str, d: str) -> Optional[State]:
        a = self._asks.get((owner, d))
        return a.state if a else None

    @property
    def mining(self) -> Mining:
        return Mining.ASK if self.head is not None else self.usual

    def _status(self, a: RigEntry, state: State, version_id: Optional[str] = None, reason: Optional[Reason] = None) -> Status:
        """A status for ``a``: ``g``/``z`` only while queued or running, ``queue`` only while queued (its place in
        the queue order, the running ask being 1), and ``progress`` on every status once it has notes; never ``rate``
        (see :meth:`progress`)."""
        live = state in (State.QUEUED, State.RUNNING)
        return Status(
            a.d,
            version_id or a.version[1],
            state,
            a.g if live else None,
            a.z if live else None,
            self.queue().index(a) + 1 if state is State.QUEUED else None,
            a.progress,
            reason=reason,
        )

    # -- persistence
    def _touch(self, a: RigEntry) -> None:
        self._dirty.add((a.owner, a.d))

    def _flush(self) -> None:
        """Save every entry changed by the input just handled."""
        for k in sorted(self._dirty):
            if k in self._asks:
                self.store.save(self._asks[k])
        self._dirty.clear()

    # -- transitions
    def _reschedule(self, out: list[Status]) -> None:
        """Put the queue's head on the hardware: the preempted ask is queued again, the new head runs."""
        q = self.queue()
        new = q[0] if q else None
        if new is self.head:
            return
        if self.head is not None and self.head.state is State.RUNNING:
            self.head.state = State.QUEUED
            self._touch(self.head)
            out.append(self._status(self.head, State.QUEUED))
        self.head = new
        if new is not None:
            new.state = State.RUNNING
            self._touch(new)
            out.append(self._status(new, State.RUNNING))

    def _end(self, a: RigEntry, state: State, out: list[Status], reason: Optional[Reason] = None, reschedule: bool = True) -> None:
        a.state, a.reason = state, reason
        self._touch(a)
        out.append(self._status(a, state, reason=reason))
        if self.head is a:
            self.head = None
        if reschedule:
            self._reschedule(out)

    def _tick(self, now: int, out: list[Status]) -> None:
        """End asks at their expiration, in arrival order (done without ``want``, else expired), then reschedule
        once — so an expired ask is never started or resumed (SNP-08 §Expiration)."""
        ended = False
        for a in sorted(self._asks.values(), key=lambda a: a.arrival or 0):
            if a.state in (State.QUEUED, State.RUNNING) and a.expiration <= now:
                self._end(a, State.DONE if a.ask and a.ask.want is None else State.EXPIRED, out, reschedule=False)
                ended = True
        if ended:
            self._reschedule(out)

    def _refuse(self, owner: str, d: str, vid: str, created_at: int, exp: int, held: Optional[RigEntry], reason: Reason) -> list[Status]:
        if held is not None:  # a refused later version leaves the ask as it was; its status carries the ask's progress
            return [self._status(held, State.REFUSED, vid, reason)]
        a = RigEntry(owner, d, None, State.REFUSED, (created_at, vid), reason=reason, expiration=exp)
        if reason is not Reason.QUEUE_FULL:
            self._asks[(owner, d)] = a  # final until its expiration, except queue-full (the owner may retry)
            self._touch(a)
        return [Status(d, vid, State.REFUSED, reason=reason)]  # names the refused rumor in e

    # -- inputs
    def receive(self, r: Event, now: int) -> list[Status]:
        """An ask rumor (already unwrapped, its seal checked) received at ``now``. Asks whose expiration has passed
        end first, before the rumor is handled; a version lowering ``want`` to or below the progress ends the ask
        ``done`` at once."""
        out: list[Status] = []
        self._tick(now, out)
        out += self._receive(r, now)
        self._flush()
        return out

    def _receive(self, r: Event, now: int) -> list[Status]:
        if r.pubkey not in self.owners or r.kind != ASK_KIND:
            return []  # not an owner: dropped without answer
        d = r.first("d")
        if d is None or not is_hex64(d):
            return []  # no valid d: no status could name it, dropped without answer
        exp = parse_expiration(r.first("expiration"))
        if exp is None:
            return []  # no valid expiration: nothing would bound keeping it, dropped without answer
        held = self._asks.get((r.pubkey, d))
        version = (r.created_at, r.id)
        if held is None and exp <= now:
            return []  # received expired: dropped (a replayed wrap does nothing)
        if held is not None and (held.state in FINAL or held.state is State.REFUSED):
            # final (done, expired, failed, or a refused first version): any rumor, even an older or equal
            # version, gets the final status again, with its reason
            return [self._status(held, held.state, reason=held.reason)]
        if held is not None and version <= held.version:
            return []  # an older version, or the same one again: ignored
        try:
            ask = Ask.from_rumor(r)
        except InvalidAsk:
            return self._refuse(r.pubkey, d, r.id, r.created_at, exp, held, Reason.INVALID_TAG)
        g = ask.g
        if g is None:
            if len(self.algorithms) != 1:
                return self._refuse(r.pubkey, d, r.id, r.created_at, exp, held, Reason.AMBIGUOUS_ALGORITHM)
            g = self.algorithms[0]
        if g not in self.algorithms:
            return self._refuse(r.pubkey, d, r.id, r.created_at, exp, held, Reason.UNSUPPORTED_ALGORITHM)
        identity = ask.identity or r.pubkey
        if held is not None and held.ask is not None and (ask.binding, g, identity) != (held.ask.binding, held.g, held.identity):
            return self._refuse(r.pubkey, d, r.id, r.created_at, exp, held, Reason.IMMUTABLE)
        if self.max_ahead is not None and self.max_ahead > 0 and ask.expiration - now > self.max_ahead:
            return self._refuse(r.pubkey, d, r.id, r.created_at, exp, held, Reason.OVER_LIMIT)
        if held is None and self.max_queue is not None and self.max_queue > 0 and len(self.queue()) >= self.max_queue:
            return self._refuse(r.pubkey, d, r.id, r.created_at, exp, held, Reason.QUEUE_FULL)
        out: list[Status] = []
        if held is None:
            self._arrivals += 1
            held = RigEntry(r.pubkey, d, self._arrivals, State.QUEUED, version)
            self._asks[(r.pubkey, d)] = held
        held.version, held.ask, held.g, held.z, held.identity = version, ask, g, ask.z or self.default_z, identity
        held.expiration = ask.expiration
        self._touch(held)
        if ask.expiration <= now:
            self._end(held, State.EXPIRED, out)  # a cancel: the version's expiration has passed
            return out
        if ask.want is not None and held.progress_weight >= ask.want.weight:
            self._end(held, State.DONE, out)  # want at or below the progress made: done at once, running or queued
            return out
        out.append(self._status(held, held.state))
        self._reschedule(out)
        return out

    def tick(self, now: int) -> list[Status]:
        """Time passes: asks at their expiration end."""
        out: list[Status] = []
        self._tick(now, out)
        self._flush()
        return out

    def mined(self, weight: int, now: int, notes: int = 1) -> list[Status]:
        """The running ask's new notes (each proof once) add ``weight``; reaching ``want`` makes it done. ``notes``
        notes weigh at least ``notes`` x 1z00's weight (SNP-01: z >= 1); less, or ``notes`` < 1, is no notes and adds
        nothing. Asks whose expiration has passed end first."""
        out: list[Status] = []
        self._tick(now, out)
        a = self.head
        if a is not None and a.ask is not None and notes >= 1 and weight >= notes * _MIN_NOTE_WEIGHT:
            a.progress_weight += weight
            a.progress_notes += notes
            self._touch(a)
            if a.ask.want is not None and a.progress_weight >= a.ask.want.weight:
                self._end(a, State.DONE, out)
        self._flush()
        return out

    def progress(self, rate: Optional[int] = None) -> list[Status]:
        """The running ask's periodic status (sent at an interval of the rig's choice): ``running`` with ``g``,
        ``z``, ``rate`` when given, and, like every status, ``progress`` once the ask has notes; none when nothing
        runs."""
        a = self.head
        if a is None:
            return []
        return [replace(self._status(a, State.RUNNING), rate=rate)]

    def stop(self, owner: str, d: str, now: int) -> list[Status]:
        """The operator stops an ask: ``failed``, ``stopped``."""
        return self._fail(owner, d, now, Reason.STOPPED)

    def fail(self, owner: str, d: str, now: int) -> list[Status]:
        """The rig can no longer mine an ask: ``failed``, ``unavailable``."""
        return self._fail(owner, d, now, Reason.UNAVAILABLE)

    def _fail(self, owner: str, d: str, now: int, reason: Reason) -> list[Status]:
        out: list[Status] = []
        self._tick(now, out)  # an ask whose expiration has passed ends first
        a = self._asks.get((owner, d))
        if a is not None and a.state in (State.QUEUED, State.RUNNING):
            self._end(a, State.FAILED, out, reason)
        self._flush()
        return out

    def prune(self, now: int) -> None:
        """Forget ended asks whose expiration has come (at or before ``now``): a rig keeps each ask's state until its
        expiration and may forget it from then on."""
        for k, a in list(self._asks.items()):
            if a.state not in (State.QUEUED, State.RUNNING) and a.expiration <= now:
                del self._asks[k]
                self.store.delete(*k)

    # -- reports
    def report_request(self, r: Event, now: int) -> bool:
        """Take a report request; a newer one from the same owner replaces the older. Dropped (False) when not
        from an owner, malformed, older than the one held, or received expired."""
        if r.pubkey not in self.owners:
            return False
        try:
            req = ReportRequest.from_rumor(r)
        except SharenoteError:
            return False
        cur = self._reports.get(r.pubkey)
        if req.expiration <= now or (cur is not None and r.created_at < cur[2]):
            return False
        self._reports[r.pubkey] = (r.id, req, r.created_at, None)
        return True

    def reports_due(self, now: int, rates: Sequence[tuple[str, int]], workers: Sequence[Worker]) -> list[tuple[str, Report]]:
        """The reports to send at ``now``: once for a request without ``every``, else every ``every`` seconds until
        its expiration. ``d`` is given only to the owner of the running ask."""
        out = []
        for owner, (rid, req, created, last) in list(self._reports.items()):
            if req.expiration <= now:
                del self._reports[owner]
                continue
            if last is not None and (req.every is None or now - last < req.every):
                continue
            d = self.head.d if self.head is not None and self.head.owner == owner else None
            queued = sum(1 for a in self._asks.values() if a.state is State.QUEUED)
            out.append((owner, Report(rid, tuple(rates), tuple(workers), self.mining, queued, d)))
            if req.every is None:
                del self._reports[owner]
            else:
                self._reports[owner] = (rid, req, created, now)
        return out


# ------------------------------------------------------------------------------------------------ transport, checking


def send_with(sender: giftwrap.Sealer, rumor_: Event, recipient: str, now: int) -> Event:
    """Gift-wrap a rumor from ``sender`` to ``recipient``, carrying the rumor's ``expiration`` tag on the wrap
    (NIP-40)."""
    exp = rumor_.first("expiration")
    return giftwrap.wrap_with(sender, rumor_, recipient, now, [["expiration", exp]] if exp else [])


def send(sender_sk: "int | bytes", rumor_: Event, recipient: str, now: int) -> Event:
    """:func:`send_with` for a sender's secret key."""
    return send_with(giftwrap.SecretKey(sender_sk), rumor_, recipient, now)


def open_wrap_with(recipient: giftwrap.Sealer, wrap: Event) -> Event:
    """Unwrap a message addressed to ``recipient`` and return its rumor; raises
    :class:`~sharenotelib.giftwrap.GiftWrapError` when the seal's pubkey differs from the rumor's."""
    return giftwrap.unwrap_with(recipient, wrap).rumor


def open_wrap(recipient_sk: "int | bytes", wrap: Event) -> Event:
    """:func:`open_wrap_with` for a recipient's secret key."""
    return giftwrap.unwrap(recipient_sk, wrap).rumor


def progress_filter(identity: str, binding: str) -> dict:
    return {"kinds": [snp01.KIND], "authors": [identity], "#b": [binding]}


def count_progress(
    notes: Iterable[bytes], identity: str, binding: str, g: str, z: ZBit, registry: Registry = snp02.REGISTRY
) -> Tally:
    """The owner's own count: notes credited to ``identity``, bound to ``binding``, in ``g``, at least ``z``,
    each proof once."""
    t = Tally(g)
    for raw in notes:
        out = snp01.verify(raw, registry)
        rec = out.record
        if not out.ok or rec is None:
            continue
        if rec.algorithm == g and rec.identity.hex() == identity and rec.binding.hex() == binding and rec.target <= z.target:
            t.add(out.note)
    return t
