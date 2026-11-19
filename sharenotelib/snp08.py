"""SNP-08 Ask: the ``kind:1728`` ask, ``1729`` status and ``1730`` report rumors, the rig's state machine, guests'
reports and the ``kind:1732`` found event.

* :class:`Ask`, :class:`Status`, :class:`ReportRequest`, :class:`Report` — build rumors and parse them
  (``from_rumor``). Rumors travel as NIP-59 gift wraps: :func:`send` / :func:`open_wrap`, or with a
  :class:`~sharenotelib.giftwrap.Sealer` that keeps its secret, :func:`send_with` / :func:`open_wrap_with`.
* Reports are read in a :class:`Scope`: an owner's (the whole rig, work, queue, its own running ask's ``d``) or a
  guest's — a key with a live connection on a stratum listed under the rig's key (SNP-04), which may request reports
  but never ask: only its own workers, balances in sharenote.types.v1 units and blocks. :func:`authorize`,
  :class:`Subscriptions` and :class:`RigView` are the rig's side; :meth:`Report.from_rumor` applies the extension
  rule (unknown tags and values skipped, kept in ``Report.skipped``).
* :class:`Rig` — versions, lifecycle, queue (rank, priority, arrival), expiration and the statuses a rig sends.
* A block no note carries is a signed ``kind:1732`` found event (:class:`Found`, :func:`verify_found`): its header
  must hash to its block and clear its own bits, directly or through its AuxPoW (:class:`AuxPoW`).
* :func:`count_progress` — the owner's own count of an ask's notes (§Checking).
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any, Callable, Container, Iterable, Mapping, Optional, Protocol, Sequence

from . import giftwrap, secp256k1, snp01, snp02
from .types import Amount, BlockHashFuncError, MergeScheme, Role, Unit, valid_chain_id
from .types import default as default_registry
from .errors import SharenoteError
from .nostr import (CREATED_AT_RANGE, MAX_CREATED_AT, Event, created_at_in_range, is_hex64, is_lower_hex, make_event,
                    sign_event, verify_event)
from .snp01 import Registry, Tally, ZBit
from ._dec import MAX_AMOUNT_DIGITS, MAX_DIGITS, dec, number
from .snp03 import is_relay_url

__all__ = [
    "ASK_KIND",
    "STATUS_KIND",
    "REPORT_KIND",
    "FOUND_KIND",
    "MIN_EVERY",
    "MAX_GUEST_EVERY",
    "GUEST_IDLE",
    "MAX_GUEST_WORKERS",
    "MAX_EXPIRATION",
    "MAX_NUMBER",
    "MAX_CREATED_AT",
    "CREATED_AT_RANGE",
    "MAX_BINDING",
    "MAX_AUXPOW",
    "parse_expiration",
    "parse_number",
    "State",
    "FINAL",
    "Reason",
    "InvalidAsk",
    "Ask",
    "Status",
    "InvalidReportRequest",
    "RequestExpired",
    "ReportRequest",
    "Scope",
    "RigState",
    "Work",
    "Flag",
    "BlockState",
    "Unit",
    "unit_name",
    "parse_unit_name",
    "Shares",
    "Reject",
    "Worker",
    "Balance",
    "FoundBlock",
    "REASON_NOT_DELIVERED",
    "FOUND_REASONS",
    "InvalidReport",
    "ReportItemSize",
    "Report",
    "rumor_size",
    "tag_size",
    "authorize",
    "interval",
    "Subscription",
    "Subscriptions",
    "RigWorker",
    "RigFound",
    "RigView",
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
    "AuxPoWError",
    "AuxPoW",
    "FoundError",
    "Found",
    "verify_found",
    "found_filter",
]

ASK_KIND, STATUS_KIND, REPORT_KIND = 1728, 1729, 1730
MIN_EVERY = 60
"""The shortest report interval a request may ask for, in seconds."""
MAX_GUEST_EVERY = 300
"""The longest interval of its own a rig may answer a guest's live request at, in seconds."""
GUEST_IDLE = 600
"""How long, in seconds, a guest may have no connection before the rig ends its live request."""
MAX_GUEST_WORKERS = 256
"""The most workers a guest's report lists."""
MAX_EXPIRATION = 2**53 - 1
"""The largest valid expiration, of an ask or a report request: exact in every common integer type (SNP-08
§Expiration)."""
MAX_NUMBER = 2**53 - 1
"""The largest number SNP-08 allows (an expiration, priority, every, queue, workers, last share, part, progress
notes): exact in every common integer type. Rates are at most 20 digits (SNP-01 §Decimals)."""
MAX_BINDING = 65535
"""The largest ``b`` of an ask, in bytes (the record's binding length is two bytes)."""


def parse_number(s: Optional[str]) -> Optional[int]:
    """An SNP-08 number: a decimal without sign or leading zeros, at most :data:`MAX_NUMBER`; else None."""
    return number(s)  # 2^53 - 1 has 16 digits; longer is never converted (SNP-01 §Decimals)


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
    CREATED_AT_RANGE = "created-at-range"  # refused: the ask's created_at is above 2^53 - 1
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


class AskCreatedAtRange(InvalidAsk):
    """An ask rumor whose ``created_at`` is above 2^53 − 1, refused before any tag is read (``created-at-range``,
    naming no rumor: no id is computed over such a created_at)."""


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
            raise AskCreatedAtRange(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
        d = _single(r, "d", True)
        exp = _single(r, "expiration", True)
        b = _single(r, "b", True)
        if parse_expiration(exp) is None:
            raise InvalidAsk("expiration is decimal Unix seconds, at most 2^53 - 1")
        prio = _single(r, "priority", False)
        priority = parse_number(prio) if prio is not None else 0
        if priority is None:
            raise InvalidAsk("priority is a number: a decimal without sign or leading zeros, at most 2^53 - 1")
        relays = tuple(v[0] for v in r.all("relay") if v)
        if len(relays) != r.count("relay"):
            raise InvalidAsk("relay needs a value")
        return cls(
            d,  # type: ignore[arg-type]
            parse_expiration(exp),  # type: ignore[arg-type]
            b,  # type: ignore[arg-type]
            relays,
            _zbit(_single(r, "want", False)),
            _zbit(_single(r, "z", False)),
            _single(r, "g", False),
            _single(r, "identity", False),
            priority,
        )


_STATUS_VALUED = frozenset(("d", "e", "state", "g", "z", "queue", "rate", "reason"))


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
        t = [["d", self.d]]
        if self.e:  # no e exactly on a created-at-range refusal, which names no rumor
            t.append(["e", self.e])
        t.append(["state", self.state.value])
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
        """The status as a ``kind:1729`` rumor from ``rig``, checked as every owner reads it (P3F12-2, P3R12-UX-01;
        go-sharenote ``Status.Rumor``): a status :meth:`from_rumor` refuses — a rate of more than 20 digits (SNP-01
        §Decimals) among the rest — raises its :class:`~sharenotelib.errors.SharenoteError`, never a rumor no reader
        reads."""
        try:
            tags = self.tags()
        except ValueError:  # an int past CPython's str() limit: far past every SNP-01 bound
            raise SharenoteError("malformed status: a number past SNP-01 §Decimals") from None
        r = giftwrap.rumor(rig, STATUS_KIND, tags, "", created_at)
        Status.from_rumor(r)
        return r

    @classmethod
    def from_rumor(cls, r: Event) -> "Status":
        """Parse a status rumor, enforcing its shape (SNP-08 §Status): ``d`` and ``state`` required, exactly one ``e``
        (64 hex) on every status but a ``created-at-range`` refusal, which has none (it names no rumor);
        ``g`` and ``z`` present exactly while queued or running; ``queue`` (≥ 1) exactly while queued; ``progress``
        in any state, with at least one note and a Z-bit; ``rate`` only while running; ``reason`` exactly for
        refused and failed, a code of that state. A ``d``, ``e``, ``state``, ``g``, ``z``, ``queue``, ``rate`` or
        ``reason`` tag without its value, or a ``progress`` tag without both, makes the status malformed (never read
        as the tag left out, P3R3-PAR-04). Raises :class:`SharenoteError`."""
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
        for t in r.tags:
            if not t:
                continue
            if t[0] in _STATUS_VALUED and len(t) < 2:
                raise bad(f"{t[0]} without a value")
            if t[0] == "progress" and len(t) < 3:
                raise bad("progress without notes and Z-bit")
        d, e, st = one("d"), one("e"), one("state")
        if d is None:
            raise bad("d")
        if r.count("e") > 1 or e is not None and not is_hex64(e):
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
        queue = parse_number(q) if q is not None else None
        if q is not None and (queue or 0) < 1:
            raise bad("queue")
        progress = None
        prog = r.all("progress")
        if prog:
            if len(prog[0]) < 2:
                raise bad("progress")
            notes = parse_number(prog[0][0])
            if notes is None or notes < 1:
                raise bad("progress: at least one note, a number")
            try:
                progress = (notes, ZBit.parse(prog[0][1]))
            except ValueError:
                raise bad("progress Z-bit") from None
        if r.count("rate") and state is not State.RUNNING:
            raise bad("rate is sent only while running")
        rate = one("rate")
        rate_v = dec(rate) if rate is not None else None  # at most 20 digits, by length first (SNP-01 §Decimals)
        if rate is not None and rate_v is None:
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
        # SNP-08 §The status: e names the version applied, except for a created-at-range refusal, which names none.
        if (e is not None) == (reason is Reason.CREATED_AT_RANGE):
            raise bad("e")
        if e is None:
            e = ""
        return cls(d, e, state, g, z, queue, progress, rate_v, reason)

    def to_dict(self) -> dict:
        """A plain dict of the fields that are set (``z`` and ``progress`` as text)."""
        out: dict = {"d": self.d, "state": self.state.value}
        if self.e:
            out["e"] = self.e
        for k in ("g", "z", "queue", "rate"):
            v = getattr(self, k)
            if v is not None:
                out[k] = str(v) if k == "z" else v
        if self.progress is not None:
            out["progress"] = [self.progress[0], str(self.progress[1])]
        if self.reason is not None:
            out["reason"] = self.reason.value
        return out


class InvalidReportRequest(SharenoteError):
    """A malformed report request (dropped without answer)."""


class RequestExpired(SharenoteError):
    """A well-formed report request received at or after its expiration: dropped without answer. ``request`` is the
    request read."""

    def __init__(self, request: "ReportRequest") -> None:
        super().__init__("snp08: report request received expired: dropped without answer")
        self.request = request


@dataclass(frozen=True)
class ReportRequest:
    """An owner's or a guest's report request (``kind:1730`` to the rig, without ``e``): once, or every ``every``
    seconds until ``expiration``. ``pubkey``, ``id`` and ``created_at`` are the rumor's (set by :meth:`from_rumor`)."""

    expiration: int
    every: Optional[int] = None
    pubkey: str = ""
    id: str = ""
    created_at: int = 0

    def __post_init__(self) -> None:
        if not _valid_expiration(self.expiration):
            raise InvalidReportRequest("expiration is Unix seconds, at most 2^53 - 1")
        if self.every is not None and (not _number(self.every) or self.every < MIN_EVERY):
            raise InvalidReportRequest("every is a number of at least 60 seconds")

    def tags(self) -> list[list[str]]:
        t = [["expiration", str(self.expiration)]]
        if self.every is not None:
            t.append(["every", str(self.every)])
        return t

    def rumor(self, sender: str, created_at: int) -> Event:
        return giftwrap.rumor(sender, REPORT_KIND, self.tags(), "", created_at)

    @classmethod
    def from_rumor(cls, r: Event, now: Optional[int] = None) -> "ReportRequest":
        """Read a request: created_at at most 2^53 - 1, no ``e`` tag (that marks a report), one valid expiration, at
        most one ``every`` (a number of at least 60). Raises :class:`InvalidReportRequest`; with ``now``, a request
        whose expiration is at or before it raises :class:`RequestExpired` (a request received expired is still
        well-formed). Who may send one is the rig's decision (:func:`authorize`)."""
        if r.kind != REPORT_KIND:
            raise InvalidReportRequest("not kind 1730")
        if not created_at_in_range(r):
            raise InvalidReportRequest(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
        if r.count("e"):
            raise InvalidReportRequest("an e tag marks a report, not a request")
        exp = parse_expiration(r.first("expiration"))
        if exp is None or r.count("expiration") != 1:
            raise InvalidReportRequest("expiration")
        every: Optional[int] = None
        n = r.count("every")
        if n > 1:
            raise InvalidReportRequest("every repeated")
        if n == 1:
            every = parse_number(r.first("every"))
            if every is None or every < MIN_EVERY:
                raise InvalidReportRequest("every is not a number of at least 60")
        q = cls(exp, every, r.pubkey, r.id, r.created_at)
        if now is not None and exp <= now:
            raise RequestExpired(q)
        return q

    def replaces(self, p: "ReportRequest") -> bool:
        """Whether this request replaces the same key's earlier request ``p``: newer (created_at, ties to the larger
        id) and from the same key."""
        if self.pubkey != p.pubkey:
            return False
        if self.created_at != p.created_at:
            return self.created_at > p.created_at
        return self.id > p.id


class Scope(str, Enum):
    """Whom a report is for: an owner sees the whole rig, a guest only its own workers (SNP-08 §The report)."""

    OWNER = "owner"
    GUEST = "guest"


class RigState(str, Enum):
    """A report's ``state``: whether the rig's work has a parent chain."""

    MINING = "mining"
    STANDBY = "standby"


class Work(str, Enum):
    """A report's ``work``: what the rig mines (owners only)."""

    ASK = "ask"
    USUAL = "usual"


class Flag(str, Enum):
    """Why some of a balance is not paid yet (SNP-08 §Amounts)."""

    #: Every payout SNP-05 §Zaps, Paying holds at the guest's destination (P3F13-2): no lightning Pay announcement
    #: that is valid, or its first lightning destination fails a check of Paying — the server (or one taking no zap of
    #: a period: the held list of :func:`snp05.plan_settles` / :func:`snp05.plan_ln_periods`, N2SF-4, N2SF-21),
    #: the callback or the invoice it answers (amount, range, description hash, network, a payment hash answered
    #: again). Its pay waits until its destination answers a usable invoice — its announcement, its address or its
    #: server fixed: an action of the guest's, unlike an SNP-07 held payment. Only a request the payer itself refuses —
    #: not valid by SNP-05 §Zaps, or ``payout-unreadable`` — carries no flag (P3R14-COR-03).
    NO_PAY_ADDRESS = "no-pay-address"
    #: The current period's cap is spent; notes until its end are not paid (SNP-04 §Per note).
    CAP_REACHED = "cap-reached"
    #: Some unpaid amount is in periods each owing less than the guest's server's minSendable that no zap carries now
    #: (SNP-05 §Settling, N2SF-10, N2SF-21: the carried list of :func:`snp05.plan_settles` /
    #: :func:`snp05.plan_ln_periods`); it waits for a later zap of at least minSendable. It is not a failed payment. A
    #: lower minSendable on the guest's Lightning server pays it sooner, and a server whose maxSendable is below twice
    #: its minSendable may never take one (N2SF-26).
    BELOW_MIN = "below-min"
    #: Some unpaid amount is from a period not yet ended, or whose final part is not yet published: it is paid after
    #: that part (SNP-05 §Settling) — routine settlement lag, never money owed late (P3R2-UX-02).
    PERIOD_OPEN = "period-open"


class BlockState(str, Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    STALE = "stale"
    REJECTED = "rejected"
    MATURED = "matured"
    ORPHANED = "orphaned"


_BLOCK_STATES = frozenset(s.value for s in BlockState)
_FLAGS = frozenset(f.value for f in Flag)
_UNIT_NAMES = {Unit.LIGHTNING_MSAT: "lightning-msat", Unit.CHAIN_SAT: "chain-sat", Unit.CHAIN_MSAT: "chain-msat"}
_UNITS = {v: k for k, v in _UNIT_NAMES.items()}


def unit_name(u: int) -> str:
    """The ``balance`` tag's spelling of a sharenote.types.v1 Amount unit; ``""`` for a unit SNP-08 does not name."""
    return _UNIT_NAMES.get(u, "")  # type: ignore[call-overload]


def parse_unit_name(s: str) -> Optional[Unit]:
    """:func:`unit_name`'s inverse; None for a name SNP-08 does not define."""
    return _UNITS.get(s)


@dataclass(frozen=True)
class Shares:
    """A worker's shares since it connected."""

    accepted: int
    rejected: int
    stale: int


@dataclass(frozen=True)
class Reject:
    """A worker's shares or connections the rig refused for ``reason`` since it connected."""

    reason: str
    count: int


@dataclass(frozen=True)
class Worker:
    """One miner of a report: its rate (hashes per second) and last share, and the optional per-worker tags
    (``since`` 0: not stated)."""

    name: str
    algorithm: str
    rate: int
    last_share: int
    since: int = 0
    shares: Optional[Shares] = None
    rejects: tuple[Reject, ...] = ()
    diff: Optional[ZBit] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "rejects", tuple(self.rejects))

    def tags(self) -> list[list[str]]:
        t = [["worker", self.name, self.algorithm, str(self.rate), str(self.last_share)]]
        if self.since > 0:
            t.append(["since", self.name, str(self.since)])
        if self.shares is not None:
            s = self.shares
            t.append(["shares", self.name, str(s.accepted), str(s.rejected), str(s.stale)])
        t += [["reject", self.name, r.reason, str(r.count)] for r in self.rejects]
        if self.diff is not None:
            t.append(["diff", self.name, str(self.diff)])
        return t


@dataclass(frozen=True)
class Balance:
    """A guest's pay under one offer (``offer``, the SNP-04 offer's event id) in one (unit, chain): earned, paid and
    unpaid over every period of that offer since the guest's identity first worked under it at any rig of the offer —
    issuer-wide, as the offer's SNP-05 receipts and payouts know no rig (SNP-08 §Amounts, P3R2-UX-01) —, and why some
    is not paid yet. ``chain`` is ``""`` for lightning-msat. Amounts of different (unit,
    chain) are never added (:meth:`amounts`)."""

    offer: str
    unit: Unit
    chain: str
    earned: int
    paid: int
    unpaid: int
    flags: tuple[Flag, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "flags", tuple(self.flags))

    @property
    def tag_key(self) -> tuple[int, str]:
        """The balance's (unit, chain)."""
        return (int(self.unit), self.chain)

    @property
    def key(self) -> tuple[str, int, str]:
        """What a report holds one balance for: (offer, unit, chain)."""
        return (self.offer, int(self.unit), self.chain)

    def amounts(self) -> tuple[Amount, Amount, Amount]:
        """Earned, paid and unpaid as sharenote.types.v1 amounts of the balance's unit and chain (go-sharenote
        ``Balance.Amounts``). Raises :class:`sharenotelib.types.AmountError` for a balance no Amount can hold."""
        return (Amount(self.unit, self.chain, self.earned), Amount(self.unit, self.chain, self.paid),
                Amount(self.unit, self.chain, self.unpaid))

    def tag(self) -> list[str]:
        return ["balance", self.offer, unit_name(self.unit), self.chain, str(self.earned), str(self.paid), str(self.unpaid),
                *(Flag(f).value for f in self.flags)]


@dataclass(frozen=True)
class FoundBlock:
    """A report's ``found`` tag: a block found by the workers the report covers (``hash`` 64 lowercase hex, display
    order). ``reason`` is the block's SNP-07 BlockState.reason the rig copied (SNP-08 §Found reasons, P3R2-UX-03):
    ``""`` none, else a code of a-z 0-9 - (one this reader may not know: shown as an unknown reason).
    :data:`REASON_NOT_DELIVERED` with ``stale`` is shown as "not sent by the NSP", never as a lost race."""

    chain: str
    hash: str
    state: BlockState
    reason: str = ""

    def tag(self) -> list[str]:
        t = ["found", self.chain, self.hash, BlockState(self.state).value]
        if self.reason:
            t.append(self.reason)
        return t


#: SNP-07's reason for a block the NSP never sent: with ``stale``, "not sent by the NSP".
REASON_NOT_DELIVERED = "not-delivered"
#: SNP-07's reason list, as a found tag carries it (closed and append-only there).
FOUND_REASONS = ("aux-root-mismatch", "not-delivered", "untracked", "node-rejected", "block-malformed",
                 "coinbase-mismatch")


class InvalidReport(SharenoteError):
    """A report not valid for its reader (SNP-08 §The report), or one that cannot be written as SNP-08 defines it."""


class ReportItemSize(InvalidReport):
    """``report-item-size``: one worker (with its tags) or one found block does not fit in a part of ``max_bytes`` on
    its own, wherever it stands — no part is ever sent above the limit."""


def _is_int(n: object) -> bool:
    return isinstance(n, int) and not isinstance(n, bool)


def _is_reason(s: str) -> bool:
    """A refusal code of the rig: lowercase a-z0-9-, not empty."""
    return bool(s) and all("a" <= c <= "z" or "0" <= c <= "9" or c == "-" for c in s)


def _num(n: object) -> str:
    """An int (not a bool) as a tag's decimal; anything else is a value no tag holds (TypeError, see :func:`_written`)."""
    if not _is_int(n):
        raise TypeError("not an int")
    return str(n)


def _text(v: object) -> Any:
    """An enum member as its value, anything else as given (the reader judges it)."""
    return v.value if isinstance(v, Enum) else v


def _written(tags: Callable[[], list[list[str]]]) -> list[list[str]]:
    """The tags a builder writes, each element text (P3R13-UX-L03): a value no tag holds — an int past CPython's str()
    limit, far past every SNP-01 bound, a state or flag no enum names, a field of the wrong type — raises
    :class:`InvalidReport`; what is written is then judged by the reader (:func:`_reads_back`)."""
    try:
        out = tags()
    except (ValueError, TypeError):
        raise InvalidReport("malformed report: a value no tag holds") from None
    if not all(isinstance(x, str) for t in out for x in t):
        raise InvalidReport("malformed report: a value no tag holds")
    return out


def _found_tags(f: "FoundBlock") -> Callable[[], list[list[str]]]:
    """A found block's one tag, for :func:`_written`."""
    return lambda: [f.tag()]


def _reads_back(r: Event, scope: Scope) -> None:
    """Nothing when ``r`` reads by :meth:`Report.from_rumor` for ``scope`` with no tag skipped (go-sharenote
    ``readsBack``), else :class:`InvalidReport`."""
    got = Report.from_rumor(r, scope)
    if got.skipped:
        raise InvalidReport(f"malformed report: a value no reader knows: {list(got.skipped[0])}")


def _check_balance(b: Balance) -> None:
    def bad(why: str) -> InvalidReport:
        return InvalidReport(f"malformed report: balance: {why}")

    if not is_hex64(b.offer):
        raise bad("the offer is an event id, 64 lowercase hex")
    if b.unit == Unit.LIGHTNING_MSAT:
        if b.chain != "":
            raise bad("lightning-msat names no chain")
    elif b.unit in (Unit.CHAIN_SAT, Unit.CHAIN_MSAT):
        if not valid_chain_id(b.chain):
            raise bad("a chain unit names a ChainId")
    else:
        raise bad("unit")
    if b.paid + b.unpaid != b.earned:
        raise bad("unpaid is earned less paid")
    seen: set[str] = set()
    for f in b.flags:
        if not isinstance(f, str) or f not in _FLAGS or f in seen:
            raise bad("flag")
        seen.add(f)


def _parse_balance(t: Sequence[str]) -> Optional[Balance]:
    """``["balance", offer, unit, chain, earned, paid, unpaid, flag…]``: None for a unit or flag this reader does not
    know (the tag is skipped); raises :class:`InvalidReport` for a malformed tag of a known unit, or a malformed offer
    id whatever the unit."""
    if len(t) < 7:
        raise InvalidReport("malformed report: balance: offer, unit, chain, earned, paid, unpaid")
    if not is_hex64(t[1]):
        raise InvalidReport("malformed report: balance: the offer is an event id, 64 lowercase hex")
    unit = parse_unit_name(t[2])
    if unit is None:
        return None
    flags = []
    for f in t[7:]:
        if f not in _FLAGS:
            return None
        flags.append(Flag(f))
    amounts = []
    for s in t[4:7]:
        # SNP-08: an amount is at most the 40 digits of a sharenote.types.v1 Amount (SNP-01 §Decimals, P3F11-1)
        v = dec(s, MAX_AMOUNT_DIGITS)
        if v is None:
            raise InvalidReport("malformed report: balance: amounts are numbers of at most 40 digits")
        amounts.append(v)
    b = Balance(t[1], unit, t[3], amounts[0], amounts[1], amounts[2], tuple(flags))
    _check_balance(b)
    return b


def _at(t: Sequence[str], i: int) -> str:
    return t[i] if i < len(t) else ""


@dataclass(frozen=True)
class Report:
    """A rig's answer to a request (``kind:1730`` with ``e``), as one reader reads it.

    An owner's report (``scope`` OWNER) carries ``work``, ``queue`` and, when the running ask is the requester's own,
    ``d``; a guest's carries none of them, may carry ``balances``, and lists at most :data:`MAX_GUEST_WORKERS`
    workers. ``state`` and ``work`` are None when absent or a value this reader does not know (that tag is then in
    ``skipped``). ``count`` is the ``workers`` tag (across all parts); ``part`` is ``(i, n)`` on one of several
    reports split for size."""

    scope: Scope
    e: str
    state: Optional[RigState]
    since: int = 0
    work: Optional[Work] = None
    d: Optional[str] = None
    queue: int = 0
    rates: tuple[tuple[str, int], ...] = ()
    count: int = 0
    workers: tuple[Worker, ...] = ()
    balances: tuple[Balance, ...] = ()
    found: tuple[FoundBlock, ...] = ()
    skipped: tuple[tuple[str, ...], ...] = ()
    """Tags this reader does not know, or whose defined element holds a value it does not know (SNP-08 §Extension),
    for display as unknown. :meth:`rumors` never writes them."""
    part: Optional[tuple[int, int]] = None

    def __post_init__(self) -> None:
        for f in ("rates", "workers", "balances", "found"):
            object.__setattr__(self, f, tuple(getattr(self, f)))
        object.__setattr__(self, "skipped", tuple(tuple(t) for t in self.skipped))

    # -- writing
    def _global_tags(self) -> list[list[str]]:
        tags = [["e", self.e], ["state", _text(self.state), _num(self.since)]]
        if self.scope is Scope.OWNER:
            tags.append(["work", _text(self.work)])
            if self.d is not None:
                tags.append(["d", self.d])
            tags.append(["queue", _num(self.queue)])
        tags += [["rate", a, _num(r)] for a, r in self.rates]
        tags.append(["workers", _num(self.count)])
        if self.scope is Scope.GUEST:
            tags += [b.tag() for b in self.balances]
        return tags

    def rumors(self, rig: str, created_at: int, max_bytes: int = 0) -> list[Event]:
        """The report as ``kind:1730`` rumors from ``rig``, tags in the order e, state, work, d, queue, rate…,
        workers, balance…, then each worker's tags (worker, since, shares, reject…, diff), then found…; ``count`` is
        set to the number of workers. When one rumor's JSON would exceed ``max_bytes`` (0: no limit), the workers and
        found blocks are spread over several reports with the same ``e``, each carrying ``["part", i, n]`` and the
        other tags repeated, every tag of a worker in the part of its worker tag; one that fits in no part alone raises
        :class:`ReportItemSize`, and no part exceeds ``max_bytes``. The report is checked first (:meth:`check`'s
        pre-checks; :class:`InvalidReport`), and every rumor written reads back by :meth:`from_rumor` (P3R13-UX-L03),
        its ``created_at`` too: a report that fits is built and read back once (P3R14-LAT-02); a split one is read back
        whole, then each part. Packing is linear (P3R14-LAT-01; go-sharenote ``Report.Rumors``): a rumor's JSON size
        is the size of its envelope plus each tag's JSON and its comma (:func:`tag_size`), so each item is sized once
        and parts are filled by a running sum, never by trial builds."""
        rp = replace(self, count=len(self.workers))
        rp._precheck()
        items = [_written(w.tags) for w in rp.workers] + [_written(_found_tags(f)) for f in rp.found]
        glob = _written(rp._global_tags)

        def build(group: Sequence[list[list[str]]], part: int, parts: int) -> Event:
            tags = list(glob) + [t for it in group for t in it]
            if parts > 1:
                tags.append(["part", str(part), str(parts)])
            return giftwrap.rumor(rig, REPORT_KIND, tags, "", created_at)

        whole = build(items, 1, 1)
        _reads_back(whole, rp.scope)  # split or not, a value no reader reads is InvalidReport before any size question
        if max_bytes <= 0 or rumor_size(whole) <= max_bytes:
            return [whole]
        # The envelope: the global tags and the widest part tag (part numbers are written once the count is known, and
        # the 99999 sized here is never shorter); every item adds its tags' JSON and one comma each.
        base = rumor_size(build([], 99999, 99999))
        too_big = ReportItemSize(f"snp08: report-item-size: one worker or block does not fit in {max_bytes} bytes")
        groups: list[list[list[list[str]]]] = []
        start, total = 0, base
        for i, it in enumerate(items):
            size = sum(tag_size(t) + 1 for t in it)
            if base + size > max_bytes:  # it fits in no part, wherever it stands
                raise too_big
            if total + size > max_bytes:
                groups.append(items[start:i])
                start, total = i, base
            total += size
        groups.append(items[start:])
        out = [build(g, i + 1, len(groups)) for i, g in enumerate(groups)]
        if any(rumor_size(r) > max_bytes for r in out):
            raise too_big
        for r in out:
            _reads_back(r, rp.scope)  # each part as a reader reads it, created_at included
        return out

    def check(self) -> None:
        """Whether the report can be written as SNP-08 defines it for its scope (P3R13-UX-L03, COR-02; go-sharenote
        ``Report.Check``: one list of bounds, the reader's): its pre-checks (:meth:`_precheck`), then the whole report,
        written as one rumor, must read back by :meth:`from_rumor` for its scope with nothing skipped (every value one
        a reader knows: a builder writes only what every reader reads, so no report a rig writes is one a reader
        refuses or drops a tag of). Raises :class:`InvalidReport`."""
        self._precheck()
        items: list[list[str]] = []
        for w in self.workers:
            items += _written(w.tags)
        for f in self.found:
            items += _written(_found_tags(f))
        _reads_back(make_event("", REPORT_KIND, _written(self._global_tags) + items, "", 0), self.scope)

    def _precheck(self) -> None:
        """What a written rumor cannot show, and what no single part of a split report shows (P3R14-LAT-02: so
        :meth:`rumors` reads back only the rumors it writes; go-sharenote ``Report.precheck``): a workers count below
        the workers listed; for a guest no work, ``d`` or queue; for an owner no balance; no negative worker since;
        no found reason that is not a code; no worker name and no found block (chain, hash) twice across the whole
        report. Raises :class:`InvalidReport`."""
        def bad(why: str) -> InvalidReport:
            return InvalidReport(f"malformed report: {why}")

        if not isinstance(self.scope, Scope):
            raise bad("scope")
        if not _is_int(self.count) or self.count < len(self.workers):
            raise bad("workers count")
        if self.scope is Scope.GUEST and (self.work is not None or self.d is not None or self.queue != 0):
            raise bad("a guest's report: no work, d or queue")
        if self.scope is Scope.OWNER and self.balances:
            raise bad("an owner's report: no balance")
        names: set[str] = set()
        for w in self.workers:
            if not _is_int(w.since) or w.since < 0:  # a since of 0 is not written: a negative one would vanish
                raise bad(f"worker {w.name!r}: since")
            if isinstance(w.name, str):  # another type is no tag value (_written)
                if w.name in names:
                    raise bad("two workers of one name")
                names.add(w.name)
        blocks: set[tuple[str, str]] = set()
        for f in self.found:
            if f.reason and not (isinstance(f.reason, str) and _is_reason(f.reason)):  # a reader drops it silently
                raise bad("found: reason")
            if isinstance(f.chain, str) and isinstance(f.hash, str):
                if (f.chain, f.hash) in blocks:
                    raise bad("a block found twice")
                blocks.add((f.chain, f.hash))

    # -- reading
    @classmethod
    def from_rumor(cls, r: Event, scope: Scope) -> "Report":
        """Read a report rumor as a reader of ``scope`` reads it (an owner of the rig, or a guest on its stratum):
        one ``e``; one ``state`` (mining or standby, and a number since); for an owner one ``work``, one ``queue``
        and at most one ``d`` (64 lowercase hex, only with work ask), and no ``balance``; for a guest no work, d or
        queue and at most 256 workers; ``rate`` tags (algorithm, decimal), one per algorithm; one ``workers`` count;
        ``worker`` tags (a name unique in the report, algorithm, decimal rate, number last share); per-worker
        ``since``, ``shares``, ``reject`` and ``diff`` tags, each naming a worker of this report (part), one each per
        worker — reject one per worker and reason; ``balance`` tags (a known unit, a ChainId for a chain unit and
        none for lightning-msat, unpaid = earned − paid, distinct known flags), one per unit and chain; ``found``
        tags (a ChainId, 64 lowercase hex, distinct); and an optional ``part`` i of n.

        SNP-08 §Extension: an unknown tag is skipped; so is a tag whose state, work, unit, flag, block state or reason
        is a value this reader does not know (a reason outside a-z0-9-), keeping the rest — both land in ``skipped``.
        A tag whose numbers, hashes or chain ids are malformed makes the report not valid. Raises
        :class:`InvalidReport`."""
        def bad(why: str) -> InvalidReport:
            return InvalidReport(f"malformed report: {why}")

        if r.kind != REPORT_KIND:
            raise bad("not kind 1730")
        if not created_at_in_range(r):
            raise bad(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
        if not isinstance(scope, Scope):  # Python-specific: the str "owner" equals Scope.OWNER but is not it
            raise bad("scope")
        skipped: list[tuple[str, ...]] = []
        count: dict[str, int] = {}
        algs: set[str] = set()
        e: Optional[str] = None
        state: Optional[RigState] = None
        since = 0
        work: Optional[Work] = None
        d: Optional[str] = None
        queue = 0
        n_workers = 0
        rates: list[tuple[str, int]] = []
        workers: list[dict] = []
        worker_at: dict[str, int] = {}
        per_worker: list[tuple[str, ...]] = []
        balances: list[Balance] = []
        balance_keys: set[tuple[str, int, str]] = set()
        found: list[FoundBlock] = []
        blocks: set[tuple[str, str]] = set()
        part: Optional[tuple[int, int]] = None
        for t in r.tags:
            if not t:
                continue
            name = t[0]
            count[name] = count.get(name, 0) + 1
            if name == "e":
                if len(t) < 2 or not is_hex64(t[1]):
                    raise bad("e")
                e = t[1]
            elif name == "state":
                if len(t) < 2:
                    raise bad("state")
                if t[1] in (RigState.MINING.value, RigState.STANDBY.value):
                    s = parse_number(_at(t, 2))
                    if s is None:
                        raise bad("state since")
                    state, since = RigState(t[1]), s
                else:
                    skipped.append(t)
            elif name == "work":
                if len(t) < 2:
                    raise bad("work")
                if t[1] in (Work.ASK.value, Work.USUAL.value):
                    work = Work(t[1])
                else:
                    skipped.append(t)
            elif name == "d":
                if len(t) < 2 or not is_hex64(t[1]):
                    raise bad("d")
                d = t[1]
            elif name == "queue":
                q = parse_number(_at(t, 1))
                if q is None:
                    raise bad("queue")
                queue = q
            elif name == "rate":
                rv = dec(t[2]) if len(t) >= 3 else None  # at most 20 digits, by length first (SNP-01 §Decimals)
                if rv is None or not t[1] or not snp01.valid_algorithm_id(t[1]) or t[1] in algs:
                    raise bad("rate")
                algs.add(t[1])
                rates.append((t[1], rv))
            elif name == "workers":
                n = parse_number(_at(t, 1))
                if n is None:
                    raise bad("workers")
                n_workers = n
            elif name == "worker":
                wr = dec(t[3]) if len(t) >= 5 else None  # at most 20 digits, by length first (SNP-01 §Decimals)
                if wr is None or not t[1] or not snp01.valid_algorithm_id(t[2]):
                    raise bad("worker")
                if t[1] in worker_at:
                    raise bad("two workers of one name")
                last = parse_number(t[4])
                if last is None:
                    raise bad("worker last share")
                worker_at[t[1]] = len(workers)
                workers.append({"name": t[1], "algorithm": t[2], "rate": wr, "last_share": last})
            elif name in ("since", "shares", "reject", "diff"):
                per_worker.append(t)
            elif name == "balance":
                b = _parse_balance(t)
                if b is None:
                    skipped.append(t)
                    continue
                if b.key in balance_keys:
                    raise bad("two balances of one offer, unit and chain")
                balance_keys.add(b.key)
                balances.append(b)
            elif name == "found":
                if len(t) < 4 or not valid_chain_id(t[1]) or not is_hex64(t[2]):
                    raise bad("found")
                k = (t[1], t[2])
                if k in blocks:
                    raise bad("a block found twice")
                blocks.add(k)
                if t[3] not in _BLOCK_STATES:
                    skipped.append(t)
                    continue
                # a 5th element that is not a reason code is dropped: the state alone is shown (P3F2M-9)
                found.append(FoundBlock(t[1], t[2], BlockState(t[3]), t[4] if len(t) > 4 and _is_reason(t[4]) else ""))
            elif name == "part":
                i, k2 = parse_number(_at(t, 1)), parse_number(_at(t, 2))
                if i is None or k2 is None or i < 1 or i > k2:
                    raise bad("part")
                part = (i, k2)
            else:
                skipped.append(t)
        for name in ("e", "state", "workers"):
            if count.get(name, 0) != 1:
                raise bad(f"exactly one {name}")
        if count.get("part", 0) > 1:
            raise bad("part repeated")
        if scope is Scope.OWNER:
            if count.get("work", 0) != 1 or count.get("queue", 0) != 1 or count.get("d", 0) > 1 or count.get("balance", 0) > 0:
                raise bad("an owner's report: one work, one queue, at most one d, no balance")
            if d is not None and work is Work.USUAL:
                raise bad("d with no ask running")
        else:
            if count.get("work", 0) + count.get("d", 0) + count.get("queue", 0) > 0:
                raise bad("a guest's report has no work, d or queue")
            if n_workers > MAX_GUEST_WORKERS:
                raise bad("a guest's report lists at most 256 workers")
        once: set[tuple[str, str]] = set()
        reasons: set[tuple[str, str]] = set()
        for t in per_worker:
            wi = worker_at.get(_at(t, 1))
            if wi is None:
                raise bad(f"{t[0]} names no worker of this report")
            w = workers[wi]
            if t[0] != "reject":
                if (w["name"], t[0]) in once:
                    raise bad(f"{t[0]} repeated for a worker")
                once.add((w["name"], t[0]))
            if t[0] == "since":
                v = parse_number(_at(t, 2))
                if v is None:
                    raise bad("since")
                w["since"] = v
            elif t[0] == "shares":
                a, rj, st = (parse_number(_at(t, i)) for i in (2, 3, 4))
                if a is None or rj is None or st is None:
                    raise bad("shares")
                w["shares"] = Shares(a, rj, st)
            elif t[0] == "reject":
                c = parse_number(_at(t, 3))
                if len(t) < 4 or c is None:
                    raise bad("reject")
                if not _is_reason(t[2]):
                    skipped.append(t)
                    continue
                if (w["name"], t[2]) in reasons:
                    raise bad("reject repeated for a worker and reason")
                reasons.add((w["name"], t[2]))
                w.setdefault("rejects", []).append(Reject(t[2], c))
            else:
                try:
                    w["diff"] = ZBit.parse(_at(t, 2))
                except ValueError:
                    raise bad("diff") from None
        parts = part[1] if part is not None else 0
        if parts <= 1 and n_workers != len(workers) or parts > 1 and n_workers < len(workers):
            raise bad("workers count does not match the worker tags")
        return cls(scope, e or "", state, since, work, d, queue, tuple(rates), n_workers,
                   tuple(Worker(**w) for w in workers), tuple(balances), tuple(found), tuple(skipped), part)


def _json_size(v: Any) -> int:
    """The length in bytes of ``v``'s JSON as go-sharenote writes it (Go's ``encoding/json``: ``<``, ``>``, ``&``,
    U+2028 and U+2029 escaped)."""
    s = json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    extra = 5 * (s.count("<") + s.count(">") + s.count("&")) + 3 * (s.count("\u2028") + s.count("\u2029"))
    return len(s.encode("utf-8", "surrogatepass")) + extra


def rumor_size(r: Event) -> int:
    """The length in bytes of ``r``'s JSON as an unsigned rumor (no ``sig``), as go-sharenote writes it: what SNP
    rumor size limits measure."""
    d = r.to_dict()
    d.pop("sig", None)
    return _json_size(d)


def tag_size(tag: Sequence[str]) -> int:
    """The length in bytes of one tag's JSON as :func:`rumor_size` writes it inside a rumor's tags (go-sharenote
    ``evt.TagSize``): a rumor's size is its size without those tags plus each tag's size and one comma between tags
    (P3R14-LAT-01: sizes add)."""
    return _json_size(list(tag))


# ------------------------------------------------------------------------------------------------ guests (rig side)


def authorize(owners: Container[str], rumor: Event, guest: Optional[Callable[[str], bool]] = None) -> Optional[Scope]:
    """Whether the rig takes a received rumor, and in which scope (SNP-08 §Transport): an ask (kind 1728) only from
    an owner; a report request (kind 1730 without ``e``) from an owner, else from a guest — a key ``guest`` says has
    a live connection on a stratum listed under the rig's key in an SNP-04 offer, under the identity its username
    names. Every other message (an ask from a guest, a request from neither, a status, a report) is dropped without
    answer: None. A key that is both an owner and a guest is an owner."""
    owner = rumor.pubkey in owners
    if rumor.kind == ASK_KIND and owner:
        return Scope.OWNER
    if rumor.kind != REPORT_KIND or rumor.count("e"):
        return None
    if owner:
        return Scope.OWNER
    if guest is not None and guest(rumor.pubkey):
        return Scope.GUEST
    return None


def interval(every: int, scope: Scope, own: int) -> int:
    """How often the rig answers a live request asking ``every`` seconds: ``every``, or for a guest the rig's own
    longer interval ``own``, at most :data:`MAX_GUEST_EVERY`. It never shortens ``every``."""
    if scope is Scope.GUEST and own > every:
        return max(every, min(own, MAX_GUEST_EVERY))
    return every


@dataclass(frozen=True)
class Subscription:
    """A held report request: answered at ``next``, then every ``interval`` seconds until the request expires
    (``interval`` 0: answered once)."""

    request: ReportRequest
    scope: Scope
    interval: int = 0
    next: int = 0


class Subscriptions:
    """The latest report request of each key (SNP-08 §The report): a newer request from a key replaces its older one,
    an older one is ignored, a live request is answered at its interval until it expires, and a guest's ends once the
    guest has had no connection for :data:`GUEST_IDLE` seconds. ``guest_every`` is the rig's own interval for guests'
    live requests (0: none; capped at :data:`MAX_GUEST_EVERY`). Safe for concurrent use."""

    def __init__(self, guest_every: int = 0) -> None:
        self.guest_every = guest_every
        self._lock = threading.Lock()
        self._held: dict[str, Subscription] = {}

    def add(self, q: ReportRequest, scope: Scope, now: int) -> bool:
        """Hold a request the rig took (:func:`authorize`, then :meth:`ReportRequest.from_rumor` at ``now``) and
        say whether it is answered now: False for a request the key's held one replaces (an older version, or a
        replayed one). A once request is held too, until it expires, so a replay of an older one stays ignored."""
        with self._lock:
            h = self._held.get(q.pubkey)
            if h is not None and not q.replaces(h.request):
                return False
            sub = Subscription(q, scope)
            if q.every:
                iv = interval(q.every, scope, self.guest_every)
                sub = Subscription(q, scope, iv, now + iv)
            self._held[q.pubkey] = sub
            return True

    def due(self, now: int, last_seen: Callable[[str], int]) -> list[Subscription]:
        """End the requests that expired at or before ``now`` and the guests' requests whose guest's last live
        connection (``last_seen``: ``now`` while connected, below 0 when never) is :data:`GUEST_IDLE` seconds or more
        before ``now``; return the live requests due at ``now``, by key, each moved to its next answer."""
        out = []
        with self._lock:
            for k in sorted(self._held):
                sub = self._held[k]
                if sub.request.expiration <= now:
                    del self._held[k]
                    continue
                if sub.scope is Scope.GUEST:
                    seen = last_seen(k)
                    if seen < 0 or now - seen >= GUEST_IDLE:
                        del self._held[k]
                        continue
                if sub.interval == 0 or sub.next > now:
                    continue
                nxt = sub.next
                while nxt <= now:
                    nxt += sub.interval
                sub = replace(sub, next=nxt)
                self._held[k] = sub
                out.append(sub)
        return out

    def held(self, key: str) -> Optional[Subscription]:
        """The key's held request, if any."""
        with self._lock:
            return self._held.get(key)


@dataclass(frozen=True)
class RigWorker:
    """One worker as the rig knows it: the identity its username credits (SNP-04 §Username; the rig's own key, or
    ``""``, for a built-in miner or a worker of the operator's own rigs) and what a report states of it. Names are
    unique in the rig."""

    identity: str
    worker: Worker


@dataclass(frozen=True)
class RigFound:
    """A block the rig found, with the identities of the workers that found it."""

    block: FoundBlock
    identities: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "identities", tuple(self.identities))


@dataclass(frozen=True)
class RigView:
    """What a rig knows when it answers a report request: its state, its work, the running ask (``ask_owner``,
    ``ask_d`` when ``work`` is ASK), the queue, its workers, each guest's balances (by identity) and its found
    blocks."""

    state: RigState
    since: int
    work: Optional[Work]
    ask_owner: str = ""
    ask_d: str = ""
    queue: int = 0
    workers: tuple[RigWorker, ...] = ()
    balances: Mapping[str, Sequence[Balance]] = field(default_factory=dict)
    found: tuple[RigFound, ...] = ()

    def report(self, e: str, requester: str, scope: Scope) -> Report:
        """The answer to request ``e`` from ``requester`` in ``scope`` (SNP-08 §The report): an owner sees every
        worker, the work, the queue, and ``d`` only when the running ask is its own; a guest sees only its own
        workers — those whose identity is its key, the first :data:`MAX_GUEST_WORKERS` of them in the rig's order —
        its own balances and the blocks its workers found, and none of work, d or queue. Rates are the covered
        workers' totals per algorithm, sorted by algorithm id. Raises :class:`InvalidReport`."""
        if scope is Scope.OWNER:
            mine: Callable[[Sequence[str]], bool] = lambda ids: True  # noqa: E731
            d = self.ask_d if self.work is Work.ASK and self.ask_owner == requester and self.ask_d else None
            rp = Report(scope, e, self.state, self.since, self.work, d, self.queue)
        elif scope is Scope.GUEST:
            mine = lambda ids: requester in ids  # noqa: E731
            rp = Report(scope, e, self.state, self.since, balances=tuple(self.balances.get(requester, ())))
        else:
            raise InvalidReport("snp08: unknown report scope")
        workers: list[Worker] = []
        totals: dict[str, int] = {}
        for rw in self.workers:
            if not mine([rw.identity]):
                continue
            if scope is Scope.GUEST and len(workers) == MAX_GUEST_WORKERS:
                break
            workers.append(rw.worker)
            totals[rw.worker.algorithm] = totals.get(rw.worker.algorithm, 0) + (rw.worker.rate or 0)
        rp = replace(rp, rates=tuple((a, totals[a]) for a in sorted(totals)), workers=tuple(workers), count=len(workers),
                     found=tuple(f.block for f in self.found if mine(f.identities)))
        try:
            rp.check()
        except InvalidReport as err:
            raise InvalidReport(f"snp08: rig view: {err}") from None
        return rp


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
    ``max_ahead`` the seconds an expiration may lie ahead (``over-limit``; None, 0 or less: no bound, SNP-08 §Expiration).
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
        store: Optional[RigStore] = None,
    ):
        if not algorithms:
            raise ValueError("a rig mines at least one algorithm")
        self.owners = dict(owners)
        self.algorithms = tuple(algorithms)
        self.default_z = default_z
        self.max_queue = max_queue
        self.max_ahead = max_ahead
        self.store: RigStore = MemoryRigStore() if store is None else store
        self._asks: dict[tuple[str, str], RigEntry] = {(e.owner, e.d): e for e in self.store.load()}
        self._arrivals = max((e.arrival or 0 for e in self._asks.values()), default=0)
        self.head: Optional[RigEntry] = next((e for e in self._asks.values() if e.state is State.RUNNING), None)
        self._dirty: set[tuple[str, str]] = set()

    # -- views
    def queue(self) -> list[RigEntry]:
        """Live asks in queue order: owner rank, then priority (both higher first), then arrival."""
        live = [a for a in self._asks.values() if a.state in (State.QUEUED, State.RUNNING)]
        return sorted(live, key=lambda a: (-self.owners.get(a.owner, 0), -(a.ask.priority if a.ask else 0), a.arrival or 0))

    def state(self, owner: str, d: str) -> Optional[State]:
        a = self._asks.get((owner, d))
        return a.state if a else None

    @property
    def work(self) -> "Work":
        """What the rig mines: an ask while one runs, else its usual work (a report's ``work``)."""
        return Work.ASK if self.head is not None else Work.USUAL

    def _status(self, a: RigEntry, state: State, version_id: Optional[str] = None, reason: Optional[Reason] = None) -> Status:
        """A status for ``a``: ``g``/``z`` only while queued or running, ``queue`` only while queued (its place in
        the queue order, the running ask being 1), and ``progress`` on every status once it has notes; never ``rate``
        (see :meth:`progress`)."""
        live = state in (State.QUEUED, State.RUNNING)
        return Status(
            a.d,
            a.version[1] if version_id is None else version_id,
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
        # names the refused rumor in e; a created-at-range refusal names none (vid "": no id over such a created_at)
        return [Status(d, vid, State.REFUSED, reason=reason)]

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
        # SNP-01 §Reading an event: no id is computed over a created_at past 2^53 - 1, so such a version names no rumor;
        # its created_at orders as the largest int64 (go-sharenote ParseAsk), whatever larger value it carries.
        in_range = created_at_in_range(r)
        vid = r.id if in_range else ""
        version = (min(r.created_at, 2**63 - 1), vid)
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
        except AskCreatedAtRange:
            return self._refuse(r.pubkey, d, "", version[0], exp, held, Reason.CREATED_AT_RANGE)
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


# ------------------------------------------------------------------------------------------------ found blocks

FOUND_KIND = 1732
"""A rig's public, signed event for a block it found that no note carries (SNP-08 §Found blocks)."""

MAX_AUXPOW = snp02.MAX_PROOF
"""The largest serialized AuxPoW proof a reader takes, in bytes: SNP-02's proof bound (65 535 — a merged note's proof
has a u16 length), each branch at most :data:`~sharenotelib.snp02.MAX_BRANCH` (30) hashes. A larger one is refused
before it is decoded (``auxpow-size``)."""


class AuxPoWError(SharenoteError):
    """An AuxPoW proof that is not in the merge scheme's encoding, or does not link (``code``: ``too-large``,
    ``encoding``, ``index``, ``branch``, ``root``, ``size``, ``slot``, ``parent-id``, ``commitment``)."""

    def __init__(self, code: str, why: str) -> None:
        super().__init__(f"snp08: AuxPoW: {why}")
        self.code = code


class FoundError(SharenoteError):
    """A found event a reader ignores. ``code`` names the failure as the vectors do: ``created-at-range``,
    ``auxpow-size``, ``malformed``, ``signature``, ``chain``, ``hash``, ``work`` or ``auxpow``."""

    def __init__(self, code: str, why: str) -> None:
        super().__init__(f"snp08: found event: {why}")
        self.code = code


def _read_compact(b: bytes, i: int) -> tuple[int, int]:
    try:
        return snp02.read_compact_size(b, i)
    except snp02.CoinbaseError as e:
        raise AuxPoWError("encoding", f"branch length: {e}") from None


@dataclass(frozen=True)
class AuxPoW:
    """A block's proof in the AuxPoW merge scheme, serialized as its nodes do: the parent coinbase (without witness
    data), the parent block's hash (carried, not checked — as by the nodes), the coinbase's merkle branch and index,
    the aux branch and slot, and the parent header (80 bytes)."""

    coinbase: bytes
    parent_hash: bytes
    coinbase_branch: tuple[bytes, ...]
    coinbase_index: int
    aux_branch: tuple[bytes, ...]
    aux_index: int
    parent: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "coinbase_branch", tuple(self.coinbase_branch))
        object.__setattr__(self, "aux_branch", tuple(self.aux_branch))

    @classmethod
    def parse(cls, b: bytes) -> "AuxPoW":
        """Read a serialized AuxPoW: at most :data:`MAX_AUXPOW` bytes, compact sizes minimally encoded, each branch
        at most 30 hashes, nothing left over. Raises :class:`AuxPoWError`."""
        b = bytes(b)
        if len(b) > MAX_AUXPOW:
            raise AuxPoWError("too-large", "larger than 65535 bytes (auxpow-size)")
        try:
            cb, rest = snp02.split_coinbase(b)
        except snp02.CoinbaseError as e:
            raise AuxPoWError("encoding", f"coinbase: {e}") from None
        if len(rest) < 32:
            raise AuxPoWError("encoding", "ends early")
        parent_hash, i = rest[:32], 32
        branches: list[tuple[tuple[bytes, ...], int]] = []
        for _ in range(2):
            n, i = _read_compact(rest, i)
            if n > snp02.MAX_BRANCH:
                raise AuxPoWError("encoding", "branch length")
            if len(rest) - i < 32 * n + 4:
                raise AuxPoWError("encoding", "ends early")
            br = tuple(rest[i + 32 * k : i + 32 * k + 32] for k in range(n))
            i += 32 * n
            branches.append((br, int.from_bytes(rest[i : i + 4], "little")))
            i += 4
        if len(rest) - i != 80:
            raise AuxPoWError("encoding", "the parent header is not the last 80 bytes")
        (cbr, cbi), (abr, abi) = branches
        return cls(cb, parent_hash, cbr, cbi, abr, abi, rest[i:])

    def encode(self) -> bytes:
        """The serialized proof. Raises :class:`AuxPoWError`."""
        try:
            _, rest = snp02.split_coinbase(self.coinbase)
        except snp02.CoinbaseError:
            rest = b"x"
        if rest:
            raise AuxPoWError("encoding", "coinbase")
        for br in (self.coinbase_branch, self.aux_branch):
            if len(br) > snp02.MAX_BRANCH or any(len(h) != 32 for h in br):
                raise AuxPoWError("encoding", "branch")
        if len(self.parent_hash) != 32 or len(self.parent) != 80:
            raise AuxPoWError("encoding", "parent hash or header")
        out = bytes(self.coinbase) + bytes(self.parent_hash)
        out += snp02.compact_size(len(self.coinbase_branch)) + b"".join(self.coinbase_branch)
        out += (self.coinbase_index & 0xFFFFFFFF).to_bytes(4, "little")
        out += snp02.compact_size(len(self.aux_branch)) + b"".join(self.aux_branch)
        out += (self.aux_index & 0xFFFFFFFF).to_bytes(4, "little") + bytes(self.parent)
        if len(out) > MAX_AUXPOW:
            raise AuxPoWError("too-large", "larger than 65535 bytes (auxpow-size)")
        return out

    def link(self, aux_hash: bytes, chain: Any) -> None:
        """Check that the proof links the aux block whose hash (raw byte order) is ``aux_hash`` to its parent header,
        as the chain's nodes check an AuxPoW: the coinbase is the parent block's first transaction (index 0, its
        branch reaching the parent's merkle root); its first input script holds the commitment marker once, followed
        by the root the aux branch climbs to from ``aux_hash`` at ``aux_index``; the tree size is 2^(branch length)
        and ``aux_index`` the chain's slot (its aux chain id and the commitment's merkle nonce); and the parent
        header does not carry the aux chain's own chain id. The parent's work is the caller's to check. Raises
        :class:`AuxPoWError`."""
        if self.coinbase_index != 0:
            raise AuxPoWError("index", "coinbase index is not 0")
        if snp02.branch_root(snp01.sha256d(self.coinbase), self.coinbase_branch, 0) != self.parent[36:68]:
            raise AuxPoWError("branch", "coinbase branch does not reach the parent's merkle root")
        try:
            c = snp02.find_commitment(snp02.parse_coinbase(self.coinbase).first_script)
        except (snp02.CoinbaseError, snp02.CommitmentError) as e:
            raise AuxPoWError("commitment", str(e)) from None
        h = len(self.aux_branch)
        if snp02.branch_root(aux_hash, self.aux_branch, self.aux_index) != c.root:
            raise AuxPoWError("root", "aux branch from the block does not reach the committed root")
        if c.tree_size != 1 << h:
            raise AuxPoWError("size", "tree size is not 2^(aux branch length)")
        if self.aux_index != snp02.slot(c.merkle_nonce, h, chain.aux_chain_id):
            raise AuxPoWError("slot", "slot is not the chain's slot for the merkle nonce")
        if chain.chain_id_mask != 0 and chain.read_chain_id(int.from_bytes(self.parent[0:4], "little")) == chain.aux_chain_id:
            raise AuxPoWError("parent-id", "parent header carries the aux chain's own chain id")


def _lower_hex(s: Optional[str]) -> Optional[bytes]:
    if not s or len(s) % 2 or not is_lower_hex(s):
        return None
    return bytes.fromhex(s)


def _pow(algorithm: str, header: bytes) -> bytes:
    return snp01.scrypt_hash(header) if algorithm == snp01.SCRYPT.id else snp01.sha256d(header)


def _clears(raw: bytes, bits: int) -> bool:
    t = snp02.bits_to_target(bits)
    return t > 0 and int.from_bytes(raw, "little") <= t


@dataclass(frozen=True)
class Found:
    """A ``kind:1732`` event: a block of ``chain``, its hash in display order, its header and, for an aux chain, its
    AuxPoW proof in the chain's merge-scheme encoding (None for a block whose own header carries the work)."""

    rig: str
    created_at: int
    chain: str
    block: str
    header: bytes
    auxpow: Optional[bytes] = None

    def tags(self) -> list[list[str]]:
        t = [["c", self.chain], ["block", self.block], ["header", self.header.hex()]]
        if self.auxpow is not None:
            t.append(["auxpow", self.auxpow.hex()])
        return t

    def event(self) -> Event:
        """The unsigned event (its id computed)."""
        return make_event(self.rig, FOUND_KIND, self.tags(), "", self.created_at)

    def sign(self, secret: "int | bytes") -> Event:
        """The event signed with the rig's secret key; its pubkey becomes that key's."""
        return sign_event(secret, FOUND_KIND, self.tags(), "", self.created_at)

    @classmethod
    def from_event(cls, ev: Event) -> "Found":
        """Read a ``kind:1732`` event: created_at at most 2^53 − 1, signed by its pubkey (the rig's key), exactly
        one ``c`` (a ChainId), one ``block`` (64 lowercase hex), one ``header`` (lowercase hex, not empty) and at most
        one ``auxpow`` (lowercase hex, not empty, at most :data:`MAX_AUXPOW` bytes — checked before decoding).
        Unknown tags are ignored. It does not check the block (:meth:`check`). Raises :class:`FoundError`."""
        if ev.kind != FOUND_KIND:
            raise FoundError("malformed", "not kind 1732")
        if not created_at_in_range(ev):
            raise FoundError(CREATED_AT_RANGE, "created_at above 2^53 - 1")
        if not verify_event(ev):
            raise FoundError("signature", "not signed by its rig key")

        def one(name: str) -> Optional[str]:
            return ev.first(name) if ev.count(name) == 1 else None

        c = one("c")
        if not valid_chain_id(c):
            raise FoundError("malformed", "c")
        b = one("block")
        if b is None or not is_hex64(b):
            raise FoundError("malformed", "block")
        header = _lower_hex(one("header"))
        if header is None:
            raise FoundError("malformed", "header")
        auxpow: Optional[bytes] = None
        n = ev.count("auxpow")
        if n == 1:
            a = ev.first("auxpow") or ""
            if len(a) > 2 * MAX_AUXPOW:
                raise FoundError("auxpow-size", "AuxPoW larger than 65535 bytes")
            auxpow = _lower_hex(a)
            if auxpow is None:
                raise FoundError("malformed", "auxpow")
        elif n > 1:
            raise FoundError("malformed", "auxpow repeated")
        assert c is not None
        return cls(ev.pubkey, ev.created_at, c, b, header, auxpow)

    def check(self, registry: Any = None) -> None:
        """The reader's check of SNP-08 §Found blocks against ``registry`` (default: the built-in one): the chain is
        in it with a block-hash function and a proof-of-work algorithm this package computes (``chain``); the header
        hashes to ``block`` (``hash``); and its work clears the target its own bits encode — on the header itself when
        there is no auxpow (the header's AuxPoW version flag clear), or through the AuxPoW for a merge-mined chain:
        the chain takes the AuxPoW scheme, the header carries the AuxPoW flag and the chain's own chain id, and the
        proof links the block to its parent header (:meth:`AuxPoW.link`; ``auxpow``) whose work clears the target
        (``work``). Raises :class:`FoundError`."""
        reg = default_registry() if registry is None else registry
        chain = reg.lookup(self.chain)
        if chain is None or chain.algorithm not in (snp01.SHA256D.id, snp01.SCRYPT.id):
            raise FoundError("chain", f"{self.chain!r} is not a chain this reader can check")
        try:
            raw = chain.block_hash(self.header)
        except BlockHashFuncError:
            raise FoundError("chain", f"{self.chain!r} has no block-hash function") from None
        except SharenoteError as e:
            raise FoundError("hash", str(e)) from None
        if raw[::-1].hex() != self.block:
            raise FoundError("hash", "the header does not hash to its block")
        version = int.from_bytes(self.header[0:4], "little")
        bits = int.from_bytes(self.header[72:76], "little")
        flagged = chain.auxpow_flag != 0 and version & chain.auxpow_flag != 0
        if self.auxpow is None:
            if flagged:
                raise FoundError("auxpow", "the header's AuxPoW flag is set and no auxpow is given")
            work = _pow(chain.algorithm, self.header)
        else:
            if chain.merge_scheme != MergeScheme.AUXPOW or not chain.has_role(Role.AUX) or not chain.has_aux_chain_id:
                raise FoundError("auxpow", f"{self.chain!r} is not merge-mined")
            if not flagged or chain.chain_id_mask != 0 and chain.read_chain_id(version) != chain.aux_chain_id:
                raise FoundError("auxpow", "the header's version lacks the AuxPoW flag or the chain's id")
            try:
                a = AuxPoW.parse(self.auxpow)
                a.link(raw, chain)
            except AuxPoWError as e:
                raise FoundError("auxpow-size" if e.code == "too-large" else "auxpow", str(e)) from None
            work = _pow(chain.algorithm, a.parent)
        if not _clears(work, bits):
            raise FoundError("work", "the work does not clear the target its bits encode")


def verify_found(ev: Event, registry: Any = None) -> Found:
    """:meth:`Found.from_event` then :meth:`Found.check` against ``registry`` (default: the built-in one). Raises
    :class:`FoundError`."""
    f = Found.from_event(ev)
    f.check(registry)
    return f


def found_filter(rig: str, chain: str) -> dict:
    """The filter of a rig's found events on ``chain``."""
    return {"kinds": [FOUND_KIND], "authors": [rig], "#c": [chain]}
