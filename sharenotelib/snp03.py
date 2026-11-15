"""SNP-03 Announcement: provider (``31724``), NSP (``31725``) and pay (``31726``) announcements.

Each announcement type is a frozen dataclass whose constructor enforces the value rules; ``to_event`` signs it and
``from_event`` parses a signed event, enforcing the tag counts and the signature. Parsed announcements carry their
author, ``created_at`` and event id, since whoever relies on one names its version by id. An announcement may carry
an ``expiration``; a :class:`Withdrawal` is the NIP-09 deletion that withdraws announcements, and :func:`is_live`
tells whether a client still lists one against the deletions it holds.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Collection, Iterable, Optional, Sequence, TypeVar, Union
from urllib.parse import urlsplit

from . import secp256k1, snp02
from .errors import SharenoteError
from .nostr import Event, is_hex64, sign_event, verify_event
from .snp01 import Registry, ZBit

__all__ = [
    "PROVIDER_KIND",
    "NSP_KIND",
    "PAY_KIND",
    "DELETION_KIND",
    "MAX_EXPIRATION",
    "MAX_NUMBER",
    "DEFAULT_HORIZON",
    "LIGHTNING",
    "AnnouncementError",
    "is_https_url",
    "is_relay_url",
    "MAX_RELAYS",
    "check_relays",
    "is_chain_id",
    "is_decimal",
    "is_lightning_destination",
    "is_secret_destination",
    "Price",
    "Provider",
    "Nsp",
    "Destination",
    "Pay",
    "Due",
    "Announcement",
    "address",
    "latest",
    "is_version",
    "newest_version",
    "parse_announcement",
    "current_announcement",
    "provider_filter",
    "nsp_filter",
    "pay_filter",
    "choose_destination",
    "is_announcement_kind",
    "expiration",
    "Withdrawal",
    "is_withdrawn",
    "is_live",
]

PROVIDER_KIND = 31724
NSP_KIND = 31725
PAY_KIND = 31726
DELETION_KIND = 5
MAX_EXPIRATION = 2**53 - 1
MAX_NUMBER = 2**53 - 1  # SNP-03 §Common rules: a number counting seconds or items
DEFAULT_HORIZON = 86400  # SNP-03 provider horizon absent
LIGHTNING = "lightning"
PAY_METHODS = ("lightning", "onchain")


class AnnouncementError(SharenoteError):
    """An announcement breaks SNP-03."""


# ------------------------------------------------------------------------------------------------ value rules

_DECIMAL = re.compile(r"0|[1-9][0-9]*")
_LN_ADDRESS = re.compile(r"[a-z0-9._+-]+@[a-z0-9-]+(\.[a-z0-9-]+)+", re.IGNORECASE)
_LNURL = re.compile(r"lnurl1[02-9ac-hj-np-z]+", re.IGNORECASE)


def is_decimal(s: object) -> bool:
    """A decimal integer without sign or leading zeros."""
    return isinstance(s, str) and _DECIMAL.fullmatch(s) is not None


def _is_url(s: object, scheme: str) -> bool:
    """An absolute URL written ``<scheme>://`` (lowercase), with a host and no user info."""
    if not isinstance(s, str) or not s.startswith(scheme + "://") or any(c.isspace() for c in s):
        return False
    try:
        u = urlsplit(s)
        return bool(u.hostname) and u.username is None and u.password is None
    except ValueError:
        return False


def is_https_url(s: object) -> bool:
    """An ``https://`` URL with a host and no trailing slash."""
    return isinstance(s, str) and not s.endswith("/") and _is_url(s, "https")


def is_relay_url(s: object) -> bool:
    """A ``wss://`` URL with a host (``WSS://`` is not one)."""
    return _is_url(s, "wss")


#: The most ``relay`` tags a pay announcement may carry; an SNP-04 offer and an SNP-06 order are bounded the same.
MAX_RELAYS = 8


def check_relays(relays: Sequence[str]) -> None:
    """Check a relay list as a pay announcement's (and an SNP-04 offer's or SNP-06 order's) ``relay`` tags are
    bounded: at most :data:`MAX_RELAYS`, each a ``wss://`` URL. Raises :class:`AnnouncementError`. An event whose list
    breaks it is not valid: refuse it, never truncate the list."""
    _check(len(relays) <= MAX_RELAYS, f"at most {MAX_RELAYS} relay tags")
    _check(all(is_relay_url(r) for r in relays), "relay is a wss:// URL")


def is_chain_id(s: object) -> bool:
    """A chain genesis block id: 64 lowercase hex characters."""
    return is_hex64(s)


def is_secret_destination(s: object) -> bool:
    """A destination that carries a secret: a wallet connection (``nostr+walletconnect:``) or anything holding a
    ``secret=`` parameter. It MUST NOT be announced."""
    return isinstance(s, str) and (s.lower().startswith("nostr+walletconnect:") or "secret=" in s.lower())


def is_lightning_destination(s: object) -> bool:
    """A Lightning address or an LNURL — which excludes secret-bearing strings such as wallet connections."""
    return isinstance(s, str) and (_LN_ADDRESS.fullmatch(s) is not None or _LNURL.fullmatch(s) is not None)


def _is_algorithm_id(s: object) -> bool:
    return isinstance(s, str) and s != "" and s.isascii() and s == s.lower()


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise AnnouncementError(msg)


def _signed(ev: Event, kind: int) -> None:
    _check(ev.kind == kind, f"kind is not {kind}")
    _check(verify_event(ev), "id or signature does not verify")


def _one(ev: Event, name: str) -> tuple[str, ...]:
    vals = ev.all(name)
    _check(len(vals) == 1, f"exactly one {name} tag")
    _check(len(vals[0]) >= 1, f"{name} tag has no value")
    return vals[0]


def _at_most_one(ev: Event, name: str) -> Optional[tuple[str, ...]]:
    vals = ev.all(name)
    _check(len(vals) <= 1, f"at most one {name} tag")
    return vals[0] if vals else None


def _values(ev: Event, name: str, n: int, at_least: int = 0) -> list[tuple[str, ...]]:
    vals = ev.all(name)
    _check(len(vals) >= at_least, f"at least {at_least} {name} tag")
    _check(all(len(v) >= n for v in vals), f"{name} tag needs {n} values")
    return vals


def _zbit(s: str, what: str) -> ZBit:
    try:
        return ZBit.parse(s)
    except ValueError:
        raise AnnouncementError(f"{what} is not a canonical Z-bit") from None


def expiration(ev: Event) -> Optional[int]:
    """The announcement's optional NIP-40 ``expiration`` (SNP-03 §Common rules), or None. Raises
    :class:`AnnouncementError` for more than one, or one that is not a decimal without leading zeros of at most
    2^53 − 1. From that second on the announcement is expired."""
    t = _at_most_one(ev, "expiration")
    if t is None:
        return None
    _check(len(t) >= 1 and is_decimal(t[0]) and int(t[0]) <= MAX_EXPIRATION, "expiration is a decimal of at most 2^53 - 1")
    return int(t[0])


def _check_expiration(at: Optional[int]) -> None:
    if at is not None:
        _check(isinstance(at, int) and not isinstance(at, bool) and 0 <= at <= MAX_EXPIRATION, "expiration is 0..2^53 - 1")


def _expired(at: Optional[int], now: int) -> bool:
    return at is not None and now >= at


def _with_expiration(tags: list[list[str]], at: Optional[int]) -> list[list[str]]:
    return tags + [["expiration", str(at)]] if at is not None else tags


@dataclass(frozen=True)
class _Meta:
    """Set on announcements parsed from an event."""

    pubkey: Optional[str] = None
    created_at: Optional[int] = None
    event_id: Optional[str] = None


# ------------------------------------------------------------------------------------------------ provider


@dataclass(frozen=True)
class Price:
    """``["price", amount, unit, algorithm, Z-bit]``: ``amount`` of ``unit`` buys one note of that Z-bit."""

    amount: int
    unit: str
    algorithm: str
    zbit: ZBit

    def __post_init__(self) -> None:
        _check(isinstance(self.amount, int) and self.amount >= 0, "price amount is a non-negative integer")
        _check(isinstance(self.unit, str) and self.unit != "", "price unit is a non-empty string")


@dataclass(frozen=True)
class Provider:
    """A provider announcement (``kind:31724``): mines notes on others' behalf (SNP-06). It has no ``url``: a provider
    is reached at its author's NIP-17 ``kind:10050`` inbox relays, where SNP-06 orders go as gift wraps."""

    d: str
    algorithms: tuple[tuple[str, ZBit], ...]
    max_notes: int
    prices: tuple[Price, ...] = ()
    content: str = ""
    meta: _Meta = field(default_factory=_Meta, compare=False)
    expiration: Optional[int] = None  # Unix seconds; None ⇒ never
    # How far ahead of its receipt an order's expiration may be, in seconds (SNP-03 `horizon`); None ⇒ absent, the
    # default 86400 (see effective_horizon).
    horizon: Optional[int] = None

    def __post_init__(self) -> None:
        _check_expiration(self.expiration)
        object.__setattr__(self, "algorithms", tuple(tuple(a) for a in self.algorithms))
        object.__setattr__(self, "prices", tuple(self.prices))
        _check(len(self.algorithms) >= 1, "at least one g tag")
        for alg, zb in self.algorithms:
            _check(_is_algorithm_id(alg), f"g {alg!r} is not an algorithm id")
            _check(isinstance(zb, ZBit), "g needs a Z-bit")
        _check(isinstance(self.max_notes, int) and not isinstance(self.max_notes, bool) and 1 <= self.max_notes <= MAX_NUMBER, "max is an integer, at least 1 and at most 2^53 - 1")
        if self.horizon is not None:
            _check(isinstance(self.horizon, int) and not isinstance(self.horizon, bool) and 1 <= self.horizon <= MAX_NUMBER, "horizon is an integer from 1 to 2^53 - 1")
        galgs = [a for a, _ in self.algorithms]
        _check(len(set(galgs)) == len(galgs), "at most one g per algorithm")
        palgs = [p.algorithm for p in self.prices]
        _check(len(set(palgs)) == len(palgs), "at most one price per algorithm")
        listed = {a for a, _ in self.algorithms}
        for p in self.prices:
            _check(_is_algorithm_id(p.algorithm), f"price algorithm {p.algorithm!r} is not an algorithm id")
            _check(p.algorithm in listed, f"a price for {p.algorithm}, which no g tag lists")

    def largest(self, algorithm: str) -> Optional[ZBit]:
        """The largest Z-bit announced for ``algorithm`` (one ``g`` per algorithm)."""
        return next((z for a, z in self.algorithms if a == algorithm), None)

    @property
    def effective_horizon(self) -> int:
        """``horizon``, or 86400 when absent."""
        return DEFAULT_HORIZON if self.horizon is None else self.horizon

    def price(self, algorithm: str) -> Optional[Price]:
        return next((p for p in self.prices if p.algorithm == algorithm), None)

    def tags(self) -> list[list[str]]:
        t = [["d", self.d]]
        t += [["g", a, str(z)] for a, z in self.algorithms]
        t.append(["max", str(self.max_notes)])
        if self.horizon is not None:
            t.append(["horizon", str(self.horizon)])
        t += [["price", str(p.amount), p.unit, p.algorithm, str(p.zbit)] for p in self.prices]
        return _with_expiration(t, self.expiration)

    def is_expired(self, now: int) -> bool:
        """Whether the announcement is expired at ``now``, Unix seconds."""
        return _expired(self.expiration, now)

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        return sign_event(sk, PROVIDER_KIND, self.tags(), self.content, created_at)

    @classmethod
    def from_event(cls, ev: Event, registry: Registry = snp02.REGISTRY) -> "Provider":
        """Parse and check a provider announcement; every ``g`` and ``price`` algorithm must be in ``registry``. One
        with a ``url`` tag is not valid: it announces a transport SNP-06 does not have."""
        _signed(ev, PROVIDER_KIND)
        d = _one(ev, "d")[0]
        _check(ev.count("url") == 0, "a provider has no url: it is reached at its kind:10050 inbox relays")
        algs = [(g[0], _zbit(g[1], "g Z-bit")) for g in _values(ev, "g", 2, at_least=1)]
        for g in [a for a, _ in algs] + [p[2] for p in _values(ev, "price", 4)]:
            _check(g in registry, f"{g!r} is not a registry id")
        mx = _one(ev, "max")[0]
        _check(is_decimal(mx), "max is decimal without leading zeros")
        hz = _at_most_one(ev, "horizon")
        if hz is not None:
            _check(len(hz) >= 1 and is_decimal(hz[0]), "horizon is decimal without leading zeros")
        prices = []
        for p in _values(ev, "price", 4):
            _check(is_decimal(p[0]), "price amount is a decimal integer")
            prices.append(Price(int(p[0]), p[1], p[2], _zbit(p[3], "price Z-bit")))
        return cls(d, tuple(algs), int(mx), tuple(prices), ev.content, _Meta(ev.pubkey, ev.created_at, ev.id), expiration(ev),
                   int(hz[0]) if hz else None)

    @property
    def address(self) -> str:
        return _address(PROVIDER_KIND, self.meta, self.d)


# ------------------------------------------------------------------------------------------------ NSP


@dataclass(frozen=True)
class Nsp:
    """An NSP announcement (``kind:31725``): serves block templates for chains (SNP-07)."""

    d: str
    chains: tuple[str, ...]
    algorithms: tuple[str, ...]
    url: str
    fee_ppm: Optional[int] = None
    content: str = ""
    meta: _Meta = field(default_factory=_Meta, compare=False)
    expiration: Optional[int] = None  # Unix seconds; None ⇒ never

    def __post_init__(self) -> None:
        _check_expiration(self.expiration)
        object.__setattr__(self, "chains", tuple(self.chains))
        object.__setattr__(self, "algorithms", tuple(self.algorithms))
        _check(len(self.chains) >= 1, "at least one c tag")
        _check(all(is_chain_id(c) for c in self.chains), "c is a chain genesis id (64 lowercase hex)")
        _check(len(self.algorithms) >= 1, "at least one g tag")
        _check(all(a in snp02.AUX_ALGORITHMS for a in self.algorithms), "g is an SNP-02 algorithm")
        _check(is_https_url(self.url), "url is an https URL with no trailing slash")
        if self.fee_ppm is not None:
            _check(isinstance(self.fee_ppm, int) and 0 <= self.fee_ppm <= 1_000_000, "fee is 0..1000000 parts per million")

    @property
    def fee(self) -> int:
        """The fee in parts per million; absent ⇒ 0."""
        return self.fee_ppm or 0

    def tags(self) -> list[list[str]]:
        t = [["d", self.d]] + [["c", c] for c in self.chains] + [["g", a] for a in self.algorithms] + [["url", self.url]]
        if self.fee_ppm is not None:
            t.append(["fee", str(self.fee_ppm)])
        return _with_expiration(t, self.expiration)

    def is_expired(self, now: int) -> bool:
        """Whether the announcement is expired at ``now``, Unix seconds."""
        return _expired(self.expiration, now)

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        return sign_event(sk, NSP_KIND, self.tags(), self.content, created_at)

    @classmethod
    def from_event(cls, ev: Event) -> "Nsp":
        _signed(ev, NSP_KIND)
        d = _one(ev, "d")[0]
        chains = [c[0] for c in _values(ev, "c", 1, at_least=1)]
        algs = [g[0] for g in _values(ev, "g", 1, at_least=1)]
        url = _one(ev, "url")[0]
        fee = _at_most_one(ev, "fee")
        if fee is not None:
            _check(len(fee) >= 1 and is_decimal(fee[0]), "fee is decimal without leading zeros")
        return cls(d, tuple(chains), tuple(algs), url, int(fee[0]) if fee else None, ev.content, _Meta(ev.pubkey, ev.created_at, ev.id), expiration(ev))

    @property
    def address(self) -> str:
        return _address(NSP_KIND, self.meta, self.d)


# ------------------------------------------------------------------------------------------------ pay


@dataclass(frozen=True)
class Destination:
    """``["pay", method, destination]``."""

    method: str
    destination: str

    def __post_init__(self) -> None:
        _check(self.method in PAY_METHODS, "pay method is lightning or onchain")
        _check(not is_secret_destination(self.destination), "a destination carrying a secret must not be announced")
        if self.method == "lightning":
            _check(is_lightning_destination(self.destination), "a lightning destination is a Lightning address or LNURL")
        else:
            _check(isinstance(self.destination, str) and self.destination != "", "an onchain destination is an address")


class Due(str, Enum):
    """What a payer does with a payment to a pay announcement, by its ``min`` (SNP-03 §Pay)."""

    PAY = "pay"  # the payment reaches min, or there is none
    CARRY = "carry"  # below min: carried over to the next payment
    NONE = "none"  # min in a unit the payer cannot compare: it does not pay by this announcement


_MSAT_PER = {"sat": 1000, "msat": 1}


@dataclass(frozen=True)
class Pay:
    """A pay announcement (``kind:31726``): where its author is paid, for one chain or over Lightning."""

    d: str
    destinations: tuple[Destination, ...]
    min: Optional[tuple[int, str]] = None
    relays: tuple[str, ...] = ()
    content: str = ""
    meta: _Meta = field(default_factory=_Meta, compare=False)
    expiration: Optional[int] = None  # Unix seconds; None ⇒ never

    def __post_init__(self) -> None:
        _check_expiration(self.expiration)
        object.__setattr__(self, "destinations", tuple(self.destinations))
        object.__setattr__(self, "relays", tuple(self.relays))
        _check(self.d == LIGHTNING or is_chain_id(self.d), "d is a chain genesis id or lightning")
        _check(len(self.destinations) >= 1, "at least one pay tag")
        if self.d == LIGHTNING:
            _check(all(x.method == "lightning" for x in self.destinations), "a lightning announcement pays over lightning only")
        if self.min is not None:
            _check(isinstance(self.min[0], int) and self.min[0] >= 0 and bool(self.min[1]), "min is an amount and a unit")
        check_relays(self.relays)

    @property
    def is_lightning(self) -> bool:
        return self.d == LIGHTNING

    def due(self, amount: int, unit: str) -> "Due":
        """What a payer does with a payment of ``amount`` in ``unit`` (SNP-03 §Pay): ``min`` is compared only in the
        same unit, or between ``sat`` and ``msat`` (1 sat = 1000 msat); a ``min`` in any other unit is
        :attr:`Due.NONE` — the payer does not pay by this announcement. Units are compared exactly (``SAT`` is not
        ``sat``). A negative amount is no payment: :attr:`Due.NONE`."""
        if amount < 0:
            return Due.NONE
        if self.min is None:
            return Due.PAY
        m, u = self.min
        a = amount
        if u != unit:
            if u not in _MSAT_PER or unit not in _MSAT_PER:
                return Due.NONE
            m, a = m * _MSAT_PER[u], amount * _MSAT_PER[unit]
        return Due.CARRY if a < m else Due.PAY

    def tags(self) -> list[list[str]]:
        t = [["d", self.d]] + [["pay", x.method, x.destination] for x in self.destinations]
        if self.min is not None:
            t.append(["min", str(self.min[0]), self.min[1]])
        return _with_expiration(t + [["relay", r] for r in self.relays], self.expiration)

    def is_expired(self, now: int) -> bool:
        """Whether the announcement is expired at ``now``, Unix seconds."""
        return _expired(self.expiration, now)

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        return sign_event(sk, PAY_KIND, self.tags(), self.content, created_at)

    @classmethod
    def from_event(cls, ev: Event) -> "Pay":
        _signed(ev, PAY_KIND)
        d = _one(ev, "d")[0]
        dests = tuple(Destination(p[0], p[1]) for p in _values(ev, "pay", 2, at_least=1))
        mn = _at_most_one(ev, "min")
        if mn is not None:
            _check(len(mn) >= 2 and is_decimal(mn[0]), "min is a decimal amount and a unit")
        relays = tuple(r[0] for r in _values(ev, "relay", 1))
        return cls(d, dests, (int(mn[0]), mn[1]) if mn else None, relays, ev.content, _Meta(ev.pubkey, ev.created_at, ev.id), expiration(ev))

    @property
    def address(self) -> str:
        return _address(PAY_KIND, self.meta, self.d)


# ------------------------------------------------------------------------------------------------ addressing, lookup


def _address(kind: int, meta: _Meta, d: str) -> str:
    if meta.pubkey is None:
        raise AnnouncementError("an address needs the author (parse the announcement from its event)")
    return f"{kind}:{meta.pubkey}:{d}"


def address(ev: Event) -> str:
    """``<kind>:<pubkey>:<d>`` of an addressable event."""
    d = ev.first("d")
    _check(d is not None, "no d tag")
    return f"{ev.kind}:{ev.pubkey}:{d}"


A = TypeVar("A", Provider, Nsp, Pay)


def latest(items: Iterable[A]) -> list[A]:
    """Keep the newest version per address (NIP-01: latest ``created_at``, ties to the lowest id) among parsed
    announcements. It cannot see versions that did not parse: to find the announcement at an address — where an
    invalid newest version leaves none — use :func:`current_announcement` on the events."""
    best: dict[str, A] = {}
    for a in items:
        k = a.address
        cur = best.get(k)
        if cur is None or (a.meta.created_at or 0, _neg(a.meta.event_id)) > (cur.meta.created_at or 0, _neg(cur.meta.event_id)):
            best[k] = a
    return list(best.values())


def _neg(eid: Optional[str]) -> tuple[int, ...]:
    return tuple(-ord(c) for c in (eid or ""))


def provider_filter(algorithm: str) -> dict:
    return {"kinds": [PROVIDER_KIND], "#g": [algorithm]}


def nsp_filter(chain: str) -> dict:
    return {"kinds": [NSP_KIND], "#c": [chain]}


def pay_filter(identity: str, chain: Optional[str] = None) -> dict:
    return {"kinds": [PAY_KIND], "authors": [identity], "#d": ([chain] if chain else []) + [LIGHTNING]}


Announcement = Union[Provider, Nsp, Pay]


def is_version(ev: Event, addr: str) -> bool:
    """Whether ``ev`` is a version of the announcement at ``addr`` (SNP-03 §Common rules): an event of its kind, by
    its author, whose first ``d`` value is its ``d`` (empty without one, as NIP-01), with a valid id and signature.
    Any other event — a forged one above all — is no version: it can neither replace nor void the announcement."""
    d = next(((t[1] if len(t) > 1 else "") for t in ev.tags if t and t[0] == "d"), "")
    return f"{ev.kind}:{ev.pubkey}:{d}" == addr and verify_event(ev)


def newest_version(events: Iterable[Event], addr: str) -> Optional[Event]:
    """The version that is the announcement at ``addr``: of the versions among ``events`` (:func:`is_version`), the
    one with the greatest ``created_at``, then the lowest id; None when there is none. It is the announcement whether
    or not it is valid: see :func:`current_announcement`."""
    best: Optional[Event] = None
    for ev in events:
        if is_version(ev, addr) and (best is None or (ev.created_at, _neg(ev.id)) > (best.created_at, _neg(best.id))):
            best = ev
    return best


def parse_announcement(ev: Event) -> Announcement:
    """Validate a signed announcement by its kind (:class:`Provider`, :class:`Nsp` or :class:`Pay`). Raises
    :class:`AnnouncementError`."""
    kinds: dict[int, type[Announcement]] = {PROVIDER_KIND: Provider, NSP_KIND: Nsp, PAY_KIND: Pay}
    cls = kinds.get(ev.kind)
    if cls is None:
        raise AnnouncementError(f"kind {ev.kind} is not an announcement")
    return cls.from_event(ev)


def current_announcement(events: Iterable[Event], addr: str) -> Optional[Announcement]:
    """The announcement at ``addr``: its :func:`newest_version` parsed; None when ``events`` hold no version. When the
    newest version breaks a rule of its kind the address has no valid announcement: :class:`AnnouncementError` is
    raised, and no older version is used in its place. Withdrawal and expiration are separate checks
    (:func:`is_live`)."""
    ev = newest_version(events, addr)
    return None if ev is None else parse_announcement(ev)


def choose_destination(
    events: Iterable[Event], identity: str, supported: Collection[str], chain: Optional[str] = None
) -> Optional[tuple[Pay, Destination]]:
    """Where a payer pays ``identity``, from the pay announcement events it holds: for work on ``chain``, that chain's
    announcement first, then the ``lightning`` one; for anything not tied to a chain, the ``lightning`` one. Each is
    the address's :func:`current_announcement` — events by another key or forged are no version, and an address
    whose newest version is invalid has none (no older version stands in). In each, the first destination whose
    method the payer supports."""
    held = list(events)
    for d in ([chain] if chain else []) + [LIGHTNING]:
        try:
            a = current_announcement(held, f"{PAY_KIND}:{identity}:{d}")
        except AnnouncementError:
            continue
        if not isinstance(a, Pay):
            continue
        for x in a.destinations:
            if x.method in supported:
                return a, x
    return None


# ------------------------------------------------------------------------------------------------ withdrawal


def is_announcement_kind(kind: int) -> bool:
    """Whether ``kind`` is one of the SNP-03 announcement kinds."""
    return kind in (PROVIDER_KIND, NSP_KIND, PAY_KIND)


def _own_announcement(a: str, pubkey: str) -> bool:
    """Whether ``a`` is the address ``<kind>:<pubkey>:<d>`` of an announcement of ``pubkey`` (``d`` may hold colons)."""
    parts = a.split(":", 2)
    return len(parts) == 3 and is_decimal(parts[0]) and is_announcement_kind(int(parts[0])) and parts[1] == pubkey


@dataclass(frozen=True)
class Withdrawal:
    """A withdrawal (SNP-03 §Withdrawal): a NIP-09 deletion (``kind:5``) whose ``a`` tags name announcements of its
    author. It withdraws every version of each address whose ``created_at`` is at most its own."""

    addresses: tuple[str, ...]
    content: str = ""
    meta: _Meta = field(default_factory=_Meta, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "addresses", tuple(self.addresses))

    def tags(self) -> list[list[str]]:
        """An ``a`` tag per address, then a ``k`` tag per kind they name (NIP-09)."""
        kinds = list(dict.fromkeys(a.split(":", 1)[0] for a in self.addresses))
        return [["a", a] for a in self.addresses] + [["k", k] for k in kinds]

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        """Sign the deletion; every address must be an announcement of ``sk``'s key, and there must be one."""
        pk = secp256k1.xonly_public_key(sk).hex()
        _check(len(self.addresses) >= 1 and all(_own_announcement(a, pk) for a in self.addresses), "a withdrawal names announcements of its own key")
        return sign_event(sk, DELETION_KIND, self.tags(), self.content, created_at)

    @classmethod
    def from_event(cls, ev: Event) -> "Withdrawal":
        """Read a signed ``kind:5`` event. Its addresses are those of its ``a`` tags naming an announcement of its own
        key, deduplicated, in order; any other tag, and an ``a`` tag naming anything else, withdraws nothing (so
        ``addresses`` may be empty)."""
        _signed(ev, DELETION_KIND)
        addrs = dict.fromkeys(t[0] for t in ev.all("a") if len(t) >= 1 and _own_announcement(t[0], ev.pubkey))
        return cls(tuple(addrs), ev.content, _Meta(ev.pubkey, ev.created_at, ev.id))

    def withdraws(self, address: str, created_at: int) -> bool:
        """Whether this withdraws the version of ``address`` created at ``created_at``."""
        return self.meta.created_at is not None and created_at <= self.meta.created_at and address in self.addresses


def is_withdrawn(ev: Event, deletions: Iterable[Event]) -> bool:
    """Whether any of ``deletions`` withdraws the announcement ``ev`` (SNP-03 §Withdrawal). A deletion that is not a
    validly signed ``kind:5`` event is ignored."""
    a = address(ev)
    for d in deletions:
        try:
            w = Withdrawal.from_event(d)
        except AnnouncementError:
            continue
        if w.withdraws(a, ev.created_at):
            return True
    return False


def is_live(ev: Event, deletions: Iterable[Event], now: int) -> bool:
    """Whether a client still lists the announcement ``ev`` at ``now``: neither withdrawn by any of ``deletions`` nor
    expired. An announcement with a malformed ``expiration`` is broken, so not live; the rest of ``ev`` is not checked
    (parse it with ``from_event`` first)."""
    try:
        at = expiration(ev)
    except AnnouncementError:
        return False
    return not _expired(at, now) and not is_withdrawn(ev, deletions)
