"""SNP-06 Mining Providers over relays: the ``kind:1724`` order, ``1725`` quote and ``1731`` status rumors, the
provider's order book, the customer's view of an order, and the delivery checks.

Every message is a rumor sent as a NIP-59 gift wrap to the recipient's ``kind:10050`` inbox relays (use
:mod:`.giftwrap`; :func:`send` carries the rumor's ``expiration`` on the wrap). This module builds and parses the
rumors and decides what each side does with them.

* :class:`Order`, :class:`Quote`, :class:`Status` — build (``rumor``) and parse (``from_rumor``) the three rumors;
  :meth:`Status.rumors` splits a status too large for a relay into parts.
* :class:`Terms` — what a provider announcement (SNP-03) offers; :func:`cost` the price cap of an order.
* :func:`decide` — pure: what a provider does with one received order rumor (drop, repeat, refuse, quote, take).
* :class:`Provider` — the provider's order book: orders, quotes, payments, mining, stops, expiry, forgetting; every
  input returns the messages to send.
* :func:`check_quote` — the customer's checks before paying a quote; :class:`Customer` — the customer's view of one
  order (quote, payment, statuses, delivered notes).
* :class:`Delivery` — the delivery checks on the notes an order delivers (§Checking a delivery).
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum, IntEnum
from typing import Callable, Iterable, Literal, Mapping, MutableSet, Optional, Protocol, Union

from . import giftwrap, secp256k1, snp01, snp02, snp03, snp05
from .errors import SharenoteError
from .nostr import Event, event_id, is_hex64, is_lower_hex
from .snp01 import Note, NoteKey, Registry, ZBit

__all__ = [
    "ORDER_KIND",
    "QUOTE_KIND",
    "STATUS_KIND",
    "MAX_BINDING",
    "MAX_NUMBER",
    "MAX_RELAYS",
    "KEEP",
    "KEEP_REFUSED",
    "parse_number",
    "expiration",
    "Reason",
    "REFUSALS",
    "State",
    "FINAL",
    "Terms",
    "TermsVersionError",
    "cost",
    "OrderDropped",
    "OrderRefused",
    "Order",
    "Quote",
    "InvalidQuote",
    "QuoteReason",
    "QuoteRejected",
    "cap_msat",
    "invoice_within",
    "check_quote",
    "Status",
    "InvalidStatus",
    "StatusMergeError",
    "StatusTooLarge",
    "Message",
    "Action",
    "Decision",
    "decide",
    "Entry",
    "InvoiceError",
    "ProviderStore",
    "MemoryProviderStore",
    "Provider",
    "Phase",
    "FILLED",
    "NoteResult",
    "StatusResult",
    "Customer",
    "DeliveryCheck",
    "CheckedNote",
    "CheckedStore",
    "CustomerStore",
    "MemoryCustomerStore",
    "Delivery",
    "send",
    "send_with",
]

ORDER_KIND, QUOTE_KIND, STATUS_KIND = 1724, 1725, 1731
MAX_BINDING = 1024
"""The largest binding an order may ask for, in bytes."""
MAX_NUMBER = 2**53 - 1
"""The largest ``count``, ``expiration`` or ``part`` number: exact in every common integer type."""
KEEP = 30 * 86400
"""How long, in seconds, a provider keeps a quoted or queued order after it is done or failed, at least."""
KEEP_REFUSED = 600
"""How long, in seconds, a provider keeps a refused order at most (or until its expiration, if sooner)."""
MAX_RELAYS = snp03.MAX_RELAYS
"""The most ``relay`` tags an order may carry, as for an SNP-03 pay announcement and an SNP-04 offer."""


def parse_number(s: object) -> Optional[int]:
    """A ``count``, ``expiration`` or ``part`` value: a decimal without sign or leading zeros, at most
    :data:`MAX_NUMBER`; else None."""
    if not isinstance(s, str) or not snp03.is_decimal(s) or len(s) > 16:  # 2^53 - 1 has 16 digits
        return None
    n = int(s)
    return n if n <= MAX_NUMBER else None


def _one(r: Event, name: str) -> Optional[str]:
    """The value of the only ``name`` tag; None for none, several, or one without a value."""
    vals = r.all(name)
    return vals[0][0] if len(vals) == 1 and vals[0] else None


def expiration(r: Event) -> Optional[int]:
    """A rumor's ``expiration``: exactly one tag, a valid number (:func:`parse_number`); else None."""
    return parse_number(_one(r, "expiration"))


def _rumor_id(r: Event) -> str:
    return event_id(r.pubkey, r.created_at, r.kind, r.tags, r.content)


class Reason(str, Enum):
    """The reason of a failed status: the refusals of §The order, in the order they are checked, then ``unpaid``,
    ``stopped`` and ``unavailable``."""

    INVALID_TAG = "invalid-tag"
    UNKNOWN_SERVICE = "unknown-service"
    UNKNOWN_ALGORITHM = "unknown-algorithm"
    Z_TOO_LARGE = "z-too-large"
    COUNT_OUT_OF_RANGE = "count-out-of-range"
    INVALID_IDENTITY = "invalid-identity"
    INVALID_BINDING = "invalid-binding"
    INVALID_RELAYS = "invalid-relays"
    OVER_LIMIT = "over-limit"
    BUSY = "busy"
    UNPAID = "unpaid"
    STOPPED = "stopped"
    UNAVAILABLE = "unavailable"


REFUSALS = tuple(Reason)[:10]


class State(str, Enum):
    QUEUED = "queued"  # taken — paid, or nothing was due — and waiting for hashrate
    MINING = "mining"  # being mined
    DONE = "done"  # count notes delivered
    FAILED = "failed"  # not taken, unpaid, or stopped

    @property
    def final(self) -> bool:
        return self in FINAL


FINAL = frozenset({State.DONE, State.FAILED})


# ------------------------------------------------------------------------------------------------ terms, cost


def cost(amount: int, count: int, z: ZBit, price_z: ZBit) -> int:
    """⌈amount · count · w(z) / w(price Z-bit)⌉: the most an order of ``count`` notes of ``z`` may cost under a price
    of ``amount`` per note of ``price_z``, exactly."""
    return -(-(amount * count * z.weight) // price_z.weight)


@dataclass(frozen=True)
class Terms:
    """What a provider announces for one service (SNP-03 ``kind:31724``): the largest Z-bit per algorithm, the most
    notes per order, optionally a price per algorithm, and the ``horizon``: how far ahead of its receipt an order's
    expiration may be, in seconds.

    ``version`` is the id of the announcement version the terms are read from and ``address`` its address
    ``31724:<provider>:<d>``; :meth:`of` sets both. An order relies on one version, its ``e`` and ``a``: a customer
    checks its quotes against that version's terms only, so :class:`Customer` and :func:`check_quote` refuse terms of
    another (:meth:`for_order`). A provider's own terms need neither."""

    largest: Mapping[str, ZBit]
    max_notes: int
    prices: Mapping[str, snp03.Price] = field(default_factory=dict)
    horizon: int = snp03.DEFAULT_HORIZON
    version: str = ""
    address: str = ""

    @classmethod
    def of(cls, p: snp03.Provider) -> "Terms":
        """The terms of a parsed provider announcement (:meth:`.snp03.Provider.from_event`), with its version and
        address."""
        return cls(dict(p.algorithms), p.max_notes, {pr.algorithm: pr for pr in p.prices}, p.effective_horizon,
                   p.meta.event_id or "", p.address if p.meta.pubkey else "")

    def for_order(self, order: "Order") -> None:
        """Raise :class:`TermsVersionError` unless the terms are those of the announcement version ``order`` names:
        ``version`` is its ``e`` and ``address`` its ``a``."""
        if self.version != order.version or self.address != order.service:
            raise TermsVersionError(
                f"terms of {self.version!r} at {self.address!r}, the order names {order.version!r} at {order.service!r}")

    def cap(self, order: "Order") -> Optional[tuple[int, str]]:
        """The order's cost cap and its unit, or None when its algorithm is not priced (the price is then whatever
        the provider's invoice asks)."""
        p = self.prices.get(order.g)
        return None if p is None else (cost(p.amount, order.count, order.z, p.zbit), p.unit)


class TermsVersionError(SharenoteError):
    """Terms that are not those of the announcement version an order names (its ``e`` and ``a``)."""


# ------------------------------------------------------------------------------------------------ the order


class OrderDropped(SharenoteError):
    """A rumor the provider drops without answer: another kind, or not exactly one valid ``expiration``."""


class OrderRefused(SharenoteError):
    """An order the provider refuses, answered with a ``failed`` status carrying :attr:`reason`."""

    def __init__(self, reason: Reason, detail: str):
        super().__init__(f"{reason.value}: {detail}")
        self.reason = reason


@dataclass(frozen=True)
class Order:
    """An order (``kind:1724``) from the ordering key ``customer`` to the provider of ``service``.

    ``service`` is the address ``31724:<provider>:<d>`` of the announcement ordered from, ``version`` the id of the
    announcement version relied on. ``binding`` is None for unbound notes (no ``b`` tag); an empty string is an
    empty ``b`` tag, which :meth:`validate` refuses. :attr:`id` is the rumor id that names the order.
    """

    customer: str
    created_at: int
    service: str
    version: str
    g: str
    z: ZBit
    identity: str
    count: int
    expiration: int
    binding: Optional[str] = None
    relays: tuple[str, ...] = ()
    rumor_id: Optional[str] = field(default=None, compare=False, repr=False)  # set by from_rumor

    def __post_init__(self) -> None:
        object.__setattr__(self, "relays", tuple(self.relays))

    def tags(self) -> list[list[str]]:
        t = [["a", self.service], ["e", self.version], ["g", self.g], ["z", str(self.z)], ["identity", self.identity]]
        if self.binding is not None:
            t.append(["b", self.binding])
        t.append(["count", str(self.count)])
        t += [["relay", r] for r in self.relays]
        return t + [["expiration", str(self.expiration)]]

    def rumor(self) -> Event:
        return giftwrap.rumor(self.customer, ORDER_KIND, self.tags(), "", self.created_at)

    @property
    def id(self) -> str:
        """The order's rumor id: it names the order, its quote and its statuses."""
        return self.rumor_id if self.rumor_id is not None else self.rumor().id

    @property
    def provider(self) -> Optional[str]:
        """The provider key of the service ordered from, or None when ``service`` is not a provider address."""
        a = self.service.split(":", 2)
        return a[1] if len(a) == 3 and a[0] == str(snp03.PROVIDER_KIND) and is_hex64(a[1]) else None

    @classmethod
    def from_rumor(cls, r: Event) -> "Order":
        """Read an order rumor (SNP-06 §The order, check 1). Raises :class:`OrderDropped` for another kind or without
        exactly one valid ``expiration``, :class:`OrderRefused` ``invalid-tag`` unless it has exactly one each of
        ``a``, ``e``, ``g``, ``z``, ``identity`` and ``count`` and at most one ``b``, each with a value, ``e`` 64
        lowercase hex, ``z`` a Z-bit and ``count`` a number. The other tags are read as given: :meth:`validate`
        checks them."""
        if r.kind != ORDER_KIND:
            raise OrderDropped(f"not kind {ORDER_KIND}")
        exp = expiration(r)
        if exp is None:
            raise OrderDropped("not exactly one expiration, a decimal of at most 2^53 - 1")
        def required(name: str) -> str:
            v = _one(r, name)
            if v is None:
                raise OrderRefused(Reason.INVALID_TAG, f"not exactly one {name} with a value")
            return v

        a, e, g, zs, identity, cs = (required(k) for k in ("a", "e", "g", "z", "identity", "count"))
        bs = r.all("b")
        if len(bs) > 1 or (bs and not bs[0]):
            raise OrderRefused(Reason.INVALID_TAG, "more than one b, or b without a value")
        if not is_hex64(e):
            raise OrderRefused(Reason.INVALID_TAG, "e is not 64 lowercase hex")
        try:
            z = ZBit.parse(zs)
        except ValueError:
            raise OrderRefused(Reason.INVALID_TAG, f"z {zs!r} is not a Z-bit") from None
        count = parse_number(cs)
        if count is None:
            raise OrderRefused(Reason.INVALID_TAG, f"count {cs!r} is not a decimal of at most 2^53 - 1")
        relays = tuple(v[0] if v else "" for v in r.all("relay"))
        return cls(r.pubkey, r.created_at, a, e, g, z, identity, count, exp, bs[0][0] if bs else None, relays, _rumor_id(r))

    def validate(self, provider: str, services: Mapping[str, Terms]) -> None:
        """Checks 2–8 of SNP-06 §The order for the provider key ``provider`` running ``services`` (its live ones, by
        ``d``): service, algorithm, Z-bit, count, identity, binding, relays. Raises :class:`OrderRefused`."""
        a = self.service.split(":", 2)
        if len(a) != 3 or a[0] != str(snp03.PROVIDER_KIND) or a[1] != provider or a[2] not in services:
            raise OrderRefused(Reason.UNKNOWN_SERVICE, f"{self.service!r} is not a service of this provider")
        self.check_terms(services[a[2]])

    def check_terms(self, t: Terms) -> None:
        """Checks 3–8 of SNP-06 §The order against one service's terms. Raises :class:`OrderRefused`."""
        largest = t.largest.get(self.g)
        if largest is None:
            raise OrderRefused(Reason.UNKNOWN_ALGORITHM, f"algorithm {self.g!r} is not announced")
        if self.z.target < largest.target:  # Z-bits compare by target
            raise OrderRefused(Reason.Z_TOO_LARGE, f"z {self.z} is larger than the announced {largest}")
        if not 1 <= self.count <= t.max_notes:
            raise OrderRefused(Reason.COUNT_OUT_OF_RANGE, f"count {self.count} is not in 1..{t.max_notes}")
        if self.identity_key() is None:
            raise OrderRefused(Reason.INVALID_IDENTITY, "identity is not a BIP-340 x-only key in 64 lowercase hex")
        if self.binding_bytes() is None:
            raise OrderRefused(Reason.INVALID_BINDING, f"binding is not lowercase hex of even length, 1 to {MAX_BINDING} bytes")
        if len(self.relays) > MAX_RELAYS:
            raise OrderRefused(Reason.INVALID_RELAYS, f"more than {MAX_RELAYS} relay tags")
        for u in self.relays:
            if not snp03.is_relay_url(u):
                raise OrderRefused(Reason.INVALID_RELAYS, f"relay {u!r} is not a wss:// URL")

    def identity_key(self) -> Optional[bytes]:
        """The identity as 32 bytes, or None when it is not a valid x-only key in 64 lowercase hex."""
        if not is_hex64(self.identity):
            return None
        k = bytes.fromhex(self.identity)
        return k if secp256k1.is_valid_xonly(k) else None

    def binding_bytes(self) -> Optional[bytes]:
        """The binding: ``b""`` for an unbound order, else 1 to :data:`MAX_BINDING` bytes; None when invalid."""
        if self.binding is None:
            return b""
        if self.binding == "" or not is_lower_hex(self.binding) or len(self.binding) > 2 * MAX_BINDING:
            return None
        return bytes.fromhex(self.binding)


# ------------------------------------------------------------------------------------------------ quotes


class InvalidQuote(SharenoteError):
    """Not a valid quote rumor."""


@dataclass(frozen=True)
class Quote:
    """A quote (``kind:1725``): the provider's one quote for the order ``order`` (its id), a BOLT11 invoice and the
    quote's expiration."""

    provider: str
    created_at: int
    order: str
    invoice: str
    expiration: int

    def tags(self) -> list[list[str]]:
        return [["e", self.order], ["invoice", self.invoice], ["expiration", str(self.expiration)]]

    def rumor(self) -> Event:
        return giftwrap.rumor(self.provider, QUOTE_KIND, self.tags(), "", self.created_at)

    @classmethod
    def from_rumor(cls, r: Event) -> "Quote":
        """Read a quote rumor: exactly one ``e`` (64 lowercase hex), one non-empty ``invoice`` and one valid
        ``expiration``. Raises :class:`InvalidQuote`."""
        e, inv, exp = _one(r, "e"), _one(r, "invoice"), expiration(r)
        if r.kind != QUOTE_KIND or e is None or not is_hex64(e) or not inv or exp is None:
            raise InvalidQuote("a quote has one e, one invoice and one valid expiration")
        return cls(r.pubkey, r.created_at, e, inv, exp)


class QuoteReason(str, Enum):
    """Why the customer does not pay a quote, in the order :func:`check_quote` checks."""

    NOT_FOR_ORDER = "not-for-order"  # another author, or naming another order: dropped
    INVALID = "invalid"  # not a valid quote rumor
    PAID_BEFORE = "paid-before"  # a quote was paid for this order, or it is taken
    EXPIRING = "expiring"  # within the margin of, or past, its expiration
    INVOICE = "invoice"  # no amount, another network, malformed, or expiring after the quote
    UNIT = "unit"  # priced in a unit other than sat or msat
    OVER_CAP = "over-cap"  # more than the announced cap


class QuoteRejected(SharenoteError):
    """A quote the customer does not pay (SNP-06 §Paying, step 2)."""

    def __init__(self, reason: QuoteReason):
        super().__init__(f"quote not paid: {reason.value}")
        self.reason = reason


def cap_msat(terms: Terms, order: Order) -> Optional[int]:
    """The order's cap in millisatoshi under ``terms`` (the version the order names), or None when they do not
    price its algorithm. Raises :class:`QuoteRejected` ``unit`` for a price in a unit other than sat or msat."""
    c = terms.cap(order)
    if c is None:
        return None
    amount, unit = c
    if unit == "sat":
        return amount * 1000
    if unit == "msat":
        return amount
    raise QuoteRejected(QuoteReason.UNIT)


def invoice_within(invoice: str, expiration: int) -> bool:
    """SNP-06 §Paying, step 1: the invoice is in BOLT11 form and its own expiry is at most ``expiration``, the
    quote's."""
    e = snp05.invoice_expiry(invoice)
    return e is not None and e <= expiration


def check_quote(r: Event, order: Order, terms: Terms, now: int, margin: int, network: str, paid_before: bool) -> Quote:
    """The customer's check of a quote rumor for its order before paying it (SNP-06 §Paying, step 2): from the
    order's provider and naming it; a valid quote; no quote paid for the order before (``paid_before``); not within
    ``margin`` seconds of its expiration, nor past it; an invoice with an amount on ``network`` (a BOLT11 prefix:
    ``lnbc``, ``lntb``, ``lntbs``, ``lnbcrt``), in BOLT11 form and expiring no later than the quote
    (:func:`.snp05.invoice_expiry`); and, when ``terms`` — those of the announcement version the order names
    — price its algorithm, a price in sat or msat and an amount of at most the cap. Returns the quote to pay; raises
    :class:`QuoteRejected`, or first :class:`TermsVersionError` for terms of another version than the order names
    (:meth:`Terms.for_order`)."""
    terms.for_order(order)
    if r.kind != QUOTE_KIND or r.pubkey != order.provider or _one(r, "e") != order.id:
        raise QuoteRejected(QuoteReason.NOT_FOR_ORDER)
    try:
        q = Quote.from_rumor(r)
    except InvalidQuote:
        raise QuoteRejected(QuoteReason.INVALID) from None
    if paid_before:
        raise QuoteRejected(QuoteReason.PAID_BEFORE)
    if now + margin >= q.expiration:
        raise QuoteRejected(QuoteReason.EXPIRING)
    msat = snp05.invoice_amount_msat(q.invoice, network[2:]) if network.startswith("ln") else None
    if msat is None or not invoice_within(q.invoice, q.expiration):
        raise QuoteRejected(QuoteReason.INVOICE)
    ceiling = cap_msat(terms, order)
    if ceiling is not None and msat > ceiling:
        raise QuoteRejected(QuoteReason.OVER_CAP)
    return q


# ------------------------------------------------------------------------------------------------ statuses


class InvalidStatus(SharenoteError):
    """Not a valid status rumor."""


class StatusMergeError(SharenoteError):
    """Statuses that cannot be one (:meth:`Status.merge`): another order, state or reason, or notes with a gap
    between them."""


class StatusTooLarge(SharenoteError):
    """One note alone does not fit the size limit (:meth:`Status.rumors`): no status can carry it."""


@dataclass(frozen=True)
class Status:
    """A status (``kind:1731``): the state of order ``order``, its reason when failed, and the order's notes from index
    ``from_`` on (the ``from`` tag; record hex, in delivery order; 0: every note delivered so far — SNP-06 §Statuses).
    A final status, unsplit or as its first part, has ``from_`` 0. ``part`` is ``(i, n)`` on one of several statuses
    split for size, each part's ``from_`` the index of its own first note."""

    provider: str
    created_at: int
    order: str
    state: State
    reason: Optional[Reason] = None
    notes: tuple[str, ...] = ()
    part: Optional[tuple[int, int]] = None
    from_: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "notes", tuple(self.notes))

    @property
    def end(self) -> int:
        """The index after the status's last note: ``from_`` plus its notes."""
        return self.from_ + len(self.notes)

    def merge(self, later: "Status") -> "Status":
        """The status that replaces this one, not yet sent, and the ``later`` status of the same order in the same
        state (SNP-06 §Statuses): it lists every note either lists — from the smaller ``from_`` to the larger end, a
        note listed by both taken from ``later`` — so it lists every note this one listed. ``later``'s provider and
        time are kept; it is unsplit. Raises :class:`StatusMergeError` for another order, state or reason, or notes
        with a gap between them."""
        if (self.order, self.state, self.reason, self.provider) != (later.order, later.state, later.reason, later.provider) \
                or max(self.from_, later.from_) > min(self.end, later.end):
            raise StatusMergeError("the statuses do not merge")
        start, stop = min(self.from_, later.from_), max(self.end, later.end)
        notes = tuple(later.notes[i - later.from_] if later.from_ <= i < later.end else self.notes[i - self.from_]
                      for i in range(start, stop))
        return replace(later, notes=notes, part=None, from_=start)

    def tags(self) -> list[list[str]]:
        t = [["e", self.order], ["state", self.state.value]]
        if self.reason is not None:
            t.append(["reason", self.reason.value])
        t += [["note", n] for n in self.notes]
        if self.from_:
            t.append(["from", str(self.from_)])
        if self.part is not None:
            t.append(["part", str(self.part[0]), str(self.part[1])])
        return t

    def rumor(self) -> Event:
        return giftwrap.rumor(self.provider, STATUS_KIND, self.tags(), "", self.created_at)

    def rumors(self, max_bytes: Optional[int] = None) -> list[Event]:
        """The status as rumors: one when its JSON fits ``max_bytes`` (None: no limit), else parts with the same
        ``e`` and ``state``, the notes in order across them, each with ``["part", i, n]`` and the ``from`` of its own
        first note. Raises :class:`StatusTooLarge` when one note alone does not fit."""
        def size(s: "Status") -> int:
            return len(s.rumor().to_json().encode())

        one = replace(self, part=None)
        if max_bytes is None or size(one) <= max_bytes:
            return [one.rumor()]
        n = len(self.notes)
        groups: list[list[str]] = []
        cur: list[str] = []
        start = self.from_  # the from of the part being filled
        for note in self.notes:
            if size(replace(self, notes=tuple(cur + [note]), from_=start, part=(n, n))) > max_bytes:
                if not cur:
                    raise StatusTooLarge(f"one note does not fit {max_bytes} bytes")
                groups.append(cur)
                start += len(cur)
                cur = [note]
            else:
                cur.append(note)
        groups.append(cur)
        out, start = [], self.from_
        for i, g in enumerate(groups):
            out.append(replace(self, notes=tuple(g), from_=start, part=(i + 1, len(groups))).rumor())
            start += len(g)
        return out

    def records(self) -> list[bytes]:
        return [bytes.fromhex(n) for n in self.notes]

    @classmethod
    def from_rumor(cls, r: Event) -> "Status":
        """Read a status rumor: exactly one ``e`` (64 lowercase hex) and one ``state``; exactly one reason SNP-06
        defines when failed and none otherwise; ``note`` tags of non-empty lowercase hex of even length; at most one
        ``["from", i]``, a number (absent: 0), which is 0 on a final status unsplit or as its first part; at most one
        ``["part", i, n]``, numbers with 1 ≤ i ≤ n. Raises :class:`InvalidStatus`."""
        if r.kind != STATUS_KIND:
            raise InvalidStatus(f"not kind {STATUS_KIND}")
        e, st = _one(r, "e"), _one(r, "state")
        if e is None or not is_hex64(e) or st not in {s.value for s in State}:
            raise InvalidStatus("one e of 64 lowercase hex and one state")
        state = State(st)
        rs = r.all("reason")
        reason = None
        if state is State.FAILED:
            if len(rs) != 1 or not rs[0] or rs[0][0] not in {x.value for x in Reason}:
                raise InvalidStatus("a failed status has one known reason")
            reason = Reason(rs[0][0])
        elif rs:
            raise InvalidStatus("a reason only when failed")
        notes = []
        for t in r.all("note"):
            if not t or not t[0] or not is_lower_hex(t[0]):
                raise InvalidStatus("a note is record hex")
            notes.append(t[0])
        ps = r.all("part")
        part = None
        if len(ps) > 1:
            raise InvalidStatus("at most one part")
        if ps:
            i, n = (parse_number(ps[0][0]), parse_number(ps[0][1])) if len(ps[0]) >= 2 else (None, None)
            if i is None or n is None or not 1 <= i <= n:
                raise InvalidStatus("part i n with 1 <= i <= n")
            part = (i, n)
        fs = r.all("from")
        if len(fs) > 1:
            raise InvalidStatus("at most one from")
        start = 0
        if fs:
            f = parse_number(fs[0][0]) if fs[0] else None
            if f is None:
                raise InvalidStatus("from a number")
            start = f
        if state in (State.DONE, State.FAILED) and start != 0 and (part is None or part[0] == 1):
            raise InvalidStatus("a final status lists every note (from 0)")
        return cls(r.pubkey, r.created_at, e, state, reason, tuple(notes), part, start)


Message = Union[Quote, Status]
"""A rumor a provider sends a customer, gift-wrapped (``message.rumor()``)."""


# ------------------------------------------------------------------------------------------------ the provider


class Action(str, Enum):
    DROP = "drop"  # no answer: another kind, no valid expiration, or received expired and not held
    REPEAT = "repeat"  # the order is held: answer with its latest message
    REFUSE = "refuse"  # answer a failed status with the reason
    QUOTE = "quote"  # taken, a payment due: issue an invoice and answer with the quote
    TAKE = "take"  # taken, nothing due: answer queued


@dataclass(frozen=True)
class Decision:
    """:func:`decide`'s result. ``order`` is set for a refusal past check 1, a quote and a take; ``cap``, in
    ``unit``, when the service prices the order's algorithm. :class:`Provider` sets ``quote_expiration`` on the
    decision it hands its invoice issuer: the invoice must expire no later (SNP-06 §Paying, step 1)."""

    action: Action
    reason: Optional[Reason] = None
    order: Optional[Order] = None
    cap: Optional[int] = None
    unit: Optional[str] = None
    quote_expiration: Optional[int] = None


def decide(
    r: Event,
    now: int,
    pubkey: str,
    services: Mapping[str, Terms],
    held: bool = False,
    open_orders: int = 0,
    max_open: Optional[int] = None,
) -> Decision:
    """What one received rumor does at the provider key ``pubkey`` running ``services`` (by ``d``) — SNP-06 §The
    order, §Expiration, §Answers: ``held`` is whether the provider holds an order with the rumor's id,
    ``open_orders`` how many it has quoted or queued and not ended, ``max_open`` its bound (None: none). Pure."""
    if r.kind != ORDER_KIND:
        return Decision(Action.DROP)
    if held:
        return Decision(Action.REPEAT)
    exp = expiration(r)
    if exp is None or exp <= now:
        return Decision(Action.DROP)
    try:
        o = Order.from_rumor(r)
    except OrderDropped:
        return Decision(Action.DROP)
    except OrderRefused as e:
        return Decision(Action.REFUSE, e.reason)
    try:
        o.validate(pubkey, services)
    except OrderRefused as e:
        return Decision(Action.REFUSE, e.reason, o)
    terms = services[o.service.split(":", 2)[2]]  # validate passed: a service of this provider
    if exp - now > terms.horizon:
        return Decision(Action.REFUSE, Reason.OVER_LIMIT, o)
    if max_open is not None and open_orders >= max_open:
        return Decision(Action.REFUSE, Reason.BUSY, o)
    c = terms.cap(o)
    if c is None:
        return Decision(Action.QUOTE, None, o)
    return Decision(Action.TAKE if c[0] == 0 else Action.QUOTE, None, o, c[0], c[1])


@dataclass
class Entry:
    """The provider's record of one order. ``state`` is None while it is quoted and unpaid; ``order`` is None and
    ``taken`` False for a refused one."""

    id: str
    customer: str
    expiration: int
    arrival: int
    order: Optional[Order] = None
    taken: bool = False
    state: Optional[State] = None
    reason: Optional[Reason] = None
    quote: Optional[Quote] = None
    paid: bool = False
    notes: list[str] = field(default_factory=list)
    ended: Optional[int] = None  # when it became done or failed (a refused order: when it was refused)

    @property
    def open(self) -> bool:
        return self.taken and (self.state is None or not self.state.final)

    def forgettable(self, now: int) -> bool:
        """SNP-06 §Expiration: a refused order once its expiration or :data:`KEEP_REFUSED` after its refusal has come,
        whichever first; a taken one once its expiration has come and it ended at least :data:`KEEP` ago."""
        if not self.taken:
            return min(self.expiration, (self.ended or 0) + KEEP_REFUSED) <= now
        return self.expiration <= now and self.ended is not None and self.ended + KEEP <= now


class ProviderStore(Protocol):
    """Where a :class:`Provider` keeps its order book, so a restarted provider resumes it: every entry, saved after
    each change and deleted when forgotten."""

    def load(self) -> list[Entry]:
        """Every entry held."""
        ...

    def save(self, entry: Entry) -> None:
        """Insert or replace ``entry`` (by its id)."""
        ...

    def delete(self, order_id: str) -> None:
        """Forget the entry of ``order_id``."""
        ...


class MemoryProviderStore:
    """An in-process :class:`ProviderStore`: keeps copies of the entries."""

    def __init__(self) -> None:
        self._entries: dict[str, Entry] = {}

    def load(self) -> list[Entry]:
        return [replace(e, notes=list(e.notes)) for e in self._entries.values()]

    def save(self, entry: Entry) -> None:
        self._entries[entry.id] = replace(entry, notes=list(entry.notes))

    def delete(self, order_id: str) -> None:
        self._entries.pop(order_id, None)


class InvoiceError(SharenoteError):
    """Issuing a quote's invoice failed: the order is neither answered nor held (the customer's resend tries again)."""

    def __init__(self, cause: Exception):
        super().__init__(f"issue an invoice: {cause}")


class Provider:
    """A provider's order book (SNP-06 §The order, §Paying, §Statuses, §Answers).

    ``pubkey`` is the provider key (the author of its announcements, whose ``kind:10050`` inbox receives orders),
    ``services`` the terms of its live announcements by ``d``. ``max_open`` bounds the orders quoted or queued and not
    ended (None: no bound; one more is refused ``busy``), and a quote stays payable ``quote_ttl`` seconds (at least
    1): the invoice the issuer returns must expire no later (its decision carries ``quote_expiration``), else
    :class:`InvoiceError`. ``store`` (default :class:`MemoryProviderStore`) keeps the order book: a provider over a
    store another one used resumes it.

    Every input returns the messages to send, each gift-wrapped to the order's customer. No input but
    :meth:`unpaid` ends an order ``unpaid``: :meth:`expired` lists the quotes that expired unpaid, whose payment the
    caller looks up first. Publish each mined note to the order's relays as ``kind:1723`` too.
    """

    def __init__(
        self,
        pubkey: str,
        services: Mapping[str, Terms],
        max_open: Optional[int] = None,
        quote_ttl: int = 600,
        store: Optional[ProviderStore] = None,
    ):
        if not is_hex64(pubkey) or quote_ttl < 1 or (max_open is not None and max_open < 0):
            raise ValueError("a provider needs a 64-hex pubkey, a quote TTL of at least 1 and max open of at least 0")
        self.pubkey = pubkey
        self.services = dict(services)
        self.max_open = max_open
        self.quote_ttl = quote_ttl
        self.store: ProviderStore = MemoryProviderStore() if store is None else store
        self._orders: dict[str, Entry] = {e.id: e for e in self.store.load()}
        self._arrivals = max((e.arrival for e in self._orders.values()), default=0)

    # -- views
    def get(self, order_id: str) -> Optional[Entry]:
        return self._orders.get(order_id)

    @property
    def open_orders(self) -> int:
        """How many orders are quoted or queued and not ended."""
        return sum(1 for e in self._orders.values() if e.open)

    def _status(self, e: Entry, now: int) -> Status:
        assert e.state is not None
        return Status(self.pubkey, now, e.id, e.state, e.reason, tuple(e.notes))

    def _latest(self, e: Entry, now: int) -> Message:
        """The order's latest message: its quote while unpaid, else its status."""
        if e.quote is not None and not e.paid and e.state is None:
            return e.quote
        return self._status(e, now)

    def _end(self, e: Entry, state: State, now: int, reason: Optional[Reason] = None) -> Status:
        e.state, e.reason, e.ended = state, reason, now
        self.store.save(e)
        return self._status(e, now)

    def _add(self, e: Entry) -> None:
        self._orders[e.id] = e
        self.store.save(e)

    # -- inputs
    @staticmethod
    def _quoted(e: Optional[Entry]) -> bool:
        """Quoted, and not paid or ended."""
        return e is not None and e.quote is not None and not e.paid and e.state is None

    def expired(self, now: int) -> list[str]:
        """The orders whose quote has expired unpaid at ``now``, in arrival order. Nothing ends them: look up each
        one's payment (by its invoice's payment hash), then call :meth:`paid` with its settle time if one was found,
        else :meth:`unpaid` (SNP-06 §Paying, step 4). Until then each stays quoted, counts as open and is answered
        with its quote."""
        return [e.id for e in sorted(self._orders.values(), key=lambda e: e.arrival)
                if self._quoted(e) and e.quote is not None and e.quote.expiration <= now]

    def unpaid(self, order_id: str, now: int) -> list[Message]:
        """End an order whose quote has expired unpaid at ``now`` — its lookup found no payment settled by the quote's
        expiration: ``failed``, ``unpaid``, which is final. Any other order changes nothing."""
        e = self._orders.get(order_id)
        if e is None or not self._quoted(e) or e.quote is None or e.quote.expiration > now:
            return []
        return [self._end(e, State.FAILED, now, Reason.UNPAID)]

    def receive(self, r: Event, now: int, issue: Callable[[Decision], str]) -> list[Message]:
        """A received order rumor (already unwrapped, its seal author checked) at ``now``. When a quote is due,
        ``issue`` makes its invoice; if it raises, :class:`InvoiceError` is raised, nothing is sent and the order is
        not held."""
        oid = _rumor_id(r)
        held = self._orders.get(oid)
        d = decide(r, now, self.pubkey, self.services, held is not None, self.open_orders, self.max_open)
        if d.action is Action.DROP:
            return []
        if d.action is Action.REPEAT:
            assert held is not None
            return [self._latest(held, now)]
        exp = expiration(r)
        assert exp is not None
        e = Entry(oid, r.pubkey, exp, self._arrivals + 1)
        if d.action is Action.REFUSE:
            self._arrivals += 1
            e.state, e.reason, e.ended = State.FAILED, d.reason, now
            self._add(e)
            return [self._status(e, now)]
        e.order, e.taken = d.order, True
        if d.action is Action.TAKE:
            e.state = State.QUEUED
            self._arrivals += 1
            self._add(e)
            return [self._status(e, now)]
        qexp = now + self.quote_ttl
        try:
            invoice = issue(replace(d, quote_expiration=qexp))
            if not invoice_within(invoice, qexp):
                raise SharenoteError("the invoice is not BOLT11 or expires after the quote")
        except Exception as x:
            raise InvoiceError(x) from x
        e.quote = Quote(self.pubkey, now, oid, invoice, qexp)
        self._arrivals += 1
        self._add(e)
        return [e.quote]

    def paid(self, order_id: str, settled_at: int, now: int) -> list[Message]:
        """A payment matched, at ``now``, to the order's invoice (by its payment hash), settled at ``settled_at``: one
        settled at or before the quote's expiration makes the order ``queued``, even when ``now`` is past it (a
        restart, a lookup in flight). A payment settled later, or for an order not quoted, already paid or ended,
        changes nothing (SNP-06 §Paying, step 3)."""
        e = self._orders.get(order_id)
        if e is None or not self._quoted(e) or e.quote is None or settled_at > e.quote.expiration:
            return []
        e.paid, e.state = True, State.QUEUED
        self.store.save(e)
        return [self._status(e, now)]

    def start(self, order_id: str, now: int) -> list[Message]:
        """A queued order starts being mined: ``mining``."""
        e = self._orders.get(order_id)
        if e is None or e.state is not State.QUEUED:
            return []
        e.state = State.MINING
        self.store.save(e)
        return [self._status(e, now)]

    def mined(self, order_id: str, record: bytes, now: int) -> list[Message]:
        """One note mined for an order being mined: its status lists only that note, ``from_`` its index; with
        ``count`` notes it is ``done``, and the done status lists every note (SNP-06 §Statuses). A status not yet sent
        may be replaced by a later one in the same state with :meth:`Status.merge`."""
        e = self._orders.get(order_id)
        if e is None or e.state is not State.MINING or e.order is None:
            return []
        e.notes.append(bytes(record).hex())
        if len(e.notes) >= e.order.count:
            return [self._end(e, State.DONE, now)]
        self.store.save(e)
        start = len(e.notes) - 1
        return [replace(self._status(e, now), notes=tuple(e.notes[start:]), from_=start)]

    def stop(self, order_id: str, reason: Reason, now: int) -> list[Message]:
        """End a taken order that is not ended: ``failed`` with ``stopped`` (by its operator) or ``unavailable``."""
        e = self._orders.get(order_id)
        if e is None or not e.open or reason not in (Reason.STOPPED, Reason.UNAVAILABLE):
            return []
        return [self._end(e, State.FAILED, now, reason)]

    def forget(self, now: int) -> None:
        """Forget every order :meth:`Entry.forgettable` at ``now``: a refused one at its expiration or
        :data:`KEEP_REFUSED` after its refusal, whichever first; a taken one once its expiration has come and it
        ended at least :data:`KEEP` ago. A resend of a forgotten order is checked again."""
        for k, e in list(self._orders.items()):
            if e.forgettable(now):
                del self._orders[k]
                self.store.delete(k)


# ------------------------------------------------------------------------------------------------ delivery


class DeliveryCheck(IntEnum):
    """The delivery checks, in order (SNP-06 §Checking a delivery)."""

    ATTRIBUTED = 1  # SNP-01 record checks 1–5 give ATTRIBUTED
    MATCHES_ORDER = 2  # algorithm, identity and binding equal the order's
    ZBIT = 3  # Z-bit at least the order's z
    NEW = 4  # (algorithm, H) never received before


FILLED: Literal["filled"] = "filled"
"""A note that passes every check after ``count`` notes already passed: not counted."""

NoteResult = Union[DeliveryCheck, Literal["filled"], None]
"""One delivered note's outcome: None when counted, the first failing :class:`DeliveryCheck`, or :data:`FILLED`."""


@dataclass(frozen=True)
class CheckedNote:
    """One delivered record an order's :class:`Delivery` checked, and its result (None: counted)."""

    record: bytes
    result: NoteResult


class CheckedStore(Protocol):
    """Where a :class:`Delivery` keeps the notes it checked per order, so a restarted customer neither checks a note
    twice nor counts one again."""

    def checked(self, order_id: str) -> list[CheckedNote]:
        """The notes checked for ``order_id``, in the order they were checked."""
        ...

    def add_checked(self, order_id: str, note: CheckedNote) -> None:
        """Record one more checked note of ``order_id``."""
        ...


class CustomerStore(CheckedStore, Protocol):
    """Where a :class:`Customer` keeps its view of each order: the checked notes, the phase and how many of its notes
    it holds by index."""

    def phase(self, order_id: str) -> "Optional[tuple[Phase, Optional[Reason]]]":
        """The order's phase and reason, or None before any was set."""
        ...

    def set_phase(self, order_id: str, phase: "Phase", reason: Optional[Reason]) -> None:
        """Record the order's phase and reason."""
        ...

    def held(self, order_id: str) -> int:
        """How many of the order's notes the customer holds by index (every index below it listed by an applied
        status); 0 before any was set."""
        ...

    def set_held(self, order_id: str, n: int) -> None:
        """Record how many of the order's notes the customer holds."""
        ...


class MemoryCustomerStore:
    """An in-process :class:`CustomerStore` (and :class:`CheckedStore`)."""

    def __init__(self) -> None:
        self._checked: dict[str, list[CheckedNote]] = {}
        self._phases: dict[str, tuple[Phase, Optional[Reason]]] = {}
        self._held: dict[str, int] = {}

    def checked(self, order_id: str) -> list[CheckedNote]:
        return list(self._checked.get(order_id, ()))

    def add_checked(self, order_id: str, note: CheckedNote) -> None:
        self._checked.setdefault(order_id, []).append(note)

    def phase(self, order_id: str) -> "Optional[tuple[Phase, Optional[Reason]]]":
        return self._phases.get(order_id)

    def set_phase(self, order_id: str, phase: "Phase", reason: Optional[Reason]) -> None:
        self._phases[order_id] = (phase, reason)

    def held(self, order_id: str) -> int:
        return self._held.get(order_id, 0)

    def set_held(self, order_id: str, n: int) -> None:
        self._held[order_id] = n


class Delivery:
    """The delivery checks on the notes one order delivers, across all its statuses.

    ``received`` holds the note keys already received, shared by the caller across orders and ordering keys (a note
    is received once it passes check 1, whether or not it then counts); it is updated here. ``store`` (default
    :class:`MemoryCustomerStore`) keeps the notes checked for this order: a delivery over a store another one used
    resumes it.
    """

    def __init__(
        self,
        order: Order,
        received: Optional[MutableSet[NoteKey]] = None,
        registry: Registry = snp02.REGISTRY,
        store: Optional[CheckedStore] = None,
    ):
        identity, binding = order.identity_key(), order.binding_bytes()
        if identity is None or binding is None:
            raise SharenoteError("an order with a valid identity and binding")
        self.order = order
        self.received: MutableSet[NoteKey] = set() if received is None else received
        self.registry = registry
        self.store: CheckedStore = MemoryCustomerStore() if store is None else store
        self._identity, self._binding = identity, binding
        self._checked: dict[bytes, NoteResult] = {}
        self.counted: list[Note] = []
        for c in self.store.checked(order.id):
            self._checked[c.record] = c.result
            if c.result is None:
                self.counted.append(snp01.verify(c.record, registry).note)

    def check(self, raw: bytes) -> NoteResult:
        """Check one delivered record: (1) SNP-01 checks give ``ATTRIBUTED``, (2) its algorithm, identity and binding
        are the order's, (3) its Z-bit is at least the order's ``z``, (4) its key was never received before; a note
        passing after ``count`` counted ones is :data:`FILLED`. A record checked before returns its first result."""
        raw = bytes(raw)
        if raw in self._checked:
            return self._checked[raw]
        res = self._check(raw)
        self._checked[raw] = res
        self.store.add_checked(self.order.id, CheckedNote(raw, res))
        return res

    def _check(self, raw: bytes) -> NoteResult:
        out = snp01.verify(raw, self.registry)
        if not out.ok:
            return DeliveryCheck.ATTRIBUTED
        note = out.note
        seen = note.key in self.received
        self.received.add(note.key)
        rec = note.record
        if rec.algorithm != self.order.g or rec.identity != self._identity or rec.binding != self._binding:
            return DeliveryCheck.MATCHES_ORDER
        if rec.target > self.order.z.target:  # Z-bits compare by target
            return DeliveryCheck.ZBIT
        if seen:
            return DeliveryCheck.NEW
        if len(self.counted) >= self.order.count:
            return FILLED
        self.counted.append(note)
        return None

    @property
    def complete(self) -> bool:
        return len(self.counted) >= self.order.count


# ------------------------------------------------------------------------------------------------ the customer


class Phase(str, Enum):
    """Where one order stands for its customer: before any status ``placed``, ``quoted`` (a quote it decided to
    pay), ``paid`` (payment not yet matched); then the provider's state."""

    PLACED = "placed"
    QUOTED = "quoted"
    PAID = "paid"
    QUEUED = "queued"
    MINING = "mining"
    DONE = "done"
    FAILED = "failed"

    @property
    def rank(self) -> int:
        """A status never moves an order back: queued 1, mining 2, done and failed 3 (final), before any 0."""
        return {"queued": 1, "mining": 2, "done": 3, "failed": 3}.get(self.value, 0)


@dataclass(frozen=True)
class StatusResult:
    """What a status did to an order: its phase after it, the reason when failed, and each listed note's result.
    ``resend`` is set for a gap — the status's ``from`` is past the notes held (SNP-06 §Statuses): nothing of it was
    applied (no notes, the phase unchanged), and the order should be resent, whose answer lists every note."""

    phase: Phase
    reason: Optional[Reason]
    notes: tuple[tuple[bytes, NoteResult], ...]
    resend: bool = False


class Customer:
    """The customer's view of one order it placed (SNP-06 §Paying, §Statuses, §Checking a delivery): whether to pay
    a quote, the payment, and statuses — from the order's provider only, never moving the order back, accumulating the
    notes by index and applying nothing of a status past them (a gap) — checking each listed note once
    (:class:`Delivery`) over ``received``, shared across orders.

    ``terms`` are those of the announcement version the order names (else :class:`TermsVersionError`); quotes are paid on ``network`` (a BOLT11
    prefix: ``lnbc``, ``lntb``, ``lntbs``, ``lnbcrt``) only when not within ``margin`` seconds of their expiration.
    ``store`` (default :class:`MemoryCustomerStore`) keeps the order's phase and checked notes: a customer over a
    store another one used resumes the order.
    """

    def __init__(
        self,
        order: Order,
        terms: Terms,
        received: Optional[MutableSet[NoteKey]] = None,
        network: str = "lnbc",
        margin: int = 60,
        registry: Registry = snp02.REGISTRY,
        store: Optional[CustomerStore] = None,
    ):
        if order.provider is None:
            raise SharenoteError("an order of a provider service")
        terms.for_order(order)
        self.order = order
        self.terms = terms
        self.network = network
        self.margin = margin
        self.store: CustomerStore = MemoryCustomerStore() if store is None else store
        held = self.store.phase(order.id)
        self.phase, self.reason = held if held is not None else (Phase.PLACED, None)
        self.held = self.store.held(order.id)
        self.delivery = Delivery(order, received, registry, self.store)

    def _set(self, phase: Phase, reason: Optional[Reason] = None) -> None:
        self.phase, self.reason = phase, reason
        self.store.set_phase(self.order.id, phase, reason)

    def quote(self, r: Event, now: int) -> Quote:
        """Check a quote rumor at ``now`` (:func:`check_quote`): returned, pay its invoice; the order is then
        ``quoted``. Only one quote is ever paid per order: once one is accepted, every later one, the same one resent
        included, is rejected ``paid-before``. Raises :class:`QuoteRejected`."""
        q = check_quote(r, self.order, self.terms, now, self.margin, self.network, self.phase is not Phase.PLACED)
        self._set(Phase.QUOTED)
        return q

    def paid(self) -> None:
        """The wallet paid the accepted quote: the payment is not yet matched until a status arrives."""
        if self.phase is Phase.QUOTED:
            self._set(Phase.PAID)

    def status(self, r: Event) -> Optional[StatusResult]:
        """Apply a status rumor (already unwrapped, its seal author checked); None when dropped: not a valid status,
        not from the order's provider, or naming another order. A status whose ``from`` is past the notes held
        (:attr:`held`) is a gap: ``resend`` is set and nothing is applied — resend the order (SNP-06 §Statuses). Else
        its state is applied, its notes checked, and the notes held grow to its end."""
        try:
            s = Status.from_rumor(r)
        except InvalidStatus:
            return None
        if r.pubkey != self.order.provider or s.order != self.order.id:
            return None
        if s.from_ > self.held:
            return StatusResult(self.phase, self.reason, (), resend=True)
        new = Phase(s.state.value)
        if self.phase.rank < 3 and new.rank >= self.phase.rank:
            self._set(new, s.reason)
        notes = tuple((raw, self.delivery.check(raw)) for raw in s.records())
        if s.end > self.held:
            self.store.set_held(self.order.id, s.end)
            self.held = s.end
        return StatusResult(self.phase, self.reason, notes)

    @property
    def passed(self) -> list[Note]:
        """The notes counted toward the order, at most ``count``, in the order they passed."""
        return list(self.delivery.counted)


# ------------------------------------------------------------------------------------------------ transport


def send_with(sender: giftwrap.Sealer, rumor_: Event, recipient: str, now: int) -> Event:
    """Gift-wrap a rumor from ``sender`` to ``recipient`` (its ``kind:10050`` inbox), carrying the rumor's
    ``expiration`` tag on the wrap (NIP-40) — an order's, so relays drop it once expired."""
    exp = rumor_.first("expiration")
    return giftwrap.wrap_with(sender, rumor_, recipient, now, [["expiration", exp]] if exp else [])


def send(sender_sk: "int | bytes", rumor_: Event, recipient: str, now: int) -> Event:
    """:func:`send_with` for a sender's secret key."""
    return send_with(giftwrap.SecretKey(sender_sk), rumor_, recipient, now)
