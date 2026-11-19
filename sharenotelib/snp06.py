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
from ._dec import number, pos
from .errors import SharenoteError
from .nostr import CREATED_AT_RANGE, Event, created_at_in_range, event_id, is_hex64, is_lower_hex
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
    "check_quote",
    "PayTo",
    "NoPayTo",
    "where_to_pay",
    "order_zap",
    "PaymentOutcome",
    "PaymentRecord",
    "HASH_KEEP",
    "NotHeld",
    "NegativeLimit",
    "Status",
    "InvalidStatus",
    "StatusMergeError",
    "StatusTooLarge",
    "Message",
    "Action",
    "Decision",
    "decide",
    "Entry",
    "PriceError",
    "AskRefused",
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
    return number(s)  # by its length first: 2^53 - 1 has 16 digits (SNP-01 §Decimals)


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
        what the provider may ask)."""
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
        if not created_at_in_range(r):
            raise OrderDropped(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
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
    """A quote (``kind:1725``): the provider's one quote for the order ``order`` (its id) — its price in
    millisatoshis (positive, at most :data:`snp05.MAX_ZAP_MSAT`) and the quote's expiration. It carries no invoice: the customer pays it by zap
    (SNP-05 §Zaps, :func:`order_zap`)."""

    provider: str
    created_at: int
    order: str
    amount_msat: int
    expiration: int

    def tags(self) -> list[list[str]]:
        return [["e", self.order], ["amount", str(self.amount_msat)], ["expiration", str(self.expiration)]]

    def rumor(self) -> Event:
        """The quote's rumor. Raises :class:`InvalidQuote` for an amount that is not a positive int or is past
        :data:`snp05.MAX_ZAP_MSAT`: :meth:`from_rumor` would read it as not valid (SNP-06 step 1, N2SF-2), so no such
        quote is ever written."""
        a = self.amount_msat
        if not isinstance(a, int) or isinstance(a, bool) or not 0 < a <= snp05.MAX_ZAP_MSAT:
            raise InvalidQuote("a quote's amount is a positive msat of at most MAX_ZAP_MSAT")
        return giftwrap.rumor(self.provider, QUOTE_KIND, self.tags(), "", self.created_at)

    @classmethod
    def from_rumor(cls, r: Event) -> "Quote":
        """Read a quote rumor: exactly one ``e`` (64 lowercase hex), one ``amount`` (a positive decimal of msat
        without leading zeros, at most :data:`snp05.MAX_ZAP_MSAT`: a quote no zap can pay is not valid,
        P3R14-COR-01) and one valid ``expiration``. Raises :class:`InvalidQuote`."""
        e, a, exp = _one(r, "e"), _one(r, "amount"), expiration(r)
        if not created_at_in_range(r):
            raise InvalidQuote(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
        amount = pos(a)
        if (r.kind != QUOTE_KIND or e is None or not is_hex64(e) or amount is None or amount > snp05.MAX_ZAP_MSAT
                or exp is None):
            raise InvalidQuote("a quote has one e, one positive amount in msat and one valid expiration")
        return cls(r.pubkey, r.created_at, e, amount, exp)


class QuoteReason(str, Enum):
    """Why the customer does not pay a quote, in the order :func:`check_quote` checks."""

    NOT_FOR_ORDER = "not-for-order"  # another author, or naming another order: dropped
    INVALID = "invalid"  # not a valid quote rumor
    PAID_BEFORE = "paid-before"  # a quote was paid for this order, or it is taken
    EXPIRING = "expiring"  # within the margin of, or past, its expiration
    UNIT = "unit"  # priced in a unit other than sat or msat
    OVER_CAP = "over-cap"  # more than the announced cap
    UNPRICED = "unpriced"  # the terms price nothing and the customer set no limit: ask the user
    OVER_OWN_LIMIT = "over-own-limit"  # more than the customer's own limit (0: every quote is): ask the user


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


def check_quote(r: Event, order: Order, terms: Terms, now: int, margin: int, paid_before: bool,
                max_msat: Optional[int] = None) -> Quote:
    """The customer's check of a quote rumor for its order before paying it (SNP-06 §Paying, step 2): from the
    order's provider and naming it; a valid quote; no quote paid for the order before (``paid_before``); not within
    ``margin`` seconds of its expiration, nor past it; when ``terms`` — those of the announcement version the order
    names — price its algorithm, a price in sat or msat and an amount of at most the cap; and at most ``max_msat``,
    the limit the customer set before ordering (None: none set; 0: a limit of 0, which no quote meets — never paid
    automatically, P3F2M-4). A quote whose terms price nothing is never paid without that limit (``unpriced``): its
    amount is the provider's word alone, so the UI asks the user, showing the amount (P3R1-ATT-03); one above the
    limit is ``over-own-limit`` (named apart from the provider's order refusal ``over-limit``). Returns the quote to pay by zap
    (:func:`order_zap`); raises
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
    ceiling = cap_msat(terms, order)
    if ceiling is not None and q.amount_msat > ceiling:
        raise QuoteRejected(QuoteReason.OVER_CAP)
    if max_msat is not None and (not isinstance(max_msat, int) or isinstance(max_msat, bool)):
        raise TypeError("max_msat is an int of msat")
    if ceiling is None and max_msat is None:
        raise QuoteRejected(QuoteReason.UNPRICED)
    if max_msat is not None and q.amount_msat > max_msat:
        raise QuoteRejected(QuoteReason.OVER_OWN_LIMIT)
    return q


# ------------------------------------------------------------------------------------------------ paying


@dataclass(frozen=True)
class PayTo:
    """Where a customer pays a provider's quote (SNP-06 §Paying, step 2): the Lightning ``address`` the provider's key
    signed, the ``relays`` its zap receipts go to, the ``payee`` key the zap request names, and ``announcement``, the
    event id of the announcement naming the address (the provider announcement version the order names, or the
    provider's lightning pay announcement)."""

    payee: str
    address: str
    relays: tuple[str, ...]
    announcement: str


class NoPayTo(SharenoteError):
    """The provider names nowhere to pay it (neither a payment entry the customer knows nor a lightning pay
    announcement): it can take only orders with nothing due."""


def where_to_pay(ann: snp03.Provider, pay: Optional[snp03.Pay] = None) -> PayTo:
    """Where to pay a quote for an order relying on announcement version ``ann`` (SNP-06 §Pricing, §Paying): the first
    payment entry of ``ann`` whose case the customer knows (v1: zap), its receipts to that entry's relays; with none,
    the first lightning destination of ``pay`` — the provider key's own ``kind:31726`` (its ``d`` is lightning, the
    only one :meth:`snp03.Pay.from_event` reads, P3F13-3), signed by the provider's key (any other is ignored), its receipts to that announcement's relays. Raises :class:`NoPayTo`."""
    pk = ann.meta.pubkey or ""
    z = ann.zap()
    if z is not None:
        return PayTo(pk, z.address, tuple(z.relays), ann.meta.event_id or "")
    if pay is not None and pay.meta.pubkey == pk:
        d = pay.lightning()
        if d is not None:
            return PayTo(pk, d.destination, tuple(pay.relays), pay.meta.event_id or "")
    raise NoPayTo("the provider names nowhere to pay it")


def order_zap(q: Quote, to: PayTo, payer_relays: Iterable[str], created_at: int) -> "snp05.ZapRequest":
    """The zap request that pays quote ``q`` at ``to`` (SNP-06 §Paying, step 2): ``p`` the provider, the quote's
    amount, relays the payee's then at most 8 of the payer's own, and exactly one ``["e", <order id>]``. Any key may
    sign it. Raises :class:`snp05.ZapRelaysError` when the relays are out of bounds or none."""
    relays = snp05.zap_relays(list(to.relays), list(payer_relays))
    if not relays:
        raise snp05.ZapRelaysError("zap request relays: none")
    return snp05.ZapRequest(to.payee, q.amount_msat, tuple(relays), (("e", q.order),), created_at)


class PaymentOutcome(str, Enum):
    """What a received payment does to the provider's order book (:meth:`Provider.payment`)."""

    # not a payment the provider received (snp05.received fails: a forged or invalid zap request, an invoice amount
    # or description hash that does not match, no payment hash, less received than the invoice): nothing changes and
    # nothing is recorded
    NONE = "none"
    TAKEN = "taken"  # the quote is paid (settled at or before its expiration) and the order queued; an excess held
    LATE = "late"  # settled after the quote's expiration: held for refund, the order not taken
    SECOND = "second"  # for an order already paid, ended or never quoted: held for refund
    AMOUNT = "amount"  # an amount other than the quote's: held for refund
    UNKNOWN = "unknown"  # naming an order the provider does not hold: held for refund, whole
    # received, but its zap request names no single order — no e tag, an empty one, or more than one: held whole for
    # refund, its record's order "" (P3R3-MON-04, P3F3-6)
    NO_ORDER = "no-order"


#: How long a provider keeps a payment hash after its last change, and after forgetting its order: the order
#: retention plus 30 days, in all at least as long as a wallet reports a payment again (P3F2-5, P3F2M-1).
HASH_KEEP = 30 * 86400


@dataclass(frozen=True)
class PaymentRecord:
    """The provider's memory of one payment, by its payment hash (SNP-06 §Paying, step 6; P3F2-5): what it did, and
    what of it is held for the operator to refund. A provider keeps every record it made — taken, held or refunded —
    while it holds the record's order and for at least :data:`HASH_KEEP` after the later of the record's last change
    and the order being forgotten, so the same payment reported again changes nothing, even once it was refunded or
    its order forgotten.

    ``order`` is the order the zap request named in its one ``e`` tag (``""`` for :attr:`PaymentOutcome.NO_ORDER`); ``amount_msat`` the zap request's amount;
    ``held_msat`` what is held for refund — everything received for a payment that took no order, the excess above
    the quote for one that took it (0: nothing held); ``refunded`` whether the operator refunded it; ``zap_request``
    the zap request's event id; ``until`` the earliest time the record may be forgotten once its order is gone and
    nothing of it is held unrefunded."""

    payment_hash: bytes
    order: str
    outcome: PaymentOutcome
    amount_msat: int
    held_msat: int
    settled_at: int
    zap_request: str
    until: int
    refunded: bool = False

    @property
    def held(self) -> bool:
        """Whether the record holds money not yet refunded."""
        return self.held_msat > 0 and not self.refunded


class NotHeld(SharenoteError):
    """A refund of a payment hash the provider holds nothing for (:meth:`Provider.refunded`)."""


class NegativeLimit(SharenoteError, ValueError):
    """A customer limit below 0 (:meth:`Customer.set_limit`): refused, never read as "no limit" (P3R3-COR-01)."""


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
        if not created_at_in_range(r):
            raise InvalidStatus(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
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
    QUOTE = "quote"  # taken, a payment due: price it and answer with the quote
    TAKE = "take"  # taken, nothing due: answer queued


@dataclass(frozen=True)
class Decision:
    """:func:`decide`'s result. ``order`` is set for a refusal past check 1, a quote and a take; ``cap``, in
    ``unit``, when the service prices the order's algorithm. :class:`Provider` sets ``quote_expiration`` (now + its
    quote TTL) on the decision it hands its pricer."""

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
    if exp is None or exp <= now or not created_at_in_range(r):
        return Decision(Action.DROP)  # §Expiration, and created_at past 2^53 − 1: before any check of §The order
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
        whichever first; a taken one once its expiration has come and it ended at least :data:`KEEP` ago. (The provider
        also keeps it while a payment held for it is not refunded.)"""
        if not self.taken:
            return min(self.expiration, (self.ended or 0) + KEEP_REFUSED) <= now
        return self.expiration <= now and self.ended is not None and self.ended + KEEP <= now


class ProviderStore(Protocol):
    """Where a :class:`Provider` keeps its order book, so a restarted provider resumes it: every entry, saved after
    each change and deleted when forgotten; and every :class:`PaymentRecord` by payment hash, which outlives its
    order (SNP-06 §Paying, step 6)."""

    def load(self) -> list[Entry]:
        """Every entry held."""
        ...

    def save(self, entry: Entry) -> None:
        """Insert or replace ``entry`` (by its id)."""
        ...

    def delete(self, order_id: str) -> None:
        """Forget the entry of ``order_id``."""
        ...

    def load_payments(self) -> list[PaymentRecord]:
        """Every payment record kept."""
        ...

    def save_payment(self, record: PaymentRecord) -> None:
        """Insert or replace ``record`` (by its payment hash)."""
        ...

    def delete_payment(self, payment_hash: bytes) -> None:
        """Forget the record of ``payment_hash``."""
        ...


class MemoryProviderStore:
    """An in-process :class:`ProviderStore`: keeps copies of the entries and the payment records."""

    def __init__(self) -> None:
        self._entries: dict[str, Entry] = {}
        self._payments: dict[bytes, PaymentRecord] = {}

    def load_payments(self) -> list[PaymentRecord]:
        return list(self._payments.values())

    def save_payment(self, record: PaymentRecord) -> None:
        self._payments[bytes(record.payment_hash)] = record

    def delete_payment(self, payment_hash: bytes) -> None:
        self._payments.pop(bytes(payment_hash), None)

    def load(self) -> list[Entry]:
        return [replace(e, notes=list(e.notes)) for e in self._entries.values()]

    def save(self, entry: Entry) -> None:
        self._entries[entry.id] = replace(entry, notes=list(entry.notes))

    def delete(self, order_id: str) -> None:
        self._entries.pop(order_id, None)


class PriceError(SharenoteError):
    """Pricing a quote failed: the order is neither answered nor held (the customer's resend tries again)."""

    def __init__(self, cause: Exception):
        super().__init__(f"price the quote: {cause}")


class AskRefused(SharenoteError):
    """A price that is not a positive integer, above the announced cap, or past :data:`snp05.MAX_ZAP_MSAT` (no zap can
    pay it, so the quote would not be valid, N2SF-2): no quote is sent and the order is not held (SNP-06 §Pricing: a
    provider MUST NOT ask more)."""


def _decision_cap_msat(d: Decision) -> Optional[int]:
    if d.cap is None:
        return None
    return {"sat": d.cap * 1000, "msat": d.cap}.get(d.unit or "")


class Provider:
    """A provider's order book (SNP-06 §The order, §Paying, §Statuses, §Answers).

    ``pubkey`` is the provider key (the author of its announcements, whose ``kind:10050`` inbox receives orders),
    ``services`` the terms of its live announcements by ``d``. ``max_open`` bounds the orders quoted or queued and not
    ended (None: no bound; one more is refused ``busy``), and a quote stays payable ``quote_ttl`` seconds (at least
    1). ``store`` (default :class:`MemoryProviderStore`) keeps the order book: a provider over a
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
        self._payments: dict[bytes, PaymentRecord] = {}
        # payment hashes by the order their zap request named (LAT-02: forget touches only a forgotten order's records)
        self._by_order: dict[str, set[bytes]] = {}
        for r in self.store.load_payments():
            self._index(r)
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
        one's payment (in the wallet and among the zap receipts naming the order), then call :meth:`payment` with it if one
        was found,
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

    def receive(self, r: Event, now: int, price: Callable[[Decision], int]) -> list[Message]:
        """A received order rumor (already unwrapped, its seal author checked) at ``now``. When a quote is due,
        ``price`` sets its amount in msat; if it raises, :class:`PriceError` is raised, and for a price that is not a
        positive integer, is above the cap or is past :data:`snp05.MAX_ZAP_MSAT` (N2SF-2), :class:`AskRefused`: nothing
        is sent and the order is not held."""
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
            amount = price(replace(d, quote_expiration=qexp))
        except Exception as x:
            raise PriceError(x) from x
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
            raise AskRefused("the price is not a positive integer of msat")
        if amount > snp05.MAX_ZAP_MSAT:
            raise AskRefused("the price is past the most one zap carries")
        ceiling = _decision_cap_msat(d)
        if ceiling is not None and amount > ceiling:
            raise AskRefused("the price is above the announced cap")
        e.quote = Quote(self.pubkey, now, oid, amount, qexp)
        self._arrivals += 1
        self._add(e)
        return [e.quote]

    def _paid(self, order_id: str, now: int) -> list[Message]:
        """Queue, at ``now``, the order a payment just took (:meth:`payment`, after its record is saved). Not public:
        an order queued without its payment's record would hold that payment, matched later, as a second one
        (P3R3-MON-03)."""
        e = self._orders[order_id]
        e.paid, e.state = True, State.QUEUED
        self.store.save(e)
        return [self._status(e, now)]

    def payment(self, zr: Event, s: "snp05.Settled", now: int) -> tuple[list[Message], PaymentOutcome]:
        """Apply, at ``now``, a payment the provider's own wallet confirmed settled (``s``) for zap request ``zr``
        (SNP-06 §Paying, steps 3, 5 and 6): it counts only when :func:`snp05.received` holds. A payment whose request
        names one order in exactly one ``e`` tag, with the quote's amount, settled at or before the quote's expiration
        takes the order — even when matched after it — and queues it; anything received above the quote is held for
        refund. A payment settled later, a second one, one of another amount, one naming an order the provider does not
        hold, and one naming no single order (no ``e``, an empty one, or two: :attr:`PaymentOutcome.NO_ORDER`) is held
        whole for refund, never silently kept. A zap receipt alone credits nothing.

        A payment is its payment hash (P3F-4, P3F2-5): it is looked up among the provider's payment records
        (:meth:`payment_of`) before anything else of it, so the same hash matched again returns the outcome it got the
        first time and changes nothing (no message, nothing held twice) — after a restart, after it was refunded, and
        after its order was forgotten; a payment with another hash is another payment, even for the same zap request.
        This is the only way an order becomes paid (P3R3-MON-03)."""
        try:
            z, excess = snp05.received(zr, s)
        except SharenoteError:
            return [], PaymentOutcome.NONE
        ph = bytes(s.payment_hash)
        r = self._payments.get(ph)
        if r is not None:
            return [], r.outcome
        es = [t for t in z.tags if len(t) >= 1 and t[0] == "e"]
        order_id = next((t[1] for t in reversed(es) if len(t) >= 2), "")
        if len(es) != 1 or order_id == "":
            order_id = ""

        def record(o: PaymentOutcome, held: int) -> None:
            self._save_payment(PaymentRecord(ph, order_id, o, z.amount_msat, held, s.settled_at, zr.id,
                                             now + HASH_KEEP))

        def hold(o: PaymentOutcome) -> tuple[list[Message], PaymentOutcome]:
            record(o, z.amount_msat + excess)
            return [], o

        if order_id == "":
            return hold(PaymentOutcome.NO_ORDER)
        e = self._orders.get(order_id)
        if e is None:
            return hold(PaymentOutcome.UNKNOWN)
        if not self._quoted(e) or e.quote is None:
            return hold(PaymentOutcome.SECOND)
        if z.amount_msat != e.quote.amount_msat:
            return hold(PaymentOutcome.AMOUNT)
        if s.settled_at > e.quote.expiration:
            return hold(PaymentOutcome.LATE)
        record(PaymentOutcome.TAKEN, excess)
        return self._paid(order_id, now), PaymentOutcome.TAKEN

    def _save_payment(self, r: PaymentRecord) -> None:
        self.store.save_payment(r)
        self._index(r)

    def _index(self, r: PaymentRecord) -> None:
        """Put ``r`` in the payment records and the per-order index. A record's order never changes."""
        h = bytes(r.payment_hash)
        self._payments[h] = r
        self._by_order.setdefault(r.order, set()).add(h)

    def _unindex(self, r: PaymentRecord) -> None:
        h = bytes(r.payment_hash)
        self._payments.pop(h, None)
        hs = self._by_order.get(r.order)
        if hs is not None:
            hs.discard(h)
            if not hs:
                del self._by_order[r.order]

    def _held_for(self, order_id: str) -> bool:
        """Whether an order has a payment held and not refunded."""
        return any(self._payments[h].held for h in self._by_order.get(order_id, ()))

    def refunded(self, payment_hash: bytes, now: int) -> None:
        """Record, at ``now``, that the operator refunded the payment with ``payment_hash`` — one payment, never every
        payment of an order (SNP-06 §Paying, step 6): a payment held after the operator listed the others stays held.
        The record is kept (:data:`HASH_KEEP` from ``now``), so the same payment reported again is not held a second
        time. Refunding a payment already refunded changes nothing; one the provider holds nothing for raises
        :class:`NotHeld`."""
        r = self._payments.get(bytes(payment_hash))
        if r is not None and r.refunded:
            return
        if r is None or not r.held:
            raise NotHeld("no payment held under this payment hash")
        self._save_payment(replace(r, refunded=True, until=max(r.until, now + HASH_KEEP)))

    def held(self) -> list[PaymentRecord]:
        """The payments held for refund and not yet refunded, oldest settled first (then by hash): what the operator
        refunds, each by its payment hash."""
        return sorted((r for r in self._payments.values() if r.held), key=lambda r: (r.settled_at, bytes(r.payment_hash)))

    def held_for(self, order_id: str) -> list[PaymentRecord]:
        """The payments held for an order and not yet refunded (:meth:`held`, of that order; ``""`` the payments
        naming no single order), oldest settled first."""
        rs = (self._payments[h] for h in self._by_order.get(order_id, ()))
        return sorted((r for r in rs if r.held), key=lambda r: (r.settled_at, bytes(r.payment_hash)))

    def payment_of(self, payment_hash: bytes) -> Optional[PaymentRecord]:
        """The provider's record of a payment hash, or None."""
        return self._payments.get(bytes(payment_hash))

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
        ended at least :data:`KEEP` ago; never one with a payment held for it and not refunded. A resend of a forgotten
        order is checked again. The payment records of a forgotten order are kept :data:`HASH_KEEP` longer (SNP-06
        §Paying, step 6); a record whose order is gone, with nothing held unrefunded, is dropped once its ``until`` has
        come."""
        for k, e in sorted(self._orders.items(), key=lambda kv: kv[1].arrival):
            if not e.forgettable(now) or self._held_for(k):
                continue
            for h in list(self._by_order.get(k, ())):
                r = self._payments[h]
                if r.until < now + HASH_KEEP:
                    self._save_payment(replace(r, until=now + HASH_KEEP))
            self.store.delete(k)
            del self._orders[k]
        for h, r in list(self._payments.items()):
            if r.order in self._orders or r.held or r.until > now:
                continue
            self.store.delete_payment(h)
            self._unindex(r)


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

    ``terms`` are those of the announcement version the order names (else :class:`TermsVersionError`); quotes are
    paid (by zap, :func:`order_zap`) only when not within ``margin`` seconds of their expiration.
    ``store`` (default :class:`MemoryCustomerStore`) keeps the order's phase and checked notes: a customer over a
    store another one used resumes the order.
    """

    def __init__(
        self,
        order: Order,
        terms: Terms,
        received: Optional[MutableSet[NoteKey]] = None,
        margin: int = 60,
        registry: Registry = snp02.REGISTRY,
        store: Optional[CustomerStore] = None,
    ):
        if order.provider is None:
            raise SharenoteError("an order of a provider service")
        terms.for_order(order)
        self.order = order
        self.terms = terms
        self.margin = margin
        self.limit: Optional[int] = None  # the customer's own most for one quote, in msat (set_limit); None: none
        self.store: CustomerStore = MemoryCustomerStore() if store is None else store
        held = self.store.phase(order.id)
        self.phase, self.reason = held if held is not None else (Phase.PLACED, None)
        self.held = self.store.held(order.id)
        self.delivery = Delivery(order, received, registry, self.store)

    def set_limit(self, max_msat: Optional[int]) -> None:
        """Set the most the customer pays for this order's quote, in msat, before it orders (:func:`check_quote`'s
        ``max_msat``): required to pay a provider whose terms price nothing, never above the announced cap otherwise.
        None clears it (no limit set); 0 is a limit no quote meets — every quote is refused ``over-own-limit`` and
        nothing is paid automatically (SNP-06 §Paying, step 2; P3F3-3). A negative limit raises
        :class:`NegativeLimit`, the limit unchanged."""
        if max_msat is not None and (not isinstance(max_msat, int) or isinstance(max_msat, bool)):
            raise TypeError("max_msat is an int of msat")
        if max_msat is not None and max_msat < 0:
            raise NegativeLimit("a negative auto-pay limit")
        self.limit = max_msat

    def _set(self, phase: Phase, reason: Optional[Reason] = None) -> None:
        self.phase, self.reason = phase, reason
        self.store.set_phase(self.order.id, phase, reason)

    def quote(self, r: Event, now: int) -> Quote:
        """Check a quote rumor at ``now`` (:func:`check_quote`): returned, pay it by zap (:func:`order_zap`); the
        order is then
        ``quoted``. Only one quote is ever paid per order: once one is accepted, every later one, the same one resent
        included, is rejected ``paid-before``. Raises :class:`QuoteRejected`."""
        q = check_quote(r, self.order, self.terms, now, self.margin, self.phase is not Phase.PLACED, self.limit)
        self._set(Phase.QUOTED)
        return q

    def paid(self) -> None:
        """The customer's wallet paid the zap for the accepted quote: the payment is not yet matched until a status
        arrives."""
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
