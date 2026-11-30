"""SNP-07 §Access as pure functions: the order-fit rule, crediting (version rule with the 20-minute old-price grace
and its budget, seconds and carry, cap, entitlement moves, held reasons), the fold of a passed next, the payer's
plausibility check and the access zap request's tags."""
from __future__ import annotations

import copy
import dataclasses
import secrets
from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence

from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import (AccessZapError, CapRangeError, CreditOverflowError, DuplicateError, PaymentHorizonError, ReceivedError,
                      Snp07Error, UnmappableError)

__all__ = [
    "CLOCK_MARGIN",
    "OLD_PRICE_GRACE",
    "ADJUSTMENT_HEADROOM",
    "MIN_CAP_SECONDS",
    "MAX_CAP_SECONDS",
    "Order",
    "Fit",
    "FIT_PAY",
    "FIT_OFFER",
    "FIT_RENEW_FROM",
    "FIT_CANNOT_BE_BOUGHT",
    "FIT_CAP_UNKNOWN",
    "order_fit",
    "Version",
    "Book",
    "Next",
    "Entitlement",
    "ZapRecord",
    "PaymentRecord",
    "OrderRecord",
    "ORDER_ID_SIZE",
    "new_order_id",
    "parse_order_id",
    "ZapTarget",
    "Account",
    "Payment",
    "Held",
    "CreditOutcome",
    "credit",
    "held_listed",
    "credit_plausible",
    "held_name",
    "access_zap_tags",
    "access_zap_target",
]

CLOCK_MARGIN = 60
"""The margin an order keeps below the cap, and the skew allowed for a fold (seconds)."""
OLD_PRICE_GRACE = 20 * 60
"""How long after a newer version's effective time a payment at the older one is still credited at its price (U-4)."""
ADJUSTMENT_HEADROOM = 1 << 16
MIN_CAP_SECONDS = 31 * 86400
MAX_CAP_SECONDS = 400 * 86400

# ------------------------------------------------------------------------------------------------ order fit

FIT_PAY = "pay"
FIT_OFFER = "offer"
FIT_RENEW_FROM = "renew-from"
FIT_CANNOT_BE_BOUGHT = "cannot-be-bought"
FIT_CAP_UNKNOWN = "cap-unknown"
FIT_NEXT_PENDING = "next-pending"
"""A next at another version is pending: renewal at this one from renew_from (next.from)."""


@dataclass(frozen=True)
class Order:
    """A purchase a client considers: times in unix seconds on the NSP's clock; ``cap_seconds`` 0 = unknown;
    ``paid_until`` / ``expected`` 0 = none. ``version`` is the version the client would pay at (its accepted version,
    the zap's e); ``next`` and ``next_from`` the entitlement's pending next ("" = none): while a next is pending
    (next_from > now) a payment at any other version would be held next-pending, so it does not fit."""

    now: int
    cap_seconds: int
    paid_until: int
    expected: int
    price_msat: int
    min_hours: int
    msat: int
    version: str = ""
    next: str = ""
    next_from: int = 0


@dataclass(frozen=True)
class Fit:
    """The order-fit verdict: ``kind``, the time already paid, the whole hours that fit now, and renew_from."""

    kind: str
    paid: int = 0
    hours: int = 0
    renew_from: int = 0


def order_fit(o: Order) -> Fit:
    """The order-fit rule (SNP-07 §Paying, U-2): with paid = max(0, max(paid_until, expected) − now) and asked =
    msat × 3600 / price, a client pays only when paid + asked ≤ cap − 60 s (exactly, on integers); else it offers
    ⌊(cap − paid − 60 s) / 3600 s⌋ hours when at least min_hours, else renewal from max(paid_until, expected) − cap +
    min_hours × 3600 s + 60 s. When ⌊(cap − 60 s) / 3600 s⌋ < min_hours nothing ever fits. A pending next at another
    version than ``version`` comes first: next-pending, renewal from next.from."""
    if not MIN_CAP_SECONDS <= o.cap_seconds <= MAX_CAP_SECONDS:
        return Fit(FIT_CAP_UNKNOWN)  # 0, or a cap outside 31…400 days: unknown, do not pay
    if o.next != "" and o.next_from > o.now and o.version != o.next:
        return Fit(FIT_NEXT_PENDING, renew_from=o.next_from)
    base = max(o.paid_until, o.expected)
    paid = base - o.now if base > o.now else 0
    room = o.cap_seconds - CLOCK_MARGIN - paid if o.cap_seconds >= CLOCK_MARGIN + paid else 0
    if (o.price_msat == 0 or o.min_hours == 0
            or (o.cap_seconds - CLOCK_MARGIN) // 3600 < o.min_hours):
        return Fit(FIT_CANNOT_BE_BOUGHT, paid)
    if o.cap_seconds >= CLOCK_MARGIN + paid and o.msat * 3600 <= room * o.price_msat:
        return Fit(FIT_PAY, paid)
    if room // 3600 >= o.min_hours:
        return Fit(FIT_OFFER, paid, room // 3600)
    frm = base + o.min_hours * 3600 + CLOCK_MARGIN
    return Fit(FIT_RENEW_FROM, paid, room // 3600, frm - o.cap_seconds if frm > o.cap_seconds else 0)


# ------------------------------------------------------------------------------------------------ crediting


@dataclass(frozen=True)
class Version:
    """One version of a group's terms as crediting needs it: its order (created_at, then the lower event id), the
    time the NSP published it (its effective time) and its hourly price."""

    id: str
    created_at: int
    effective_at: int
    hourly: bool
    price_msat: int
    min_hours: int
    event: str = ""  # the signed kind:31725 event, as JSON, for HeldPayment.superseded_by

    def before(self, b: "Version") -> bool:
        """Whether this version is older than ``b`` in the version order of SNP-03 §Versions."""
        return self.created_at < b.created_at or (self.created_at == b.created_at and self.id < b.id)


@dataclass(frozen=True)
class Book:
    """A group's versions and the auto-accept relation between them (``auto_acceptable(old, newer)``; None: never)."""

    versions: tuple[Version, ...]
    auto_acceptable: Optional[Callable[[str, str], bool]] = None

    def find(self, id: str) -> Optional[Version]:
        for v in self.versions:
            if v.id == id:
                return v
        return None

    def order(self, x: str, y: str) -> int:
        """Compare two version ids by the version order; an unknown id sorts first."""
        vx, vy = self.find(x), self.find(y)
        if x == y:
            return 0
        if vx is None or vy is None:
            return (vx is not None) - (vy is not None)
        return -1 if vx.before(vy) else 1


@dataclass
class Next:
    """A newer version bought while paid time ran, in force from ``from_``."""

    announcement: str
    from_: int


@dataclass
class Entitlement:
    """A key's paid time in a group: the version it runs under, its end, and a newer version in force from next."""

    announcement: str
    paid_until: int
    next: Optional[Next] = None

    def last(self) -> str:
        """The version a renewal extends: next's when set, else announcement."""
        return self.next.announcement if self.next is not None else self.announcement

    def fold(self, now: int) -> bool:
        """Fold a passed next (from ≤ now) into the entitlement; whether it changed anything. paid_until and
        credit_seq never change."""
        if self.next is None or self.next.from_ > now:
            return False
        self.announcement, self.next = self.next.announcement, None
        return True


@dataclass(frozen=True)
class ZapRecord:
    """One zap credit of a key in a group: when it settled and the seconds it credited."""

    settled_at: int
    seconds: int


@dataclass(frozen=True)
class PaymentRecord:
    """A payment an account took — credited, or held whole — by its hash (SNP-07 §Crediting: a payment is credited
    once, by payment hash). It is kept while settled_at + the cap lies ahead of the time of crediting."""

    hash: bytes
    settled_at: int


@dataclass
class Account:
    """The crediting state of one (key, group). ``carry`` is in units of 1/3600 msat; ``payments`` the hashes taken,
    over the cap horizon (P3F2-5)."""

    ent: Optional[Entitlement] = None
    credit_seq: int = 0
    carry: int = 0
    zaps: list[ZapRecord] = field(default_factory=list)
    grace_used: dict[str, int] = field(default_factory=dict)  # seconds credited in each superseding version's grace
    payments: list[PaymentRecord] = field(default_factory=list)
    orders: list["OrderRecord"] = field(default_factory=list)  # the orders booked, over the same horizon


@dataclass(frozen=True)
class OrderRecord:
    """An order an account booked a payment of (SNP-07 §Crediting, Orders), kept as long as a PaymentRecord: a later
    payment of it is a surplus."""

    order: bytes
    settled_at: int


ORDER_ID_SIZE = 16
"""An order id: 16 random bytes, 32 lowercase hex characters in a zap request (SNP-07 §Paying)."""


def new_order_id() -> bytes:
    """Draw an order id, once per purchase: never all zero."""
    while True:
        o = secrets.token_bytes(ORDER_ID_SIZE)
        if any(o):
            return o


def parse_order_id(s: str) -> Optional[bytes]:
    """An order tag's value: exactly 32 lowercase hex characters; else None."""
    if len(s) != 2 * ORDER_ID_SIZE or any(c not in "0123456789abcdef" for c in s) or s == "0" * 32:
        return None
    return bytes.fromhex(s)


@dataclass(frozen=True)
class Payment:
    """A settled zap for access: its hash, its amount — the zap request's amount, which the invoice is for — the payee
    wallet's settlement time, the version its zap request's e names, and what the wallet received (0 meaning exactly
    ``msat``; any more is held for refund, HELD_REASON_OVERPAID; less is ``received`` for a mappable payment, and an
    unmappable one is held whole at what arrived, P3F5S7-4)."""

    hash: bytes
    msat: int
    settled_at: int
    version: str
    received_msat: int = 0
    order: bytes = b""  # the zap request's order id (16 bytes); empty or all zero is no order: refused (access-zap)


@dataclass(frozen=True)
class Held:
    """The part of a payment not credited. ``listed``: worth at least one hour at the price of the payment's
    version (listed in held[]); ``whole``: no credit for this hash."""

    reason: int  # a HeldReason
    msat: int
    superseded_by: Optional[Version] = None
    cap_seconds: int = 0
    listed: bool = False
    whole: bool = False


@dataclass(frozen=True)
class CreditOutcome:
    """What crediting one payment does: whether a CreditEntry is added (credit_seq + 1), the seconds credited, the held
    part of a credited payment, the held part (None when all is credited), the excess received above the zap request's
    amount (HELD_REASON_OVERPAID; None when none) and the account after."""

    credited: bool
    seconds: int
    uncredited_msat: int
    held: Optional[Held]
    account: Account
    # unmappable (held whole); overflow, duplicate, payment-horizon, received (account unchanged)
    error: Optional[Snp07Error] = None
    excess: Optional[Held] = None
    surplus: bool = False  # a later payment of an order the account booked before (SNP-07 §Crediting, Orders)


_CREATE, _EXTEND, _REPLACE, _SET_NEXT = range(4)
_U64 = (1 << 64) - 1


def _stored_in_range(acc: Account) -> bool:
    """Every stored time and amount :func:`credit` reads is a uint64 (P3R4-MON-03: go holds them as uint64)."""
    vals: list[object] = [*acc.grace_used.values()]
    vals += [x for z in acc.zaps for x in (z.settled_at, z.seconds)]
    vals += [r.settled_at for r in acc.payments]
    if acc.ent is not None:
        vals.append(acc.ent.paid_until)
        if acc.ent.next is not None:
            vals.append(acc.ent.next.from_)
    return all(isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= _U64 for x in vals)


def credit(acc: Account, p: Payment, book: Book, now: int, cap_seconds: int) -> CreditOutcome:
    """:func:`_credit_payment`, then the order (SNP-07 §Crediting, Orders): an order is fulfilled once — a later
    payment of a booked order is a surplus, booked by the same steps. A refusal books nothing; unmappable books the
    hash, and the order with it."""
    order = bytes(p.order)
    if len(order) != ORDER_ID_SIZE or not any(order):  # no access payment without an order: refused first
        return CreditOutcome(False, 0, 0, None, copy.deepcopy(acc), AccessZapError("a payment without a valid order"))
    r = _credit_payment(acc, p, book, now, cap_seconds)
    if r.error is not None:  # a refusal books nothing, nor does an unmappable payment (no version, no receipt)
        return r
    keep = MAX_CAP_SECONDS
    a = copy.deepcopy(r.account) if r.account is acc else r.account
    a.orders = [o for o in a.orders if not (o.settled_at + keep <= _U64 and o.settled_at + keep <= now)]
    surplus = any(o.order == order for o in a.orders)
    if not surplus:
        a.orders.append(OrderRecord(order, p.settled_at))
    return dataclasses.replace(r, account=a, surplus=surplus)


def _credit_payment(acc: Account, p: Payment, book: Book, now: int, cap_seconds: int) -> CreditOutcome:
    """The crediting rule of SNP-07 §Crediting for one payment for (key, group) at ``now`` under the cap. A pure
    function: ``acc`` is not modified. A payment that names no hourly version of the group is held whole
    (unmappable, never sent) with ``error`` set to an :class:`UnmappableError`.

    The refusals come in one order, SNP-07 §Crediting's (P3F5-7): cap-range (a cap outside MIN_CAP_SECONDS …
    MAX_CAP_SECONDS, 31 to 400 days, P3F4S7-4 — 2^64 and negative caps included), overflow (an input outside
    0 … 2^64 − 1), duplicate, payment-horizon, unmappable, then received. A payment is taken once, by payment hash
    (P3F2-5): a hash the account holds is :class:`DuplicateError`, whatever its age (P3F4-4), then a payment settled a
    cap or more before ``now`` is :class:`PaymentHorizonError`, each with the account unchanged. A payment naming no
    hourly version is :class:`UnmappableError` before the received amount is weighed: it is held whole at what the
    wallet received, at most the request's amount (P3F5S7-4); a mappable one received short is
    :class:`ReceivedError`. The account keeps
    each hash until MAX_CAP_SECONDS (400 d) after its settled_at — a fixed horizon, so a cap raised later never
    reopens a replay (P3F3-6). Received msat above the zap request's amount is
    the ``excess``, held for refund (overpaid) whatever the payment's fate — unmappable and whole holds included. On :class:`UnmappableError` the returned account holds the new hash and MUST be
    stored. Every amount and time, the version's price and the account's carry and credit_seq included, is a uint64:
    one outside 0 … 2^64 − 1 (a negative one included) is :class:`CreditOverflowError` (P3F2-6, MON-03, P3R3-MON-06)
    — the stored state the rule reads too: every grace_used value, each zap's seconds and settled_at, each payment's
    settled_at, the entitlement's paid_until and its next's from (P3R4-MON-03).

    0. A passed next is folded first.
    1. Version: among the group's versions newer than e and not auto-acceptable from it, one effective earlier than
       settled_at − 20 min holds the payment version-superseded (by the earliest-effective such version); otherwise it
       is credited at e's price, and when such a version is already effective at settled_at, at most the grace
       budget max(seconds of the last zap credit settled before that version's effective time, min_hours × 3600),
       shared by every payment in that grace.
    2. Seconds: s = ⌊(msat × 3600 + carry) / price⌋, carry ← the remainder.
    3. Cap: paid_until never passes now + cap; a binding limit credits the smaller limit, the rest held (over-cap, or
       version-superseded when the grace budget is smaller). A limit of 0 s holds the payment whole at its own msat,
       carry unchanged — whatever its worth, a payment below price / 3600 msat included (P3F2-6); under a limit above
       0 s, such a payment is credited 0 s into carry.
    4. Entitlement: e = last ⇒ paid_until grows from max(paid_until, now); e older ⇒ held version-superseded; e newer
       and paid_until passed ⇒ announcement = e; e newer, running, no next ⇒ next = {e, paid_until}; e newer than a
       pending next ⇒ held next-pending.
    5. A held part is listed when worth at least one hour at e's price.
    """
    orig = acc

    def refuse(err: Snp07Error) -> CreditOutcome:
        return CreditOutcome(False, 0, 0, None, copy.deepcopy(orig), err)

    def overflow() -> CreditOutcome:
        # money math never wraps (B-12): refused, the account unchanged, the payment left for the operator
        return refuse(CreditOverflowError("a time or amount of the credit passes 2^64 - 1"))

    # The refusals in SNP-07 §Crediting's one order (P3F5-7): cap-range, overflow, duplicate, payment-horizon,
    # unmappable, then received.
    if not isinstance(cap_seconds, int) or not MIN_CAP_SECONDS <= cap_seconds <= MAX_CAP_SECONDS:
        # P3R4-MON-02, P3F4S7-4: an unknown cap credits nothing, and a larger one would outlive the hashes kept; a cap
        # of 2^64 or a negative one is cap-range too, never overflow (P3R5-MON-02)
        return refuse(CapRangeError("the credit cap is outside 31 to 400 days"))
    e = book.find(p.version)
    if any(not 0 <= x <= _U64 for x in (p.msat, p.received_msat, p.settled_at, now, acc.carry, acc.credit_seq)) \
            or not _stored_in_range(acc) or e is not None and e.hourly and not 0 <= e.price_msat <= _U64:
        return overflow()  # MON-03/06: an input or a stored value no uint64 holds, a version's price included
    received = p.received_msat or p.msat
    # A hash the account holds first, whatever its age (P3F4-4): a re-delivery past the horizon is a duplicate, never
    # a payment left for a manual credit, which would pay it twice.
    if any(r.hash == bytes(p.hash) for r in acc.payments):
        return refuse(DuplicateError("a payment of this hash was already credited or held"))
    if p.settled_at + cap_seconds <= _U64 and p.settled_at + cap_seconds <= now:
        return refuse(PaymentHorizonError("the payment settled before the account's payment-hash horizon"))
    mappable = e is not None and e.hourly and e.price_msat != 0
    if mappable and received < p.msat:
        return refuse(ReceivedError("the wallet received less than the zap request's amount"))
    acc = copy.deepcopy(acc)
    keep = MAX_CAP_SECONDS  # the hash memory's fixed horizon (P3F3-6), never the current cap (cap ≤ MAX_CAP_SECONDS)
    acc.payments = [r for r in acc.payments if not (r.settled_at + keep <= _U64 and r.settled_at + keep <= now)]
    acc.payments.append(PaymentRecord(bytes(p.hash), p.settled_at))
    if acc.ent is not None:
        acc.ent.fold(now)
    x = received - p.msat  # the excess: held overpaid whatever the payment's fate (P3F3-6); never wrapped
    if not mappable:
        # Held whole at what the wallet received, at most the request's amount: never more than arrived (P3F5S7-4).
        # The excess, if any, is not listed: there is no price to weigh it by.
        return CreditOutcome(False, 0, 0, Held(pb.HELD_REASON_UNMAPPABLE, min(p.msat, received), whole=True), acc,
                             UnmappableError("the payment names no hourly version of the group"),
                             excess=Held(pb.HELD_REASON_OVERPAID, x) if x > 0 else None)
    assert e is not None
    excess = Held(pb.HELD_REASON_OVERPAID, x, listed=x >= e.price_msat) if x > 0 else None

    def whole(reason: int, by: Optional[Version]) -> CreditOutcome:
        return CreditOutcome(False, 0, 0, Held(reason, p.msat, by, 0, p.msat >= e.price_msat, True), acc,
                             excess=excess)

    # 1. Version.
    superseding: Optional[Version] = None
    for v in book.versions:
        if not e.before(v) or (book.auto_acceptable is not None and book.auto_acceptable(e.id, v.id)):
            continue
        if (superseding is None or v.effective_at < superseding.effective_at
                or (v.effective_at == superseding.effective_at and v.before(superseding))):
            superseding = v
    grace: Optional[Version] = None
    if superseding is not None:
        if superseding.effective_at + OLD_PRICE_GRACE < p.settled_at:
            return whole(pb.HELD_REASON_VERSION_SUPERSEDED, superseding)
        if superseding.effective_at <= p.settled_at:
            grace = superseding

    # 4, the holds: decided before any seconds are counted.
    move = _CREATE
    ent = acc.ent
    if ent is not None:
        last = book.find(ent.last())
        if ent.last() == e.id:
            move = _EXTEND
        elif last is not None and e.before(last):
            return whole(pb.HELD_REASON_VERSION_SUPERSEDED, last)
        elif ent.paid_until <= now:
            move = _REPLACE
        elif ent.next is None:
            move = _SET_NEXT
        else:
            return whole(pb.HELD_REASON_NEXT_PENDING, None)

    # 2. Seconds.
    price = e.price_msat
    total = p.msat * 3600 + acc.carry
    s, rem = divmod(total, price)

    # 3. Cap and grace budget.
    start = now
    if ent is not None and ent.paid_until > now:
        start = ent.paid_until
    if move == _REPLACE:
        start = now
    horizon = now + cap_seconds
    if horizon > _U64:
        return overflow()
    limit = horizon - start if horizon > start else 0
    reason = pb.HELD_REASON_OVER_CAP
    if grace is not None:
        budget = e.min_hours * 3600
        last_zap: Optional[ZapRecord] = None
        for z in acc.zaps:
            if z.settled_at < grace.effective_at and (last_zap is None or z.settled_at >= last_zap.settled_at):
                last_zap = z
        if last_zap is not None:
            budget = max(budget, last_zap.seconds)
        used = acc.grace_used.get(grace.id, 0)
        left = budget - used if used < budget else 0
        if left < limit:
            limit, reason = left, pb.HELD_REASON_VERSION_SUPERSEDED
    if limit == 0:
        # Nothing fits: held whole at the payment's own msat, the carry untouched (as the other whole holds), whatever
        # the payment is worth (P3F2-6).
        return CreditOutcome(False, 0, 0, Held(reason, p.msat,
                                               superseded_by=grace if reason != pb.HELD_REASON_OVER_CAP else None,
                                               cap_seconds=cap_seconds if reason == pb.HELD_REASON_OVER_CAP else 0,
                                               listed=p.msat >= price, whole=True), acc, excess=excess)
    held: Optional[Held] = None
    uncredited = 0
    if s <= limit:
        seconds = s
        acc.carry = rem
    else:
        seconds = limit
        held_msat, carry = divmod(total - limit * price, 3600)
        if held_msat > _U64:
            return overflow()
        acc.carry = carry
        held = Held(reason, held_msat,
                    superseded_by=grace if reason != pb.HELD_REASON_OVER_CAP else None,
                    cap_seconds=cap_seconds if reason == pb.HELD_REASON_OVER_CAP else 0,
                    listed=held_msat >= price)
        uncredited = held_msat
    if grace is not None:
        used = acc.grace_used.get(grace.id, 0) + seconds
        if used > _U64:
            return overflow()
        acc.grace_used[grace.id] = used

    # 4. Entitlement: every new paid_until is at most now + cap (the cap limit), checked anyway.
    until = start + seconds
    if until > _U64 or acc.credit_seq + 1 > _U64:
        return overflow()
    if move == _CREATE:
        acc.ent = Entitlement(e.id, until)
    elif move == _EXTEND:
        assert acc.ent is not None
        acc.ent.paid_until = until
    elif move == _REPLACE:
        assert acc.ent is not None
        acc.ent.announcement, acc.ent.next, acc.ent.paid_until = e.id, None, until
    else:
        assert acc.ent is not None
        acc.ent.next = Next(e.id, acc.ent.paid_until)
        acc.ent.paid_until = until
    if acc.carry > _U64:
        return overflow()
    acc.credit_seq += 1
    acc.zaps.append(ZapRecord(p.settled_at, seconds))
    return CreditOutcome(True, seconds, uncredited, held, acc, excess=excess)


def held_listed(msat: int, price_msat: int) -> bool:
    """Whether a held payment is listed in Prepaid.held[]: worth at least one hour at its version's price."""
    return price_msat > 0 and msat >= price_msat


def credit_plausible(seconds: int, price_msat: int, msat: int, uncredited: int, prev_price_msat: int) -> bool:
    """A payer's check of a ZapCredit: |seconds × price − (msat − uncredited) × 3600| < max(price, prev_price)."""
    if uncredited > msat or price_msat == 0:
        return False
    return abs(seconds * price_msat - (msat - uncredited) * 3600) < max(price_msat, prev_price_msat)


# Every value the generated enum holds (HELD_REASON_OVERPAID included), named as go-sharenote's HeldName does.
_HELD_NAMES: dict[int, str] = {v.number: v.name[len("HELD_REASON_"):].lower().replace("_", "-")
                               for v in pb.HeldReason.DESCRIPTOR.values}


def held_name(r: int) -> str:
    """A held reason's name: the enum name without its prefix, lowercase, hyphenated."""
    return _HELD_NAMES.get(r, str(r))


# ------------------------------------------------------------------------------------------------ access zaps


def access_zap_tags(announcer: str, version: str, group: str, order: str, msat: int, zap_relays: Sequence[str],
                    own: Sequence[str]) -> list[list[str]]:
    """The tags of an access zap request: p = the announcer, amount, relays (the Zap's relays first, then the
    payer's, at most 8 of those), e = the accepted version, group, order (32 lowercase hex characters)."""
    relays = ["relays", *zap_relays]
    n = 0
    for r in own:
        if n == 8 or r in relays[1:]:
            continue
        relays.append(r)
        n += 1
    return [["p", announcer], ["amount", str(msat)], relays, ["e", version], ["group", group], ["order", order]]


@dataclass(frozen=True)
class ZapTarget:
    """What an access zap request pays for: the version (e), the group and the order id."""

    version: str
    group: str
    order: bytes


def access_zap_target(tags: Sequence[Sequence[str]], announcer: str) -> ZapTarget:
    """What an access zap request with exactly one p equal to ``announcer`` and exactly one e, one group and one order
    of 32 lowercase hex characters pays for. Raises :class:`AccessZapError`."""
    p: list[str] = []
    e: list[str] = []
    g: list[str] = []
    o: list[str] = []
    for t in tags:
        if len(t) < 2:
            continue
        if t[0] == "p":
            p.append(t[1])
        elif t[0] == "e":
            e.append(t[1])
        elif t[0] == "group":
            g.append(t[1])
        elif t[0] == "order":
            o.append(t[1])
    order = parse_order_id(o[0]) if len(o) == 1 else None
    if len(p) != 1 or p[0] != announcer or len(e) != 1 or len(g) != 1 or order is None:
        raise AccessZapError("an access zap request has exactly one p (the announcer), e, group and order")
    return ZapTarget(e[0], g[0], order)
