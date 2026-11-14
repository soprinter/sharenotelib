"""SNP-06 Mining Providers: orders, their cost, quotes, responses and the customer's delivery checks.

* :class:`Order` — the ``POST <url>/orders`` body (``to_json`` / ``from_json``); :func:`check_order` is the
  provider's refusal logic against its announcement, :func:`order_cost` the price cap.
* :func:`parse_response` — ``202`` / ``400`` / ``402`` answers as :class:`Accepted` / :class:`Refused` /
  :class:`PaymentDue`; :func:`should_pay` the customer's rule before paying a quote.
* :class:`Quote` / :class:`QuoteBook` — the provider's quote rules (§Paying).
* :class:`OrderView` — the ``GET <url>/orders/<id>`` answer; :class:`Delivery` — the delivery checks.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Iterable, Mapping, MutableSet, Optional, Union

from . import snp01, snp02, secp256k1
from .errors import SharenoteError
from .nostr import authorization_header, http_auth_event, is_hex64, is_lower_hex
from .snp01 import Note, NoteKey, Outcome, Registry, ZBit
from .snp03 import Price, Provider, is_relay_url

__all__ = [
    "MAX_BINDING",
    "is_order_id",
    "Code",
    "OrderRefused",
    "Order",
    "check_order",
    "order_cost",
    "order_request",
    "Accepted",
    "Refused",
    "PaymentDue",
    "parse_response",
    "should_pay",
    "Quote",
    "QuoteBook",
    "Status",
    "OrderView",
    "DeliveryCheck",
    "Delivery",
]

MAX_BINDING = 1024
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def is_order_id(s: object) -> bool:
    """1 to 64 characters of ``A–Z a–z 0–9 _ -`` (order ids and quotes)."""
    return isinstance(s, str) and _ID.fullmatch(s) is not None


class Code(str, Enum):
    """The ``code`` of a ``400``."""

    UNKNOWN_ALGORITHM = "unknown-algorithm"
    Z_TOO_LARGE = "z-too-large"
    COUNT_OUT_OF_RANGE = "count-out-of-range"
    INVALID_IDENTITY = "invalid-identity"
    INVALID_BINDING = "invalid-binding"
    INVALID_RELAYS = "invalid-relays"
    QUOTE_MISMATCH = "quote-mismatch"
    UNKNOWN_QUOTE = "unknown-quote"


class OrderRefused(SharenoteError):
    """A ``400``: an order the provider will not take."""

    def __init__(self, reason: str, code: Optional[Code] = None):
        super().__init__(reason)
        self.reason = reason
        self.code = code

    def body(self) -> dict:
        b: dict[str, Any] = {"error": self.reason}
        if self.code:
            b["code"] = self.code.value
        return b


# ------------------------------------------------------------------------------------------------ the order


@dataclass(frozen=True)
class Order:
    """An order: ``count`` notes of Z-bit ``z`` in ``g``, credited to ``identity``, bound to ``binding``."""

    g: str
    z: ZBit
    identity: str
    binding: str
    count: int
    relays: tuple[str, ...] = ()
    quote: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "relays", tuple(self.relays))
        if not (is_hex64(self.identity) and secp256k1.is_valid_xonly(bytes.fromhex(self.identity))):
            raise OrderRefused("identity is not a BIP-340 x-only key in lowercase hex", Code.INVALID_IDENTITY)
        if not is_lower_hex(self.binding) or len(self.binding) > 2 * MAX_BINDING:
            raise OrderRefused("binding is lowercase hex of even length, at most 1024 bytes", Code.INVALID_BINDING)
        if not all(is_relay_url(r) for r in self.relays):
            raise OrderRefused("relays are wss:// URLs", Code.INVALID_RELAYS)
        if not isinstance(self.count, int) or isinstance(self.count, bool) or self.count < 1:
            raise OrderRefused("count is a positive integer", Code.COUNT_OUT_OF_RANGE)
        if self.quote is not None and not is_order_id(self.quote):
            raise OrderRefused("quote is not a quote id", Code.UNKNOWN_QUOTE)

    def to_json(self) -> dict:
        d: dict[str, Any] = {"g": self.g, "z": str(self.z), "identity": self.identity, "binding": self.binding, "count": self.count}
        if self.relays:
            d["relays"] = list(self.relays)
        if self.quote is not None:
            d["quote"] = self.quote
        return d

    def body(self) -> bytes:
        return json.dumps(self.to_json(), separators=(",", ":")).encode()

    @classmethod
    def from_json(cls, d: Mapping[str, Any]) -> "Order":
        """Parse an order body. Raises :class:`OrderRefused` (with a code where SNP-06 names one)."""
        if not isinstance(d, Mapping):
            raise OrderRefused("the body is a JSON object")
        for k in ("g", "z", "identity", "binding", "count"):
            if k not in d:
                raise OrderRefused(f"missing {k}")
        if not isinstance(d["g"], str):
            raise OrderRefused("g is a string", Code.UNKNOWN_ALGORITHM)
        try:
            z = ZBit.parse(d["z"])
        except ValueError:
            raise OrderRefused("z is not a Z-bit") from None
        if not isinstance(d["identity"], str):
            raise OrderRefused("identity is a string", Code.INVALID_IDENTITY)
        if not isinstance(d["binding"], str):
            raise OrderRefused("binding is a string", Code.INVALID_BINDING)
        count = d["count"]
        if not isinstance(count, int) or isinstance(count, bool):
            raise OrderRefused("count is a JSON integer", Code.COUNT_OUT_OF_RANGE)
        relays = d.get("relays", [])
        if not isinstance(relays, list) or not all(isinstance(r, str) for r in relays):
            raise OrderRefused("relays is an array of URLs", Code.INVALID_RELAYS)
        quote = d.get("quote")
        if quote is not None and not isinstance(quote, str):
            raise OrderRefused("quote is a string", Code.UNKNOWN_QUOTE)
        return cls(d["g"], z, d["identity"], d["binding"], count, tuple(relays), quote)

    def terms(self) -> tuple:
        """What a quote covers: ``g``, ``z``, ``identity``, ``binding``, ``count`` and ``relays`` (absent = [])."""
        return (self.g, self.z, self.identity, self.binding, self.count, self.relays)


def check_order(order: Order, provider: Provider) -> None:
    """The provider's checks against its own announcement. Raises :class:`OrderRefused`."""
    largest = provider.largest(order.g)
    if largest is None:
        raise OrderRefused(f"{order.g} is not announced", Code.UNKNOWN_ALGORITHM)
    if order.z.target < largest.target:  # Z-bits compare by target
        raise OrderRefused(f"{order.z} is above the announced {largest}", Code.Z_TOO_LARGE)
    if not 1 <= order.count <= provider.max_notes:
        raise OrderRefused(f"count is 1 to {provider.max_notes}", Code.COUNT_OUT_OF_RANGE)


def order_cost(price: Price, z: ZBit, count: int) -> int:
    """⌈amount · count · w(z) / w(price Z-bit)⌉ — the most a provider may ask (in ``price.unit``)."""
    num = price.amount * count * z.weight
    den = price.zbit.weight
    return -(-num // den)


def order_request(sk: "int | bytes", url: str, order: Order, created_at: int) -> tuple[bytes, str]:
    """The body and NIP-98 ``Authorization`` header (with ``payload``) of ``POST <url>/orders``."""
    body = order.body()
    return body, authorization_header(http_auth_event(sk, f"{url}/orders", "POST", created_at, payload=body))


# ------------------------------------------------------------------------------------------------ responses, quotes


@dataclass(frozen=True)
class Accepted:
    order: str


@dataclass(frozen=True)
class Refused:
    error: str
    code: Optional[str] = None


@dataclass(frozen=True)
class PaymentDue:
    amount: int
    unit: str
    quote: str
    expires: Optional[int] = None


Response = Union[Accepted, Refused, PaymentDue]


def parse_response(status: int, body: Mapping[str, Any]) -> Response:
    """Interpret a provider's answer to ``POST /orders``. Raises SharenoteError for an answer out of the spec."""
    if status == 202:
        oid = body.get("order")
        if not isinstance(oid, str) or not is_order_id(oid):
            raise SharenoteError("202 without a valid order id")
        return Accepted(oid)
    if status == 400:
        err = body.get("error")
        if not isinstance(err, str):
            raise SharenoteError("400 without an error")
        code = body.get("code")
        return Refused(err, code if isinstance(code, str) else None)
    if status == 402:
        amount, unit, quote, expires = body.get("amount"), body.get("unit"), body.get("quote"), body.get("expires")
        if not (isinstance(amount, str) and re.fullmatch(r"0|[1-9][0-9]*", amount)) or not isinstance(unit, str) or not isinstance(quote, str) or not is_order_id(quote):
            raise SharenoteError("402 without amount, unit and quote")
        if expires is not None and (not isinstance(expires, int) or isinstance(expires, bool)):
            raise SharenoteError("expires is Unix seconds")
        return PaymentDue(int(amount), unit, quote, expires)
    raise SharenoteError(f"unexpected status {status}")


def should_pay(due: PaymentDue, provider: Provider, order: Order, now: int, margin: int = 60) -> bool:
    """The customer pays a quote only if it is not close to or past ``expires`` (``margin`` seconds) and, when the
    provider prices the algorithm, it asks at most the cap, in the announced unit."""
    if due.expires is not None and now + margin >= due.expires:
        return False
    price = provider.price(order.g)
    if price is None:
        return True
    return due.unit == price.unit and due.amount <= order_cost(price, order.z, order.count)


@dataclass
class Quote:
    """A quote: fixed terms for one ordering key and one order (§Paying)."""

    id: str
    key: str
    terms: tuple
    amount: int
    unit: str
    expires: Optional[int] = None
    order_id: Optional[str] = None  # set once paid

    @property
    def paid(self) -> bool:
        return self.order_id is not None

    def due(self) -> PaymentDue:
        return PaymentDue(self.amount, self.unit, self.id, self.expires)


class QuoteBook:
    """The provider's quotes: issue on ``402``, match a resend carrying ``quote``, settle once paid."""

    def __init__(self) -> None:
        self._q: dict[str, Quote] = {}

    def issue(self, quote_id: str, key: str, order: Order, amount: int, unit: str, expires: Optional[int] = None) -> Quote:
        if not is_order_id(quote_id) or quote_id in self._q:
            raise SharenoteError("a quote id is a fresh order-id string")
        q = Quote(quote_id, key, order.terms(), amount, unit, expires)
        self._q[quote_id] = q
        return q

    def resolve(self, key: str, order: Order, now: int) -> Quote:
        """The quote a resend refers to. ``unknown-quote`` for one never issued or expired unpaid;
        ``quote-mismatch`` for other terms or another key."""
        q = self._q.get(order.quote or "")
        if q is None or (not q.paid and q.expires is not None and now >= q.expires):
            raise OrderRefused("unknown quote", Code.UNKNOWN_QUOTE)
        if q.key != key or q.terms != order.terms():
            raise OrderRefused("the quote was issued for other terms or another key", Code.QUOTE_MISMATCH)
        return q

    def settle(self, quote_id: str, order_id: str) -> Quote:
        """Record a matched payment: from now on the quote answers ``202`` with this order id, forever."""
        q = self._q[quote_id]
        if q.order_id is None:
            if not is_order_id(order_id):
                raise SharenoteError("invalid order id")
            q.order_id = order_id
        return q

    def answer(self, key: str, order: Order, now: int) -> tuple[int, dict]:
        """The answer to a resend carrying ``quote``: ``202`` once paid, ``402`` again until then, ``400`` otherwise."""
        try:
            q = self.resolve(key, order, now)
        except OrderRefused as e:
            return 400, e.body()
        if q.paid:
            return 202, {"order": q.order_id}
        body: dict[str, Any] = {"amount": str(q.amount), "unit": q.unit, "quote": q.id}
        if q.expires is not None:
            body["expires"] = q.expires
        return 402, body


# ------------------------------------------------------------------------------------------------ status, delivery


class Status(str, Enum):
    MINING = "mining"
    DONE = "done"
    FAILED = "failed"


@dataclass(frozen=True)
class OrderView:
    """``GET <url>/orders/<id>``: the order's fields, its status, the notes so far, and ``error`` when failed."""

    order: Order
    status: Status
    notes: tuple[bytes, ...]
    error: Optional[str] = None

    @classmethod
    def from_json(cls, d: Mapping[str, Any]) -> "OrderView":
        try:
            status = Status(d.get("status"))
        except ValueError:
            raise SharenoteError("status is mining, done or failed") from None
        notes = d.get("notes")
        if not isinstance(notes, list) or not all(is_lower_hex(n) for n in notes):
            raise SharenoteError("notes is an array of lowercase record hex")
        err = d.get("error")
        return cls(Order.from_json(d), status, tuple(bytes.fromhex(n) for n in notes), err if isinstance(err, str) else None)

    def to_json(self) -> dict:
        d = self.order.to_json()
        d.update(status=self.status.value, notes=[n.hex() for n in self.notes])
        if self.error is not None:
            d["error"] = self.error
        return d


class DeliveryCheck(IntEnum):
    """The delivery checks, in order (SNP-06 §Checking a delivery)."""

    ATTRIBUTED = 1  # SNP-01 record checks 1–5 give ATTRIBUTED
    MATCHES_ORDER = 2  # algorithm, identity and binding equal the order's
    ZBIT = 3  # Z-bit at least the order's z
    NEW = 4  # (algorithm, H) never received before


@dataclass
class Delivery:
    """The customer's view of one order's deliveries.

    ``received`` — the keys already received, across orders and ordering keys (a note is received once it passes
    check 1); shared by the caller between orders and updated here.
    """

    order: Order
    received: MutableSet[NoteKey] = field(default_factory=set)
    registry: Registry = snp02.REGISTRY
    counted: list[Note] = field(default_factory=list)
    _checked: dict[bytes, Optional[DeliveryCheck]] = field(default_factory=dict)

    def check(self, raw: bytes) -> tuple[Optional[DeliveryCheck], Outcome]:
        """The first failing check of a note (None when it passes), without recording anything."""
        out = snp01.verify(raw, self.registry)
        if not out.ok:
            return DeliveryCheck.ATTRIBUTED, out
        rec = out.record
        assert rec is not None
        if rec.algorithm != self.order.g or rec.identity.hex() != self.order.identity or rec.binding.hex() != self.order.binding:
            return DeliveryCheck.MATCHES_ORDER, out
        if rec.target > self.order.z.target:  # Z-bits compare by target
            return DeliveryCheck.ZBIT, out
        if out.note.key in self.received:
            return DeliveryCheck.NEW, out
        return None, out

    def receive(self, notes: Iterable[bytes]) -> list[tuple[bytes, Optional[DeliveryCheck]]]:
        """Check the notes of a ``GET`` (listed again or not); a note already seen in this order is checked once.
        A note is recorded as received once it passes check 1 (ATTRIBUTED), whether or not it then passes checks 2–4
        or counts; at most ``count`` passing notes are counted."""
        results = []
        for raw in notes:
            raw = bytes(raw)
            if raw in self._checked:
                results.append((raw, self._checked[raw]))
                continue
            failed, out = self.check(raw)
            if out.ok:
                self.received.add(out.note.key)
            if failed is None:
                if len(self.counted) < self.order.count:
                    self.counted.append(out.note)
            self._checked[raw] = failed
            results.append((raw, failed))
        return results

    @property
    def complete(self) -> bool:
        return len(self.counted) >= self.order.count
