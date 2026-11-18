"""SNP-09 Access Paid in Work: a service charges for a call in Sharenotes bound to its origin and epoch.

* :class:`PriceHeader` — the ``Sharenote-Price`` header (format / parse, HTTP list rules).
* :func:`serialize_origin`, :func:`binding` — the payment binding ``SHA-256(origin) ‖ epoch``.
* :func:`payment_header` / :func:`parse_payment_header` — the ``Sharenote`` header.
* :func:`caller_auth` / :func:`check_caller` — the keyed caller proof (``Sharenote-Auth``).
* :class:`Service` — service checks 1–10 against a :class:`SpentSet`, epochs (:class:`Epochs`) and sessions.
* :func:`mcp_payment_required`, :func:`parse_mcp_payment_required`, :func:`mcp_notes`, :func:`mcp_may_pay` — MCP.
"""
from __future__ import annotations

import hashlib
import math
import re
import secrets
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional, Protocol, Sequence, Union

from . import _json, _uts46, snp01, snp02
from ._dec import dec
from ._json import JsonNumber
from .errors import SharenoteError
from .nostr import (Event, EventError, HttpAuthError, authorization_header, check_http_auth, http_auth_event,
                    read_base64_event)
from .snp01 import Registry, ZBit

__all__ = [
    "PRICE_HEADER",
    "PAYMENT_HEADER",
    "ERROR_HEADER",
    "AUTH_HEADER",
    "MAX_AUTH",
    "AuthReadError",
    "read_auth",
    "SESSION_HEADER",
    "DEFAULT_SIZE",
    "MIN_MAX",
    "MIN_AUX_SIZE",
    "MAX_NUMBER",
    "MAX_SESSION",
    "NO_PRICE_STATUS",
    "Refusal",
    "PriceError",
    "NoPriceError",
    "Price",
    "Terms",
    "PriceHeader",
    "serialize_origin",
    "binding",
    "payment_header",
    "parse_payment_header",
    "notes_digest",
    "caller_auth",
    "check_caller",
    "Call",
    "spent_key",
    "SpentSet",
    "MemorySpentSet",
    "Epochs",
    "EpochScheduleError",
    "EpochRangeError",
    "valid_schedule",
    "SessionStore",
    "Sessions",
    "Result",
    "Service",
    "mcp_payment_required",
    "mcp_no_price",
    "parse_mcp_payment_required",
    "mcp_notes",
    "mcp_may_pay",
]

PRICE_HEADER = "Sharenote-Price"
PAYMENT_HEADER = "Sharenote"
ERROR_HEADER = "Sharenote-Error"
AUTH_HEADER = "Sharenote-Auth"
SESSION_HEADER = "Sharenote-Session"
DEFAULT_SIZE = 256
MIN_MAX = 16
MIN_AUX_SIZE = 2048
MAX_NUMBER = 2**53 - 1
"""The largest number of a price field: 2^53 - 1, which every common integer type holds exactly."""
MAX_SESSION = 2**32 - 1
"""The largest ``session``, in seconds: below 2^32, so it adds to a time without overflow in any language."""
NO_PRICE_STATUS = 503
"""The status of a service with no price (SNP-09 §Epochs): ``503 Service Unavailable``, without ``Sharenote-Price``."""
_U32 = 1 << 32
_NUM = re.compile(r"0|[1-9][0-9]*")


class Refusal(str, Enum):
    """``Sharenote-Error`` reasons."""

    COUNT = "count"
    SIZE = "size"
    PROOF = "proof"
    BINDING = "binding"
    ALGORITHM = "algorithm"
    DUPLICATE = "duplicate"
    SPENT = "spent"
    AMOUNT = "amount"
    CALLER = "caller"
    SESSION = "session"


class PriceError(SharenoteError):
    """A ``Sharenote-Price`` header with no usable price."""


class NoPriceError(PriceError):
    """The ``503`` of a service with no price (SNP-09 §Epochs): no epoch left to advertise; the client does not pay."""


# ------------------------------------------------------------------------------------------------ price header


@dataclass(frozen=True)
class Price:
    """One price: ``z`` in algorithm ``g``."""

    g: str
    z: ZBit


@dataclass(frozen=True)
class Terms:
    """The service fields, identical in every price, defaults resolved: ``size`` 256 unless sent, ``keyed`` false,
    ``session`` None for one call. Numbers are at most :data:`MAX_NUMBER`, ``session`` at most
    :data:`MAX_SESSION`; never ``keyed`` together with a ``session`` (P3F7-3). The header carries ``size`` exactly when
    it is not 256."""

    epoch: int
    until: int
    period: int
    max: int
    size: int = DEFAULT_SIZE
    keyed: bool = False
    session: Optional[int] = None

    def __post_init__(self) -> None:
        if not 0 <= self.epoch < _U32:
            raise PriceError("epoch is below 2^32")
        if self.period < 1:
            raise PriceError("period is at least 1")
        if self.max < MIN_MAX:
            raise PriceError("max is at least 16")
        if self.size < DEFAULT_SIZE:
            raise PriceError("size is at least 256")
        if self.session is not None and not 1 <= self.session <= MAX_SESSION:
            raise PriceError("session is at least 1 second and below 2^32 (absent: one call)")
        if self.keyed and self.session is not None:
            # P3F7-3 (go-sharenote snp09.ErrPriceKeyedSession): a session token is a bearer credential that would serve
            # calls without the caller proof keyed exists for, so the price is not usable — in the header and MCP
            # readers, and in a service's configuration (never charged, whatever token a call presents).
            raise PriceError("keyed and session together: no usable price")
        if self.until < 0:
            raise PriceError("numbers are non-negative")
        if max(self.until, self.period, self.max, self.size) > MAX_NUMBER:
            raise PriceError("numbers are at most 2^53 - 1")

    @property
    def record_size(self) -> int:
        return self.size

    def fields(self) -> list[tuple[str, str]]:
        """The service fields as sent: ``size`` only when not 256, ``keyed`` only when true, ``session`` only when
        set."""
        f = [("epoch", self.epoch), ("until", self.until), ("period", self.period), ("max", self.max)]
        if self.size != DEFAULT_SIZE:
            f.append(("size", self.size))
        if self.keyed:
            f.append(("keyed", 1))
        if self.session is not None:
            f.append(("session", self.session))
        return [(k, str(v)) for k, v in f]


_KNOWN_KEYS = frozenset({"g", "z", "epoch", "until", "period", "max", "size", "keyed", "session"})


@dataclass(frozen=True)
class PriceHeader:
    prices: tuple[Price, ...]
    terms: Terms

    def __post_init__(self) -> None:
        object.__setattr__(self, "prices", tuple(self.prices))
        if not self.prices:
            raise PriceError("at least one price")
        gs = [p.g for p in self.prices]
        if len(set(gs)) != len(gs):
            raise PriceError("one price per algorithm")
        if any(g in snp02.AUX_ALGORITHMS for g in gs) and self.terms.size < MIN_AUX_SIZE:
            raise PriceError("a service pricing an -aux algorithm sends size, at least 2048")

    def price(self, g: str) -> Optional[Price]:
        return next((p for p in self.prices if p.g == g), None)

    def format(self) -> str:
        """``g=…;z=…;epoch=…;until=…;period=…;max=…[;size=…][;keyed=1][;session=…]``, prices joined by ``,``."""
        tail = ";".join(f"{k}={v}" for k, v in self.terms.fields())
        return ",".join(f"g={p.g};z={p.z};{tail}" for p in self.prices)

    @classmethod
    def parse(cls, value: Union[str, Sequence[str]]) -> "PriceHeader":
        """Parse one header value, or several header lines (combined as an HTTP list). Raises :class:`PriceError`."""
        text = value if isinstance(value, str) else ",".join(value)
        items = []
        for item in (x.strip() for x in text.split(",")):
            if not item:
                continue
            kv: dict[str, str] = {}
            for part in (y.strip() for y in item.split(";")):
                if not part:
                    continue
                k, sep, v = part.partition("=")
                k, v = k.strip(), v.strip()
                if not sep or not k:
                    raise PriceError(f"not key=value: {part!r}")
                if k not in _KNOWN_KEYS:
                    continue  # unknown keys are ignored
                if k in kv:
                    raise PriceError(f"{k} given twice in one price")
                kv[k] = v
            items.append(kv)
        return _price_header(items)


def _read_price(kv: Mapping[str, str]) -> tuple[Price, Terms]:
    """One price from its fields, each value as the header writes it. Raises :class:`PriceError`."""
    for k in ("g", "z", "epoch", "until", "period", "max"):
        if k not in kv:
            raise PriceError(f"{k} is required")
    g = kv["g"]
    if not g or not snp01.valid_algorithm_id(g) or any(c in g for c in ",;="):
        raise PriceError("g is an algorithm id: lowercase ASCII, without ',', ';' or '='")
    nums: dict[str, int] = {}
    for k in ("epoch", "until", "period", "max", "size", "session"):
        # at most 16 digits (2^53 - 1 has 16), decided by its length before it is converted (SNP-01 §Decimals)
        if k in kv:
            n = dec(kv[k], 16)
            if n is None:
                raise PriceError(f"{k} is a decimal without sign or leading zeros, at most 2^53 - 1")
            nums[k] = n
    if "keyed" in kv and kv["keyed"] != "1":
        raise PriceError("keyed is 1")
    terms = Terms(
        nums["epoch"], nums["until"], nums["period"], nums["max"],
        nums.get("size", DEFAULT_SIZE), "keyed" in kv, nums.get("session"),
    )
    try:
        return Price(g, ZBit.parse(kv["z"])), terms
    except ValueError:
        raise PriceError("z is not a Z-bit") from None


def _price_header(items: Iterable[Mapping[str, str]]) -> PriceHeader:
    """The prices of ``items`` (each a price's fields), service fields identical after defaults."""
    prices, terms_seen = [], None
    for kv in items:
        price, terms = _read_price(kv)
        if terms_seen is not None and terms != terms_seen:
            raise PriceError("service fields differ between prices (compared after defaults)")
        terms_seen = terms
        prices.append(price)
    if terms_seen is None:
        raise PriceError("no price")
    return PriceHeader(tuple(prices), terms_seen)


# ------------------------------------------------------------------------------------------------ binding, notes header


_UNPAYABLE_RANGES = ((0x00, 0x20), (0x7F, 0xA0), (0x5C, 0x5C), (0x1680, 0x1680), (0x2000, 0x200A), (0x2028, 0x2029),
                     (0x202F, 0x202F), (0x205F, 0x205F), (0x3000, 0x3000))


def _unpayable(ch: str) -> bool:
    """Whether ``ch`` may not occur anywhere in a payable URL: a backslash, a C0 or C1 control, DEL, or a Unicode
    White_Space character."""
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in _UNPAYABLE_RANGES)


def _ends_in_number(host: str) -> bool:
    """Whether the last label of an A-label host is a number — all decimal digits, or ``0x`` followed by hex digits:
    such a host is an IPv4 address to URL parsers, not a domain name."""
    last = host.rpartition(".")[2]
    if last.startswith("0x"):
        return all(c in "0123456789abcdef" for c in last[2:])
    return all(c in "0123456789" for c in last)


def serialize_origin(url: str) -> str:
    """The origin of a payable URL, serialized as RFC 6454 §6.2 — lowercase scheme and host, default port omitted:
    ``https://api.example``. A caller passes the URL that returned the 402.

    The URL is parsed by RFC 3986 (not WHATWG): scheme ``https`` and an authority whose host is a domain name.
    Refused, as not payable: another scheme or no authority; whitespace, a control character or a backslash anywhere;
    user information; an IP literal — bracketed (IPv6, IPvFuture) or a host whose last label is a number (decimal, or
    hex after ``0x``), as ``127.0.0.1``, ``127.1``, ``0x7f.1`` and ``2130706433`` are; percent-encoding in the host;
    a port that is not a decimal number up to 65535. The host becomes an IDNA A-label by UTS #46 non-transitional
    processing with CheckHyphens, CheckBidi, CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength on the Unicode 15.0
    tables, with IDNA2008 validity (NV8 and XV8 refused, CONTEXTO not applied); a trailing root dot is refused.
    Raises :class:`SharenoteError` when ``url`` is not payable."""
    if not isinstance(url, str) or any(_unpayable(ch) for ch in url):
        raise SharenoteError("not payable: whitespace, a control character or a backslash")
    scheme, colon, rest = url.partition(":")
    if not colon or scheme.lower() != "https" or not rest.startswith("//"):
        raise SharenoteError("not payable: not an https URL with an authority")
    rest = rest[2:]
    end = min((k for k in (rest.find(c) for c in "/?#") if k >= 0), default=len(rest))
    authority = rest[:end]
    host, colon, port = authority.rpartition(":")
    if not colon:
        host, port = authority, ""
    if not host or any(c in host for c in "@[]%:"):
        raise SharenoteError("not payable: user information, an IP literal or percent-encoding in the host")
    try:
        a = _uts46.to_ascii(host)
    except _uts46.HostError as e:
        raise SharenoteError(f"not payable: the host is not a valid IDNA name: {e}") from None
    if _ends_in_number(a):
        raise SharenoteError("not payable: the host is an IPv4 address")
    origin = "https://" + a
    if port:
        # leading zeros read as the URL parser reads them; the value by its length before converting (SNP-01 §Decimals)
        n = dec(port.lstrip("0") or "0", 5) if all(c in "0123456789" for c in port) else None
        if n is None or n > 65535:
            raise SharenoteError("not payable: the port is not a decimal number up to 65535")
        if n != 443:
            origin += f":{n}"
    return origin


def binding(origin: str, epoch: int) -> bytes:
    """``SHA-256(origin) ‖ epoch`` (4 bytes, big-endian): the 36-byte payment binding."""
    if not 0 <= epoch < _U32:
        raise ValueError("epoch is below 2^32")
    return hashlib.sha256(origin.encode()).digest() + epoch.to_bytes(4, "big")


def payment_header(records: Iterable[bytes]) -> str:
    """The ``Sharenote`` header: lowercase hex records separated by ``,``."""
    return ",".join(r.hex() for r in records)


def parse_payment_header(value: Union[str, Sequence[str]]) -> list[str]:
    """The records' hex strings, in header order (repeated lines combined, whitespace and empty elements ignored)."""
    text = value if isinstance(value, str) else ",".join(value)
    return [x.strip() for x in text.split(",") if x.strip()]


def notes_digest(records: Sequence[bytes]) -> str:
    """SHA-256 of the records' bytes concatenated in header order, hex: the ``sharenote`` tag."""
    return hashlib.sha256(b"".join(records)).hexdigest()


def spent_key(record: bytes) -> bytes:
    """The spent-set key: SHA-256 of the record bytes."""
    return hashlib.sha256(record).digest()


# ------------------------------------------------------------------------------------------------ caller proof


def caller_auth(
    sk: "int | bytes", origin: str, target: str, method: str, records: Sequence[bytes], created_at: int, body: Optional[bytes] = None
) -> str:
    """``Sharenote-Auth``: the padded base64 of a NIP-98 event (no scheme) signed by the notes' identity, with
    ``u`` = origin + request target, ``method``, ``["sharenote", <digest>]`` and ``payload`` when there is a body (a
    body of 0 bytes is none, P3F7-11)."""
    ev = http_auth_event(sk, origin + target, method, created_at, payload=_body_of(body), extra_tags=[["sharenote", notes_digest(records)]])
    return authorization_header(ev, scheme=False)


@dataclass(frozen=True)
class Call:
    """What a keyed service needs of the call to check a caller proof."""

    auth: Optional[str]
    target: str
    method: str
    now: int
    body: Optional[bytes] = None


#: The longest ``Sharenote-Auth`` value a service reads (SNP-09 §Caller proof, P3F5O-6): 16 KiB, as SNP-07's
#: authorization header (the value, no scheme).
MAX_AUTH = 16 << 10


class AuthReadError(HttpAuthError):
    """A ``Sharenote-Auth`` value no SNP reader takes (go-sharenote ``snp09.ErrAuthRead``): not the canonical padded
    standard base64 (RFC 4648 §4: no line break, no other alphabet, zero pad bits) of at most :data:`MAX_AUTH`
    characters, or whose bytes are not an event text SNP-01 §Reading an event reads. The call fails check 9
    (caller)."""


def read_auth(value: str) -> Event:
    """Read a ``Sharenote-Auth`` value the one way every SDK reads it (SNP-01 §Reading JSON, its third bytes path;
    P3F5-1; go-sharenote ``snp09.ReadAuth``): :func:`~sharenotelib.nostr.read_base64_event` with :data:`MAX_AUTH` —
    never a lenient decoder that skips line breaks, folds key case, keeps the last of two keys or reads an invalid byte
    as U+FFFD. Raises :class:`AuthReadError`."""
    try:
        return read_base64_event(value, MAX_AUTH)
    except EventError as e:
        raise AuthReadError(f"Sharenote-Auth not read: {e}") from None


def _body_of(body: Optional[bytes]) -> Optional[bytes]:
    """The request body as SNP-09 §Caller proof reads it (P3F7-11; go-sharenote ``snp09.bodyOf``): a body of 0 bytes
    is no body — a service whose framework gives ``b""`` for every request and a caller that sends none agree."""
    return body if body else None


def _caller_tags(ev: Event, body: Optional[bytes]) -> bool:
    """The caller proof's tag shapes (SNP-09 §Caller proof, P3F6-1; go-sharenote ``snp09.callerTags``), checked before
    the NIP-98 checks: exactly one ``u`` and exactly one ``method`` tag, at most one ``payload`` tag — exactly one
    when there is a body —, each of exactly two elements, the payload the lowercase hex SHA-256 of the body (of the
    empty body when there is none; a body of 0 bytes is none, P3F7-11). Every tag with one of these names counts, whatever its length: no reader takes the
    first of two, skips a short one or folds the payload's case."""
    u = [t for t in ev.tags if t and t[0] == "u"]
    method = [t for t in ev.tags if t and t[0] == "method"]
    payload = [t for t in ev.tags if t and t[0] == "payload"]
    if len(u) != 1 or len(u[0]) != 2 or len(method) != 1 or len(method[0]) != 2 or len(payload) > 1:
        return False
    if body is not None and len(payload) != 1:
        return False
    if payload:
        return len(payload[0]) == 2 and payload[0][1] == hashlib.sha256(body or b"").hexdigest()
    return True


def check_caller(call: Call, origin: str, identity: str, records: Sequence[bytes], window: int = 60) -> bool:
    """True when ``call.auth`` is a valid caller proof by ``identity`` for this call and these notes."""
    if call.auth is None:
        return False
    try:
        ev = read_auth(call.auth)
    except HttpAuthError:
        return False
    body = _body_of(call.body)
    if not _caller_tags(ev, body):
        return False
    try:
        check_http_auth(ev, origin + call.target, call.method, call.now, payload=body, window=window, pubkey=identity)
    except HttpAuthError:
        return False
    sn = ev.all("sharenote")  # exactly one, of exactly two elements (SNP-09 §Caller proof, P3R7-PAR-06)
    return len(sn) == 1 and len(sn[0]) == 1 and sn[0][0] == notes_digest(records)


# ------------------------------------------------------------------------------------------------ spent-set, epochs, sessions


class SpentSet(Protocol):
    """Shared by every acceptor at one origin."""

    def contains_any(self, keys: Iterable[bytes]) -> bool: ...

    def add_all(self, keys: Sequence[bytes], epoch: int) -> bool:
        """Record all keys atomically under ``epoch``; False (recording nothing) if any is already present."""
        ...

    def drop_through(self, epoch: int) -> None:
        """Forget entries recorded under epochs ≤ ``epoch``."""
        ...


class MemorySpentSet:
    """An in-process :class:`SpentSet` (thread-safe)."""

    def __init__(self) -> None:
        self._keys: dict[bytes, int] = {}
        self._lock = threading.Lock()

    def contains_any(self, keys: Iterable[bytes]) -> bool:
        with self._lock:
            return any(k in self._keys for k in keys)

    def add_all(self, keys: Sequence[bytes], epoch: int) -> bool:
        with self._lock:
            if any(k in self._keys for k in keys):
                return False
            for k in keys:
                self._keys[k] = epoch
            return True

    def drop_through(self, epoch: int) -> None:
        with self._lock:
            for k in [k for k, e in self._keys.items() if e <= epoch]:
                del self._keys[k]

    def __len__(self) -> int:
        return len(self._keys)

    def __contains__(self, k: object) -> bool:
        return k in self._keys


class EpochScheduleError(SharenoteError):
    """An invalid epoch schedule: ``e0`` at least 0, ``period`` at least 1, ``e0 + period`` at most 2^53 - 1."""


class EpochRangeError(SharenoteError):
    """An epoch that cannot be advertised: numbered 2^32 or more, or ending after :data:`MAX_NUMBER` (SNP-09 §Epochs).
    A service that reaches one has no price to send and must not accept payments."""


def valid_schedule(e0: int, period: int) -> bool:
    """Whether (``e0``, ``period``) is a valid epoch schedule: integers, ``e0 >= 0``, ``period >= 1`` and
    ``e0 + period <= MAX_NUMBER`` (the end of epoch 0)."""
    return _is_int(e0) and _is_int(period) and e0 >= 0 and period >= 1 and e0 + period <= MAX_NUMBER


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


@dataclass
class Epochs:
    """Epoch e runs from ``e0 + e·period`` to ``until = e0 + (e+1)·period`` (SNP-09 §Epochs). ``highest`` is the highest
    epoch issued (persist it): the epoch never decreases. ``recovering_from`` = h after a possible loss of spent
    entries. The schedule is checked at construction (:class:`EpochScheduleError`); a call that would advertise an
    epoch numbered 2^32 or more, or ending after 2^53 - 1, raises :class:`EpochRangeError` and changes nothing."""

    e0: int
    period: int
    highest: int = 0
    recovering_from: Optional[int] = None

    def __post_init__(self) -> None:
        if not valid_schedule(self.e0, self.period):
            raise EpochScheduleError("epoch schedule: e0 at least 0, period at least 1, e0 + period at most 2^53 - 1")
        if not (_is_int(self.highest) and 0 <= self.highest < _U32):
            raise EpochRangeError("highest is an epoch, below 2^32")
        h, self.recovering_from = self.recovering_from, None
        if h is not None:
            self.lost_entries(h)

    def until(self, epoch: int) -> int:
        """When ``epoch`` ends, ``e0 + (epoch+1)·period``; :class:`EpochRangeError` when it cannot be advertised."""
        if not (_is_int(epoch) and 0 <= epoch < _U32):
            raise EpochRangeError(f"epoch {epoch} is not below 2^32")
        u = self.e0 + (epoch + 1) * self.period
        if u > MAX_NUMBER:
            raise EpochRangeError(f"epoch {epoch} ends after 2^53 - 1")
        return u

    def lost_entries(self, h: int) -> None:
        """Spent entries may be lost; ``h`` is the highest epoch payments may have been accepted in. Payments are
        refused until the epoch reaches ``h + 2``. :class:`EpochRangeError`, recording nothing, when ``h + 2`` cannot
        be advertised: the service then has no epoch left and must not accept payments."""
        if not (_is_int(h) and h >= 0):
            raise EpochRangeError("h is an epoch, at least 0")
        self.until(h + 2)
        self.recovering_from = h if self.recovering_from is None else max(self.recovering_from, h)

    def _window(self, now: int) -> tuple[int, int, int, bool]:
        """(current, epoch to advertise, its until, accepting) at ``now``; raises ``highest`` only on success."""
        t = math.floor(now)
        cur = max(self.highest, (t - self.e0) // self.period if t >= self.e0 else 0)
        floor = 0 if self.recovering_from is None else self.recovering_from + 2
        if cur >= _U32:
            raise EpochRangeError(f"epoch {cur} is not below 2^32")
        epoch = max(cur, floor)
        until = self.until(epoch)
        self.highest = cur
        if cur >= floor:
            self.recovering_from = None
        return cur, epoch, until, cur >= floor

    def current(self, now: int) -> int:
        """The current epoch at ``now``, never below the highest issued (which it raises)."""
        return self._window(now)[0]

    def refusing(self, now: int) -> bool:
        """Whether payments are refused at ``now``: the epoch has not reached ``h + 2`` after lost spent entries."""
        return not self._window(now)[3]

    def advertised(self, now: int) -> tuple[int, int]:
        """(``epoch``, ``until``) to advertise: during recovery ``h + 2`` and ``e0 + (h+3)·period``."""
        _, epoch, until, _ = self._window(now)
        return epoch, until


class SessionStore(Protocol):
    """Where a service keeps its session tokens (SNP-09 §Sessions), shared by every acceptor at one origin and kept
    across restarts: a token issued at ``now`` covers every charged call before ``now + seconds``."""

    seconds: int

    def issue(self, now: int) -> str:
        """Start a session at ``now`` and return its token, an opaque string of visible ASCII."""
        ...

    def valid(self, token: Optional[str], now: int) -> bool:
        """Whether ``token`` is a live session at ``now``."""
        ...


class Sessions:
    """An in-process :class:`SessionStore`: session tokens, opaque visible-ASCII strings covering every charged call
    for ``seconds``."""

    def __init__(self, seconds: int) -> None:
        if not 1 <= seconds <= MAX_SESSION:
            raise PriceError("session is at least 1 second and below 2^32")
        self.seconds = seconds
        self._tokens: dict[str, int] = {}

    def issue(self, now: int) -> str:
        t = secrets.token_urlsafe(32)
        self._tokens[t] = now + self.seconds
        return t

    def valid(self, token: Optional[str], now: int) -> bool:
        return token is not None and self._tokens.get(token, -1) > now


# ------------------------------------------------------------------------------------------------ service


@dataclass(frozen=True)
class Result:
    """A service answer: ``200`` (served), ``402`` with a refusal (None for an unpaid call), or ``503``
    (:data:`NO_PRICE_STATUS`) when the service has no price, without headers."""

    status: int
    error: Optional[Refusal] = None
    check: Optional[int] = None
    spent: tuple[bytes, ...] = ()
    session: Optional[str] = None
    headers: Mapping[str, str] = field(default_factory=dict)

    @property
    def served(self) -> bool:
        return self.status == 200


class Service:
    """A service charging in work at one origin (SNP-09 §Service checks)."""

    def __init__(
        self,
        origin: str,
        prices: Sequence[Price],
        epochs: Epochs,
        max_notes: int = MIN_MAX,
        size: int = DEFAULT_SIZE,
        keyed: bool = False,
        session: Optional[int] = None,
        spent: Optional[SpentSet] = None,
        registry: Registry = snp02.REGISTRY,
        sessions: Optional[SessionStore] = None,
    ):
        """``session`` is the seconds one payment buys; ``sessions`` the store of its tokens (default: an in-process
        :class:`Sessions`; with it, ``session`` defaults to its ``seconds`` and must equal them)."""
        if serialize_origin(origin) != origin:
            raise SharenoteError("origin must be the serialized origin (RFC 6454)")
        self.origin = origin
        self.prices = tuple(prices)
        self.epochs = epochs
        self.max_notes = max_notes
        self.size = size
        self.keyed = keyed
        self.spent: SpentSet = spent if spent is not None else MemorySpentSet()
        self.registry = registry
        if sessions is not None and session is not None and sessions.seconds != session:
            raise SharenoteError("the session store's seconds differ from session")
        self.sessions: Optional[SessionStore] = sessions if sessions is not None else Sessions(session) if session is not None else None
        self._header(0, epochs.until(0))  # validates the configuration

    def _header(self, epoch: int, until: int) -> PriceHeader:
        terms = Terms(epoch, until, self.epochs.period, self.max_notes, self.size, self.keyed, self.sessions.seconds if self.sessions else None)
        return PriceHeader(self.prices, terms)

    def price_header(self, now: int) -> PriceHeader:
        """The ``Sharenote-Price`` to send at ``now`` (the recovery epoch while refusing); :class:`EpochRangeError`
        when the service has no epoch left to advertise, and so no price."""
        return self._header(*self.epochs.advertised(now))

    def _refuse(self, err: Refusal, check: Optional[int], header: PriceHeader, spent: Sequence[bytes] = ()) -> Result:
        return Result(402, err, check, tuple(spent), None, {PRICE_HEADER: header.format(), ERROR_HEADER: err.value})

    def check(self, notes: Sequence[str], epoch: int, call: Optional[Call] = None) -> Result:
        """Service checks 1–10 for the hex records of one call, with ``epoch`` the current epoch. Records the notes
        as spent when every check passes (and the passing ones when check 10 fails). A call without notes is unpaid,
        not refused: ``402`` with the price and no ``Sharenote-Error``."""
        return self._check(notes, epoch, True, self._header(epoch, self.epochs.until(epoch)), call)

    def _check(self, notes: Sequence[str], epoch: int, accepting: bool, header: PriceHeader, call: Optional[Call]) -> Result:
        """:meth:`check`, with ``accepting`` false while recovering from lost spent entries: every payment is then
        refused at check 4 (``binding``), after checks 1–3. ``header`` is the price sent with a ``402``."""
        if not notes:
            return Result(402, headers={PRICE_HEADER: header.format()})  # unpaid: the price, no Sharenote-Error
        size = self.size
        if len(notes) > self.max_notes:
            return self._refuse(Refusal.COUNT, 1, header)
        if any(len(h) > 2 * size for h in notes):
            return self._refuse(Refusal.SIZE, 2, header)
        parsed = []
        for h in notes:
            if not re.fullmatch(r"(?:[0-9a-f]{2})+", h):
                return self._refuse(Refusal.PROOF, 3, header)
            raw = bytes.fromhex(h)
            try:
                parsed.append((raw, snp01.parse(raw, self.registry)))
            except snp01.RecordError:
                return self._refuse(Refusal.PROOF, 3, header)
        ok_bindings = {binding(self.origin, epoch)} | ({binding(self.origin, epoch - 1)} if epoch >= 1 else set())
        if not accepting or any(rec.binding not in ok_bindings for _, rec in parsed):
            return self._refuse(Refusal.BINDING, 4, header)
        algs = {rec.algorithm for _, rec in parsed}
        price = next((p for p in self.prices if algs == {p.g}), None)
        if len(algs) != 1 or price is None:
            return self._refuse(Refusal.ALGORITHM, 5, header)
        keys = [spent_key(raw) for raw, _ in parsed]
        if len(set(keys)) != len(keys):
            return self._refuse(Refusal.DUPLICATE, 6, header)
        if self.spent.contains_any(keys):
            return self._refuse(Refusal.SPENT, 7, header)
        if sum(rec.weight for _, rec in parsed) < price.z.weight:
            return self._refuse(Refusal.AMOUNT, 8, header)
        if self.keyed:
            idents = {rec.identity for _, rec in parsed}
            if call is None or len(idents) != 1 or not check_caller(call, self.origin, next(iter(idents)).hex(), [r for r, _ in parsed]):
                return self._refuse(Refusal.CALLER, 9, header)
        order = sorted(range(len(parsed)), key=lambda i: -parsed[i][1].weight)  # stable: ties in header order
        passed: list[bytes] = []
        for i in order:
            if not snp01.verify(parsed[i][0], self.registry).ok:
                self.spent.add_all(passed, epoch)
                return self._refuse(Refusal.PROOF, 10, header, passed)
            passed.append(keys[i])
        if not self.spent.add_all(keys, epoch):
            return self._refuse(Refusal.SPENT, 7, header)  # taken by a concurrent call
        return Result(200, spent=tuple(keys))

    def handle(self, notes: Sequence[str], now: int, call: Optional[Call] = None, session_token: Optional[str] = None) -> Result:
        """A charged call at ``now``: a valid session token serves it (notes ignored, not spent); otherwise the notes
        go through :meth:`check`; no notes gives ``402`` (with ``session`` when a token was sent). When the service
        has no epoch left to advertise, it has no price: ``503`` without headers, paid or not, nothing spent
        (SNP-09 §Epochs)."""
        if self.sessions is not None and self.sessions.valid(session_token, now):
            return Result(200, session=session_token)
        try:
            current, epoch, until, accepting = self.epochs._window(now)
        except EpochRangeError:
            return Result(NO_PRICE_STATUS)
        header = self._header(epoch, until)
        if not notes:
            if session_token is not None:
                return self._refuse(Refusal.SESSION, None, header)
            return Result(402, headers={PRICE_HEADER: header.format()})
        res = self._check(notes, current, accepting, header, call)
        if res.served and self.sessions is not None:
            tok = self.sessions.issue(now)
            return Result(200, spent=res.spent, session=tok, headers={SESSION_HEADER: tok})
        return res

    def prune(self, lowest_acceptor_epoch: int) -> None:
        """Drop spent entries of epochs every acceptor has left behind (``e`` once all reach ``e + 2``)."""
        self.spent.drop_through(lowest_acceptor_epoch - 2)


# ------------------------------------------------------------------------------------------------ MCP


def mcp_payment_required(origin: str, header: PriceHeader, error: Optional[Refusal] = None) -> dict:
    """The JSON-RPC error of an unpaid (or refused) MCP call: §Price fields except ``keyed`` and ``session``."""
    t = header.terms
    prices = []
    for p in header.prices:
        d: dict[str, Any] = {"g": p.g, "z": str(p.z), "epoch": t.epoch, "until": t.until, "period": t.period, "max": t.max}
        if t.size != DEFAULT_SIZE:
            d["size"] = t.size
        prices.append(d)
    data: dict[str, Any] = {"origin": origin, "prices": prices}
    if error is not None:
        data["error"] = error.value
    return {"code": 402, "message": "Payment Required", "data": data}


def mcp_no_price() -> dict:
    """The JSON-RPC error of a service with no price (SNP-09 §Epochs): code and message, without ``data``."""
    return {"code": NO_PRICE_STATUS, "message": "Service Unavailable"}


def _is_code(v: object, digits: str) -> bool:
    """Whether ``v`` is the number token written exactly ``digits`` (SNP-09 §MCP: a code written otherwise is not it)."""
    return isinstance(v, JsonNumber) and v.source == digits


def parse_mcp_payment_required(text: Union[str, bytes]) -> tuple[str, PriceHeader, Optional[Refusal]]:
    """(``data.origin``, prices and terms, ``data.error``) of a JSON-RPC error, read from its JSON text. Raises
    :class:`NoPriceError` for the ``503`` of a service with no price (by its code), else :class:`PriceError` when
    there is no usable price.

    Its numbers, ``code`` included, count only as JSON integers in digits — ``7``, never ``7.0``, ``7e0`` or ``-0`` —
    and go through the header's number rule as written (SNP-09 §MCP). A price field absent, ``null`` or of another
    type, or a ``data.error`` that is not a ``Sharenote-Error`` value, leaves no usable price; ``keyed``, ``session``
    and unknown keys are ignored."""
    try:
        err = _json.loads(text, tokens=True)
    except ValueError:
        raise PriceError("not JSON") from None
    if not isinstance(err, dict):
        raise PriceError("a JSON-RPC error is an object")
    if _is_code(err.get("code"), "503"):
        raise NoPriceError("503: the service has no price")
    data = err.get("data")
    if not _is_code(err.get("code"), "402") or not isinstance(data, dict):
        raise PriceError("not a 402 payment-required error")
    origin, prices = data.get("origin"), data.get("prices")
    if not isinstance(origin, str) or not isinstance(prices, list):
        raise PriceError("data needs origin and prices")
    refusal = None
    if "error" in data:
        try:
            refusal = Refusal(data["error"]) if isinstance(data["error"], str) else None
        except ValueError:
            pass
        if refusal is None:
            raise PriceError("data.error is a Sharenote-Error value")
    items = []
    for p in prices:
        if not isinstance(p, dict):
            raise PriceError("a price is an object")
        kv: dict[str, str] = {}
        for k in ("g", "z", "epoch", "until", "period", "max", "size"):
            if k not in p:
                continue
            v = p[k]
            if k in ("g", "z"):
                if type(v) is not str:
                    raise PriceError("g and z are strings")
                kv[k] = v
            elif isinstance(v, JsonNumber):
                kv[k] = v.source  # the token as written: a fraction, exponent or sign fails the number rule
            else:
                raise PriceError("epoch, until, period, max and size are numbers")
        items.append(kv)
    return origin, _price_header(items), refusal


def mcp_notes(params: Mapping[str, Any]) -> list[str]:
    """``params._meta.sharenote``: the hex records of a retried MCP request (empty when absent)."""
    meta = params.get("_meta")
    notes = meta.get("sharenote") if isinstance(meta, Mapping) else None
    if notes is None:
        return []
    if not isinstance(notes, list) or not all(isinstance(n, str) for n in notes):
        raise SharenoteError("_meta.sharenote is an array of hex records")
    return list(notes)


def mcp_may_pay(configured_origin: Optional[str], reported_origin: str) -> bool:
    """A stdio MCP client pays only the backend origin in its own configuration: never without one, never on a
    mismatch with ``data.origin``."""
    return configured_origin is not None and serialize_origin(configured_origin) == reported_origin
