"""SNP-03 Announcement: provider (``31724``), NSP (``31725``) and pay (``31726``) announcements.

Each announcement type is a frozen dataclass whose constructor enforces the value rules; ``to_event`` signs it and
``from_event`` parses a signed event, enforcing the tag counts and the signature. Parsed announcements carry their
author, ``created_at`` and event id, since whoever relies on one names its version by id. An announcement may carry
an ``expiration``; a :class:`Withdrawal` is the NIP-09 deletion that withdraws announcements, and :func:`is_live`
tells whether a client still lists one against the deletions it holds.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Collection, Iterable, Optional, Sequence, TypeVar, Union
from urllib.parse import urljoin, urlsplit

from . import _hostrule, secp256k1, snp02, types
from ._dec import dec, is_dec, number
from . import snp03_terms as nt
from .errors import SharenoteError
from .nostr import CREATED_AT_RANGE, Event, created_at_in_range, is_hex64, sign_event, verify_event
from .snp01 import Registry, ZBit
from .types.errors import error_code as types_error_code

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
    "is_genesis_id",
    "is_lightning_address",
    "is_domain",
    "is_group_id",
    "is_endpoint_url",
    "MAX_FEE_PPM",
    "MAX_GROUP_ID",
    "MAX_LIGHTNING_ADDRESS",
    "MODEL_FEE_ONLY",
    "MODEL_HOURLY",
    "PAYMENT_ZAP",
    "ProviderPayment",
    "NspGroup",
    "NspPayment",
    "nsp_tags",
    "build_nsp",
    "Reader",
    "default_reader",
    "Usable",
    "UnusableError",
    "unusable_text",
    "is_capability",
    "MAX_CAPABILITIES",
    "MAX_HOURLY_PRICE",
    "endpoint_usable",
    "newer",
    "sort_versions",
    "group_newest",
    "group_holder",
    "check_group_id",
    "GroupIdTakenError",
    "AskError",
    "ask_text",
    "auto_accept",
    "auto_acceptable",
    "is_decimal",
    "is_secret_destination",
    "MAX_PAY_DESTINATION",
    "public_addr",
    "NotPublicError",
    "PayerDialError",
    "PayerRedirectError",
    "PayerAnswer",
    "MAX_PAYER_REDIRECTS",
    "MAX_PAYER_ANSWER",
    "payer_check_redirect",
    "payer_fetch",
    "is_lightning_destination",
    "decode_lnurl",
    "MAX_LNURL",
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
#: The zap case of a payment method (a provider's ``payment`` tag, an NSP's PaymentMethod).
PAYMENT_ZAP = "zap"


class AnnouncementError(SharenoteError):
    """An announcement breaks SNP-03."""


# ------------------------------------------------------------------------------------------------ value rules

def is_decimal(s: object) -> bool:
    """A decimal integer without sign or leading zeros, of at most 20 digits (SNP-01 §Decimals, P3F11-1)."""
    return is_dec(s)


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
    """A relay URL (SNP-03 §Common rules, P3F4-11, P3F5O-5; go-sharenote ``evt.IsWSS``): ``wss://``, a host[:port]
    under SNP-03 §NSP's host rule (no IPv4 shorthand, a canonical bracketed IPv6), then nothing or a path (a trailing
    slash allowed) — no user info, query, fragment, whitespace or non-ASCII character. Checked byte for byte, never
    by a general URL parser."""
    return isinstance(s, str) and _hostrule.url(s, "wss", False, False)


#: The most ``relay`` tags a pay announcement may carry; an SNP-04 offer and an SNP-06 order are bounded the same.
MAX_RELAYS = 8


def check_relays(relays: Sequence[str]) -> None:
    """Check a relay list as a pay announcement's (and an SNP-04 offer's or SNP-06 order's) ``relay`` tags are
    bounded: at most :data:`MAX_RELAYS`, each a ``wss://`` URL. Raises :class:`AnnouncementError`. An event whose list
    breaks it is not valid: refuse it, never truncate the list."""
    _check(len(relays) <= MAX_RELAYS, f"at most {MAX_RELAYS} relay tags")
    _check(all(is_relay_url(r) for r in relays), "relay is a wss:// URL")


def is_genesis_id(s: object) -> bool:
    """A chain named as a pay announcement names it: its genesis block id, 64 lowercase hex characters. An NSP
    announcement names chains by registry ChainId instead (:mod:`sharenotelib.types`)."""
    return is_hex64(s)


def is_secret_destination(s: object) -> bool:
    """A destination that carries a secret, in any form (SNP-03 §Pay; go-sharenote ``snp03.isSecret``): one starting
    with a Nostr Wallet Connect URI scheme (``nostr+walletconnect:``), or containing ``secret=`` anywhere, in any case —
    also once its ``%HH`` escapes are decoded (P3R6-ATT-04: a server decodes ``%73ecret=`` as ``secret=``). The escapes
    are decoded **once** (P3F7-1): a destination still holding a ``%HH`` escape after that (a double escape such as
    ``%2573``) is never a real destination and counts as one carrying a secret. It MUST NOT be announced. A reader
    bounds the text first (:data:`MAX_PAY_DESTINATION`); the check itself is linear."""
    if not isinstance(s, str):
        return False
    dec, escaped = _percent_decoded_once(s.encode("utf-8", "surrogatepass"))
    if escaped:
        return True
    for d in (s, dec.decode("utf-8", "replace")):
        low = d.lower()
        if low.startswith("nostr+walletconnect:") or "secret=" in low:
            return True
    return False


#: The longest element a pay tag carries after its method, under any method (SNP-03 §Pay, P3F7-1; go-sharenote
#: ``snp03.MaxPayDestination``), in bytes: the LNURL bound. It is checked before the secret rule.
MAX_PAY_DESTINATION = 2048

_ESCAPE = re.compile(rb"%([0-9A-Fa-f]{2})")


def _percent_decoded_once(b: bytes) -> tuple[bytes, bool]:
    """``b`` with every ``%HH`` escape replaced by its byte, in one pass, anything else kept (go-sharenote
    ``snp03.percentDecodedOnce``); and whether the result still holds a ``%HH`` escape."""
    if b"%" not in b:
        return b, False
    out = _ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), b)
    return out, _ESCAPE.search(out) is not None


def _nets(*cidrs: str) -> tuple:
    return tuple(ipaddress.ip_network(c) for c in cidrs)


# What a payer never dials (P3F6O-5; go-sharenote snp03.PublicAddr, netip's predicates written out).
_V4_NOT_PUBLIC = _nets(
    "127.0.0.0/8",  # loopback
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # private (RFC 1918)
    "169.254.0.0/16",  # link-local (cloud metadata)
    "224.0.0.0/4",  # multicast
    "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",  # this network, CGNAT, IETF, benchmarking, reserved
)
_V6_NOT_PUBLIC = _nets(
    "::1/128", "::/128",  # loopback, unspecified
    "fc00::/7",  # private (unique local)
    "fe80::/10",  # link-local
    "ff00::/8",  # multicast
    "64:ff9b:1::/48", "2002::/16", "2001::/32", "fec0::/10",  # NAT64 local-use, 6to4, Teredo, site-local
    "::/96",  # IPv4-compatible (deprecated)
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def public_addr(ip: Union[str, ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Whether a payer may dial ``ip`` for a Pay destination (SNP-03 §Pay, P3F6-2; go-sharenote ``snp03.PublicAddr``):
    never loopback, unspecified, private (RFC 1918, fc00::/7), link-local (169.254.0.0/16 — cloud metadata — and
    fe80::/10), multicast, 0.0.0.0/8, CGNAT 100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15 or 240.0.0.0/4 (the broadcast
    address included), nor an IPv6 address that maps, embeds or tunnels to one (``::ffff:0:0/96`` judged as IPv4,
    NAT64 ``64:ff9b::/96`` judged by the address it embeds; IPv4-compatible ``::/96``, ``64:ff9b:1::/48``, 6to4
    ``2002::/16``, Teredo ``2001::/32`` and site-local ``fec0::/10`` never). A zone is ignored.

    The check belongs on the address a name resolved to, at the time of dialling (after DNS resolution), so a public
    name resolving to an internal address — at once or after the grammar was checked — is never reached: a payer's
    LNURL and Lightning-address lookups, the LNURL-pay ``callback`` and every redirect MUST dial only addresses this
    allows (:func:`payer_fetch` dials through it). Text that is not an IP address is refused, never raised on
    (P3R7-PAR-04)."""
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0] if isinstance(ip, str) else ip)
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address):
        if a.scope_id is not None:
            a = ipaddress.IPv6Address(a.packed)
        if a.ipv4_mapped is not None:
            a = a.ipv4_mapped
        elif a in _NAT64:
            return public_addr(ipaddress.IPv4Address(a.packed[12:]))
        else:
            return not any(a in n for n in _V6_NOT_PUBLIC)
    return not any(a in n for n in _V4_NOT_PUBLIC)


class NotPublicError(OSError):
    """A dial a payer refuses (go-sharenote ``snp03.ErrNotPublic``): the address a name resolved to is not one
    :func:`public_addr` allows, or the connection would go through a proxy."""


class PayerDialError(SharenoteError):
    """A connection of a payout the dial guard refused (:func:`payer_fetch`; go-sharenote ``snp03.PayerClient``'s
    errors, sharenotejs ``PayerDialError``): the payout is then held. ``reason`` is one of ``"scheme"`` (not https, or
    user info), ``"not-public"`` (:class:`NotPublicError`), ``"redirect"`` (:class:`PayerRedirectError`),
    ``"too-large"`` (an answer past ``max_bytes``) and ``"timeout"`` (the whole fetch past its deadline)."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"snp03: {message}")
        self.reason = reason


class PayerRedirectError(PayerDialError):
    """A redirect a payer does not follow (go-sharenote ``snp03.ErrPayerRedirect``): to another scheme than https, or
    past :data:`MAX_PAYER_REDIRECTS`."""

    def __init__(self, message: str = "a payer follows a redirect only to https, at most 5 times") -> None:
        super().__init__("redirect", message)


#: The most redirects a payer follows on one connection of a payout (SNP-03 §Pay, P3F8-4): the 5th is followed, the
#: 6th refused; in a loop every hop counts.
MAX_PAYER_REDIRECTS = 5

#: The most bytes :func:`payer_fetch` reads of an answer by default: an LNURL-pay answer or an invoice is small.
MAX_PAYER_ANSWER = 64 << 10

# The 3xx a payer follows (P3R8-COR-08): any other 3xx is an answer, never a redirect.
_PAYER_REDIRECT_CODES = frozenset((301, 302, 303, 307, 308))


def _dial_public(address: tuple[str, int], timeout: object = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[attr-defined]
                 source_address: Optional[tuple[str, int]] = None, **_: object) -> socket.socket:
    """``socket.create_connection`` for a payer (go-sharenote ``snp03.DialControl``): it resolves the name once and
    connects only to the resolved addresses :func:`public_addr` allows, checking the very address it connects to — so
    DNS rebinding cannot turn a checked name into an internal address. Raises :class:`NotPublicError` when no
    public address is left."""
    host, port = address
    err: Optional[OSError] = None
    for family, kind, proto, _canon, sa in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        ip = str(sa[0])
        if not public_addr(ip):
            err = NotPublicError(f"{host} resolves to {ip}: a payer dials only public addresses")
            continue
        sock = socket.socket(family, kind, proto)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:  # type: ignore[attr-defined]
                sock.settimeout(timeout)  # type: ignore[arg-type]
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as e:
            sock.close()
            err = e
    raise err if err is not None else NotPublicError(f"{host} resolves to no address")


class _PayerConnection(http.client.HTTPSConnection):
    """An HTTPS connection that dials through :func:`_dial_public` and never through a proxy."""

    def __init__(self, host: str, *args: Any, **kwargs: Any) -> None:
        super().__init__(host, *args, **kwargs)
        self._create_connection = _dial_public  # type: ignore[assignment]

    def set_tunnel(self, *args: object, **kwargs: object) -> None:
        raise NotPublicError("a payer never dials through a proxy")


@dataclass(frozen=True)
class PayerAnswer:
    """An answer :func:`payer_fetch` read: the status, the headers (names lower-cased, a repeated header joined with
    ``", "``), the body (at most ``max_bytes``) and the URL that answered, after the redirects followed."""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str


def payer_check_redirect(location: str, followed: int) -> bool:
    """Whether a payer follows a redirect to ``location`` (SNP-03 §Pay, P3F7-2, P3F8-4; go-sharenote
    ``snp03.CheckPayerRedirect``, sharenotejs ``checkPayerRedirect``): only to an https URL, and only while fewer than
    :data:`MAX_PAYER_REDIRECTS` were followed (``followed`` counts every redirect before this one, repeats in a loop
    included). The address it leads to is checked when dialling, like every other."""
    return urlsplit(location).scheme.lower() == "https" and followed < MAX_PAYER_REDIRECTS


def _payer_get(url: str, deadline: float, max_bytes: int,
               headers: Optional[dict[str, str]]) -> PayerAnswer:
    """One GET of a payout, bounded by ``deadline`` (``time.monotonic``) as a whole — the connection, the request, the
    headers and every byte of the body — and by ``max_bytes`` of body."""
    u = urlsplit(url)
    if u.scheme.lower() != "https":
        raise PayerDialError("scheme", f"a payer calls only https URLs: {u.scheme or url!r}")
    if u.username is not None or u.password is not None:
        raise PayerDialError("scheme", "a payer never sends user info")
    try:
        host, port = u.hostname or "", u.port or 443
    except ValueError:
        raise PayerDialError("scheme", f"not a URL a payer calls: {url!r}") from None
    if not host:
        raise PayerDialError("scheme", f"not a URL a payer calls: {url!r}")
    left = deadline - time.monotonic()
    if left <= 0:
        raise PayerDialError("timeout", "payout connection timed out")
    conn = _PayerConnection(host, port, timeout=left, context=ssl.create_default_context())
    fired = threading.Event()
    held: list[socket.socket] = []  # the connected socket: http.client drops conn.sock once an answer will close

    def stop() -> None:  # the deadline: a socket waiting on a slow peer is shut, whatever its idle timeout
        fired.set()
        for sock in held:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(left, stop)
    timer.daemon = True
    timer.start()
    try:
        conn.connect()
        if conn.sock is not None:
            held.append(conn.sock)
        if fired.is_set():
            raise PayerDialError("timeout", "payout connection timed out")
        conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""), headers=dict(headers or {}))
        resp = conn.getresponse()
        body = bytearray()
        while True:
            chunk = resp.read(min(1 << 14, max_bytes + 1 - len(body)))
            if not chunk:
                break
            body += chunk
            if len(body) > max_bytes:
                raise PayerDialError("too-large", f"an answer past {max_bytes} bytes")
        hdrs: dict[str, str] = {}
        for k, v in resp.getheaders():
            k = k.lower()
            hdrs[k] = f"{hdrs[k]}, {v}" if k in hdrs else v
        status = resp.status
    except PayerDialError:
        raise
    except NotPublicError as e:
        raise PayerDialError("not-public", str(e)) from e
    except (OSError, http.client.HTTPException) as e:
        if fired.is_set() or time.monotonic() >= deadline:
            raise PayerDialError("timeout", "payout connection timed out") from e
        raise
    finally:
        timer.cancel()
        conn.close()
    if fired.is_set():  # a shut socket reads as the end: the body may be cut short
        raise PayerDialError("timeout", "payout connection timed out")
    return PayerAnswer(status, hdrs, bytes(body), url)


def payer_fetch(url: str, timeout: float, max_bytes: int = MAX_PAYER_ANSWER,
                headers: Optional[dict[str, str]] = None) -> PayerAnswer:
    """GET ``url`` through the payer's dial guard (SNP-03 §Pay, SNP-05 §Zaps, P3F7-2, P3F8-4; go-sharenote
    ``snp03.PayerClient``, sharenotejs ``payerFetch``): the payer's one way to make every connection of a payout — the
    destination's lookup (the LNURL or Lightning-address URL), the LNURL-pay callback (after
    :func:`sharenotelib.snp05.check_callback`) and every redirect. It speaks https only, never sends user info, dials
    only public addresses, checked on the address actually connected to after resolution (:func:`public_addr`), never
    through a proxy (``HTTPS_PROXY`` and the like are ignored: a proxy would dial for it), and follows only a 301, 302,
    303, 307 or 308 with a ``Location``, only to https, at most :data:`MAX_PAYER_REDIRECTS` times — every hop counts, a
    loop's repeats included (:func:`payer_check_redirect`).

    ``timeout`` (seconds) bounds the whole fetch, redirects and every byte of every body included, as Go's
    ``http.Client.Timeout`` does: a peer that drips one byte per idle period is cut at the deadline (only the system
    resolver's own lookup runs on its own clock). At most ``max_bytes`` of an answer are read. A connection it refuses
    raises :class:`PayerDialError` (``reason`` ``scheme``, ``not-public``, ``redirect``, ``too-large`` or ``timeout``)
    and the payout is held; one that fails raises the transport's error."""
    deadline = time.monotonic() + timeout
    followed = 0
    while True:
        answer = _payer_get(url, deadline, max_bytes, headers)
        loc = answer.headers.get("location")
        if answer.status not in _PAYER_REDIRECT_CODES or loc is None:
            return answer
        nxt = urljoin(url, loc)
        if not payer_check_redirect(nxt, followed):
            raise PayerRedirectError()
        followed += 1
        url = nxt


def _is_algorithm_id(s: object) -> bool:
    return isinstance(s, str) and s != "" and s.isascii() and s == s.lower()


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise AnnouncementError(msg)


def _signed(ev: Event, kind: int) -> None:
    _check(ev.kind == kind, f"kind is not {kind}")
    _check(created_at_in_range(ev), f"{CREATED_AT_RANGE}: created_at {ev.created_at} is above 2^53 - 1")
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
    n = number(t[0]) if len(t) >= 1 else None  # by its length first (SNP-01 §Decimals)
    _check(n is not None and n <= MAX_EXPIRATION, "expiration is a decimal of at most 2^53 - 1")
    assert n is not None
    return n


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
    # The `payment` tags in order of preference: where orders are paid (SNP-03 §Provider).
    payment: tuple["ProviderPayment", ...] = ()

    def __post_init__(self) -> None:
        _check_expiration(self.expiration)
        object.__setattr__(self, "algorithms", tuple(tuple(a) for a in self.algorithms))
        object.__setattr__(self, "prices", tuple(self.prices))
        object.__setattr__(self, "payment", tuple(self.payment))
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
        t += [p.tag() for p in self.payment]
        return _with_expiration(t, self.expiration)

    def zap(self) -> Optional["ProviderPayment"]:
        """The first payment entry whose case the payer knows (v1: zap): where an order is paid. None when there is
        none: orders are then paid at the provider key's lightning pay announcement."""
        return next((p for p in self.payment if p.known), None)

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
        mx = dec(_one(ev, "max")[0])
        _check(mx is not None, "max is decimal without leading zeros")
        hz = _at_most_one(ev, "horizon")
        horizon = None
        if hz is not None:
            horizon = dec(hz[0]) if len(hz) >= 1 else None
            _check(horizon is not None, "horizon is decimal without leading zeros")
        prices = []
        for p in _values(ev, "price", 4):
            amount = dec(p[0])
            _check(amount is not None, "price amount is a decimal integer of at most 20 digits")
            assert amount is not None
            prices.append(Price(amount, p[1], p[2], _zbit(p[3], "price Z-bit")))
        payment = tuple(ProviderPayment.from_tag(t) for t in ev.all("payment"))
        assert mx is not None
        return cls(d, tuple(algs), mx, tuple(prices), ev.content, _Meta(ev.pubkey, ev.created_at, ev.id), expiration(ev),
                   horizon, payment)

    @property
    def address(self) -> str:
        return _address(PROVIDER_KIND, self.meta, self.d)


@dataclass(frozen=True)
class ProviderPayment:
    """A provider's ``payment`` tag: the tag form of an NSP's PaymentMethod. ``case`` is its second element; v1 knows
    ``zap``, with ``address`` a Lightning address and ``relays`` the wss:// relays its receipts go to (at most 8). A
    tag of another case is kept with ``rest`` its remaining elements, and a payer skips it."""

    case: str
    address: str = ""
    relays: tuple[str, ...] = ()
    rest: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "relays", tuple(self.relays))
        object.__setattr__(self, "rest", tuple(self.rest))
        _check(isinstance(self.case, str) and self.case != "", "payment tags: a case")
        if self.case == PAYMENT_ZAP:
            _check(is_lightning_address(self.address), "payment tags: a zap to a Lightning address")
            try:
                check_relays(self.relays)
            except AnnouncementError as e:
                raise AnnouncementError(f"payment tags: {e}") from None

    @property
    def known(self) -> bool:
        """Whether the case is one this reader knows (v1: zap)."""
        return self.case == PAYMENT_ZAP

    def tag(self) -> list[str]:
        if self.known:
            return ["payment", self.case, self.address, *self.relays]
        return ["payment", self.case, *self.rest]

    @classmethod
    def from_tag(cls, t: Sequence[str]) -> "ProviderPayment":
        """Read a ``payment`` tag's values (without the name): ``zap``, a Lightning address and its relays, or a case
        this reader does not know (kept, any elements)."""
        _check(len(t) >= 1 and t[0] != "", "payment tags: a case")
        if t[0] != PAYMENT_ZAP:
            return cls(t[0], rest=tuple(t[1:]))
        _check(len(t) >= 2, "payment tags: a zap to a Lightning address")
        return cls(PAYMENT_ZAP, t[1], tuple(t[2:]))


# ------------------------------------------------------------------------------------------------ NSP

#: One million parts per million: the whole coinbase value.
MAX_FEE_PPM = 1_000_000
#: The longest group id, in bytes.
MAX_GROUP_ID = 64
#: The ``m`` tag values: the pricing cases of SNP-03 §NSP.
MODEL_FEE_ONLY = "fee-only"
MODEL_HOURLY = "hourly"
#: The longest Lightning address accepted, in bytes.
MAX_LIGHTNING_ADDRESS = 320

_TOP_KEYS = ("groups", "payment", "info", "required_capabilities", "capabilities")


def is_domain(s: object) -> bool:
    """A lowercase DNS name of at least two dot-joined labels, each 1 to 63 bytes of letters, digits and inner
    hyphens, the whole at most 253 bytes, whose last label is neither all digits nor ``0x`` and hex digits (SNP-04
    §Username, P3F4-6): a NIP-05 or Lightning-address domain is a name, never an IP address — not a dotted quad, and
    not one of the shorthand forms a WHATWG URL parser or ``inet_aton`` reads as one (``0x7f.1``, ``example.123``).
    Internationalized names are given in their A-label form. go-sharenote ``snp03.IsDomain``."""
    if not isinstance(s, str) or not 0 < len(s.encode("utf-8", "surrogatepass")) <= 253 or _hostrule.ends_in_number(s):
        return False
    labels = s.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not 0 < len(label) <= 63 or label[0] == "-" or label[-1] == "-":
            return False
        if any(not ("a" <= c <= "z" or "0" <= c <= "9" or c == "-") for c in label):
            return False
    return True


def is_lightning_address(s: object) -> bool:
    """A LUD-16 Lightning address ``<name>@<domain>``: name one or more of a-z 0-9 ``- _ . +``, domain
    :func:`is_domain`, the whole at most 320 bytes."""
    if not isinstance(s, str) or len(s.encode("utf-8", "surrogatepass")) > MAX_LIGHTNING_ADDRESS:
        return False
    name, sep, domain = s.partition("@")
    if not sep or not name:
        return False
    if any(not ("a" <= c <= "z" or "0" <= c <= "9" or c in "-_.+") for c in name):
        return False
    return is_domain(domain)


#: The longest LNURL a Pay announcement's lightning destination may be, in characters.
MAX_LNURL = 2048


def decode_lnurl(s: object) -> Optional[str]:
    """A LUD-01 LNURL read (go-sharenote ``snp03.DecodeLNURL``): bech32 (not mixed case, a valid BIP-173 checksum, no
    90-character cap, at most :data:`MAX_LNURL` characters) with the human-readable part ``lnurl``, whose data is the
    URL's bytes, all ASCII (P3R6-PAR-04: a byte past 0x7F is no URL every reader takes alike). None for anything
    else."""
    if not isinstance(s, str):
        return None
    got = _hostrule.bech32_decode(s, MAX_LNURL)
    if got is None or got[0] != "lnurl" or not got[1].isascii():
        return None
    return got[1].decode("ascii")


def is_lightning_destination(s: object) -> bool:
    """A Pay announcement's lightning destination (SNP-03 §Pay, P3F5-10, P3F6-2; go-sharenote
    ``snp03.IsLightningDestination``): a Lightning address (:func:`is_lightning_address`: its domain a DNS name, never
    an IP address), or an LNURL (:func:`decode_lnurl`) whose URL is ``https://``, a host under the same rule — a DNS
    name (:func:`is_domain`), never an IP literal or a single label such as ``localhost`` — with an optional port,
    then nothing, a path, or a path and a query: no user info, fragment, whitespace, non-ASCII character or
    ``secret=`` (:func:`is_secret_destination`). What a name resolves to is checked when dialling
    (:func:`public_addr`)."""
    if is_lightning_address(s):
        return True
    u = decode_lnurl(s)
    return (u is not None and _hostrule.url(u, "https", False, True) and is_domain(_lnurl_host(u))
            and not is_secret_destination(u))


def _lnurl_host(u: str) -> str:
    """The host of an https URL :func:`_hostrule.url` accepted: the authority up to the path or query, its port cut
    (an IPv6 literal is kept whole: never a DNS name)."""
    a = u[len("https://"):]
    for i, c in enumerate(a):
        if c in "/?":
            a = a[:i]
            break
    if a.startswith("["):
        return a
    return a.split(":", 1)[0]


def is_group_id(s: object) -> bool:
    """A group id: 1 to 64 bytes of ``[a-z0-9._-]``."""
    return isinstance(s, str) and 0 < len(s) <= MAX_GROUP_ID and all("a" <= c <= "z" or "0" <= c <= "9" or c in "._-" for c in s)


def is_endpoint_url(s: object) -> bool:
    """An endpoint url (SNP-03 §NSP, P3R2-ATT-08; go-sharenote ``snp03.IsEndpointURL``): exactly ``https://`` ‖ host ‖
    an optional ``:`` port. The host is a lowercase LDH DNS name — labels of 1 to 63 of ``a-z 0-9 -``, not starting
    or ending with ``-``, joined by single dots, at most 253 in all (A-labels only, no trailing dot; an ``xn--`` label
    is checked as LDH only, its punycode not decoded); a host whose last label is all digits, or ``0x`` and hex
    digits, is an IPv4 address and must be a dotted quad (four decimal octets 0–255, no leading zero, P3F3-5) — or a
    bracketed IPv6 address in its RFC 5952 canonical text (lowercase hex, the longest zero run compressed, no zone, no embedded
    IPv4). The port is 1 to 65535 in decimal without sign or leading zero. Nothing else: this grammar is checked
    byte for byte, never by a general URL parser."""
    return isinstance(s, str) and s.startswith("https://") and _hostrule.authority(s[len("https://"):], False)


@dataclass(frozen=True)
class NspGroup:
    """One group of an NSP version as read: ``id`` as the content gives it ("" when absent or not a string),
    ``proto`` the decoded group (None when it did not decode: ``err`` says why, and it is unusable), and the
    ``unknowns`` inside it the reader lacks, by path relative to the group."""

    id: str
    proto: Optional[nt.Group]
    unknowns: tuple[nt.Unknown, ...] = ()
    err: Optional[str] = None


@dataclass(frozen=True)
class NspPayment:
    """One entry of an NSP's payment list as read; ``json`` the entry as canonical JSON (an entry of an unknown case
    is identified by it)."""

    proto: nt.PaymentMethod
    unknowns: tuple[nt.Unknown, ...]
    json: str

    @property
    def case(self) -> str:
        """``zap``, or for a case the reader does not know, its JSON key."""
        if self.proto.zap is not None:
            return "zap"
        return self.unknowns[0].path if self.unknowns else ""

    @property
    def known(self) -> bool:
        """Whether the entry's case is one the reader knows (v1: zap)."""
        return self.proto.zap is not None


def _tag_sets(top: nt.Obj) -> tuple[list[str], list[str], list[str]]:
    """The c, g and m values a content gives, each sorted and once."""
    c: list[str] = []
    g: list[str] = []
    m: list[str] = []

    def add(dst: list[str], v: object) -> None:
        if isinstance(v, str) and v not in dst:
            dst.append(v)

    gs = top.get("groups")
    for e in gs if isinstance(gs, list) else []:
        if not isinstance(e, nt.Obj):
            continue
        add(c, e.get("parent"))
        aux = e.get("aux")
        if isinstance(aux, list):
            for x in aux:
                add(c, x)
        add(g, e.get("algorithm"))
        svc = e.get("service")
        if isinstance(svc, nt.Obj):
            if "fee_only" in svc.vals:
                add(m, MODEL_FEE_ONLY)
            if "hourly" in svc.vals:
                add(m, MODEL_HOURLY)
    key = lambda x: x.encode("utf-8", "surrogatepass")  # noqa: E731 - Go sorts strings by bytes
    return sorted(c, key=key), sorted(g, key=key), sorted(m, key=key)


@dataclass(frozen=True)
class Nsp:
    """An NSP announcement (``kind:31725``, SNP-03 §NSP): one version of an NSP's terms, its content an
    ``NspTerms`` in protojson read strictly by scope — an unknown key at the top level of ``NspTerms`` is ignored and
    kept for display (:attr:`unknowns`; a must-understand addition comes with a top-level required capability); one
    inside a group or a payment entry is kept (:attr:`NspGroup.unknowns`, :attr:`NspPayment.unknowns`) for
    :func:`auto_accept`. No unknown breaks the version. Parse with :meth:`from_event`; build with :func:`nsp_event`."""

    id: str
    pubkey: str
    d: str
    created_at: int
    expiration: Optional[int]
    chains: tuple[str, ...]  # the c tags, in tag order
    algorithms: tuple[str, ...]  # the g tags
    models: tuple[str, ...]  # the m tags
    groups: tuple[NspGroup, ...]
    payment: tuple[NspPayment, ...]
    info: Optional[nt.Info]
    required_capabilities: tuple[str, ...]
    capabilities: tuple[str, ...]
    content: str
    # The top-level keys of NspTerms this reader does not know, sorted by key: shown, never compared (SNP-03
    # §Encoding).
    unknowns: tuple[nt.Unknown, ...] = ()

    @property
    def meta(self) -> _Meta:
        return _Meta(self.pubkey, self.created_at, self.id)

    @property
    def address(self) -> str:
        """``31725:<pubkey>:<d>``."""
        return f"{NSP_KIND}:{self.pubkey}:{self.d}"

    def is_expired(self, now: int) -> bool:
        return _expired(self.expiration, now)

    def group(self, id: str) -> Optional[NspGroup]:
        """The group with ``id`` (the first, when repeated: then unusable), or None."""
        return next((g for g in self.groups if g.id == id), None)

    def group_ids(self) -> list[str]:
        return [g.id for g in self.groups]

    def terms(self) -> nt.NspTerms:
        """The version's terms as one NspTerms: the decoded groups and payment entries (unknowns dropped, a malformed
        group left out), info and the top-level lists."""
        return nt.NspTerms(
            tuple(g.proto for g in self.groups if g.proto is not None),
            tuple(p.proto for p in self.payment),
            self.info,
            self.required_capabilities,
            self.capabilities,
        )

    @classmethod
    def from_event(cls, ev: Event) -> "Nsp":
        """Validate a ``kind:31725`` event (SNP-03 §NSP): a valid signature, exactly one ``d``, at most one
        expiration, content an NspTerms in protojson (an unknown top-level key ignored, kept in :attr:`unknowns`) with one or more groups, and c, g,
        m tags each value once and equal, as sets, to the chains (parent and aux), algorithms and known pricing cases
        of the content's groups (m values this reader does not know are not compared). A rule broken inside one group
        does not fail the parse: that group is unusable (:meth:`usable`). Raises :class:`AnnouncementError`."""
        _signed(ev, NSP_KIND)
        d = _one(ev, "d")[0]
        exp = expiration(ev)
        try:
            top = nt.parse_json(ev.content)
        except nt.TermsError as e:
            raise AnnouncementError(f"content is NspTerms in protojson: {e}") from None
        _check(isinstance(top, nt.Obj), "content is NspTerms in protojson: not an object")
        assert isinstance(top, nt.Obj)
        unknowns = sorted((nt.Unknown(k, nt.canonical_json(top.vals[k])) for k in top.keys if k not in _TOP_KEYS),
                          key=lambda u: u.path)
        try:
            lists = nt.Obj([(k, top.vals[k]) for k in ("required_capabilities", "capabilities") if k in top.vals])
            t, _ = nt.strict_decode(lists, nt.NspTerms)
            info = None
            if top.get("info") is not None:
                info, _ = nt.strict_decode(top.vals["info"], nt.Info)
            payment: list[NspPayment] = []
            pv = top.get("payment")
            if pv is not None:
                if not isinstance(pv, list):
                    raise nt.TermsError("payment is not a list")
                for entry in pv:
                    pm, u = nt.strict_decode(entry, nt.PaymentMethod)
                    payment.append(NspPayment(pm, tuple(u), nt.canonical_json(entry)))
        except nt.TermsError as e:
            raise AnnouncementError(f"content is NspTerms in protojson: {e}") from None
        groups: list[NspGroup] = []
        gv = top.get("groups")
        if gv is not None:
            _check(isinstance(gv, list), "content is NspTerms in protojson: groups is not a list")
            for ge in gv:
                gid = ge.get("id") if isinstance(ge, nt.Obj) else None
                gid = gid if isinstance(gid, str) else ""
                try:
                    pg, u = nt.strict_decode(ge, nt.Group)
                    groups.append(NspGroup(gid, pg, tuple(u)))
                except nt.TermsError as err:
                    groups.append(NspGroup(gid, None, (), str(err)))
        _check(len(groups) > 0, "one or more groups")
        tagged: dict[str, list[str]] = {"c": [], "g": [], "m": []}
        for name, dst in tagged.items():
            for v in ev.all(name):
                _check(len(v) >= 1 and v[0] not in dst, "c, g and m tags are the sets the content gives")
                dst.append(v[0])
        c, g, m = _tag_sets(top)
        known_models = [x for x in tagged["m"] if x in (MODEL_FEE_ONLY, MODEL_HOURLY)]
        _check(
            sorted(tagged["c"]) == sorted(c) and sorted(tagged["g"]) == sorted(g) and sorted(known_models) == sorted(m),
            "c, g and m tags are the sets the content gives",
        )
        return cls(
            ev.id or "", ev.pubkey, d, ev.created_at, exp, tuple(tagged["c"]), tuple(tagged["g"]), tuple(tagged["m"]),
            tuple(groups), tuple(payment), info, t.required_capabilities, t.capabilities, ev.content, tuple(unknowns),
        )

    # -- usable groups

    def zap(self) -> Optional[nt.Zap]:
        """The first payment entry whose case the reader knows (v1: zap) with a usable Lightning address and relays:
        the method a client pays hourly access by. Entries of an unknown case are skipped."""
        for p in self.payment:
            z = p.proto.zap
            if z is not None and is_lightning_address(z.lightning_address) and _relays_ok(z.relays):
                return z
        return None

    def usable(self, id: str, reader: Optional["Reader"] = None) -> "Usable":
        """The group with ``id`` as ``reader`` uses it (SNP-03 §Usable groups), or :class:`UnusableError` naming the
        first rule that fails. Unset means unknown: an absent model, pricing or parent fee, or a case the reader does
        not know, is never read as free or fee-less."""
        r = reader or default_reader()

        def bad(why: str, detail: str = "") -> UnusableError:
            return UnusableError(id, why, detail)

        found = [g for g in self.groups if g.id == id]
        if not found:
            raise bad(WHY_ABSENT)
        if len(found) > 1:
            raise bad(WHY_ID_REPEATED)
        g = found[0]
        if g.proto is None:
            raise bad(WHY_MALFORMED)
        if not is_group_id(id):
            raise bad(WHY_ID)
        pg = g.proto
        for caps in (self.required_capabilities, pg.required_capabilities):
            missing = r.first_unknown(caps)
            if missing is not None:
                raise bad(WHY_CAPABILITY, missing)
        svc = pg.service
        if svc is None:
            raise bad(WHY_MODEL)
        if not svc.pricing_set:
            raise bad(WHY_PRICING)
        parent = r.registry.lookup(pg.parent)
        if parent is None or not parent.has_role(types.Role.PARENT):
            raise bad(WHY_PARENT)
        if pg.algorithm != parent.algorithm + "-aux" or pg.algorithm not in snp02.REGISTRY:
            raise bad(WHY_ALGORITHM)
        chains = [pg.parent, *pg.aux]
        for i, a in enumerate(pg.aux):
            if a == pg.parent or a in pg.aux[:i]:
                raise bad(WHY_AUX)
        fees: dict[str, nt.ChainFee] = {}
        for f in svc.fees:
            if f.chain in fees or f.chain not in chains:
                raise bad(WHY_FEE_ENTRIES)
            fees[f.chain] = f
        if len(fees) != len(chains):
            raise bad(WHY_FEE_ENTRIES)
        if not fees[pg.parent].fee_set:
            raise bad(WHY_PARENT_FEE)
        aux: list[types.Chain] = []
        for cid in chains:
            f = fees[cid]
            c = r.registry.lookup(cid)
            if cid != pg.parent and (c is None or not c.has_role(types.Role.AUX) or c.network != parent.network or not f.fee_set):
                continue  # an aux chain the reader cannot take is not offered; the group stays usable
            assert c is not None
            if f.ppm_fee is not None:
                if not 1 <= f.ppm_fee.ppm <= MAX_FEE_PPM:
                    raise bad(WHY_PPM)
                try:
                    c.check_payout_script(f.ppm_fee.script)
                except SharenoteError as e:
                    raise bad(WHY_FEE_SCRIPT, types_error_code(e)) from None
            if cid != pg.parent:
                aux.append(c)
        price: Optional[types.Amount] = None
        if svc.hourly is not None:
            h = svc.hourly
            pm = h.price or nt.Amount()
            try:
                price = types.parse_amount(pm.unit, pm.chain, pm.value)
            except SharenoteError:
                raise bad(WHY_PRICE) from None
            # Above 2^64 - 1 msat: unusable, as the credit arithmetic keeps a carry below the price in a uint64
            # (SNP-07 §Crediting).
            if (price.unit != types.Unit.LIGHTNING_MSAT or price.is_zero() or price.value > MAX_HOURLY_PRICE
                    or h.min_hours == 0):
                raise bad(WHY_PRICE)
            if self.zap() is None:
                raise bad(WHY_PAYMENT)
        endpoints = tuple(e for e in pg.endpoints if endpoint_usable(e, r))
        if not endpoints:
            raise bad(WHY_NO_ENDPOINT)
        if not self._receipt_keys_distinct():
            raise bad(WHY_RECEIPT_KEY_SHARED)
        return Usable(pg, parent, tuple(aux), endpoints, price)

    def _receipt_keys_distinct(self) -> bool:
        """Whether the version pairs each url with one ``receipt_pubkey``, in both directions (SNP-03 §Usable groups,
        P3F8-5, P3R9-AUD-04; go-sharenote ``NSP.receiptKeysDistinct``): no 32-byte key at two endpoint urls, no url
        with two 32-byte keys. A "same server" receipt is matched by key alone (SNP-07 §Receipts), so a key two servers
        share would let one server's late receipt stand as the other's; and a url names one server, signing with one
        key. Only 32-byte keys are compared, at every endpoint of every group that decodes (a skipped endpoint
        included; a malformed group lists no endpoint, P3F9-8); one url listed with the same key in several groups is
        one server."""
        url_of: dict[bytes, str] = {}
        key_of: dict[str, bytes] = {}
        for g in self.groups:
            if g.proto is None:
                continue
            for e in g.proto.endpoints:
                k = bytes(e.receipt_pubkey)
                if len(k) != 32:
                    continue
                had = url_of.get(k)
                if had is not None and had != e.url:
                    return False
                had_k = key_of.get(e.url)
                if had_k is not None and had_k != k:
                    return False
                url_of[k], key_of[e.url] = e.url, k
        return True

    def is_usable(self, id: str, reader: Optional["Reader"] = None) -> bool:
        try:
            self.usable(id, reader)
        except UnusableError:
            return False
        return True

    def usable_groups(self, reader: Optional["Reader"] = None) -> list[str]:
        """The ids of the version's groups ``reader`` uses, in order."""
        out: list[str] = []
        for g in self.groups:
            if g.id not in out and self.is_usable(g.id, reader):
                out.append(g.id)
        return out


def _relays_ok(relays: Sequence[str]) -> bool:
    try:
        check_relays(relays)
    except AnnouncementError:
        return False
    return True


def nsp_tags(d: str, content: str, expiration_at: Optional[int] = None) -> list[list[str]]:
    """The tags of the ``kind:31725`` event of ``content`` (NspTerms JSON, which may carry what this reader does not
    know) at ``d``: d, then c, g and m as the content gives them (each sorted, once), then the expiration when
    given. Raises :class:`AnnouncementError` for content that is not a JSON object."""
    try:
        top = nt.parse_json(content)
    except nt.TermsError as e:
        raise AnnouncementError(f"content is NspTerms in protojson: {e}") from None
    _check(isinstance(top, nt.Obj), "content is NspTerms in protojson: not an object")
    assert isinstance(top, nt.Obj)
    c, g, m = _tag_sets(top)
    tags = [["d", d]] + [["c", x] for x in c] + [["g", x] for x in g] + [["m", x] for x in m]
    return _with_expiration(tags, expiration_at)


def build_nsp(
    sk: "int | bytes", d: str, t: "nt.NspTerms | str", created_at: int, expiration_at: Optional[int] = None
) -> Event:
    """The signed ``kind:31725`` event of terms ``t`` (an :class:`nt.NspTerms`, written by :func:`nt.marshal`,
    or content already in JSON), checked to parse."""
    content = t if isinstance(t, str) else nt.marshal(t)
    ev = sign_event(sk, NSP_KIND, nsp_tags(d, content, expiration_at), content, created_at)
    Nsp.from_event(ev)
    return ev


# -- readers and usable groups


@dataclass(frozen=True)
class Reader:
    """What a reader of NSP terms knows: its chain registry and the capabilities it understands. v1 defines none."""

    registry: "types.Registry"
    capabilities: tuple[str, ...] = ()

    def knows(self, capability: str) -> bool:
        """Whether the reader knows ``capability``: a name outside the grammar (:func:`is_capability`) is unknown to
        every reader."""
        return is_capability(capability) and capability in self.capabilities

    def first_unknown(self, caps: Sequence[str]) -> Optional[str]:
        """The first capability of a required list the reader does not know, or None; a list of more than
        :data:`MAX_CAPABILITIES` names is never known (SNP-03 §Capabilities)."""
        if len(caps) > MAX_CAPABILITIES:
            return f"{len(caps)} names, more than {MAX_CAPABILITIES}"
        return next((c for c in caps if not self.knows(c)), None)


#: The most names a capability list holds (SNP-03 §Capabilities).
MAX_CAPABILITIES = 32

_CAPABILITY = re.compile(r"snp[0-9]{2}\.[a-z][a-z0-9-]{0,31}")

#: The largest usable hourly price, in Lightning msat (SNP-03 §Usable groups).
MAX_HOURLY_PRICE = 2**64 - 1


def is_capability(s: object) -> bool:
    """Whether ``s`` is a capability name: ``snp<NN>.<feature>``, the feature a lowercase letter then up to 31 of
    ``a-z 0-9 -`` (SNP-03 §Capabilities). Case-sensitive; nothing is trimmed."""
    return isinstance(s, str) and _CAPABILITY.fullmatch(s) is not None


def default_reader() -> Reader:
    """A v1 reader: the built-in registry, no capability."""
    return Reader(types.default())


class UnusableError(SharenoteError):
    """A group a reader does not use (SNP-03 §Usable groups): ``group``, ``code`` — the stable reason code of the rule
    that made it so (a ``WHY_*`` value, the spec's table) — and ``detail``, what it names (a capability, a types error
    code). ``reason`` is the code too."""

    def __init__(self, group: str, code: str, detail: str = "") -> None:
        msg = f"group {group!r} unusable: {code} ({unusable_text(code)})"
        if detail:
            msg += ": " + detail
        super().__init__(msg)
        self.group = group
        self.code = code
        self.reason = code
        self.detail = detail


# Why a group is unusable: the stable reason codes of SNP-03 §Usable groups, in the order Usable checks them.
# WHY_GROUP_ID_TAKEN is check_group_id's.
WHY_ABSENT = "absent"
WHY_ID_REPEATED = "id-repeated"
WHY_MALFORMED = "malformed"
WHY_ID = "id"
WHY_CAPABILITY = "capability"
WHY_MODEL = "model"
WHY_PRICING = "pricing"
WHY_PARENT = "parent"
WHY_ALGORITHM = "algorithm"
WHY_AUX = "aux"
WHY_FEE_ENTRIES = "fee-entries"
WHY_PARENT_FEE = "parent-fee"
WHY_PPM = "ppm"
WHY_FEE_SCRIPT = "fee-script"
WHY_PRICE = "price"
WHY_PAYMENT = "payment"
WHY_NO_ENDPOINT = "no-endpoint"
WHY_GROUP_ID_TAKEN = "group-id-taken"
# A version that lists one receipt_pubkey at two endpoint urls, or two at one url (P3F8-5, P3R9-AUD-04): every group
# of it is unusable, checked after no-endpoint.
WHY_RECEIPT_KEY_SHARED = "receipt-key-shared"

_UNUSABLE_TEXT = {
    WHY_ABSENT: "no such group",
    WHY_ID_REPEATED: "id repeated within the announcement",
    WHY_MALFORMED: "malformed",
    WHY_ID: "id is not 1 to 64 bytes of [a-z0-9._-]",
    WHY_CAPABILITY: "a required capability is unknown",
    WHY_MODEL: "model unset",
    WHY_PRICING: "pricing unset",
    WHY_PARENT: "parent not in the registry, or without the parent role",
    WHY_ALGORITHM: "algorithm is not the registry's for parent",
    WHY_AUX: "aux chain repeated or the parent",
    WHY_FEE_ENTRIES: "a ChainFee missing, repeated or for a chain outside the group",
    WHY_PARENT_FEE: "parent fee unset",
    WHY_PPM: "ppm outside 1 to 1000000",
    WHY_FEE_SCRIPT: "fee script not accepted",
    WHY_PRICE: "price is not a Lightning msat amount from 1 to 2^64 - 1, or min_hours is 0",
    WHY_PAYMENT: "hourly without a known payment method that pays the price's unit",
    WHY_NO_ENDPOINT: "no usable endpoint",
    WHY_GROUP_ID_TAKEN: "id taken by another address of the announcer",
    WHY_RECEIPT_KEY_SHARED: "the version lists one receipt key at two endpoint urls, or two at one url",
}


def unusable_text(code: str) -> str:
    """The English sentence for an unusable reason code (``""`` for a code this SDK does not define): a UI keys its
    own translations by the code."""
    return _UNUSABLE_TEXT.get(code, "")


@dataclass(frozen=True)
class Usable:
    """A group as a reader uses it: the chains it is offered (the parent, then the aux chains in the registry with a
    set fee, in the group's order), the endpoints it may try in the announcement's order, and the hourly price (None
    for a fee-only group)."""

    group: nt.Group
    parent: "types.Chain"
    aux: tuple["types.Chain", ...]
    endpoints: tuple[nt.Endpoint, ...]
    price: Optional["types.Amount"]


def endpoint_usable(e: nt.Endpoint, reader: Optional[Reader] = None) -> bool:
    """Whether a client may try ``e``: an https url with no path, a 32-byte receipt_pubkey, and every required
    capability known to the reader. An endpoint that is not usable is skipped, never tried."""
    r = reader or default_reader()
    return (r.first_unknown(e.required_capabilities) is None and is_endpoint_url(e.url)
            and isinstance(e.receipt_pubkey, bytes) and len(e.receipt_pubkey) == 32)


# -- versions and group ids


def newer(a: Nsp, b: Nsp) -> bool:
    """Whether version ``a`` is newer than ``b`` (SNP-03 §Versions): the greater signed created_at, then on a tie the
    lower event id. It never depends on when a reader saw either."""
    if a.created_at != b.created_at:
        return a.created_at > b.created_at
    return a.id < b.id


def sort_versions(vs: Iterable[Nsp]) -> list[Nsp]:
    """``vs`` oldest first."""
    return sorted(vs, key=lambda v: (v.created_at, _neg(v.id)))


def group_newest(versions: Iterable[Nsp], id: str) -> Optional[Nsp]:
    """The newest of ``versions`` that contains a group with ``id``: the group's newest version, usable or not."""
    best: Optional[Nsp] = None
    for v in versions:
        if v.group(id) is not None and (best is None or newer(v, best)):
            best = v
    return best


class GroupIdTakenError(UnusableError):
    """A version reusing a group id another address of its announcer holds: an :class:`UnusableError` of code
    ``group-id-taken``."""

    def __init__(self, group: str, detail: str = "") -> None:
        super().__init__(group, WHY_GROUP_ID_TAKEN, detail)


def group_holder(versions: Iterable[Nsp], pubkey: str, id: str) -> Optional[str]:
    """The address that holds group ``id`` among one announcer's NSP versions (every ``d``): the address of the
    oldest version that contains it; None when none does."""
    oldest: Optional[Nsp] = None
    for v in versions:
        if v.pubkey == pubkey and v.group(id) is not None and (oldest is None or newer(oldest, v)):
            oldest = v
    return None if oldest is None else oldest.address


def check_group_id(v: Nsp, versions: Iterable[Nsp], id: str) -> None:
    """Raise :class:`GroupIdTakenError` when group ``id`` of version ``v`` is held by another address of its author
    among ``versions`` (:func:`group_holder`): ``v`` is then not valid for that group."""
    holder = group_holder([*versions, v], v.pubkey, id)
    if holder is not None and holder != v.address:
        raise GroupIdTakenError(id, "held by " + holder)


# -- auto-accept


class AskError(SharenoteError):
    """Why a new version is not auto-acceptable for a client's group: the user is asked (SNP-03 §Auto-accept).
    ``code`` is the stable reason code of the first condition that fails (an ``ASK_*`` value); ``reason`` is the code
    too."""

    def __init__(self, group: str, code: str) -> None:
        super().__init__(f"new terms for group {group!r} need the user's acceptance: {code} ({ask_text(code)})")
        self.group = group
        self.code = code
        self.reason = code


# Why auto_accept asks: the stable reason codes of SNP-03 §Auto-accept, in the order auto_accept checks them.
ASK_OLD_UNUSABLE = "old-unusable"
ASK_REMOVED = "removed"
ASK_UNKNOWN = "unknown"
ASK_UNUSABLE = "unusable"
ASK_HIGHER_FEE = "higher-fee"
ASK_PRICING = "pricing"
ASK_PRICE_UNIT = "price-unit"
ASK_HIGHER_PRICE = "higher-price"
ASK_CHANGED = "changed"
ASK_SCRIPT = "script"
ASK_ENDPOINTS = "endpoints"
ASK_CAPABILITIES = "capabilities"
ASK_PAYMENT = "payment"

_ASK_TEXT = {
    ASK_OLD_UNUSABLE: "the accepted version's group is not usable",
    ASK_REMOVED: "group removed",
    ASK_UNKNOWN: "an unknown in the compared scope",
    ASK_UNUSABLE: "group unusable in the new version",
    ASK_HIGHER_FEE: "a fee raised or added",
    ASK_PRICING: "pricing case changed",
    ASK_PRICE_UNIT: "price in another unit or chain",
    ASK_HIGHER_PRICE: "price or min_hours raised",
    ASK_CHANGED: "id, parent, algorithm or aux set changed",
    ASK_SCRIPT: "a fee script changed",
    ASK_ENDPOINTS: "endpoints changed (url, priority or required capabilities)",
    ASK_CAPABILITIES: "required capabilities changed",
    ASK_PAYMENT: "payment methods changed",
}


def ask_text(code: str) -> str:
    """The English sentence for an auto-accept reason code (``""`` for a code this SDK does not define)."""
    return _ASK_TEXT.get(code, "")


def _ppm_of(f: Optional[nt.ChainFee]) -> int:
    """A fee's parts per million: no_fee is 0; an unset fee compares as more than the whole value, never as free."""
    if f is not None and f.no_fee is not None:
        return 0
    if f is not None and f.ppm_fee is not None:
        return f.ppm_fee.ppm
    return MAX_FEE_PPM + 1


def _endpoint_keys(g: nt.Group) -> set[str]:
    return {json.dumps(e.url) + " " + str(e.priority) + " " + ",".join(sorted(set(e.required_capabilities))) for e in g.endpoints}


def _payment_keys(n: Nsp) -> list[str]:
    return sorted(("zap " + p.proto.zap.lightning_address) if p.proto.zap is not None else ("? " + p.json) for p in n.payment)


def auto_accept(old: Nsp, new: Nsp, group: str, reader: Optional[Reader] = None) -> None:
    """SNP-03 §Auto-accept for a client that accepted ``old`` for ``group``: returns when ``new`` applies without
    asking, else raises :class:`AskError` with the first condition that fails. Only the client's own group and what
    scopes over it are compared — the group's subtree (endpoints included), the payment list and the top-level
    required_capabilities:

    1. no unknown inside that scope, except one ``old`` carries at the same path with a JSON-equal value (a payment
       entry: an entry of ``old`` JSON-equal to it); the group usable in ``new``;
    2. each chain's ppm not raised (no_fee = 0), the pricing case the same, an hourly price of the same unit and chain
       and a value and min_hours not raised;
    3. id, parent, algorithm, aux set, each fee script, the endpoints as the set of (url, priority,
       required_capabilities), the group's and the top-level required_capabilities unchanged;
    4. the multiset of (payment case, lightning_address) unchanged.

    Other groups, info, the label, endpoint weight and receipt_pubkey, offered capabilities and Zap.relays are never
    compared."""

    def ask(why: str) -> AskError:
        return AskError(group, why)

    og = old.group(group)
    if og is None or og.proto is None:
        raise ask(ASK_OLD_UNUSABLE)
    ng = new.group(group)
    if ng is None:
        raise ask(ASK_REMOVED)
    if ng.proto is not None and not all(u in og.unknowns for u in ng.unknowns):
        raise ask(ASK_UNKNOWN)
    for p in new.payment:
        if p.unknowns and not any(q.json == p.json for q in old.payment):
            raise ask(ASK_UNKNOWN)
    if not new.is_usable(group, reader):
        raise ask(ASK_UNUSABLE)
    o, n = og.proto, ng.proto
    assert n is not None
    os_, ns = o.service, n.service
    if os_ is None:
        raise ask(ASK_OLD_UNUSABLE)
    assert ns is not None
    old_fee = {f.chain: f for f in os_.fees}
    new_fee = {f.chain: f for f in ns.fees}
    for chain, nf in new_fee.items():
        if chain in old_fee and _ppm_of(nf) > _ppm_of(old_fee[chain]):
            raise ask(ASK_HIGHER_FEE)
    if (os_.fee_only is not None and ns.fee_only is None) or (os_.hourly is not None and ns.hourly is None):
        raise ask(ASK_PRICING)
    if os_.hourly is not None:
        oh, nh = os_.hourly, ns.hourly
        assert nh is not None
        try:
            opm, npm = oh.price or nt.Amount(), nh.price or nt.Amount()
            op = types.parse_amount(opm.unit, opm.chain, opm.value)
            np_ = types.parse_amount(npm.unit, npm.chain, npm.value)
        except SharenoteError:
            raise ask(ASK_OLD_UNUSABLE) from None
        try:
            c = np_.cmp(op)
        except SharenoteError:
            raise ask(ASK_PRICE_UNIT) from None
        if c > 0 or nh.min_hours > oh.min_hours:
            raise ask(ASK_HIGHER_PRICE)
    if n.id != o.id or n.parent != o.parent or n.algorithm != o.algorithm or sorted(n.aux) != sorted(o.aux):
        raise ask(ASK_CHANGED)
    for chain, nf in new_fee.items():
        of = old_fee.get(chain)
        if nf.ppm_fee is not None and of is not None and of.ppm_fee is not None and nf.ppm_fee.script != of.ppm_fee.script:
            raise ask(ASK_SCRIPT)
    if _endpoint_keys(n) != _endpoint_keys(o):
        raise ask(ASK_ENDPOINTS)
    if set(n.required_capabilities) != set(o.required_capabilities) or set(new.required_capabilities) != set(old.required_capabilities):
        raise ask(ASK_CAPABILITIES)
    if _payment_keys(new) != _payment_keys(old):
        raise ask(ASK_PAYMENT)


def auto_acceptable(old: Nsp, new: Nsp, group: str, reader: Optional[Reader] = None) -> bool:
    """Whether ``new`` applies to a client that accepted ``old`` for ``group`` without asking (:func:`auto_accept`)."""
    try:
        auto_accept(old, new, group, reader)
    except AskError:
        return False
    return True


# ------------------------------------------------------------------------------------------------ pay


@dataclass(frozen=True)
class Destination:
    """``["pay", method, destination]``. v1 has the ``lightning`` method (a Lightning address or an LNURL under
    :func:`is_lightning_destination`, P3F5-10 — anything else makes the whole announcement not valid, P3F5O-1 — never
    a destination carrying a secret such as a wallet connection); a tag of another method is kept and skipped by
    payers."""

    method: str
    destination: str

    def __post_init__(self) -> None:
        _check(isinstance(self.method, str) and self.method != "", "pay method is not empty")
        _check(isinstance(self.destination, str) and self.destination != "", "pay destination is not empty")
        # whatever the method: bounded first, then no secret (an announcement is public)
        _check_pay_element(self.destination)
        _check(self.method != LIGHTNING or is_lightning_destination(self.destination),
               "a lightning destination is a Lightning address or an https LNURL under the host rule")


def _check_pay_element(e: str) -> None:
    _check(len(e.encode("utf-8", "surrogatepass")) <= MAX_PAY_DESTINATION,
           f"a pay tag element is at most {MAX_PAY_DESTINATION} bytes")
    _check(not is_secret_destination(e), "a destination carrying a secret must not be announced")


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
        _check(self.d == LIGHTNING or is_genesis_id(self.d), "d is a chain genesis id or lightning")
        if self.min is not None:
            _check(isinstance(self.min[0], int) and self.min[0] >= 0 and bool(self.min[1]), "min is an amount and a unit")
        check_relays(self.relays)

    @property
    def is_lightning(self) -> bool:
        return self.d == LIGHTNING

    def lightning(self) -> Optional[Destination]:
        """The first lightning destination: where a payer pays by this announcement; None when it has none (it pays
        nothing)."""
        return next((x for x in self.destinations if x.method == LIGHTNING), None)

    def due(self, amount: int, unit: str) -> "Due":
        """What a payer does with a payment of ``amount`` in ``unit`` (SNP-03 §Pay): ``min`` is compared only in the
        same unit, or between ``sat`` and ``msat`` (1 sat = 1000 msat); a ``min`` in any other unit is
        :attr:`Due.NONE` — the payer does not pay by this announcement. Units are compared exactly (``SAT`` is not
        ``sat``). A zero or negative amount is nothing to pay: :attr:`Due.NONE` (a zap's amount is positive)."""
        if amount <= 0:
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
        _check(len(self.destinations) >= 1, "no pay tag")
        return sign_event(sk, PAY_KIND, self.tags(), self.content, created_at)

    @classmethod
    def from_event(cls, ev: Event) -> "Pay":
        """Parse a pay announcement (go-sharenote ``snp03.ParsePay``). Every element of a pay tag after its method is
        at most :data:`MAX_PAY_DESTINATION` bytes and carries no secret, under any method, checked first (P3F7-1,
        P3F7O-5). A ``lightning`` tag names a lightning destination; a tag of another method is skipped whatever its
        shape (P3R7-EXT-01, P3F7O-6: kept when it has a method and a destination). "No pay tag" counts tags, so an
        announcement of another method only is valid and pays nothing."""
        _signed(ev, PAY_KIND)
        d = _one(ev, "d")[0]
        pays = ev.all("pay")
        dests: list[Destination] = []
        for v in pays:
            for e in v[1:]:
                _check_pay_element(e)
            if len(v) < 1 or v[0] != LIGHTNING:
                if len(v) >= 2 and v[0] != "" and v[1] != "":
                    dests.append(Destination(v[0], v[1]))
                continue
            _check(len(v) >= 2 and is_lightning_destination(v[1]),
                   "a lightning destination is a Lightning address or an https LNURL under the host rule")
            dests.append(Destination(v[0], v[1]))
        _check(len(pays) >= 1, "no pay tag")
        mn = _at_most_one(ev, "min")
        min_ = None
        if mn is not None:
            m = dec(mn[0]) if len(mn) >= 2 else None
            _check(m is not None, "min is a decimal amount of at most 20 digits and a unit")
            assert m is not None
            min_ = (m, mn[1])
        relays = tuple(r[0] for r in _values(ev, "relay", 1))
        return cls(d, tuple(dests), min_, relays, ev.content, _Meta(ev.pubkey, ev.created_at, ev.id), expiration(ev))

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
    k = dec(parts[0]) if len(parts) == 3 else None
    return k is not None and is_announcement_kind(k) and parts[1] == pubkey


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
