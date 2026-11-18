"""Nostr plumbing the SNPs build on: NIP-01 events and ids, BIP-340 event signatures, NIP-98 HTTP auth.

An :class:`Event` is immutable; ``tags`` is a tuple of tuples of strings. An event from a relay or any other wire is
read from its text with :func:`read_event` (SNP-01 §Reading an event; :meth:`Event.from_json` is that reader), never
from a lenient decoder. :meth:`Event.from_dict` and :func:`verify_event` hold an object to what a strict text read
could give (P3F3-4): the seven keys only, kind 0…65535, the NIP-01 types, every string valid Unicode — a lone
surrogate code point (Python's form of text that is not UTF-8) makes the event not valid, never a U+FFFD. An
unpaired surrogate *escape* in JSON text (``"\\ud800"``) is read as U+FFFD by :func:`read_event`, as every SDK's
reader does. The id serialization never fails (a lone surrogate is serialized as U+FFFD), and :func:`verify_event`
never raises.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple

from . import _strictjson, secp256k1
from ._dec import dec
from .errors import SharenoteError

__all__ = [
    "Event",
    "EventError",
    "MalformedEventError",
    "CreatedAtRangeError",
    "MALFORMED",
    "MAX_KIND",
    "read_event",
    "read_plaintext",
    "has_replacement",
    "read_code",
    "Tags",
    "serialize_for_id",
    "event_id",
    "make_event",
    "sign_event",
    "id_matches",
    "verify_event",
    "HEX64",
    "is_hex64",
    "is_lower_hex",
    "scalar_text",
    "HTTP_AUTH_KIND",
    "HttpAuthError",
    "http_auth_event",
    "authorization_header",
    "decode_auth_event",
    "read_base64_event",
    "Base64EventError",
    "check_http_auth",
]

Tags = Tuple[Tuple[str, ...], ...]
HEX64 = re.compile(r"[0-9a-f]{64}")
_LOWER_HEX = re.compile(r"(?:[0-9a-f]{2})*")


def is_hex64(s: object) -> bool:
    """True for a string of exactly 64 lowercase hex characters."""
    return isinstance(s, str) and HEX64.fullmatch(s) is not None


def is_lower_hex(s: object) -> bool:
    """True for a string of lowercase hex characters of even length (empty included)."""
    return isinstance(s, str) and _LOWER_HEX.fullmatch(s) is not None


class EventError(SharenoteError):
    """An object is not a NIP-01 event."""


_SURROGATE = re.compile("[\ud800-\udfff]")


def scalar_text(s: str) -> str:
    """``s`` with every surrogate code point (only ever unpaired in a Python ``str``) replaced by U+FFFD."""
    return _SURROGATE.sub("\ufffd", s)


def _freeze_tags(tags: Iterable[Sequence[str]]) -> Tags:
    out = []
    for t in tags:
        t = tuple(t)
        if not all(isinstance(x, str) for x in t):
            raise EventError("every tag element must be a string")
        out.append(t)
    return tuple(out)


def _scalar(s: str) -> bool:
    """Whether ``s`` is valid Unicode — no lone surrogate code point, so it encodes to UTF-8."""
    return _SURROGATE.search(s) is None


@dataclass(frozen=True)
class Event:
    """A NIP-01 event. ``sig`` is None for unsigned events (SNP-01 ``kind:1723`` notes, NIP-59 rumors)."""

    pubkey: str
    created_at: int
    kind: int
    tags: Tags
    content: str
    id: str
    sig: Optional[str] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "tags", _freeze_tags(self.tags))

    # -- tags
    def all(self, name: str) -> list[Tuple[str, ...]]:
        """Every tag named ``name``, without the name."""
        return [t[1:] for t in self.tags if t and t[0] == name]

    def first(self, name: str) -> Optional[str]:
        """The first value of the first tag named ``name``, or None."""
        for t in self.tags:
            if len(t) >= 2 and t[0] == name:
                return t[1]
        return None

    def count(self, name: str) -> int:
        return sum(1 for t in self.tags if t and t[0] == name)

    # -- JSON
    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "id": self.id,
            "pubkey": self.pubkey,
            "created_at": self.created_at,
            "kind": self.kind,
            "tags": [list(t) for t in self.tags],
            "content": self.content,
        }
        if self.sig is not None:
            d["sig"] = self.sig
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Event":
        """An event given as an object, held to what a strict text read could give (P3F3-4; SNP-01 §Reading an
        event): only the keys pubkey, created_at, kind, tags, content, id and sig (sig may be absent: a rumor), kind
        0…65535, created_at a non-negative integer, the NIP-01 types, every string valid Unicode. Whether the id and
        signature are right, and created_at at most 2^53 − 1, is :func:`verify_event`'s job. Raises
        :class:`EventError`."""
        if not isinstance(d, Mapping):
            raise EventError("an event is a JSON object")
        for k in d:
            if k not in _KEYS:
                raise EventError(f"key {k!r} is not an event field")
        try:
            pubkey, created_at, kind, tags, content = d["pubkey"], d["created_at"], d["kind"], d["tags"], d["content"]
        except KeyError as e:
            raise EventError(f"missing field {e.args[0]}") from None
        eid = d.get("id")
        sig = d.get("sig")
        if not isinstance(pubkey, str) or not isinstance(content, str) or not isinstance(eid, str):
            raise EventError("pubkey, content and id are strings")
        for name, v in (("created_at", created_at), ("kind", kind)):
            if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                raise EventError(f"{name} is a non-negative integer")
        if kind > MAX_KIND:
            raise EventError(f"kind above {MAX_KIND}")
        if not isinstance(tags, list) or not all(isinstance(t, list) for t in tags):
            raise EventError("tags is an array of arrays")
        if sig is not None and not isinstance(sig, str):
            raise EventError("sig is a string")
        ev = cls(pubkey, created_at, kind, _freeze_tags(tags), content, eid, sig)
        if not _shape_ok(ev):
            raise EventError("a string is not valid Unicode (not UTF-8)")
        return ev

    @classmethod
    def from_json(cls, s: "str | bytes") -> "Event":
        """The event of a JSON text, read by :func:`read_event` (SNP-01 §Reading an event, P3R3-ATT-03): strict, so
        one text is one event in every SDK. Raises :class:`EventError` (:class:`MalformedEventError`,
        :class:`CreatedAtRangeError`)."""
        return read_event(s)


# NIP-01 (SNP-01 §Event ids): the short escapes \b \t \n \f \r \" \\, every other control character U+0000–U+001F as
# \u00XX in lowercase hex, everything else (U+007F, U+2028, "/", HTML characters, non-ASCII) verbatim.
_ESC = {"\n": "\\n", '"': '\\"', "\\": "\\\\", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}
_ESC_RE = re.compile('[\x00-\x1f"\\\\\ud800-\udfff]')


def _esc(c: str) -> str:
    e = _ESC.get(c)
    if e is not None:
        return e
    if c >= "\ud800":
        return "\ufffd"
    return "\\u%04x" % ord(c)


def _jstr(s: str) -> str:
    return '"' + _ESC_RE.sub(lambda m: _esc(m.group(0)), s) + '"'


def serialize_for_id(pubkey: str, created_at: int, kind: int, tags: Iterable[Sequence[str]], content: str) -> str:
    """The NIP-01 serialization ``[0,pubkey,created_at,kind,tags,content]`` with NIP-01 string escaping."""
    tag_s = ",".join("[" + ",".join(_jstr(x) for x in t) + "]" for t in tags)
    return f"[0,{_jstr(pubkey)},{int(created_at)},{int(kind)},[{tag_s}],{_jstr(content)}]"


def event_id(pubkey: str, created_at: int, kind: int, tags: Iterable[Sequence[str]], content: str) -> str:
    """NIP-01 event id: lowercase hex SHA-256 of the serialization."""
    return hashlib.sha256(serialize_for_id(pubkey, created_at, kind, tags, content).encode()).hexdigest()


def make_event(pubkey: str, kind: int, tags: Iterable[Sequence[str]], content: str, created_at: int) -> Event:
    """An unsigned event with its id computed."""
    ftags = _freeze_tags(tags)
    return Event(pubkey, created_at, kind, ftags, content, event_id(pubkey, created_at, kind, ftags, content))


def sign_event(
    sk: "int | bytes", kind: int, tags: Iterable[Sequence[str]], content: str, created_at: int, aux: Optional[bytes] = None
) -> Event:
    """A signed event by secret key ``sk``."""
    pk = secp256k1.xonly_public_key(sk).hex()
    ev = make_event(pk, kind, tags, content, created_at)
    sig = secp256k1.sign(sk, bytes.fromhex(ev.id), aux).hex()
    return Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content, ev.id, sig)


def id_matches(ev: Event) -> bool:
    """True when ``ev.id`` is the NIP-01 hash of its fields."""
    return ev.id == event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content)


#: The largest ``created_at`` a Sharenote event may carry: 2^53 − 1, the SNP number bound every SDK holds exactly
#: (JS numbers among them). Every parser refuses an event or rumor above it (JS-1).
MAX_CREATED_AT = 2**53 - 1
#: The stable name of that bound, as the refusals and the vectors write it.
CREATED_AT_RANGE = "created-at-range"


def created_at_in_range(ev: Event) -> bool:
    """Whether ``ev.created_at`` is an int (not a bool) from 0 to :data:`MAX_CREATED_AT`."""
    c = ev.created_at
    return isinstance(c, int) and not isinstance(c, bool) and 0 <= c <= MAX_CREATED_AT


#: The stable name of an event text :func:`read_event` refuses for any reason but the created_at bound.
MALFORMED = "malformed"
#: The largest event kind: NIP-01 kinds are 0…65535.
MAX_KIND = 65535
_U64_MAX = 2**64 - 1


class MalformedEventError(EventError):
    """An event text :func:`read_event` refuses for any reason but the created_at bound (``malformed``)."""


class CreatedAtRangeError(EventError):
    """A well-formed event text whose created_at is above 2^53 − 1 (``created-at-range``). ``event`` is the event
    read, without an id (none is computed over such a created_at) and with ``created_at`` saturated at 2^64 − 1."""

    def __init__(self, event: "Event") -> None:
        super().__init__(f"{CREATED_AT_RANGE}: created_at above 2^53 - 1")
        self.event = event


_REQUIRED = ("pubkey", "created_at", "kind", "tags", "content")
_KEYS = frozenset(_REQUIRED + ("id", "sig"))


def read_event(text: "str | bytes") -> Event:
    """Read one event (or rumor) from JSON text the way every SNP reader does (SNP-01 §Reading an event; go-sharenote
    ``snp01.ReadEvent``):

    - exactly one JSON object (strict JSON: one value, each key once, compared exactly, nesting ≤ 64);
    - its keys only pubkey, created_at, kind, tags, content (each required) and id, sig (optional; ``""`` is read as
      absent);
    - created_at and kind integer literals (no sign, fraction, exponent or leading zero), kind at most 65535;
    - tags an array of arrays of strings (an empty tag ``[]`` included), content a string;
    - pubkey 64 lowercase hex, id 64 and sig 128 lowercase hex when present.

    Anything else raises :class:`MalformedEventError`. A text that passes every rule but has created_at above 2^53 − 1
    raises :class:`CreatedAtRangeError` carrying the event (no id, created_at saturated at 2^64 − 1). The event
    returned has ``id`` ``""`` and ``sig`` None when absent; its id is never computed here."""
    def bad(why: str) -> MalformedEventError:
        return MalformedEventError(f"{MALFORMED}: {why}")

    try:
        o = _strictjson.parse(text)
    except _strictjson.StrictJSONError as e:
        raise bad(str(e)) from None
    if not isinstance(o, _strictjson.Obj):
        raise bad("not an object")
    for k in o.keys:
        if k not in _KEYS:
            raise bad(f"key {k!r}")
    for k in _REQUIRED:
        if k not in o:
            raise bad(f"no {k!r}")
    pubkey = o.vals["pubkey"]
    if not is_hex64(pubkey):
        raise bad("pubkey")
    eid = o.vals.get("id", "")
    if not isinstance(eid, str) or eid != "" and not is_hex64(eid):
        raise bad("id")
    sig = o.vals.get("sig", "")
    if not isinstance(sig, str) or sig != "" and (len(sig) != 128 or not is_lower_hex(sig)):
        raise bad("sig")
    content = o.vals["content"]
    if not isinstance(content, str):
        raise bad("content")
    kind = o.vals["kind"]
    kv = dec(kind.raw, 5) if isinstance(kind, _strictjson.Num) else None  # by its length first (SNP-01 §Decimals)
    if kv is None:
        raise bad("kind")
    if kv > MAX_KIND:
        raise bad(f"kind above {MAX_KIND}")
    tags = o.vals["tags"]
    if not isinstance(tags, list):
        raise bad("tags")
    for i, t in enumerate(tags):
        if not isinstance(t, list):
            raise bad(f"tag {i}")
        for j, elem in enumerate(t):
            if not isinstance(elem, str):
                raise bad(f"tag {i} element {j}")
    at = o.vals["created_at"]
    if not isinstance(at, _strictjson.Num) or not _strictjson.is_uint(at.raw):
        raise bad("created_at")
    # SNP-01 §Decimals: a literal longer than 2^53 − 1's 16 digits is past the bound, decided by its length alone; it
    # is never converted (P3F11-1, go-sharenote evt.Read).
    n = dec(at.raw, 16) if len(at.raw) <= 16 else _U64_MAX
    assert n is not None
    ev = Event(pubkey, n, kv, _freeze_tags(tags), content, eid, sig or None)
    if n > MAX_CREATED_AT:
        raise CreatedAtRangeError(ev)
    return ev


_REPLACEMENT = "\ufffd"


def has_replacement(ev: Event) -> bool:
    """Whether the event's content or any tag element holds U+FFFD REPLACEMENT CHARACTER."""
    return _REPLACEMENT in ev.content or any(_REPLACEMENT in v for t in ev.tags for v in t)


def read_plaintext(text: "str | bytes") -> Event:
    """Read a NIP-44 plaintext — a gift wrap's seal or rumor — under SNP-01 §Reading JSON (P3F4-10; go-sharenote
    ``snp01.ReadPlaintext``): :func:`read_event`, and then a content or tag element holding U+FFFD — however the text
    wrote it: the bytes EF BF BD, the escape ``\\ufffd`` in either case, or an unpaired surrogate escape (which
    :func:`read_event` reads as U+FFFD) — raises :class:`MalformedEventError`. A remote signer (NIP-46) returns a
    plaintext it already decoded with its own replacement policy, so a U+FFFD may stand for invalid bytes: dropping
    every such text makes every reader, local key or remote signer, drop the same wraps. U+FFFD is checked before the
    created_at bound: a rumor holding it is malformed, never :class:`CreatedAtRangeError`."""
    try:
        ev = read_event(text)
    except CreatedAtRangeError as e:
        if has_replacement(e.event):
            raise MalformedEventError(f"{MALFORMED}: U+FFFD in a seal or rumor") from None
        raise
    if has_replacement(ev):
        raise MalformedEventError(f"{MALFORMED}: U+FFFD in a seal or rumor")
    return ev


def read_code(err: Optional[BaseException]) -> str:
    """:func:`read_event`'s outcome as the vectors name it: ``""`` when the text is an event, ``created-at-range`` or
    ``malformed``."""
    if err is None:
        return ""
    if isinstance(err, CreatedAtRangeError):
        return CREATED_AT_RANGE
    return MALFORMED


def verify_event(ev: Event) -> bool:
    """True when the event is one a strict text read could give (kind 0…65535, every string valid Unicode: a lone
    surrogate is not UTF-8, P3F3-4), ``created_at`` is at most 2^53 − 1 (:func:`created_at_in_range`), the id is right
    and ``sig`` is a valid BIP-340 signature of it by ``pubkey``. Never raises: an event built with fields of the
    wrong types is not valid. An event from a wire is read with :func:`read_event` first."""
    try:
        return _verify(ev)
    except (TypeError, ValueError, AttributeError, UnicodeError):
        return False


def _shape_ok(ev: Event) -> bool:
    """What a strict text read could give (P3F3-4): kind 0…65535 and every string valid Unicode."""
    if not isinstance(ev.kind, int) or isinstance(ev.kind, bool) or not 0 <= ev.kind <= MAX_KIND:
        return False
    if not all(isinstance(x, str) and _scalar(x) for x in (ev.pubkey, ev.content, ev.id)):
        return False
    if ev.sig is not None and not (isinstance(ev.sig, str) and _scalar(ev.sig)):
        return False
    return all(_scalar(x) for t in ev.tags for x in t)


def _verify(ev: Event) -> bool:
    if not created_at_in_range(ev) or not _shape_ok(ev):
        return False
    if not (is_hex64(ev.pubkey) and is_hex64(ev.id) and isinstance(ev.sig, str)):
        return False
    if not re.fullmatch(r"[0-9a-f]{128}", ev.sig) or not id_matches(ev):
        return False
    return secp256k1.verify(bytes.fromhex(ev.pubkey), bytes.fromhex(ev.id), bytes.fromhex(ev.sig))


# ---------------------------------------------------------------------------------------------- NIP-98 HTTP auth

HTTP_AUTH_KIND = 27235


class HttpAuthError(SharenoteError):
    """A NIP-98 authorization does not hold for this request."""


def http_auth_event(
    sk: "int | bytes",
    url: str,
    method: str,
    created_at: int,
    payload: Optional[bytes] = None,
    extra_tags: Iterable[Sequence[str]] = (),
) -> Event:
    """A signed NIP-98 ``kind:27235`` event for one request; ``payload`` adds the ``payload`` tag (SHA-256 of the body)."""
    tags: list[Sequence[str]] = [("u", url), ("method", method)]
    if payload is not None:
        tags.append(("payload", hashlib.sha256(payload).hexdigest()))
    tags.extend(extra_tags)
    return sign_event(sk, HTTP_AUTH_KIND, tags, "", created_at)


def authorization_header(ev: Event, scheme: bool = True) -> str:
    """The header value: ``Nostr <base64 event JSON>`` (or the bare padded base64 when ``scheme`` is False)."""
    b64 = base64.b64encode(ev.to_json().encode()).decode()
    return f"Nostr {b64}" if scheme else b64


class Base64EventError(EventError):
    """A value that is not the canonical padded standard base64 (RFC 4648 §4) of an event text of at most the allowed
    length (go-sharenote ``evt.ErrBase64``): a line break, another alphabet, missing padding, non-zero pad bits or an
    empty value."""


def read_base64_event(enc: str, max_len: int) -> Event:
    """Read an event carried as base64 on a bytes path (SNP-01 §Reading JSON: the SNP-07 authorization header after
    its scheme, the SNP-09 ``Sharenote-Auth`` value; P3F5-1; go-sharenote ``evt.ReadBase64``): ``enc``, at most
    ``max_len`` characters, must be the canonical padded standard base64 of its bytes (it decodes and re-encodes to
    itself), and those bytes are read by :func:`read_event` — never a lenient decoder that skips line breaks, folds
    key case, keeps the last of two keys or reads an invalid byte as U+FFFD. Raises :class:`Base64EventError`, or
    :func:`read_event`'s :class:`EventError` for bytes that are not an event text."""
    if not isinstance(enc, str) or enc == "" or len(enc) > max_len or not enc.isascii():
        raise Base64EventError("not canonical padded base64")
    try:
        raw = base64.b64decode(enc.encode("ascii"), validate=True)
    except ValueError:
        raise Base64EventError("not canonical padded base64") from None
    if base64.b64encode(raw).decode("ascii") != enc:
        raise Base64EventError("not canonical padded base64")
    return read_event(raw)


def decode_auth_event(value: str, scheme: bool = True) -> Event:
    """Decode an authorization value back to its event — leniently (any validating base64, a plain JSON read). A
    reader of a call uses the strict paths instead: :func:`read_base64_event` (SNP-09 ``Sharenote-Auth``) or
    ``snp07.read_auth_header``. Raises :class:`HttpAuthError`."""
    if scheme:
        if not value.startswith("Nostr "):
            raise HttpAuthError("scheme is not Nostr")
        value = value[len("Nostr ") :]
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
        return Event.from_json(raw.decode("utf-8"))
    except (ValueError, UnicodeError, EventError) as e:
        raise HttpAuthError(f"not a base64 event: {e}") from None


def check_http_auth(
    ev: Event,
    url: str,
    method: str,
    now: int,
    payload: Optional[bytes] = None,
    window: int = 60,
    pubkey: Optional[str] = None,
) -> None:
    """Check a NIP-98 event for a request: kind, signature, time window, ``u`` (byte for byte), ``method`` and,
    when ``payload`` is given, the ``payload`` tag. ``pubkey`` additionally requires that signer.
    Raises :class:`HttpAuthError` naming the failure."""
    if ev.kind != HTTP_AUTH_KIND:
        raise HttpAuthError("kind is not 27235")
    if not verify_event(ev):
        raise HttpAuthError("signature does not verify")
    if pubkey is not None and ev.pubkey != pubkey:
        raise HttpAuthError("signed by another key")
    if abs(now - ev.created_at) > window:
        raise HttpAuthError("created_at outside the time window")
    if ev.first("u") != url:
        raise HttpAuthError("u does not match the request URL")
    if ev.first("method") != method:
        raise HttpAuthError("method does not match")
    if payload is not None and ev.first("payload") != hashlib.sha256(payload).hexdigest():
        raise HttpAuthError("payload does not match the body")
