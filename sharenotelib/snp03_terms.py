"""SNP-03 NSP terms: the ``sharenote.snp03.v1.NspTerms`` message (go-sharenote ``snp03/proto``) and its protojson
reading as SNP-03 §Encoding prescribes, without a protobuf runtime.

The messages are frozen dataclasses with the proto field names. :func:`strict_decode` reads one JSON value as a
message: it walks every key, enum name and oneof case against the message's fields, collects what the reader lacks
as :class:`Unknown` (path relative to the scope, value as canonical JSON), drops them, and decodes the rest the way
Go's protojson does (numbers given as JSON numbers or strings, ``1.0`` and ``1e2`` read as integers, bytes in standard
or URL-safe base64 with or without padding, two cases of one oneof refused). Only proto field names are known keys —
a lowerCamel JSON name is an unknown. Duplicate keys, a value of the wrong JSON type, and JSON that is not JSON raise
:class:`TermsError`. Every decision matches go-sharenote's ``snp03/walk.go`` (the parity vectors check it).
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, fields
from typing import Any, Optional, Union

__all__ = [
    "TermsError",
    "Unknown",
    "Num",
    "Obj",
    "parse_json",
    "MAX_DEPTH",
    "canonical_json",
    "Amount",
    "UNIT_NAMES",
    "Info",
    "Zap",
    "PaymentMethod",
    "Endpoint",
    "PpmFee",
    "NoFee",
    "ChainFee",
    "FeeOnly",
    "Hourly",
    "ServiceTerms",
    "Group",
    "NspTerms",
    "strict_decode",
    "marshal",
]


class TermsError(ValueError):
    """Content that is not protojson a reader can take (Go's ``errJSON``)."""


# ------------------------------------------------------------------------------------------------ JSON as read


class Num:
    """A JSON number kept as the token it was written as (Go's ``json.Number``)."""

    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        self.raw = raw

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Num) and other.raw == self.raw

    def __hash__(self) -> int:
        return hash(("Num", self.raw))

    def __repr__(self) -> str:
        return f"Num({self.raw})"


class Obj:
    """A JSON object as read: its keys in order, each once."""

    __slots__ = ("keys", "vals")

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        self.keys: list[str] = []
        self.vals: dict[str, Any] = {}
        for k, v in pairs:
            if k in self.vals:
                raise TermsError(f"duplicate key {k!r}")
            self.keys.append(k)
            self.vals[k] = v

    def get(self, k: str) -> Any:
        return self.vals.get(k)


_SURROGATE = re.compile("[\ud800-\udfff]")


def _clean(s: str) -> str:
    # Go's JSON decoder reads an escaped lone surrogate as U+FFFD; Python keeps it. Read it as Go does.
    return _SURROGATE.sub("�", s)


def _reject_constant(name: str) -> Any:
    raise TermsError(f"{name} is not JSON")


def _fix_strings(v: Any) -> Any:
    if isinstance(v, str):
        return _clean(v)
    if isinstance(v, list):
        return [_fix_strings(x) for x in v]
    if isinstance(v, Obj):
        out = Obj([])
        for k in v.keys:
            ck = _clean(k)
            if ck in out.vals:
                raise TermsError(f"duplicate key {ck!r}")
            out.keys.append(ck)
            out.vals[ck] = _fix_strings(v.vals[k])
        return out
    return v


def parse_json(text: Union[str, bytes]) -> Any:
    """Exactly one JSON value: objects as :class:`Obj` (a duplicate key refused), numbers as :class:`Num`, strings
    with lone surrogates read as U+FFFD. Raises :class:`TermsError`."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise TermsError("not UTF-8") from None
    if not isinstance(text, str):
        raise TermsError("content is not text")
    try:
        v = json.loads(text, object_pairs_hook=Obj, parse_int=Num, parse_float=Num, parse_constant=_reject_constant)
    except RecursionError:
        raise TermsError("JSON nested too deeply") from None
    except TermsError:
        raise
    except ValueError as e:
        raise TermsError(str(e)) from None
    if _depth(v) > MAX_DEPTH:
        raise TermsError(f"nested deeper than {MAX_DEPTH}")
    return _fix_strings(v)


#: The deepest nesting of objects and arrays NspTerms content may have, the outermost value at depth 1 (PY-2): deeper
#: content is not protojson this reader takes — every SDK refuses it at the same depth.
MAX_DEPTH = 64


def _depth(v: Any) -> int:
    """The nesting depth of objects and arrays in ``v`` (a scalar is 0), without recursion."""
    deepest, stack = 0, [(v, 1)]
    while stack:
        x, d = stack.pop()
        if isinstance(x, Obj):
            deepest = max(deepest, d)
            stack.extend((y, d + 1) for y in x.vals.values())
        elif isinstance(x, list):
            deepest = max(deepest, d)
            stack.extend((y, d + 1) for y in x)
    return deepest


_GO_ESCAPES = {"<": "\\u003c", ">": "\\u003e", "&": "\\u0026", " ": "\\u2028", " ": "\\u2029"}
_GO_ESCAPE_RE = re.compile("[<>&  ]")


def _dump(v: Any) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, Num):
        return v.raw
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _GO_ESCAPE_RE.sub(lambda m: _GO_ESCAPES[m.group(0)], json.dumps(v, ensure_ascii=False))
    if isinstance(v, list):
        parts = []
        for x in v:  # a loop, not a generator: one frame per level of nesting
            parts.append(_dump(x))
        return "[" + ",".join(parts) + "]"
    if isinstance(v, Obj):
        v = {k: v.vals[k] for k in v.keys}
    if isinstance(v, dict):
        out = []
        for k in sorted(v, key=lambda k: k.encode("utf-8", "surrogatepass")):
            out.append(_dump(k) + ":" + _dump(v[k]))
        return "{" + ",".join(out) + "}"
    raise TypeError(f"not JSON: {type(v).__name__}")


def canonical_json(v: Any) -> str:
    """``v`` as Go's ``encoding/json`` writes it: keys sorted, numbers as written, ``<``, ``>``, ``&``, U+2028 and
    U+2029 escaped. The form two unknowns are compared in, and the form a payment entry is identified by."""
    return _dump(v)


# ------------------------------------------------------------------------------------------------ messages


@dataclass(frozen=True)
class Amount:
    """``sharenote.types.v1.Amount`` as carried: ``unit`` the enum number, ``chain`` a ChainId, ``value`` decimal."""

    unit: int = 0
    chain: str = ""
    value: str = ""


#: ``sharenote.types.v1.Unit`` names by number.
UNIT_NAMES = {0: "UNIT_UNSPECIFIED", 1: "UNIT_CHAIN_SAT", 2: "UNIT_CHAIN_MSAT", 3: "UNIT_LIGHTNING_MSAT"}


@dataclass(frozen=True)
class Info:
    label: str = ""
    contact: str = ""


@dataclass(frozen=True)
class Zap:
    lightning_address: str = ""
    relays: tuple[str, ...] = ()


@dataclass(frozen=True)
class PaymentMethod:
    """``oneof method``: v1 has ``zap``; None when unset (absent or a case the reader does not know)."""

    zap: Optional[Zap] = None


@dataclass(frozen=True)
class Endpoint:
    url: str = ""
    priority: int = 0
    weight: int = 0
    required_capabilities: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    receipt_pubkey: bytes = b""


@dataclass(frozen=True)
class PpmFee:
    ppm: int = 0
    script: bytes = b""


@dataclass(frozen=True)
class NoFee:
    pass


@dataclass(frozen=True)
class ChainFee:
    """``oneof fee``: ``ppm_fee`` or ``no_fee``, both None when unset."""

    chain: str = ""
    ppm_fee: Optional[PpmFee] = None
    no_fee: Optional[NoFee] = None

    @property
    def fee_set(self) -> bool:
        return self.ppm_fee is not None or self.no_fee is not None


@dataclass(frozen=True)
class FeeOnly:
    pass


@dataclass(frozen=True)
class Hourly:
    price: Optional[Amount] = None
    min_hours: int = 0


@dataclass(frozen=True)
class ServiceTerms:
    """``oneof pricing``: ``fee_only`` or ``hourly``, both None when unset."""

    fees: tuple[ChainFee, ...] = ()
    fee_only: Optional[FeeOnly] = None
    hourly: Optional[Hourly] = None

    @property
    def pricing_set(self) -> bool:
        return self.fee_only is not None or self.hourly is not None


@dataclass(frozen=True)
class Group:
    """``oneof model``: ``service``, None when unset."""

    id: str = ""
    label: str = ""
    algorithm: str = ""
    parent: str = ""
    aux: tuple[str, ...] = ()
    endpoints: tuple[Endpoint, ...] = ()
    service: Optional[ServiceTerms] = None
    required_capabilities: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class NspTerms:
    groups: tuple[Group, ...] = ()
    payment: tuple[PaymentMethod, ...] = ()
    info: Optional[Info] = None
    required_capabilities: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()


# ------------------------------------------------------------------------------------------------ schema

# A field: (kind, repeated, oneof name or None, message class / enum names). Kinds: "string", "uint32", "bytes",
# "enum", "message".
_F = tuple[str, bool, Optional[str], Any]

_SCHEMA: dict[type, dict[str, _F]] = {
    Amount: {"unit": ("enum", False, None, UNIT_NAMES), "chain": ("string", False, None, None), "value": ("string", False, None, None)},
    Info: {"label": ("string", False, None, None), "contact": ("string", False, None, None)},
    Zap: {"lightning_address": ("string", False, None, None), "relays": ("string", True, None, None)},
    PaymentMethod: {"zap": ("message", False, "method", Zap)},
    Endpoint: {
        "url": ("string", False, None, None),
        "priority": ("uint32", False, None, None),
        "weight": ("uint32", False, None, None),
        "required_capabilities": ("string", True, None, None),
        "capabilities": ("string", True, None, None),
        "receipt_pubkey": ("bytes", False, None, None),
    },
    PpmFee: {"ppm": ("uint32", False, None, None), "script": ("bytes", False, None, None)},
    NoFee: {},
    ChainFee: {"chain": ("string", False, None, None), "ppm_fee": ("message", False, "fee", PpmFee), "no_fee": ("message", False, "fee", NoFee)},
    FeeOnly: {},
    Hourly: {"price": ("message", False, None, Amount), "min_hours": ("uint32", False, None, None)},
    ServiceTerms: {
        "fees": ("message", True, None, ChainFee),
        "fee_only": ("message", False, "pricing", FeeOnly),
        "hourly": ("message", False, "pricing", Hourly),
    },
    Group: {
        "id": ("string", False, None, None),
        "label": ("string", False, None, None),
        "algorithm": ("string", False, None, None),
        "parent": ("string", False, None, None),
        "aux": ("string", True, None, None),
        "endpoints": ("message", True, None, Endpoint),
        "service": ("message", False, "model", ServiceTerms),
        "required_capabilities": ("string", True, None, None),
        "capabilities": ("string", True, None, None),
    },
    NspTerms: {
        "groups": ("message", True, None, Group),
        "payment": ("message", True, None, PaymentMethod),
        "info": ("message", False, None, Info),
        "required_capabilities": ("string", True, None, None),
        "capabilities": ("string", True, None, None),
    },
}

# The field whose value identifies an element of a repeated message, so an unknown inside it has a path that does not
# move when the list is reordered: a group by id, an endpoint by url, a fee by chain.
_LIST_KEY: dict[type, str] = {Group: "id", Endpoint: "url", ChainFee: "chain"}


@dataclass(frozen=True)
class Unknown:
    """A JSON key, enum value or oneof case the reader lacks: where (``path``, relative to its scope) and its value as
    canonical JSON, so two versions carrying it at the same path compare as JSON-equal or not."""

    path: str
    value: str


def _go_quote(s: str) -> str:
    # strconv.Quote for the printable text a list key holds; only compared for equality and sorted.
    return json.dumps(s, ensure_ascii=False)


def _join(path: str, k: str) -> str:
    return k if path == "" else path + "." + k


# ------------------------------------------------------------------------------------------------ prune


def _enum_known(v: Any, names: dict[int, str]) -> bool:
    if isinstance(v, str):
        return v in names.values()
    if isinstance(v, Num):
        r = v.raw
        if re.fullmatch(r"-?[0-9]+", r) is None:
            return False
        n = int(r)
        return -(2**31) <= n < 2**31 and n in names
    raise TermsError("not an enum value")


def _prune(v: Any, cls: type, path: str, unk: list[Unknown]) -> Any:
    if not isinstance(v, Obj):
        if v is None:
            return None
        raise TermsError(f"{path or 'the value'} is not an object")
    schema = _SCHEMA[cls]
    out = Obj([])
    for k in v.keys:
        val = v.vals[k]
        p = _join(path, k)
        f = schema.get(k)
        if f is None:
            unk.append(Unknown(p, canonical_json(val)))
            continue
        keep, kept = _prune_field(val, f, p, unk)
        if keep:
            out.keys.append(k)
            out.vals[k] = kept
    return out


def _prune_field(v: Any, f: _F, path: str, unk: list[Unknown]) -> tuple[bool, Any]:
    if v is None:
        return False, None
    kind, repeated, _, sub = f
    if repeated:
        if not isinstance(v, list):
            raise TermsError(f"{path} is not a list")
        out = []
        for i, e in enumerate(v):
            ep = path + "[" + _element_key(e, f, i) + "]"
            keep, kept = _prune_one(e, f, ep, unk)
            if keep:
                out.append(kept)
        return True, out
    return _prune_one(v, f, path, unk)


def _prune_one(v: Any, f: _F, path: str, unk: list[Unknown]) -> tuple[bool, Any]:
    kind, _, _, sub = f
    if kind == "message":
        return True, _prune(v, sub, path, unk)
    if kind == "enum":
        if v is not None and _enum_known(v, sub):
            return True, v
        if v is None:
            raise TermsError(f"{path} is not an enum value")
        unk.append(Unknown(path, canonical_json(v)))
        return False, None
    return True, v


def _element_key(e: Any, f: _F, i: int) -> str:
    kind, _, _, sub = f
    if kind == "message" and sub in _LIST_KEY and isinstance(e, Obj):
        s = e.vals.get(_LIST_KEY[sub])
        if isinstance(s, str):
            return _go_quote(s)
    return str(i)


# ------------------------------------------------------------------------------------------------ protojson decode

_DELIM_NOT = set("-+._abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def _go_number_prefix(s: str) -> Optional[str]:
    """Go protobuf's parseNumber: the JSON number at the start of ``s``, which must end at a delimiter."""
    m = re.match(r"-?(?:0|[1-9][0-9]*)", s)
    if m is None:
        return None
    n = m.end()
    fm = re.match(r"\.[0-9]+", s[n:])
    if fm:
        n += fm.end()
    if len(s) - n >= 2 and s[n] in "eE":
        em = re.match(r"[eE]([+-]?)([0-9]*)", s[n:])
        assert em is not None
        if em.group(1) and not em.group(2) and n + em.end() == len(s):
            return None  # a sign with nothing after it
        n += em.end()
    if n < len(s) and s[n] in _DELIM_NOT:
        return None
    return s[:n]


def _int_string(raw: str) -> Optional[str]:
    """Go protobuf's parseNumberParts + normalizeToIntString over a number token: the integer it denotes as decimal
    digits (``-`` first when negative), or None when it is not an integer or its exponent is out of range."""
    s = raw
    neg = s.startswith("-")
    if neg:
        s = s[1:]
    if not s:
        return None
    m = re.match(r"0|[1-9][0-9]*", s)
    if m is None:
        return None
    intp = "" if m.group(0) == "0" else m.group(0)
    s = s[m.end():]
    frac = ""
    fm = re.match(r"\.([0-9]+)", s)
    if fm:
        frac = fm.group(1)
        s = s[fm.end():]
    exp_s = ""
    if len(s) >= 2 and s[0] in "eE":
        s = s[1:]
        em = re.match(r"([+-]?)([0-9]*)", s)
        assert em is not None
        if em.group(1) and len(s) == 1:
            return None
        exp_s = em.group(1) + em.group(2)
    frac = frac.rstrip("0")
    if intp == "" and frac == "":
        return "0"
    exp = 0
    if exp_s:
        if re.fullmatch(r"[+-]?[0-9]+", exp_s) is None:
            return None
        e = int(exp_s)
        if not -(2**31) <= e < 2**31:
            return None
        exp = e
    if exp >= 0:
        if len(frac) > exp:
            return None
        if len(intp) + exp > 20:
            return None
        num = intp + frac + "0" * (exp - len(frac))
    else:
        if frac:
            return None
        index = len(intp) + exp
        if index < 0:
            return None
        if any(c != "0" for c in intp[index:]):
            return None
        num = intp[:index]
    return ("-" if neg else "") + num


#: Go's unicode.IsSpace.
_GO_SPACE = set("\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")


def _uint(v: Any, bits: int) -> int:
    if isinstance(v, Num):
        raw: Optional[str] = v.raw
    elif isinstance(v, str):
        s = v.strip()
        # Go trims Unicode white space; any change refuses the value.
        if s != v or len(v.strip(" \t\n\r\v\f\u0085                 　")) != len(v):
            raise TermsError("number string with surrounding space")
        # Go protobuf reads the string with a JSON decoder and requires the number to be its only token: junk after
        # it ("5000,x", "12 34", "5000]", "5000\x00") refuses the value (P3 R1 ATT-01).
        raw = _go_number_prefix(s)
        if raw is not None and raw != s:
            raise TermsError("number string with content after the number")
    else:
        raise TermsError("not a number")
    if raw is None:
        raise TermsError("not a number")
    s2 = _int_string(raw)
    if s2 is None or s2 == "" or s2.startswith("-") or not s2.isdigit():
        raise TermsError("not an unsigned integer")
    n = int(s2)
    if n >= 2**bits:
        raise TermsError("out of range")
    return n


_STD = re.compile(r"[A-Za-z0-9+/]*")
_URL = re.compile(r"[A-Za-z0-9\-_]*")


def _bytes(v: Any) -> bytes:
    """protojson bytes: standard base64, or URL-safe when the text has ``-`` or ``_``; padded when its length is a
    multiple of 4, else unpadded. Line breaks are skipped (Go's decoder skips ``\\r`` and ``\\n``)."""
    if not isinstance(v, str):
        raise TermsError("bytes is not a string")
    url = "-" in v or "_" in v
    padded = len(v) % 4 == 0
    s = v.replace("\r", "").replace("\n", "")
    body = s
    if padded:
        if len(s) % 4 != 0:
            raise TermsError("base64 length")
        if s.endswith("=="):
            body = s[:-2]
            if len(body) % 4 != 2:
                raise TermsError("base64 padding")
        elif s.endswith("="):
            body = s[:-1]
            if len(body) % 4 != 3:
                raise TermsError("base64 padding")
    elif len(s) % 4 == 1:
        raise TermsError("base64 length")
    if (_URL if url else _STD).fullmatch(body) is None:
        raise TermsError("not base64")
    if url:
        body = body.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except ValueError:
        raise TermsError("not base64") from None


def _scalar(v: Any, kind: str, sub: Any) -> Any:
    if kind == "string":
        if not isinstance(v, str):
            raise TermsError("not a string")
        return v
    if kind == "uint32":
        return _uint(v, 32)
    if kind == "bytes":
        return _bytes(v)
    if kind == "enum":
        if isinstance(v, str):
            for n, name in sub.items():
                if name == v:
                    return n
            raise TermsError("unknown enum name")
        if isinstance(v, Num):
            s = _int_string(v.raw)
            if s is None:
                raise TermsError("enum number")
            n = int(s)
            if not -(2**31) <= n < 2**31:
                raise TermsError("enum number")
            return n
        raise TermsError("not an enum value")
    raise AssertionError(kind)


def _decode(v: Any, cls: type) -> Any:
    if not isinstance(v, Obj):
        raise TermsError(f"{cls.__name__} is not an object")
    schema = _SCHEMA[cls]
    kw: dict[str, Any] = {}
    oneofs: set[str] = set()
    for k in v.keys:
        val = v.vals[k]
        f = schema[k]
        kind, repeated, oneof, sub = f
        if val is None:
            continue
        if repeated:
            if not isinstance(val, list):
                raise TermsError(f"{k} is not a list")
            if kind == "message":
                kw[k] = tuple(_decode(e, sub) for e in val)
            else:
                if any(e is None for e in val):
                    raise TermsError(f"null in {k}")
                kw[k] = tuple(_scalar(e, kind, sub) for e in val)
            continue
        if oneof is not None:
            if oneof in oneofs:
                raise TermsError(f"oneof {oneof} is already set")
            oneofs.add(oneof)
        kw[k] = _decode(val, sub) if kind == "message" else _scalar(val, kind, sub)
    return cls(**kw)


def strict_decode(v: Any, cls: type) -> tuple[Any, list[Unknown]]:
    """Read one parsed JSON value (:func:`parse_json`) as message ``cls``: the decoded message and the unknowns, sorted
    by path. Raises :class:`TermsError`."""
    unk: list[Unknown] = []
    try:
        pruned = _prune(v, cls, "", unk)
    except RecursionError:  # unreachable for parse_json values (depth ≤ MAX_DEPTH); a hand-built value: refused
        raise TermsError("JSON nested too deeply") from None
    if pruned is None:
        raise TermsError(f"{cls.__name__} is null")
    msg = _decode(pruned, cls)
    unk.sort(key=lambda u: u.path.encode("utf-8", "surrogatepass"))
    return msg, unk


# ------------------------------------------------------------------------------------------------ marshal


def _to_json(m: Any) -> dict[str, Any]:
    """protojson with proto names: zero scalars and empty lists omitted, a set oneof message always written."""
    out: dict[str, Any] = {}
    schema = _SCHEMA[type(m)]
    for f in fields(m):
        kind, repeated, oneof, sub = schema[f.name]
        val = getattr(m, f.name)
        if repeated:
            if val:
                out[f.name] = [_to_json(e) if kind == "message" else _scalar_json(e, kind, sub) for e in val]
            continue
        if kind == "message":
            if val is not None:
                out[f.name] = _to_json(val)
            continue
        if val in ("", 0, b"") and not isinstance(val, bool):
            continue
        out[f.name] = _scalar_json(val, kind, sub)
    return out


def _scalar_json(v: Any, kind: str, sub: Any) -> Any:
    if kind == "bytes":
        return base64.b64encode(v).decode("ascii")
    if kind == "enum":
        return sub.get(v, v)
    return v


def marshal(terms: NspTerms) -> str:
    """``terms`` as SNP-03 §Encoding prescribes, in go-sharenote's stable form: protojson with proto field names, enums
    by name, bytes in standard base64, then written as canonical JSON (:func:`canonical_json`)."""
    return canonical_json(_to_json(terms))

