"""SNP-03 NSP terms: the ``sharenote.snp03.v1.NspTerms`` message (go-sharenote ``snp03/proto``) and its protojson
reading as SNP-03 §Encoding prescribes, without a protobuf runtime.

The messages are frozen dataclasses with the proto field names. :func:`strict_decode` reads one JSON value as a
message: it walks every key, enum name and oneof case against the message's fields, collects what the reader lacks
as :class:`Unknown` (path relative to the scope, value as canonical JSON), drops them, and decodes the rest. Values
have one form each (SNP-03 §Encoding, P3F2E-3): every number anywhere an integer literal (``5000.0``, ``5e3`` refuse
the content); a 32-bit field a number or a string holding exactly that literal (``"+5000"``, ``"05000"``, ``"-0"``,
``"0x1388"`` refuse); an enum its value name only (a number refuses, an unknown name is an unknown); bytes canonical
padded standard base64; two cases of one oneof refused. Only proto field names are known keys — a lowerCamel JSON
name is an unknown. Duplicate keys, a value of the wrong JSON type, and JSON that is not strict JSON raise
:class:`TermsError`. Every decision matches go-sharenote's ``snp03/walk.go`` (the parity vectors check it).
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, fields
from typing import Any, Optional, Union

from . import _strictjson as _sj
from ._dec import dec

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


Num = _sj.Num
Obj = _sj.Obj


def parse_json(text: Union[str, bytes]) -> Any:
    """Exactly one JSON value under SNP-01 §Reading JSON (go-sharenote ``pjson.Parse``): strict JSON (each key once,
    nesting at most :data:`MAX_DEPTH`, lone surrogates and invalid UTF-8 read as U+FFFD) whose every number is an
    integer literal. Objects are :class:`Obj`, numbers :class:`Num`. Raises :class:`TermsError`."""
    if not isinstance(text, (str, bytes, bytearray)):
        raise TermsError("content is not text")
    try:
        v = _sj.parse(text)
    except _sj.StrictJSONError as e:
        raise TermsError(str(e)) from None
    if not _sj.all_integers(v):
        raise TermsError("a number that is not an integer literal")
    return v


#: The deepest nesting of objects and arrays NspTerms content may have, the outermost value at depth 1 (PY-2): deeper
#: content is not protojson this reader takes — every SDK refuses it at the same depth.
MAX_DEPTH = _sj.MAX_DEPTH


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
    # SNP-03 §Encoding: an enum value by name only; a number is the wrong JSON type (P3F2E-3)
    raise TermsError("not an enum value name")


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
        if _enum_known(v, sub):
            return True, v
        unk.append(Unknown(path, canonical_json(v)))
        return False, None
    _check_scalar(v, kind, path)
    return True, v


def _check_scalar(v: Any, kind: str, path: str) -> None:
    """go-sharenote ``pjson.CheckScalar``: a 32-bit unsigned field a canonical unsigned literal, as a number or as a
    string holding exactly it; a bytes field canonical standard base64 with padding. Strings are left to decoding."""
    if kind == "uint32":
        lit = v.raw if isinstance(v, Num) else v if isinstance(v, str) else None
        if lit is None or not _sj.is_uint(lit):
            raise TermsError(f"{path} is not an unsigned integer literal")
    elif kind == "bytes":
        if not isinstance(v, str):
            raise TermsError(f"{path} is not standard base64")
        try:
            b = base64.b64decode(v, validate=True)
        except ValueError:
            raise TermsError(f"{path} is not standard base64") from None
        if base64.b64encode(b).decode("ascii") != v:
            raise TermsError(f"{path} is not standard base64")


def _element_key(e: Any, f: _F, i: int) -> str:
    kind, _, _, sub = f
    if kind == "message" and sub in _LIST_KEY and isinstance(e, Obj):
        s = e.vals.get(_LIST_KEY[sub])
        if isinstance(s, str):
            return _go_quote(s)
    return str(i)


# ------------------------------------------------------------------------------------------------ protojson decode

def _uint(v: Any, bits: int) -> int:
    """A uint field's value in its one form (checked by :func:`_check_scalar`): the literal, below 2^bits."""
    lit = v.raw if isinstance(v, Num) else v
    if not isinstance(lit, str) or not _sj.is_uint(lit):
        raise TermsError("not an unsigned integer literal")
    n = dec(lit)  # is_uint above; past 20 digits is past every uint (SNP-01 §Decimals)
    if n is None or n >= 2**bits:
        raise TermsError("out of range")
    return n


def _bytes(v: Any) -> bytes:
    """Canonical standard base64 with padding (checked by :func:`_check_scalar`)."""
    if not isinstance(v, str):
        raise TermsError("bytes is not a string")
    try:
        b = base64.b64decode(v, validate=True)
    except ValueError:
        raise TermsError("not base64") from None
    if base64.b64encode(b).decode("ascii") != v:
        raise TermsError("not canonical base64")
    return b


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
        raise TermsError("not an enum value name")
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

