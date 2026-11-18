"""Protojson content read the one way every Sharenote SDK reads it (SNP-01 §Reading JSON, SNP-03 §Encoding;
go-sharenote ``internal/pjson``): strict JSON (:mod:`._strictjson`) whose every number is an integer literal; proto
field names only (a lowerCamel JSON name is an unknown key, never an alias); a 32-bit integer field a canonical integer
literal — as a number or as a string holding exactly it —, a 64-bit one that string only; a bytes field canonical
standard base64 with padding; an enum a value name (a number is the wrong JSON type). What the message descriptor
lacks — a key, an enum value — is handed to the caller's policy, then the rest is decoded by protobuf's json_format.
"""
from __future__ import annotations

import base64
import re
from typing import Any, Callable, Mapping, Optional

from google.protobuf import json_format
from google.protobuf.descriptor import FieldDescriptor
from google.protobuf.message import Message

from . import _strictjson as sj
from ._dec import MAX_DIGITS, json_int

__all__ = ["ContentError", "Limits", "parse", "check_scalar", "decode"]

Limits = Mapping[str, int]
"""Bounds on list fields, by the field's full name (``package.Message.field``): a list with more entries is refused
before any entry is read (P3F4-8; go-sharenote ``pjson.Limits``)."""


class ContentError(ValueError):
    """Content no SNP reader takes (Go's ``pjson.ErrContent``)."""


def parse(raw: "str | bytes") -> Any:
    """Strict JSON (:func:`._strictjson.parse`) whose every number is an integer literal."""
    try:
        v = sj.parse(raw)
    except sj.StrictJSONError as e:
        raise ContentError(str(e)) from None
    text = raw if isinstance(raw, str) else bytes(raw).decode("utf-8")
    # json's grammar makes every number without a fraction or exponent an integer literal but -0: a text with neither
    # anywhere (strings included) needs no walk.
    if _NOT_INT.search(text) is not None and not sj.all_integers(v):
        raise ContentError("a number that is not an integer literal")
    return v


_NOT_INT = re.compile(r"[0-9][.eE]|-0")
_INT64 = (FieldDescriptor.TYPE_INT64, FieldDescriptor.TYPE_SINT64, FieldDescriptor.TYPE_SFIXED64)
_UINT64 = (FieldDescriptor.TYPE_UINT64, FieldDescriptor.TYPE_FIXED64)
_INT32 = (FieldDescriptor.TYPE_INT32, FieldDescriptor.TYPE_SINT32, FieldDescriptor.TYPE_SFIXED32)
_UINT32 = (FieldDescriptor.TYPE_UINT32, FieldDescriptor.TYPE_FIXED32)


def check_scalar(fd: FieldDescriptor, v: Any, path: str) -> None:
    """Refuse a value of a known scalar field that is not in its one form (go-sharenote ``pjson.CheckScalar``)."""
    lit = v.raw if isinstance(v, sj.Num) else v if isinstance(v, str) else ""
    t = fd.type
    if t in _INT64 + _UINT64 and not isinstance(v, str):
        raise ContentError(f"{path}, a 64-bit integer, is not a decimal string")
    if t in _INT32 + _INT64:
        if not sj.is_int(lit):
            raise ContentError(f"{path} is not an integer literal")
    elif t in _UINT32 + _UINT64:
        if not sj.is_uint(lit):
            raise ContentError(f"{path} is not an unsigned integer literal")
    # SNP-01 §Decimals: an integer of more than 20 digits is out of every field's range, refused by its length before
    # protobuf converts it (P3F11-1).
    if t in _INT32 + _INT64 + _UINT32 + _UINT64 and len(lit) - lit.startswith("-") > MAX_DIGITS:
        raise ContentError(f"{path} is out of range")
    elif t == FieldDescriptor.TYPE_BYTES:
        ok = isinstance(v, str)
        if ok:
            try:
                ok = base64.b64encode(base64.b64decode(v, validate=True)).decode("ascii") == v
            except ValueError:
                ok = False
        if not ok:
            raise ContentError(f"{path} is not standard base64")


Unknown = Callable[[str], Optional[Exception]]
"""What happens to a key or enum value the descriptor lacks at a path: None drops it, an exception refuses the
whole content."""


def _join(path: str, k: str) -> str:
    return k if path == "" else path + "." + k


def _prune(v: Any, md: Any, path: str, unknown: Unknown, limits: Limits) -> Any:
    if not isinstance(v, sj.Obj):
        if v is None:
            return None
        raise ContentError(f"{path or 'the content'} is not an object")
    out: dict[str, Any] = {}
    for k in v.keys:
        p = _join(path, k)
        fd = md.fields_by_name.get(k)
        if fd is None:
            err = unknown(p)
            if err is not None:
                raise err
            continue
        keep, kept = _field(v.vals[k], fd, p, unknown, limits)
        if keep:
            out[k] = kept
    return out


def _field(v: Any, fd: FieldDescriptor, path: str, unknown: Unknown, limits: Limits) -> tuple[bool, Any]:
    if v is None:
        return False, None
    if fd.message_type is not None and fd.message_type.GetOptions().map_entry:
        raise ContentError(f"map field {path}")
    if not fd.is_repeated:
        return _one(v, fd, path, unknown, limits)
    if not isinstance(v, list):
        raise ContentError(f"{path} is not a list")
    limit = limits.get(fd.full_name)
    if limit is not None and len(v) > limit:
        raise ContentError(f"{path} holds {len(v)} entries, at most {limit}")
    out = []
    for i, e in enumerate(v):
        keep, kept = _one(e, fd, f"{path}[{i}]", unknown, limits)
        if keep:
            out.append(kept)
    return True, out


def _one(v: Any, fd: FieldDescriptor, path: str, unknown: Unknown, limits: Limits) -> tuple[bool, Any]:
    if fd.type in (FieldDescriptor.TYPE_MESSAGE, FieldDescriptor.TYPE_GROUP):
        return True, _prune(v, fd.message_type, path, unknown, limits)
    if fd.type == FieldDescriptor.TYPE_ENUM:
        if not isinstance(v, str):
            raise ContentError(f"{path} is not an enum value name")
        enum = fd.enum_type
        assert enum is not None
        if v in enum.values_by_name:
            return True, v
        err = unknown(path)
        if err is not None:
            raise err
        return False, None
    check_scalar(fd, v, path)
    return True, json_int(v.raw) if isinstance(v, sj.Num) else v  # check_scalar: at most 20 digits


def decode(raw: "str | bytes", m: Message, unknown: Unknown, limits: Optional[Limits] = None) -> None:
    """Read ``raw`` into ``m``: :func:`parse`, then every key, enum value and scalar checked against ``m``'s
    descriptor (:func:`check_scalar`), what the descriptor lacks handed to ``unknown``, every list held to ``limits``
    before any of its entries is read, then protobuf's json_format over what is left. Raises :class:`ContentError`
    (or what ``unknown`` returns)."""
    v = parse(raw)
    pruned = _prune(v, m.DESCRIPTOR, "", unknown, limits or {})
    if pruned is None:  # a null content: no message (go's protojson refuses it too)
        raise ContentError("the content is null")
    try:
        json_format.ParseDict(pruned, m)
    except (json_format.ParseError, ValueError, TypeError, AttributeError) as e:
        raise ContentError(str(e)) from None
