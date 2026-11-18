"""JSON read the one way every Sharenote SDK reads it (SNP-01 §Reading JSON; go-sharenote ``internal/strictjson``):
exactly one JSON value and nothing after it; object keys compared exactly (code point for code point), each at most
once per object; objects and arrays nested at most :data:`MAX_DEPTH` deep; at most :data:`MAX_VALUES` values;
numbers kept as their literal text (:class:`Num`). The text must be valid UTF-8 — an invalid byte makes it not JSON,
never a U+FFFD (P3F3-4) — while a string's unpaired surrogate escape (``"\\ud800"``) is read as U+FFFD, as every
SDK's decoder reads it. Readers built on it (events, rumors, protojson content) then hold every number to the integer
rule (:func:`is_uint`, :func:`is_int`).
"""
from __future__ import annotations

import json
import re
from typing import Any, Union

__all__ = ["StrictJSONError", "Num", "Obj", "MAX_DEPTH", "MAX_VALUES", "parse", "is_uint", "is_int", "all_integers",
           "decode_text"]

#: The deepest nesting of objects and arrays any SNP JSON text may have, the outermost value at depth 1.
MAX_DEPTH = 64
#: The most JSON values one SNP text may hold (SNP-01 §Reading JSON, P3F3-7): objects, arrays, strings, numbers, true,
#: false and null, the outermost included, object keys not; the 65 537th makes the text malformed.
MAX_VALUES = 65536


class StrictJSONError(ValueError):
    """Text that is not exactly one strict JSON value: not UTF-8, not JSON, a duplicate key, nesting deeper than
    :data:`MAX_DEPTH` or more than :data:`MAX_VALUES` values (Go's ``strictjson.ErrSyntax``)."""


class Num:
    """A JSON number kept as the literal it was written as (Go's ``json.Number``)."""

    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        self.raw = raw

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Num) and other.raw == self.raw

    def __hash__(self) -> int:
        return hash(("Num", self.raw))

    def __repr__(self) -> str:
        return f"Num({self.raw})"


_SURROGATE = re.compile("[\ud800-\udfff]")


def _clean(s: str) -> str:
    return _SURROGATE.sub("�", s)


class Obj:
    """A JSON object as read: its keys in the order written, each once, and their values."""

    __slots__ = ("keys", "vals")

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        self.keys: list[str] = []
        self.vals: dict[str, Any] = {}
        for k, v in pairs:
            k = _clean(k)  # two lone surrogates are one U+FFFD each: the same key, as Go reads them
            if k in self.vals:
                raise StrictJSONError(f"duplicate key {k!r}")
            self.keys.append(k)
            self.vals[k] = v

    def get(self, k: str) -> Any:
        return self.vals.get(k)

    def __contains__(self, k: object) -> bool:
        return k in self.vals


def _reject_constant(name: str) -> Any:
    raise StrictJSONError(f"{name} is not JSON")


def decode_text(text: Union[str, bytes, bytearray]) -> str:
    """``text`` as a str: bytes must be valid UTF-8 (an invalid byte, an overlong form or an encoded surrogate raises
    :class:`StrictJSONError` — no byte is ever replaced, P3F3-4); a lone surrogate code point in a str (the only form
    an escape such as ``"\\ud800"`` takes in Python) is one U+FFFD."""
    if isinstance(text, (bytes, bytearray)):
        try:
            s = bytes(text).decode("utf-8")
        except UnicodeDecodeError as e:
            raise StrictJSONError(f"not UTF-8: {e.reason} at byte {e.start}") from None
    elif isinstance(text, str):
        s = text
    else:
        raise StrictJSONError("not text")
    return _clean(s)


def _fix(v: Any) -> Any:
    """Strings with lone surrogates (from escapes) read as U+FFFD; the nesting and value bounds checked without
    recursion (every value is visited once: the count is exact)."""
    root: list[Any] = [v]
    stack: list[tuple[Any, Any, int]] = [(root, 0, 1)]
    n = 0
    while stack:
        parent, key, depth = stack.pop()
        n += 1
        if n > MAX_VALUES:
            raise StrictJSONError(f"more than {MAX_VALUES} values")
        x = parent[key] if not isinstance(parent, Obj) else parent.vals[key]
        if isinstance(x, str):
            c = _clean(x)
            if c is not x:
                if isinstance(parent, Obj):
                    parent.vals[key] = c
                else:
                    parent[key] = c
        elif isinstance(x, Obj):
            if depth > MAX_DEPTH:
                raise StrictJSONError(f"nested deeper than {MAX_DEPTH}")
            stack.extend((x, k, depth + 1) for k in x.keys)
        elif isinstance(x, list):
            if depth > MAX_DEPTH:
                raise StrictJSONError(f"nested deeper than {MAX_DEPTH}")
            stack.extend((x, i, depth + 1) for i in range(len(x)))
    return root[0]


def parse(text: Union[str, bytes, bytearray]) -> Any:
    """Exactly one JSON value: objects as :class:`Obj`, arrays as lists, numbers as :class:`Num`, strings, bools and
    None. Raises :class:`StrictJSONError`."""
    s = decode_text(text)
    try:
        v = json.loads(s, object_pairs_hook=Obj, parse_int=Num, parse_float=Num, parse_constant=_reject_constant)
    except RecursionError:
        raise StrictJSONError("JSON nested too deeply") from None
    except StrictJSONError:
        raise
    except ValueError as e:
        raise StrictJSONError(str(e)) from None
    return _fix(v)


def is_uint(s: str) -> bool:
    """``s`` is an unsigned integer literal: ``0``, or a digit 1–9 followed by digits — no sign, fraction, exponent or
    leading zero (ASCII digits only)."""
    if s == "" or len(s) > 1 and s[0] == "0":
        return False
    return all("0" <= c <= "9" for c in s)


def is_int(s: str) -> bool:
    """``s`` is an integer literal: :func:`is_uint`, or ``-`` followed by a non-zero :func:`is_uint` (``-0`` is not
    one)."""
    if len(s) > 1 and s[0] == "-":
        return s[1] != "0" and is_uint(s[1:])
    return is_uint(s)


def all_integers(v: Any) -> bool:
    """Every number in ``v`` (a :func:`parse` value) is an integer literal."""
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, Num):
            if not is_int(x.raw):
                return False
        elif isinstance(x, Obj):
            stack.extend(x.vals.values())
        elif isinstance(x, list):
            stack.extend(x)
    return True
