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
from itertools import accumulate, repeat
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
    """A JSON object as read: its keys in the order written, each once (:attr:`keys`, the order of :attr:`vals`), and
    their values. One dict per object, no second list: a large text builds a third fewer objects (P3R5-LAT-01)."""

    __slots__ = ("vals",)

    def __init__(self, pairs: list[tuple[str, Any]]) -> None:
        vals: dict[str, Any] = dict(pairs)
        if len(vals) == len(pairs) and all(map(str.isascii, vals)):  # the common case, at C speed
            self.vals: dict[str, Any] = vals
            return
        vals = {}
        for k, v in pairs:
            if not k.isascii():
                k = _clean(k)  # two lone surrogates are one U+FFFD each: the same key, as Go reads them
            if k in vals:
                raise StrictJSONError(f"duplicate key {k!r}")
            vals[k] = v
        self.vals = vals

    @property
    def keys(self) -> list[str]:
        """The keys in the order written (a dict keeps its insertion order)."""
        return list(self.vals)

    def get(self, k: str) -> Any:
        return self.vals.get(k)

    def __contains__(self, k: object) -> bool:
        return k in self.vals


_new = object.__new__


def _obj(pairs: list[tuple[str, Any]]) -> Obj:
    """:class:`Obj` of a text with no ``\\u`` escape — no key needs cleaning — built without its constructor."""
    vals = dict(pairs)
    if len(vals) != len(pairs):
        seen: set[str] = set()
        dup = next(k for k, _ in pairs if k in seen or seen.add(k))  # type: ignore[func-returns-value]
        raise StrictJSONError(f"duplicate key {dup!r}")
    o: Obj = _new(Obj)
    o.vals = vals
    return o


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


def _fix(v: Any, clean: bool) -> Any:
    """Strings with lone surrogates (from escapes; only when ``clean``: the text holds a ``\\u`` escape) read as
    U+FFFD, and the nesting bound checked, without recursion: only containers are walked into."""
    root: list[Any] = [v]
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        x, depth = stack.pop()
        if depth > MAX_DEPTH:
            raise StrictJSONError(f"nested deeper than {MAX_DEPTH}")
        if isinstance(x, Obj):
            d = x.vals
            for k in x.keys:
                y = d[k]
                if isinstance(y, (Obj, list)):
                    stack.append((y, depth + 1))
                elif clean and isinstance(y, str):
                    d[k] = _clean(y)
        else:
            for i, y in enumerate(x):
                if isinstance(y, (Obj, list)):
                    stack.append((y, depth + 1))
                elif clean and isinstance(y, str):
                    x[i] = _clean(y)
    return root[0]


# Every opening quote matches, so re.sub never restarts inside a string and the scan stays linear (P3R5-LAT-01): an
# unterminated string, or one ending in a lone backslash, runs to the end of the text. Its result only feeds a count
# or a depth over a text the parse refuses anyway when invalid.
_STRING = re.compile(r'"[^"\\]*(?:\\[\s\S][^"\\]*)*(?:"|\\?\Z)')
_WS = str.maketrans("", "", " \t\n\r")


# Outside strings a valid JSON text holds only ASCII: everything but the brackets is dropped.
_ONLY_BRACKETS = str.maketrans("", "", "".join(chr(c) for c in range(128) if chr(c) not in "[]{}"))
_STEP = {"[": 1, "{": 1, "]": -1, "}": -1}


def _depth_ok(s: str) -> bool:
    """Whether ``s``, a valid JSON text, nests at most :data:`MAX_DEPTH` deep: the running depth over its brackets
    outside strings, at C speed (no walk of the values)."""
    b = _STRING.sub("", s).translate(_ONLY_BRACKETS)
    return max(accumulate(map(_STEP.get, b, repeat(0))), default=0) <= MAX_DEPTH


def _too_many_values(s: str) -> bool:
    """Whether ``s``, if it is valid JSON, holds more than :data:`MAX_VALUES` values, counted on the text at C speed
    before any value is built (P3R4-LAT-01). Outside strings a valid text holds exactly 1 + commas + opening brackets
    − empty containers values (object keys are not values); counting inside strings too, and not subtracting, only
    adds, so that bound is tried first. An invalid text is refused by the parse anyway, so refusing it here never
    changes a verdict."""
    if 1 + s.count(",") + s.count("[") + s.count("{") <= MAX_VALUES:
        return False
    t = _STRING.sub('""', s).translate(_WS)
    n = 1 + t.count(",") + t.count("[") + t.count("{") - t.count("[]") - t.count("{}")
    return n > MAX_VALUES


def parse(text: Union[str, bytes, bytearray]) -> Any:
    """Exactly one JSON value: objects as :class:`Obj`, arrays as lists, numbers as :class:`Num`, strings, bools and
    None. The value budget (:data:`MAX_VALUES`) is counted on the text before ``json.loads`` builds anything (SNP-01
    §Reading JSON: "a reader stops at the first value past the budget", P3R4-LAT-01) — exactly, for a text that then
    parses. Raises :class:`StrictJSONError`."""
    s = decode_text(text)
    if len(s) > MAX_VALUES and _too_many_values(s):  # every value is at least one character
        raise StrictJSONError(f"more than {MAX_VALUES} values")
    escapes = "\\u" in s  # only an escape can put a lone surrogate in a key or string
    # The collector is left alone (P3R5-LAT-01): gc.disable() is process-wide, so pausing it here would stop every
    # other thread's collection and, raced by two parses or by an application that disables it itself, could leave it
    # in the wrong state. The value budget bounds what a parse builds.
    try:
        v = json.loads(s, object_pairs_hook=Obj if escapes else _obj, parse_int=Num, parse_float=Num,
                       parse_constant=_reject_constant)
    except RecursionError:
        raise StrictJSONError("JSON nested too deeply") from None
    except StrictJSONError:
        raise
    except ValueError as e:
        raise StrictJSONError(str(e)) from None
    if escapes:  # every string is visited
        return _fix(v, True)
    if s.count("[") + s.count("{") > MAX_DEPTH and not _depth_ok(s):
        raise StrictJSONError(f"nested deeper than {MAX_DEPTH}")
    return v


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
