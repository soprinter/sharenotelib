"""RFC 8785 JSON Canonicalization Scheme for signed exports (H5S5F1, ATT-08; go-sharenote ``snp07/jcs.go``)."""
from __future__ import annotations

import json
from typing import Any, Union

from .._dec import dec
from ._errors import JCSNumberError

__all__ = ["jcs"]

_MAX = 1 << 53
_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


class _BadNumber:
    """A number JCS does not write here, kept until the walk so a syntax error anywhere wins (as Go decodes first)."""

    def __init__(self, text: str) -> None:
        self.text = text


def _int(text: str) -> Any:
    neg = text.startswith("-")
    d = dec(text[1:] if neg else text, 16)  # 2^53 has 16 digits: a longer one is never parsed
    if d is None or d > _MAX:
        return _BadNumber(text)
    return -d if neg else d


def _constant(text: str) -> Any:
    raise ValueError(f"snp07: JCS: {text} is not JSON")


def jcs(text: Union[str, bytes]) -> bytes:
    """The RFC 8785 canonical form (UTF-8) of the JSON text ``text``: objects with their members sorted by the UTF-16
    code units of their names, no whitespace, strings escaped as ECMAScript's JSON.stringify does (only ``"``, ``\\``
    and the controls; ``\\b \\f \\n \\r \\t``, others ``\\u00xx``), numbers in their shortest ECMAScript form — here
    integers only, within ±2^53 (any other number is refused, never rounded: :class:`JCSNumberError`). Text that is
    not JSON raises :class:`ValueError`. Invalid UTF-8 and lone surrogates read as U+FFFD (as Go). A signed export over
    JSON — hashub's evidence bundle hub_sig — signs this form; vectors ``jcs``."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    try:
        x = json.loads(text, parse_float=_BadNumber, parse_int=_int, parse_constant=_constant,
                       object_pairs_hook=lambda ps: {_fix(k): v for k, v in ps})  # the last of equal names wins
    except RecursionError as e:
        raise ValueError("snp07: JCS: nested too deep") from e
    out: list[str] = []
    try:
        _value(out, x)
    except RecursionError as e:
        raise ValueError("snp07: JCS: nested too deep") from e
    return "".join(out).encode("utf-8")


def _fix(s: str) -> str:
    # Lone surrogates (a JSON \ud800 escape) become U+FFFD, as Go's decoder does.
    return s.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def _value(out: list[str], x: Any) -> None:
    if x is None:
        out.append("null")
    elif x is True:
        out.append("true")
    elif x is False:
        out.append("false")
    elif isinstance(x, _BadNumber):
        raise JCSNumberError(f"snp07: JCS: a number that is not an integer within ±2^53: {x.text}")
    elif isinstance(x, int):
        out.append(str(x))
    elif isinstance(x, str):
        _string(out, x)
    elif isinstance(x, list):
        out.append("[")
        for i, e in enumerate(x):
            if i:
                out.append(",")
            _value(out, e)
        out.append("]")
    elif isinstance(x, dict):
        items = sorted(x.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        out.append("{")
        for i, (k, v) in enumerate(items):
            if i:
                out.append(",")
            _string(out, k)
            out.append(":")
            _value(out, v)
        out.append("}")
    else:  # pragma: no cover - json.loads yields nothing else
        raise TypeError(f"snp07: JCS: {type(x).__name__}")


def _string(out: list[str], s: str) -> None:
    out.append('"')
    for ch in _fix(s):
        e = _ESC.get(ch)
        out.append(e if e is not None else ("\\u%04x" % ord(ch) if ch < " " else ch))
    out.append('"')
