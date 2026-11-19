"""The P3 vector files (go-sharenote ``testdata/vectors-p3``: snp01-events, snp03-nsp, snp04-pricing, snp05-zaps, snp06-zap,
snp08-reports, snp08-asks).

Each file is ``{"snp", "about", "cases": [{"case", "kind", …inputs, "expect": {…}}]}``; the outcome is
``{"cases": [{"case", "kind", …outcome}]}`` in input order, each outcome holding exactly the keys of its ``expect``
(go-sharenote ``scripts/parity/README.md``, *The P3 files*). Every outcome is computed by the SDK from the inputs.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from ..errors import SharenoteError

__all__ = ["KINDS", "run_case", "p3_file", "harness_int", "load", "RawJSON", "TEXT_KINDS"]

HARNESS_DIGITS = 4000
"""The longest harness number a CLI reads (well under CPython's 4300-digit ``int()`` limit): a harness input is the
runner's own (owed amounts, rates, values, as go-sharenote's CLI reads them with ``big.Int.SetString``), never an SDK
input, and a longer one fails the file loudly instead of raising past the CLI's handlers."""


def harness_int(v: Any) -> int:
    """A harness number: a JSON integer, or a decimal string as Go's ``big.Int.SetString(s, 10)`` reads it (an
    optional sign, digits), its length checked first (:data:`HARNESS_DIGITS`). Raises ``ValueError`` otherwise: the
    file fails, as in Go's CLI. SDK inputs are never read here: they go through ``sharenotelib._dec``."""
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if not isinstance(v, str) or len(v) > HARNESS_DIGITS or not _HARNESS_INT.fullmatch(v):
        raise ValueError(f"not a harness number: {str(v)[:40]!r}")
    return int(v)

Obj = dict[str, Any]
_HARNESS_INT = re.compile(r"[+-]?[0-9]+")
Runner = Callable[[Mapping[str, Any]], Obj]


def _kinds() -> dict[str, Runner]:
    from . import snp01, snp03, snp04, snp05, snp06, snp08

    out: dict[str, Runner] = {}
    for m in (snp01, snp03, snp04, snp05, snp06, snp08):
        out.update(m.KINDS)
    return out


KINDS: dict[str, Runner] = {}


def run_case(c: Mapping[str, Any]) -> Obj:
    """The outcome of one P3 case (without ``case`` and ``kind``)."""
    if not KINDS:
        KINDS.update(_kinds())
    f = KINDS.get(c["kind"])
    if f is None:
        raise SharenoteError(f"unknown P3 kind {c['kind']!r}")
    return f(c)


def p3_file(v: Mapping[str, Any]) -> Obj:
    return {"cases": [{**run_case(c), "case": c["case"], "kind": c["kind"]} for c in v["cases"]]}


@dataclass(frozen=True)
class RawJSON:
    """A case input kept as the JSON text the file writes it as (go-sharenote ``json.RawMessage``): a kind read from
    text (:data:`TEXT_KINDS`) reads it with the SDK's strict reader, as a relay delivers it. ``""`` when the case has
    no such member."""

    text: str


#: The kinds whose named input is read from its text, never from the parsed object (P3R12-ATT-03, P3F12F-4): a
#: ``zap_receipt`` case's ``receipt`` goes through the strict SNP-01 reader (go-sharenote ``snp01.ReadEvent``).
TEXT_KINDS: dict[str, str] = {"zap_receipt": "receipt"}

_WS = re.compile(r"[ \t\n\r]*")
# Skips one JSON value without converting a number (never past CPython's int() limit).
_SKIP = json.JSONDecoder(parse_int=str, parse_float=str, parse_constant=str)


def _ws(text: str, i: int) -> int:
    m = _WS.match(text, i)
    assert m is not None
    return m.end()


def _expect(text: str, i: int, c: str) -> None:
    if text[i:i + 1] != c:
        raise ValueError(f"vector file: {c!r} expected at {i}")


def _members(text: str, i: int) -> tuple[dict[str, tuple[int, int]], int]:
    """The span of each member value of the object at ``text[i]`` (a repeated key: the last, as :func:`json.loads`)
    and the index past the object."""
    _expect(text, i, "{")
    spans: dict[str, tuple[int, int]] = {}
    i = _ws(text, i + 1)
    if text[i:i + 1] == "}":
        return spans, i + 1
    while True:
        _expect(text, i, '"')
        key, i = json.decoder.scanstring(text, i + 1)  # type: ignore[attr-defined]
        i = _ws(text, i)
        _expect(text, i, ":")
        i = _ws(text, i + 1)
        _, end = _SKIP.raw_decode(text, i)
        spans[key] = (i, end)
        i = _ws(text, end)
        if text[i:i + 1] == ",":
            i = _ws(text, i + 1)
            continue
        _expect(text, i, "}")
        return spans, i + 1


def _case_spans(text: str) -> list[dict[str, tuple[int, int]]]:
    top, _ = _members(text, _ws(text, 0))
    if "cases" not in top:
        return []
    i, end = top["cases"]
    _expect(text, i, "[")
    out: list[dict[str, tuple[int, int]]] = []
    i = _ws(text, i + 1)
    while i < end and text[i] != "]":
        spans, i = _members(text, i)
        out.append(spans)
        i = _ws(text, i)
        if text[i:i + 1] == ",":
            i = _ws(text, i + 1)
    return out


def _value(text: str, span: tuple[int, int]) -> Any:
    return json.loads(text[span[0]:span[1]], parse_int=harness_int)


def load(text: str) -> Any:
    """A vector file read for the CLI: its JSON (numbers by :func:`harness_int`), and in the P3 layout each
    :data:`TEXT_KINDS` case's input replaced by its :class:`RawJSON` text. That text is kept **before** any harness
    number is read (P3R13-PAR-L01): a receipt holding a number no harness reads (a 4400-digit ``created_at``) is that
    case's input, read by the SDK's strict reader, never a whole-file failure."""
    try:
        i = _ws(text, 0)
        top, _ = _members(text, i) if text[i:i + 1] == "{" else ({}, 0)
        spans = _case_spans(text) if "cases" in top and text[top["cases"][0]] == "[" else []
    except ValueError:
        spans = []
    kinds = [_value(text, sp["kind"]) if "kind" in sp else None for sp in spans]
    names = [TEXT_KINDS.get(k) if isinstance(k, str) else None for k in kinds]
    if not any(names):
        return json.loads(text, parse_int=harness_int)
    cases = []
    for sp, name in zip(spans, names):
        c = {k: RawJSON(text[a:b]) if k == name else _value(text, (a, b)) for k, (a, b) in sp.items()}
        if name is not None and name not in c:
            c[name] = RawJSON("")
        cases.append(c)
    return {k: cases if k == "cases" else _value(text, sp) for k, sp in top.items()}
