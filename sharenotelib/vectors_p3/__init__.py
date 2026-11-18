"""The P3 vector files (go-sharenote ``testdata/vectors-p3``: snp01-events, snp03-nsp, snp04-pricing, snp05-zaps, snp06-zap,
snp08-reports, snp08-asks).

Each file is ``{"snp", "about", "cases": [{"case", "kind", …inputs, "expect": {…}}]}``; the outcome is
``{"cases": [{"case", "kind", …outcome}]}`` in input order, each outcome holding exactly the keys of its ``expect``
(go-sharenote ``scripts/parity/README.md``, *The P3 files*). Every outcome is computed by the SDK from the inputs.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping

from ..errors import SharenoteError

__all__ = ["KINDS", "run_case", "p3_file", "harness_int"]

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
