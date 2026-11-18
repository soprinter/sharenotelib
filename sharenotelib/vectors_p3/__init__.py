"""The P3 vector files (go-sharenote ``testdata/vectors-p3``: snp01-events, snp03-nsp, snp04-pricing, snp05-zaps, snp06-zap,
snp08-reports, snp08-asks).

Each file is ``{"snp", "about", "cases": [{"case", "kind", …inputs, "expect": {…}}]}``; the outcome is
``{"cases": [{"case", "kind", …outcome}]}`` in input order, each outcome holding exactly the keys of its ``expect``
(go-sharenote ``scripts/parity/README.md``, *The P3 files*). Every outcome is computed by the SDK from the inputs.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from ..errors import SharenoteError

__all__ = ["KINDS", "run_case", "p3_file"]

Obj = dict[str, Any]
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
