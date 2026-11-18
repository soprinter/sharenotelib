"""SNP-01 §Decimals: the one bounded-decimal reader of sharenotelib (P3F11-1).

Every decimal integer an SNP reads from untrusted text — a tag, a content field, an event literal, a bolt11 amount —
goes through :func:`dec` (or :func:`is_dec`), which decides by the text's **length** before anything converts it.
``int()`` is never called on unbounded text: CPython refuses a decimal of more than 4300 digits with a bare
``ValueError`` (``sys.get_int_max_str_digits``), which would escape every reader's own refusal. A value past its bound
gets its field's existing refusal; there is no error code of its own (P3F11D-3).

The bounds (go-sharenote ``evt.MaxDigits``, ``evt.MaxWeightDigits``, ``types.MaxAmountDigits``,
``snp05.MaxBolt11Digits``): 20 digits by default; an ``Amount`` and an SNP-08 ``balance`` amount 40; an SNP-05
``<weight>`` and ``cap_applied`` 160; a bolt11 amount 19 (P3F11D-1). A field held in 64 bits is also at most
2^64 − 1 (:func:`u64`, P3F11D-4), a number at most 2^53 − 1 (:func:`number`).
"""

from __future__ import annotations

import re
from typing import Optional

__all__ = [
    "MAX_DIGITS",
    "MAX_AMOUNT_DIGITS",
    "MAX_WEIGHT_DIGITS",
    "MAX_NUMBER",
    "U64_MAX",
    "is_dec",
    "dec",
    "pos",
    "number",
    "u64",
    "json_int",
]

MAX_DIGITS = 20
"""SNP-01 §Decimals: a decimal in any SNP tag, content or field is at most 20 digits unless its SNP names another
bound."""
MAX_AMOUNT_DIGITS = 40
"""The digits of a ``sharenote.types.v1`` Amount and of an SNP-08 ``balance`` amount."""
MAX_WEIGHT_DIGITS = 160
"""The digits of an SNP-05 ``pay`` ``<weight>`` and a part's ``cap_applied`` (a weight sum is below 2^401, a
cap_applied below 2^448: 136 digits)."""
MAX_NUMBER = 2**53 - 1
"""A number (seconds, counts, indexes): exact in every common integer type; 16 digits."""
U64_MAX = 2**64 - 1

_DEC = re.compile(r"0|[1-9][0-9]*")


def is_dec(v: object, n: int = MAX_DIGITS) -> bool:
    """``v`` is a canonical decimal — ASCII digits, no sign, no leading zero (``0`` itself is one) — of at most ``n``
    digits, decided by its length first."""
    return isinstance(v, str) and 0 < len(v) <= n and _DEC.fullmatch(v) is not None


def dec(v: object, n: int = MAX_DIGITS) -> Optional[int]:
    """:func:`is_dec` ``(v, n)`` as an int, else None. The only place sharenotelib converts decimal text."""
    return int(v) if isinstance(v, str) and is_dec(v, n) else None


def pos(v: object, n: int = MAX_DIGITS) -> Optional[int]:
    """:func:`dec` for a value above 0, else None."""
    x = dec(v, n)
    return x if x else None


def number(v: object) -> Optional[int]:
    """A number: :func:`dec` of at most 16 digits and at most 2^53 − 1, else None."""
    x = dec(v, 16)
    return x if x is not None and x <= MAX_NUMBER else None


def u64(v: object) -> Optional[int]:
    """A field held in 64 bits: :func:`dec` of at most 20 digits and at most 2^64 − 1, else None (P3F11D-4)."""
    x = dec(v)
    return x if x is not None and x <= U64_MAX else None


def json_int(lit: str) -> int:
    """A JSON integer literal for ``json.loads(parse_int=json_int)``: one past 20 digits is never converted — it is read
    as ±2^64, past every SNP bound, so its field refuses it as it refuses any value past its bound (SNP-01 §Decimals;
    snps ``ref/snkit.json_int``)."""
    neg = lit.startswith("-")
    if len(lit) - neg > MAX_DIGITS:
        return -(2**64) if neg else 2**64
    return int(lit)
