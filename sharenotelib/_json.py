"""JSON read as sent: strict RFC 8259 (``NaN`` and ``Infinity`` are not JSON), and, when asked, each number kept as
the token it was written as, so a rule can tell ``503`` from ``503.0``, ``5.03e2`` or ``-0`` (SNP-09 §MCP)."""

from __future__ import annotations

import json
from typing import Any, Union

from ._dec import json_int


class JsonNumber:
    """A JSON number as written: its token, e.g. ``503``, ``503.0``, ``-0`` or ``5.03e2``."""

    __slots__ = ("source",)

    def __init__(self, source: str) -> None:
        self.source = source

    def __eq__(self, other: object) -> bool:
        return isinstance(other, JsonNumber) and other.source == self.source

    def __hash__(self) -> int:
        return hash(self.source)

    def __repr__(self) -> str:
        return f"JsonNumber({self.source!r})"


def _not_json(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def loads(text: Union[str, bytes], tokens: bool = False) -> Any:
    """Parse JSON text. Numbers are ``int`` (written without fraction or exponent; one past 20 digits is read as ±2^64,
    never converted: :func:`sharenotelib._dec.json_int`) or ``float``, as :func:`json.loads`;
    with ``tokens``, every number is a :class:`JsonNumber`. Raises ``ValueError`` on text that is not JSON, nested too
    deeply included."""
    try:
        if tokens:
            return json.loads(text, parse_int=JsonNumber, parse_float=JsonNumber, parse_constant=_not_json)
        return json.loads(text, parse_int=json_int, parse_constant=_not_json)  # SNP-01 §Decimals: never past 20 digits
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None
