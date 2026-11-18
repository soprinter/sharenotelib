"""Chain-tagged amounts (B-12, B-12+): a non-negative integer of one unit of one chain, at most 40 decimal digits.
Amounts of different (unit, chain) are never added or compared."""
from __future__ import annotations

from typing import Any, NamedTuple

from .chain import Unit
from .chainid import ChainID, valid_chain_id
from .errors import AmountError, AmountMixedError, AmountRangeError

__all__ = ["Amount", "AmountTag", "parse_amount", "sat", "chain_msat", "lightning_msat", "MAX_AMOUNT_DIGITS",
           "MAX_AMOUNT", "MSAT_PER_SAT"]

MAX_AMOUNT_DIGITS = 40
MAX_AMOUNT = 10**MAX_AMOUNT_DIGITS - 1
MSAT_PER_SAT = 1000

_DIGITS = frozenset("0123456789")


class AmountTag(NamedTuple):
    unit: int
    chain: ChainID  # "" for Unit.LIGHTNING_MSAT


def _is_int(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _tag_string(t: AmountTag) -> str:
    if t.unit == Unit.CHAIN_SAT:
        return "sat of " + t.chain
    if t.unit == Unit.CHAIN_MSAT:
        return "msat of " + t.chain
    if t.unit == Unit.LIGHTNING_MSAT:
        return "Lightning msat"
    return "an invalid amount"


class Amount:
    """An immutable amount: :attr:`unit`, :attr:`chain` (``""`` for Lightning) and :attr:`value` (an ``int``).
    Build one with :meth:`new`, :func:`parse_amount`, :func:`sat`, :func:`chain_msat` or :func:`lightning_msat`."""

    __slots__ = ("_tag", "_value")
    _tag: AmountTag
    _value: int

    def __init__(self, unit: Any, chain: Any, value: Any) -> None:
        if not _is_int(unit):
            raise AmountError(f"types: invalid amount: unit {unit!r} is not an integer")
        if unit in (Unit.CHAIN_SAT, Unit.CHAIN_MSAT):
            if not valid_chain_id(chain):
                raise AmountError(f"types: invalid amount: {Unit(unit).name} needs a chain id, got {chain!r}")
        elif unit == Unit.LIGHTNING_MSAT:
            if chain != "" or not isinstance(chain, str):
                raise AmountError(f"types: invalid amount: a Lightning amount names no chain, got {chain!r}")
        else:
            raise AmountError(f"types: invalid amount: unit {unit} not supported")
        if not _is_int(value):
            raise AmountError(f"types: invalid amount: value {value!r} is not an integer")
        if value < 0 or value > MAX_AMOUNT:
            raise AmountRangeError("types: amount out of range (negative, or more than 40 digits)")
        object.__setattr__(self, "_tag", AmountTag(Unit(unit), str(chain)))
        object.__setattr__(self, "_value", int(value))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("Amount is immutable")

    @classmethod
    def new(cls, unit: Any, chain: Any, value: Any) -> "Amount":
        return cls(unit, chain, value)

    @property
    def tag(self) -> AmountTag:
        return self._tag

    @property
    def unit(self) -> Unit:
        return Unit(self._tag.unit)

    @property
    def chain(self) -> ChainID:
        return self._tag.chain

    @property
    def value(self) -> int:
        return self._value

    def is_zero(self) -> bool:
        return self._value == 0

    def _same(self, b: object) -> "Amount":
        if not isinstance(b, Amount):
            raise AmountError(f"types: invalid amount: {type(b).__name__}, not an Amount")
        if self._tag != b._tag:
            raise AmountMixedError(f"types: amounts of different (unit, chain) are never added or compared: "
                                   f"{_tag_string(self._tag)} and {_tag_string(b._tag)}")
        return b

    def _with(self, v: int, tag: AmountTag | None = None) -> "Amount":
        t = tag or self._tag
        return Amount(t.unit, t.chain, v)

    def add(self, b: "Amount") -> "Amount":
        return self._with(self._value + self._same(b)._value)

    def sub(self, b: "Amount") -> "Amount":
        """``self - b``; a result below zero is :class:`AmountRangeError`."""
        return self._with(self._value - self._same(b)._value)

    def cmp(self, b: "Amount") -> int:
        o = self._same(b)._value
        return (self._value > o) - (self._value < o)

    def to_chain_msat(self) -> "Amount":
        """A chain amount in chain msat (× 1000 from sat); a Lightning amount is refused (X-13)."""
        if self._tag.unit == Unit.CHAIN_MSAT:
            return self
        if self._tag.unit == Unit.CHAIN_SAT:
            return self._with(self._value * MSAT_PER_SAT, AmountTag(Unit.CHAIN_MSAT, self._tag.chain))
        raise AmountMixedError(f"types: amounts of different (unit, chain) are never added or compared: "
                               f"{_tag_string(self._tag)} has no chain msat")

    def floor_sat(self) -> "tuple[Amount, Amount]":
        """A chain msat amount split into whole sat (rounded down) and the msat remainder (below 1000) (B-12)."""
        if self._tag.unit != Unit.CHAIN_MSAT:
            raise AmountMixedError(f"types: amounts of different (unit, chain) are never added or compared: "
                                   f"floor_sat takes chain msat, not {_tag_string(self._tag)}")
        q, m = divmod(self._value, MSAT_PER_SAT)
        return Amount(Unit.CHAIN_SAT, self._tag.chain, q), Amount(Unit.CHAIN_MSAT, self._tag.chain, m)

    def proto(self) -> dict[str, Any]:
        """The amount as ``{"unit": <number>, "chain", "value": <decimal string>}``."""
        return {"unit": int(self._tag.unit), "chain": self._tag.chain, "value": str(self._value)}

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Amount) and self._tag == other._tag and self._value == other._value

    def __hash__(self) -> int:
        return hash((self._tag, self._value))

    def __str__(self) -> str:
        return f"{self._value} {_tag_string(self._tag)}"

    def __repr__(self) -> str:
        return f"Amount({self._tag.unit.name if isinstance(self._tag.unit, Unit) else self._tag.unit}, " \
               f"{self._tag.chain!r}, {self._value})"


def parse_amount(unit: Any, chain: Any, value: Any) -> Amount:
    """Decode an amount strictly: a supported unit (UNSPECIFIED or unknown refused, never guessed — D-a), a chain id
    for chain units and none for Lightning, and ``value`` a ``str`` of decimal ASCII digits without sign or leading
    zero, at most 40 of them (an ``int``, a float or bytes is refused)."""
    if not isinstance(value, str) or not value or len(value) > MAX_AMOUNT_DIGITS \
            or (len(value) > 1 and value[0] == "0") or not all(ch in _DIGITS for ch in value):
        raise AmountError(f"types: invalid amount: value {value!r} is not canonical decimal digits")
    return Amount(unit, chain, int(value))


def sat(chain: ChainID, v: int) -> Amount:
    return Amount(Unit.CHAIN_SAT, chain, v)


def chain_msat(chain: ChainID, v: int) -> Amount:
    return Amount(Unit.CHAIN_MSAT, chain, v)


def lightning_msat(v: int) -> Amount:
    return Amount(Unit.LIGHTNING_MSAT, "", v)
