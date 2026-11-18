"""ChainID: a registry-assigned stable string, ``flokicoin`` or ``dogecoin-regtest``.

Grammar: a lowercase ASCII letter, then lowercase letters and digits, in segments joined by single hyphens; at most
:data:`MAX_CHAIN_ID_LEN` bytes. A chain id is a plain :class:`str`; anything else (bytes included) is not one.
"""
from __future__ import annotations

from .errors import ChainIDError

__all__ = [
    "ChainID",
    "MAX_CHAIN_ID_LEN",
    "valid_chain_id",
    "parse_chain_id",
    "ZCHAIN",
    "FLOKICOIN",
    "DOGECOIN",
    "LITECOIN",
    "PEPECOIN",
    "BELLSCOIN",
    "TRUMPOW",
    "FLOKICOIN_REGTEST",
    "DOGECOIN_REGTEST",
    "LITECOIN_REGTEST",
    "PEPECOIN_REGTEST",
    "BELLSCOIN_REGTEST",
    "TRUMPOW_REGTEST",
]

ChainID = str

MAX_CHAIN_ID_LEN = 32

ZCHAIN = "zchain"
FLOKICOIN = "flokicoin"
DOGECOIN = "dogecoin"
LITECOIN = "litecoin"
PEPECOIN = "pepecoin"
BELLSCOIN = "bellscoin"
TRUMPOW = "trumpow"
FLOKICOIN_REGTEST = "flokicoin-regtest"
DOGECOIN_REGTEST = "dogecoin-regtest"
LITECOIN_REGTEST = "litecoin-regtest"
PEPECOIN_REGTEST = "pepecoin-regtest"
BELLSCOIN_REGTEST = "bellscoin-regtest"
TRUMPOW_REGTEST = "trumpow-regtest"

_LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")
_ALNUM = _LOWER | frozenset("0123456789")


def valid_chain_id(c: object) -> bool:
    """Whether ``c`` is a ``str`` following the ChainID grammar (bytes, not characters, are counted: a non-ASCII
    character is never part of a chain id)."""
    if not isinstance(c, str) or not c or len(c) > MAX_CHAIN_ID_LEN or c[0] not in _LOWER or c[-1] == "-":
        return False
    prev = ""
    for ch in c:
        if ch in _ALNUM:
            pass
        elif ch == "-" and prev != "-":
            pass
        else:
            return False
        prev = ch
    return True


def parse_chain_id(s: object) -> ChainID:
    """``s`` checked against the ChainID grammar (:class:`ChainIDError` otherwise); says nothing of whether a
    registry knows it."""
    if not valid_chain_id(s):
        raise ChainIDError(f"types: not a chain id (lowercase letters and digits in hyphen-joined segments, at most 32 "
                           f"bytes, starting with a letter): {s!r}")
    assert isinstance(s, str)
    return str(s)
