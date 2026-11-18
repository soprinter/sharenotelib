"""The parts of sharenote.types.v1 SNP-08 reads (chain ids, amount units, the chain registry's found-block fields).

MERGE NOTE (p3/py-snp08): a minimal internal copy of ``sharenotelib.types`` (branch p3/py-types-snp03-06), so this
branch stands alone. Once that branch is merged, ``snp08`` imports these names from ``sharenotelib.types`` and this
module is deleted: ``valid_chain_id``, ``Unit``, ``MergeScheme``, ``Role``, ``BlockHashFunc``, ``HeaderSizeError``,
``BlockHashFuncError``, ``default`` (the built-in registry; its ``Chain`` records carry every field used here).
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Optional

from . import snp02
from .errors import SharenoteError
from .snp01 import SCRYPT, sha256d

__all__ = ["valid_chain_id", "Unit", "MergeScheme", "Role", "BlockHashFunc", "HeaderSizeError", "BlockHashFuncError",
           "Chain", "Registry", "default"]

_LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")
_ALNUM = _LOWER | frozenset("0123456789")
MAX_CHAIN_ID_LEN = 32


def valid_chain_id(c: object) -> bool:
    """A ``str`` in the ChainID grammar: a lowercase letter, then lowercase letters and digits in segments joined by
    single hyphens, at most 32 bytes."""
    if not isinstance(c, str) or not c or len(c) > MAX_CHAIN_ID_LEN or c[0] not in _LOWER or c[-1] == "-":
        return False
    prev = ""
    for ch in c:
        if ch not in _ALNUM and not (ch == "-" and prev != "-"):
            return False
        prev = ch
    return True


class Unit(IntEnum):
    UNSPECIFIED = 0
    CHAIN_SAT = 1
    CHAIN_MSAT = 2
    LIGHTNING_MSAT = 3


class MergeScheme(IntEnum):
    UNSPECIFIED = 0
    AUXPOW = 1


class BlockHashFunc(IntEnum):
    UNSPECIFIED = 0
    SHA256D = 1


class Role(IntEnum):
    UNSPECIFIED = 0
    PARENT = 1
    AUX = 2


class HeaderSizeError(SharenoteError):
    pass


class BlockHashFuncError(SharenoteError):
    pass


def _tz(x: int) -> int:
    return (x & -x).bit_length() - 1 if x else 0


@dataclass(frozen=True)
class Chain:
    id: str
    algorithm: str = ""
    roles: tuple[int, ...] = ()
    aux_chain_id: int = 0
    has_aux_chain_id: bool = False
    chain_id_mask: int = 0
    auxpow_flag: int = 0
    merge_scheme: int = MergeScheme.UNSPECIFIED
    block_hash_func: int = BlockHashFunc.UNSPECIFIED

    def has_role(self, r: int) -> bool:
        return r in self.roles

    def read_chain_id(self, version: int) -> int:
        if self.chain_id_mask == 0:
            return 0
        return (version & self.chain_id_mask) >> _tz(self.chain_id_mask)

    def block_hash(self, header: bytes) -> bytes:
        """The id of the block with ``header``, raw byte order."""
        if self.block_hash_func == BlockHashFunc.SHA256D:
            if len(header) != 80:
                raise HeaderSizeError("types: a header is 80 bytes")
            return sha256d(bytes(header))
        raise BlockHashFuncError("types: unknown block-hash function")


class Registry:
    def __init__(self, *chains: Chain) -> None:
        self._chains = {c.id: c for c in chains}

    def lookup(self, id: object) -> Optional[Chain]:
        return self._chains.get(id) if isinstance(id, str) else None


DOGE_FAMILY_MASK, BELLS_MASK, FLOKI_MASK, AUXPOW_FLAG = 0xFFFF0000, 0x001F0000, 0x003F0000, 1 << 8


def _builtin() -> list[Chain]:
    aux, pa = (Role.AUX,), (Role.PARENT, Role.AUX)

    def merged(id: str, roles: tuple, aux_id: int, mask: int) -> Chain:
        return Chain(id, SCRYPT.id, roles, aux_id, True, mask, AUXPOW_FLAG, MergeScheme.AUXPOW, BlockHashFunc.SHA256D)

    out = [Chain("zchain", "", aux, snp02.CHAIN_ID, True, 0, 0, MergeScheme.AUXPOW, BlockHashFunc.SHA256D)]
    for suffix in ("", "-regtest"):
        out += [
            merged("flokicoin" + suffix, pa, 0x21, FLOKI_MASK),
            merged("dogecoin" + suffix, aux, 0x62, DOGE_FAMILY_MASK),
            merged("pepecoin" + suffix, aux, 0x3F, DOGE_FAMILY_MASK),
            merged("trumpow" + suffix, aux, 0xA8, DOGE_FAMILY_MASK),
            merged("bellscoin" + suffix, aux, 0x10, BELLS_MASK),
            Chain("litecoin" + suffix, SCRYPT.id, (Role.PARENT,), block_hash_func=BlockHashFunc.SHA256D),
        ]
    return out


_DEFAULT: Optional[Registry] = None


def default() -> Registry:
    """The built-in registry: the z-chain and the six chains on main net and regtest."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = Registry(*_builtin())
    return _DEFAULT
