"""The chain registry subset SNP-07 reads (internal): ChainIds, the built-in chain records of go-sharenote's ``types``
package (aux chain ids, chain-id masks, AuxPoW flags, block-hash functions, roles) and the group check that gives a
group's version mask. A port of go-sharenote ``types`` (chainid.go, chain.go, group.go, registry.go) limited to what
SNP-07 needs; the public ``types`` port supersedes it (merge note: SNP-07 then reads that registry).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Optional, Sequence

from .errors import SharenoteError
from .snp01 import sha256d
from .snp02 import CHAIN_ID as ZCHAIN_AUX_ID
from .snp02 import MAX_BRANCH

__all__ = [
    "MAX_CHAIN_ID_LEN",
    "MAX_AUX_HEIGHT",
    "BIP320_VERSION_MASK",
    "HEADER_SIZE",
    "valid_chain_id",
    "Chain",
    "Group",
    "Registry",
    "default_registry",
    "GroupError",
    "CollisionError",
    "height_for",
    "slot_of",
]

MAX_CHAIN_ID_LEN = 32
MAX_AUX_HEIGHT = 8
"""The highest aux tree a group of merged chains may need (SNP-02, N-14): at most 256 leaves."""
BIP320_VERSION_MASK = 0x1FFFE000
HEADER_SIZE = 80
_M32 = 0xFFFFFFFF

# sharenote.types.v1 enum values (types.proto).
NETWORK_UNSPECIFIED, NETWORK_MAIN, NETWORK_TEST, NETWORK_REGTEST = 0, 1, 2, 3
ROLE_PARENT, ROLE_AUX = 1, 2
MERGE_SCHEME_AUXPOW = 1
BLOCK_HASH_SHA256D = 1

_CHAIN_ID_RE = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")


def valid_chain_id(s: object) -> bool:
    """Whether ``s`` follows the ChainId grammar: a lowercase letter, then lowercase letters and digits in segments
    joined by single hyphens, at most 32 bytes. It says nothing of whether a registry knows it."""
    return isinstance(s, str) and 0 < len(s) <= MAX_CHAIN_ID_LEN and s.isascii() and _CHAIN_ID_RE.fullmatch(s) is not None


@dataclass(frozen=True)
class Chain:
    """A registry record: the verifiable attributes of one chain on one network SNP-07 reads."""

    id: str
    name: str
    network: int
    algorithm: str  # its headers' proof of work in the SNP-01 registry ("scrypt"); "" for the z-chain
    roles: tuple[int, ...]
    aux_chain_id: Optional[int]  # the AuxPoW chain id (None: none)
    chain_id_mask: int = 0  # version bits its node reads a chain id from
    auxpow_flag: int = 0  # version bit marking an AuxPoW block
    merge_scheme: int = MERGE_SCHEME_AUXPOW
    parent_gate: str = ""
    block_hash_func: int = BLOCK_HASH_SHA256D

    def has_role(self, r: int) -> bool:
        return r in self.roles

    def read_chain_id(self, version: int) -> int:
        """The chain id this chain's node reads from a block version (0 when it reads none)."""
        if self.chain_id_mask == 0:
            return 0
        m = self.chain_id_mask
        return (version & m) >> ((m & -m).bit_length() - 1)

    def version_field(self) -> int:
        """The version bits carrying this chain's id in its own chain-id field (0 when it has none)."""
        if self.aux_chain_id is None or self.chain_id_mask == 0:
            return 0
        m = self.chain_id_mask
        return (self.aux_chain_id << ((m & -m).bit_length() - 1)) & m & _M32

    def safe_version_mask(self) -> int:
        """BIP320's bits without the chain-id field and the AuxPoW flag."""
        return BIP320_VERSION_MASK & ~self.chain_id_mask & ~self.auxpow_flag & _M32

    def block_hash(self, header: bytes) -> bytes:
        """The id of the block with ``header``, raw byte order. Raises :class:`GroupError` for a header of the wrong
        size or an unknown block-hash function."""
        if self.block_hash_func != BLOCK_HASH_SHA256D:
            raise GroupError("unknown block-hash function")
        if len(header) != HEADER_SIZE:
            raise GroupError("a header is 80 bytes")
        return sha256d(bytes(header))


class GroupError(SharenoteError):
    """A group (or a header) the registry refuses. ``reason`` is one of: unknown-chain, role, parent-gate, duplicate,
    network, algorithm, alias, separation, header."""

    def __init__(self, message: str, reason: str = "header") -> None:
        super().__init__(message)
        self.reason = reason


class CollisionError(GroupError):
    """Two chain ids no aux tree up to ``max_height`` separates (or one id listed twice)."""

    def __init__(self, a: int, b: int, max_height: int) -> None:
        msg = (f"chain id 0x{a:X} is listed twice" if a == b else
               f"chain ids 0x{a:X} and 0x{b:X} share their lowest {max_height} bits")
        super().__init__(msg, "separation")
        self.a, self.b, self.max_height = a, b, max_height


def slot_of(chain_id: int, merkle_nonce: int, height: int) -> int:
    """The slot of ``chain_id`` in an aux tree of ``height`` for ``merkle_nonce`` (SNP-02 §Commitment)."""
    r = merkle_nonce & _M32
    r = (r * 1103515245 + 12345) & _M32
    r = (r + chain_id) & _M32
    r = (r * 1103515245 + 12345) & _M32
    return r % (1 << height)


def height_for(ids: Sequence[int], max_height: int) -> int:
    """The smallest aux tree height, at most ``max_height``, at which every id has its own slot: the ids differ in their
    lowest h bits (for every merkle nonce). Raises :class:`CollisionError` naming the first colliding pair."""
    if not 0 <= max_height <= MAX_BRANCH:
        raise ValueError(f"maximum aux tree height {max_height} is outside 0 to {MAX_BRANCH}")
    if not ids:
        raise ValueError("an aux tree needs at least one chain")
    s = sorted(ids)
    for a, b in zip(s, s[1:]):
        if a == b:
            raise CollisionError(a, b, max_height)
    for h in range(max_height + 1):
        mask = (1 << h) - 1
        if len({i & mask for i in s}) == len(s):
            return h
    mask = (1 << max_height) - 1
    seen: dict[int, int] = {}
    for i in s:
        if i & mask in seen:
            raise CollisionError(seen[i & mask], i, max_height)
        seen[i & mask] = i
    raise AssertionError("unreachable")


@dataclass(frozen=True)
class Group:
    """A validated group: the parent, its aux chains, the aux tree height, the version bits a miner may roll and the
    group's SNP-02 algorithm."""

    parent: Chain
    aux: tuple[Chain, ...]
    aux_height: int
    version_mask: int
    algorithm: str


def _aliases(reader: Chain, other: Chain) -> bool:
    if reader.aux_chain_id is None or other.aux_chain_id is None or reader.chain_id_mask == 0 or other.chain_id_mask == 0:
        return False
    return reader.read_chain_id(other.version_field()) == reader.aux_chain_id


@dataclass(frozen=True)
class Registry:
    """Chains by ChainId."""

    chains: Mapping[str, Chain] = field(default_factory=dict)

    def lookup(self, chain_id: str) -> Optional[Chain]:
        return self.chains.get(chain_id)

    def check_group(self, parent: str, aux: Iterable[str], gates: Iterable[str] = ()) -> Group:
        """Validate a group of merged chains (go-sharenote ``Registry.CheckGroup``). Raises :class:`GroupError`."""
        from .snp02 import AUX_ALGORITHMS

        p = self.lookup(parent)
        if p is None:
            raise GroupError(f"chain not in the registry: {parent!r}", "unknown-chain")
        if not p.has_role(ROLE_PARENT):
            raise GroupError(f"{p.name} cannot be a parent", "role")
        if p.parent_gate and p.parent_gate not in set(gates):
            raise GroupError(f"{p.name} as a parent needs {p.parent_gate!r}", "parent-gate")
        alg = p.algorithm + "-aux"
        if alg not in AUX_ALGORITHMS:
            raise GroupError(f"no merged algorithm for {p.name}'s {p.algorithm!r}", "algorithm")
        listed = {parent}
        members: list[Chain] = []
        for cid in aux:
            c = self.lookup(cid)
            if c is None:
                raise GroupError(f"chain not in the registry: {cid!r}", "unknown-chain")
            if cid == "zchain":
                raise GroupError("the z-chain is always in the aux tree and is never listed", "role")
            if cid in listed:
                raise GroupError(f"chain listed twice in a group: {c.name}", "duplicate")
            if not c.has_role(ROLE_AUX):
                raise GroupError(f"{c.name} cannot be an aux chain", "role")
            if c.network != p.network:
                raise GroupError(f"chains of different networks in a group: {c.name} with {p.name}", "network")
            if c.algorithm != p.algorithm:
                raise GroupError(f"chains of different proofs of work in a group: {c.name} with {p.name}", "algorithm")
            listed.add(cid)
            members.append(c)
        everyone = [p, *members]
        for reader in everyone:
            for other in everyone:
                if reader.id != other.id and _aliases(reader, other):
                    raise GroupError(f"{other.name}'s id reads as {reader.name}'s under {reader.name}'s mask", "alias")
        ids = [ZCHAIN_AUX_ID] + [c.aux_chain_id for c in members if c.aux_chain_id is not None]
        h = height_for(ids, MAX_AUX_HEIGHT)
        mask = p.safe_version_mask()
        for c in members:
            mask &= ~(c.chain_id_mask | c.auxpow_flag) & _M32
        return Group(p, tuple(members), h, mask, alg)


_DOGE, _BELLS, _FLOKI, _AUXPOW = 0xFFFF0000, 0x001F0000, 0x003F0000, 1 << 8
_A, _PA = (ROLE_AUX,), (ROLE_PARENT, ROLE_AUX)


def _builtin() -> dict[str, Chain]:
    def c(id: str, name: str, net: int, roles: tuple[int, ...], aux: Optional[int], mask: int, gate: str = "") -> Chain:
        return Chain(id, name, net, "scrypt", roles, aux, mask, _AUXPOW if mask else 0,
                     MERGE_SCHEME_AUXPOW if aux is not None else 0, gate)

    chains = [
        Chain("zchain", "z-chain", NETWORK_UNSPECIFIED, "", _A, ZCHAIN_AUX_ID),
        c("flokicoin", "Flokicoin", NETWORK_MAIN, _PA, 0x21, _FLOKI),
        c("flokicoin-regtest", "Flokicoin regtest", NETWORK_REGTEST, _PA, 0x21, _FLOKI),
        c("dogecoin", "Dogecoin", NETWORK_MAIN, _A, 0x62, _DOGE),
        c("dogecoin-regtest", "Dogecoin regtest", NETWORK_REGTEST, _A, 0x62, _DOGE),
        c("pepecoin", "Pepecoin", NETWORK_MAIN, _A, 0x3F, _DOGE),
        c("pepecoin-regtest", "Pepecoin regtest", NETWORK_REGTEST, _A, 0x3F, _DOGE),
        c("trumpow", "Trumpow", NETWORK_MAIN, _A, 0xA8, _DOGE),
        c("trumpow-regtest", "Trumpow regtest", NETWORK_REGTEST, _A, 0xA8, _DOGE),
        c("bellscoin", "Bellscoin", NETWORK_MAIN, _A, 0x10, _BELLS),
        c("bellscoin-regtest", "Bellscoin regtest", NETWORK_REGTEST, _A, 0x10, _BELLS),
        c("litecoin", "Litecoin", NETWORK_MAIN, (ROLE_PARENT,), None, 0, "mweb-parent"),
        c("litecoin-regtest", "Litecoin regtest", NETWORK_REGTEST, (ROLE_PARENT,), None, 0, "mweb-parent"),
    ]
    return {ch.id: ch for ch in chains}


_DEFAULT = Registry(_builtin())


def default_registry() -> Registry:
    """The built-in registry."""
    return _DEFAULT
