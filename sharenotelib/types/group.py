"""Groups of merged chains, validated at configuration time (N-6, N-14, M-11, B-4, B-7)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterable, Sequence

from .. import snp02
from .chain import Chain, Role
from .chainid import ZCHAIN, ChainID
from .errors import (AuxSeparationError, ChainIDAliasError, GroupAlgorithmError, GroupDuplicateError,
                     GroupNetworkError, GroupRoleError, ParentGateError, SlotsCollideError, TypesError,
                     UnknownChainError)

if TYPE_CHECKING:
    from .registry import Registry

__all__ = ["Group", "check_group", "aliases", "height_for", "MAX_AUX_HEIGHT", "MAX_BRANCH"]

MAX_AUX_HEIGHT = 8  # snp02.MaxAuxHeight: at most 256 leaves, an aux branch of at most 256 bytes
MAX_BRANCH = snp02.MAX_BRANCH


@dataclass(frozen=True)
class Group:
    """A validated group: one parent and the aux chains its coinbase commits (the z-chain always in the aux tree)."""

    parent: Chain
    aux: tuple[Chain, ...]  # in the order configured
    aux_height: int  # the aux tree holding the z-chain and the aux chains, at most MAX_AUX_HEIGHT
    version_mask: int  # the bits a miner may roll on the parent's headers (B-4)
    algorithm: str  # the parent's proof of work with "-aux"


def height_for(ids: Sequence[int], max_height: int) -> int:
    """The smallest aux tree height, at most ``max_height``, at which every id has its own slot (go-sharenote
    ``snp02.HeightFor``); :class:`SlotsCollideError` names the first colliding pair in sorted order."""
    if not 0 <= max_height <= MAX_BRANCH:
        raise TypesError(f"snp02: maximum aux tree height {max_height} is outside 0 to {MAX_BRANCH}")
    if len(ids) == 0:
        raise TypesError("snp02: an aux tree needs at least one chain")
    s = sorted(ids)
    for i in range(1, len(s)):
        if s[i] == s[i - 1]:
            raise SlotsCollideError(s[i], s[i], max_height)
    for h in range(max_height + 1):
        mask = (1 << h) - 1
        if len({x & mask for x in s}) == len(s):
            return h
    mask = (1 << max_height) - 1
    seen: dict[int, int] = {}
    for x in s:
        if x & mask in seen:
            raise SlotsCollideError(seen[x & mask], x, max_height)
        seen[x & mask] = x
    raise AssertionError("height_for found no colliding pair")


def aliases(reader: Chain, other: Chain) -> bool:
    """Whether ``reader``'s node would take ``other``'s chain id for its own (M-11)."""
    if not reader.has_aux_chain_id or not other.has_aux_chain_id or reader.chain_id_mask == 0 \
            or other.chain_id_mask == 0:
        return False
    return reader.read_chain_id(other.version_field()) == reader.aux_chain_id


def check_group(reg: "Registry", parent: ChainID, aux: Iterable[ChainID], *gates: str) -> Group:
    """Validate a group of merged chains (go-sharenote ``Registry.CheckGroup``): every chain known; the parent can
    be a parent and its gate, if any, is among ``gates``; every aux chain can be one (the z-chain never listed); no
    chain twice; one network and one proof of work; no chain id aliasing under a node's mask; the aux ids with the
    z-chain's separate within :data:`MAX_AUX_HEIGHT`."""
    p = reg.lookup(parent)
    if p is None:
        raise UnknownChainError(f"types: chain not in the registry: {parent!r}")
    if not p.has_role(Role.PARENT):
        raise GroupRoleError(f"types: chain cannot take that role in a group: {p.name} cannot be a parent")
    if p.parent_gate != "" and p.parent_gate not in [g for g in gates if isinstance(g, str)]:
        raise ParentGateError(f"types: parent gated off in this build: {p.name} as a parent needs "
                              f"{p.parent_gate!r}, not enabled in this build")
    algorithm = p.algorithm + "-aux"
    if algorithm not in snp02.AUX_ALGORITHMS:
        raise GroupAlgorithmError(f"types: no merged algorithm for {p.name}'s {p.algorithm!r}")
    listed = {p.id}
    members: list[Chain] = []
    for id in aux:
        c = reg.lookup(id)
        if c is None:
            raise UnknownChainError(f"types: chain not in the registry: {id!r}")
        if c.id == ZCHAIN:
            raise GroupRoleError("types: chain cannot take that role in a group: the z-chain is always in the aux "
                                 "tree and is never listed")
        if c.id in listed:
            raise GroupDuplicateError(f"types: chain listed twice in a group: {c.name}")
        if not c.has_role(Role.AUX):
            raise GroupRoleError(f"types: chain cannot take that role in a group: {c.name} cannot be an aux chain")
        if c.network != p.network:
            raise GroupNetworkError(f"types: chains of different networks in a group: {c.name} with {p.name}")
        if c.algorithm != p.algorithm:
            raise GroupAlgorithmError(f"types: chains of different proofs of work in a group: {c.name} "
                                      f"({c.algorithm}) with {p.name} ({p.algorithm})")
        listed.add(c.id)
        members.append(c)
    everyone = [p] + members
    for reader in everyone:
        for other in everyone:
            if reader.id != other.id and aliases(reader, other):
                raise ChainIDAliasError(
                    f"types: a chain id reads as another chain's under a node's mask: {other.name}'s id "
                    f"0x{other.aux_chain_id:X} reads as {reader.name}'s (0x{reader.aux_chain_id:X}) under "
                    f"{reader.name}'s {bin(reader.chain_id_mask).count('1')}-bit mask")
    zchain = reg.lookup(ZCHAIN)
    if zchain is None:
        raise UnknownChainError("types: chain not in the registry: the z-chain")
    tree = [zchain] + members
    try:
        h = height_for([c.aux_chain_id for c in tree], MAX_AUX_HEIGHT)
    except SlotsCollideError as ce:
        idx = [next(i for i, c in enumerate(tree) if c.aux_chain_id == x) for x in (ce.a, ce.b)]
        first, later = min(idx), max(idx)
        raise AuxSeparationError(f"types: aux chain ids cannot be separated within the aux tree height cap: "
                                 f"{tree[later].name} collides with {tree[first].name} within height {ce.max} "
                                 f"(the cap): {ce}") from ce
    mask = p.safe_version_mask()
    for c in members:
        mask &= ~(c.chain_id_mask | c.auxpow_flag) & 0xFFFFFFFF
    return Group(parent=p, aux=tuple(members), aux_height=h, version_mask=mask, algorithm=algorithm)
