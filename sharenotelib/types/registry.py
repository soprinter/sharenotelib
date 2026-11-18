"""The chain registry: the z-chain and the six chains on main net and regtest, read from each coin's source
(chainparams.cpp, GetBlockSubsidy, primitives/pureheader.h; go-flokicoin chaincfg and wire) in soprinter/chains."""
from __future__ import annotations

import re
from typing import Iterable, Optional

from .. import snp01, snp02
from .chain import (DECIMALS, AddressFormats, BlockHashFunc, BlockRef, Chain, EraKind, MergeScheme, Network, Role,
                    SubsidyEra)
from .chainid import (BELLSCOIN, BELLSCOIN_REGTEST, DOGECOIN, DOGECOIN_REGTEST, FLOKICOIN, FLOKICOIN_REGTEST,
                      LITECOIN, LITECOIN_REGTEST, PEPECOIN, PEPECOIN_REGTEST, TRUMPOW, TRUMPOW_REGTEST, ZCHAIN,
                      ChainID, valid_chain_id)
from .errors import RegistryError

__all__ = ["Registry", "new_registry", "default", "builtin", "COIN", "DOGE_FAMILY_MASK", "BELLS_MASK", "FLOKI_MASK",
           "AUXPOW_FLAG"]

COIN = 100_000_000

DOGE_FAMILY_MASK = 0xFFFF0000  # dogecoin, pepecoin, trumpow: GetChainId() = nVersion >> 16
BELLS_MASK = 0x001F0000  # bellscoin: MASK_AUXPOW_CHAINID_SHIFTED
FLOKI_MASK = 0x003F0000  # flokicoin: wire.ChainIDMask, bits 16–21
AUXPOW_FLAG = 1 << 8  # VERSION_AUXPOW / wire.VersionAuxPow

_HEX64 = re.compile(r"[0-9a-f]{64}")


def _halving(frm: int, base: int, interval: int, floor: int) -> SubsidyEra:
    return SubsidyEra(frm, EraKind.HALVING, base=base, interval=interval, floor=floor)


def _fixed(frm: int, sat: int) -> SubsidyEra:
    return SubsidyEra(frm, EraKind.FIXED, sat=sat)


def _unmodelled(frm: int) -> SubsidyEra:
    return SubsidyEra(frm, EraKind.UNMODELLED)


def _doge_family(simplified_from: int, base: int, interval: int, phases: int) -> tuple[SubsidyEra, ...]:
    eras = [_unmodelled(0)] if simplified_from > 0 else []
    return tuple(eras + [_halving(simplified_from, base, interval, 0), _fixed(phases * interval, 10_000 * COIN)])


def _bells(aux_start: int, aux_window: int) -> tuple[SubsidyEra, ...]:
    if aux_start < 101:
        return (_fixed(0, 2 * COIN), _unmodelled(101), _fixed(518_400, 2 * COIN))
    return (_fixed(0, 2 * COIN), _unmodelled(101), _fixed(aux_start, 2 * COIN), _unmodelled(aux_start + aux_window),
            _fixed(518_400, 2 * COIN))


def builtin() -> list[Chain]:
    """The registry's built-in entries."""
    aux = (Role.AUX,)
    pa = (Role.PARENT, Role.AUX)
    common = dict(algorithm=snp01.SCRYPT.id, has_aux_chain_id=True, auxpow_flag=AUXPOW_FLAG,
                  merge_scheme=MergeScheme.AUXPOW, decimals=DECIMALS, block_hash_func=BlockHashFunc.SHA256D)

    def merged(id: str, name: str, net: int, genesis: str, roles: tuple, aux_id: int, mask: int,
               addrs: AddressFormats, interval: int, eras: tuple) -> Chain:
        return Chain(id=id, name=name, network=net, genesis=genesis, roles=roles, aux_chain_id=aux_id,
                     chain_id_mask=mask, addresses=addrs, target_interval=interval, subsidy_eras=eras,
                     **common)  # type: ignore[arg-type]

    M, R = Network.MAIN, Network.REGTEST
    return [
        Chain(id=ZCHAIN, name="z-chain", network=Network.UNSPECIFIED, roles=aux, aux_chain_id=snp02.CHAIN_ID,
              has_aux_chain_id=True, merge_scheme=MergeScheme.AUXPOW, block_hash_func=BlockHashFunc.SHA256D),
        merged(FLOKICOIN, "Flokicoin", M, "c3474fa0b6c00824b01ce630d03f4ba49e11ced6373164b38ed2741dcd90ba84", pa,
               0x21, FLOKI_MASK, AddressFormats(0x23, "fc", (0x05,)), 60,
               (_halving(0, 1000 * COIN, 210_000, 21 * COIN),)),
        merged(FLOKICOIN_REGTEST, "Flokicoin regtest", R,
               "fe35ecff929d98563ca9157264217f18d7f1662455d975ba661fe2ae25edec1c", pa, 0x21, FLOKI_MASK,
               AddressFormats(0x6F, "fcrt", (0xC4,)), 60, (_halving(0, 1000 * COIN, 150, 21 * COIN),)),
        merged(DOGECOIN, "Dogecoin", M, "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691", aux,
               0x62, DOGE_FAMILY_MASK, AddressFormats(30, "", (22,)), 60,
               _doge_family(145_000, 500_000 * COIN, 100_000, 6)),
        merged(DOGECOIN_REGTEST, "Dogecoin regtest", R,
               "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5", aux, 0x62, DOGE_FAMILY_MASK,
               AddressFormats(0x6F, "", (0xC4,)), 1, _doge_family(0, 500_000 * COIN, 150, 6)),
        merged(PEPECOIN, "Pepecoin", M, "37981c0c48b8d48965376c8a42ece9a0838daadb93ff975cb091f57f8c2a5faa", aux,
               0x3F, DOGE_FAMILY_MASK, AddressFormats(56, "", (22,)), 60,
               _doge_family(0, 500_000 * COIN, 100_000, 6)),
        merged(PEPECOIN_REGTEST, "Pepecoin regtest", R,
               "770975b0f98319520694563de107ff94fd501c0d1c16f3a405868faf36b51c28", aux, 0x3F, DOGE_FAMILY_MASK,
               AddressFormats(0x6F, "", (0xC4,)), 1, _doge_family(0, 500_000 * COIN, 150, 6)),
        merged(TRUMPOW, "Trumpow", M, "e81c430d51410470bcefcd8ecd4661bde27fb2ef14df54d48fb6c2cdaa0c1fde", aux, 0xA8,
               DOGE_FAMILY_MASK, AddressFormats(65, "", (28,)), 60, _doge_family(0, 1_000_000 * COIN, 100_000, 7)),
        merged(TRUMPOW_REGTEST, "Trumpow regtest", R,
               "0adc5031c521d2163977f517a611a6292cb87d74fbd544f8fe2684a6bb1c2d28", aux, 0xA8, DOGE_FAMILY_MASK,
               AddressFormats(0x6F, "", (0xC4,)), 1, _doge_family(0, 1_000_000 * COIN, 150, 7)),
        merged(BELLSCOIN, "Bellscoin", M, "e5be24df57c43a82d15c2f06bda961296948f8f8eb48501bed1efb929afe0698", aux,
               0x10, BELLS_MASK, AddressFormats(25, "bel", (30,)), 60, _bells(144_000, 1000)),
        merged(BELLSCOIN_REGTEST, "Bellscoin regtest", R,
               "f97be01b640a39ac10c75da8d749bed0b065f25d9b28f51fe8070a6cdf976e1a", aux, 0x10, BELLS_MASK,
               AddressFormats(0x6F, "bcrt", (0xC4,)), 60, _bells(0, 5)),
        Chain(id=LITECOIN, name="Litecoin", network=M,
              genesis="12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2", algorithm=snp01.SCRYPT.id,
              roles=(Role.PARENT,), parent_gate="mweb-parent", required_capabilities=("mweb",),
              addresses=AddressFormats(48, "ltc", (5, 50)), decimals=DECIMALS, target_interval=150,
              block_hash_func=BlockHashFunc.SHA256D, subsidy_eras=(_halving(0, 50 * COIN, 840_000, 0),)),
        Chain(id=LITECOIN_REGTEST, name="Litecoin regtest", network=R,
              genesis="530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9", algorithm=snp01.SCRYPT.id,
              roles=(Role.PARENT,), parent_gate="mweb-parent", required_capabilities=("mweb",),
              addresses=AddressFormats(0x6F, "rltc", (0xC4, 58)), decimals=DECIMALS, target_interval=150,
              block_hash_func=BlockHashFunc.SHA256D, subsidy_eras=(_halving(0, 50 * COIN, 150, 0),)),
    ]


def _is_int(x: object) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _validate(c: Chain) -> None:
    def bad(msg: str) -> RegistryError:
        return RegistryError(f"types: invalid registry entry: {c.id}: {msg}")

    if not valid_chain_id(c.id):
        raise RegistryError(f"types: invalid registry entry: not a chain id: {c.id!r}")
    if not isinstance(c.name, str) or c.name == "":
        raise bad("no name")
    if c.block_hash_func != BlockHashFunc.SHA256D:
        raise bad(f"unknown block-hash function {c.block_hash_func}")
    for name in ("network", "aux_chain_id", "chain_id_mask", "auxpow_flag", "merge_scheme", "decimals",
                 "target_interval"):
        v = getattr(c, name)
        if not _is_int(v):
            raise bad(f"{name} is not an integer")
    if not 0 <= c.aux_chain_id <= 0xFFFFFFFF or not 0 <= c.chain_id_mask <= 0xFFFFFFFF \
            or not 0 <= c.auxpow_flag <= 0xFFFFFFFF:
        raise bad("aux chain id, mask and flag are 32-bit")
    if c.id == ZCHAIN:
        if (tuple(c.roles) != (Role.AUX,) or not c.has_aux_chain_id or c.aux_chain_id != snp02.CHAIN_ID
                or c.merge_scheme != MergeScheme.AUXPOW or c.network != Network.UNSPECIFIED or c.genesis != ""):
            raise bad("the z-chain is an aux chain of id 0x534E on every network, without genesis")
        return
    if not isinstance(c.genesis, str) or not _HEX64.fullmatch(c.genesis):
        raise bad("genesis is not 64 lowercase hex")
    if c.fork_block is not None and (not isinstance(c.fork_block.hash, str)
                                     or not _HEX64.fullmatch(c.fork_block.hash)):
        raise bad("fork block hash is not 64 lowercase hex")
    if c.decimals != DECIMALS:
        raise bad(f"{c.decimals} decimals: every chain has 8 (sat = 10^-8 coin)")
    if c.target_interval <= 0:
        raise bad("no target interval")
    if len(c.roles) == 0:
        raise bad("no role")
    if c.has_aux_chain_id and c.aux_chain_id == snp02.CHAIN_ID:
        raise bad("aux chain id 0x534E is the z-chain's")
    if c.has_aux_chain_id and (c.chain_id_mask == 0 or
                               c.version_field() >> ((c.chain_id_mask & -c.chain_id_mask).bit_length() - 1)
                               != c.aux_chain_id):
        raise bad(f"aux chain id 0x{c.aux_chain_id:X} does not fit its chain-id mask 0x{c.chain_id_mask:08X}")
    if c.parent_gate != "" and not c.has_role(Role.PARENT):
        raise bad("a parent gate on a chain that cannot be a parent")
    if c.network == Network.MAIN:
        for suffix in ("-regtest", "-testnet"):
            if len(c.id) > len(suffix) and c.id.endswith(suffix):
                raise bad(f"a main-net chain id does not end with {suffix!r}")
    elif c.network in (Network.REGTEST, Network.TEST):
        suffix = "-regtest" if c.network == Network.REGTEST else "-testnet"
        if len(c.id) <= len(suffix) or not c.id.endswith(suffix):
            raise bad(f"a {Network(c.network).name} chain id ends with {suffix!r}")
    else:
        raise bad(f"unknown network {c.network}")
    if c.algorithm not in snp01.REGISTRY or c.algorithm in snp02.AUX_ALGORITHMS:
        raise bad(f"algorithm {c.algorithm!r} is not a parent proof of work of the SNP-01 registry")
    seen: set[int] = set()
    for role in c.roles:
        if not _is_int(role) or role not in (Role.PARENT, Role.AUX) or role in seen:
            raise bad(f"unknown or repeated role {role}")
        seen.add(role)
    if c.has_role(Role.AUX) and (not c.has_aux_chain_id or c.merge_scheme != MergeScheme.AUXPOW):
        raise bad("an aux chain needs an aux chain id and the AuxPoW merge scheme")
    if c.merge_scheme not in (MergeScheme.AUXPOW, 0):
        raise bad(f"unknown merge scheme {c.merge_scheme}")
    hrp = c.addresses.segwit_hrp
    if hrp and not all("a" <= ch <= "z" for ch in hrp):
        raise bad(f"segwit prefix {hrp!r} is not lowercase letters")
    if not _is_int(c.addresses.p2pkh) or not 0 <= c.addresses.p2pkh <= 255 \
            or not all(_is_int(v) and 0 <= v <= 255 for v in c.addresses.p2sh_versions):
        raise bad("address versions are bytes")
    if c.addresses.p2pkh in c.addresses.p2sh_versions:
        raise bad("P2PKH version is also a P2SH version")
    if len(c.subsidy_eras) == 0 or c.subsidy_eras[0].from_ != 0:
        raise bad("the subsidy schedule starts at height 0")
    for i, e in enumerate(c.subsidy_eras):
        if i > 0 and e.from_ <= c.subsidy_eras[i - 1].from_:
            raise bad("subsidy eras out of order")
        if e.kind == EraKind.HALVING and e.interval == 0:
            raise bad("a halving era needs an interval")
        if e.kind not in (EraKind.FIXED, EraKind.HALVING, EraKind.UNMODELLED):
            raise bad(f"unknown subsidy era kind {e.kind}")


class Registry:
    """A set of chains keyed by ChainID, immutable once built (:func:`new_registry`)."""

    __slots__ = ("_chains", "_order")

    def __init__(self, *chains: Chain) -> None:
        by_id: dict[str, Chain] = {}
        by_genesis: dict[tuple[str, BlockRef], str] = {}
        by_aux_id: dict[tuple[int, int], str] = {}
        by_p2pkh: dict[int, str] = {}
        by_hrp: dict[str, str] = {}
        for c in chains:
            if not isinstance(c, Chain):
                raise RegistryError(f"types: invalid registry entry: {type(c).__name__}, not a Chain")
            _validate(c)
            if c.id in by_id:
                raise RegistryError(f"types: invalid registry entry: {c.id} listed twice")
            if c.id != ZCHAIN:
                k = (c.genesis, c.fork_block or BlockRef(0, ""))
                if k in by_genesis:
                    raise RegistryError(f"types: invalid registry entry: {by_genesis[k]} and {c.id} share their "
                                        f"genesis and fork block")
                by_genesis[k] = c.id
            if c.has_aux_chain_id:
                ka = (int(c.network), c.aux_chain_id)
                if ka in by_aux_id:
                    raise RegistryError(f"types: invalid registry entry: {by_aux_id[ka]} and {c.id} share aux chain "
                                        f"id 0x{c.aux_chain_id:X}")
                by_aux_id[ka] = c.id
            if c.network == Network.MAIN:
                if c.addresses.p2pkh in by_p2pkh:
                    raise RegistryError(f"types: invalid registry entry: {by_p2pkh[c.addresses.p2pkh]} and {c.id} "
                                        f"share P2PKH version 0x{c.addresses.p2pkh:02x}")
                by_p2pkh[c.addresses.p2pkh] = c.id
                if c.addresses.segwit:
                    if c.addresses.segwit_hrp in by_hrp:
                        raise RegistryError(f"types: invalid registry entry: {by_hrp[c.addresses.segwit_hrp]} and "
                                            f"{c.id} share segwit prefix {c.addresses.segwit_hrp!r}")
                    by_hrp[c.addresses.segwit_hrp] = c.id
            by_id[c.id] = c
        self._chains = by_id
        self._order = tuple(by_id)

    def lookup(self, id: object) -> Optional[Chain]:
        """The chain with ``id`` (exactly that ``str``; nothing is normalized), or None."""
        if not isinstance(id, str):
            return None
        return self._chains.get(id)

    def chains(self) -> list[Chain]:
        """Every chain, in registration order."""
        return [self._chains[i] for i in self._order]

    def by_genesis(self, genesis: str, fork: Optional[BlockRef] = None) -> Optional[Chain]:
        """The chain with ``genesis`` (64 lowercase hex, display order) and fork block, as a driver's node reports."""
        for i in self._order:
            c = self._chains[i]
            if c.id == ZCHAIN or c.genesis != genesis:
                continue
            if (c.fork_block is None) == (fork is None) and (fork is None or c.fork_block == fork):
                return c
        return None

    def check_group(self, parent: ChainID, aux: Iterable[ChainID], *gates: str) -> "Group":
        from .group import check_group

        return check_group(self, parent, aux, *gates)


def new_registry(*chains: Chain) -> Registry:
    """A registry of ``chains``, refusing (:class:`RegistryError`) an inconsistent entry (see go-sharenote
    ``types.NewRegistry``)."""
    return Registry(*chains)


_DEFAULT: Optional[Registry] = None


def default() -> Registry:
    """The built-in registry: the z-chain and the six chains on main net and regtest."""
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = Registry(*builtin())
    return _DEFAULT


from .group import Group  # noqa: E402  (the annotation above)
