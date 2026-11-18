"""Chain: a registry record, the verifiable attributes of one chain on one network, with its payout addresses and
scripts (N-6, N-11) and its subsidy schedule."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Optional

from .. import snp02
from ..snp01 import sha256d
from ._codec import CodecError, base58check_decode, base58check_encode, segwit_decode, segwit_encode
from .chainid import ZCHAIN, ChainID
from .errors import (AddressError, AddressTypeError, BlockHashFuncError, HeaderSizeError, MarkerPayloadError,
                     PayoutScriptError)

__all__ = [
    "Unit",
    "MergeScheme",
    "BlockHashFunc",
    "Network",
    "HeaderFormat",
    "Role",
    "EraKind",
    "BIP320_VERSION_MASK",
    "HEADER_SIZE",
    "DECIMALS",
    "P2PKH_SCRIPT_SIZE",
    "P2WPKH_SCRIPT_SIZE",
    "MAX_ADDRESS_LEN",
    "BlockRef",
    "AddressFormats",
    "SubsidyEra",
    "Chain",
    "p2pkh_script",
]


class Unit(IntEnum):
    """sharenote.types.v1.Unit. UNSPECIFIED and any unknown value mean "not supported" (D-a rule 2)."""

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


class Network(IntEnum):
    UNSPECIFIED = 0  # unknown: never read as "every network"
    MAIN = 1
    TEST = 2
    REGTEST = 3
    ANY = 4  # every network: the z-chain only


class HeaderFormat(IntEnum):
    """The layout of a chain's block header; a record with a format the reader does not know is a chain it does not
    know."""

    UNSPECIFIED = 0
    BITCOIN80 = 1  # the 80-byte Bitcoin header


class Role(IntEnum):
    UNSPECIFIED = 0
    PARENT = 1
    AUX = 2


class EraKind(IntEnum):
    FIXED = 1  # sat at every height
    HALVING = 2  # base >> (height // interval), at least floor; 0 once the shift reaches 64
    UNMODELLED = 3  # a random function of the height or the previous block: not computed


BIP320_VERSION_MASK = 0x1FFFE000
HEADER_SIZE = 80  # a HeaderFormat.BITCOIN80 header, the only header format of the v1 registry
DECIMALS = 8
P2PKH_SCRIPT_SIZE = 25
P2WPKH_SCRIPT_SIZE = 22
MAX_ADDRESS_LEN = 90


@dataclass(frozen=True)
class BlockRef:
    height: int
    hash: str  # 64 lowercase hex, display order


@dataclass(frozen=True)
class AddressFormats:
    """P2PKH, and P2WPKH where the chain has segwit, are payout addresses (N-11); P2SH versions are recognised only
    to be refused with their reason."""

    p2pkh: int = 0
    segwit_hrp: str = ""  # "" = no segwit
    p2sh_versions: tuple[int, ...] = ()

    @property
    def segwit(self) -> bool:
        return self.segwit_hrp != ""


@dataclass(frozen=True)
class SubsidyEra:
    from_: int
    kind: int
    sat: int = 0
    base: int = 0
    interval: int = 0
    floor: int = 0


def _tz(x: int) -> int:
    return (x & -x).bit_length() - 1


def p2pkh_script(h: bytes) -> bytes:
    return b"\x76\xa9\x14" + bytes(h) + b"\x88\xac"


@dataclass(frozen=True)
class Chain:
    """A registry record (immutable: its sequences are tuples)."""

    id: ChainID
    name: str
    network: int = Network.UNSPECIFIED  # Network.ANY only for the z-chain
    genesis: str = ""
    fork_block: Optional[BlockRef] = None
    algorithm: str = ""
    roles: tuple[int, ...] = ()
    aux_chain_id: int = 0
    has_aux_chain_id: bool = False
    chain_id_mask: int = 0
    auxpow_flag: int = 0
    merge_scheme: int = MergeScheme.UNSPECIFIED
    parent_gate: str = ""
    required_capabilities: tuple[str, ...] = ()
    addresses: AddressFormats = field(default_factory=AddressFormats)
    decimals: int = 0
    target_interval: int = 0  # seconds
    block_hash_func: int = BlockHashFunc.UNSPECIFIED
    header_format: int = HeaderFormat.UNSPECIFIED  # HeaderFormat.BITCOIN80, the only v1 value
    subsidy_eras: tuple[SubsidyEra, ...] = ()

    def has_role(self, r: int) -> bool:
        return r in self.roles

    def read_chain_id(self, version: int) -> int:
        """The chain id this chain's node reads from a block version (0 when it reads none)."""
        if self.chain_id_mask == 0:
            return 0
        return (version & self.chain_id_mask) >> _tz(self.chain_id_mask)

    def version_field(self) -> int:
        """The version bits carrying this chain's id (0 when it has none)."""
        if not self.has_aux_chain_id or self.chain_id_mask == 0:
            return 0
        return ((self.aux_chain_id << _tz(self.chain_id_mask)) & self.chain_id_mask) & 0xFFFFFFFF

    def safe_version_mask(self) -> int:
        """BIP320's bits without the chain-id field and the AuxPoW flag."""
        return BIP320_VERSION_MASK & ~self.chain_id_mask & ~self.auxpow_flag & 0xFFFFFFFF

    def block_hash(self, header: bytes) -> bytes:
        """The id of the block with ``header``, raw byte order."""
        if self.block_hash_func == BlockHashFunc.SHA256D:
            if not isinstance(header, (bytes, bytearray)) or len(header) != HEADER_SIZE:
                raise HeaderSizeError("types: a header is 80 bytes")
            return sha256d(bytes(header))
        raise BlockHashFuncError("types: unknown block-hash function")

    def subsidy(self, height: int) -> tuple[int, bool]:
        """The block subsidy at ``height`` in sat, and whether the registry computes it there."""
        era: Optional[SubsidyEra] = None
        for e in self.subsidy_eras:
            if e.from_ > height:
                break
            era = e
        if era is None:
            return 0, False
        if era.kind == EraKind.FIXED:
            return era.sat, True
        if era.kind == EraKind.HALVING:
            shift = height // era.interval
            v = era.base >> shift if shift < 64 else 0
            return max(v, era.floor), True
        return 0, False

    # Addresses (N-6, N-11).

    def parse_address(self, s: str) -> bytes:
        """The payout script of a P2PKH address of this chain, or of a P2WPKH address when it has segwit; anything
        else refused with the reason (:class:`AddressError`, :class:`AddressTypeError`, :class:`MarkerPayloadError`).
        """
        if not isinstance(s, str):
            raise AddressError(f"types: not an address of this chain: {type(s).__name__}, not str")
        script = self._parse_address(s)
        self.check_payout_script(script)
        return script

    def _parse_address(self, s: str) -> bytes:
        n = len(s.encode("utf-8", "surrogatepass"))
        if n == 0 or n > MAX_ADDRESS_LEN:
            raise AddressError(f"types: not an address of this chain: {n} characters")
        try:
            hrp, ver, prog = segwit_decode(s)
        except CodecError:
            pass
        else:
            return self._segwit_script(hrp, ver, prog)
        try:
            payload = base58check_decode(s)
        except CodecError as e:
            err = e
            hrp = self.addresses.segwit_hrp
            if hrp and len(s) > len(hrp) and s[:len(hrp) + 1].lower() == hrp + "1":
                try:
                    segwit_decode(s)
                except CodecError as e2:
                    err = e2
            raise AddressError(f"types: not an address of this chain: {err}") from None
        v = payload[0]
        if len(payload) != 21:
            raise AddressError(f"types: not an address of this chain: base58 payload of {len(payload)} bytes")
        if v == self.addresses.p2pkh:
            return p2pkh_script(payload[1:])
        if v in self.addresses.p2sh_versions:
            raise AddressTypeError("types: address type not accepted for payouts: a P2SH address (a script hash can "
                                   "hide spend paths)")
        raise AddressError(f"types: not an address of this chain: version 0x{v:02x} is not {self.name}'s P2PKH "
                           f"(0x{self.addresses.p2pkh:02x}, a {self._p2pkh_lead()}… address)")

    def _segwit_script(self, hrp: str, ver: int, prog: bytes) -> bytes:
        if not self.addresses.segwit:
            raise AddressTypeError(f"types: address type not accepted for payouts: a segwit address, and {self.name} "
                                   f"has no segwit — use a {self._p2pkh_lead()}… address")
        if hrp != self.addresses.segwit_hrp:
            raise AddressError(f"types: not an address of this chain: segwit prefix {hrp!r} is not {self.name}'s "
                               f"{self.addresses.segwit_hrp!r}")
        if ver == 0 and len(prog) == 20:
            return b"\x00\x14" + prog
        if ver == 0:
            raise AddressTypeError("types: address type not accepted for payouts: a P2WSH address (a script hash can "
                                   "hide spend paths)")
        raise AddressTypeError(f"types: address type not accepted for payouts: a segwit v{ver} address (taproot can "
                               f"hide spend paths)")

    def address(self, script: bytes) -> str:
        """The address of a payout script this chain accepts (:meth:`check_payout_script`)."""
        self.check_payout_script(script)
        if len(script) == P2PKH_SCRIPT_SIZE:
            return base58check_encode(bytes([self.addresses.p2pkh]) + bytes(script[3:23]))
        return segwit_encode(self.addresses.segwit_hrp, 0, bytes(script[2:]))

    def check_payout_script(self, script: bytes) -> None:
        """N-11: P2PKH on every chain, P2WPKH only where the chain has segwit, and no FA BE 6D 6D in it. ``script``
        is bytes (a hex ``str`` is refused, never decoded)."""
        if not isinstance(script, (bytes, bytearray, memoryview)):
            raise PayoutScriptError(f"types: payout script is {type(script).__name__}, not bytes")
        script = bytes(script)
        if (len(script) == P2PKH_SCRIPT_SIZE and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac"):
            pass
        elif len(script) == P2WPKH_SCRIPT_SIZE and script[:2] == b"\x00\x14":
            if not self.addresses.segwit:
                raise PayoutScriptError(f"types: payout script is not P2PKH, or P2WPKH on a chain with segwit: "
                                        f"{self.name} has no segwit — use a {self._p2pkh_lead()}… address")
        else:
            raise PayoutScriptError("types: payout script is not P2PKH, or P2WPKH on a chain with segwit")
        if snp02.MARKER in script:
            raise MarkerPayloadError("types: payout script contains FA BE 6D 6D")

    def _p2pkh_lead(self) -> str:
        lo = base58check_encode(bytes([self.addresses.p2pkh]) + bytes(20))
        hi = base58check_encode(bytes([self.addresses.p2pkh]) + b"\xff" * 20)
        return lo[0] if lo[0] == hi[0] else lo[0] + "/" + hi[0]

    def proto(self) -> dict[str, Any]:
        """The registry record as ``sharenote.types.v1.Chain`` protojson (proto field names, enum value names;
        defaults omitted), the P2SH versions (recognised only to be refused) included."""
        m: dict[str, Any] = {"id": self.id, "name": self.name}
        if self.network:
            m["network"] = "NETWORK_" + Network(self.network).name
        if self.genesis:
            m["genesis"] = self.genesis
        if self.fork_block is not None:
            m["fork_block"] = {"height": str(self.fork_block.height), "hash": self.fork_block.hash}
        if self.algorithm:
            m["algorithm"] = self.algorithm
        if self.roles:
            m["roles"] = ["ROLE_" + Role(r).name for r in self.roles]
        if self.has_aux_chain_id:
            m["aux_chain_id"] = self.aux_chain_id
        if self.chain_id_mask:
            m["chain_id_mask"] = self.chain_id_mask
        if self.auxpow_flag:
            m["auxpow_flag"] = self.auxpow_flag
        if self.merge_scheme:
            m["merge_scheme"] = "MERGE_SCHEME_" + MergeScheme(self.merge_scheme).name
        if self.parent_gate:
            m["parent_gate"] = self.parent_gate
        if self.required_capabilities:
            m["required_capabilities"] = list(self.required_capabilities)
        if self.id != ZCHAIN:
            a: dict[str, Any] = {}
            if self.addresses.p2pkh:
                a["p2pkh_version"] = self.addresses.p2pkh
            if self.addresses.segwit_hrp:
                a["segwit_hrp"] = self.addresses.segwit_hrp
            if self.addresses.p2sh_versions:
                a["p2sh_versions"] = list(self.addresses.p2sh_versions)
            m["addresses"] = a
        if self.decimals:
            m["decimals"] = self.decimals
        if self.target_interval:
            m["target_interval_seconds"] = self.target_interval
        if self.block_hash_func:
            m["block_hash"] = "BLOCK_HASH_" + BlockHashFunc(self.block_hash_func).name
        if self.header_format:
            m["header_format"] = "HEADER_FORMAT_" + HeaderFormat(self.header_format).name
        eras = []
        for e in self.subsidy_eras:
            era: dict[str, Any] = {}
            if e.from_:
                era["from_height"] = str(e.from_)
            if e.kind == EraKind.FIXED:
                era["fixed_sat"] = str(e.sat)
            elif e.kind == EraKind.HALVING:
                h: dict[str, Any] = {}
                for k, v in (("base_sat", e.base), ("interval", e.interval), ("floor_sat", e.floor)):
                    if v:
                        h[k] = str(v)
                era["halving"] = h
            elif e.kind == EraKind.UNMODELLED:
                era["unmodelled"] = {}
            eras.append(era)
        if eras:
            m["subsidy"] = eras
        return m
