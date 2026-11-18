"""Blocks for the SNP-08 found-event tests (the Python twin of go-sharenote internal/foundtest): a parent-chain header
mined to its own bits, and an aux-chain header with an AuxPoW proof (its nodes' encoding) linking it to a parent
header mined to the aux header's bits. Everything derives from a seed byte."""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from sharenotelib import snp01, snp02
from sharenotelib.snp08 import AuxPoW

REGTEST_BITS = 0x207FFFFF  # about one header in two clears them
HARD_BITS = 0x1D00FFFF  # no unmined header clears them (1 in 2^32)


def version_field(chain: Any) -> int:
    if not chain.has_aux_chain_id or chain.chain_id_mask == 0:
        return 0
    m = chain.chain_id_mask
    return ((chain.aux_chain_id << ((m & -m).bit_length() - 1)) & m) & 0xFFFFFFFF


def header(version: int, prev: bytes, root: bytes, time: int, bits: int, nonce: int) -> bytes:
    return (version.to_bytes(4, "little") + prev + root + time.to_bytes(4, "little") + bits.to_bytes(4, "little")
            + nonce.to_bytes(4, "little"))


def pow_hash(alg: str, h: bytes) -> bytes:
    return snp01.scrypt_hash(h) if alg == "scrypt" else snp01.sha256d(h)


def clears(alg: str, h: bytes, bits: int) -> bool:
    t = snp02.bits_to_target(bits)
    return t > 0 and int.from_bytes(pow_hash(alg, h), "little") <= t


def set_nonce(h: bytes, n: int) -> bytes:
    return h[:76] + (n & 0xFFFFFFFF).to_bytes(4, "little")


def mine(alg: str, h: bytes, bits: int, fail: bool = False) -> bytes:
    n = int.from_bytes(h[76:], "little")
    while clears(alg, h, bits) is fail:
        n += 1
        h = set_nonce(h, n)
    return h


def parent_header(chain: Any, bits: int, seed: int, do_mine: bool = True) -> bytes:
    h = header(4 | version_field(chain), bytes([seed]) * 32, bytes([seed + 1]) * 32, 1731000000, bits, 0)
    return mine(chain.algorithm, h, bits) if do_mine else h


def coinbase(script: bytes, pad: int = 0) -> bytes:
    s = b"\x01\x07" + script
    return (b"\x01\x00\x00\x00" + b"\x01" + bytes(32) + b"\xff\xff\xff\xff" + snp02.compact_size(len(s)) + s
            + b"\xff\xff\xff\xff" + b"\x01" + (50_0000_0000).to_bytes(8, "little") + snp02.compact_size(pad)
            + b"\x6a" * pad + bytes(4))


def block_hash(h: bytes) -> str:
    return snp01.sha256d(h)[::-1].hex()


@dataclass
class Aux:
    header: bytes
    coinbase: bytes
    parent_hash: bytes
    coinbase_branch: tuple
    coinbase_index: int
    aux_branch: tuple
    aux_index: int
    parent: bytes

    def proof(self) -> bytes:
        """Serialized as the nodes do (no checks: a test may have broken any part)."""
        out = self.coinbase + self.parent_hash + snp02.compact_size(len(self.coinbase_branch)) + b"".join(self.coinbase_branch)
        out += self.coinbase_index.to_bytes(4, "little") + snp02.compact_size(len(self.aux_branch)) + b"".join(self.aux_branch)
        return out + self.aux_index.to_bytes(4, "little") + self.parent

    def auxpow(self) -> AuxPoW:
        return AuxPoW(self.coinbase, self.parent_hash, self.coinbase_branch, self.coinbase_index, self.aux_branch,
                      self.aux_index, self.parent)

    def remine(self, alg: str) -> "Aux":
        p = mine(alg, set_nonce(self.parent, 0), int.from_bytes(self.header[72:76], "little"))
        return replace(self, parent=p, parent_hash=snp01.sha256d(p))


def aux_block(aux: Any, parent_chain: Any, seed: int, bits: int = REGTEST_BITS, do_mine: bool = True,
              merkle_nonce: int = 0, proof_size: int = 0, commitment: bytes = b"", place: int = -1) -> Aux:
    """A block of ``aux`` merge-mined under a parent of ``parent_chain``: the aux header (AuxPoW flag and aux's chain
    id set), an aux tree holding it and the z-chain, the parent coinbase committing the root, a coinbase branch over
    one other transaction, the parent header mined to the aux header's bits. ``proof_size`` pads the coinbase so the
    proof is exactly that many bytes; ``commitment`` replaces the committed bytes; ``place`` puts the aux block at
    that index of the tree instead of its slot (the branch still reaches the committed root)."""
    hdr = header(4 | aux.auxpow_flag | version_field(aux), bytes([seed]) * 32, bytes([seed + 2]) * 32, 1731000000, bits, 0)
    aux_hash = snp01.sha256d(hdr)
    ids = {aux.aux_chain_id: aux_hash, snp02.CHAIN_ID: bytes([seed + 3]) * 32}
    h = snp02.tree_height(ids)
    leaves = [bytes(32)] * (1 << h)
    idx = snp02.slot(merkle_nonce, h, aux.aux_chain_id) if place < 0 else place
    leaves[snp02.slot(merkle_nonce, h, snp02.CHAIN_ID)] = ids[snp02.CHAIN_ID]
    leaves[idx] = aux_hash
    branch = tuple(snp02.merkle_branch(leaves, idx))
    c = commitment or snp02.Commitment(snp02.merkle_root(leaves), 1 << h, merkle_nonce).encode()
    cb = coinbase(c)
    if proof_size:
        rest = 32 + 37 + len(snp02.compact_size(len(branch))) + 32 * len(branch) + 4 + 80
        for pad in range(proof_size - rest - len(cb), -1, -1):
            x = coinbase(c, pad)
            if len(x) + rest <= proof_size:
                cb = x
                break
        assert len(cb) + rest == proof_size, "no padding gives that size"
    other = bytes([seed + 4]) * 32
    root = snp02.branch_root(snp01.sha256d(cb), [other], 0)
    parent = header(4 | version_field(parent_chain), bytes([seed + 5]) * 32, root, 1731000000, bits, 0)
    if do_mine:
        parent = mine(aux.algorithm, parent, bits)
    return Aux(hdr, cb, snp01.sha256d(parent), (other,), 0, branch, idx, parent)
