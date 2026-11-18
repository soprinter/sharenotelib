"""SNP-07 §Templates, Building a job, and §Blocks: the job a client builds from a template for one identity, Z-bit
and binding; the Z-bit a client that chooses its own may mine at; and what each header is (share, block, both)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import secp256k1, types
from ..snp01 import Note, Record, ZBit, sha256d
from ..snp02 import AUX_ALGORITHMS, MARKER, Commitment, Proof, bits_to_target, branch_root, parent_hash
from ..snp02 import verify as verify_merged
from ._errors import (AuxChainError, AuxRootMarkerError, BitsTargetError, ExtranonceMarkerError, TreeSizeError,
                      VersionMaskError)
from ._template import COMMITMENT_SIZE, MAX_AUX_TREE_HEIGHT, Template, new_header

__all__ = [
    "Job",
    "new_job",
    "new_job_from_hash",
    "max_zbit_for_bits",
    "clamp_zbit",
    "share_target",
    "HeaderOutcome",
    "classify_header",
]

_MAX_ZBIT = ZBit(255, 99)


def max_zbit_for_bits(bits: int) -> ZBit:
    """The largest Z-bit whose target is at least the parent target of compact ``bits``: mining at it or below, every
    block is also a share (1z00 on regtest). Raises :class:`BitsTargetError` for bits encoding no reachable target."""
    t = bits_to_target(bits)
    if t <= 0:
        raise BitsTargetError("bits encode no target a Z-bit's target can reach")
    z = 256 - t.bit_length() + (1 if t & (t - 1) == 0 else 0)
    if z < 1:
        raise BitsTargetError("bits encode no target a Z-bit's target can reach")
    if z > 255:
        return _MAX_ZBIT
    for cc in range(99, 0, -1):
        if ZBit(z, cc).target >= t:
            return ZBit(z, cc)
    return ZBit(z, 0)


def clamp_zbit(z: ZBit, bits: int) -> ZBit:
    """``z`` when its target is at least the parent target of ``bits``, else :func:`max_zbit_for_bits` — for a Z-bit
    the client chooses itself (never an ask's or order's z)."""
    m = max_zbit_for_bits(bits)
    return m if z > m else z


def share_target(z: ZBit, bits: int) -> int:
    """A job's share target: the larger (easier) of T(z) and the parent target of ``bits``."""
    parent = bits_to_target(bits)
    if parent <= 0:
        raise BitsTargetError("bits encode no target a Z-bit's target can reach")
    return max(z.target, parent)


@dataclass(frozen=True)
class HeaderOutcome:
    """What one header of a job is: a share when H ≤ T(z), a block when H ≤ the parent target, each independently.
    The client submits every block (``submit``), share or not."""

    share: bool
    block: bool

    @property
    def submit(self) -> bool:
        return self.block


def classify_header(h: bytes, z: ZBit, bits: int) -> HeaderOutcome:
    """Test a header's proof of work ``h`` (32 bytes big-endian, as H) of a job of Z-bit ``z`` under ``bits``."""
    t = bits_to_target(bits)
    if t <= 0:
        raise BitsTargetError("bits encode no target a Z-bit's target can reach")
    hv = int.from_bytes(h, "big")
    return HeaderOutcome(share=hv <= z.target, block=hv <= t)


@dataclass(frozen=True)
class Job:
    """A template turned into work for one identity, Z-bit and binding: the z-chain header's hash climbed up
    aux_branch with slot as side mask to the aux root, and the commitment carrying it. A new identity, Z-bit or
    binding needs a new Job, not a new template."""

    template: Template
    record: Record  # the z-chain header's fields; nonce empty
    zchain_hash: bytes
    aux_root: bytes
    commitment: bytes

    def coinbase(self, extranonce: bytes) -> bytes:
        """The coinbase for an extra-nonce of the template's size; :class:`ExtranonceMarkerError` for one that puts a
        second FA BE 6D 6D in the coinbase (skip it)."""
        t = self.template
        cb = t.coinbase(self.commitment, extranonce)
        at = t.extra_at
        if MARKER in cb[max(at - 3, 0):min(at + len(extranonce) + 3, len(cb))]:
            raise ExtranonceMarkerError("the extra-nonce puts a second FA BE 6D 6D in the coinbase")
        return cb

    def merkle_root(self, coinbase: bytes) -> bytes:
        """The header's merkle root: the coinbase id climbed up coinbase_branch with side mask 0."""
        return branch_root(sha256d(coinbase), self.template.coinbase_branch, 0)

    def header(self, merkle_root: bytes, version: int, nonce: int) -> bytes:
        """The parent header at the template's time."""
        return self.header_at(merkle_root, version, self.template.time, nonce)

    def header_at(self, merkle_root: bytes, version: int, time: int, nonce: int) -> bytes:
        """The parent header at a rolled time (template time … + 600 s); ``version`` may differ from the template's
        only in version_mask bits."""
        t = self.template
        if ((version ^ t.version) & 0xFFFFFFFF) & ~t.version_mask:
            raise VersionMaskError("version differs from the template's outside version_mask")
        t.check_time(time)
        return new_header(version, t.prev_block, merkle_root, time, t.bits, nonce)

    def note(self, coinbase: bytes, header: bytes) -> bytes:
        """The merged record for a header found on this job: a note when H ≤ T(z), a block when it clears bits."""
        t = self.template
        p = Proof(header, coinbase, t.coinbase_branch, t.tree.aux_branch, t.tree.slot)
        return self.record.with_nonce(p.pack()).encode()

    def mint(self, coinbase: bytes, header: bytes) -> Note:
        """The merged note for a header, verified (SNP-01 checks 1–5). Raises when it is no note (its header may still
        be a block: submit it)."""
        return verify_merged(self.note(coinbase, header)).note

    def aux_pow(self, chain: str, coinbase: bytes, header: bytes, registry: "Optional[types.Registry]" = None) -> bytes:
        """The AuxPoW proof of aux chain ``chain`` for a block found on this job — the coinbase sent and the parent
        header — in the merge scheme's encoding (:class:`sharenotelib.snp08.AuxPoW`): what a block report carries for
        each aux chain of its receipt. Raises :class:`AuxChainError` / :class:`TreeSizeError`."""
        from ..snp08 import AuxPoW
        from ._check import _siblings

        reg = registry or types.default()
        t = self.template
        a = t.aux_of(chain)
        if a is None:
            raise AuxChainError(f"no AuxCommit for {chain}")
        h = len(t.tree.aux_branch)
        if h > MAX_AUX_TREE_HEIGHT or t.tree.slot >= 1 << h:
            raise TreeSizeError("tree_size is not 2^len(aux_branch), or above 2^8")
        leaves = [bytes(32)] * (1 << h)
        for x in t.aux:
            c = reg.lookup(x.chain)
            if c is None or x.slot >= len(leaves):
                raise AuxChainError(f"an AuxCommit the registry cannot place: {x.chain}")
            leaves[x.slot] = c.block_hash(x.header)
        leaves[t.tree.slot] = self.zchain_hash
        return AuxPoW(bytes(coinbase), sha256d(header), t.coinbase_branch, 0, _siblings(leaves, a.slot), a.slot,
                      bytes(header)).encode()

    def pow(self, header: bytes) -> bytes:
        """The header's proof of work H under the record's algorithm, big-endian."""
        return parent_hash(self.record.algorithm, header)


def _validate(rec: Record) -> Record:
    if rec.algorithm not in AUX_ALGORITHMS:
        raise ValueError(f"{rec.algorithm!r} is not an -aux algorithm")
    if not secp256k1.is_valid_xonly(rec.identity):
        raise ValueError("identity is not a BIP-340 x-only key")
    return rec.with_nonce(b"")


def new_job(t: Template, rec: Record) -> Job:
    """The job for ``rec`` (an -aux algorithm; its nonce ignored) on ``t``, a template that passed :func:`check`.
    Raises :class:`AuxRootMarkerError` when the aux root adds a commitment marker (another binding or Z-bit gives
    another root)."""
    rec = _validate(rec)
    return _job(t, rec, sha256d(rec.encode()))


def new_job_from_hash(t: Template, rec: Record, zchain_hash: bytes) -> Job:
    """:func:`new_job` with the z-chain hash already computed (``snp02.zchain_hash(rec)``); it is trusted."""
    if len(zchain_hash) != 32:
        raise ValueError("a z-chain hash is 32 bytes")
    return _job(t, _validate(rec), bytes(zchain_hash))


def _job(t: Template, rec: Record, zh: bytes) -> Job:
    root = branch_root(zh, t.tree.aux_branch, t.tree.slot)
    commitment = Commitment(root, t.tree.tree_size, t.tree.merkle_nonce).encode()
    around = commitment + t.coinbase_middle
    if MARKER in around[1:min(len(around), 4 + 32 + 3)]:
        raise AuxRootMarkerError("the aux root puts a second FA BE 6D 6D in the coinbase")
    assert len(commitment) == COMMITMENT_SIZE
    return Job(t, rec, zh, root, commitment)
