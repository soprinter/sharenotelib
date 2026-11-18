"""SNP-02 Z-Chain: merged notes whose work is a parent chain's header (``sha256d-aux``, ``scrypt-aux``).

* :data:`REGISTRY` — SNP-01's registry plus the two ``-aux`` algorithms; pass it to :func:`snp01.verify` (or use
  :func:`verify`) to verify merged notes with check 5 replaced by steps 5.1–5.4.
* :func:`zchain_header`, :func:`zchain_hash`, :func:`slot`, :func:`branch_root`, :class:`Commitment`,
  :class:`Proof` (pack/unpack), :func:`parse_coinbase` — the pieces of §Commitment and §Proof.
* :func:`tree_height`, :class:`AuxTree`, :func:`merkle_branch`, :func:`merged_note` — §Building.
* :func:`estimate_hashrate` — §Hashrate from shares.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from types import MappingProxyType
from typing import Callable, Collection, Iterable, Mapping, Optional, Sequence

from . import snp01
from .errors import SharenoteError
from .snp01 import Algorithm, Note, Outcome, Record, Registry, WorkFailure, ZBit, scrypt_hash, sha256d

__all__ = [
    "CHAIN_ID",
    "MARKER",
    "MAX_BRANCH",
    "MAX_PROOF",
    "SHA256D_AUX",
    "SCRYPT_AUX",
    "AUX_ALGORITHMS",
    "REGISTRY",
    "parent_pow",
    "parent_hash",
    "bits_to_target",
    "slot",
    "zchain_header",
    "zchain_hash",
    "branch_root",
    "merkle_branch",
    "merkle_root",
    "tree_height",
    "AuxTree",
    "Commitment",
    "CommitmentError",
    "find_commitment",
    "compact_size",
    "read_compact_size",
    "TxIn",
    "TxOut",
    "Coinbase",
    "CoinbaseError",
    "parse_coinbase",
    "split_coinbase",
    "Proof",
    "ProofError",
    "check_merged",
    "verify",
    "merged_note",
    "is_share",
    "estimate_hashrate",
]

CHAIN_ID = 0x534E
MARKER = bytes.fromhex("fabe6d6d")
MAX_BRANCH = 30
MAX_PROOF = 0xFFFF
_M32 = 0xFFFFFFFF

PARENT_POW: Mapping[str, Callable[[bytes], bytes]] = MappingProxyType({"sha256d-aux": sha256d, "scrypt-aux": scrypt_hash})


def parent_pow(algorithm: str, header: bytes) -> bytes:
    """The parent proof-of-work hash of an 80-byte header, as raw output bytes."""
    if len(header) != 80:
        raise ValueError("a parent header is 80 bytes")
    return PARENT_POW[algorithm](header)


def parent_hash(algorithm: str, header: bytes) -> bytes:
    """``H`` of a merged note: the parent PoW hash byte-reversed, so it reads as a big-endian integer."""
    return parent_pow(algorithm, header)[::-1]


def bits_to_target(bits: int) -> int:
    """The parent chain's target from its compact ``bits`` (mantissa · 256^(exponent − 3)); a negative (sign bit) or
    overflowing (above 256 bits) encoding gives 0, which no hash clears."""
    exp, mant = bits >> 24, bits & 0x007FFFFF
    if bits & 0x00800000:
        return 0
    t = mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))
    return t if t.bit_length() <= 256 else 0


# ------------------------------------------------------------------------------------------------ slot, merkle


def slot(merkle_nonce: int, height: int, chain_id: int = CHAIN_ID) -> int:
    """The slot of ``chain_id`` in an aux tree of height ``height`` (SNP-02 §Commitment), on wrapping u32s."""
    if not 0 <= height <= 32:
        raise ValueError("height must be in 0..32")
    r = merkle_nonce & _M32
    r = (r * 1103515245 + 12345) & _M32
    r = (r + chain_id) & _M32
    r = (r * 1103515245 + 12345) & _M32
    return r % (1 << height)


def zchain_header(record: Record) -> bytes:
    """The z-chain header: the record with ``nonce`` length 0 (the ``00 00`` prefix kept)."""
    return record.with_nonce(b"").encode()


def zchain_hash(record: Record) -> bytes:
    """SHA-256d of the z-chain header — the z-chain's leaf, raw output bytes."""
    return sha256d(zchain_header(record))


def branch_root(leaf: bytes, branch: Sequence[bytes], mask: int) -> bytes:
    """Climb a merkle branch: at step i the running hash is on the right when ``(mask >> i) & 1``."""
    h = leaf
    for i, sib in enumerate(branch):
        h = sha256d(sib + h) if (mask >> i) & 1 else sha256d(h + sib)
    return h


def _level_up(level: list[bytes]) -> list[bytes]:
    if len(level) % 2:
        level = level + [level[-1]]  # Bitcoin's rule for an odd level; aux trees are full and never need it
    return [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """The merkle root of raw 32-byte leaves (an odd level repeats its last hash, as in Bitcoin)."""
    if not leaves:
        raise ValueError("no leaves")
    level = list(leaves)
    while len(level) > 1:
        level = _level_up(level)
    return level[0]


def merkle_branch(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """The sibling hashes from ``leaves[index]`` up to the root; its side mask is ``index``."""
    if not 0 <= index < len(leaves):
        raise ValueError("index out of range")
    level, i, out = list(leaves), index, []
    while len(level) > 1:
        padded = level + [level[-1]] if len(level) % 2 else level
        out.append(padded[i ^ 1])
        level, i = _level_up(level), i >> 1
    return out


def tree_height(chain_ids: Iterable[int], max_height: int = MAX_BRANCH) -> int:
    """The smallest height at which every chain id (the z-chain's included) gets its own slot."""
    ids = set(chain_ids) | {CHAIN_ID}
    for h in range(max_height + 1):
        if len({slot(0, h, c) for c in ids}) == len(ids):
            return h
    raise ValueError("these chain ids cannot share an aux tree")


@dataclass(frozen=True)
class AuxTree:
    """An aux merkle tree with the z-chain at its slot (SNP-02 §Building, step 2)."""

    height: int
    merkle_nonce: int
    slot: int
    root: bytes
    branch: tuple[bytes, ...]

    @classmethod
    def build(
        cls,
        zhash: bytes,
        merkle_nonce: int = 0,
        others: Mapping[int, bytes] = MappingProxyType({}),
        height: Optional[int] = None,
        filler: bytes = bytes(32),
    ) -> "AuxTree":
        """Place the z-chain hash and each other chain's hash (by chain id) at their slots, ``filler`` elsewhere.

        ``height`` defaults to :func:`tree_height` of the chains; a given height must separate them.
        """
        h = tree_height(others) if height is None else height
        size = 1 << h
        leaves = [filler] * size
        placed = {slot(merkle_nonce, h): zhash}
        for cid, hsh in others.items():
            s = slot(merkle_nonce, h, cid)
            if s in placed:
                raise ValueError(f"chain {cid:#x} shares slot {s} at height {h}")
            placed[s] = hsh
        for s, hsh in placed.items():
            leaves[s] = hsh
        zs = slot(merkle_nonce, h)
        return cls(h, merkle_nonce, zs, merkle_root(leaves), tuple(merkle_branch(leaves, zs)))

    @property
    def tree_size(self) -> int:
        return 1 << self.height

    @property
    def commitment(self) -> "Commitment":
        return Commitment(self.root, self.tree_size, self.merkle_nonce)


# ------------------------------------------------------------------------------------------------ commitment, coinbase


@dataclass(frozen=True)
class Commitment:
    """The 44-byte commitment: ``FA BE 6D 6D``, the aux root byte-reversed, tree size and merkle
    nonce (little-endian u32s). ``root`` is the raw SHA-256d root."""

    root: bytes
    tree_size: int
    merkle_nonce: int

    def encode(self) -> bytes:
        if len(self.root) != 32:
            raise ValueError("root is 32 bytes")
        return MARKER + self.root[::-1] + self.tree_size.to_bytes(4, "little") + self.merkle_nonce.to_bytes(4, "little")

    @classmethod
    def decode(cls, b: bytes) -> "Commitment":
        if len(b) != 44 or b[:4] != MARKER:
            raise CommitmentError("not a 44-byte commitment")
        return cls(b[4:36][::-1], int.from_bytes(b[36:40], "little"), int.from_bytes(b[40:44], "little"))


class CommitmentError(SharenoteError):
    pass


def find_commitment(script: bytes) -> Commitment:
    """The commitment in a first input's script: the marker exactly once, followed by 40 bytes within the script."""
    if script.count(MARKER) != 1:
        raise CommitmentError(f"FA BE 6D 6D occurs {script.count(MARKER)} times, not once")
    i = script.index(MARKER)
    if i + 44 > len(script):
        raise CommitmentError("the commitment runs past the script")
    return Commitment.decode(script[i : i + 44])


class CoinbaseError(SharenoteError):
    pass


def compact_size(n: int) -> bytes:
    """Minimal compact-size encoding."""
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


_MIN = {2: 0xFD, 4: 0x10000, 8: 0x100000000}


def read_compact_size(b: bytes, i: int) -> tuple[int, int]:
    """Read a compact size at ``i``; returns (value, next index). Rejects truncation and non-minimal encodings."""
    if i >= len(b):
        raise CoinbaseError("truncated compact size")
    n = b[i]
    if n < 0xFD:
        return n, i + 1
    k = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    if i + 1 + k > len(b):
        raise CoinbaseError("truncated compact size")
    v = int.from_bytes(b[i + 1 : i + 1 + k], "little")
    if v < _MIN[k]:
        raise CoinbaseError("non-minimal compact size")
    return v, i + 1 + k


@dataclass(frozen=True)
class TxIn:
    prevout: bytes
    script: bytes
    sequence: int
    script_offset: int  # where ``script`` starts in the serialized transaction


@dataclass(frozen=True)
class TxOut:
    value: int
    script: bytes


@dataclass(frozen=True)
class Coinbase:
    """A parsed coinbase transaction (serialized without witness data)."""

    raw: bytes
    version: int
    inputs: tuple[TxIn, ...]
    outputs: tuple[TxOut, ...]
    lock_time: int

    @property
    def first_script(self) -> bytes:
        return self.inputs[0].script

    @property
    def txid(self) -> bytes:
        """SHA-256d of the bytes — raw order, as used in merkle branches."""
        return sha256d(self.raw)

    @property
    def total_value(self) -> int:
        return sum(o.value for o in self.outputs)


def _walk_coinbase(raw: bytes) -> tuple[Coinbase, int]:
    """A coinbase read from the start of ``raw`` (more data may follow it), and its length."""
    def take(i: int, n: int) -> bytes:
        if i + n > len(raw):
            raise CoinbaseError("truncated")
        return raw[i : i + n]

    version = int.from_bytes(take(0, 4), "little")
    nin, i = read_compact_size(raw, 4)
    if nin == 0:
        raise CoinbaseError("input count 0 (or a segwit marker)")
    ins = []
    for _ in range(nin):
        prev = take(i, 36)
        n, i = read_compact_size(raw, i + 36)
        script = take(i, n)
        seq = int.from_bytes(take(i + n, 4), "little")
        ins.append(TxIn(prev, script, seq, i))
        i += n + 4
    nout, i = read_compact_size(raw, i)
    outs = []
    for _ in range(nout):
        value = int.from_bytes(take(i, 8), "little")
        n, i = read_compact_size(raw, i + 8)
        outs.append(TxOut(value, take(i, n)))
        i += n
    lock = int.from_bytes(take(i, 4), "little")
    return Coinbase(raw[: i + 4], version, tuple(ins), tuple(outs), lock), i + 4


def parse_coinbase(raw: bytes) -> Coinbase:
    """Parse a coinbase as in SNP-02 §Commitment: at least one input, minimal compact sizes, nothing left over."""
    raw = bytes(raw)
    cb, n = _walk_coinbase(raw)
    if n != len(raw):
        raise CoinbaseError("bytes left over")
    return cb


def split_coinbase(b: bytes) -> tuple[bytes, bytes]:
    """A coinbase (as :func:`parse_coinbase`, without witness data) read from the start of ``b``, where more data may
    follow it — as in an AuxPoW proof: the coinbase's bytes and the bytes after it. Raises :class:`CoinbaseError`."""
    b = bytes(b)
    _, n = _walk_coinbase(b)
    return b[:n], b[n:]


# ------------------------------------------------------------------------------------------------ proof


class ProofError(SharenoteError):
    pass


@dataclass(frozen=True)
class Proof:
    """The ``nonce`` of a merged note (SNP-02 §Proof)."""

    header: bytes
    coinbase: bytes
    coinbase_branch: tuple[bytes, ...]
    aux_branch: tuple[bytes, ...]
    aux_mask: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "coinbase_branch", tuple(self.coinbase_branch))
        object.__setattr__(self, "aux_branch", tuple(self.aux_branch))

    def pack(self) -> bytes:
        if len(self.header) != 80:
            raise ProofError("the parent header is 80 bytes")
        if len(self.coinbase) > 0xFFFF:
            raise ProofError("coinbase too long")
        for br in (self.coinbase_branch, self.aux_branch):
            if len(br) > MAX_BRANCH or any(len(x) != 32 for x in br):
                raise ProofError("a branch is at most 30 hashes of 32 bytes")
        out = b"".join(
            (
                self.header,
                len(self.coinbase).to_bytes(2, "big"),
                self.coinbase,
                bytes([len(self.coinbase_branch)]),
                *self.coinbase_branch,
                bytes([len(self.aux_branch)]),
                *self.aux_branch,
                self.aux_mask.to_bytes(4, "big"),
            )
        )
        if len(out) > MAX_PROOF:
            raise ProofError("a proof is at most 65,535 bytes")
        return out

    @classmethod
    def unpack(cls, nonce: bytes) -> "Proof":
        """Parse a proof; each branch at most 30 hashes, nothing left over. Raises :class:`ProofError`."""
        i = 0

        def take(n: int) -> bytes:
            nonlocal i
            if i + n > len(nonce):
                raise ProofError("truncated proof")
            v = nonce[i : i + n]
            i += n
            return v

        header = take(80)
        cb = take(int.from_bytes(take(2), "big"))
        branches = []
        for _ in range(2):
            k = take(1)[0]
            if k > MAX_BRANCH:
                raise ProofError(f"a branch of {k} hashes (at most 30)")
            branches.append(tuple(take(32) for _ in range(k)))
        mask = int.from_bytes(take(4), "big")
        if i != len(nonce):
            raise ProofError("bytes left over after the proof")
        return cls(header, cb, branches[0], branches[1], mask)


# ------------------------------------------------------------------------------------------------ verification


def check_merged(record: Record, raw: bytes) -> bytes:
    """SNP-02 §Verification steps 5.1–5.3; returns ``H`` for step 5.4. Raises :class:`WorkFailure` naming the step."""
    try:
        proof = Proof.unpack(record.nonce)
        cb = parse_coinbase(proof.coinbase)
    except (ProofError, CoinbaseError) as e:
        raise WorkFailure("5.1", str(e)) from None
    if branch_root(cb.txid, proof.coinbase_branch, 0) != proof.header[36:68]:
        raise WorkFailure("5.2", "the coinbase branch does not reach the header's merkle root")
    try:
        c = find_commitment(cb.first_script)
    except CommitmentError as e:
        raise WorkFailure("5.3", str(e)) from None
    h = len(proof.aux_branch)
    if c.root != branch_root(zchain_hash(record), proof.aux_branch, proof.aux_mask):
        raise WorkFailure("5.3", "the aux branch from the z-chain hash does not reach the committed root")
    if c.tree_size != 1 << h:
        raise WorkFailure("5.3", "tree size is not 2^(aux branch length)")
    if proof.aux_mask != slot(c.merkle_nonce, h):
        raise WorkFailure("5.3", "side mask is not the z-chain's slot")
    return parent_hash(record.algorithm, proof.header)


SHA256D_AUX = Algorithm("sha256d-aux", check_merged, "5.4")
SCRYPT_AUX = Algorithm("scrypt-aux", check_merged, "5.4")
AUX_ALGORITHMS: Registry = MappingProxyType({a.id: a for a in (SHA256D_AUX, SCRYPT_AUX)})
REGISTRY: Registry = MappingProxyType({**snp01.REGISTRY, **AUX_ALGORITHMS})
"""SNP-01's algorithms plus ``sha256d-aux`` and ``scrypt-aux``."""


def verify(raw: bytes, registry: Registry = REGISTRY) -> Outcome:
    """SNP-01 verification with the SNP-02 algorithms registered (unknown ``-aux`` ids are ``SKIP``)."""
    return snp01.verify(raw, registry)


# ------------------------------------------------------------------------------------------------ building


def merged_note(record: Record, proof: Proof) -> Record:
    """The merged note: the z-chain header's fields with ``nonce`` = the packed proof."""
    if record.algorithm not in AUX_ALGORITHMS:
        raise ValueError("a merged note's algorithm is an -aux id")
    return record.with_nonce(proof.pack())


def is_share(algorithm: str, header: bytes, zbit: ZBit) -> bool:
    """True when the parent header's work clears the note's target (``H ≤ T``)."""
    return int.from_bytes(parent_hash(algorithm, header), "big") <= zbit.target


# ------------------------------------------------------------------------------------------------ hashrate


def estimate_hashrate(notes: Iterable[Note], algorithm: str, seconds: int, window: Optional[Collection[bytes]] = None) -> Fraction:
    """(1/t) · Σ 2^256 / T_i over a miner's merged notes in the parent chain's ``algorithm``, each ``H`` once.

    ``window`` — the ids (raw header byte order) of the window's starting block and its descendants; when given,
    only notes whose header's previous-block field is one of them count.
    """
    if seconds <= 0:
        raise ValueError("t must be positive")
    seen: set[bytes] = set()
    total = Fraction(0)
    for n in notes:
        if n.record.algorithm != algorithm or n.h in seen:
            continue
        if window is not None and Proof.unpack(n.record.nonce).header[4:36] not in window:
            continue
        seen.add(n.h)
        total += Fraction(snp01.TWO_256, n.record.target)
    return total / seconds
