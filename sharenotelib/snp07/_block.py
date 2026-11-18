"""SNP-07 §Blocks: the chains a header clears, the submission a client sends, and the NSP's block check (B-5),
separate from the note check."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Optional, Sequence

from .. import types
from ..snp01 import sha256d
from ..snp02 import Commitment, bits_to_target, branch_root, parent_hash
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._check import aux_root
from ._errors import AuxChainError, BranchHashError, BranchLengthError, ParentChainError, Snp07Error
from ._job import Job
from ._refusal import CODES, Refusal
from ._template import (
    COMMITMENT_SIZE,
    HEADER_SIZE,
    AuxCommit,
    Template,
    _branch,
    header_bits,
    header_merkle_root,
    header_prev_block,
    header_time,
    header_version,
)

__all__ = [
    "MAX_SUBMISSION",
    "REASON_AUX_ROOT_MISMATCH",
    "REASON_NOT_DELIVERED",
    "REASON_UNTRACKED",
    "REASON_NODE_REJECTED",
    "REASON_CODES",
    "reason_known",
    "submission_digest_of",
    "ChainBlock",
    "cleared",
    "submission",
    "BlockCheck",
    "check_submission_size",
    "check_block",
    "submission_digest",
    "submission_bytes",
    "SubmissionFormError",
    "read_submission",
    "is_canonical_submission",
    "MAX_SUBMISSION_AUX",
    "MAX_SUBMISSION_BRANCH",
    "canonical_submission_wire",
]

MAX_SUBMISSION = 64 << 10
"""The largest SubmitBlock request, in bytes (step 1)."""
# The reason codes of ChainResult.reason and BlockState.reason (SNP-07 §Verdicts): a closed, append-only list — never
# node text, which BlockState.node_text carries. A reason outside it is shown as unknown.
REASON_AUX_ROOT_MISMATCH = "aux-root-mismatch"
"""An aux chain whose part of a submission failed its check."""
REASON_NOT_DELIVERED = "not-delivered"
"""The NSP never delivered the block: shown as "not sent by the NSP", never as a lost race."""
REASON_UNTRACKED = "untracked"
"""The NSP stopped following the block; the state is its last known."""
REASON_NODE_REJECTED = "node-rejected"
"""The nodes marked it invalid, or one replied with a rejection (node_text)."""
REASON_CODES = (REASON_AUX_ROOT_MISMATCH, REASON_NOT_DELIVERED, REASON_UNTRACKED, REASON_NODE_REJECTED,
                "block-malformed", "coinbase-mismatch")
"""The v1 reason list: the four reasons and the two signed refusal codes."""


def reason_known(r: str) -> bool:
    """Whether ``r`` is "" or a v1 reason code."""
    return r == "" or r in REASON_CODES


@dataclass(frozen=True)
class ChainBlock:
    """One chain whose target a header cleared: its block hash (raw order), its height and, for an aux chain whose
    check failed, the reason it is rejected ("" or :data:`REASON_AUX_ROOT_MISMATCH`)."""

    chain: str
    block: bytes
    height: int
    reason: str = ""


def _clears(h: int, bits: int) -> bool:
    t = bits_to_target(bits)
    return t > 0 and h <= t


def cleared(t: Template, alg: str, header: bytes,
            registry: Optional[types.Registry] = None) -> tuple[bytes, list[ChainBlock]]:
    """The proof of work of ``header`` under the group's SNP-02 algorithm (big-endian, as H) and the chains of ``t``
    whose target it clears — parent first, then the aux chains in the template's order (a client tests every header
    against every chain)."""
    reg = registry or types.default()
    pw = parent_hash(alg, header)
    h = int.from_bytes(pw, "big")
    out: list[ChainBlock] = []
    if _clears(h, t.bits) and header_bits(header) == t.bits:
        c = reg.lookup(t.chain)
        if c is None:
            raise ParentChainError(f"the parent chain is not in the registry: {t.chain}")
        out.append(ChainBlock(t.chain, c.block_hash(header), t.height))
    for a in t.aux:
        if not _clears(h, header_bits(a.header)):
            continue
        c = reg.lookup(a.chain)
        if c is None:
            raise AuxChainError(f"an aux chain not in the registry: {a.chain}")
        out.append(ChainBlock(a.chain, c.block_hash(a.header), a.height))
    return pw, out


def submission(job: Job, group: str, coinbase: bytes, header: bytes) -> pb.BlockSubmission:
    """The BlockSubmission for a header found on ``job`` with ``coinbase``: every field of SNP-07 §Blocks, the
    template's AuxCommits in full. The client stores it and sends the same message on every resubmission."""
    t = job.template
    return pb.BlockSubmission(
        template_id=t.id, group=group, token=t.token, announcement=t.announcement, header=header, coinbase=coinbase,
        coinbase_branch=list(t.coinbase_branch), handle=t.handle, zchain_leaf=job.zchain_hash,
        aux=[a.proto() for a in t.aux],
    )


@dataclass(frozen=True)
class BlockCheck:
    """The outcome of an NSP's check of a submission: the proof of work and every chain whose target it clears,
    each to submit unless its reason is set."""

    pow: bytes
    chains: tuple[ChainBlock, ...]

    def submit(self) -> list[ChainBlock]:
        """The chains to submit to their nodes: those cleared whose check passed."""
        return [c for c in self.chains if not c.reason]


def check_submission_size(n: int) -> Optional[Refusal]:
    """Step 1: a request of more than 64 KiB is refused before it is parsed."""
    if n > MAX_SUBMISSION:
        return Refusal(CODES.BLOCK_MALFORMED, "submission larger than 64 KiB")
    return None


def _coinbase_matches(t: Template, cb: bytes) -> bool:
    if len(cb) != t.coinbase_len:
        return False
    commit = Commitment(bytes(32), t.tree.tree_size & 0xFFFFFFFF, t.tree.merkle_nonce & 0xFFFFFFFF).encode()
    ca, ea = t.commit_at, t.extra_at
    return (cb[:ca] == t.coinbase_head and cb[ca:ca + 4] == commit[:4]
            and cb[ca + 36:ca + COMMITMENT_SIZE] == commit[36:]
            and cb[ca + COMMITMENT_SIZE:ea] == t.coinbase_middle and cb[ea + t.extranonce_size:] == t.coinbase_tail)


def _submitted_aux(sent: Sequence[pb.AuxCommit], want: Optional[AuxCommit]) -> bool:
    """Whether the submission's AuxCommits for ``want``'s chain are exactly one, equal field for field."""
    if want is None or len(sent) != 1:
        return False
    try:
        return AuxCommit.from_proto(sent[0]) == want
    except Snp07Error:
        return False


def _check_parent(t: Template, hdr: bytes, branch_hashes: Sequence[bytes], cb: bytes) -> Optional[tuple[str, str]]:
    """Step 4's parent part (SNP-07 §Blocks): the header's version within version_mask of ``t``'s, its time within the
    rolling range, its prev_block ``t``'s, the coinbase and branch reaching the header's merkle root
    (block-malformed); the branch ``t``'s and the coinbase ``t``'s byte for byte except the aux root and the
    extra-nonce (coinbase-mismatch). Returns (code, message), None when the parent part passes."""
    if ((header_version(hdr) ^ t.version) & 0xFFFFFFFF) & ~t.version_mask:
        return CODES.BLOCK_MALFORMED, "header version outside version_mask"
    if not t.time <= header_time(hdr) <= t.time + 600:
        return CODES.BLOCK_MALFORMED, "header time outside the rolling range"
    if header_prev_block(hdr) != t.prev_block:
        return CODES.BLOCK_MALFORMED, "header prev_block is not the template's"
    try:
        br = _branch(branch_hashes)
    except (BranchLengthError, BranchHashError) as e:
        return CODES.BLOCK_MALFORMED, str(e)
    if branch_root(sha256d(cb), br, 0) != header_merkle_root(hdr):
        return CODES.BLOCK_MALFORMED, "coinbase and branch do not reach the header's merkle root"
    if br != t.coinbase_branch or not _coinbase_matches(t, cb):
        return CODES.COINBASE_MISMATCH, "coinbase differs from the template's"
    return None


def check_block(t: Template, alg: str, m: pb.BlockSubmission,
                registry: Optional[types.Registry] = None) -> tuple[BlockCheck, Optional[Refusal]]:
    """The NSP's block check (steps 3–4, B-5) of a submission ``m`` for the template ``t`` it holds, under the group's
    SNP-02 algorithm ``alg``, after the size check and the template lookup. A pure function:

    - header 80 bytes and zchain_leaf 32 (else block-malformed, before the proof of work, not signable); token,
      announcement and id ``t``'s (else template-unknown);
    - proof of work against ``t``'s chains: the header's bits ``t``'s, and no target cleared ⇒ target-not-met;
    - then (signable refusals) version within version_mask, time within the rolling range, prev_block ``t``'s, coinbase
      and branch reaching the merkle root (block-malformed); the branch ``t``'s and the coinbase ``t``'s byte for byte
      except the aux root and the extra-nonce (coinbase-mismatch);
    - each aux chain cleared: the aux root from zchain_leaf equals the commitment's and the submitted AuxCommit equals
      ``t``'s, else that chain alone gets :data:`REASON_AUX_ROOT_MISMATCH`.
    """
    reg = registry or types.default()
    empty = BlockCheck(b"", ())
    if len(m.header) != HEADER_SIZE or len(m.zchain_leaf) != 32:
        return empty, Refusal(CODES.BLOCK_MALFORMED, "header or zchain_leaf of the wrong size")
    if m.token != t.token or m.announcement != t.announcement or m.template_id != t.id:
        return empty, Refusal(CODES.TEMPLATE_UNKNOWN, "token, announcement or id not the template's")
    hdr = bytes(m.header)
    if header_bits(hdr) != t.bits:
        return empty, Refusal(CODES.TARGET_NOT_MET, "the header's bits are not the template's")
    try:
        pw, chains = cleared(t, alg, hdr, reg)
    except (Snp07Error, types.TypesError, KeyError, ValueError) as e:
        return empty, Refusal(CODES.BLOCK_MALFORMED, str(e))
    if not chains:
        return empty, Refusal(CODES.TARGET_NOT_MET, "the header clears no chain's target")
    bc = BlockCheck(pw, tuple(chains))

    def after(code: str, msg: str) -> tuple[BlockCheck, Optional[Refusal]]:
        return bc, Refusal(code, msg, after_pow=True)

    cb = bytes(m.coinbase)
    bad = _check_parent(t, hdr, m.coinbase_branch, cb)
    if bad is not None:
        return after(*bad)
    try:
        root: Optional[bytes] = aux_root(reg, t.tree, t.aux, bytes(m.zchain_leaf))
    except Snp07Error:
        root = None
    ca = t.commit_at
    committed = cb[ca + 4:ca + 36][::-1]
    root_ok = root is not None and root == committed
    out = []
    sent: Optional[dict[str, list[pb.AuxCommit]]] = None  # the submission's AuxCommits by chain, indexed once (P3F5-6)
    for c in bc.chains:
        if c.chain != t.chain:
            if sent is None:
                sent = {}
                for a in m.aux:
                    sent.setdefault(a.chain, []).append(a)
            if not root_ok or not _submitted_aux(sent.get(c.chain, ()), t.aux_of(c.chain)):
                c = replace(c, reason=REASON_AUX_ROOT_MISMATCH)
        out.append(c)
    return BlockCheck(pw, tuple(out)), None


def submission_digest_of(received: bytes) -> bytes:
    """SHA-256 of a submission's bytes as received: with the block id, the key an NSP dedupes submissions by; it costs
    no re-encoding on the submit path."""
    return hashlib.sha256(received).digest()


def submission_digest(m: pb.BlockSubmission) -> bytes:
    """SHA-256 of a submission's canonical protobuf (:func:`submission_bytes`) — the bytes :class:`Client` sends — for
    a client that holds the message, not the bytes."""
    return hashlib.sha256(submission_bytes(m)).digest()


class SubmissionFormError(Snp07Error):
    """A submission whose bytes are not the canonical protobuf of the BlockSubmission they decode to (P3F4-1): the
    NSP refuses it block-malformed at step 1 (a refusal code, not an error code: go-sharenote ``ErrSubmissionForm``
    has none)."""


def submission_bytes(m: pb.BlockSubmission) -> bytes:
    """The one encoding of a submission an NSP takes (SNP-07 §Blocks step 1, P3F4-1): its canonical protobuf
    (:func:`canonical`). A message carrying an unknown field has none (:class:`SubmissionFormError`)."""
    from ._adjust import canonical
    from ._errors import AdjustBodyError

    try:
        return canonical(m)
    except AdjustBodyError:
        raise SubmissionFormError("a submission with an unknown field has no canonical bytes") from None


def is_canonical_submission(m: pb.BlockSubmission, raw: bytes) -> bool:
    """Whether ``raw``, the bytes ``m`` was decoded from, are ``m``'s canonical protobuf (step 1): what a server that
    already decoded the request checks, without parsing it again."""
    try:
        return submission_bytes(m) == bytes(raw)
    except SubmissionFormError:
        return False


def read_submission(raw: bytes) -> tuple[Optional[pb.BlockSubmission], Optional[Refusal]]:
    """Step 1 of the NSP's block check on the bytes as received — the protobuf message inside the gRPC frame,
    uncompressed, binary codec (SNP-07 §Blocks, P3F4-1; go-sharenote ``ReadSubmission``): at most MAX_SUBMISSION
    bytes, a BlockSubmission, and byte for byte that message's canonical protobuf — every field once and in number
    order, minimal varints, no default value written, no unknown field or group at any depth — and its lists within
    MAX_SUBMISSION_AUX and MAX_SUBMISSION_BRANCH (P3F5-6). Anything else is block-malformed, before the proof of work,
    so never signed: each submission has exactly one parse, the one every reader of a report re-runs. The form is
    checked on the wire before any message is built (:func:`canonical_submission_wire`), so 64 KiB of empty
    AuxCommits costs one short scan, not 32 768 messages; Python's parser alone reads some non-canonical bytes (an
    overlong varint, a field written twice) that Go's and JS's refuse (P3R4-ATT-01/04), and the wire pass refuses them
    all alike."""
    big = check_submission_size(len(raw))
    if big is not None:
        return None, big
    m = _parse_submission(raw)
    if m is None:
        return None, Refusal(CODES.BLOCK_MALFORMED, "submission is not a canonical BlockSubmission")
    return m, None


def _parse_submission(raw: bytes) -> Optional[pb.BlockSubmission]:
    """``raw`` as a BlockSubmission when it is that message's canonical protobuf, else None."""
    from google.protobuf.message import DecodeError

    raw = bytes(raw)
    if not canonical_submission_wire(raw):
        return None
    m = pb.BlockSubmission()
    try:
        m.ParseFromString(raw)
    except (DecodeError, ValueError, RecursionError):
        return None
    return m


MAX_SUBMISSION_AUX = 255
"""The most ``BlockSubmission.aux`` entries (SNP-07 §Blocks step 1, P3F5-6): a CheckedTemplate's own bound, so a
submission past it can never match its template. Counted on the wire before any message is built."""
MAX_SUBMISSION_BRANCH = 30
"""The most hashes in ``BlockSubmission.coinbase_branch`` and in each ``AuxCommit.coinbase_branch`` (P3F5-6)."""

_T_BYTES, _T_STRING, _T_MESSAGE = 12, 9, 11
_T_UINT64, _T_UINT32, _T_INT32, _T_ENUM, _T_BOOL = 4, 13, 5, 14, 8
_VARINT_KINDS = frozenset((_T_UINT64, _T_UINT32, _T_INT32, _T_ENUM, _T_BOOL))
_LEN_KINDS = frozenset((_T_BYTES, _T_STRING, _T_MESSAGE))
# A wire table per message: field number -> (kind, repeated, nested table, list cap or 0).
_WireTable = dict[int, tuple[int, bool, Optional[dict], int]]


def _wire_table(d: object, caps: dict[str, int]) -> _WireTable:
    out: _WireTable = {}
    for f in d.fields:  # type: ignore[attr-defined]
        nested = _wire_table(f.message_type, caps) if f.type == _T_MESSAGE else None
        out[f.number] = (f.type, f.is_repeated, nested, caps.get(f.full_name, 0))
    return out


_SUBMISSION_WIRE = _wire_table(pb.BlockSubmission.DESCRIPTOR, {
    pb.BlockSubmission.DESCRIPTOR.fields_by_name["aux"].full_name: MAX_SUBMISSION_AUX,
    pb.BlockSubmission.DESCRIPTOR.fields_by_name["coinbase_branch"].full_name: MAX_SUBMISSION_BRANCH,
    pb.AuxCommit.DESCRIPTOR.fields_by_name["coinbase_branch"].full_name: MAX_SUBMISSION_BRANCH,
})
_MAX_WIRE_DEPTH = 4  # a BlockSubmission holds AuxCommits, which hold nothing


def _varint(b: bytes, i: int, end: int) -> tuple[int, int]:
    """A minimal varint at ``b[i:end]`` as protowire reads one (at most 10 bytes, the 10th at most 1): (value, next
    index), or (-1, -1) when it is truncated, overlong or past 64 bits."""
    v = shift = 0
    j = i
    while j < end and j - i < 10:
        c = b[j]
        j += 1
        if j - i == 10 and c > 1:
            return -1, -1
        v |= (c & 0x7F) << shift
        shift += 7
        if c < 0x80:
            if j - i > 1 and c == 0:  # a trailing zero group: not minimal
                return -1, -1
            return v, j
    return -1, -1


def _canonical_wire(b: bytes, i: int, end: int, table: _WireTable, depth: int) -> bool:
    if depth > _MAX_WIRE_DEPTH:
        return False
    prev = count = 0
    while i < end:
        tag, i = _varint(b, i, end)
        if tag < 0:
            return False
        num, typ = tag >> 3, tag & 7
        f = table.get(num)
        if num == 0 or f is None or num < prev:
            return False
        kind, repeated, nested, cap = f
        if num == prev:
            if not repeated:
                return False
            count += 1
        else:
            prev, count = num, 1
        if cap and count > cap:
            return False
        if kind in _LEN_KINDS:
            n, i = _varint(b, i, end)
            if typ != 2 or n < 0 or n > end - i:
                return False
            j = i + n
            if kind == _T_MESSAGE:
                assert nested is not None
                if not _canonical_wire(b, i, j, nested, depth + 1):
                    return False
            elif not repeated and n == 0:  # a default written
                return False
            elif kind == _T_STRING:
                try:
                    b[i:j].decode("utf-8")
                except UnicodeDecodeError:
                    return False
            i = j
        elif kind in _VARINT_KINDS:
            v, i = _varint(b, i, end)
            if typ != 0 or repeated or v <= 0:  # v == 0: a default written
                return False
            x = v - (1 << 64) if v >= 1 << 63 else v
            if (kind == _T_UINT32 and v > 0xFFFFFFFF or kind in (_T_INT32, _T_ENUM) and not -(1 << 31) <= x < 1 << 31
                    or kind == _T_BOOL and v != 1):
                return False  # a value the decoder reads as another, which re-encodes differently
        else:
            return False
    return True


def canonical_submission_wire(raw: bytes) -> bool:
    """Step 1's form check on the bytes as received (SNP-07 §Blocks, P3F4-1, P3F5-6; go-sharenote
    ``CanonicalSubmissionWire``), in one linear pass over the wire that builds no message: every field known, in
    number order and once (a repeated field's entries together), each tag, length and varint minimal, no default value
    written, every string valid UTF-8, each nested AuxCommit canonical in turn, and the list bounds
    (MAX_SUBMISSION_AUX, MAX_SUBMISSION_BRANCH). It accepts exactly the bytes that are the canonical protobuf of the
    BlockSubmission they decode to (:func:`is_canonical_submission`, its oracle) and are within the bounds."""
    b = bytes(raw)
    return _canonical_wire(b, 0, len(b), _SUBMISSION_WIRE, 0)
