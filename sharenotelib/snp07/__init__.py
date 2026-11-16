"""SNP-07 Node Service Providers: templates, the client's job assembly and its normative checks.

* :class:`Template` and the other message types mirror ``snp07.proto`` (``from_proto`` reads a generated message).
* :func:`check_template` — client checks 1–4, naming the first :class:`TemplateCheck` that fails.
* :func:`build_job` → :class:`Job` — z-chain header, commitment, coinbase and merkle root for one identity, Z-bit
  and binding; ``Job.header`` / ``Job.note`` / ``Job.is_block``.
* :func:`max_zbit_for_bits` / :func:`clamp_zbit` — a client that chooses its own Z-bit may mine at one whose target
  is at least the parent target, so every block is also a share; an ask's or order's ``z`` is not clamped, and every
  header that clears ``bits`` is a block, share or not.
* :func:`check_time` — the header time rolls from the template's ``time`` up to ``time`` + 600 s;
  :func:`parse_block` / :func:`check_submission` — the NSP's checks of a ``BlockSubmission`` record (a
  :class:`Block`, share or not), which accept that range.
* :func:`call_metadata` — the NIP-98 ``authorization`` metadata of a call; :class:`TipTracker` follows
  ``ChainEvents``.

The generated gRPC stubs are ``sharenotelib.snp07.snp07_pb2`` and ``snp07_pb2_grpc`` (generated from
``snp07.proto``, a copy of ``snps/proto/snp07.proto``); they need the ``grpc`` extra (``grpcio``, ``protobuf``).
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Optional

from .. import snp02
from ..errors import SharenoteError
from ..nostr import authorization_header, http_auth_event
from ..snp01 import Check, Note, Record, ZBit
from ..snp02 import MARKER, Commitment, Proof, parse_coinbase

__all__ = [
    "SERVICE",
    "COMMITMENT_SIZE",
    "MIN_EXTRANONCE",
    "MAX_EXTRANONCE",
    "WorkRequest",
    "Template",
    "BlockSubmission",
    "ChainResult",
    "BlockResult",
    "ChainEventsRequest",
    "ChainEventType",
    "ChainEvent",
    "TemplateCheck",
    "TemplateRejected",
    "MAX_TIME_ROLL",
    "BitsTargetError",
    "TimeRollError",
    "MarkerError",
    "AuxRootMarkerError",
    "ExtranonceMarkerError",
    "SubmissionRejected",
    "max_zbit_for_bits",
    "clamp_zbit",
    "share_target",
    "HeaderOutcome",
    "classify_header",
    "check_time",
    "Block",
    "parse_block",
    "check_submission",
    "assemble_coinbase",
    "check_template",
    "Job",
    "build_job",
    "call_metadata",
    "TipTracker",
]

SERVICE = "snp07.v1.Templates"
COMMITMENT_SIZE = 44
MIN_EXTRANONCE, MAX_EXTRANONCE = 4, 16
MAX_TIME_ROLL = 600  # seconds past the template's time a client may roll the header time


# ------------------------------------------------------------------------------------------------ message types


@dataclass(frozen=True)
class WorkRequest:
    chain: str
    algorithm: str
    payout_script: bytes


@dataclass(frozen=True)
class Template:
    """A block template (``snp07.v1.Template``). Hashes are raw ``SHA-256d`` bytes; ``prev_block`` in raw order."""

    id: str
    announcement: str
    height: int
    version: int
    prev_block: bytes
    time: int
    bits: int
    version_mask: int
    clean: bool
    coinbase_head: bytes
    coinbase_middle: bytes
    coinbase_tail: bytes
    extranonce_size: int
    coinbase_branch: tuple[bytes, ...]
    tree_size: int
    merkle_nonce: int
    slot: int
    aux_branch: tuple[bytes, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "coinbase_branch", tuple(self.coinbase_branch))
        object.__setattr__(self, "aux_branch", tuple(self.aux_branch))

    @classmethod
    def from_proto(cls, m: Any) -> "Template":
        """From a generated ``snp07_pb2.Template`` (or anything with the same attributes)."""
        return cls(**{f: getattr(m, f) for f in cls.__dataclass_fields__})

    def to_proto(self, pb2: Any) -> Any:
        """To ``pb2.Template`` of the generated module ``pb2``."""
        return pb2.Template(**{f: getattr(self, f) for f in self.__dataclass_fields__})


@dataclass(frozen=True)
class BlockSubmission:
    template_id: str
    note: bytes


@dataclass(frozen=True)
class ChainResult:
    chain: str
    accepted: bool
    block: str = ""
    error: str = ""


@dataclass(frozen=True)
class BlockResult:
    block: str
    accepted: bool
    error: str = ""
    merged: tuple[ChainResult, ...] = ()


@dataclass(frozen=True)
class ChainEventsRequest:
    chain: str


class ChainEventType(IntEnum):
    TYPE_UNSPECIFIED = 0
    CONNECTED = 1
    DISCONNECTED = 2


@dataclass(frozen=True)
class ChainEvent:
    """A tip connected or disconnected; ``block`` and ``prev_block`` in display order (hex)."""

    type: ChainEventType
    height: int
    block: str
    prev_block: str


# ------------------------------------------------------------------------------------------------ client checks


class TemplateCheck(IntEnum):
    """Client checks, in order (SNP-07 §Client checks)."""

    PARSES = 1  # well-formed
    COMMITMENT = 2
    OUTPUTS = 3
    TIP = 4


class TemplateRejected(SharenoteError):
    def __init__(self, check: TemplateCheck, reason: str):
        super().__init__(f"check {int(check)}: {reason}")
        self.check = check
        self.reason = reason


class BitsTargetError(SharenoteError):
    """Compact bits whose target no Z-bit's target reaches: zero, negative, or above T(1z00) = 2^255."""


class TimeRollError(SharenoteError):
    """A header time outside the template's rolling range, ``time`` to ``time`` + 600 s."""


class MarkerError(SharenoteError):
    """A job input that puts a second FA BE 6D 6D in the coinbase: a note mined on it would fail SNP-02
    §Verification."""


class AuxRootMarkerError(MarkerError):
    """The aux root puts a second marker in the coinbase; another binding (or Z-bit) gives another root."""


class ExtranonceMarkerError(MarkerError):
    """The extra-nonce puts a second marker in the coinbase; skip that extra-nonce."""


class SubmissionRejected(SharenoteError):
    """A ``BlockSubmission`` note the NSP refuses (``INVALID_ARGUMENT``)."""


_MAX_ZBIT = ZBit(255, 99)


def max_zbit_for_bits(bits: int) -> ZBit:
    """The largest Z-bit whose target is at least the parent target of compact ``bits``: mining at it or below,
    every block is also a share (``1z00`` on regtest, bits ``0x207fffff``). SNP-07 §Blocks lets a client that chooses
    its own Z-bit lower it so; a job whose Z-bit is fixed — an ask's or an order's ``z`` — is not clamped, and every
    header that clears ``bits`` is still a block. Raises :class:`BitsTargetError` when no Z-bit reaches it."""
    t = snp02.bits_to_target(bits)
    if t <= 0:
        raise BitsTargetError("bits encode no positive target")
    z = 256 - t.bit_length() + (1 if t & (t - 1) == 0 else 0)  # T(z, 0) = 2^(256 - z)
    if z < 1:
        raise BitsTargetError("the parent target is above T(1z00) = 2^255")
    if z > 255:
        return _MAX_ZBIT
    return ZBit(z, max(c for c in range(100) if ZBit(z, c).target >= t))


def clamp_zbit(z: ZBit, bits: int) -> ZBit:
    """``z`` when its target is at least the parent target of ``bits``, else :func:`max_zbit_for_bits`: the Z-bit to
    mine at for a Z-bit the client chooses itself (never an ask's or order's ``z``)."""
    m = max_zbit_for_bits(bits)
    return m if z > m else z


def _block_target(bits: int) -> int:
    t = snp02.bits_to_target(bits)
    if t <= 0:
        raise BitsTargetError("bits encode no positive target")
    return t


def share_target(z: ZBit, bits: int) -> int:
    """A job's share target (SNP-07 §Blocks): the easier — the larger — of T(z) and the parent target of compact
    ``bits``. A client tests every header against both and keeps every header at or below it: a share, a block or
    both (:func:`classify_header`). Raises :class:`BitsTargetError` for bits that encode no target."""
    return max(z.target, _block_target(bits))


@dataclass(frozen=True)
class HeaderOutcome:
    """What one header of a job is (SNP-07 §Blocks): a share when its proof of work H is at most T(z), a block when
    H is at most the parent target of ``bits``, each independently."""

    share: bool
    block: bool

    @property
    def submit(self) -> bool:
        """The client MUST submit the header: every header that clears ``bits``, whatever the job's Z-bit — a block
        that is no share included."""
        return self.block


def classify_header(h: bytes, z: ZBit, bits: int) -> HeaderOutcome:
    """Test a header's proof of work ``h`` (32 bytes, big-endian) of a job of Z-bit ``z`` under compact ``bits``
    against both targets (SNP-07 §Blocks). Raises :class:`BitsTargetError` for bits that encode no target."""
    if len(h) != 32:
        raise ValueError("H is 32 bytes")
    hv = int.from_bytes(h, "big")
    return HeaderOutcome(hv <= z.target, hv <= _block_target(bits))


def check_time(t: Template, time: int) -> None:
    """A header time must lie in the template's rolling range, ``time`` to ``time`` + :data:`MAX_TIME_ROLL`: a client
    rolls only within it, and an NSP accepts every block within it. Raises :class:`TimeRollError`."""
    if not t.time <= time <= t.time + MAX_TIME_ROLL:
        raise TimeRollError("header time outside the template's rolling range (time to time + 600 s)")


@dataclass(frozen=True)
class Block:
    """A ``BlockSubmission``'s record as the NSP checks it (SNP-07 §Blocks): a merged record that passes SNP-02
    §Verification checks 1–3, its parent header, its proof-of-work hash ``h`` and its block ``id``. A client submits
    every header that clears ``bits``, whatever its job's Z-bit, so a block is a share — a note at its Z-bit — only
    when :attr:`share`."""

    record: Record
    raw: bytes
    header: bytes
    h: bytes  # the parent proof of work, big-endian
    id: bytes  # the parent block id, SHA-256d of the header, raw byte order

    @property
    def share(self) -> bool:
        """Whether ``H <= T(z)`` of the record's Z-bit: the block is also a share."""
        return int.from_bytes(self.h, "big") <= self.record.target

    @property
    def display_id(self) -> str:
        """The block id in display order (byte-reversed hex), as ``BlockResult.block`` gives it."""
        return self.id[::-1].hex()

    def note(self) -> Optional[Note]:
        """The block as a verified note, when it is also a share."""
        return Note(self.record, self.raw, self.h) if self.share else None


def parse_block(note: bytes) -> Block:
    """A ``BlockSubmission``'s record checked without its template: SNP-01 record checks 1–4 and SNP-02
    §Verification checks 1–3 in an ``-aux`` algorithm, ``H`` computed but not compared with the record's target. An
    NSP finds a block it already submitted by its ``id`` before it looks the template up: a repeated ``SubmitBlock``
    answers the block's earlier result, whether or not its template is still known. Raises
    :class:`SubmissionRejected`."""
    out = snp02.verify(note)
    structural = out.ok or (out.check is Check.WORK and out.step == "5.4")
    if not structural or out.record is None or out.raw is None or out.h is None:
        raise SubmissionRejected(f"not a merged record: {out.reason}")
    if out.record.algorithm not in snp02.AUX_ALGORITHMS:
        raise SubmissionRejected(f"not a merged record ({out.record.algorithm})")
    header = Proof.unpack(out.record.nonce).header
    return Block(out.record, out.raw, header, out.h, hashlib.sha256(hashlib.sha256(header).digest()).digest())


def check_submission(t: Template, note: bytes) -> Block:
    """The NSP's check of a ``BlockSubmission``'s record for the template ``t`` it names (SNP-07 §Blocks):
    :func:`parse_block`, its header clears ``t.bits``, and its header time lies in ``t``'s rolling range, where the
    NSP MUST accept a block. The record need not be a share: the NSP checks the parent's proof of work against
    ``bits``, not ``H <= T(z)``. Raises :class:`SubmissionRejected`; an unknown or expired template is the caller's
    lookup."""
    b = parse_block(note)
    if snp02.bits_to_target(t.bits) <= 0 or int.from_bytes(b.h, "big") > snp02.bits_to_target(t.bits):
        raise SubmissionRejected("the header does not clear bits")
    try:
        check_time(t, struct.unpack_from("<I", b.header, 68)[0])
    except TimeRollError as e:
        raise SubmissionRejected(str(e)) from None
    return b


def assemble_coinbase(t: Template, commitment: bytes, extranonce: bytes) -> bytes:
    """``coinbase_head ‖ commitment ‖ coinbase_middle ‖ extranonce ‖ coinbase_tail``."""
    if len(commitment) != COMMITMENT_SIZE or len(extranonce) != t.extranonce_size:
        raise ValueError("a 44-byte commitment and extranonce_size bytes of extra-nonce")
    return t.coinbase_head + commitment + t.coinbase_middle + extranonce + t.coinbase_tail


def _placeholder(t: Template) -> bytes:
    return Commitment(bytes(32), t.tree_size, t.merkle_nonce).encode()


def check_template(t: Template, accepted: str, fee_ppm: int, payout_script: bytes, tip: bytes) -> None:
    """Client checks 1–4. ``accepted`` is the event id of the NSP announcement version the client accepted for the
    stream — the one it subscribed under, or a newer version it has since accepted — and ``fee_ppm`` that version's
    ``fee`` (``snp03.Nsp.fee``); a template naming any other version is dropped at check 3, whatever it pays. ``tip`` is
    the tip the client knows, a ``ChainEvents`` block id in display order (``bytes.fromhex(TipTracker.tip)``) —
    ``prev_block`` is raw byte order, so check 4 compares it byte-reversed. Raises :class:`TemplateRejected`.

    Check 1 refuses ``bits`` that encode no target (:func:`snp02.bits_to_target` gives 0). The NSP's output is the at
    most one other non-zero output (not paying ``payout_script``; no NSP script is needed); it may be worth at most
    ``fee_ppm`` of the sum of all outputs (value · 10^6 ≤ total · fee). The outputs' values sum to at most 2^64 − 1,
    and a ``fee_ppm`` above 1000000 drops every template (check 3); a ``fee_ppm`` that is not a non-negative integer
    raises ``ValueError``.
    """
    # 1. it is well-formed: field sizes, bits with a target, the assembled coinbase parses, commitment and extra-nonce
    # in the first script
    if not MIN_EXTRANONCE <= t.extranonce_size <= MAX_EXTRANONCE:
        raise TemplateRejected(TemplateCheck.PARSES, "extranonce_size is 4 to 16")
    if snp02.bits_to_target(t.bits) <= 0:
        raise TemplateRejected(TemplateCheck.PARSES, "bits encode no target")
    if len(t.prev_block) != 32:
        raise TemplateRejected(TemplateCheck.PARSES, "prev_block is 32 bytes")
    for br in (t.coinbase_branch, t.aux_branch):
        if len(br) > snp02.MAX_BRANCH or any(len(x) != 32 for x in br):
            raise TemplateRejected(TemplateCheck.PARSES, "a branch is at most 30 hashes of 32 bytes")
    try:
        cb = parse_coinbase(assemble_coinbase(t, _placeholder(t), bytes(t.extranonce_size)))
    except snp02.CoinbaseError as e:
        raise TemplateRejected(TemplateCheck.PARSES, f"the assembled coinbase does not parse: {e}") from None
    first = cb.inputs[0]
    start, end = len(t.coinbase_head), len(t.coinbase_head) + COMMITMENT_SIZE + len(t.coinbase_middle) + t.extranonce_size
    if not first.script_offset <= start or end > first.script_offset + len(first.script):
        raise TemplateRejected(TemplateCheck.PARSES, "the commitment and extra-nonce are not in the first input's script")
    # 2. the commitment
    if cb.raw.count(MARKER) != 1:
        raise TemplateRejected(TemplateCheck.COMMITMENT, "FA BE 6D 6D occurs outside the commitment")
    h = len(t.aux_branch)
    if t.tree_size != 1 << h:
        raise TemplateRejected(TemplateCheck.COMMITMENT, "tree_size is not 2^len(aux_branch)")
    if t.slot != snp02.slot(t.merkle_nonce, h):
        raise TemplateRejected(TemplateCheck.COMMITMENT, "slot is not the z-chain's slot for merkle_nonce")
    # 3. the outputs
    if t.announcement != accepted:
        raise TemplateRejected(TemplateCheck.OUTPUTS, "the template names an announcement version not accepted for the stream")
    if isinstance(fee_ppm, bool) or not isinstance(fee_ppm, int) or fee_ppm < 0:
        raise ValueError("fee_ppm is a non-negative integer, parts per million")
    if fee_ppm > 1_000_000:
        raise TemplateRejected(TemplateCheck.OUTPUTS, "the accepted fee is above 1000000 parts per million")
    total = cb.total_value
    if total > 2**64 - 1:
        raise TemplateRejected(TemplateCheck.OUTPUTS, "the output values sum past 2^64 - 1")
    nsp = [o for o in cb.outputs if o.value and o.script != payout_script]
    if len(nsp) > 1:
        raise TemplateRejected(TemplateCheck.OUTPUTS, "pays more than the client and one NSP output")
    if nsp and nsp[0].value * 1_000_000 > total * fee_ppm:
        raise TemplateRejected(TemplateCheck.OUTPUTS, "the NSP output is above the announced fee")
    # 4. the tip: prev_block is raw byte order, the tip display order
    if t.prev_block[::-1] != bytes(tip):
        raise TemplateRejected(TemplateCheck.TIP, "prev_block is not the known tip")


# ------------------------------------------------------------------------------------------------ jobs


@dataclass(frozen=True)
class Job:
    """A template filled in for one identity, Z-bit and binding."""

    template: Template
    record: Record  # the z-chain header's fields (nonce empty)
    zchain_hash: bytes
    aux_root: bytes
    commitment: bytes
    extranonce: bytes
    coinbase: bytes
    merkle_root: bytes

    def header(self, nonce: int, time: Optional[int] = None, version: Optional[int] = None) -> bytes:
        """An 80-byte parent header; ``version`` may differ from the template's only in ``version_mask`` bits, and
        ``time`` (the template's by default) may roll from the template's time up to time + 600 s
        (:class:`TimeRollError` outside)."""
        t = self.template
        v = t.version if version is None else version
        if (v ^ t.version) & ~t.version_mask & 0xFFFFFFFF:
            raise ValueError("version rolls bits outside version_mask")
        if time is not None:
            check_time(t, time)
        return struct.pack("<i", v) + t.prev_block + self.merkle_root + struct.pack(
            "<III", t.time if time is None else time, t.bits, nonce
        )

    def proof(self, header: bytes) -> Proof:
        return Proof(header, self.coinbase, self.template.coinbase_branch, self.template.aux_branch, self.template.slot)

    def is_share(self, header: bytes) -> bool:
        return snp02.is_share(self.record.algorithm, header, self.record.zbit)

    def is_block(self, header: bytes) -> bool:
        """Whether the header clears the parent ``bits``: a block, share or not (SNP-07 §Blocks)."""
        return int.from_bytes(snp02.parent_hash(self.record.algorithm, header), "big") <= snp02.bits_to_target(self.template.bits)

    @property
    def share_target(self) -> int:
        """The job's share target: :func:`share_target` of its Z-bit and the template's ``bits``."""
        return share_target(self.record.zbit, self.template.bits)

    def merged(self, header: bytes) -> Record:
        """The merged record for any header of this job: a note when :meth:`is_share`, a block to submit when
        :meth:`is_block`."""
        return snp02.merged_note(self.record, self.proof(header))

    def note(self, header: bytes) -> Record:
        """The merged note of a share mined on this job."""
        if not self.is_share(header):
            raise ValueError("the header does not clear the note's target")
        return self.merged(header)

    def submission(self, header: bytes) -> BlockSubmission:
        """The ``BlockSubmission`` of a header that clears ``bits``, share or not: the client MUST submit every
        one, whatever the job's Z-bit (SNP-07 §Blocks)."""
        if not self.is_block(header):
            raise ValueError("the header does not clear bits")
        return BlockSubmission(self.template.id, self.merged(header).encode())


def build_job(t: Template, identity: bytes, zbit: ZBit, binding: bytes, algorithm: str, extranonce: bytes) -> Job:
    """Build the z-chain header, climb ``aux_branch`` with ``slot`` to the root, write the commitment, assemble the
    coinbase with ``extranonce`` and get the merkle root (SNP-07 §Building a job). ``t`` must have passed
    :func:`check_template`. Raises :class:`AuxRootMarkerError` or :class:`ExtranonceMarkerError` when the root or
    the extra-nonce puts a second FA BE 6D 6D in the coinbase."""
    if algorithm not in snp02.AUX_ALGORITHMS:
        raise ValueError("a job is mined in an -aux algorithm")
    rec = Record(algorithm, identity, zbit, binding)
    zh = snp02.zchain_hash(rec)
    root = snp02.branch_root(zh, t.aux_branch, t.slot)
    commitment = Commitment(root, t.tree_size, t.merkle_nonce).encode()
    # A marker overlapping the root starts after the commitment marker's first byte and ends before the root's end + 3.
    if MARKER in (commitment + t.coinbase_middle)[1 : 4 + 32 + 3]:
        raise AuxRootMarkerError("the aux root puts a second FA BE 6D 6D in the coinbase")
    cb = assemble_coinbase(t, commitment, extranonce)
    at = len(t.coinbase_head) + COMMITMENT_SIZE + len(t.coinbase_middle)
    if MARKER in cb[max(at - 3, 0) : at + len(extranonce) + 3]:
        raise ExtranonceMarkerError("the extra-nonce puts a second FA BE 6D 6D in the coinbase")
    mr = snp02.branch_root(hashlib.sha256(hashlib.sha256(cb).digest()).digest(), t.coinbase_branch, 0)
    return Job(t, rec, zh, root, commitment, extranonce, cb, mr)


# ------------------------------------------------------------------------------------------------ auth, tip


def call_metadata(sk: "int | bytes", url: str, method: str, created_at: int, message: Optional[bytes] = None) -> tuple[str, str]:
    """``("authorization", "Nostr <base64>")`` for ``<url>/snp07.v1.Templates/<method>``; ``message`` (the
    deterministic protobuf serialization of the ``WorkRequest`` or ``BlockSubmission``) adds NIP-98's ``payload``
    tag."""
    ev = http_auth_event(sk, f"{url}/{SERVICE}/{method}", "POST", created_at, payload=message)
    return ("authorization", authorization_header(ev))


@dataclass
class TipTracker:
    """The client's tip from ``ChainEvents``: connected sets it, disconnecting the tip falls back to its parent."""

    tip: Optional[str] = None  # display order
    height: Optional[int] = None

    def apply(self, ev: ChainEvent) -> None:
        if ev.type is ChainEventType.CONNECTED:
            self.tip, self.height = ev.block, ev.height
        elif ev.type is ChainEventType.DISCONNECTED and ev.block == self.tip:
            self.tip, self.height = ev.prev_block, ev.height - 1

    @property
    def tip_raw(self) -> Optional[bytes]:
        """The tip in raw byte order, as a template's ``prev_block``."""
        return bytes.fromhex(self.tip)[::-1] if self.tip else None
