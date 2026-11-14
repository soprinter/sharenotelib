"""SNP-07 Node Service Providers: templates, the client's job assembly and its normative checks.

* :class:`Template` and the other message types mirror ``snp07.proto`` (``from_proto`` reads a generated message).
* :func:`check_template` — client checks 1–4, naming the first :class:`TemplateCheck` that fails.
* :func:`build_job` → :class:`Job` — z-chain header, commitment, coinbase and merkle root for one identity, Z-bit
  and binding; ``Job.header`` / ``Job.note`` / ``Job.is_block``.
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
from typing import Any, Mapping, Optional

from .. import snp02
from ..errors import SharenoteError
from ..nostr import authorization_header, http_auth_event
from ..snp01 import Record, ZBit
from ..snp02 import MARKER, Commitment, Proof, parse_coinbase
from ..snp03 import Nsp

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


def assemble_coinbase(t: Template, commitment: bytes, extranonce: bytes) -> bytes:
    """``coinbase_head ‖ commitment ‖ coinbase_middle ‖ extranonce ‖ coinbase_tail``."""
    if len(commitment) != COMMITMENT_SIZE or len(extranonce) != t.extranonce_size:
        raise ValueError("a 44-byte commitment and extranonce_size bytes of extra-nonce")
    return t.coinbase_head + commitment + t.coinbase_middle + extranonce + t.coinbase_tail


def _placeholder(t: Template) -> bytes:
    return Commitment(bytes(32), t.tree_size, t.merkle_nonce).encode()


def check_template(t: Template, announcements: Mapping[str, Nsp], payout_script: bytes, tip: bytes) -> None:
    """Client checks 1–4. ``announcements`` maps event ids to the NSP's announcement versions (``t.announcement``
    must be one); ``tip`` is the tip the client knows, a ``ChainEvents`` block id in display order
    (``bytes.fromhex(TipTracker.tip)``) — ``prev_block`` is raw byte order, so check 4 compares it byte-reversed.
    Raises :class:`TemplateRejected`.

    The NSP's output is the at most one other non-zero output (not paying ``payout_script``; no NSP script is
    needed); it may be worth at most ``fee`` ppm of the sum of all outputs (value · 10^6 ≤ total · fee).
    """
    # 1. it is well-formed: field sizes, the assembled coinbase parses, commitment and extra-nonce in the first script
    if not MIN_EXTRANONCE <= t.extranonce_size <= MAX_EXTRANONCE:
        raise TemplateRejected(TemplateCheck.PARSES, "extranonce_size is 4 to 16")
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
    ann = announcements.get(t.announcement)
    if ann is None:
        raise TemplateRejected(TemplateCheck.OUTPUTS, "the announcement version named is unknown")
    total = cb.total_value
    nsp = [o for o in cb.outputs if o.value and o.script != payout_script]
    if len(nsp) > 1:
        raise TemplateRejected(TemplateCheck.OUTPUTS, "pays more than the client and one NSP output")
    if nsp and nsp[0].value * 1_000_000 > total * ann.fee:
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
        """An 80-byte parent header; ``version`` may differ from the template's only in ``version_mask`` bits."""
        t = self.template
        v = t.version if version is None else version
        if (v ^ t.version) & ~t.version_mask & 0xFFFFFFFF:
            raise ValueError("version rolls bits outside version_mask")
        return struct.pack("<i", v) + t.prev_block + self.merkle_root + struct.pack(
            "<III", t.time if time is None else time, t.bits, nonce
        )

    def proof(self, header: bytes) -> Proof:
        return Proof(header, self.coinbase, self.template.coinbase_branch, self.template.aux_branch, self.template.slot)

    def is_share(self, header: bytes) -> bool:
        return snp02.is_share(self.record.algorithm, header, self.record.zbit)

    def is_block(self, header: bytes) -> bool:
        """A share whose header also clears the parent ``bits``."""
        return int.from_bytes(snp02.parent_hash(self.record.algorithm, header), "big") <= snp02.bits_to_target(self.template.bits)

    def note(self, header: bytes) -> Record:
        """The merged note of a share mined on this job."""
        if not self.is_share(header):
            raise ValueError("the header does not clear the note's target")
        return snp02.merged_note(self.record, self.proof(header))

    def submission(self, header: bytes) -> BlockSubmission:
        if not self.is_block(header):
            raise ValueError("the header does not clear bits")
        return BlockSubmission(self.template.id, self.note(header).encode())


def build_job(t: Template, identity: bytes, zbit: ZBit, binding: bytes, algorithm: str, extranonce: bytes) -> Job:
    """Build the z-chain header, climb ``aux_branch`` with ``slot`` to the root, write the commitment, assemble the
    coinbase with ``extranonce`` and get the merkle root (SNP-07 §Building a job)."""
    if algorithm not in snp02.AUX_ALGORITHMS:
        raise ValueError("a job is mined in an -aux algorithm")
    rec = Record(algorithm, identity, zbit, binding)
    zh = snp02.zchain_hash(rec)
    root = snp02.branch_root(zh, t.aux_branch, t.slot)
    commitment = Commitment(root, t.tree_size, t.merkle_nonce).encode()
    cb = assemble_coinbase(t, commitment, extranonce)
    if parse_coinbase(cb).first_script.count(MARKER) != 1:
        raise ValueError("this extra-nonce or root repeats FA BE 6D 6D; choose another extra-nonce")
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
