"""SNP-07 §Receipts: a receipt body's canonical encoding, its BIP-340 signature by the NSP's receipt key, its
validity against the keys the NSP's versions list, and whether it names a client's submission."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional, Sequence

from google.protobuf.message import Message
from google.protobuf.unknown_fields import UnknownFieldSet

from .. import secp256k1
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._block import ChainBlock, _receipt_v1_reason
from ._errors import (FalseRefusalError, ReceiptKeyError, ReceiptOtherError, ReceiptShapeError, ReceiptSigError,
                      ReceiptTimeError, ReceiptVersionError)
from ._falserefusal import refusal_reason

__all__ = [
    "RECEIPT_TAG",
    "MAX_INSTANCE_ID",
    "receipt_bytes",
    "receipt_digest",
    "sign_receipt",
    "ReceiptSigner",
    "RECEIPT_SLACK",
    "AnnouncedVersion",
    "receipt_key_listed",
    "verify_receipt",
    "Submitted",
    "receipt_names",
    "answer_counts",
]

RECEIPT_TAG = b"snp07-receipt-v1"
"""The v1 receipt encoding's domain tag; ``SubmitReceipt.tag`` ``""`` names it too. Any other tag is a newer encoding
this reader does not know (:class:`ReceiptVersionError`, ``unknown-version``)."""
MAX_INSTANCE_ID = 64
_U16 = 0xFFFF
_U64 = (1 << 64) - 1

RECEIPT_SLACK = 2000
"""How far a receipt's received_at may lie outside the client's own send-to-answer window, in ms, after its clock
offset (SNP-07 §Receipts, counts for a submission)."""


def _has_unknown(m: Message) -> bool:
    return len(UnknownFieldSet(m)) > 0


_V1_STATE_MIN, _V1_STATE_MAX = 0, 6  # the v1 States, frozen: STATE_UNSPECIFIED (0) … STATE_ORPHANED (6) (P3F6-7)


def receipt_bytes(b: Optional[pb.ReceiptBody]) -> bytes:
    """A receipt body's canonical encoding: the domain tag, then each field in number order — strings and
    template_id as u16 length + bytes, keys and digests (template_digest and submission_digest included, after journal_seq) as 32 bytes,
    integers as big-endian u64, chains as a u16 count then each chain, sorted by its chain bytes. Raises
    :class:`ReceiptShapeError` for a body without one.

    The body never gains a field under RECEIPT_TAG: one carrying an unknown field, at any depth, has no v1 encoding
    and is refused, and so is a chain whose state is not a v1 State (0–6) or whose reason is neither empty nor a v1
    reason code (P3F5-9): a value a feature adds comes under a new tag, never inside a v1 receipt. A chain's state is
    its enum number as an int32 sign-extended to 64 bits."""
    if b is None or _has_unknown(b):
        raise ReceiptShapeError("no receipt body, or one with an unknown field")
    if any(_has_unknown(c) for c in b.chains):
        raise ReceiptShapeError("a chain result with an unknown field")
    if any(not _V1_STATE_MIN <= c.state <= _V1_STATE_MAX or not _receipt_v1_reason(c.reason) for c in b.chains):
        raise ReceiptShapeError("a chain state or reason not of snp07-receipt-v1")
    out = bytearray(RECEIPT_TAG)

    def string(s: bytes) -> None:
        if len(s) > _U16:
            raise ReceiptShapeError("a field longer than 65535 bytes")
        out.extend(len(s).to_bytes(2, "big"))
        out.extend(s)

    def fixed(s: bytes) -> None:
        if len(s) != 32:
            raise ReceiptShapeError("a key or digest is not 32 bytes")
        out.extend(s)

    def u64(n: int) -> None:
        out.extend(n.to_bytes(8, "big"))

    instance = b.instance_id.encode()
    if len(instance) > MAX_INSTANCE_ID:
        raise ReceiptShapeError("instance_id longer than 64 bytes")
    string(instance)
    fixed(b.receipt_pubkey)
    fixed(b.announcer)
    string(b.group.encode())
    fixed(b.submitter)
    string(b.template_id)
    fixed(b.token_digest)
    u64(b.received_at)
    chains = sorted(b.chains, key=lambda c: c.chain.encode())
    if len(chains) > _U16:
        raise ReceiptShapeError("more than 65535 chains")
    out.extend(len(chains).to_bytes(2, "big"))
    for i, c in enumerate(chains):
        if i > 0 and chains[i - 1].chain == c.chain:
            raise ReceiptShapeError("a chain listed twice")
        string(c.chain.encode())
        fixed(c.block)
        u64(c.height)
        u64(c.state & 0xFFFFFFFFFFFFFFFF)
        string(c.reason.encode())
        u64(1 if c.delivered else 0)
        u64(c.tip_height)
    u64(b.journal_seq)
    fixed(b.template_digest)
    fixed(b.submission_digest)
    return bytes(out)


def receipt_digest(b: Optional[pb.ReceiptBody]) -> bytes:
    """SHA-256 of :func:`receipt_bytes`: what the signature signs."""
    return hashlib.sha256(receipt_bytes(b)).digest()


class ReceiptSigner:
    """Signs receipts with one receipt key, its x-only public key derived once (BIP-340 over :func:`receipt_digest`)."""

    def __init__(self, sk: "int | bytes") -> None:
        self._sk = sk
        self.pubkey = secp256k1.xonly_public_key(sk)
        """The signer's x-only key: what ReceiptBody.receipt_pubkey carries."""

    def sign(self, body: pb.ReceiptBody, aux: Optional[bytes] = None) -> pb.SubmitReceipt:
        """Sign ``body``; body.receipt_pubkey must be the signer's key."""
        if body.receipt_pubkey != self.pubkey:
            raise ReceiptShapeError("receipt_pubkey is not the signing key's")
        sig = secp256k1.sign(self._sk, receipt_digest(body), aux)
        r = pb.SubmitReceipt(sig=sig)
        r.body.CopyFrom(body)
        return r


def sign_receipt(body: pb.ReceiptBody, sk: "int | bytes", aux: Optional[bytes] = None) -> pb.SubmitReceipt:
    """Sign ``body`` with the receipt key ``sk``: ``ReceiptSigner(sk).sign(body, aux)``, for a single receipt."""
    return ReceiptSigner(sk).sign(body, aux)


@dataclass(frozen=True)
class AnnouncedVersion:
    """One kind:31725 version of an NSP's terms as a receipt reader needs it: its author (the announcer), its service
    (d), its event id, its signed created_at (unix seconds), the ids of its groups and every Endpoint.receipt_pubkey it
    lists."""

    announcer: bytes
    service: str
    id: str
    created_at: int
    receipt_keys: tuple[bytes, ...] = ()
    groups: tuple[str, ...] = ()

    def _newer(self, b: "AnnouncedVersion") -> bool:
        """Newer in the version order: created_at, then the lower event id."""
        return self.created_at > b.created_at or (self.created_at == b.created_at and self.id < b.id)


def receipt_key_listed(versions: Sequence[AnnouncedVersion], announcer: bytes, group: str, k: bytes,
                       received_at: int) -> bool:
    """Whether receipt key ``k`` counts for a receipt of ``announcer``'s ``group`` at ``received_at`` (unix ms): for
    some service of the announcer, the newest of its versions created at or before received_at (created_at × 1000 ≤
    received_at) holds ``group`` and lists ``k``. A key an announcer dropped in a later version stops counting for
    receipts dated after that version — whatever its other services list (P3R2-ATT-10)."""
    newest: dict[str, AnnouncedVersion] = {}
    for v in versions:
        if v.announcer != announcer or v.created_at > received_at // 1000:
            continue
        n = newest.get(v.service)
        if n is None or v._newer(n):
            newest[v.service] = v
    return any(group in v.groups and k in v.receipt_keys for v in newest.values())


def verify_receipt(r: pb.SubmitReceipt, versions: Sequence[AnnouncedVersion]) -> None:
    """Check that a receipt is valid (SNP-07 §Receipts): its tag is ``""`` or ``snp07-receipt-v1`` (any other tag is a
    newer encoding this reader does not know: :class:`ReceiptVersionError`, checked first), the body has its canonical
    encoding, the key is listed (:func:`receipt_key_listed` — checked before the signature, it costs none) and sig
    verifies under receipt_pubkey over the canonical encoding. Raises :class:`ReceiptVersionError`,
    :class:`ReceiptShapeError`, :class:`ReceiptKeyError` or :class:`ReceiptSigError`."""
    if r.tag not in ("", RECEIPT_TAG.decode()):
        raise ReceiptVersionError("receipt signed under an encoding tag this reader does not know")
    b = r.body if r.HasField("body") else None
    d = receipt_digest(b)
    assert b is not None
    if not receipt_key_listed(versions, b.announcer, b.group, b.receipt_pubkey, b.received_at):
        raise ReceiptKeyError("no newest version of the announcer holding the receipt's group lists receipt_pubkey")
    if not secp256k1.verify(b.receipt_pubkey, d, r.sig):
        raise ReceiptSigError("receipt signature does not verify under receipt_pubkey")


@dataclass(frozen=True)
class Submitted:
    """What a client sent in one SubmitBlock: the client key that signed the call, the announcer (the author of the
    version the submission names) and the group, the template id, its digest (:func:`template_digest_of`) and token,
    and the client's own run of the NSP's check on it (:func:`own_check`) — every chain the header clears with its
    raw block hash, height and reason, and the refusal code it gives (``""`` none) — and when it sent the call and got
    the answer, unix ms on the NSP's clock (local time + the endpoint's clock offset). ``submission_digest`` is SHA-256
    of the bytes the client sent (:func:`submission_digest_of`; :func:`submission_digest` for a client that sends the
    deterministic encoding): the client keeps those bytes, a block report's false-refusal claim carries them.
    ``receipt_pubkey`` is the receipt_pubkey the version lists for the endpoint called (SNP-03
    ``Endpoint.receipt_pubkey``, P3F7-7): a receipt signed with any other key — another endpoint's of the same version
    included — counts as missing."""

    receipt_pubkey: bytes
    submitter: bytes
    announcer: bytes
    group: str
    template_id: bytes
    template_digest: bytes
    submission_digest: bytes
    token: bytes
    blocks: tuple[ChainBlock, ...]
    refusal: str
    sent_at: int
    answered_at: int


def receipt_names(r: pb.SubmitReceipt, s: Submitted) -> None:
    """Check that a receipt counts for a submission: its receipt_pubkey is the called endpoint's (P3F7-7, checked
    first), its submitter is the client key that sent it, announcer and group
    are the submission's, template_id, template_digest, token_digest and submission_digest match it, its chains are exactly the chains
    the header clears, each with its block hash and the template's height for that chain, a tip_height of at least
    that height − 1, and received_at lies in [sent_at − 2 s, answered_at + 2 s]. A receipt for another submission
    counts as missing (:class:`ReceiptOtherError`, :class:`ReceiptTimeError`).

    Last, the signed reasons against the client's own check (P3F2-4): a chain answered with a refusal reason
    (block-malformed, coinbase-mismatch, aux-root-mismatch) the client's check does not give is a false refusal —
    :class:`FalseRefusalError`: the receipt names the submission and is evidence (it backs a false-refusal claim), but
    the submission is unanswered (the resubmit rule)."""
    b = r.body
    if (b.receipt_pubkey != bytes(s.receipt_pubkey) or b.submitter != s.submitter or b.announcer != s.announcer or b.group != s.group
            or b.template_id != s.template_id or b.template_digest != bytes(s.template_digest)
            or b.submission_digest != bytes(s.submission_digest)
            or b.token_digest != hashlib.sha256(s.token).digest() or len(b.chains) != len(s.blocks)):
        raise ReceiptOtherError("the receipt names another submission")
    want = {w.chain: w for w in s.blocks}
    false = False
    for c in b.chains:
        w = want.pop(c.chain, None)
        if (w is None or c.block != w.block or c.height != w.height
                or (w.height > 0 and c.tip_height < w.height - 1)):
            raise ReceiptOtherError("the receipt names another submission")
        if refusal_reason(c.reason) and c.reason != s.refusal and c.reason != w.reason:
            false = True
    lo = s.sent_at - RECEIPT_SLACK if s.sent_at > RECEIPT_SLACK else 0
    hi = min(s.answered_at + RECEIPT_SLACK, _U64)
    if not lo <= b.received_at <= hi:
        raise ReceiptTimeError("the receipt's received_at lies outside the client's send-to-answer window")
    if false:
        raise FalseRefusalError("the receipt signs a refusal the client's own check does not reproduce")


def answer_counts(r: Optional[pb.SubmitReceipt], versions: Sequence[AnnouncedVersion], s: Submitted) -> None:
    """Whether a SubmitBlock answer settles the submission for the resubmit rule's receipt part: its receipt is
    present, valid and names the submission (raises otherwise)."""
    if r is None:
        raise ReceiptOtherError("no receipt")
    verify_receipt(r, versions)
    receipt_names(r, s)
