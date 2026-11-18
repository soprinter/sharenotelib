"""SNP-07 §Receipts: a receipt body's canonical encoding, its BIP-340 signature by the NSP's receipt key, its
validity against the keys the NSP's versions list, and whether it names a client's submission."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional, Sequence

from .. import secp256k1
from . import snp07_pb2 as pb
from ._errors import ReceiptKeyError, ReceiptOtherError, ReceiptShapeError, ReceiptSigError

__all__ = [
    "RECEIPT_TAG",
    "MAX_INSTANCE_ID",
    "receipt_bytes",
    "receipt_digest",
    "sign_receipt",
    "AnnouncedKey",
    "verify_receipt",
    "Submitted",
    "receipt_names",
    "answer_counts",
]

RECEIPT_TAG = b"snp07-receipt-v1"
MAX_INSTANCE_ID = 64
_U16 = 0xFFFF


def receipt_bytes(b: Optional[pb.ReceiptBody]) -> bytes:
    """A receipt body's canonical encoding: the domain tag, then each field in number order — strings and
    template_id as u16 length + bytes, keys and digests as 32 bytes, integers as big-endian u64, chains as a u16 count
    then each chain, sorted by its chain bytes. Raises :class:`ReceiptShapeError` for a body without one."""
    if b is None:
        raise ReceiptShapeError("no receipt body")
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
    u64(b.journal_seq)
    return bytes(out)


def receipt_digest(b: Optional[pb.ReceiptBody]) -> bytes:
    """SHA-256 of :func:`receipt_bytes`: what the signature signs."""
    return hashlib.sha256(receipt_bytes(b)).digest()


def sign_receipt(body: pb.ReceiptBody, sk: "int | bytes", aux: Optional[bytes] = None) -> pb.SubmitReceipt:
    """Sign ``body`` with the receipt key ``sk`` (BIP-340 over :func:`receipt_digest`); body.receipt_pubkey must be
    sk's x-only key."""
    if body.receipt_pubkey != secp256k1.xonly_public_key(sk):
        raise ReceiptShapeError("receipt_pubkey is not the signing key's")
    sig = secp256k1.sign(sk, receipt_digest(body), aux)
    r = pb.SubmitReceipt(sig=sig)
    r.body.CopyFrom(body)
    return r


@dataclass(frozen=True)
class AnnouncedKey:
    """One receipt key a version of an NSP's terms lists: the version's author (the announcer), its signed
    created_at (unix seconds) and an Endpoint.receipt_pubkey in it."""

    announcer: bytes
    created_at: int
    receipt_pubkey: bytes


def verify_receipt(r: pb.SubmitReceipt, keys: Sequence[AnnouncedKey]) -> None:
    """Check that a receipt is valid: sig verifies under receipt_pubkey over the canonical encoding, and some version
    signed by the body's announcer with created_at × 1000 ≤ received_at lists receipt_pubkey (any group, any
    endpoint). Raises :class:`ReceiptShapeError`, :class:`ReceiptSigError` or :class:`ReceiptKeyError`."""
    b = r.body if r.HasField("body") else None
    d = receipt_digest(b)
    assert b is not None
    if not secp256k1.verify(b.receipt_pubkey, d, r.sig):
        raise ReceiptSigError("receipt signature does not verify under receipt_pubkey")
    for k in keys:
        if k.announcer == b.announcer and k.receipt_pubkey == b.receipt_pubkey and k.created_at <= b.received_at // 1000:
            return
    raise ReceiptKeyError("no version of the announcer created at or before received_at lists receipt_pubkey")


@dataclass(frozen=True)
class Submitted:
    """What a client sent in one SubmitBlock: the client key that signed the call, the template id and token, and
    (chain, raw block hash) of every chain the header clears."""

    submitter: bytes
    template_id: bytes
    token: bytes
    blocks: tuple[tuple[str, bytes], ...]


def receipt_names(r: pb.SubmitReceipt, s: Submitted) -> None:
    """Check that a receipt counts for a submission: its submitter is the client key that sent it, template_id and
    token_digest match it, and its chains are exactly the chains the header clears, each with its block hash. A
    receipt for another submission counts as missing (:class:`ReceiptOtherError`)."""
    b = r.body
    if (b.submitter != s.submitter or b.template_id != s.template_id
            or b.token_digest != hashlib.sha256(s.token).digest() or len(b.chains) != len(s.blocks)):
        raise ReceiptOtherError("the receipt names another submission")
    for chain, block in s.blocks:
        if not any(c.chain == chain and c.block == block for c in b.chains):
            raise ReceiptOtherError("the receipt names another submission")


def answer_counts(r: Optional[pb.SubmitReceipt], keys: Sequence[AnnouncedKey], s: Submitted) -> None:
    """Whether a SubmitBlock answer settles the submission for the resubmit rule's receipt part: its receipt is
    present, valid and names the submission (raises otherwise)."""
    if r is None:
        raise ReceiptOtherError("no receipt")
    verify_receipt(r, keys)
    receipt_names(r, s)
