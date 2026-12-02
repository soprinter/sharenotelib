"""Status receipts and payment receipts (SNP-07 §Status receipts, §Payment receipts): the signed verdict a BlockState
states and the signed booking of a payment — canonical encoding, BIP-340 signing and validity in the envelope of the
submission receipt, and whether each counts for the state or order it comes with."""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Optional, Sequence, cast

from .. import secp256k1
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._access import ORDER_ID_SIZE, CreditOutcome, Payment
from ._block import _receipt_v1_reason
from ._errors import (PaymentOtherError, ReceiptKeyError, ReceiptShapeError, ReceiptSigError, ReceiptVersionError,
                      StatusOtherError, StatusTimeError)
from ._receipt import RECEIPT_SLACK, AnnouncedVersion, _has_unknown, receipt_key_listed

__all__ = [
    "STATUS_TAG", "PAYMENT_TAG", "status_bytes", "status_digest", "payment_bytes", "payment_digest", "sign_status",
    "sign_payment", "verify_status", "verify_payment", "StatusAsked", "status_names", "state_signed", "OrderInvoice",
    "PaidOrder", "payment_names", "payment_body_of",
]

STATUS_TAG = b"snp07-status-v1"
PAYMENT_TAG = b"snp07-payment-v1"
_U64 = (1 << 64) - 1


def _u64(v: int) -> bytes:
    if not 0 <= v <= _U64:
        raise ReceiptShapeError("an integer outside 0 … 2^64 - 1")
    return struct.pack(">Q", v)


def _str(b: bytes) -> bytes:
    if len(b) > 0xFFFF:
        raise ReceiptShapeError("a string longer than 65535 bytes")
    return struct.pack(">H", len(b)) + b


def _fixed(b: bytes, n: int = 32) -> bytes:
    if len(b) != n:
        raise ReceiptShapeError(f"a field not of {n} bytes")
    return bytes(b)


def status_bytes(b: Optional[pb.StatusBody]) -> bytes:
    """A status body's canonical encoding (SNP-07 §Status receipts). Raises :class:`ReceiptShapeError` for a body with
    an unknown field, a field of the wrong size, a state outside PENDING … ORPHANED or a reason neither empty nor a v1
    receipt reason."""
    if b is None or _has_unknown(b) or not 1 <= b.state <= 6 or not _receipt_v1_reason(b.reason):
        raise ReceiptShapeError("status body has no canonical encoding")
    return (STATUS_TAG + _fixed(b.receipt_pubkey) + _fixed(b.announcer) + _str(b.group.encode()) + _fixed(b.submitter)
            + _str(b.chain.encode()) + _fixed(b.block) + _u64(b.height) + struct.pack(">q", b.state)
            + _str(b.reason.encode()) + _u64(b.recorded_at))


def _held_fits(r: int, msat: int) -> bool:
    if r == pb.HELD_REASON_UNSPECIFIED:
        return msat == 0
    return r in (pb.HELD_REASON_VERSION_SUPERSEDED, pb.HELD_REASON_OVER_CAP, pb.HELD_REASON_NEXT_PENDING) and msat > 0


def payment_bytes(b: Optional[pb.PaymentBody]) -> bytes:
    """A payment body's canonical encoding (SNP-07 §Payment receipts). Raises :class:`ReceiptShapeError` for a body with
    an unknown field, a field of the wrong size or a held_reason that does not fit held_msat."""
    if b is None or _has_unknown(b) or not _held_fits(b.held_reason, b.held_msat):
        raise ReceiptShapeError("payment body has no canonical encoding")
    return (PAYMENT_TAG + _fixed(b.receipt_pubkey) + _fixed(b.announcer) + _str(b.group.encode()) + _fixed(b.key)
            + _fixed(b.order_id, ORDER_ID_SIZE) + _fixed(b.payment_hash) + _str(b.announcement.encode())
            + b"".join(_u64(v) for v in (b.msat, b.received_msat, b.settled_at, b.seconds, b.held_msat))
            + struct.pack(">q", b.held_reason) + _u64(b.overpaid_msat) + _u64(1 if b.surplus else 0) + _u64(b.paid_until)
            + _u64(b.booked_at))


def status_digest(b: Optional[pb.StatusBody]) -> bytes:
    return hashlib.sha256(status_bytes(b)).digest()


def payment_digest(b: Optional[pb.PaymentBody]) -> bytes:
    return hashlib.sha256(payment_bytes(b)).digest()


def sign_status(body: pb.StatusBody, sk: "int | bytes", aux: Optional[bytes] = None) -> pb.StatusReceipt:
    """Sign a status body (once per verdict, at recorded_at); body.receipt_pubkey must be the key's."""
    if body.receipt_pubkey != secp256k1.xonly_public_key(sk):
        raise ReceiptShapeError("receipt_pubkey is not the signing key's")
    r = pb.StatusReceipt(sig=secp256k1.sign(sk, status_digest(body), aux))
    r.body.CopyFrom(body)
    return r


def sign_payment(body: pb.PaymentBody, sk: "int | bytes", aux: Optional[bytes] = None) -> pb.PaymentReceipt:
    """Sign a payment body (once, when the payment is booked); body.receipt_pubkey must be the key's."""
    if body.receipt_pubkey != secp256k1.xonly_public_key(sk):
        raise ReceiptShapeError("receipt_pubkey is not the signing key's")
    r = pb.PaymentReceipt(sig=secp256k1.sign(sk, payment_digest(body), aux))
    r.body.CopyFrom(body)
    return r


def _verify(versions: Sequence[AnnouncedVersion], b: "pb.StatusBody | pb.PaymentBody", at: int, d: bytes, sig: bytes) -> None:
    if not receipt_key_listed(versions, b.announcer, b.group, b.receipt_pubkey, at):
        raise ReceiptKeyError("no newest version of the announcer holding the group lists receipt_pubkey")
    if not secp256k1.verify(b.receipt_pubkey, d, sig):
        raise ReceiptSigError("signature does not verify under receipt_pubkey")


def verify_status(r: pb.StatusReceipt, versions: Sequence[AnnouncedVersion]) -> None:
    """A status receipt is valid: tag "" or snp07-status-v1 (else :class:`ReceiptVersionError`), its encoding, the key
    listed at recorded_at, the signature."""
    if r.tag not in ("", STATUS_TAG.decode()):
        raise ReceiptVersionError("status receipt under a tag this reader does not know")
    b = r.body if r.HasField("body") else None
    d = status_digest(b)
    assert b is not None
    _verify(versions, b, b.recorded_at, d, r.sig)


def verify_payment(r: pb.PaymentReceipt, versions: Sequence[AnnouncedVersion]) -> None:
    """A payment receipt is valid: tag "" or snp07-payment-v1 (else :class:`ReceiptVersionError`), its encoding, the
    key listed at booked_at, the signature."""
    if r.tag not in ("", PAYMENT_TAG.decode()):
        raise ReceiptVersionError("payment receipt under a tag this reader does not know")
    b = r.body if r.HasField("body") else None
    d = payment_digest(b)
    assert b is not None
    _verify(versions, b, b.booked_at, d, r.sig)


@dataclass(frozen=True)
class StatusAsked:
    """What a client knows of a block it follows; times in unix ms on the NSP's clock (the block's first submission,
    the answer). Any receipt key the version valid at recorded_at lists for an endpoint of the group counts
    (:func:`verify_status`): endpoint B after a failover, a rotated key."""

    submitter: bytes
    announcer: bytes
    group: str
    sent_at: int
    answered_at: int


def status_names(r: pb.StatusReceipt, st: pb.BlockState, a: StatusAsked) -> None:
    """A status receipt counts for its BlockState: else :class:`StatusOtherError` (another key, block or state) or
    :class:`StatusTimeError` (recorded outside [sent − 2 s, answered + 2 s])."""
    b = r.body
    if (b.submitter != a.submitter or b.announcer != a.announcer
            or b.group != a.group or b.chain != st.chain or b.block != st.block or b.height != st.height
            or b.state != st.state or b.reason != st.reason):
        raise StatusOtherError("the status receipt names another block, state, key, group or endpoint")
    if not max(0, a.sent_at - RECEIPT_SLACK) <= b.recorded_at <= a.answered_at + RECEIPT_SLACK:
        raise StatusTimeError("the status receipt's recorded_at lies outside the client's window")


def state_signed(st: pb.BlockState, versions: Sequence[AnnouncedVersion], a: StatusAsked) -> None:
    """A BlockState is the NSP's signed verdict: its receipt present, valid and counting; else shown unsigned."""
    if not st.HasField("receipt"):
        raise StatusOtherError("no status receipt")
    verify_status(st.receipt, versions)
    status_names(st.receipt, st, a)


@dataclass(frozen=True)
class OrderInvoice:
    payment_hash: bytes
    announcement: str
    msat: int


@dataclass(frozen=True)
class PaidOrder:
    """A renewal a client paid for: its key, the announcer, the group, the order id and every invoice under it."""

    key: bytes
    announcer: bytes
    group: str
    order_id: bytes
    invoices: tuple[OrderInvoice, ...] = ()


def payment_names(r: pb.PaymentReceipt, o: PaidOrder) -> None:
    """A payment receipt counts for the order: key, announcer, group and order id its, the payment hash one of its
    invoices with that invoice's version and amount; else :class:`PaymentOtherError`."""
    b = r.body
    if b.key != o.key or b.announcer != o.announcer or b.group != o.group or b.order_id != o.order_id:
        raise PaymentOtherError("the payment receipt names another order")
    for v in o.invoices:
        if v.payment_hash == b.payment_hash:
            if v.announcement != b.announcement or v.msat != b.msat:
                raise PaymentOtherError("the payment receipt names another version or amount")
            return
    raise PaymentOtherError("the payment hash is none of the order's invoices")


def payment_body_of(receipt_key: bytes, announcer: bytes, key: bytes, group: str, p: Payment, out: CreditOutcome,
                    booked_at: int) -> pb.PaymentBody:
    """The body an NSP signs for a payment it booked (credit without a refusal), at ``booked_at`` (unix ms)."""
    return pb.PaymentBody(
        receipt_pubkey=receipt_key, announcer=announcer, group=group, key=key,
        order_id=p.order or bytes(ORDER_ID_SIZE), payment_hash=p.hash, announcement=p.version, msat=p.msat,
        received_msat=p.received_msat or p.msat, settled_at=p.settled_at, seconds=out.seconds,
        held_msat=out.held.msat if out.held else 0, held_reason=cast("pb.HeldReason", out.held.reason if out.held else 0),
        overpaid_msat=out.excess.msat if out.excess else 0, surplus=out.surplus,
        paid_until=out.account.ent.paid_until if out.account.ent else 0, booked_at=booked_at)
