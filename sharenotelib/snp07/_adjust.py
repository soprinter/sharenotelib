"""SNP-07 §Crediting, adjustments and the billing state digest: canonical protobuf (every field in number order at
every depth), the adjustment body an operator signs, its kind:27235 event and checks, the fold check, and the
incremental, order-independent state digest."""
from __future__ import annotations

import hashlib
from typing import Callable, NamedTuple, Optional, Sequence

from google.protobuf.descriptor import Descriptor, FieldDescriptor
from google.protobuf.message import DecodeError, Message

from ..nostr import HTTP_AUTH_KIND, Event, make_event, verify_event
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._access import ADJUSTMENT_HEADROOM, CLOCK_MARGIN
from ._errors import (AdjustBodyError, AdjustCounterpartError, AdjustDeltaError, AdjustEventError, AdjustSignerError,
                      TransferRequestError, TransferTimeError)

__all__ = [
    "ADJUST_URL_PREFIX",
    "ENTRY_TAG",
    "canonical",
    "has_unknown",
    "adjustment_bytes",
    "counterpart_fits",
    "TRANSFER_URL_PREFIX",
    "TRANSFER_MAX_AGE",
    "TRANSFER_MAX_AHEAD",
    "TransferRequest",
    "new_transfer_request_event",
    "verify_transfer_request",
    "new_adjustment_event",
    "verify_adjustment",
    "ADJUST_APPLIES",
    "ADJUST_IGNORED",
    "ADJUST_MISMATCH",
    "check_adjustment",
    "adjustment_credit_seq",
    "is_fold",
    "entry_hash",
    "StateDigest",
]

ADJUST_URL_PREFIX = "snp07-adjust:"
ENTRY_TAG = b"snp07-entry-v1"
_U64 = (1 << 64) - 1
_M256 = (1 << 256) - 1

# ------------------------------------------------------------------------------------------------ canonical protobuf


def has_unknown(m: Message) -> bool:
    """Whether ``m`` or any message inside it carries unknown fields."""
    c = type(m)()
    c.CopyFrom(m)
    c.DiscardUnknownFields()
    return c.ByteSize() != m.ByteSize()


def _varint(b: bytes, i: int) -> tuple[int, int]:
    v, shift = 0, 0
    while True:
        if i >= len(b) or shift > 63:
            raise AdjustBodyError("truncated or overlong varint")
        c = b[i]
        i += 1
        v |= (c & 0x7F) << shift
        if not c & 0x80:
            if v > _U64:
                raise AdjustBodyError("varint above 2^64 - 1")
            return v, i
        shift += 7


def _put_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        if v < 0x80:
            out.append(v)
            return bytes(out)
        out.append((v & 0x7F) | 0x80)
        v >>= 7


def _field_end(b: bytes, i: int, num: int, wt: int, depth: int = 0) -> int:
    """The end of the value of field ``num`` of wire type ``wt`` starting at ``i``."""
    if wt == 0:
        return _varint(b, i)[1]
    if wt == 1:
        end = i + 8
    elif wt == 5:
        end = i + 4
    elif wt == 2:
        n, i = _varint(b, i)
        end = i + n
    elif wt == 3:
        if depth > 100:
            raise AdjustBodyError("groups nested too deeply")
        while True:
            tag, i = _varint(b, i)
            n, t = tag >> 3, tag & 7
            if t == 4:
                if n != num:
                    raise AdjustBodyError("mismatched end group")
                return i
            i = _field_end(b, i, n, t, depth + 1)
    else:
        raise AdjustBodyError(f"wire type {wt}")
    if end > len(b):
        raise AdjustBodyError("truncated field")
    return end


def _sort_fields(b: bytes, md: Descriptor) -> bytes:
    """Reorder an encoding's fields by number (stably), recursing into message fields."""
    fields: list[tuple[int, bytes]] = []
    i = 0
    while i < len(b):
        start = i
        tag, i = _varint(b, i)
        num, wt = tag >> 3, tag & 7
        if num < 1 or num > (1 << 29) - 1:
            raise AdjustBodyError("invalid field number")
        vstart = i
        i = _field_end(b, i, num, wt)
        raw = b[start:i]
        fd = md.fields_by_number.get(num)
        sub = fd.message_type if fd is not None and fd.type == FieldDescriptor.TYPE_MESSAGE else None
        if sub is not None and wt == 2 and not sub.GetOptions().map_entry:
            n, vs = _varint(b, vstart)
            inner = _sort_fields(b[vs:vs + n], sub)
            raw = _put_varint(tag) + _put_varint(len(inner)) + inner
        fields.append((num, raw))
    fields.sort(key=lambda f: f[0])
    return b"".join(r for _, r in fields)


def canonical(m: Message) -> bytes:
    """``m``'s canonical protobuf: every field in number order at every depth (a oneof case at its own number),
    defaults omitted, repeated fields in their order, packed scalars packed. Raises :class:`AdjustBodyError` for a
    message carrying unknown fields (at any depth), which have no canonical form."""
    if has_unknown(m):
        raise AdjustBodyError("a message with unknown fields has no canonical form")
    return _sort_fields(m.SerializeToString(deterministic=True), m.DESCRIPTOR)  # type: ignore[arg-type]


# ------------------------------------------------------------------------------------------------ adjustments


def adjustment_bytes(b: pb.AdjustmentBody) -> bytes:
    """The canonical AdjustmentBody an adjustment event signs; its Prepaid carries only announcement, paid_until and
    next (else :class:`AdjustBodyError`). previous_paid_until is the paid_until the adjustment was computed on and
    seconds the signed change, paid_until − previous_paid_until — negative for a decrease, non-zero for a transfer —
    so the body proves by how much the time moved, not only where it ended (else :class:`AdjustDeltaError`)."""
    if b.WhichOneof("entitlement") != "prepaid":
        raise AdjustBodyError("an adjustment body carries a Prepaid")
    p = b.prepaid
    if p.grace_until or p.credit_seq or len(p.credits) or len(p.held) or p.carry:
        raise AdjustBodyError("a Prepaid with more than announcement, paid_until and next")
    if not _delta_fits(p.paid_until, b.previous_paid_until, b.seconds, b.reason):
        raise AdjustDeltaError("seconds is not paid_until - previous_paid_until, or its sign does not fit the reason")
    if not counterpart_fits(b):
        raise AdjustCounterpartError("the counterpart does not fit the reason")
    return canonical(b)


def counterpart_fits(b: pb.AdjustmentBody) -> bool:
    """Whether b's counterpart fits its reason: a transfer names the other side's key (32 bytes, not b's own), a
    decrease none (V1-XFER)."""
    c = bytes(b.counterpart)
    if b.reason == "transfer":
        return len(c) == 32 and c != bytes(b.key)
    return len(c) == 0


def _delta_fits(until: int, prev: int, seconds: int, reason: str) -> bool:
    """Whether seconds = until − prev exactly (an int64, no wrap) and its sign fits reason, one of the closed set
    decrease | transfer."""
    d = until - prev
    if not -(1 << 63) <= d < 1 << 63 or d != seconds:
        return False
    if reason == "decrease":
        return seconds < 0
    if reason == "transfer":
        return seconds != 0
    return False  # a reason outside the closed set {decrease, transfer} has no canonical form (P3R2-AUD-07)


def new_adjustment_event(body: bytes, announcer: str, created_at: int, pubkey: str) -> Event:
    """The unsigned kind:27235 event of an adjustment by ``pubkey`` (an operator key or the announcer): u =
    snp07-adjust:<announcer>, method POST, payload = SHA-256 of the canonical body."""
    tags = [("u", ADJUST_URL_PREFIX + announcer), ("method", "POST"), ("payload", hashlib.sha256(body).hexdigest())]
    return make_event(pubkey, HTTP_AUTH_KIND, tags, "", created_at)


def verify_adjustment(ev: Event, body: bytes, announcer: str, operators: Sequence[str]) -> pb.AdjustmentBody:
    """Check an adjustment event over ``body`` and return the decoded body: a signed kind:27235 whose u is
    snp07-adjust:<announcer>, method POST and one payload equal to SHA-256 of body, body canonical, and the signer the
    announcer or an operator. Its created_at is not windowed: an adjustment is self-contained, not bound to a call."""
    if ev.kind != HTTP_AUTH_KIND or not verify_event(ev):
        raise AdjustEventError("adjustment event not a valid kind:27235")
    u: list[str] = []
    method: list[str] = []
    payload: list[str] = []
    for t in ev.tags:
        if len(t) < 2:
            continue
        if t[0] == "u":
            u.append(t[1])
        elif t[0] == "method":
            method.append(t[1])
        elif t[0] == "payload":
            payload.append(t[1])
    if (u != [ADJUST_URL_PREFIX + announcer] or method != ["POST"]
            or payload != [hashlib.sha256(body).hexdigest()]):
        raise AdjustEventError("adjustment event not over this body for this announcer")
    if ev.pubkey != announcer and ev.pubkey not in operators:
        raise AdjustSignerError("adjustment signed by a key that is neither an operator key nor the announcer")
    b = pb.AdjustmentBody()
    try:
        b.ParseFromString(bytes(body))
    except (DecodeError, ValueError) as e:
        raise AdjustBodyError(f"adjustment body does not decode: {e}") from None
    try:
        again = adjustment_bytes(b)
    except AdjustBodyError:
        raise AdjustBodyError("adjustment body not canonical") from None
    if again != bytes(body):
        raise AdjustBodyError("adjustment body not canonical")
    return b


ADJUST_APPLIES = "applies"  # apply the entry, lower values included
ADJUST_IGNORED = "ignored"  # an older adjustment: ignored silently, never re-checked
ADJUST_MISMATCH = "mismatch"  # adjustment-mismatch: that entry alone is refused


def _folded(p: pb.Prepaid, now: int) -> tuple[str, str]:
    ann = last = p.announcement
    if p.HasField("next"):
        last = p.next.announcement
        if getattr(p.next, "from") <= now + CLOCK_MARGIN:
            ann = last
    return ann, last


def check_adjustment(held_credit_seq: int, entry: pb.Prepaid, body: pb.AdjustmentBody, now: int,
                     order: Callable[[str, str], int]) -> str:
    """Decide an adjustment (already verified) carried by a sync entry: it applies only when its credit_seq is above
    the one the NSP holds for (key, group), else it is ignored; an entry below the body — paid_until lower, a version
    (folded form) older, or credit_seq not above the body's — is a mismatch. ``order`` compares version ids
    (negative when the first is older)."""
    if body.credit_seq <= held_credit_seq:
        return ADJUST_IGNORED
    bp = body.prepaid
    e_ann, e_last = _folded(entry, now)
    b_ann, b_last = _folded(bp, now)
    if (entry.paid_until < bp.paid_until or order(e_ann, b_ann) < 0 or order(e_last, b_last) < 0
            or entry.credit_seq <= body.credit_seq):
        return ADJUST_MISMATCH
    return ADJUST_APPLIES


def adjustment_credit_seq(held: int) -> Optional[int]:
    """The credit_seq an adjustment body takes: the held value + 2^16 (None past 2^64 − 1)."""
    if held > _U64 - ADJUSTMENT_HEADROOM:
        return None
    return held + ADJUSTMENT_HEADROOM


def is_fold(held: pb.Prepaid, entry: pb.Prepaid, now: int) -> bool:
    """Whether ``entry`` is the fold of ``held`` at ``now``: held's next (from ≤ now + 60 s) became the announcement,
    next cleared, paid_until and credit_seq unchanged — accepted at equal credit_seq."""
    if not held.HasField("next"):
        return False
    n = held.next
    return (getattr(n, "from") <= now + CLOCK_MARGIN and not entry.HasField("next")
            and entry.announcement == n.announcement and entry.paid_until == held.paid_until
            and entry.credit_seq == held.credit_seq)


# ------------------------------------------------------------------------------------------------ state digest


def entry_hash(key: bytes, group: str, p: pb.Prepaid) -> bytes:
    """SHA-256 of a live billing entry's canonical encoding: the entry tag, the 32-byte client key, the group as u16
    length + bytes, then the entitlement's canonical protobuf."""
    g = group.encode()
    if len(key) != 32:
        raise AdjustBodyError("a client key is 32 bytes")
    if len(g) > 0xFFFF:
        raise AdjustBodyError("group longer than 65535 bytes")
    return hashlib.sha256(ENTRY_TAG + bytes(key) + len(g).to_bytes(2, "big") + g + canonical(p)).digest()


class StateDigest:
    """The billing state digest: the sum mod 2^256 of :func:`entry_hash` over every live entry, big-endian.
    Incremental and order-independent — :meth:`add` an entry's hash when it becomes live, :meth:`remove` it when it
    changes or goes — a corruption check, not a security boundary."""

    __slots__ = ("_v",)

    def __init__(self, value: bytes = bytes(32)) -> None:
        if len(value) != 32:
            raise ValueError("a state digest is 32 bytes")
        self._v = int.from_bytes(value, "big")

    def add(self, h: bytes) -> None:
        self._v = (self._v + int.from_bytes(h, "big")) & _M256

    def remove(self, h: bytes) -> None:
        self._v = (self._v - int.from_bytes(h, "big")) & _M256

    def digest(self) -> bytes:
        return self._v.to_bytes(32, "big")

    def copy(self) -> "StateDigest":
        return StateDigest(self.digest())

    def __eq__(self, other: object) -> bool:
        return isinstance(other, StateDigest) and other._v == self._v

    def __hash__(self) -> int:
        return hash(self._v)


# ------------------------------------------------------------------------------------------------ transfer requests

TRANSFER_URL_PREFIX = "snp07-transfer:"
TRANSFER_MAX_AGE = 7 * 24 * 3600  # seconds before now
TRANSFER_MAX_AHEAD = 600  # seconds after now


class TransferRequest(NamedTuple):
    """A verified transfer request: the signer's key (whose paid time moves), the new key, the announcer, the event id
    (the transfer id) and its created_at."""
    from_key: str
    to_key: str
    announcer: str
    id: str
    created_at: int


def _lower_hex64(s: str) -> bool:
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def new_transfer_request_event(to: str, announcer: str, created_at: int, pubkey: str) -> Event:
    """The unsigned transfer request by ``pubkey`` (the current, old key) to ``to`` (64 lowercase hex): u =
    snp07-transfer:<announcer>, method POST, payload = SHA-256 of the new key's 32 bytes, p = the new key."""
    if not _lower_hex64(to):
        raise ValueError("the new key is 64 lowercase hex")
    tags = [("u", TRANSFER_URL_PREFIX + announcer), ("method", "POST"),
            ("payload", hashlib.sha256(bytes.fromhex(to)).hexdigest()), ("p", to)]
    return make_event(pubkey, HTTP_AUTH_KIND, tags, "", created_at)


def verify_transfer_request(ev: Event, announcer: str, now: int) -> TransferRequest:
    """Check a transfer request for ``announcer`` at ``now`` (unix s): a signed kind:27235 with empty content, one u
    snp07-transfer:<announcer>, one method POST, one p (64 lowercase hex, not the signer) and one payload = SHA-256 of
    p's 32 bytes (:class:`TransferRequestError`), created_at within [now − 7 d, now + 10 min]
    (:class:`TransferTimeError`)."""
    if ev.kind != HTTP_AUTH_KIND or not verify_event(ev) or ev.content != "":
        raise TransferRequestError("transfer request not a valid kind:27235")
    u: list[str] = []
    method: list[str] = []
    payload: list[str] = []
    p: list[str] = []
    for t in ev.tags:
        if len(t) < 2:
            continue
        if t[0] == "u":
            u.append(t[1])
        elif t[0] == "method":
            method.append(t[1])
        elif t[0] == "payload":
            payload.append(t[1])
        elif t[0] == "p":
            p.append(t[1])
    if u != [TRANSFER_URL_PREFIX + announcer] or method != ["POST"] or len(payload) != 1 or len(p) != 1:
        raise TransferRequestError("transfer request tags")
    to = p[0]
    if not _lower_hex64(to) or to == ev.pubkey or payload[0] != hashlib.sha256(bytes.fromhex(to)).hexdigest():
        raise TransferRequestError("transfer request's new key")
    if ev.created_at < now - TRANSFER_MAX_AGE or ev.created_at > now + TRANSFER_MAX_AHEAD:
        raise TransferTimeError("transfer request created_at outside its window")
    return TransferRequest(ev.pubkey, to, announcer, ev.id, ev.created_at)
