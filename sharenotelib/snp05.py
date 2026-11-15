"""SNP-05 Payout Receipts: the ``kind:1727`` receipt with ``n`` tags, its audit, and asking for a destination.

* :class:`Receipt` — :func:`build_receipt` from counted contributions, ``to_event``, ``from_event`` (raising
  :class:`MalformedReceipt`; auditors ignore those).
* :func:`cutoff` — when the issuer stopped counting: the offer's ``closes``, else the receipt's ``closed``, never
  later than its ``created_at``.
* :func:`audit` — every finding of SNP-05 §Auditing as a :class:`Finding`, with the omitted and late keys named
  (a :class:`Found` note carries when it was shown on the offer's relays); :func:`equivocates` compares two receipts
  for one offer.
* :func:`destination_request`, :func:`invoice_answer`, :func:`may_pay_invoice` — §Asking for a destination, with the
  BOLT11 exact-amount rule (:func:`invoice_amount_msat`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Collection, Iterable, Mapping, Optional, Union

from . import giftwrap, snp01, snp02, secp256k1
from .errors import SharenoteError
from .nostr import Event, is_hex64, sign_event, verify_event
from .snp01 import NoteKey, Outcome, Recipient, Registry
from .snp04 import Contribution, Offer, Reward, answer
from .snp03 import is_decimal

__all__ = [
    "RECEIPT_KIND",
    "MAX_CLOSED",
    "PayLine",
    "Receipt",
    "MalformedReceipt",
    "build_receipt",
    "cutoff",
    "latest_cutoff",
    "Found",
    "Finding",
    "Audit",
    "audit",
    "equivocates",
    "receipt_filter",
    "DM_UNITS",
    "destination_request",
    "DestinationRequest",
    "invoice_answer",
    "bech32_decode",
    "invoice_hrp",
    "hrp_amount_msat",
    "invoice_amount_msat",
    "invoice_expiry",
    "owed_msat",
    "may_pay_invoice",
]

RECEIPT_KIND = 1727
MAX_CLOSED = 2**53 - 1  # `closed`: a decimal without leading zeros, at most 2^53 − 1
_POSITIVE = re.compile(r"[1-9][0-9]*")
_NKEY = re.compile(r"(.+):([0-9a-f]{64})")


class MalformedReceipt(SharenoteError):
    """A receipt auditors ignore (SNP-05 §The receipt, Malformed)."""


@dataclass(frozen=True)
class PayLine:
    """``["pay", identity, amount, weight, min H]``."""

    identity: str
    amount: int
    weight: int
    min_h: str

    def tag(self) -> list[str]:
        return ["pay", self.identity, str(self.amount), str(self.weight), self.min_h]


@dataclass(frozen=True)
class _Meta:
    pubkey: Optional[str] = None
    created_at: Optional[int] = None
    event_id: Optional[str] = None


@dataclass(frozen=True)
class Receipt:
    offer_id: str
    reward: Reward
    pays: tuple[PayLine, ...]
    notes: tuple[NoteKey, ...]
    meta: _Meta = field(default_factory=_Meta, compare=False)
    closed: Optional[int] = None  # when the issuer stopped counting, Unix seconds; for an offer without closes

    def tags(self) -> list[list[str]]:
        return ([["e", self.offer_id], ["reward", str(self.reward.amount), self.reward.unit]] + [p.tag() for p in self.pays]
                + [["n", str(k)] for k in self.notes] + ([["closed", str(self.closed)]] if self.closed is not None else []))

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        return sign_event(sk, RECEIPT_KIND, self.tags(), "", created_at)

    @classmethod
    def from_event(cls, ev: Event, offer: Offer) -> "Receipt":
        """Parse a receipt for ``offer`` (a valid SNP-04 offer). Raises :class:`MalformedReceipt`."""

        def bad(why: str) -> MalformedReceipt:
            return MalformedReceipt(why)

        if ev.kind != RECEIPT_KIND or not verify_event(ev):
            raise bad("not a signed kind:1727 event")
        if ev.pubkey != offer.meta.pubkey:
            raise bad("not signed by the offer's issuer")
        if ev.content != "":
            raise bad("content is not empty")
        if offer.reward is None:
            raise bad("the offer has no reward")
        es, rewards = ev.all("e"), ev.all("reward")
        if len(es) != 1 or len(es[0]) < 1 or es[0][0] != offer.id:
            raise bad("e is not exactly one tag naming the offer")
        if len(rewards) != 1 or len(rewards[0]) < 2 or not _POSITIVE.fullmatch(rewards[0][0]) or not rewards[0][1]:
            raise bad("reward is not exactly one [amount, unit]")
        pays = []
        for p in ev.all("pay"):
            if len(p) < 4:
                raise bad("pay needs identity, amount, weight and min H")
            ident, amount, weight, min_h = p[:4]
            if not (is_hex64(ident) and secp256k1.is_valid_xonly(bytes.fromhex(ident))):
                raise bad("pay identity is not an x-only key in lowercase hex")
            if not is_decimal(amount) or not _POSITIVE.fullmatch(weight) or not is_hex64(min_h):
                raise bad("pay amount, weight or min H is not in its form")
            pays.append(PayLine(ident, int(amount), int(weight), min_h))
        if not pays:
            raise bad("no pay tag")
        if len({p.identity for p in pays}) != len(pays) or len({p.min_h for p in pays}) != len(pays):
            raise bad("two pay tags share an identity or a min H")
        keys = []
        for n in ev.all("n"):
            m = _NKEY.fullmatch(n[0]) if n else None
            if not m:
                raise bad("n is not <algorithm>:<H>")
            keys.append(NoteKey(m.group(1), bytes.fromhex(m.group(2))))
        if not keys:
            raise bad("no n tag")
        closed = None
        cl = ev.all("closed")
        if cl:
            if offer.closes is not None:
                raise bad("closed while the offer has closes")
            if len(cl) > 1 or not cl[0] or not is_decimal(cl[0][0]) or int(cl[0][0]) > MAX_CLOSED:
                raise bad("closed is not one decimal of at most 2^53 - 1")
            closed = int(cl[0][0])
        r = rewards[0]
        return cls(offer.id, Reward(int(r[0]), r[1]), tuple(pays), tuple(keys), _Meta(ev.pubkey, ev.created_at, ev.id), closed)


def cutoff(offer: Offer, receipt: Receipt, created_at: Optional[int] = None) -> int:
    """When the issuer stopped counting (SNP-05 §The receipt): the offer's ``closes``, else the receipt's ``closed``,
    never later than its ``created_at`` (the parsed receipt's, unless given), which is the cutoff when there is
    neither. A receipt not yet published (no ``created_at``) is cut off at ``closes`` or ``closed`` alone."""
    at = receipt.meta.created_at if created_at is None else created_at
    stop = offer.closes if offer.closes is not None else receipt.closed
    known = [t for t in (at, stop) if t is not None]
    if not known:
        raise SharenoteError("the cutoff needs the receipt's created_at, closed or the offer's closes")
    return min(known)


def latest_cutoff(offer: Offer, receipts: Iterable[Receipt]) -> int:
    """The latest :func:`cutoff` of several receipts for one offer: an auditor holding them audits each against it
    (SNP-05 §Auditing), so republishing an earlier cutoff turns no omission late."""
    cuts = [cutoff(offer, r) for r in receipts]
    if not cuts:
        raise SharenoteError("latest_cutoff needs at least one receipt")
    return max(cuts)


def build_receipt(offer: Offer, counted: Mapping[str, Contribution], closed: Optional[int] = None) -> Receipt:
    """A true receipt for the contributions the issuer counted: amounts by the split, one ``n`` per note, and — for
    an offer without ``closes``, when given — ``closed``, when counting stopped (the issuer SHOULD give it)."""
    if closed is not None and (offer.closes is not None or not isinstance(closed, int) or not 0 <= closed <= MAX_CLOSED):
        raise SharenoteError("closed is a Unix time of at most 2^53 - 1, for an offer without closes only")
    if offer.reward is None:
        raise SharenoteError("a receipt exists only for an offer with a reward")
    if not counted:
        raise SharenoteError("a receipt exists only once at least one note is counted")
    idents = list(counted)
    shares = snp01.split(offer.reward.amount, [Recipient(counted[i].weight, int.from_bytes(counted[i].min_h, "big")) for i in idents])
    pays = tuple(PayLine(i, s, counted[i].weight, counted[i].min_h.hex()) for i, s in zip(idents, shares))
    keys = tuple(k for i in idents for k in counted[i].tally.keys)
    return Receipt(offer.id, offer.reward, pays, keys, closed=closed)


def receipt_filter(offer: Offer) -> dict:
    return {"kinds": [RECEIPT_KIND], "authors": [offer.meta.pubkey], "#e": [offer.id]}


# ------------------------------------------------------------------------------------------------ audit


class Finding(str, Enum):
    FALSE_AMOUNTS = "provably false: amounts"
    FALSE_REWARD = "provably false: reward"
    FALSE_NOTES = "provably false: notes"
    FALSE_PAY = "provably false: pay"
    UNVERIFIED = "unverified"
    OMISSION = "omission"  # left out, on the offer's relays before the cutoff
    LATE = "late"  # left out, not known on the offer's relays before the cutoff


@dataclass(frozen=True)
class Found:
    """A note an auditor holds, with ``shown``: the earliest time, Unix seconds, it knows the note was on one of the
    offer's relays (a relay's ``OK`` when it was published there, or a fetch from there); ``None`` when it does not
    know. A bare record or :class:`Outcome` given to :func:`audit` is one shown at an unknown time."""

    note: Union[bytes, Outcome]
    shown: Optional[int] = None


@dataclass(frozen=True)
class Audit:
    findings: frozenset[Finding]
    omitted: tuple[NoteKey, ...] = ()
    not_answering: tuple[NoteKey, ...] = ()
    missing: tuple[NoteKey, ...] = ()
    duplicated: tuple[NoteKey, ...] = ()
    late: tuple[NoteKey, ...] = ()

    @property
    def consistent(self) -> bool:
        return not self.findings

    @property
    def provably_false(self) -> bool:
        return any(f.value.startswith("provably false") for f in self.findings)

    def labels(self) -> list[str]:
        """The findings' names, sorted, or ``["consistent"]``."""
        return sorted(f.value for f in self.findings) or ["consistent"]


def audit(
    offer: Offer,
    receipt: Receipt,
    notes: Iterable[Union[bytes, Outcome, Found]] = (),
    events: Iterable[Event] = (),
    registry: Registry = snp02.REGISTRY,
    cutoff_at: Optional[int] = None,
) -> Audit:
    """Audit a receipt against its offer and the notes found (the offer's relays plus what workers hold).

    ``events`` — for a ``via`` offer, the events the notes are bound to. A note that answers and is not listed is an
    omission when shown on the offer's relays before the receipt's :func:`cutoff` — or before ``cutoff_at`` when
    given, as :func:`latest_cutoff` of every receipt the auditor holds for the offer — else late; a note found
    several times counts by its earliest ``shown``.
    """
    f: set[Finding] = set()
    assert offer.reward is not None
    if (receipt.reward.amount, receipt.reward.unit) != (offer.reward.amount, offer.reward.unit):
        f.add(Finding.FALSE_REWARD)
    want = snp01.split(receipt.reward.amount, [Recipient(p.weight, int(p.min_h, 16)) for p in receipt.pays])
    if any(p.amount != w for p, w in zip(receipt.pays, want)):
        f.add(Finding.FALSE_AMOUNTS)
    listed = list(receipt.notes)
    dups = tuple(k for i, k in enumerate(listed) if k in listed[:i])
    if dups:
        f.add(Finding.FALSE_NOTES)

    by_id = {e.id: e for e in events}
    pool: dict[NoteKey, tuple[Outcome, bool]] = {}
    shown: dict[NoteKey, Optional[int]] = {}
    for n in notes:
        at = n.shown if isinstance(n, Found) else None
        n = n.note if isinstance(n, Found) else n
        o = n if isinstance(n, Outcome) else snp01.verify(n, registry)
        if o.record is None or o.h is None:
            continue
        ev = by_id.get(o.record.binding.hex()) if offer.via else None
        k = NoteKey(o.record.algorithm, o.h)
        pool.setdefault(k, (o, answer(offer, o, ev, registry).ok))
        prev = shown.get(k)
        shown[k] = at if prev is None or (at is not None and at < prev) else prev

    unique = list(dict.fromkeys(listed))
    found = [k for k in unique if k in pool]
    missing = tuple(k for k in unique if k not in pool)
    not_answering = tuple(k for k in found if not pool[k][1])
    if not_answering:
        f.add(Finding.FALSE_NOTES)
    if missing:
        f.add(Finding.UNVERIFIED)
    else:
        per: dict[str, tuple[int, bytes]] = {}
        for k in found:
            rec = pool[k][0].record
            assert rec is not None
            ident = rec.identity.hex()
            w, m = per.get(ident, (0, b"\xff" * 32))
            per[ident] = (w + rec.weight, min(m, k.h))
        stated = {p.identity: (p.weight, bytes.fromhex(p.min_h)) for p in receipt.pays}
        if stated != per:
            f.add(Finding.FALSE_PAY)
    listed_set = set(unique)
    left = [k for k, (_, ok) in pool.items() if ok and k not in listed_set]
    cut = (cutoff(offer, receipt) if cutoff_at is None else cutoff_at) if left else 0
    omitted = tuple(k for k in left if (t := shown[k]) is not None and t < cut)
    late = tuple(k for k in left if k not in omitted)
    if omitted:
        f.add(Finding.OMISSION)
    if late:
        f.add(Finding.LATE)
    return Audit(frozenset(f), omitted, not_answering, missing, dups, late)


_LISTED = {"reward": 2, "pay": 4, "n": 1}


def _canon(ev: Event) -> frozenset:
    return frozenset((t[0],) + t[1 : 1 + _LISTED[t[0]]] for t in ev.tags if t and t[0] in _LISTED)


def equivocates(a: Event, b: Event, offer: Optional[Offer] = None) -> bool:
    """Two receipts by one issuer for one offer whose ``reward``, ``pay`` or ``n`` tags differ as sets, on their
    listed elements, or — given the ``offer`` — whose cutoffs differ (SNP-05 §The receipt). Republishing identical
    tags with the same cutoff is not equivocation. Without ``offer`` the cutoffs are not compared; with it, both
    receipts must be well-formed (:class:`MalformedReceipt` otherwise)."""
    if a.kind != RECEIPT_KIND or b.kind != RECEIPT_KIND or a.pubkey != b.pubkey or a.first("e") != b.first("e"):
        return False
    if _canon(a) != _canon(b):
        return True
    return offer is not None and cutoff(offer, Receipt.from_event(a, offer)) != cutoff(offer, Receipt.from_event(b, offer))


# ------------------------------------------------------------------------------------------------ asking for a destination

DM_UNITS = ("sat", "msat")


def owed_msat(amount: int, unit: str) -> int:
    if unit == "sat":
        return amount * 1000
    if unit == "msat":
        return amount
    raise SharenoteError("a destination is asked by DM only for sat or msat rewards")


def destination_request(
    issuer_sk: "int | bytes", identity: str, receipt_id: str, amount: int, unit: str, content: str, created_at: int
) -> Event:
    """The ``kind:14`` rumor asking ``identity`` for an invoice of its ``amount`` in a receipt (send it with
    :func:`giftwrap.wrap` to the identity's inbox relays)."""
    owed_msat(amount, unit)
    if not is_hex64(receipt_id) or not is_hex64(identity):
        raise SharenoteError("identity and receipt id are 64 lowercase hex")
    return giftwrap.private_message(issuer_sk, [identity], content, created_at, [["e", receipt_id], ["amount", str(amount), unit]])


@dataclass(frozen=True)
class DestinationRequest:
    issuer: str
    identity: str
    receipt_id: str
    amount: int
    unit: str
    id: str

    @property
    def msat(self) -> int:
        return owed_msat(self.amount, self.unit)

    @classmethod
    def from_rumor(cls, r: Event) -> "DestinationRequest":
        p, e, amt = r.all("p"), r.all("e"), r.all("amount")
        if r.kind != giftwrap.DM_KIND or len(p) != 1 or len(e) != 1 or len(amt) != 1 or len(amt[0]) < 2:
            raise SharenoteError("not a destination request")
        if not is_decimal(amt[0][0]) or amt[0][1] not in DM_UNITS:
            raise SharenoteError("amount is a decimal of sat or msat")
        return cls(r.pubkey, p[0][0], e[0][0], int(amt[0][0]), amt[0][1], r.id)


def invoice_answer(identity_sk: "int | bytes", request: DestinationRequest, invoice: str, created_at: int) -> Event:
    """The identity's ``kind:14`` answer: tagged ``e`` with the request's rumor id, a BOLT11 invoice as content."""
    return giftwrap.private_message(identity_sk, [request.issuer], invoice, created_at, [["e", request.id]])


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values: Iterable[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def bech32_decode(s: str) -> Optional[tuple[str, list[int]]]:
    """Decode a bech32 string (no length limit, as BOLT11 needs); None when the checksum or form is wrong."""
    if s.lower() != s and s.upper() != s:
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s) or any(not 33 <= ord(c) <= 126 for c in s):
        return None
    hrp, data = s[:pos], s[pos + 1 :]
    if any(c not in _BECH32 for c in data):
        return None
    vals = [_BECH32.index(c) for c in data]
    if _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + vals) != 1:
        return None
    return hrp, vals[:-6]


def invoice_hrp(invoice: str) -> Optional[str]:
    """The human-readable part of a BOLT11 invoice with a valid bech32 checksum (``lightning:`` prefix allowed)."""
    s = invoice[10:] if invoice.lower().startswith("lightning:") else invoice
    d = bech32_decode(s)
    return d[0] if d else None


_PICO = {"m": 10**9, "u": 10**6, "n": 10**3, "p": 1}


def hrp_amount_msat(hrp: str, network: str = "bc") -> Optional[int]:
    """The amount of a BOLT11 human-readable part in millisatoshi, for ``network`` (``bc`` mainnet, ``tb``, ``bcrt``,
    ``sb``); None when it has no amount, is for another network, or is malformed."""
    prefix = "ln" + network
    if not hrp.startswith(prefix):
        return None
    rest = hrp[len(prefix) :]
    if not rest or not rest[0].isdigit():
        return None  # no amount — or a longer network prefix (lnbcrt… under bc)
    mult = rest[-1] if rest[-1] in _PICO else None
    num = rest[:-1] if mult else rest
    if not re.fullmatch(r"[1-9][0-9]*", num):
        return None
    pico = int(num) * (_PICO[mult] if mult else 10**12)
    return pico // 10 if pico % 10 == 0 else None


def invoice_amount_msat(invoice: str, network: str = "bc") -> Optional[int]:
    hrp = invoice_hrp(invoice)
    return hrp_amount_msat(hrp, network) if hrp else None


_SIGNATURE_WORDS = 104  # a BOLT11 signature: 65 bytes in 5-bit words
_X = 6  # the BOLT11 `x` (expiry) field type


def invoice_expiry(invoice: str) -> Optional[int]:
    """A BOLT11 invoice's own expiry, Unix seconds: its ``timestamp`` (the first 7 data words) plus its first ``x``
    field, 3600 seconds without one. None when it is not in form: no valid bech32 checksum (all lower or all upper
    case), a data part shorter than the timestamp and the 104-word signature, or a tagged field overrunning the
    signature. The signature itself is the wallet's to check."""
    s = invoice[10:] if invoice.lower().startswith("lightning:") else invoice
    d = bech32_decode(s)
    if d is None:
        return None
    w = d[1]
    end = len(w) - _SIGNATURE_WORDS
    if end < 7:
        return None
    ts = 0
    for v in w[:7]:
        ts = ts << 5 | v
    i, x = 7, None
    while i < end:
        if i + 3 > end:
            return None
        typ, n = w[i], w[i + 1] * 32 + w[i + 2]
        if i + 3 + n > end:
            return None
        if typ == _X and x is None:
            x = 0
            for v in w[i + 3 : i + 3 + n]:
                x = x << 5 | v
        i += 3 + n
    return ts + (3600 if x is None else x)


def may_pay_invoice(
    answer_rumor: Event, request: DestinationRequest, paid: Collection[str] = (), network: str = "bc"
) -> bool:
    """Whether the issuer pays an invoice answer: from the identity asked, tagged ``e`` with the request, for exactly
    the amount owed on the issuer's network, and not paid before (``paid`` holds paid request ids and invoices)."""
    if answer_rumor.kind != giftwrap.DM_KIND or answer_rumor.pubkey != request.identity:
        return False
    if answer_rumor.first("e") != request.id or request.id in paid or answer_rumor.content in paid:
        return False
    return invoice_amount_msat(answer_rumor.content, network) == request.msat
