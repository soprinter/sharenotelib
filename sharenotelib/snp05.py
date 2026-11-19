"""SNP-05 Payout Receipts: the issuer's ``kind:1727`` receipts of an offer, their audits, and the zaps that pay them.

* :class:`Receipt` — a pot receipt (:func:`build_receipt`: the reward split, one ``pay`` per identity, one ``n`` per
  counted note) or, for a per_note offer, one series of parts per period (:func:`build_part`: ``period``, ``part``,
  ``final``, ``cap_applied``, amounts spending the cap in list order); ``to_event``; ``from_event`` raising
  :class:`MalformedReceipt` (auditors ignore those).
* :func:`cutoff` / :func:`latest_cutoff`; :func:`audit` (pot) and :func:`audit_period` (the parts of one period) —
  every finding of SNP-05 §Auditing as a :class:`Finding`; :func:`equivocates` compares two receipts.
* Zaps: every payment is a NIP-57 zap whose request has one canonical serialization
  (:func:`canonical_zap_request`, :func:`description_hash`), is paid only against an invoice that matches it exactly
  (:func:`check_invoice`) and counts only once the payee's own wallet confirms it (:func:`received`).
* Settling: a payout names what it settles (``settles`` tags, one may be a range; :func:`parse_settles`), the issuer
  planning it from its own wallet's payments, never from zap receipts (:class:`Sent`, :func:`plan_settles`,
  :func:`plan_ln_periods`); readers judge the payments in payment order, each by its one counting zap receipt
  (:func:`read_zap_receipt`, its bolt11 read by SNP-05's grammar alone, :func:`read_bolt11`; :class:`PaidZap`,
  :func:`judge_payouts`, :func:`judge_ln_payouts`), signed by the payee's LNURL server key the ledger holds; a payout
  names its offer in one ``e`` tag (:func:`payout_zap`). No message carries an invoice.
"""
from __future__ import annotations

import bisect
import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable, Mapping, Optional, Protocol, Sequence, TypeVar, Union

from . import _hostrule, secp256k1, snp01, snp02, snp03
from .errors import SharenoteError
from .nostr import (
    CREATED_AT_RANGE,
    MAX_CREATED_AT,
    Event,
    EventError,
    created_at_in_range,
    is_hex64,
    make_event,
    read_event,
    sign_event,
    verify_event,
)
from ._dec import MAX_WEIGHT_DIGITS, dec, number, pos
from .snp01 import Note, NoteKey, Outcome, Recipient, Registry
from .snp03 import MAX_RELAYS, is_lightning_address, is_relay_url
from .snp04 import (
    MAX_IDENTITY,
    PRICING_PER_NOTE,
    PRICING_POT,
    Contribution,
    Offer,
    Reward,
    answer,
    part_amounts,
)
from .snp04 import Due as NoteDue
from .snp04 import spent as cap_spent

__all__ = [
    "RECEIPT_KIND",
    "MAX_CLOSED",
    "MAX_NOTES",
    "PayLine",
    "Period",
    "Receipt",
    "MalformedReceipt",
    "build_receipt",
    "Listed",
    "before",
    "build_part",
    "cutoff",
    "latest_cutoff",
    "Found",
    "Finding",
    "Audit",
    "audit",
    "amounts_follow_weights",
    "part_spent",
    "audit_period",
    "equivocates",
    "receipt_filter",
    "ZAP_REQUEST_KIND",
    "MAX_PAYER_RELAYS",
    "MAX_ZAP_RELAYS",
    "NoCanonical",
    "canonical_zap_request",
    "description_hash",
    "ZapError",
    "ZapRequest",
    "ZapRelaysError",
    "zap_relays",
    "parse_zap_request",
    "LnurlPay",
    "Invoice",
    "check_invoice",
    "check_payout_request",
    "payout_read",
    "check_payout_invoice",
    "Settled",
    "received",
    "payout_destination",
    "MAX_SETTLES",
    "Settles",
    "SettlesError",
    "parse_settles",
    "Due",
    "plan_settles",
    "ReceiptRef",
    "Span",
    "Ledger",
    "judge_payouts",
    "PaidZap",
    "paid_before",
    "check_callback",
    "PayoutVerdict",
    "LnPayoutVerdict",
    "TagRefusal",
    "TAG_UNKNOWN",
    "TAG_NOT_FINAL",
    "TAG_RANGE_END",
    "TAG_ALREADY_PAID",
    "TAG_AMOUNT",
    "PayeeError",
    "PayoutSignerError",
    "PayoutOfferError",
    "payout_zap",
    "LnLedger",
    "read_payee",
    "split_sent",
    "LnDue",
    "LnPeriod",
    "ln_guest_zap",
    "parse_ln_periods",
    "judge_ln_payouts",
    "RECEIPT_SIGNER",
    "RECEIPT_DUPLICATE",
    "RECEIPT_INVALID",
    "ZAP_RECEIPT_KIND",
    "read_zap_receipt",
    "Bolt11",
    "read_bolt11",
    "MAX_BOLT11",
    "MAX_ZAP_MSAT",
    "MAX_BOLT11_DIGITS",
    "ReceiptError",
    "SentState",
    "Sent",
    "SentError",
    "BooksBehindError",
    "plan_ln_periods",
]

RECEIPT_KIND = 1727
MAX_CLOSED = 2**53 - 1  # `closed`: a decimal without leading zeros, at most 2^53 − 1
MAX_NOTES = 700  # the most n tags one receipt lists


class MalformedReceipt(SharenoteError):
    """A receipt auditors ignore (SNP-05 §Malformed and false)."""


@dataclass(frozen=True)
class PayLine:
    """``["pay", identity, amount, weight, min H]`` (identity and min H in 64 lowercase hex)."""

    identity: str
    amount: int
    weight: int
    min_h: str

    def tag(self) -> list[str]:
        return ["pay", self.identity, str(self.amount), str(self.weight), self.min_h]


@dataclass(frozen=True)
class Period:
    """A part's ``period`` tag: one of the offer's periods, ``[start, end)``, with its index."""

    start: int
    end: int
    index: int


@dataclass(frozen=True)
class _Meta:
    pubkey: Optional[str] = None
    created_at: Optional[int] = None
    event_id: Optional[str] = None


@dataclass(frozen=True)
class Receipt:
    """A well-formed receipt of an offer: a pot receipt (``reward`` set) or a per_note part (``period`` set)."""

    offer_id: str
    reward: Optional[Reward]
    pays: tuple[PayLine, ...]
    notes: tuple[NoteKey, ...]  # in tag order, repeats kept (a repeat is a finding)
    meta: _Meta = field(default_factory=_Meta, compare=False)
    closed: Optional[int] = None  # when the issuer stopped counting, Unix seconds; for a pot offer without closes
    period: Optional[Period] = None
    part: int = 0  # the part's index, from 1
    final: bool = False
    cap_applied: int = 0  # the units of the cap the period's earlier parts spent

    @property
    def is_part(self) -> bool:
        return self.period is not None

    @property
    def id(self) -> Optional[str]:
        return self.meta.event_id

    def pay_of(self, identity: str) -> Optional[PayLine]:
        for p in self.pays:
            if p.identity == identity:
                return p
        return None

    def tags(self) -> list[list[str]]:
        """A pot receipt: e, reward, closed when set, pay…, n…. A part: e, period, part, final when set, cap_applied,
        pay…, n…."""
        t = [["e", self.offer_id]]
        if self.period is None:
            if self.reward is not None:
                t.append(["reward", str(self.reward.amount), self.reward.unit])
            if self.closed is not None:
                t.append(["closed", str(self.closed)])
        else:
            t += [["period", str(self.period.start), str(self.period.end)], ["part", str(self.part)]]
            if self.final:
                t.append(["final"])
            t.append(["cap_applied", str(self.cap_applied)])
        return t + [p.tag() for p in self.pays] + [["n", str(k)] for k in self.notes]

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        return sign_event(sk, RECEIPT_KIND, self.tags(), "", created_at)

    @classmethod
    def from_event(cls, ev: Event, offer: Offer) -> "Receipt":
        """Read a receipt of ``offer`` (a valid SNP-04 offer). Raises :class:`MalformedReceipt` for one auditors
        ignore: not a kind:1727 signed by the offer's issuer; non-empty content; the offer not priced pot or
        per_note; ``e`` not exactly one tag naming the offer; a tag of the other case; for a pot, ``reward`` not
        exactly one positive decimal and a unit, ``closed`` repeated, malformed or present while the offer has
        closes, or no pay or no n; for a part, ``period`` not exactly one of the offer's periods, ``part`` not exactly
        one number from 1, ``final`` repeated, ``cap_applied`` not exactly one decimal, or pay without n or n without
        pay; pay tags each a valid x-only identity, a decimal amount, a weight of at least 1 and a 64-hex min H, no
        two sharing an identity or a min H; n tags each ``<algorithm>:<64 hex H>``, at most 700."""
        bad = MalformedReceipt
        if ev.kind != RECEIPT_KIND:
            raise bad(f"kind {ev.kind}")
        if offer is None or offer.pricing is None or not offer.pricing.known:
            raise bad("e is not a valid SNP-04 offer priced pot or per_note")
        if not created_at_in_range(ev):
            raise bad(f"{CREATED_AT_RANGE}: created_at {ev.created_at}")
        if not verify_event(ev):
            raise bad("not a signed kind:1727 event")
        if ev.pubkey != offer.meta.pubkey:
            raise bad("not signed by the offer's issuer")
        if ev.content != "":
            raise bad("content is not empty")
        es = ev.all("e")
        if len(es) != 1 or len(es[0]) < 1 or es[0][0] != offer.id:
            raise bad("e is not exactly one tag naming the offer")
        pot = offer.pricing.name == PRICING_POT
        for name in (("period", "part", "final", "cap_applied") if pot else ("reward", "closed")):
            if ev.count(name):
                raise bad(f"a {name} tag on a receipt of a {offer.pricing.name} offer")
        reward: Optional[Reward] = None
        closed: Optional[int] = None
        period: Optional[Period] = None
        part, final, cap_applied = 0, False, 0
        if pot:
            if offer.reward is None:
                raise bad("e is not a valid pot offer: no reward")
            rw = ev.all("reward")
            amount = pos(rw[0][0]) if len(rw) == 1 and len(rw[0]) >= 2 else None
            if amount is None or rw[0][1] == "":
                raise bad("reward is not exactly one [reward, amount, unit]")
            reward = Reward(amount, rw[0][1])
            cl = ev.all("closed")
            if cl:
                if offer.closes is not None:
                    raise bad("closed while the offer has closes")
                if len(cl) > 1:
                    raise bad("closed repeated")
                closed = number(cl[0][0]) if cl[0] else None
                if closed is None or closed > MAX_CLOSED:
                    raise bad("closed is not a decimal of at most 2^53 - 1")
        else:
            ps = ev.all("period")
            if len(ps) != 1 or len(ps[0]) < 2:
                raise bad("period is not exactly one [period, start, end]")
            start, end = number(ps[0][0]), number(ps[0][1])
            if start is None or end is None:
                raise bad("period start or end is not a time")
            k = offer.is_period(start, end)
            if k is None:
                raise bad(f"period [{start}, {end}) is not one of the offer's periods")
            period = Period(start, end, k)
            pt = ev.all("part")
            if len(pt) != 1 or len(pt[0]) < 1:
                raise bad("part is not exactly one [part, i]")
            i = number(pt[0][0])
            if i is None or i < 1:
                raise bad("part index is not a number from 1")
            part = i
            nf = ev.count("final")
            if nf > 1:
                raise bad("final repeated")
            final = nf == 1
            ca = ev.all("cap_applied")
            if len(ca) != 1 or len(ca[0]) < 1:
                raise bad("cap_applied is not exactly one decimal")
            ca_v = dec(ca[0][0], MAX_WEIGHT_DIGITS)
            if ca_v is None:
                raise bad(f"cap_applied is not a decimal of at most {MAX_WEIGHT_DIGITS} digits")
            cap_applied = ca_v
        pays: list[PayLine] = []
        ids: set[str] = set()
        min_hs: set[str] = set()
        for p in ev.all("pay"):
            # SNP-01 §Decimals: an amount at most 20 digits, a weight at most 160, by length before converting.
            amount_v, weight_v = (dec(p[1]), pos(p[2], MAX_WEIGHT_DIGITS)) if len(p) >= 4 else (None, None)
            if amount_v is None or weight_v is None or not is_hex64(p[0]) or not is_hex64(p[3]):
                raise bad(f"pay tag not in form: {list(p)!r}")
            if not secp256k1.is_valid_xonly(bytes.fromhex(p[0])):
                raise bad("pay identity is not a BIP-340 x-only key")
            if p[0] in ids or p[3] in min_hs:
                raise bad("two pay tags share an identity or a min H")
            ids.add(p[0])
            min_hs.add(p[3])
            pays.append(PayLine(p[0], amount_v, weight_v, p[3]))
        ns = ev.all("n")
        if len(ns) > MAX_NOTES:
            raise bad(f"{len(ns)} n tags, at most {MAX_NOTES}")
        keys = []
        for n in ns:
            if not n:
                raise bad("n tag without a key")
            k2 = _parse_key(n[0])
            if k2 is None:
                raise bad(f"n {n[0]!r} is not <algorithm>:<H>")
            keys.append(k2)
        if pot and (not pays or not keys):
            raise bad("a pot receipt without pay or n")
        if not pot and (not pays) != (not keys):
            raise bad("a part with pay and no n, or n and no pay")
        return cls(offer.id, reward, tuple(pays), tuple(keys), _Meta(ev.pubkey, ev.created_at, ev.id), closed, period,
                   part, final, cap_applied)


def _parse_key(s: str) -> Optional[NoteKey]:
    """``<algorithm>:<64 lowercase hex>`` with a valid algorithm id (SNP-01), split at the last ``:``."""
    alg, sep, h = s.rpartition(":")
    if not sep or not alg or not snp01.valid_algorithm_id(alg) or not is_hex64(h):
        return None
    return NoteKey(alg, bytes.fromhex(h))


def cutoff(offer: Offer, receipt: Receipt, created_at: Optional[int] = None) -> int:
    """When the issuer stopped counting for a pot receipt (SNP-05 §Pot): the offer's ``closes``, else the receipt's
    ``closed``, never later than its ``created_at`` (the parsed receipt's, unless given), which is the cutoff when
    there is neither. A receipt not yet published (no ``created_at``) is cut off at ``closes`` or ``closed`` alone."""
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
    """The true pot receipt for the contributions the issuer counted: amounts by the split, one ``n`` per note, and —
    for an offer without ``closes``, when given — ``closed``, when counting stopped (the issuer SHOULD give it)."""
    if closed is not None and (offer.closes is not None or not isinstance(closed, int) or isinstance(closed, bool)
                               or not 0 <= closed <= MAX_CLOSED):
        raise SharenoteError("closed is a Unix time of at most 2^53 - 1, for an offer without closes only")
    if offer.pricing is None or offer.pricing.name != PRICING_POT or offer.reward is None:
        raise SharenoteError("a pot receipt needs an offer priced pot")
    if not counted:
        raise SharenoteError("a receipt exists only once at least one note is counted")
    idents = list(counted)
    shares = snp01.split(offer.reward.amount, [Recipient(counted[i].weight, int.from_bytes(counted[i].min_h, "big")) for i in idents])
    pays = tuple(PayLine(i, s, counted[i].weight, counted[i].min_h.hex()) for i, s in zip(idents, shares))
    keys = tuple(k for i in idents for k in counted[i].tally.keys)
    return Receipt(offer.id, offer.reward, pays, keys, closed=closed)


@dataclass(frozen=True)
class Listed:
    """A note a part lists, with the created_at of the event the issuer's stratum minted it in: the time that places
    it in a period and in list order."""

    note: Note
    created_at: int


def before(a: Listed, b: Listed) -> bool:
    """Whether ``a`` is before ``b`` in list order: (created_at, H)."""
    return (a.created_at, a.note.h) < (b.created_at, b.note.h)


def build_part(
    offer: Offer, k: int, part: int, final: bool, cap_applied: int, notes: Sequence[Listed]
) -> tuple[Receipt, int]:
    """The true part ``part`` of the per_note offer's period ``k``: the notes sorted into (created_at, H) order, each
    identity's amount spending the cap from ``cap_applied`` on (:func:`.snp04.part_amounts`), its weight and smallest
    H, the pays in identity order. Returns the part and the units it spent (the next part's cap_applied is
    ``cap_applied`` plus that). Refuses an offer that is not per_note, a period that is not the offer's, more than
    700 notes, a note outside the period or in another algorithm, and a note listed twice."""
    if not offer.per_note:
        raise SharenoteError("a part needs a per_note offer this reader settles")
    b = offer.period(k)
    if b is None or not isinstance(part, int) or isinstance(part, bool) or part < 1 or len(notes) > MAX_NOTES:
        raise SharenoteError(f"period {k}, part {part} or {len(notes)} notes out of range")
    if not isinstance(cap_applied, int) or isinstance(cap_applied, bool) or cap_applied < 0:
        raise TypeError("cap_applied is a non-negative int")
    start, end = b
    ns = sorted(notes, key=lambda n: (n.created_at, n.note.h))
    seen: set[NoteKey] = set()
    for n in ns:
        if n.created_at < start or n.created_at >= end or n.note.record.algorithm != offer.algorithm or n.note.key in seen:
            raise SharenoteError(f"note {n.note.key} outside the period, in another algorithm or listed twice")
        seen.add(n.note.key)
    assert offer.pricing is not None and offer.pricing.rate is not None and offer.pricing.cap is not None
    dues = [NoteDue(n.note.identity, n.note.weight) for n in ns]
    owed, spent_units = part_amounts(offer.pricing.rate, offer.pricing.cap, offer.w, cap_applied, dues)
    pays = []
    for ow in owed:
        mine = [n.note for n in ns if n.note.identity == ow.identity]
        pays.append(PayLine(ow.identity.hex(), ow.amount, sum(n.weight for n in mine), min(n.h for n in mine).hex()))
    pays.sort(key=lambda p: p.identity)
    r = Receipt(offer.id, None, tuple(pays), tuple(n.note.key for n in ns), period=Period(start, end, k), part=part,
                final=final, cap_applied=cap_applied)
    return r, spent_units


def receipt_filter(offer: Offer) -> dict:
    return {"kinds": [RECEIPT_KIND], "authors": [offer.meta.pubkey], "#e": [offer.id]}


# ------------------------------------------------------------------------------------------------ audit


class Finding(str, Enum):
    """The outcomes of an audit (SNP-05 §Auditing), named as the vectors name them."""

    FALSE_REWARD = "provably false: reward"
    FALSE_AMOUNTS = "provably false: amounts"
    FALSE_CAP = "provably false: cap_applied"
    FALSE_ORDER = "provably false: order"
    FALSE_NOTES = "provably false: notes"
    FALSE_PAY = "provably false: pay"
    UNVERIFIED = "unverified"
    OMISSION = "omission"  # left out, on the offer's relays before the cutoff (a part: minted on the stratum)
    LATE = "late"  # left out, not known on the offer's relays before the cutoff


@dataclass(frozen=True)
class Found:
    """A note an auditor holds, with ``shown``: the earliest time, Unix seconds, it knows the note was on one of the
    offer's relays (a relay's ``OK`` when it was published there, or a fetch from there); ``None`` when it does not
    know. For a per_note offer, ``created_at`` is the created_at of the ``kind:1723`` event the issuer published the
    note in (None when unknown) and ``minted`` the auditor's own claim, as the note's minter, that it mined it on the
    issuer's stratum. A bare record or :class:`Outcome` given to :func:`audit` is one shown at an unknown time."""

    note: Union[bytes, Outcome]
    shown: Optional[int] = None
    created_at: Optional[int] = None
    minted: bool = False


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


def _found(n: Union[bytes, Outcome, Found]) -> Found:
    return n if isinstance(n, Found) else Found(n)


def _outcome(n: Union[bytes, Outcome], registry: Registry) -> Outcome:
    if isinstance(n, Outcome):
        return n
    if not isinstance(n, (bytes, bytearray, memoryview)):
        raise TypeError(f"a note is record bytes or an Outcome, not {type(n).__name__}")
    return snp01.verify(bytes(n), registry)


def audit(
    offer: Offer,
    receipt: Receipt,
    notes: Iterable[Union[bytes, Outcome, Found]] = (),
    events: Iterable[Event] = (),
    registry: Registry = snp02.REGISTRY,
    cutoff_at: Optional[int] = None,
) -> Audit:
    """Audit a pot receipt against its offer and the notes found (the offer's relays plus what workers hold).

    ``events`` — for a ``via`` offer, the events the notes are bound to. A note that answers and is not listed is an
    omission when shown on the offer's relays before the receipt's :func:`cutoff` — or before ``cutoff_at`` when
    given, as :func:`latest_cutoff` of every receipt the auditor holds for the offer — else late; a note found
    several times counts by its earliest ``shown``.
    """
    f: set[Finding] = set()
    if receipt.reward is None or offer.reward is None or (receipt.reward.amount, receipt.reward.unit) != (offer.reward.amount, offer.reward.unit):
        f.add(Finding.FALSE_REWARD)
    if receipt.reward is None:
        f.add(Finding.FALSE_AMOUNTS)
    else:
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
    for item in notes:
        fd = _found(item)
        o = _outcome(fd.note, registry)
        if o.record is None or o.h is None:
            continue
        ev = by_id.get(o.record.binding.hex()) if offer.via else None
        k = NoteKey(o.record.algorithm, o.h)
        prev = pool.get(k)
        if prev is None or not prev[1]:
            pool[k] = (o, answer(offer, o, ev, registry).ok)
        p = shown.get(k)
        shown[k] = fd.shown if p is None or (fd.shown is not None and fd.shown < p) else p

    unique = list(dict.fromkeys(listed))
    found = [k for k in unique if k in pool]
    missing = tuple(k for k in unique if k not in pool)
    not_answering = tuple(k for k in found if not pool[k][1])
    if not_answering:
        f.add(Finding.FALSE_NOTES)
    if missing:
        f.add(Finding.UNVERIFIED)
    elif not _pays_match(receipt, [pool[k][0] for k in found]):
        f.add(Finding.FALSE_PAY)
    listed_set = set(unique)
    left = sorted((k for k, (_, ok) in pool.items() if ok and k not in listed_set), key=str)
    cut = (cutoff(offer, receipt) if cutoff_at is None else cutoff_at) if left else 0
    omitted = tuple(k for k in left if (t := shown[k]) is not None and t < cut)
    late = tuple(k for k in left if k not in omitted)
    if omitted:
        f.add(Finding.OMISSION)
    if late:
        f.add(Finding.LATE)
    return Audit(frozenset(f), omitted, not_answering, missing, dups, late)


def _pays_match(receipt: Receipt, outs: Sequence[Union[Outcome, Note]]) -> bool:
    """Weight and smallest H recomputed per identity over the notes, compared with the pay tags both ways."""
    per: dict[str, tuple[int, bytes]] = {}
    for o in outs:
        rec, h = o.record, o.h
        assert rec is not None and h is not None
        ident = rec.identity.hex()
        w, m = per.get(ident, (0, h))
        per[ident] = (w + rec.weight, min(m, h))
    stated = {p.identity: (p.weight, bytes.fromhex(p.min_h)) for p in receipt.pays}
    return stated == per and len(per) == len(receipt.pays)


def amounts_follow_weights(offer: Offer, r: Receipt) -> tuple[bool, bool]:
    """For part ``r`` of per_note ``offer``: ``(binds, ok)`` — whether the cap binds (cap_applied plus rate times the
    part's total weight above cap·W) and, when it does not, whether every pay amount is ⌊rate·weight / W⌋. When the
    cap binds, the amounts need the notes in list order and ``ok`` is True."""
    assert offer.pricing is not None and offer.pricing.rate is not None and offer.pricing.cap is not None
    rate, cap, w = offer.pricing.rate, offer.pricing.cap, offer.w
    total = r.cap_applied + rate * sum(p.weight for p in r.pays)
    if total > cap * w:
        return True, True
    return False, all(p.amount == rate * p.weight // w for p in r.pays)


def part_spent(offer: Offer, r: Receipt) -> int:
    """The units part ``r`` spent, from its pay weights (:func:`.snp04.spent` from its cap_applied)."""
    assert offer.pricing is not None and offer.pricing.rate is not None and offer.pricing.cap is not None
    return cap_spent(offer.pricing.rate, offer.pricing.cap, offer.w, r.cap_applied, sum(p.weight for p in r.pays))


@dataclass
class _Pooled:
    note: Optional[Note]
    key: NoteKey
    answers: bool
    created_at: Optional[int]
    minted: bool


def audit_period(
    offer: Offer,
    parts: Sequence[Receipt],
    found: Iterable[Union[bytes, Outcome, Found]] = (),
    events: Iterable[Event] = (),
    registry: Registry = snp02.REGISTRY,
) -> list[Audit]:
    """Audit the parts an auditor holds of one period of per_note ``offer`` (each well-formed, by
    :meth:`Receipt.from_event`) against the notes it found; one :class:`Audit` per part, in part order (parts sharing
    an index are audited each; :func:`equivocates` names such a pair). Findings:

    * amounts that do not follow from the weights where the cap does not bind (no notes needed);
    * cap_applied not 0 on part 1, or not the previous part's plus the units it spent (no notes needed);
    * a key listed twice in the period's parts; a listed note found that does not answer the offer;
    * when every listed note of a part is found with its created_at: a note outside the period, out of
      (created_at, H) order, or not after every note an earlier part listed (order); weights and tie-breakers
      differing from the notes (pay); amounts differing from the notes in list order (amounts);
    * a listed note found nowhere, or without a created_at: unverified;
    * with a final part held, a note the auditor minted on the issuer's stratum (``Found.minted``), answering the
      offer, inside the period and listed by no part: an omission, in its minter's word.
    """
    ps = sorted(parts, key=lambda r: r.part)
    by_id = {e.id: e for e in events}
    pool: dict[NoteKey, _Pooled] = {}
    for item in found:
        fd = _found(item)
        o = _outcome(fd.note, registry)
        if o.record is None or o.h is None:
            continue  # not a canonical record: it has no key
        k = NoteKey(o.record.algorithm, o.h)
        prev = pool.get(k)
        if prev is not None and prev.answers:
            if prev.created_at is None:
                prev.created_at = fd.created_at
            prev.minted = prev.minted or fd.minted
            continue
        ev = by_id.get(o.record.binding.hex()) if offer.via else None
        a = answer(offer, o, ev, registry)
        pool[k] = _Pooled(a.note if a.ok else None, k, a.ok, fd.created_at, fd.minted)

    reports: list[Audit] = []
    listed_in: dict[NoteKey, int] = {}
    prev_last: Optional[Listed] = None
    final = False
    for i, r in enumerate(ps):
        assert r.period is not None
        f: set[Finding] = set()
        omitted: list[NoteKey] = []
        not_answering: list[NoteKey] = []
        missing: list[NoteKey] = []
        dups: list[NoteKey] = []
        final = final or r.final
        if not amounts_follow_weights(offer, r)[1]:
            f.add(Finding.FALSE_AMOUNTS)
        if r.part == 1 and r.cap_applied != 0:
            f.add(Finding.FALSE_CAP)
        elif r.part != 1 and i > 0 and ps[i - 1].part == r.part - 1:
            if ps[i - 1].cap_applied + part_spent(offer, ps[i - 1]) != r.cap_applied:
                f.add(Finding.FALSE_CAP)
        listed: set[NoteKey] = set()
        notes: list[Listed] = []
        complete = True
        for k in r.notes:
            if k in listed or (listed_in.get(k, 0) != 0 and listed_in[k] != r.part):
                f.add(Finding.FALSE_NOTES)
                dups.append(k)
            listed.add(k)
            listed_in[k] = r.part
            p = pool.get(k)
            if p is None or (p.answers and p.created_at is None):
                complete = False
                f.add(Finding.UNVERIFIED)
                missing.append(k)
            elif not p.answers:
                complete = False
                f.add(Finding.FALSE_NOTES)
                not_answering.append(k)
            else:
                assert p.note is not None and p.created_at is not None
                notes.append(Listed(p.note, p.created_at))
        if complete and notes:
            ordered = True
            for j, n in enumerate(notes):
                if (n.created_at < r.period.start or n.created_at >= r.period.end
                        or (j > 0 and not before(notes[j - 1], n))
                        or (j == 0 and prev_last is not None and not before(prev_last, n))):
                    ordered = False
            if not ordered:
                f.add(Finding.FALSE_ORDER)
            if not _pays_match(r, [n.note for n in notes]):
                f.add(Finding.FALSE_PAY)
            elif not _part_amounts_match(offer, r, notes):
                f.add(Finding.FALSE_AMOUNTS)
        if notes:
            last = notes[-1]
            if prev_last is None or before(prev_last, last):
                prev_last = last
        reports.append(Audit(frozenset(f), tuple(omitted), tuple(not_answering), tuple(missing), tuple(dups)))
    if final and reports:
        first = ps[0].period
        assert first is not None
        extra = [k for k in sorted(pool, key=str)
                 if (p := pool[k]).answers and p.minted and k not in listed_in and p.created_at is not None
                 and first.start <= p.created_at < first.end]
        if extra:
            last_r = reports[-1]
            reports[-1] = Audit(last_r.findings | {Finding.OMISSION}, last_r.omitted + tuple(extra), last_r.not_answering,
                                last_r.missing, last_r.duplicated, last_r.late)
    return reports


def _part_amounts_match(offer: Offer, r: Receipt, notes: Sequence[Listed]) -> bool:
    assert offer.pricing is not None and offer.pricing.rate is not None and offer.pricing.cap is not None
    dues = [NoteDue(n.note.identity, n.note.weight) for n in notes]
    owed, _ = part_amounts(offer.pricing.rate, offer.pricing.cap, offer.w, r.cap_applied, dues)
    for ow in owed:
        p = r.pay_of(ow.identity.hex())
        if p is None or p.amount != ow.amount:
            return False
    return True


def _tag_set(r: Receipt, names: tuple[str, ...]) -> frozenset[tuple[str, ...]]:
    return frozenset(tuple(t) for t in r.tags() if t[0] in names)


def equivocates(offer: Offer, a: Receipt, b: Receipt) -> bool:
    """Whether two receipts of ``offer`` by one issuer equivocate (SNP-05 §Auditing). Two pot receipts equivocate when
    their reward, pay or n tags differ as sets on their listed elements, or their cutoffs differ; identical tags with
    the same cutoff do not. Two parts of one period equivocate when they share an index and differ in their tags, or
    when both are final and are not the same part (another index, or other tags). The same event twice never
    equivocates; receipts of different offers, issuers, cases or periods are not compared."""
    if a.offer_id != b.offer_id or a.meta.pubkey != b.meta.pubkey or (a.id == b.id and a.id) or a.is_part != b.is_part:
        return False
    if not a.is_part:
        return cutoff(offer, a) != cutoff(offer, b) or _tag_set(a, ("reward", "pay", "n")) != _tag_set(b, ("reward", "pay", "n"))
    assert a.period is not None and b.period is not None
    if (a.period.start, a.period.end) != (b.period.start, b.period.end):
        return False
    names = ("cap_applied", "pay", "n")
    same = a.part == b.part and a.final == b.final and _tag_set(a, names) == _tag_set(b, names)
    if a.part == b.part:
        return not same
    return a.final and b.final


# ------------------------------------------------------------------------------------------------ zaps

ZAP_REQUEST_KIND = 9734
MAX_PAYER_RELAYS = 8
MAX_ZAP_RELAYS = MAX_RELAYS + MAX_PAYER_RELAYS

_ZAP_ESC = {"\n": "\\n", '"': '\\"', "\\": "\\\\", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}


class NoCanonical(SharenoteError):
    """A zap request holding a character below U+0020 other than the NIP-01 escapes (\\n \\r \\t \\b \\f), or a
    string that is not valid UTF-8 (a lone surrogate): it has no canonical serialization and is never paid."""


def _q(s: str) -> str:
    return '"' + "".join(_ZAP_ESC.get(c, c) for c in s) + '"'


def canonical_zap_request(ev: Event) -> bytes:
    """The one serialization of a zap request (SNP-05 §Zaps): one JSON object with its keys in the order id, pubkey,
    created_at, kind, tags, content, sig; no whitespace; created_at and kind in decimal; every string in double
    quotes with exactly NIP-01's escapes — \\n \\" \\\\ \\r \\t \\b \\f — and every other character as itself, in UTF-8.
    A zap request read back from any relay, whatever its key order or escaping there, serializes to the same bytes.
    Raises :class:`NoCanonical`."""
    sig = ev.sig if ev.sig is not None else ""
    strs = [ev.id or "", ev.pubkey, ev.content, sig, *(x for t in ev.tags for x in t)]
    for s in strs:
        if not isinstance(s, str):
            raise NoCanonical(f"a {type(s).__name__} where a string belongs")
        try:
            s.encode("utf-8")
        except UnicodeEncodeError:
            raise NoCanonical("a string that is not valid UTF-8") from None
        if any(ord(c) < 0x20 and c not in "\n\r\t\b\f" for c in s):
            raise NoCanonical("a control character without a NIP-01 escape")
    for v in (ev.created_at, ev.kind):
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            raise NoCanonical("created_at and kind are non-negative integers")
    tags = "[" + ",".join("[" + ",".join(_q(x) for x in t) + "]" for t in ev.tags) + "]"
    out = (f'{{"id":{_q(ev.id or "")},"pubkey":{_q(ev.pubkey)},"created_at":{ev.created_at},"kind":{ev.kind},'
           f'"tags":{tags},"content":{_q(ev.content)},"sig":{_q(sig)}}}')
    return out.encode("utf-8")


def description_hash(ev: Event) -> bytes:
    """SHA-256 of the zap request's canonical serialization: the description hash its invoice must carry."""
    return hashlib.sha256(canonical_zap_request(ev)).digest()


class ZapError(SharenoteError):
    """A zap request a Sharenote payee does not count, or a payer does not pay; ``reason`` as the vectors name it."""

    NOT_SIGNED = "not a validly signed kind:9734"
    CREATED_AT = "created-at-range"  # created_at above 2^53 − 1 (JS-1)
    PAYEE = "not exactly one p, a 64 lowercase hex key"
    AMOUNT = "not exactly one amount, a positive number of msat at most 922337203685477580"  # MAX_ZAP_MSAT, P3F13-1
    RELAYS = "relays tag missing or out of bounds"
    CANONICAL = "no canonical serialization"
    INVOICE_AMOUNT = "invoice amount is not the zap request's amount"
    INVOICE_RANGE = "amount outside the server's minSendable and maxSendable"
    INVOICE_HASH = "invoice description hash is not the SHA-256 of the canonical serialization"
    INVOICE_NETWORK = "invoice on another network"
    SERVER_NOSTR = "the LNURL-pay server does not answer allowsNostr with a nostrPubkey"
    # An invoice without a payment hash (64 lowercase hex), or whose payment hash the payer already paid or tried for
    # any zap request, whatever the outcome (P3F9-2): one hash is one payment, so the payout is held and retried with a
    # fresh invoice.
    INVOICE_PAYMENT_HASH = "invoice payment hash missing, or already paid or tried"
    PAYMENT_HASH = "a settled payment without its payment hash"
    RECEIVED = "received amount missing or below the invoice amount"
    CALLBACK = "the LNURL-pay callback is not an https URL"
    # A payout zap request no reader would read the receipt of (SNP-05 §Settling, P3F11-4): the payer MUST NOT pay
    # it, and the payout is held — still owed, paid by a request that reads (go-sharenote ``ErrPayoutUnreadable``).
    PAYOUT_UNREADABLE = "payout-unreadable"

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def zap_relays(payee: Sequence[str], payer: Sequence[str]) -> list[str]:
    """The relays tag values of a zap request: the payee's announced relays (at most 8, each wss://), then at most 8
    of the payer's own not already listed. Raises :class:`ZapRelaysError`."""
    err = ZapRelaysError("zap request relays: the payee's (at most 8) then at most 8 of the payer's, each wss://")
    if len(payee) > MAX_RELAYS or not all(is_relay_url(r) for r in payee):
        raise err
    out = list(payee)
    added = 0
    for r in payer:
        if not is_relay_url(r):
            raise err
        if r in out:
            continue
        if added == MAX_PAYER_RELAYS:
            raise err
        out.append(r)
        added += 1
    return out


class ZapRelaysError(SharenoteError):
    """A relay list breaking the bounds of a zap request."""


@dataclass(frozen=True)
class ZapRequest:
    """What a zap request carries for a Sharenote payment: the payee's key (for a bare Lightning address, its server's
    nostrPubkey), the amount in msat, the relays (the payee's announced ones, then at most 8 of the payer's), and the
    tags of what it pays for (settles, an order's e, access). ``signer`` is the key that signed it (set by
    :func:`parse_zap_request`; ignored by :meth:`event` and :meth:`sign`): any key may sign a zap request that pays
    an order or access; a payout's is the issuer's (SNP-05 §Settling, P3F2M-7). ``id`` is the zap request's event id
    (set by :func:`parse_zap_request`; ignored by :meth:`event` and :meth:`sign`). A payout's payments are ordered by
    their zap receipts, never by the request (:func:`paid_before`, P3F7-4)."""

    payee: str
    amount_msat: int
    relays: tuple[str, ...] = ()
    tags: tuple[tuple[str, ...], ...] = ()
    created_at: int = 0
    content: str = ""
    signer: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "relays", tuple(self.relays))
        object.__setattr__(self, "tags", tuple(tuple(t) for t in self.tags))
        if not isinstance(self.amount_msat, int) or isinstance(self.amount_msat, bool):
            raise TypeError("amount_msat is an int of msat")

    def event_tags(self) -> list[list[str]]:
        return [["p", self.payee], ["amount", str(self.amount_msat)], ["relays", *self.relays]] + [list(t) for t in self.tags]

    def event(self) -> Event:
        """The unsigned kind:9734: tags p, amount, relays, then ``tags``; content ``content``."""
        return make_event("", ZAP_REQUEST_KIND, self.event_tags(), self.content, self.created_at)

    def sign(self, sk: "int | bytes") -> Event:
        """Sign with any key; the result reads back (:func:`parse_zap_request`) or this raises :class:`ZapError`."""
        ev = sign_event(sk, ZAP_REQUEST_KIND, self.event_tags(), self.content, self.created_at)
        parse_zap_request(ev)
        return ev


def parse_zap_request(ev: Event) -> ZapRequest:
    """Read a zap request as a Sharenote payee counts it: a kind:9734 with a valid id and signature (any key may
    sign), exactly one p (64 lowercase hex), exactly one amount (a positive decimal without leading zeros, at most
    :data:`MAX_ZAP_MSAT`, the most a bolt11 a reader reads carries, P3F13-1: a request past it is one whose receipt no
    reader reads, so it is never paid nor counted), one relays tag of 1 to 16 wss:// values, and a canonical serialization. Raises :class:`ZapError`."""
    if ev.kind == ZAP_REQUEST_KIND and not created_at_in_range(ev):
        raise ZapError(ZapError.CREATED_AT)
    if ev.kind != ZAP_REQUEST_KIND or not verify_event(ev):
        raise ZapError(ZapError.NOT_SIGNED)
    ps = ev.all("p")
    if len(ps) != 1 or len(ps[0]) < 1 or not is_hex64(ps[0][0]):
        raise ZapError(ZapError.PAYEE)
    am = ev.all("amount")
    amount = pos(am[0][0]) if len(am) == 1 and len(am[0]) >= 1 else None
    if amount is None or amount > MAX_ZAP_MSAT:  # pos: an exact int, compared as one (never through a float)
        raise ZapError(ZapError.AMOUNT)
    rs = ev.all("relays")
    if len(rs) != 1 or len(rs[0]) < 1 or len(rs[0]) > MAX_ZAP_RELAYS or not all(is_relay_url(r) for r in rs[0]):
        raise ZapError(ZapError.RELAYS)
    try:
        canonical_zap_request(ev)
    except NoCanonical:
        raise ZapError(ZapError.CANONICAL) from None
    rest = tuple(tuple(t) for t in ev.tags if t and t[0] not in ("p", "amount", "relays"))
    return ZapRequest(ps[0][0], amount, tuple(rs[0]), rest, ev.created_at, ev.content, ev.pubkey, ev.id)


@dataclass(frozen=True)
class LnurlPay:
    """What a payee's LNURL-pay server answered (LUD-06, NIP-57): its bounds in msat and its Nostr support."""

    min_sendable: Optional[int]
    max_sendable: Optional[int]
    allows_nostr: bool
    nostr_pubkey: str

    @property
    def zappable(self) -> bool:
        """allowsNostr exactly ``true`` and a nostrPubkey of 64 lowercase hex; a server that does not is never paid;
        neither is one whose callback fails :func:`check_callback`."""
        return self.allows_nostr is True and is_hex64(self.nostr_pubkey)


_CB_HOST = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
_CB_IP6 = frozenset("0123456789abcdefABCDEF:.")
_CB_PORT = frozenset("0123456789")


def check_callback(callback: object) -> None:
    """The payer's check of the callback an LNURL-pay server answered (LUD-06) before calling it (SNP-05 §Zaps,
    Paying, P3F7-2; go-sharenote ``snp05.CheckCallback``, an exact grammar, never a URL parser): ``https://`` in lower
    case, then an authority — a host of letters, digits, ``.`` and ``-``, or a bracketed IPv6 address of hex digits,
    ``:`` and ``.``, and an optional ``:`` with 1 to 5 digits —, then nothing or a ``/`` or ``?`` and the rest; every
    character visible ASCII, no backslash, no ``#``. An IP literal passes the grammar: every connection to it, and
    every redirect, goes through the dial guard (:func:`sharenotelib.snp03.payer_fetch`), which reaches only public
    addresses and follows a redirect only to https; a callback that fails either is never called, and the payout is
    held. Raises :class:`ZapError` (:attr:`ZapError.CALLBACK`)."""
    err = ZapError(ZapError.CALLBACK)
    if not isinstance(callback, str) or not callback.startswith("https://"):
        raise err
    for c in callback:
        if c <= " " or c >= "\x7f" or c in "\\#":
            raise err
    rest = callback[len("https://"):]
    auth = rest
    for k, c in enumerate(rest):
        if c in "/?":
            auth = rest[:k]
            break
    has_port = False
    port = ""
    if auth.startswith("["):
        k = auth.find("]")
        if k < 0:
            raise err
        host, port = auth[:k + 1], auth[k + 1:]
        if port:
            if port[0] != ":":
                raise err
            port, has_port = port[1:], True
        if k == 1 or not set(host[1:k]) <= _CB_IP6:
            raise err
    else:
        host = auth
        k = auth.rfind(":")
        if k >= 0:
            host, port, has_port = auth[:k], auth[k + 1:], True
        if host == "" or not set(host) <= _CB_HOST:
            raise err
    if has_port and (port == "" or len(port) > 5 or not set(port) <= _CB_PORT):
        raise err


@dataclass(frozen=True)
class Invoice:
    """What a payer reads from the invoice the server returned: its amount in msat (None without one), its
    description hash (32 bytes), its network (the BOLT11 prefix: lnbc, lntb, lnbcrt, …) and its payment hash (64
    lowercase hex, P3F9-2)."""

    amount_msat: Optional[int]
    description_hash: bytes
    network: str
    payment_hash: str


def _exact_int(v: object) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def check_invoice(zr: Event, server: LnurlPay, inv: Invoice, network: str,
                  tried: Optional[Callable[[str], bool]]) -> None:
    """The payer's check before paying the invoice returned for zap request ``zr`` (SNP-05 §Zaps, Paying; go-sharenote
    ``snp05.CheckInvoice``): the server zappable, the invoice's amount exactly the request's and within minSendable and
    maxSendable,
    its description hash the SHA-256 of the request's canonical serialization, its network the one the payer pays on,
    and its payment hash one the payer never paid nor tried (:attr:`ZapError.INVOICE_PAYMENT_HASH`, checked last) —
    ``tried`` reports whether the payer's books hold a hash, for any zap request and any outcome (None: none; a
    predicate, so books kept in a database need no copy, P3F9P-7). Any failure raises :class:`ZapError`: the payer
    MUST NOT pay, and the payout is held. An amount that is not an ``int`` (a float such as ``1e3``, a bool, a string)
    never matches. A payout is checked with :func:`check_payout_invoice`."""
    _check_invoice(zr, parse_zap_request(zr), server, inv, network, tried)


def check_payout_request(zr: Event) -> ZapRequest:
    """Whether every reader would count payout zap request ``zr`` (SNP-05 §Settling, P3F11-4, P3F12-3; go-sharenote
    ``snp05.CheckPayoutRequest``), returning it as a payee reads it: ``zr`` read as a payee counts it
    (:func:`parse_zap_request`, whose :class:`ZapError` is raised as is), then read as a reader reads it, raising
    :class:`ZapError` (:attr:`ZapError.PAYOUT_UNREADABLE`) on any failure — its receipt one a reader reads (no
    ``lnurl`` and no ``nonce`` tag, at most one ``P`` tag of 2 or more elements, 64 hex) and the zap level of
    :func:`judge_payouts` / :func:`judge_ln_payouts` as far as it needs no ledger (:func:`payout_read`). It is the
    payout's rule only: :func:`parse_zap_request`, which order and access payments share (SNP-06/07, whose payers may
    be generic NIP-57 wallets writing ``lnurl``), never applies it. :func:`payout_zap` and :func:`ln_guest_zap` always
    build a request that passes."""
    z = parse_zap_request(zr)
    err = ZapError(ZapError.PAYOUT_UNREADABLE)
    if zr.count("lnurl") or zr.count("nonce"):
        raise err
    try:
        payout_read(z)
    except SettlesError:
        raise err from None
    ps = 0
    for t in zr.tags:
        if len(t) >= 2 and t[0] == "P":
            ps += 1
            if ps > 1 or not _hex64_any(t[1]):
                raise err
    return z


def payout_read(z: ZapRequest) -> None:
    """The zap level of a payout judgement that needs no ledger (SNP-05 §Settling, P3F12-3; go-sharenote
    ``snp05.PayoutRead``), the same functions :func:`judge_payouts` and :func:`judge_ln_payouts` run: exactly one
    payee tag in form (:func:`read_payee`: 64 lowercase hex, or an ln: guest's ``ln:<address>`` as SNP-04 row 3
    writes it; else :class:`PayeeError`); for a key payee its settles tags (:func:`parse_settles`), each single tag of a positive msat,
    and exactly one ``e`` tag (:class:`PayoutOfferError`); for an ln: guest its period tags and their one ``e``
    (:func:`parse_ln_periods`). A zap that fails it settles nothing for any reader. Raises :class:`SettlesError`."""
    p = read_payee(z.tags)
    if p.startswith("ln:"):
        parse_ln_periods(z.tags, z.amount_msat)
        return
    for st in parse_settles(z.tags, z.amount_msat):
        if not st.is_range and st.msat == 0:
            raise _zero_single()
    _payout_offer(z.tags)


def _zero_single() -> SettlesError:
    """A payout zap with a single settles tag of 0 msat (zap level, SNP-05 §Settling)."""
    return SettlesError("a single tag of 0 msat names nothing owed to the payee")


def check_payout_invoice(zr: Event, server: LnurlPay, inv: Invoice, network: str,
                         tried: Optional[Callable[[str], bool]]) -> None:
    """:func:`check_invoice` for a payout (SNP-05 §Zaps, Paying, and §Settling; go-sharenote
    ``snp05.CheckPayoutInvoice``): a request every reader counts (:func:`check_payout_request`: the
    :func:`parse_zap_request` error, then :attr:`ZapError.PAYOUT_UNREADABLE`), then every check of
    :func:`check_invoice`. Any failure raises :class:`ZapError`: the payer MUST NOT pay, and the payout is held. A
    failure of :func:`check_invoice`'s checks is a hold at the payee's destination, shown as SNP-08 ``no-pay-address``;
    only a request the payer itself refuses — not valid by SNP-05 §Zaps (:func:`parse_zap_request`'s errors), or
    ``payout-unreadable`` — carries no flag (P3F13-2, P3R14-COR-03)."""
    _check_invoice(zr, check_payout_request(zr), server, inv, network, tried)


def _check_invoice(zr: Event, z: ZapRequest, server: LnurlPay, inv: Invoice, network: str,
                   tried: Optional[Callable[[str], bool]]) -> None:
    if not server.zappable:
        raise ZapError(ZapError.SERVER_NOSTR)
    if _exact_int(inv.amount_msat) is None or inv.amount_msat != z.amount_msat:
        raise ZapError(ZapError.INVOICE_AMOUNT)
    lo, hi = _exact_int(server.min_sendable), _exact_int(server.max_sendable)
    if lo is None or hi is None or z.amount_msat < lo or z.amount_msat > hi:
        raise ZapError(ZapError.INVOICE_RANGE)
    try:
        h = description_hash(zr)
    except NoCanonical:
        raise ZapError(ZapError.INVOICE_HASH) from None
    if not isinstance(inv.description_hash, (bytes, bytearray)) or bytes(inv.description_hash) != h:
        raise ZapError(ZapError.INVOICE_HASH)
    if not inv.network or inv.network != network:
        raise ZapError(ZapError.INVOICE_NETWORK)
    if not is_hex64(inv.payment_hash) or (tried is not None and tried(inv.payment_hash)):
        raise ZapError(ZapError.INVOICE_PAYMENT_HASH)


@dataclass(frozen=True)
class Settled:
    """What the payee's own wallet confirms of an incoming payment: ``payment_hash`` (32 bytes) settled, for an
    invoice of ``amount_msat`` with ``description_hash`` (32 bytes), ``received_msat`` received for it (at least
    ``amount_msat``: a payer may overpay an invoice; required — None never counts, P3F2M-3), at ``settled_at`` (Unix
    seconds). The payment hash is the payment's identity everywhere (P3F-4): the same hash seen again — a re-delivered
    notification, a lookup after a restart — is the same payment and changes nothing; a second payment is one with
    another hash, even for the same zap request. A payment without one (empty or all zero) never counts."""

    amount_msat: Optional[int]
    settled_at: int
    description_hash: bytes
    payment_hash: bytes = b""
    received_msat: Optional[int] = None

    @property
    def has_payment_hash(self) -> bool:
        h = self.payment_hash
        return isinstance(h, (bytes, bytearray)) and len(h) == 32 and any(h)


def received(zr: Event, s: Settled) -> tuple[ZapRequest, int]:
    """A settled payment counts as received for zap request ``zr`` (SNP-05 §Zaps, Received): the request validly
    signed with exactly one amount equal to the invoice's, at least that much received (``received_msat``, else
    :attr:`ZapError.RECEIVED`: less, or none reported, never counts), the invoice's description hash the SHA-256 of
    the request's canonical serialization, and a payment hash (:attr:`Settled.has_payment_hash`, else
    :attr:`ZapError.PAYMENT_HASH`: a payment that cannot be told apart from another never counts). A zap receipt
    (kind:9735) is never proof; only the payee's wallet confirms a payment. Returns the parsed request and the excess
    — what the payer sent above the request's amount (P3F2-5): the payment counts at the amount, and the payee holds
    the excess for refund under the same payment hash. Raises :class:`ZapError`."""
    if not s.has_payment_hash:
        raise ZapError(ZapError.PAYMENT_HASH)
    z = parse_zap_request(zr)
    if _exact_int(s.amount_msat) is None or s.amount_msat != z.amount_msat:
        raise ZapError(ZapError.INVOICE_AMOUNT)
    if _exact_int(s.received_msat) is None or s.received_msat is None or s.received_msat < s.amount_msat:
        raise ZapError(ZapError.RECEIVED)
    try:
        h = description_hash(zr)
    except NoCanonical:
        raise ZapError(ZapError.INVOICE_HASH) from None
    if not isinstance(s.description_hash, (bytes, bytearray)) or bytes(s.description_hash) != h:
        raise ZapError(ZapError.INVOICE_HASH)
    return z, s.received_msat - s.amount_msat


def payout_destination(payee: str, pay: Optional[snp03.Pay]) -> Optional[str]:
    """Where a payout to ``payee`` is paid (SNP-05 §Zaps, Paying, P3F11-5; go-sharenote ``snp05.PayoutDestination``):
    the first pay destination of method lightning of its Pay announcement version (signed by the payee's key; its
    ``d`` is lightning, the only one :meth:`snp03.Pay.from_event` reads, P3F13-3), and only that one — never a later
    one when it does not answer, so a reader learns the one server key of each version it holds, the one the payer
    used; a reader that never saw a version never learns its key, and counts no payout paid by it (P3R13-MON-03). None
    when the payee has no such announcement or it has no lightning destination. When that destination's server is not
    zappable, or its callback or the invoice it answers fails any other check of Paying (:func:`check_callback`,
    :func:`check_payout_invoice`), the payout is held as well (SNP-08 ``no-pay-address``, P3F13-2): still owed, paid
    once its destination answers a usable invoice — its announcement, its address or its server fixed
    (P3R14-UX-L03). ``pay`` is the payee's current valid version, parsed by
    :meth:`snp03.Pay.from_event` (SNP-03: the newest version at the address, not expired, not withdrawn —
    :mod:`sharenotelib.snp03` resolves it), which this function does not check (P3R12-COR-03); an older, expired or
    withdrawn one is never paid by, so pass None and the payout is held."""
    if pay is None or pay.meta.pubkey != payee:
        return None
    return next((d.destination for d in pay.destinations if d.method == snp03.LIGHTNING), None)


# ------------------------------------------------------------------------------------------------ settling

MAX_SETTLES = 24


class SettlesError(SharenoteError):
    """A payout zap whose settles tags break SNP-05 §Settling."""


@dataclass(frozen=True)
class Settles:
    """A payout zap's ``settles`` tag: one receipt — a pot receipt, or a period's final part — with the msat it pays,
    or with ``last`` set, a range of periods from ``first``'s to ``last``'s (both final parts)."""

    first: str
    msat: int
    last: str = ""

    @property
    def is_range(self) -> bool:
        return self.last != ""

    def tag(self) -> list[str]:
        t = ["settles", self.first, str(self.msat)]
        if self.last:
            t.append(self.last)
        return t


def parse_settles(tags: Iterable[Sequence[str]], amount: Optional[int]) -> list[Settles]:
    """The settles tags of a zap request's tags: each ``["settles", <receipt id>, <msat>]`` or ``["settles", <first
    receipt id>, <msat>, <last receipt id>]`` with 64-hex ids and a decimal msat (a 4th element always makes a range,
    so one that is not an id is not in form; elements after it are ignored, SNP-05 §Settling); 1 to 24 of them, at most one a
    range, no receipt named twice, their msat adding up to ``amount``. Raises :class:`SettlesError`."""
    out: list[Settles] = []
    total, ranges = 0, 0
    named: set[str] = set()
    for t in tags:
        if not t or t[0] != "settles":
            continue
        s = _read_settles(t)
        if s is None:
            raise SettlesError(f"{list(t)!r} not in form")
        if s.is_range:
            ranges += 1
        for rid in (s.first, s.last):
            if not rid:
                continue
            if rid in named:
                raise SettlesError(f"receipt {rid} named twice")
            named.add(rid)
        total += s.msat
        out.append(s)
    if not out or len(out) > MAX_SETTLES:
        raise SettlesError(f"{len(out)} settles tags, want 1 to {MAX_SETTLES}")
    if ranges > 1:
        raise SettlesError(f"{ranges} range tags, at most 1")
    if _exact_int(amount) is None or total != amount:
        raise SettlesError(f"settles add up to {total} msat, the zap's amount is {amount!r}")
    return out


def _read_settles(t: Sequence[str]) -> Optional[Settles]:
    """One settles tag in form, else None (go-sharenote ``snp05.readSettles``): ``["settles", <receipt id>, <msat>]``
    or ``["settles", <first receipt id>, <msat>, <last receipt id>]``, 64-hex ids and a decimal msat (a 4th element
    always makes a range; elements after it are ignored). :func:`parse_settles` and the issuer's books
    (:func:`_named`) read a tag alike."""
    msat = dec(t[2]) if len(t) >= 3 else None  # at most 20 digits, by length first (SNP-01 §Decimals)
    if t[0] != "settles" or msat is None or not is_hex64(t[1]) or (len(t) > 3 and not is_hex64(t[3])):
        return None
    return Settles(t[1], msat, t[3] if len(t) > 3 else "")


@dataclass(frozen=True)
class Due:
    """One settlement a payee is owed: a pot receipt, or a period (by its index) whose final part is ``receipt``. What
    it pays is the ledger's (:meth:`Ledger.owed`), never the caller's (P3F9-4): a planned tag always carries what its
    judges compare it with."""

    receipt: str
    period: int


_T = TypeVar("_T")


@dataclass
class _ZapPlan:
    """One payout zap planned over a list of open periods (SNP-05 §Settling; go-sharenote ``snp05.zapPlan``): the
    range ``[a, b]`` (indices into the list, ``a`` = -1 for none), the indices named by one tag each, oldest first, the
    zap's sum, and the indices owing something it leaves for a later zap."""

    a: int = -1
    b: int = -1
    singles: list[int] = field(default_factory=list)
    total: int = 0
    left: list[int] = field(default_factory=list)


def _plan_owed(xs: Sequence[_T], msat: Callable[[_T], int], nxt: Callable[[_T, _T], bool], zap_max: int,
               fold: bool) -> _ZapPlan:
    """Plan one payout zap over ``xs`` — the payee's open periods of one offer, oldest first, each owing at most
    ``zap_max`` (:func:`_plan_bounded` holds the others) — where ``msat`` is what a period owes and ``nxt(prev, cur)``
    whether ``cur`` directly follows ``prev`` (a range settles every period between its ends, so it never spans a gap:
    a period paid already, held, or not open; go-sharenote ``snp05.planOwed``). ``zap_max`` is the most one zap to the
    payee carries (:func:`_zap_bounds`). A period owing nothing (msat 0) may be listed to join two runs; it is only
    ever named inside a range, never by a single tag or as a range end (P3F2M-6), and never left over. With ``fold``,
    past 24 periods owed something, one range folds a contiguous run: the run with the most periods owed something,
    the oldest on a tie, trimmed to ends owed something (P3F2M-5), then cut after its last period that keeps its msat
    within ``zap_max``; a run left with fewer than two periods owed something is no range. The other periods owed
    something follow one tag each, oldest first, each one that keeps the zap within 24 tags and ``zap_max`` msat; the
    rest are left. Without ``fold`` there is no range."""
    p = _ZapPlan()
    if fold and sum(1 for x in xs if msat(x) > 0) > MAX_SETTLES:
        p.a, p.b = _fold_run(xs, msat, nxt, zap_max)
    if p.a >= 0:
        p.total = sum(msat(x) for x in xs[p.a:p.b + 1])
    tags = 1 if p.a >= 0 else 0
    for i, x in enumerate(xs):
        m = msat(x)
        if m == 0 or p.a <= i <= p.b:
            continue
        if tags < MAX_SETTLES and p.total + m <= zap_max:
            p.singles.append(i)
            p.total += m
            tags += 1
        else:
            p.left.append(i)
    return p


def _fold_run(xs: Sequence[_T], msat: Callable[[_T], int], nxt: Callable[[_T, _T], bool],
              zap_max: int) -> tuple[int, int]:
    """The range :func:`_plan_owed` folds, as indices ``(a, b)`` into ``xs``, or ``(-1, -1)`` for none
    (go-sharenote ``snp05.foldRun``): the contiguous run with the most periods owed something (the oldest on a tie),
    from its first period owed something to its last one whose running msat is within ``zap_max``, when that holds at
    least two periods owed something. No period of ``xs`` owes more than ``zap_max`` on its own
    (:func:`_plan_bounded` holds those), so the cut keeps the run's first period."""
    best_a, best_n = -1, 0
    start = 0
    while start < len(xs):
        end = start
        while end + 1 < len(xs) and nxt(xs[end], xs[end + 1]):
            end += 1
        nz = [i for i in range(start, end + 1) if msat(xs[i]) > 0]
        if len(nz) >= 2 and len(nz) > best_n:
            best_a, best_n = nz[0], len(nz)
        start = end + 1
    if best_a < 0:
        return -1, -1
    acc, last, n = 0, -1, 0
    i = best_a
    while i < len(xs) and (i == best_a or nxt(xs[i - 1], xs[i])):
        acc += msat(xs[i])
        if acc > zap_max:
            break
        if msat(xs[i]) > 0:
            last, n = i, n + 1
        i += 1
    return (best_a, last) if n >= 2 else (-1, -1)


def _zap_bounds(min_sendable: object, max_sendable: object) -> tuple[int, int]:
    """The least and the most one zap to a payee carries (SNP-05 §Settling, P3R14-MON-01, N2SF-1, N2SF-4;
    go-sharenote ``snp05.zapBounds``): its LNURL server's ``minSendable``, at least 1 msat (a zap's amount is positive;
    a missing one is 1), and its ``maxSendable``, at most :data:`MAX_ZAP_MSAT`. A missing, non-int or non-positive
    ``max_sendable``, or a ``min_sendable`` above it, is a server no zap can pay: the most is 0, so every period owing
    something is held at the destination (SNP-08 no-pay-address) — never an error of the caller."""
    lo_, hi_ = _exact_int(min_sendable), _exact_int(max_sendable)
    lo = max(lo_ or 0, 1)
    hi = min(hi_, MAX_ZAP_MSAT) if hi_ is not None and hi_ > 0 else 0
    return (lo, hi) if lo <= hi else (lo, 0)


@dataclass
class _Bounded:
    """The outcome of :func:`_plan_bounded` over a list of open periods, as indices into it (go-sharenote
    ``snp05.bounded``): the zap's range ``[a, b]`` (``a`` = -1 for none) and its periods named one tag each (none:
    nothing is sent), and the periods owing something it leaves for a later zap (``rest``), holds at the destination
    (``held``) or carries below the least (``carried``), each ascending."""

    a: int = -1
    b: int = -1
    singles: list[int] = field(default_factory=list)
    rest: list[int] = field(default_factory=list)
    held: list[int] = field(default_factory=list)
    carried: list[int] = field(default_factory=list)


def _plan_bounded(xs: Sequence[_T], msat: Callable[[_T], int], nxt: Callable[[_T, _T], bool], lo: int,
                  hi: int) -> _Bounded:
    """SNP-05 §Settling's frame around one zap's plan (N2SF-3, N2SF-10, N2SF-14, N2SF-21; go-sharenote
    ``snp05.planBounded``): one linear pass, at most two plans. ``xs`` are the open periods, ascending; ``msat`` is
    what each owes, ``nxt`` whether one directly follows another. A period owing more than ``hi`` on its own is held —
    no zap to this destination carries it (``hi`` 0, a server taking no zap, holds every period owing something) — and
    left out before planning (a gap, as a paid period). The zap is planned oldest first (:func:`_plan_owed`, folding
    past 24); a plan reaching ``lo`` is sent, and what it leaves waits (``rest``). A plan below ``lo`` is planned
    again, without a range, from the oldest period owing at least ``lo`` on its own (it fits: none owes more than
    ``hi``) and sent; with none, nothing is sent. Every other period owing something — each owes less than ``lo`` — is
    carried to a later zap (SNP-08 below-min). So whether a period is held depends only on its own msat and the
    server's bounds, never on what else is owed (N2SF-21). A period owing nothing is never in ``rest``, ``held`` or
    ``carried``."""
    cand = [i for i, x in enumerate(xs) if msat(x) <= hi]
    sub = [xs[i] for i in cand]
    start = -1  # the position in cand the sent zap is planned from
    p = _plan_owed(sub, msat, nxt, hi, True)
    if p.total >= lo:
        start = 0
    else:
        k = next((k for k, i in enumerate(cand) if msat(xs[i]) >= lo), -1)
        if k >= 0:
            start, p = k, _plan_owed(sub[k:], msat, nxt, hi, False)
    within = set(cand)
    out = _Bounded()
    left: set[int] = set()
    if start >= 0:
        if p.a >= 0:
            out.a, out.b = cand[start + p.a], cand[start + p.b]
        out.singles = [cand[start + j] for j in p.singles]
        left = {cand[start + j] for j in p.left}
    sent = set(out.singles)
    for i, x in enumerate(xs):
        if msat(x) == 0 or (out.a >= 0 and out.a <= i <= out.b) or i in sent:
            continue
        if i not in within:
            out.held.append(i)
        elif i in left:
            out.rest.append(i)
        else:
            out.carried.append(i)
    return out


@dataclass(frozen=True)
class ReceiptRef:
    """What a receipt id names for a payout check: the offer, whether it is a pot receipt, its period index (a part)
    and whether it is the period's final part."""

    offer: str
    pot: bool
    period: int = 0
    final: bool = False


@dataclass(frozen=True)
class Span:
    """Settlements of one offer: its pot (``pot``, ``from_`` = ``to`` = 0), or its periods ``from_`` to ``to``, both
    included."""

    offer: str
    pot: bool
    from_: int
    to: int


class Ledger(Protocol):
    """What a payout judgement reads about one payee's receipts; spans let a range be checked without walking its
    periods one by one. It holds no payments: what is paid follows from the zaps themselves (:func:`judge_payouts`)."""

    def issuer(self) -> str:
        """The key of the receipts' issuer: only a zap request it signed is a payout (P3F2M-7)."""
        ...

    def server_key(self, key: str) -> bool:
        """Whether ``key`` is the nostrPubkey of an LNURL-pay server the payee's payouts are paid at (P3F9-1,
        P3F9P-1): what the payee's Lightning address answered (LUD-06, the destination of its lightning Pay
        announcement), never a key taken from a zap or a receipt. A set, not one key: a reader MUST keep every server
        key it ever learned for the payee and never drop one on a new lookup (P3F10-7), so a payee that moves its
        Lightning address keeps its old payouts' receipts counting: ``<paid>`` is a function of the payments, the
        receipts and these keys."""
        ...

    def payee(self) -> str:
        """The identity the ledger is kept for: the one a payout's payee tag must name."""
        ...

    def receipt(self, rid: str) -> Optional[ReceiptRef]:
        """Resolve a receipt id the zap names (None when unknown) to what it is — the offer, its pot or the period,
        and whether it is the period's final part. Ids of receipts with the same tags resolve to the same thing (a
        part re-signed unchanged is the same part, P3R1-AUD-08): paid-ness is per (offer, period, payee), never per
        id."""
        ...

    def all_final(self, span: Span) -> bool:
        """Whether every period of a span of periods has its final part published."""
        ...

    def owed(self, span: Span) -> int:
        """The payee's msat over a span: the pot receipt's amount converted with :func:`snp04.pot_msat` (sat ×1000,
        msat ×1; another unit is never settled by zap), or the sum over the parts of its periods (0 for a period
        without any)."""
        ...


class PayeeError(SettlesError):
    """A payout zap without exactly one payee tag in form naming the ledger's payee (:func:`read_payee`,
    P3R1-AUD-07), or an ln: guest address :func:`read_payee` does not read given to a builder (:func:`ln_guest_zap`,
    N2SF-39)."""


class PayoutSignerError(SettlesError):
    """A payout zap whose zap request the receipts' issuer did not sign: a gift, which settles nothing and blocks
    nothing (SNP-05 §Settling, P3F2M-7)."""


def read_payee(tags: Iterable[Sequence[str]]) -> str:
    """A payout zap's one ``["payee", <identity>]`` tag in form — the one payee reader of the planners, the builders,
    the judges and the payer's check (SNP-05 §Settling, N2SF-34, N2SF-36, N2SF-39; go-sharenote ``snp05.ReadPayee``):
    exactly one payee tag whose value is a 64 lowercase hex key, or ``"ln:"`` and a Lightning address as SNP-04 row 3
    writes it — ASCII, no byte A–Z, ``<name>@<domain>`` with a name of a-z 0-9 ``- _ . +`` and a lower-case DNS name
    (:func:`snp03.is_lightning_address`), at most :data:`snp04.MAX_IDENTITY` bytes in all (the value
    :func:`snp04.parse_username` returns for that username, never a runtime's Unicode case tables). Elements after the
    2nd are ignored. Any other — none, two, empty, renamed (``payee2``), mis-cased, not an address — raises
    :class:`PayeeError`: no reader or the issuer's books can read it."""
    out: list[object] = []
    for t in tags:
        if t and t[0] == "payee":
            if len(t) < 2:
                raise PayeeError("payee tag without an identity")
            out.append(t[1])
    if len(out) != 1:
        raise PayeeError(f"{len(out)} payee tags, want exactly 1")
    p = out[0]
    if not isinstance(p, str):
        raise PayeeError("payee identity not a string")
    if p.startswith("ln:"):
        if len(p.encode("utf-8", "surrogatepass")) > MAX_IDENTITY or not is_lightning_address(p[3:]):
            raise PayeeError("an ln: payee is ln: and a Lightning address as SNP-04 row 3 writes it")
        return p
    if not is_hex64(p):
        raise PayeeError("a key payee is 64 lowercase hex")
    return p


def _ln_payee(guest: str) -> str:
    """The payee tag value of an ln: guest at address ``guest`` (go-sharenote ``snp05.lnPayee``; N2SF-39: a guest the
    readers cannot read is refused at the call, never paid or planned under a payee no reader counts). Raises
    :class:`PayeeError`."""
    return read_payee([("payee", "ln:" + guest)])


class PayoutOfferError(SettlesError):
    """A payout zap without exactly one ``["e", <offer id>]`` tag (64 lowercase hex) naming the offer of what it
    settles (SNP-05 §Settling, P3F10-5; go-sharenote ``snp05.ErrPayoutOffer``): readers find a payout's receipts by
    that tag, so a zap without it settles nothing for any reader."""


def _payout_offer(tags: Iterable[Sequence[str]]) -> str:
    """A payout zap's one ``["e", <offer id>]`` tag (elements after the 2nd ignored). Raises
    :class:`PayoutOfferError`."""
    out: list[str] = []
    for t in tags:
        if t and t[0] == "e":
            if len(t) < 2 or not is_hex64(t[1]):
                raise PayoutOfferError("an e tag that is not an offer id (64 lowercase hex)")
            out.append(t[1])
    if len(out) != 1:
        raise PayoutOfferError(f"{len(out)} e tags, want exactly 1: the offer the payout pays")
    return out[0]


def payout_zap(payee: str, offer: str, settles: Sequence[Settles], relays: Sequence[str],
               created_at: int) -> ZapRequest:
    """The payout zap request to ``payee`` — a 64-hex identity, the receipt's pay identity — for the settles tags of
    one offer (:func:`plan_settles`; go-sharenote ``snp05.PayoutZap``): ``p`` the payee's key (NIP-57's recipient,
    P3F10-4), amount the tags' sum, one ``["payee", payee]``, one ``["e", offer]`` (P3F10-5: readers fetch
    ``{"kinds":[9735],"authors":[<server keys>],"#e":[offer]}``), then the settles tags. The issuer signs it
    (:meth:`ZapRequest.sign` with the issuer's key). A sum past :data:`MAX_ZAP_MSAT` is refused (:class:`ZapError`
    :attr:`ZapError.AMOUNT`: no reader reads its receipt, P3R14-AUD-01), so it builds only what
    :func:`parse_zap_request` reads. Raises :class:`PayeeError` for a payee that is not 64 lowercase hex,
    :class:`PayoutOfferError` for such an offer, else :class:`SettlesError`."""
    if not is_hex64(payee):
        raise PayeeError("a payout zap names a 64-hex payee")
    if not is_hex64(offer):
        raise PayoutOfferError("a payout zap names a 64-hex offer")
    tags: list[tuple[str, ...]] = [("payee", payee), ("e", offer)]
    amount = 0
    for st in settles:
        if _exact_int(st.msat) is None:
            raise SettlesError("a settles tag without msat")
        amount += st.msat
        tags.append(tuple(st.tag()))
    if amount > MAX_ZAP_MSAT:  # no reader reads its receipt (P3R14-AUD-01)
        raise ZapError(ZapError.AMOUNT)
    parse_settles(tags, amount)
    return ZapRequest(payee, amount, tuple(relays), tuple(tags), created_at)


# Reasons a payout tag settles nothing while the other tags of its zap are judged on their own (SNP-05 §Settling,
# P3F5-4, P3F5O-2). They are checked in this order; the first that applies is the tag's reason.
TAG_UNKNOWN = "unknown"  # names no receipt the reader holds; for an ln: guest, no period of the offer by its bounds
TAG_NOT_FINAL = "not-final"  # names a period by a part that is not its final part, or a range spans such a period
TAG_RANGE_END = "range-end"  # a range end is a period owing the payee nothing
TAG_ALREADY_PAID = "already-paid"  # settles a period (or pot) a good tag of a zap earlier in the judging order settled
TAG_AMOUNT = "amount"  # its msat is not what the payee is owed for what it names


@dataclass(frozen=True)
class TagRefusal:
    """One payout tag that settles nothing: ``index`` counts the zap's settles tags (for an ln: guest, its period
    tags) from 0 in the order they are written, ``reason`` one of the ``TAG_*`` reasons."""

    index: int
    reason: str


@dataclass(frozen=True)
class PaidZap:
    """One payment of a payout zap as a reader holds it (SNP-05 §Settling, P3F7-4, P3F8-2; go-sharenote
    ``snp05.PaidZap``): the zap request, and the zap receipt (``kind:9735``) published for that payment — the receipt
    whose ``description`` tag is the zap request — with the payment hash of its bolt11 (64 lowercase hex), its id, its
    signer (counting only as a key the ledger's :meth:`Ledger.server_key` names) and its
    ``created_at``, read from the receipt event by :func:`read_zap_receipt` (P3F9-1), which checks its signature, its
    one description and its one bolt11; one built from the event's fields by hand checks none of that. The receipt's
    ``created_at`` and id place the payment in the judging order (:func:`paid_before`). The payee holds the payments
    its wallet received, each with the receipt whose bolt11 carries that payment hash; anyone else the receipts it
    holds, as claims. A payment whose receipt the reader does not hold yet is not judged (P3F7O-2). An issuer judges
    its own payouts from its wallet instead (:class:`Sent`, :func:`plan_settles`), never from receipts. The judges
    trust a PaidZap's fields as :func:`read_zap_receipt` reads them (a payment hash of 64 lowercase hex, a
    ``created_at`` at most 2^53 − 1) and check neither: one built by hand checks none of this (P3F12F-1,
    P3R13-AUD-02)."""

    zap: ZapRequest
    payment_hash: str
    receipt_id: str
    receipt_pubkey: str
    receipt_created_at: int


def paid_before(a: PaidZap, b: PaidZap) -> bool:
    """Whether payment ``a`` comes before ``b`` in the judging order of SNP-05 §Settling (P3F7-4; go-sharenote
    ``snp05.PaidBefore``): the payment order — the lower zap receipt ``created_at``, then the lower receipt id
    (lowercase hex). The first zap actually paid settles a period, and one zap request paid twice is two payments (two
    payment hashes), each with its own receipt."""
    return (a.receipt_created_at, a.receipt_id) < (b.receipt_created_at, b.receipt_id)


ZAP_RECEIPT_KIND = 9735
MAX_BOLT11 = 7089  # the most characters of a bolt11 a reader reads (SNP-05 §Settling, Reading the bolt11)
# The largest invoice amount a reader reads: ⌊(2^63 − 1) / 10⌋ msat, so the digits of a pico amount (10 per msat)
# always fit a signed 64-bit integer.
MAX_ZAP_MSAT = 922337203685477580
# The most digits of a bolt11 amount (SNP-05, P3F11-1; go-sharenote ``snp05.MaxBolt11Digits``): any longer amount
# without leading zeros is past MAX_ZAP_MSAT under every multiplier.
MAX_BOLT11_DIGITS = 19
_HEX_ANY = frozenset("0123456789abcdefABCDEF")
_BECH32_VAL = {c: i for i, c in enumerate("qpzry9x8gf2tvdw0s3jn54khce6mua7l")}
# The bolt11 grammar's fixed widths, in 5-bit words (characters), and the msat of one unit of each multiplier.
_B11_TIMESTAMP, _B11_SIGNATURE, _B11_HASH, _B11_FIELD_P = 7, 104, 52, 1
_B11_MULT = {"": 100_000_000_000, "m": 100_000_000, "u": 100_000, "n": 100}


@dataclass(frozen=True)
class Bolt11:
    """What a reader takes from a zap receipt's bolt11 (SNP-05 §Settling, P3F10-2; go-sharenote ``snp05.Bolt11``): its
    amount in msat (None for an invoice without one) and its one payment hash (64 lowercase hex). Nothing else of the
    invoice is read."""

    amount_msat: Optional[int]
    payment_hash: str


def _bolt11_amount(a: str) -> Optional[int]:
    """The amount of a human-readable part after its currency: 1 to 19 digits without leading zeros (``0`` alone is
    one), by length before converting (P3F11-1), then optionally m, u, n or p."""
    digits, mult = (a[:-1], a[-1]) if not "0" <= a[-1] <= "9" else (a, "")
    d = dec(digits, MAX_BOLT11_DIGITS)
    if d is None:
        return None
    if mult == "p":
        if digits[-1] != "0":
            return None
        v = d // 10
    elif mult in _B11_MULT:
        v = d * _B11_MULT[mult]
    else:
        return None
    return v if v <= MAX_ZAP_MSAT else None


def read_bolt11(s: str) -> Optional[Bolt11]:
    """Read a bolt11 by SNP-05's grammar (§Settling, Reading the bolt11; P3F10-2; go-sharenote ``snp05.ReadBolt11``),
    and nothing more: at most :data:`MAX_BOLT11` characters of lowercase bech32 — a bech32 checksum, never bech32m —
    split at the last ``1``; the human-readable part ``ln``, a currency of one or more a–z, then nothing or an amount
    of 1 to 19 digits without leading zeros (:data:`MAX_BOLT11_DIGITS`) with an optional multiplier m, u, n or p (× 10^11, 10^8, 10^5, 10^2
    msat, or ÷ 10 for p, whose digits end in 0), at most :data:`MAX_ZAP_MSAT` msat; the data part a 7-character
    timestamp, tagged fields — each a type character, 2 length characters (big-endian) and that many data characters
    — ending exactly 104 characters (the signature) before the checksum; exactly one field of type p, of 52
    characters whose last 4 bits are 0: its first 256 bits are the payment hash. The signature and every other field
    (d, h, x, n, 9 …) are not read. None for anything else."""
    if not isinstance(s, str) or len(s) > MAX_BOLT11:
        return None
    sep = s.rfind("1")
    if sep < 1 or len(s) - sep - 1 < 6:
        return None
    hrp = s[:sep]
    if any(not 33 <= ord(c) <= 126 or "A" <= c <= "Z" for c in hrp):
        return None
    words: list[int] = []
    for c in s[sep + 1:]:
        v = _BECH32_VAL.get(c)
        if v is None:
            return None
        words.append(v)
    if _hostrule._polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + words) != 1:
        return None
    words = words[:-6]
    if len(hrp) < 3 or hrp[:2] != "ln":
        return None
    i = 2
    while i < len(hrp) and "a" <= hrp[i] <= "z":
        i += 1
    if i == 2:
        return None
    amount: Optional[int] = None
    if i < len(hrp):
        amount = _bolt11_amount(hrp[i:])
        if amount is None:
            return None
    if len(words) < _B11_TIMESTAMP + _B11_SIGNATURE:
        return None
    fields = words[_B11_TIMESTAMP:len(words) - _B11_SIGNATURE]
    p: Optional[list[int]] = None
    k = 0
    while k < len(fields):
        if k + 3 > len(fields):
            return None
        typ, n = fields[k], fields[k + 1] << 5 | fields[k + 2]
        k += 3
        if k + n > len(fields):
            return None
        if typ == _B11_FIELD_P:
            if p is not None or n != _B11_HASH:
                return None
            p = fields[k:k + n]
        k += n
    if p is None or p[-1] & 0x0F:
        return None
    acc = 0
    for w in p:
        acc = acc << 5 | w
    return Bolt11(amount, (acc >> 4).to_bytes(32, "big").hex())


def _hex64_any(s: object) -> bool:
    """nmilat ``utils.Validate32Key``: 64 hex digits, either case."""
    return isinstance(s, str) and len(s) == 64 and all(c in _HEX_ANY for c in s)


def _nip57_request_ok(req: Event) -> bool:
    """nmilat ``nip57.parseZapRequest``'s rules that a Sharenote payee's :func:`parse_zap_request` does not already
    hold: every ``e`` and ``P`` 64 hex digits of either case and at most one of each (tags of fewer than 2 elements
    skipped). Its amount rule (an int64) always holds for a request whose amount is the bolt11's (at most
    :data:`MAX_ZAP_MSAT`)."""
    e = pp = 0
    for t in req.tags:
        if len(t) < 2 or t[0] not in ("e", "P"):
            continue
        if not _hex64_any(t[1]):
            return False
        if t[0] == "e":
            e += 1
        else:
            pp += 1
    return e <= 1 and pp <= 1


def _one_e(ev: Event) -> Optional[str]:
    """The value of ``ev``'s one ``e`` tag of 2 or more elements; None for none or more than one (shorter ``e`` tags
    carry no value and are not counted, as NIP-57 readers skip them; go-sharenote ``oneE``)."""
    es = [v[0] for v in ev.all("e") if v]
    return es[0] if len(es) == 1 else None


def read_zap_receipt(ev: Event) -> PaidZap:
    """Read a ``kind:9735`` as a reader of payouts does (SNP-05 §Settling, P3F9-1, P3F10; go-sharenote
    ``snp05.ReadZapReceipt``): a valid id and signature, as SNP-01 writes them (``created_at`` at most 2^53 − 1, id and
    pubkey 64, ``sig`` 128 lowercase hex: P3F10-3, P3F12-1); exactly one ``p``, one ``bolt11`` and one ``description`` tag; the bolt11 read by SNP-05's
    grammar (:func:`read_bolt11`, P3F10-2: its amount, which must be there and be the request's amount, and its one
    payment hash — never its signature, description hash, expiry or any other field); the description an event text
    SNP-01 reads (:func:`~sharenotelib.nostr.read_event`, the strict reader: P3F10-3) and a validly signed zap request
    (NIP-57: at most one ``P``, and exactly one ``e`` — of the tags of 2 or more elements, 64 hex — that the receipt
    copies: the receipt's own ``e`` tags of 2 or more elements are exactly one, byte-equal to the request's, P3F11-3,
    so every receipt that counts is one the ``#e`` filter of SNP-05/08 returns) that a Sharenote payee counts (:func:`parse_zap_request`), written in its
    canonical serialization byte for byte (:func:`canonical_zap_request`, P3F9P-5), with no ``lnurl`` tag (P3F10-1:
    no Sharenote payer writes one, so no URL is ever parsed); the receipt's ``p`` the request's ``p``; and neither the
    receipt nor the request carrying a ``nonce`` tag (NIP-13 is never taken on either, P3F9P-3). Anything else raises
    :class:`ReceiptError` (:data:`RECEIPT_INVALID`: one code whatever failed, P3F9P-2). The receipt is checked by
    :func:`~sharenotelib.nostr.verify_event`, as every signed SNP event: a ``created_at`` above 2^53 − 1 is not valid
    (P3F12-1). Which key may sign it, and whose zap request it carries, is the ledger's to say
    (:meth:`Ledger.server_key`, :meth:`Ledger.issuer`). The cheap checks come first, the signatures last. A
    :class:`PaidZap` comes from here: one built from the event's fields by hand checks none of this."""
    bad = ReceiptError(RECEIPT_INVALID)
    if not isinstance(ev, Event) or ev.kind != ZAP_RECEIPT_KIND:
        raise bad
    ps, bs, ds = ev.all("p"), ev.all("bolt11"), ev.all("description")
    if len(ps) != 1 or len(bs) != 1 or len(ds) != 1 or ev.count("nonce") != 0:
        raise bad
    if not ps[0] or not ps[0][0] or not bs[0] or not ds[0] or not ds[0][0]:
        raise bad  # nmilat ParseZapReceipt: a missing p, bolt11 or description
    copied = _one_e(ev)
    if copied is None:
        raise bad
    inv = read_bolt11(bs[0][0])
    if inv is None or inv.amount_msat is None:
        raise bad
    desc = ds[0][0]
    try:
        req = read_event(desc)
    except EventError:
        raise bad from None
    if req.count("nonce") != 0 or req.count("lnurl") != 0 or not _nip57_request_ok(req) or _one_e(req) != copied:
        raise bad
    if not verify_event(ev):
        raise bad
    try:
        z = parse_zap_request(req)
        if canonical_zap_request(req) != desc.encode("utf-8"):
            raise bad
    except (ZapError, NoCanonical):
        raise bad from None
    if ps[0][0] != z.payee or inv.amount_msat != z.amount_msat:
        raise bad
    return PaidZap(z, inv.payment_hash, ev.id, ev.pubkey, ev.created_at)


# The reasons a zap receipt does not count, checked in this order (SNP-05 §Settling, P3F8-2, P3F9-1); between
# RECEIPT_SIGNER and RECEIPT_DUPLICATE, a zap request the issuer did not sign is refused at zap level
# (PayoutSignerError) and never takes its payment hash's one receipt (P3F9P-6).
# Not signed by a key the ledger's server_key names (P3F9-1, P3F10-4: the key is the ledger's, learned from the payee's
# Lightning address, never the zap request's p, which its signer chooses).
RECEIPT_SIGNER = "receipt-signer"
# Another counting receipt of an issuer-signed zap request with the same payment hash comes first in (created_at, id).
RECEIPT_DUPLICATE = "receipt-duplicate"
# An event read_zap_receipt does not read as a zap receipt (P3F9-1, P3F9P-2: every read failure is this one code): its
# payment has no receipt, so it is never judged.
RECEIPT_INVALID = "receipt-invalid"


class ReceiptError(SharenoteError):
    """A payment whose zap receipt does not count (SNP-05 §Settling, P3F8-2; go-sharenote ``snp05.ReceiptError``): the
    payment is not judged, settles nothing and blocks nothing. ``reason`` is one of the ``RECEIPT_*`` reasons."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"snp05: zap receipt: {reason}")
        self.reason = reason


class _Readers(Protocol):
    """What the receipt rule reads of a ledger: the issuer and the payee's LNURL server keys."""

    def issuer(self) -> str: ...

    def server_key(self, key: str) -> bool: ...


def _receipt_reason(pz: PaidZap, ledger: _Readers) -> Optional[SharenoteError]:
    """Why ``pz`` is not judged on its own (None when it may be; :data:`RECEIPT_DUPLICATE` is decided over the
    others; go-sharenote ``snp05.receiptErr``): a :class:`ReceiptError`, or a :class:`PayoutSignerError` for a zap
    request the issuer did not sign (P3F9P-6)."""
    if not pz.receipt_pubkey or not ledger.server_key(pz.receipt_pubkey):
        return ReceiptError(RECEIPT_SIGNER)
    if not pz.zap.signer or pz.zap.signer != ledger.issuer():
        return PayoutSignerError("a payout zap request is signed by the issuer")
    return None


def _reader_order(paid: Sequence[PaidZap], ledger: _Readers) -> tuple[list[int], list[Optional[SharenoteError]]]:
    """The indices of ``paid`` in the order a reader's verdicts come back (P3F8-2; go-sharenote ``snp05.readerOrder``):
    the judging order (:func:`paid_before`; equal keys — one receipt held twice — keep their input order); and for
    each index the reason it is not judged (None: it is). Of the issuer-signed payments whose receipts count on their
    own, only the first of each payment hash counts (P3F9-1: a stranger's zap request never takes a payout's hash). A
    :class:`PaidZap` comes from :func:`read_zap_receipt`, so its receipt ``created_at`` is at most 2^53 − 1
    (P3F12-1)."""
    reasons = [_receipt_reason(pz, ledger) for pz in paid]

    idx = sorted(range(len(paid)), key=lambda i: (paid[i].receipt_created_at, paid[i].receipt_id))
    seen: set[str] = set()
    for i in idx:
        if reasons[i] is not None:
            continue
        if paid[i].payment_hash in seen:
            reasons[i] = ReceiptError(RECEIPT_DUPLICATE)
        seen.add(paid[i].payment_hash)
    return idx, reasons


@dataclass(frozen=True)
class PayoutVerdict:
    """One payment of a payout zap as :func:`judge_payouts` judged it (P3F5-4, P3F7-4, P3F8-2; go-sharenote
    ``snp05.PayoutVerdict``). ``err`` is the refusal of the payment as a whole: its receipt does not count (a
    :class:`ReceiptError`: the payment is not judged) or the zap settles nothing (zap level, a :class:`SettlesError`);
    otherwise ``spans`` are what its good tags settle — single tags first, in tag order, then the range's spans — and
    ``refused`` the tags that settle nothing. ``paid_msat`` is what it adds to the payee's SNP-08 ``<paid>``: the good
    tags' msat, each tag once (a range's msat once, never once per period, P3F4-7); 0 when ``err`` is set."""

    paid: PaidZap
    err: Optional[SharenoteError] = None
    spans: tuple[Span, ...] = ()
    refused: tuple[TagRefusal, ...] = ()
    paid_msat: int = 0

    @property
    def ok(self) -> bool:
        return self.err is None


@dataclass(frozen=True)
class _Judged:
    """One zap judged against what the good tags before it settled: the zap-level error, else the spans its good tags
    settle and the refused tags."""

    err: Optional[SettlesError] = None
    spans: tuple[Span, ...] = ()
    refused: tuple[TagRefusal, ...] = ()


_SPAN_BLOCK = 512  # the most spans a block of a _SpanSet holds; a full block splits in two (P3F10-6)


class _SpanSet:
    """One offer's disjoint spans, sorted by ``from_`` (and so by ``to``), in blocks of at most :data:`_SPAN_BLOCK`
    spans, every block non-empty (go-sharenote ``snp05.spanSet``, P3F10-6): a lookup is a bisection over the blocks by
    their last ``to``, then one inside the block; an insert moves at most one block, whatever order the payments
    settle the periods in (newest first included), so judging n payments never costs O(n²)."""

    def __init__(self) -> None:
        self.blocks: list[list[Span]] = []
        self.lasts: list[int] = []  # each block's last span's ``to``, ascending
        self.tos: list[list[int]] = []  # each block's spans' ``to``, ascending

    def _find(self, from_: int) -> tuple[int, int]:
        """The block holding the first span whose ``to`` is at least ``from_``, and its index in that block; the block
        is ``len(blocks)`` when there is none."""
        b = bisect.bisect_left(self.lasts, from_)
        if b == len(self.blocks):
            return b, 0
        return b, bisect.bisect_left(self.tos[b], from_)

    def overlaps(self, sp: Span) -> bool:
        b, i = self._find(sp.from_)
        return b < len(self.blocks) and self.blocks[b][i].from_ <= sp.to

    def insert(self, sp: Span) -> None:
        """Add ``sp``, which overlaps no span of the set, at its sorted place."""
        b, i = self._find(sp.from_)
        if b == len(self.blocks):
            if b == 0 or len(self.blocks[b - 1]) == _SPAN_BLOCK:
                self.blocks.append([])
                self.tos.append([])
                self.lasts.append(0)
            b = len(self.blocks) - 1
            i = len(self.blocks[b])
        blk, tos = self.blocks[b], self.tos[b]
        blk.insert(i, sp)
        tos.insert(i, sp.to)
        if len(blk) <= _SPAN_BLOCK:
            self.lasts[b] = tos[-1]
            return
        half = len(blk) // 2
        self.blocks[b:b + 1] = [blk[:half], blk[half:]]
        self.tos[b:b + 1] = [tos[:half], tos[half:]]
        self.lasts[b:b + 1] = [tos[half - 1], tos[-1]]

    def last(self) -> Optional[Span]:
        return self.blocks[-1][-1] if self.blocks else None

    def replace_last(self, sp: Span) -> None:
        """Widen the last span to ``sp`` (same ``from_``, a ``to`` no lower): the set stays sorted and disjoint."""
        self.blocks[-1][-1] = sp
        self.tos[-1][-1] = sp.to
        self.lasts[-1] = sp.to


class _Settled:
    """What the good tags judged so far settled: per offer, its pot and its spans of periods. The spans of one offer
    are disjoint — a span is added only once :meth:`has` found it free, and one zap's spans never overlap — so they are
    kept sorted in a chunked list (:class:`_SpanSet`, P3F7-8, P3F10-6): judging n payments costs O(n log n) searches
    and never O(n²) moves, whatever order they settle the periods in."""

    def __init__(self) -> None:
        self.pot: set[str] = set()
        self.spans: dict[str, _SpanSet] = {}

    def has(self, sp: Span) -> bool:
        if sp.pot:
            return sp.offer in self.pot
        xs = self.spans.get(sp.offer)
        return xs is not None and xs.overlaps(sp)

    def add(self, sp: Span) -> None:
        if sp.pot:
            self.pot.add(sp.offer)
            return
        self.spans.setdefault(sp.offer, _SpanSet()).insert(sp)

    @classmethod
    def disjoint(cls, spans: Iterable[Span]) -> "_Settled":
        """``spans`` merged into the disjoint, sorted form (overlapping and adjacent spans joined; go-sharenote
        ``snp05.disjoint``)."""
        s = cls()
        by_offer: dict[str, list[Span]] = {}
        for sp in spans:
            if sp.pot:
                s.pot.add(sp.offer)
            else:
                by_offer.setdefault(sp.offer, []).append(sp)
        for offer, xs in by_offer.items():
            out = _SpanSet()
            for x in sorted(xs, key=lambda x: x.from_):
                la = out.last()
                if la is not None and x.from_ <= la.to + 1:  # overlapping or adjacent (Python ints: no overflow at 2^64 − 1)
                    out.replace_last(Span(offer, False, la.from_, max(la.to, x.to)))
                else:
                    out.insert(x)
            s.spans[offer] = out
        return s


def judge_payouts(paid: Sequence[PaidZap], ledger: Ledger) -> list[PayoutVerdict]:
    """Judge every payment of a payout zap a reader holds for the ledger's payee, as one pure function of the
    payments and the receipts the ledger holds (SNP-05 §Settling, P3F6-4; go-sharenote ``snp05.JudgePayouts``). A
    payment counts only through its zap receipt (P3F8-2, P3F9-1), read by :func:`read_zap_receipt` (``created_at`` at
    most 2^53 − 1, P3F12-1; a payment hash of 64 lowercase hex, P3R13-AUD-02): signed by a key the ledger's :meth:`Ledger.server_key` names
    (:data:`RECEIPT_SIGNER`), its zap request signed by the issuer (else
    :class:`PayoutSignerError`, before any receipt competes for its hash), and the first such receipt of its payment
    hash in (created_at, id) (:data:`RECEIPT_DUPLICATE`); a payment whose receipt does not count is not judged (its
    ``err`` a :class:`ReceiptError`). The others are judged in the payment order (:func:`paid_before`,
    P3F7-4), never in the order they arrived, and the verdicts come back in that order; a reader that learns a payment
    or a receipt judges again, so every reader holding the same payments and receipts gives the same verdicts and the
    same ``<paid>``. Give it the payments that count: for the payee, the ones its wallet received, each with the
    receipt whose bolt11 carries its payment hash; for anyone else, the zap receipts it holds as claims. The issuer
    does not judge its own books with it (:func:`plan_settles`, P3F8-1).

    Zap level — any failure is the verdict's ``err`` and the whole zap settles nothing: its zap request signed by the
    receipts' issuer (:class:`PayoutSignerError`, P3F2M-7); exactly one payee tag, the ledger's payee
    (:class:`PayeeError`); the settles tags in form for the zap's amount (:func:`parse_settles`); exactly one ``e``
    tag (:class:`PayoutOfferError`, P3F10-5), and every receipt the ledger holds that a tag names of that offer; every
    single tag a positive msat; no pot or period named by two single tags; a range
    whose two ends the ledger both holds being from an earlier period to a strictly later one, neither a pot; and no
    range end's period named by a single tag of the zap, both through the period's final part (P3R6-AUD-03, P3F7-5: a
    range end that is not final is refused :data:`TAG_NOT_FINAL`). A single tag names a period only through the
    period's final part (two ids of one re-signed final part are one period); a single tag through a part that is not
    final names nothing — it is refused :data:`TAG_NOT_FINAL`, never counts as naming its period twice and is never
    cut out of a range (P3F6O-3).

    Tag level — each tag on its own, the first reason that applies (:data:`TAG_UNKNOWN`, :data:`TAG_NOT_FINAL`,
    :data:`TAG_RANGE_END`, :data:`TAG_ALREADY_PAID`, :data:`TAG_AMOUNT`): a single tag names a receipt the ledger
    holds, a pot or a period's final part, not settled by an earlier zap's good tag, for exactly the payee's amount; a
    range's ends are held final parts, every period between them has its final part (P3R1-COR-03), its ends owe the
    payee something (P3F2M-6), and the periods it settles — those between its ends that no single tag of the zap names
    — are none settled before and owe the payee exactly its msat. A refused tag settles nothing."""
    done = _Settled()
    idx, reasons = _reader_order(paid, ledger)
    out: list[PayoutVerdict] = []
    for i in idx:
        err = reasons[i]
        if err is not None:
            out.append(PayoutVerdict(paid[i], err))
            continue
        j, msat = _judge_payout(paid[i].zap, ledger, done), 0
        for sp in j.spans:
            done.add(sp)
            msat += ledger.owed(sp)
        out.append(PayoutVerdict(paid[i], j.err, j.spans, j.refused, msat))
    return out


def _judge_payout(z: ZapRequest, ledger: Ledger, done: _Settled) -> _Judged:
    """One zap against what the good tags of the zaps before it settled (go-sharenote ``snp05.judgePayout``)."""
    if not z.signer or z.signer != ledger.issuer():
        return _Judged(PayoutSignerError("a payout zap request is signed by the issuer"))
    try:
        p = read_payee(z.tags)
        if p != ledger.payee() or not is_hex64(p):  # a key payee: ln: is judge_ln_payouts'
            raise PayeeError("the payee tag names another payee")
    except PayeeError as e:
        return _Judged(e)
    try:
        ss = parse_settles(z.tags, z.amount_msat)
    except SettlesError as e:
        return _Judged(e)
    try:
        offer = _payout_offer(z.tags)
    except PayoutOfferError as e:
        return _Judged(e)
    refs: dict[str, Optional[ReceiptRef]] = {}
    for s in ss:
        for rid in (s.first, s.last):
            if not rid:
                continue
            r = ledger.receipt(rid)
            refs[rid] = r
            if r is not None and r.offer != offer:
                return _Judged(SettlesError("a receipt of another offer than the zap's e"))
    singles: set[int] = set()  # periods named by a single tag through a held final part: cut out of the range
    pot = False
    rng: Optional[Settles] = None
    range_at = 0
    for i, s in enumerate(ss):
        if s.is_range:
            f, la = refs.get(s.first), refs.get(s.last)
            if f is not None and la is not None and (f.pot or la.pot or la.period <= f.period):
                return _Judged(SettlesError(f"range {s.first}..{s.last} is not from an earlier period to a later one"))
            rng, range_at = s, i
            continue
        if s.msat == 0:
            return _Judged(_zero_single())
        h = refs.get(s.first)
        if h is None:
            continue
        if h.pot:
            if pot:
                return _Judged(SettlesError("the pot named twice"))
            pot = True
        elif h.final:
            if h.period in singles:
                return _Judged(SettlesError(f"period {h.period} named twice"))
            singles.add(h.period)
    if rng is not None:
        for rid in (rng.first, rng.last):
            h = refs.get(rid)
            if h is not None and h.final and h.period in singles:
                return _Judged(SettlesError(f"range end period {h.period} also named by a single tag"))
    spans: list[Span] = []
    refused: list[TagRefusal] = []
    for i, s in enumerate(ss):
        if s.is_range:
            continue
        h = refs.get(s.first)
        if h is None:
            refused.append(TagRefusal(i, TAG_UNKNOWN))
            continue
        sp = Span(offer, True, 0, 0) if h.pot else Span(offer, False, h.period, h.period)
        reason = ""
        if not h.pot and not h.final:
            reason = TAG_NOT_FINAL
        elif done.has(sp):
            reason = TAG_ALREADY_PAID
        elif ledger.owed(sp) != s.msat:
            reason = TAG_AMOUNT
        if reason:
            refused.append(TagRefusal(i, reason))
        else:
            spans.append(sp)
    if rng is not None:
        cut, reason = _check_range(ledger, done, offer, refs.get(rng.first), refs.get(rng.last), singles, rng.msat)
        if reason:
            refused.append(TagRefusal(range_at, reason))
        else:
            spans.extend(cut)
    return _Judged(None, tuple(spans), tuple(refused))


def _check_range(ledger: Ledger, done: _Settled, offer: str, first: Optional[ReceiptRef], last: Optional[ReceiptRef],
                 singles: set[int], msat: int) -> tuple[list[Span], str]:
    """A range tag's tag-level verdict: the spans it settles, or the reason it settles nothing. The reasons in SNP-05's
    order: unknown, not-final (an end, then a period inside, P3R6-COR-05), range-end, already-paid, amount."""
    if first is None or last is None:
        return [], TAG_UNKNOWN
    if not first.final or not last.final or not ledger.all_final(Span(offer, False, first.period, last.period)):
        return [], TAG_NOT_FINAL
    for p_end in (first.period, last.period):
        if ledger.owed(Span(offer, False, p_end, p_end)) == 0:
            return [], TAG_RANGE_END
    inside = sorted(p for p in singles if first.period < p < last.period)  # an end named by a single: zap level
    cut: list[Span] = []
    frm = first.period
    for p in inside:
        if p > frm:
            cut.append(Span(offer, False, frm, p - 1))
        frm = p + 1
    if frm <= last.period:
        cut.append(Span(offer, False, frm, last.period))
    owed, paid = 0, False
    for sp in cut:
        paid = paid or done.has(sp)
        owed += ledger.owed(sp)
    if paid:
        return [], TAG_ALREADY_PAID
    if owed != msat:
        return [], TAG_AMOUNT
    return cut, ""


@dataclass(frozen=True)
class LnPeriod:
    """What one period tag of an ln: guest's payout zap pays (SNP-05 §Settling, P3R1-MON-04): the offer, the bounds
    [``start``, ``end``) — one period's, or from the start of one period to the end of a later one, a range of
    consecutive periods (N2SF-11) — and the msat paid for them."""

    offer: str
    start: int
    end: int
    msat: int

    def _span(self) -> Span:
        """The time the tag names as a :class:`Span` (``from_`` the start, ``to`` the last second before the end)."""
        return Span(self.offer, False, self.start, self.end - 1)

    def tag(self) -> list[str]:
        """``["period", <offer id>, <start>, <end>, <msat>]``."""
        return ["period", self.offer, str(self.start), str(self.end), str(self.msat)]


def ln_guest_zap(guest: str, server_key: str, periods: Sequence[LnPeriod], relays: Sequence[str],
                 created_at: int) -> ZapRequest:
    """The payout zap request to an ln: guest at Lightning address ``guest`` (SNP-04 §Lightning-address guests):
    ``p`` the LNURL server's nostrPubkey, amount the periods' sum, one ``["payee", "ln:<guest>"]``, one ``["e", <offer
    id>]`` (P3F10-5) and one period tag per period or range of consecutive periods paid (1 to 24, no two sharing a
    second, N2SF-11, each a positive msat, the
    sum at most :data:`MAX_ZAP_MSAT`, else :class:`ZapError` :attr:`ZapError.AMOUNT`, P3R14-AUD-01). The offers'
    issuer signs it (:meth:`ZapRequest.sign` with the issuer's key): a zap request any other key signs pays nothing
    (P3F2M-7). A guest whose ``"ln:<guest>"`` :func:`read_payee` does not read (mis-cased, not SNP-04 row 3's address)
    raises :class:`PayeeError` (N2SF-39): every reader would refuse the zap. Raises :class:`SettlesError` otherwise."""
    tags: list[tuple[str, ...]] = [("payee", _ln_payee(guest))]
    if periods:
        tags.append(("e", periods[0].offer))
    amount = 0
    for p in periods:
        if _exact_int(p.msat) is None or p.msat <= 0:
            raise SettlesError("period without a positive msat")
        amount += p.msat
        tags.append(tuple(p.tag()))
    if amount > MAX_ZAP_MSAT:  # no reader reads its receipt (P3R14-AUD-01)
        raise ZapError(ZapError.AMOUNT)
    parse_ln_periods(tags, amount)
    return ZapRequest(server_key, amount, tuple(relays), tuple(tags), created_at)


def _read_ln_period(t: Sequence[str]) -> Optional[LnPeriod]:
    """One period tag in form, else None (go-sharenote ``snp05.readLnPeriod``): ``["period", <offer id>, <start>,
    <end>, <msat>]``, 64-hex offer, ``start`` < ``end`` numbers of at most 2^53 − 1, msat a positive decimal.
    :func:`parse_ln_periods` and the issuer's books (:func:`_ln_named`) read a tag alike."""
    m = pos(t[4]) if len(t) >= 5 else None  # at most 20 digits, by length first (SNP-01 §Decimals)
    if t[0] != "period" or m is None or not is_hex64(t[1]):
        return None
    start, end = number(t[2]), number(t[3])
    if start is None or end is None or start >= end:
        return None
    return LnPeriod(t[1], start, end, m)


def parse_ln_periods(tags: Iterable[Sequence[str]], amount: Optional[int]) -> list[LnPeriod]:
    """An ln: guest payout's period tags: each ``["period", <offer id>, <start>, <end>, <msat>]``, 64-hex offer,
    ``start`` < ``end`` decimals of at most 2^53 − 1, msat a positive decimal (P3F2M-6); 1 to 24 of them, all of one
    offer (P3F5-5, as settles tags name receipts of one offer), no two overlapping in time (N2SF-11: a tag may name a
    range of consecutive periods, so two tags sharing a second would name one period twice), adding up to ``amount`` (a positive zap amount), no settles tag beside them, and exactly one ``e`` tag naming that offer
    (P3F10-5, :class:`PayoutOfferError`). Raises :class:`SettlesError`."""
    tags = list(tags)
    out: list[LnPeriod] = []
    total = 0
    for t in tags:
        if not t:
            continue
        if t[0] == "settles":
            raise SettlesError("an ln: payout carries no settles tag")
        if t[0] != "period":
            continue
        p = _read_ln_period(t)
        if p is None:
            raise SettlesError(f"{list(t)!r} not in form")
        if out and p.offer != out[0].offer:
            raise SettlesError("period tags of two offers (an ln: payout names one offer, P3F5-5)")
        total += p.msat
        out.append(p)
    if not out or len(out) > MAX_SETTLES:
        raise SettlesError(f"{len(out)} period tags, want 1 to {MAX_SETTLES}")
    if _exact_int(amount) is None or amount is None or amount <= 0 or total != amount:
        raise SettlesError(f"periods add up to {total} msat, the zap's amount is {amount!r}")
    by_start = sorted(out, key=lambda p: p.start)
    for a, b in zip(by_start, by_start[1:]):
        if b.start < a.end:
            raise SettlesError(f"period tags {a.start}..{a.end} and {b.start}..{b.end} overlap")
    if _payout_offer(tags) != out[0].offer:
        raise PayoutOfferError("the e tag names another offer than the periods'")
    return out


class LnLedger(Protocol):
    """What an ln: guest payout judgement reads about one guest's pay under one issuer's offers (P3F2M-8). It holds
    no payments: what is paid follows from the zaps themselves (:func:`judge_ln_payouts`)."""

    def issuer(self) -> str:
        """The offers' issuer: only a zap request it signed is a payout (P3F2M-7)."""
        ...

    def server_key(self, key: str) -> bool:
        """Whether ``key`` is the nostrPubkey of the LNURL-pay server the guest's Lightning address answered (P3F9-1),
        never a key taken from a zap or a receipt; every key it ever learned for the guest is kept (P3F10-7)."""
        ...

    def owed(self, offer: str, start: int, end: int) -> Optional[int]:
        """The guest's pay in msat over ``[start, end)`` of the issuer's ``offer`` when ``start`` and ``end`` are the
        bounds of one of the offer's ENDED periods or of a range of its consecutive ended periods (SNP-04 §Per note:
        the offer's period grid); None otherwise: another offer, bounds off the grid, or an end past the last period
        that has ended (a period still running, or one in the future, has no pay yet). It answers in one step by grid
        arithmetic, summing only the periods that owe the guest something, never one step per period: a paid,
        issuer-signed range may span 2^40 periods, and every reader resolves it (N2SF-17; go-sharenote
        ``snp05.LnLedger.Owed``). A share counts in the period holding the time the issuer accepted it, its acceptance
        time the time the ledger records it; a period has ended once no share accepted inside it can still be
        recorded, and only then does :meth:`owed` answer it, so an ended period's pay is fixed: the issuer's ledger
        never changes it and never un-ends a period (SNP-04 §Lightning-address guests, N2SF-24, N2SF-29)."""
        ...

    def period_end(self, offer: str, start: int) -> Optional[int]:
        """The end of the offer's ENDED period that starts at ``start``, by grid arithmetic (SNP-04 §Per note); None
        when ``start`` is not the start of one of the offer's ended periods (N2SF-25; go-sharenote
        ``snp05.LnLedger.PeriodEnd``)."""
        ...


@dataclass(frozen=True)
class LnPayoutVerdict:
    """One payment of an ln: guest's payout zap as :func:`judge_ln_payouts` judged it (go-sharenote
    ``snp05.LnPayoutVerdict``): ``err`` the refusal of the payment as a whole (its receipt does not count, a
    :class:`ReceiptError`, or the zap level); otherwise the periods its good tags settle, in tag order, and the period
    tags that settle nothing. ``paid_msat`` is what it adds to the guest's SNP-08 ``<paid>``: the good tags' msat, each
    once; 0 when ``err`` is set."""

    paid: PaidZap
    err: Optional[SharenoteError] = None
    periods: tuple[LnPeriod, ...] = ()
    refused: tuple[TagRefusal, ...] = ()
    paid_msat: int = 0

    @property
    def ok(self) -> bool:
        return self.err is None


_LnJudged = tuple[Optional[SettlesError], tuple[LnPeriod, ...], tuple[TagRefusal, ...]]
"""One ln: payout zap judged: its zap-level error, its good period tags and its refused tags."""


def _judge_ln_in_order(zaps: Iterable[ZapRequest], guest: str, ledger: LnLedger,
                       paid: _Settled) -> list[_LnJudged]:
    """Judge ln: payout zaps in the order given, adding the time every good tag settles to ``paid`` (go-sharenote
    ``snp05.judgeLnInOrder``)."""
    out = []
    for z in zaps:
        j = _judge_ln_payout(z, guest, ledger, paid)
        for p in j[1]:
            paid.add(p._span())
        out.append(j)
    return out


def judge_ln_payouts(payments: Sequence[PaidZap], guest: str, ledger: LnLedger) -> list[LnPayoutVerdict]:
    """Judge every payment of a payout zap a reader holds for an ln: guest, as one pure function of the payments and
    the ledger (SNP-05 §Settling, P3F6-4; go-sharenote ``snp05.JudgeLnPayouts``): a payment counts only through its zap
    receipt, as for :func:`judge_payouts` (P3F8-2, P3F9-1: signed by the guest's Lightning-address server key, the
    ledger's); the others in the payment order (:func:`paid_before`, P3F7-4), the
    verdicts in that order. Zap level — any failure is the verdict's ``err``: its zap request signed by the offers'
    issuer (:class:`PayoutSignerError`); its payee tag ``"ln:<guest>"`` (:class:`PayeeError`); its period tags in form
    for its amount, all of one offer (:func:`parse_ln_periods`, P3F5-5). Tag level, each period tag on its own, the
    first reason that applies: :data:`TAG_UNKNOWN` when its bounds are not those of one of the issuer's periods or of
    a range of its consecutive periods, ended (a wrong end, or one past the last ended period, included: N2SF-11,
    N2SF-17), :data:`TAG_ALREADY_PAID` when a good tag of a zap earlier in the judging order paid one of its periods,
    :data:`TAG_AMOUNT` when its msat is not the guest's pay over its periods. A tag is resolved in one step
    (:meth:`LnLedger.owed`): an ln: guest's periods are the ledger's own, no receipt names them. The issuer does not judge its own books with it
    (:func:`plan_ln_periods`, P3F8-1)."""
    paid = _Settled()  # the time of each offer a good tag settled
    idx, reasons = _reader_order(payments, ledger)
    out: list[LnPayoutVerdict] = []
    for i in idx:
        err = reasons[i]
        if err is not None:
            out.append(LnPayoutVerdict(payments[i], err))
            continue
        err, good, refused = _judge_ln_in_order([payments[i].zap], guest, ledger, paid)[0]
        out.append(LnPayoutVerdict(payments[i], err, good, refused, sum((p.msat for p in good), 0)))
    return out


def _judge_ln_payout(z: ZapRequest, guest: str, ledger: LnLedger, paid: _Settled) -> _LnJudged:
    if not z.signer or z.signer != ledger.issuer():
        return PayoutSignerError("a payout zap request is signed by the issuer"), (), ()
    try:
        if read_payee(z.tags) != "ln:" + guest:
            raise PayeeError("the payee tag names another guest")
        ps = parse_ln_periods(z.tags, z.amount_msat)
    except SettlesError as e:
        return e, (), ()
    good: list[LnPeriod] = []
    refused: list[TagRefusal] = []
    for i, p in enumerate(ps):
        owed = ledger.owed(p.offer, p.start, p.end)
        reason = ""
        if _exact_int(owed) is None:
            reason = TAG_UNKNOWN
        elif paid.has(p._span()):
            reason = TAG_ALREADY_PAID
        elif owed != p.msat:
            reason = TAG_AMOUNT
        if reason:
            refused.append(TagRefusal(i, reason))
        else:
            good.append(p)
    return None, tuple(good), tuple(refused)


# ------------------------------------------------------------------------------------------------ the issuer's books


class SentState(str, Enum):
    """What the issuer's own wallet shows of a payout payment it made (SNP-05 §Settling, P3F8-1; go-sharenote
    ``snp05.SentState``)."""

    PENDING = "pending"
    """Its outcome not seen: in flight, or not yet reconciled with the wallet after a crash — and a pay call that
    returned an error or timed out (P3F9-3): a held HTLC can still settle after the payer gave up on it. It names what
    its zap request names, as a settled payment does, until the wallet, asked again by payment hash, shows it settled
    or failed."""
    SETTLED = "settled"
    """The wallet saw it settle: it names what its zap request names, never judged (N2SF-29)."""
    FAILED = "failed"
    """Final (P3F9-3): the wallet reports that payment hash failed with no part of it in flight, or — once the invoice
    has expired — does not know that payment hash at all (N2SF-42: the pay call never left the wallet, refused for
    balance, say, and nothing can pay that invoice any more). It names nothing paid, whatever zap receipt later names
    it. A pay error or a timeout is never FAILED: it stays PENDING until the wallet shows the outcome — or, its invoice
    expired, has never heard of it."""


@dataclass(frozen=True)
class Sent:
    """One payment of a payout zap that the issuer's own wallet made (SNP-05 §Settling, P3F8-1; go-sharenote
    ``snp05.Sent``): a payment the issuer's payout path recorded as a payout before its pay call (N2SF-41), never one
    recognised from its tags. The zap request it paid, the payment hash (64 lowercase hex, one :class:`Sent` per hash) and what
    the wallet shows of it. Zap receipts never enter the issuer's books: a receipt is the payee's server's claim, and
    that server chooses its ``created_at``."""

    zap: ZapRequest
    payment_hash: str
    state: SentState


class SentError(SharenoteError):
    """A list of the issuer's payments that is not a wallet's (go-sharenote ``snp05.ErrSent``): a payment without a
    zap request or whose signer is not 64 lowercase hex (N2SF-34, N2SF-38: the books tell the issuer's own payments by
    it, so a :class:`Sent` built from wallet rows carries it in that form — an npub, upper case or an empty column
    would make every own payment name nothing), a payment hash that is not 64 lowercase hex or listed twice, an unknown
    state — or an issuer key (:meth:`Ledger.issuer`, :meth:`LnLedger.issuer`) that is not 64 lowercase hex. A sibling of :class:`SettlesError`, never one (P3R9-UX-L03): books that are not a wallet's are not a
    refused due list."""


def _check_sent(sent: Sequence[Sent]) -> None:
    """Check that ``sent`` is a wallet's list of payments (go-sharenote ``snp05.checkSent``). Raises
    :class:`SentError`."""
    seen: set[str] = set()
    for i, s in enumerate(sent):
        if not isinstance(s.zap, ZapRequest):
            raise SentError(f"payment {i} has no zap request")
        if not is_hex64(s.zap.signer):
            raise SentError(f"payment {i}: zap request signer not 64 lowercase hex")
        if not is_hex64(s.payment_hash):
            raise SentError(f"payment {i}: payment hash not 64 lowercase hex")
        if s.payment_hash in seen:
            raise SentError(f"payment hash {s.payment_hash} listed twice (one hash is one payment)")
        if not isinstance(s.state, SentState):
            raise SentError(f"payment {i}: unknown state {s.state!r}")
        seen.add(s.payment_hash)


class BooksBehindError(SharenoteError):
    """A plan refused because the issuer's books cannot read one of its own payments (SNP-05 §Settling, N2SF-32;
    N2SF-34; go-sharenote ``snp05.ErrBooksBehind`` / ``*BooksBehindError``): a settled or pending payout zap it signed
    names a receipt its ledger does not hold (a replica or a restore behind its own receipts), its payee tag cannot be
    read (none, two, renamed, mis-cased: it may have paid this payee), or the msat of the tags its books read does not
    add up to the zap's amount (a tag of a later version, such as ``settles2``, or one not in form). Planning then
    could pay a period that payment paid, so nothing is planned until it clears — an own payment whose payee tag cannot
    be read refuses every payee's plan (:func:`split_sent`: the books cannot tell whose it was), the others the
    payee's, on any offer; the caller alerts its operator. Receipts clear when the ledger holds them (re-fetch the receipt from the relays it was
    published to); payments clear only when an SDK reads that zap, so a payment whose tags no version reads (the
    issuer's own bug) stays books-behind for good (N2SF-35). The operator MUST NOT mark a payment failed, or leave it
    out of ``sent``, unless its wallet shows it failed: either names nothing, so the next plan pays its periods again.
    ``receipts`` are the receipt ids the ledger lacks, ``payments`` the payment hashes whose tags the books read do not
    add up to their zap's amount or whose payee tag they cannot read, each ascending, each once. A sibling of :class:`SettlesError` and :class:`SentError`, never one."""

    def __init__(self, receipts: Iterable[str], payments: Iterable[str]) -> None:
        self.receipts: list[str] = sorted(set(receipts))
        self.payments: list[str] = sorted(set(payments))
        super().__init__(f"books behind: receipts the ledger lacks {self.receipts}, payments it cannot read {self.payments}")


class _Behind:
    """What the issuer's books cannot read, collected over all its payments (go-sharenote ``snp05.behind``)."""

    def __init__(self) -> None:
        self.receipts: set[str] = set()
        self.payments: set[str] = set()

    def check(self) -> None:
        """Raise the :class:`BooksBehindError` of what was collected, if anything."""
        if self.receipts or self.payments:
            raise BooksBehindError(self.receipts, self.payments)


def split_sent(sent: Sequence[Sent], issuer: str) -> dict[str, list[Sent]]:
    """The issuer's wallet read once for a payout round (SNP-05 §Settling, N2SF-37; go-sharenote
    ``snp05.SplitSent``; N2SF-43). ``sent`` is every payout payment the issuer's wallet made — to any payee, never
    filtered by the caller. A payout payment is one the issuer's payout path recorded as a payout before its pay call
    (N2SF-41), never one recognised from its tags: a filter by tags drops exactly the payments it cannot read (a
    ``payee2`` payout, paid twice) or takes in a payment that is no payout (a tip whose payee tag is mis-cased,
    stopping every payee). A non-payout payment (a tip, an order, an access payment) is never listed. Returns the
    issuer's own payments that are not failed by payee (:func:`read_payee`: the 64-hex key, or ``"ln:<address>"``),
    each in ``sent``'s order. Call it once per round and give each planner its payee's bucket — :func:`plan_settles`
    the bucket of its ledger's payee, :func:`plan_ln_periods` the bucket of ``"ln:<guest>"`` (a missing bucket is a
    payee never paid) —, so a round costs one pass over the wallet; the whole wallet given to every planner call gives
    the same plan at O(payees × wallet). A payment another key signed, and a failed one, names nothing and is in
    no bucket. Raises :class:`SentError` for books that are not a wallet's or an issuer not 64 lowercase hex, and
    :class:`BooksBehindError` naming every own payment that is not failed and whose payee tag :func:`read_payee`
    cannot read (none, two, renamed, mis-cased): it may have paid any payee, so the whole round — every payee, every
    offer — is refused until it clears."""
    out, b = _split_sent(sent, issuer)
    b.check()
    return out


def _split_sent(sent: Sequence[Sent], issuer: str) -> tuple[dict[str, list[Sent]], _Behind]:
    """:func:`split_sent` with the unreadable own payments returned in the :class:`_Behind` rather than raised, so a
    planner can refuse a payee it cannot read before the books (go-sharenote ``snp05.splitSent``; N2SF-44: sent, payee
    form, books-behind, due). Raises :class:`SentError`."""
    _check_sent(sent)
    if not is_hex64(issuer):
        raise SentError("issuer key not 64 lowercase hex")
    out: dict[str, list[Sent]] = {}
    b = _Behind()
    for s in sent:
        if s.state is SentState.FAILED or s.zap.signer != issuer:
            continue
        try:
            p = read_payee(s.zap.tags)
        except PayeeError:
            b.payments.add(s.payment_hash)
            continue
        out.setdefault(p, []).append(s)
    return out, b


def _named(s: Sent, ledger: Ledger, b: _Behind) -> list[Span]:
    """Every span the issuer's own payment ``s`` to the ledger's payee (its :func:`split_sent` bucket) names, for its
    books (SNP-05 §Settling, N2SF-29;
    go-sharenote ``snp05.named``): each settles tag in form (:func:`_read_settles`) on its own, whatever the rest of
    the zap (its count, its ``e`` tag) — a single tag its receipt's pot or period, a range its periods from one end's
    to the other's (ends of another shape: each end alone). What the books cannot read goes to ``b`` (N2SF-32): a
    receipt id the ledger does not hold, and the payment when its tags in form do not add up to its zap's amount."""
    z = s.zap
    out: list[Span] = []
    total = 0

    def held(rid: str) -> Optional[ReceiptRef]:
        r = ledger.receipt(rid)
        if r is None:
            b.receipts.add(rid)
        return r

    def one(r: ReceiptRef) -> Span:
        return Span(r.offer, True, 0, 0) if r.pot else Span(r.offer, False, r.period, r.period)

    for t in z.tags:
        st = _read_settles(t) if t else None
        if st is None:
            continue
        total += st.msat
        f = held(st.first)
        la = held(st.last) if st.is_range else None
        if f is not None and la is not None and not f.pot and not la.pot and f.offer == la.offer:
            out.append(Span(f.offer, False, min(f.period, la.period), max(f.period, la.period)))
            continue
        if f is not None:
            out.append(one(f))
        if la is not None:
            out.append(one(la))
    if total != z.amount_msat:
        b.payments.add(s.payment_hash)
    return out


def plan_settles(due: Sequence[Due], sent: Sequence[Sent], ledger: Ledger, min_sendable: Optional[int],
                 max_sendable: Optional[int]) -> tuple[list[Settles], list[Due], list[Due], list[Due]]:
    """The settles tags of the issuer's next payout zap to the ledger's payee, the periods left for a later zap, the
    periods held at the destination and the periods carried below the least (SNP-05 §Settling, P3F8-1; go-sharenote
    ``snp05.PlanSettles``). ``due`` is the pot receipt alone, or the periods of one offer whose final part is published,
    that are unpaid to the payee and owe it something (each a final part the ledger holds), ascending — never a pot
    and periods together (:class:`SettlesError`, N2SF-29: a pot is no period, and no range ends at it). A run spans the
    periods between two due ones that the ledger answers as all final, owing the payee nothing and unpaid (N2SF-27:
    a constant number of ledger calls per pair of neighbours), so a payee owed in alternate periods folds like one
    owed in every period; a period owing nothing may also be listed. ``sent`` is the ledger's payee's bucket of the
    round's one :func:`split_sent` call (N2SF-37, N2SF-43: one pass over the wallet per round, never the whole wallet
    per payee); the planner reads it again with :func:`split_sent` as a guard — the whole wallet gives the same plan,
    at O(wallet) per call. The issuer's books are its wallet, never zap receipts (P3F8-1). The ledger's payee is 64 lowercase hex (else
    :class:`SettlesError`) and its issuer too (else :class:`SentError`). The issuer never judges its own
    payments (N2SF-29, as N2SF-24 for ln:): every period and pot named by a zap request it signed for the payee whose
    payment the wallet does not show failed — settled or pending — is left out of ``due``, each settles tag on its own
    in form whatever the rest of its zap (:func:`_named`), so a ledger that answers otherwise later never makes it pay
    one period twice, and a retry never folds a period that may be paid into a range. A failed payment names nothing,
    whatever receipt names it later. Books it cannot read refuse the plan (:class:`BooksBehindError`, N2SF-32,
    N2SF-34): such a payment names a receipt the ledger does not hold, its payee tag cannot be read, or its tags in
    form do not add up to its zap's amount. Then, of the open periods: with at most 24 owed
    something, one tag each; past that one range folds the contiguous run with the most periods owed something, the
    oldest on a tie, trimmed to ends owed something, and the other periods follow one tag each, oldest first, up to 24
    tags in all, the rest left (:func:`_plan_owed`). ``min_sendable`` and ``max_sendable`` are the payee's LNURL-pay
    server's (:func:`_zap_bounds`: one zap carries at least ``min_sendable`` and at most ``max_sendable`` and
    :data:`MAX_ZAP_MSAT`, P3R14-MON-01, N2SF-1): a period owing more than the most on its own is held — no zap to this
    destination carries it, it is left out before folding, as a gap (N2SF-3): SNP-08 no-pay-address, the payee's
    action (N2SF-4; a missing or non-positive ``max_sendable`` holds every period); the range is cut and the other
    periods join only while the sum stays within the most, and what does not fit waits for a later zap (``rest``). One
    linear pass, at most two plans (:func:`_plan_bounded`, N2SF-10, N2SF-14, N2SF-21): a plan below ``min_sendable``
    is planned again without a range from the oldest period owing at least ``min_sendable`` on its own; every other
    period owing something — each below ``min_sendable`` — is ``carried`` (SNP-08 below-min). Only a period over the
    most, or every period at a server taking no zap, is ``held``. A period owing nothing is only ever named inside the range and never in
    ``rest``, ``held`` or ``carried``. Each due entry pays what the ledger says the payee is owed for it
    (:meth:`Ledger.owed`, P3F9-4: the amount the judges compare the tag with). Nothing open owed something is no error
    (P3F9-5): no tags, nothing left, held or carried — a paid-up payee. An error is always the caller's input, in this
    order (N2SF-44): :class:`SentError` for books that are not a wallet's; :class:`SettlesError` for a ledger payee
    not 64 lowercase hex (checked before the books, so a payee in another form is never reported books-behind);
    :class:`BooksBehindError` for books it cannot read (:func:`split_sent`'s, then the payee's own); and
    :class:`SettlesError` for a due list that is not the ledger's — a due receipt that is not a held pot receipt or
    final part of its period, a pot beside other due receipts, due receipts of two offers, due periods not ascending, a ledger amount that is not a
    non-negative int, or a pot owing no msat (a pot in a unit not settled by zap, SNP-04; P3F9P-9)."""
    own, b = _split_sent(sent, ledger.issuer())
    if not is_hex64(ledger.payee()):  # read_payee's key form: plan_settles pays a receipt's 64-hex pay identity (N2SF-44)
        raise SettlesError("the ledger's payee is not 64 lowercase hex")
    blocked: list[Span] = []
    for s in own.get(ledger.payee(), ()):
        blocked.extend(_named(s, ledger, b))
    b.check()
    paid = _Settled.disjoint(blocked)
    open_: list[tuple[Due, int]] = []
    offer = ""
    for i, d in enumerate(due):
        r = ledger.receipt(d.receipt)
        if r is None or (not r.pot and (not r.final or r.period != d.period)):
            raise SettlesError(f"due {d.receipt} is not a held pot receipt or final part of period {d.period}")
        if r.pot and len(due) > 1:
            raise SettlesError("due holds a pot and other receipts (a pot is planned alone)")
        if offer and r.offer != offer:
            raise SettlesError("due receipts of two offers")
        if i > 0 and d.period <= due[i - 1].period:
            raise SettlesError("due periods not in ascending order")
        offer = r.offer
        sp = Span(r.offer, True, 0, 0) if r.pot else Span(r.offer, False, d.period, d.period)
        m = ledger.owed(sp)
        if _exact_int(m) is None or m < 0:
            raise SettlesError(f"due {d.receipt}: the ledger owes no msat for it")
        if r.pot and m == 0:
            raise SettlesError(f"due pot {d.receipt}: not settled by zap (no msat)")
        if not paid.has(sp):
            open_.append((d, m))
    lo, hi = _zap_bounds(min_sendable, max_sendable)

    def nxt(a: tuple[Due, int], b: tuple[Due, int]) -> bool:
        """b directly follows a, or every period between them folds (N2SF-27)."""
        if b[0].period == a[0].period + 1:
            return True
        gap = Span(offer, False, a[0].period + 1, b[0].period - 1)
        if paid.has(gap) or not ledger.all_final(gap):
            return False
        m = ledger.owed(gap)
        return _exact_int(m) is not None and m == 0

    pb = _plan_bounded(open_, lambda o: o[1], nxt, lo, hi)
    tags: list[Settles] = []
    if pb.a >= 0:
        tags.append(Settles(open_[pb.a][0].receipt, sum(o[1] for o in open_[pb.a:pb.b + 1]), open_[pb.b][0].receipt))
    tags += [Settles(open_[i][0].receipt, open_[i][1]) for i in pb.singles]

    def dues(idx: list[int]) -> list[Due]:
        return [open_[i][0] for i in idx]

    return tags, dues(pb.rest), dues(pb.held), dues(pb.carried)


@dataclass(frozen=True)
class LnDue:
    """One ended period of an offer an issuer plans an ln: guest's payout over: the offer and the period's start
    (SNP-04 §Per note). Its end is the ledger's (:meth:`LnLedger.period_end`: the offer's grid), so a due entry is one
    period by construction (N2SF-25), and the guest's pay for it is the ledger's (:meth:`LnLedger.owed`), never the
    caller's (P3R10-MON-02, as :class:`Due` for :func:`plan_settles`)."""

    offer: str
    start: int


def plan_ln_periods(due: Sequence[LnDue], sent: Sequence[Sent], guest: str, ledger: LnLedger,
                    min_sendable: Optional[int], max_sendable: Optional[int]
                    ) -> tuple[list[LnPeriod], list[LnPeriod], list[LnPeriod], list[LnPeriod]]:
    """The period tags of the issuer's next payout zap to an ln: guest (for :func:`ln_guest_zap`), the periods left
    for a later zap, the periods held at the destination and the periods carried below the least (SNP-05 §Settling,
    P3F8-1, P3F8P-2; go-sharenote ``snp05.PlanLnPeriods``). ``due`` is the ended periods of one offer unpaid to the
    guest and owing it something, by their starts, ascending; each pays the ledger's msat (P3R10-MON-02). A run spans
    the periods between two due ones that the ledger answers as owing the guest nothing and that no payment names
    (N2SF-27: one :meth:`LnLedger.owed` call per pair of neighbours), so a guest owed in alternate periods folds like
    one owed in every period; a period owing nothing may also be listed. ``sent`` is the bucket of ``"ln:<guest>"`` of
    the round's one :func:`split_sent` call (N2SF-37, N2SF-43), as for :func:`plan_settles`. A guest whose ``"ln:<guest>"`` :func:`read_payee` does not read is :class:`SettlesError`
    (N2SF-39). The issuer never re-judges its own payments against its ledger (N2SF-24): every period named
    by a zap request it signed for the guest whose payment the wallet does not show failed — settled or pending —,
    each period tag on its own whatever the rest of its zap (:func:`_ln_named`, N2SF-29), is left out of ``due``,
    whatever a judge would answer for that tag now; a payment whose payee tag cannot be read or whose tags in form do
    not add up to its zap's amount refuses the plan (:class:`BooksBehindError`, N2SF-32, N2SF-34). An ended period's pay is fixed (SNP-04 §Lightning-address guests),
    so the issuer's own good tag stays good; a ledger that later changes an ended period's pay or un-ends a period (a
    replica or a restore behind the clock) can never make the issuer pay one period twice. A failed payment names nothing. The open periods are planned as
    :func:`plan_settles` plans them (:func:`_plan_bounded`, N2SF-10, N2SF-14, N2SF-21): one tag each, and past 24 owing
    something one tag folds the contiguous run with the most periods owing something into a range (N2SF-11:
    ``["period", <offer>, <first start>, <last end>, <sum>]``, first in the list); a period owing nothing joins a run
    and is never in rest, held or carried. Nothing open is no error (P3F9-5): no periods, nothing left, held or
    carried. An error is always the caller's input, in this order (N2SF-44): :class:`SentError` for books that are
    not a wallet's; :class:`SettlesError` for a guest :func:`read_payee` does not read (before the books);
    :class:`BooksBehindError` for books it cannot read; and :class:`SettlesError` for a due list that is not the
    ledger's (a start that is not one of the offer's ended periods, two offers, not ascending)."""
    own, b = _split_sent(sent, ledger.issuer())
    try:
        payee = _ln_payee(guest)
    except PayeeError:  # N2SF-39, N2SF-44: a guest the readers cannot read (mis-cased) — its own payments name nothing
        raise SettlesError(f"guest {guest!r} is not an ln: address read_payee reads") from None
    named: list[Span] = []
    for s in own.get(payee, ()):
        named.extend(_ln_named(s, b))
    b.check()
    out = _Settled.disjoint(named)
    open_: list[LnPeriod] = []
    prev = 0
    for i, d in enumerate(due):
        end = _exact_int(ledger.period_end(d.offer, d.start)) if _exact_int(d.start) is not None else None
        o = ledger.owed(d.offer, d.start, end) if end is not None and end > d.start else None
        if end is None or o is None or _exact_int(o) is None or o < 0:
            raise SettlesError(f"due period {d.offer}:{d.start} is not one of the issuer's ended periods")
        if i > 0 and (d.offer != due[0].offer or d.start <= prev):
            raise SettlesError("due periods not of one offer, ascending")
        prev = d.start
        p = LnPeriod(d.offer, d.start, end, o)
        if not out.has(p._span()):
            open_.append(p)  # a period owing 0 stays: it may join a run (N2SF-11)
    lo, hi = _zap_bounds(min_sendable, max_sendable)

    def nxt(a: LnPeriod, b: LnPeriod) -> bool:
        """b directly follows a, or every period between them folds (N2SF-27)."""
        if b.start == a.end:
            return True
        if b.start < a.end or out.has(Span(a.offer, False, a.end, b.start - 1)):
            return False
        m = ledger.owed(a.offer, a.end, b.start)
        return _exact_int(m) is not None and m == 0

    pb = _plan_bounded(open_, lambda p: p.msat, nxt, lo, hi)
    periods: list[LnPeriod] = []
    if pb.a >= 0:
        periods.append(LnPeriod(open_[pb.a].offer, open_[pb.a].start, open_[pb.b].end,
                                sum(p.msat for p in open_[pb.a:pb.b + 1])))
    periods += [open_[i] for i in pb.singles]

    def pick(idx: list[int]) -> list[LnPeriod]:
        return [open_[i] for i in idx]

    return periods, pick(pb.rest), pick(pb.held), pick(pb.carried)


def _ln_named(s: Sent, b: _Behind) -> list[Span]:
    """Every span the period tags of the issuer's own ln: payment ``s`` name, for its books (SNP-05 §Settling,
    N2SF-29; go-sharenote ``snp05.lnNamed``): each tag in form (:func:`_read_ln_period`) on its own, whatever the rest
    of its zap (its count, its ``e`` tag). When the tags in form do not add up to the zap's amount (a tag of a later
    version, or one not in form) the payment goes to ``b`` (N2SF-32)."""
    out: list[Span] = []
    total = 0
    for t in s.zap.tags:
        p = _read_ln_period(t) if t else None
        if p is not None:
            total += p.msat
            out.append(p._span())
    if total != s.zap.amount_msat:
        b.payments.add(s.payment_hash)
    return out
