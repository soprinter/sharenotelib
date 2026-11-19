"""P3 vector kinds of SNP-05 (see the package docstring): canonical, zap_request, check_invoice, bolt11, zap_receipt,
part, audit_period, equivocation, plan_settles, plan_ln_periods, judge_payouts, judge_ln_payouts."""
from __future__ import annotations

import re
from typing import Any, Callable, Mapping, Optional, cast

from .. import snp03, snp04, snp05
from .._dec import is_dec
from ..errors import SharenoteError
from ..nostr import Event, EventError, is_hex64, read_event
from . import HARNESS_DIGITS, RawJSON, harness_int

Obj = dict[str, Any]


def _int(s: str) -> int:
    if s == "":
        return 0
    if not is_dec(s, HARNESS_DIGITS):
        raise ValueError(f"not a decimal: {s[:40]!r}")
    return harness_int(s)


def _harness_decimal(name: str, s: object) -> int:
    """A harness input number (not an SDK input): a canonical decimal — digits, no sign, no leading zero — else the
    file fails, as in every SDK's CLI (P3 R1 PAR-06)."""
    if not is_dec(s, HARNESS_DIGITS):
        raise ValueError(f"{name}: not a canonical decimal: {str(s)[:40]!r}")
    return harness_int(s)


def _ev(d: Mapping[str, Any]) -> Event:
    return Event.from_dict(d)


def _offer(d: Mapping[str, Any]) -> snp04.Offer:
    return snp04.Offer.from_event(_ev(d))


def _canonical(c: Mapping[str, Any]) -> Obj:
    ev = _ev(c["event"])
    try:
        b = snp05.canonical_zap_request(ev)
    except snp05.NoCanonical:
        return {"serialization": None, "description_hash": None}
    return {"serialization": b.decode("utf-8"), "description_hash": snp05.description_hash(ev).hex()}


def _zap_request(c: Mapping[str, Any]) -> Obj:
    try:
        snp05.parse_zap_request(_ev(c["event"]))
    except snp05.ZapError as e:
        return {"valid": False, "error": e.reason}
    return {"valid": True, "error": None}


def _lnurl_callback(c: Mapping[str, Any]) -> Obj:
    try:
        snp05.check_callback(c["callback"])
    except snp05.ZapError:
        return {"usable": False}
    return {"usable": True}


def _check_invoice(c: Mapping[str, Any]) -> Obj:
    s, i = c["server"], c["invoice"]
    # The LNURL-pay server and the invoice are harness inputs, not SDK inputs: their numbers must be canonical decimals
    # and the description hash 64 lowercase hex, else the harness fails (as in every SDK's CLI).
    srv = snp05.LnurlPay(_harness_decimal("min_sendable", s["min_sendable"]),
                         _harness_decimal("max_sendable", s["max_sendable"]), s["allows_nostr"], s["nostr_pubkey"])
    amount = None if i["amount"] is None else _harness_decimal("invoice amount", i["amount"])
    if not is_hex64(i["description_hash"]):
        raise ValueError("description_hash: not 64 lowercase hex")
    inv = snp05.Invoice(amount, bytes.fromhex(i["description_hash"]), i["network"], str(i.get("payment_hash") or ""))
    tried = set(c.get("tried") or [])  # P3F9-2: the payment hashes the payer already paid or tried
    # P3F11-4: "payout": true checks the invoice for a payout (check_payout_invoice).
    check = snp05.check_payout_invoice if c.get("payout") is True else snp05.check_invoice
    try:
        check(_ev(c["zap_request"]), srv, inv, c["network"], lambda h: h in tried)
    except snp05.ZapError as e:
        return {"pay": False, "error": e.reason}
    return {"pay": True, "error": None}


def _payout_destination(c: Mapping[str, Any]) -> Obj:
    """P3F11-5: the one destination a payout to ``payee`` pays at, from its lightning Pay announcement (null: held).
    An announcement that is not a valid SNP-03 Pay gives none (P3R12-MON-01): the payout is held."""
    pay = None
    if c.get("pay") is not None:
        try:
            pay = snp03.Pay.from_event(_ev(c["pay"]))
        except (SharenoteError, EventError):
            pay = None
    return {"destination": snp05.payout_destination(str(c["payee"]), pay)}


def _bolt11(c: Mapping[str, Any]) -> Obj:
    """P3F10-2: a zap receipt's bolt11 read by SNP-05's grammar alone: its amount (null without one) and payment hash,
    both null when it does not read."""
    s = c.get("bolt11")
    if not isinstance(s, str):
        raise ValueError("bolt11: missing")
    b = snp05.read_bolt11(s)
    if b is None:
        return {"amount_msat": None, "payment_hash": None}
    return {"amount_msat": None if b.amount_msat is None else str(b.amount_msat), "payment_hash": b.payment_hash}


def _zap_receipt(c: Mapping[str, Any]) -> Obj:
    """P3F9-1: a kind:9735 read as a reader of payouts reads it; ``paid`` the payment in the form of a judge_payouts
    zaps entry. The receipt is read from its text as a relay delivers it (SNP-01 §Reading an event, P3R12-ATT-03): a
    text the strict reader refuses, or one past the created_at bound, is no receipt. The file is read with
    :func:`~sharenotelib.vectors_p3.load`, which keeps that text."""
    r = c.get("receipt")
    if not isinstance(r, RawJSON):
        raise ValueError("zap_receipt: the receipt's text is read (load the file with vectors_p3.load)")
    try:
        pz = snp05.read_zap_receipt(read_event(r.text))
    except (snp05.ReceiptError, EventError):
        return {"paid": None, "error": snp05.RECEIPT_INVALID}
    z = pz.zap
    return {"paid": {"id": z.id, "created_at": z.created_at, "signer": z.signer, "p": z.payee, "amount": str(z.amount_msat),
                     "tags": [list(t) for t in z.tags], "payment_hash": pz.payment_hash, "receipt_id": pz.receipt_id,
                     "receipt_pubkey": pz.receipt_pubkey, "receipt_created_at": pz.receipt_created_at}, "error": None}


def _part(c: Mapping[str, Any]) -> Obj:
    o = _offer(c["offer"])
    try:
        snp05.Receipt.from_event(_ev(c["receipt"]), o)
    except snp05.MalformedReceipt:
        return {"malformed": True}
    return {"malformed": False}


def _audit_period(c: Mapping[str, Any]) -> Obj:
    o = _offer(c["offer"])
    parts = [snp05.Receipt.from_event(_ev(p), o) for p in c["parts"]]
    found = [snp05.Found(bytes.fromhex(f["record"]), created_at=f["created_at"], minted=f["minted"]) for f in c["found"]]
    return {"findings": [a.labels() for a in snp05.audit_period(o, parts, found)]}


def _equivocation(c: Mapping[str, Any]) -> Obj:
    o = _offer(c["offer"])
    a, b = (snp05.Receipt.from_event(_ev(x), o) for x in c["pair"][:2])
    return {"equivocates": snp05.equivocates(o, a, b)}


_STATES = {s.value: s for s in snp05.SentState}


def _sent(c: Mapping[str, Any]) -> list[snp05.Sent]:
    """A plan case's sent payments (P3F8-1): the issuer's own wallet's, each its zap request, payment hash, state
    ("settled", "pending", "failed"; any other text an unknown state, which the planner refuses)."""
    out = []
    for s in c.get("sent") or []:
        z = snp05.ZapRequest(str(s.get("p") or ""), _int(s["amount"]), tags=tuple(tuple(t) for t in s["tags"] or []),
                             created_at=s["created_at"], signer=str(s.get("signer") or ""), id=str(s.get("id") or ""))
        st = _STATES.get(s["state"], s["state"])  # an unknown state is passed as it is: the planner refuses it
        out.append(snp05.Sent(z, str(s.get("payment_hash") or ""), cast(snp05.SentState, st)))
    return out


def _sendable(c: Mapping[str, Any]) -> tuple[Optional[int], Optional[int]]:
    """A plan's server bounds (P3R14-MON-01, N2SF-1/4): ``min_sendable`` and ``max_sendable``, each a canonical decimal
    of any length, or absent (None: minSendable 1 msat, maxSendable none — everything held)."""
    def one(k: str) -> Optional[int]:
        v = c.get(k)
        return None if v is None or v == "" else _harness_decimal(k, v)
    return one("min_sendable"), one("max_sendable")


def _plan_error(e: Exception) -> Obj:
    """A planner's refusal of its input (P3F9-5): ``{"error": "sent"}`` for books that are not a wallet's,
    ``{"error": "books-behind", "receipts": [...], "payments": [...]}`` for books the ledger cannot read (N2SF-32: the
    receipt ids it lacks and the payment hashes read short, each ascending), ``{"error": "settles"}`` for a due list
    that is not the ledger's. Nothing owed is no error."""
    if isinstance(e, snp05.SentError):
        return {"error": "sent"}
    if isinstance(e, snp05.BooksBehindError):
        return {"error": "books-behind", "receipts": list(e.receipts), "payments": list(e.payments)}
    return {"error": "settles"}


def _plan_settles(c: Mapping[str, Any]) -> Obj:
    # P3F9-4: a due period is its receipt and index; what it pays is the ledger's (period_owed, pot_owed).
    owed = [snp05.Due(d["receipt"], d["period"]) for d in c["owed"] or []]
    sent = _sent(c)
    try:
        ss, rest, held, carried = snp05.plan_settles(owed, sent, _Ledger(c), *_sendable(c))
    except (snp05.SentError, snp05.BooksBehindError, snp05.SettlesError) as e:
        return _plan_error(e)

    def ks(ds: list[snp05.Due]) -> list[int]:
        return [d.period for d in ds]

    return {"tags": [s.tag() for s in ss], "rest": ks(rest), "held": ks(held), "carried": ks(carried)}


_UINT = re.compile(r"[0-9]+")


def _ln_due(d: Any) -> snp05.LnDue:
    """An ln_due entry ``[offer, start]`` (P3R10-MON-02: the msat is the ledger's; N2SF-25: so is the end; a harness
    input: else the file fails, as in Go's CLI)."""
    if not isinstance(d, list) or len(d) != 2:
        raise ValueError(f"ln_due entry {d!r}")
    start = str(d[1])
    if not (_UINT.fullmatch(start) and harness_int(start) < 1 << 64):
        raise ValueError(f"ln_due entry {d!r}")
    return snp05.LnDue(str(d[0]), harness_int(start))


def _plan_ln_periods(c: Mapping[str, Any]) -> Obj:
    sent = _sent(c)
    due = [_ln_due(d) for d in c.get("ln_due") or []]
    try:
        ps, rest, held, carried = snp05.plan_ln_periods(due, sent, c["guest"], _LnLedger(c), *_sendable(c))
    except (snp05.SentError, snp05.BooksBehindError, snp05.SettlesError) as e:
        return _plan_error(e)

    def rows(xs: list[snp05.LnPeriod]) -> list[list[Any]]:
        return [[p.offer, p.start, p.end, str(p.msat)] for p in xs]

    return {"periods": rows(ps), "rest": rows(rest), "held": rows(held), "carried": rows(carried)}


class _Ledger:
    """A judge_payouts case's ledger: receipts by id, msat owed per period of the one offer, and the pot's."""

    def __init__(self, c: Mapping[str, Any]):
        self.c = c

    def issuer(self) -> str:
        return str(self.c.get("issuer") or "")

    def server_key(self, key: str) -> bool:
        """P3F9-1: the nostrPubkeys of the LNURL-pay servers the payee's payouts are paid at."""
        return key in (self.c.get("server_keys") or [])

    def payee(self) -> str:
        return str(self.c.get("payee") or "")

    def all_final(self, s: snp05.Span) -> bool:
        """Every period of the span has its final part, but those not_final lists."""
        return not any(s.from_ <= p <= s.to for p in self.c.get("not_final") or [])

    def receipt(self, rid: str) -> Optional[snp05.ReceiptRef]:
        r = (self.c["receipts"] or {}).get(rid)
        if r is None:
            return None
        return snp05.ReceiptRef(r["offer"], r["pot"], r["period"], r["final"])

    def owed(self, s: snp05.Span) -> int:
        if s.pot:
            return _int(self.c["pot_owed"])
        return sum(_int(v) for k, v in (self.c["period_owed"] or {}).items() if s.from_ <= harness_int(k) <= s.to)


def _zaps(c: Mapping[str, Any]) -> list[snp05.PaidZap]:
    """A judge_payouts / judge_ln_payouts case's payments (P3F6-4, P3F7-4, P3F8-2), in the order the file lists them
    (the order a reader met them, which the judgement ignores): each zap request (its ``p`` among them) with its zap
    receipt's payment hash, id, signer and created_at."""
    return [snp05.PaidZap(snp05.ZapRequest(str(z.get("p") or ""), _int(z["amount"]),
                                           tags=tuple(tuple(t) for t in z["tags"] or []), created_at=z["created_at"],
                                           signer=str(z.get("signer") or ""), id=str(z.get("id") or "")),
                          str(z.get("payment_hash") or ""), str(z.get("receipt_id") or ""),
                          str(z.get("receipt_pubkey") or ""), harness_int(z.get("receipt_created_at") or 0))
            for z in c["zaps"] or []]


def _receipt(v: Any) -> Optional[str]:
    """A verdict's "receipt" outcome (P3F8-2): null when the payment's zap receipt counts, else why it does not."""
    return v.err.reason if isinstance(v.err, snp05.ReceiptError) else None


def _judge_payouts(c: Mapping[str, Any]) -> Obj:
    out = []
    total = 0
    for v in snp05.judge_payouts(_zaps(c), _Ledger(c)):
        e: dict[str, Any] = {"id": v.paid.zap.id, "receipt_id": v.paid.receipt_id, "receipt": _receipt(v), "ok": v.ok, "spans": None, "refused": None, "paid_msat": str(v.paid_msat)}
        if v.ok:
            e["spans"] = [[s.pot, s.from_, s.to] for s in v.spans]
            e["refused"] = _refused(v.refused)
        total += v.paid_msat
        out.append(e)
    return {"verdicts": out, "paid_msat": str(total)}


def _refused(rs: Any) -> list[list[Any]]:
    """A payout's refused tags as ``[[index, reason], …]`` (P3F5-4): the index counts the zap's settles (or period)
    tags from 0."""
    return [[r.index, r.reason] for r in rs]


def _pot_found(c: Mapping[str, Any]) -> list[snp05.Found]:
    return [snp05.Found(bytes.fromhex(f["record"]), f.get("shown"), f.get("created_at"), bool(f.get("minted", False)))
            for f in c["found"] or []]


def _pot_audit(c: Mapping[str, Any]) -> Obj:
    o = _offer(c["offer"])
    r = snp05.Receipt.from_event(_ev(c["receipt"]), o)
    return {"cutoff": snp05.cutoff(o, r), "findings": snp05.audit(o, r, _pot_found(c)).labels()}


def _pot_pair(c: Mapping[str, Any]) -> Obj:
    o = _offer(c["offer"])
    rs = [snp05.Receipt.from_event(_ev(x), o) for x in c["pair"]]
    found = _pot_found(c)
    eq = snp05.equivocates(o, rs[0], rs[1])
    if c["kind"] == "pot_equivocation":
        return {"equivocates": eq, "second_alone": snp05.audit(o, rs[1], found).labels()}
    cut = snp05.latest_cutoff(o, rs)
    return {"equivocates": eq, "cutoff": cut, "findings": [snp05.audit(o, r, found, cutoff_at=cut).labels() for r in rs]}


class _LnLedger:
    """A judge_ln_payouts case's ledger: ln_owed lists the issuer's periods [offer, start, end, msat] the guest is
    owed."""

    def __init__(self, c: Mapping[str, Any]):
        self.c = c

    def issuer(self) -> str:
        return str(self.c.get("issuer") or "")

    def server_key(self, key: str) -> bool:
        return key in (self.c.get("server_keys") or [])

    def owed(self, offer: str, start: int, end: int) -> Optional[int]:
        """Follow the listed periods from the one starting at ``start`` (each must start at the previous one's end,
        none may end past ``end``), summing until one ends at ``end`` (go-sharenote CLI ``p3LnLedger.Owed``): it costs
        what the list does, never what the span does (N2SF-17)."""
        total, at, inside = 0, start, False
        for o in self.c.get("ln_owed") or []:
            if len(o) != 4 or o[0] != offer:
                continue
            s_, e_ = _u64(o[1]), _u64(o[2])
            if not inside and s_ != start:
                continue
            if s_ != at or e_ is None or e_ > end:
                return None
            inside = True
            m = str(o[3])
            total += harness_int(m) if is_dec(m, HARNESS_DIGITS) else -(1 << 70)  # an unreadable msat equals no pay
            at = e_
            if at == end:
                return total if total >= 0 else -1
        return None

    def period_end(self, offer: str, start: int) -> Optional[int]:
        """The end of the period ln_owed lists starting at ``start`` (go-sharenote CLI ``p3LnLedger.PeriodEnd``,
        N2SF-25)."""
        for o in self.c.get("ln_owed") or []:
            if len(o) == 4 and o[0] == offer and str(o[1]) == str(start):
                return _u64(o[2])
        return None


def _u64(x: Any) -> Optional[int]:
    e = str(x)
    return harness_int(e) if e.isdigit() and e.isascii() and len(e) <= 20 and harness_int(e) < 2**64 else None


def _judge_ln_payouts(c: Mapping[str, Any]) -> Obj:
    out = []
    total = 0
    for v in snp05.judge_ln_payouts(_zaps(c), c["guest"], _LnLedger(c)):
        e: dict[str, Any] = {"id": v.paid.zap.id, "receipt_id": v.paid.receipt_id, "receipt": _receipt(v), "ok": v.ok, "periods": None, "refused": None, "paid_msat": str(v.paid_msat)}
        if v.ok:
            e["periods"] = [[p.offer, p.start, p.end, str(p.msat)] for p in v.periods]
            e["refused"] = _refused(v.refused)
        total += v.paid_msat
        out.append(e)
    return {"verdicts": out, "paid_msat": str(total)}


KINDS: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    "canonical": _canonical,
    "zap_request": _zap_request,
    "lnurl_callback": _lnurl_callback,
    "check_invoice": _check_invoice,
    "payout_destination": _payout_destination,
    "bolt11": _bolt11,
    "zap_receipt": _zap_receipt,
    "part": _part,
    "audit_period": _audit_period,
    "equivocation": _equivocation,
    "plan_settles": _plan_settles,
    "plan_ln_periods": _plan_ln_periods,
    "judge_payouts": _judge_payouts,
    "judge_ln_payouts": _judge_ln_payouts,
    "receipt": _part,
    "pot_audit": _pot_audit,
    "pot_pair": _pot_pair,
    "pot_equivocation": _pot_pair,
}
