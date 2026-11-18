"""P3 vector kinds of SNP-05 (see the package docstring): canonical, zap_request, check_invoice, part,
audit_period, equivocation, plan_settles, check_payout."""
from __future__ import annotations

from typing import Any, Callable, Mapping, Optional

from .. import snp04, snp05
from ..nostr import Event

Obj = dict[str, Any]


def _int(s: str) -> int:
    if s == "":
        return 0
    if not snp04._is_decimal(s):
        raise ValueError(f"not a decimal: {s!r}")
    return int(s)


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


def _check_invoice(c: Mapping[str, Any]) -> Obj:
    s, i = c["server"], c["invoice"]
    srv = snp05.LnurlPay(_int(s["min_sendable"]), _int(s["max_sendable"]), s["allows_nostr"], s["nostr_pubkey"])
    h = bytes.fromhex(i["description_hash"])
    if len(h) != 32:
        raise ValueError("description hash")
    inv = snp05.Invoice(None if i["amount"] is None else _int(i["amount"]), h, i["network"])
    try:
        snp05.check_invoice(_ev(c["zap_request"]), srv, inv, c["network"])
    except snp05.ZapError as e:
        return {"pay": False, "error": e.reason}
    return {"pay": True, "error": None}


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


def _plan_settles(c: Mapping[str, Any]) -> Obj:
    owed = [snp05.Due(d["receipt"], d["period"], _int(d["msat"])) for d in c["owed"] or []]
    try:
        ss = snp05.plan_settles(owed)
    except snp05.SettlesError:
        return {"tags": None}
    return {"tags": [s.tag() for s in ss]}


class _Ledger:
    """A check_payout case's ledger: receipts by id, msat owed per period of the one offer, the pot's, and the
    periods already paid."""

    def __init__(self, c: Mapping[str, Any]):
        self.c = c

    def receipt(self, rid: str) -> Optional[snp05.ReceiptRef]:
        r = (self.c["receipts"] or {}).get(rid)
        if r is None:
            return None
        return snp05.ReceiptRef(r["offer"], r["pot"], r["period"], r["final"])

    def owed(self, s: snp05.Span) -> int:
        if s.pot:
            return _int(self.c["pot_owed"])
        return sum(_int(v) for k, v in (self.c["period_owed"] or {}).items() if s.from_ <= int(k) <= s.to)

    def paid(self, s: snp05.Span) -> bool:
        return any(not s.pot and s.from_ <= p <= s.to for p in self.c["paid"] or [])


def _check_payout(c: Mapping[str, Any]) -> Obj:
    z = snp05.ZapRequest("", _int(c["amount"]), tags=tuple(tuple(t) for t in c["tags"] or []))
    try:
        spans = snp05.check_payout(z, _Ledger(c))
    except snp05.SettlesError:
        return {"ok": False, "spans": None}
    return {"ok": True, "spans": [[s.pot, s.from_, s.to] for s in spans]}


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


KINDS: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    "canonical": _canonical,
    "zap_request": _zap_request,
    "check_invoice": _check_invoice,
    "part": _part,
    "audit_period": _audit_period,
    "equivocation": _equivocation,
    "plan_settles": _plan_settles,
    "check_payout": _check_payout,
    "receipt": _part,
    "pot_audit": _pot_audit,
    "pot_pair": _pot_pair,
    "pot_equivocation": _pot_pair,
}
