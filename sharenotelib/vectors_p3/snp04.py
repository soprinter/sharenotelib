"""P3 vector kinds of SNP-04 (see the package docstring): offer, period_of, part_amounts, ln_guest, username,
options, rig_auth, answer, contributions."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from .. import snp04
from .._dec import is_dec
from ..errors import SharenoteError
from ..nostr import Event
from ..snp01 import ZBit
from . import HARNESS_DIGITS, harness_int

Obj = dict[str, Any]


def _int(s: str) -> int:
    """A vector amount: a decimal string ("" is 0, as the Go runner reads it)."""
    if s == "":
        return 0
    if not is_dec(s, HARNESS_DIGITS):
        raise ValueError(f"not a decimal: {s[:40]!r}")
    return harness_int(s)


def _offer(c: Mapping[str, Any]) -> Obj:
    try:
        o = snp04.Offer.from_event(Event.from_dict(c["event"]))
    except snp04.InvalidOffer as e:
        return {"valid": False, "rule": e.rule.value, "pays": False, "per_note": False}
    return {"valid": True, "rule": None, "pays": o.pays, "per_note": o.per_note}


def _period_of(c: Mapping[str, Any]) -> Obj:
    o = snp04.Offer.from_event(Event.from_dict(c["offer"]))
    k = o.period_of(c["at"])
    if k is None:
        return {"period": None, "start": None, "end": None}
    b = o.period(k)
    assert b is not None
    return {"period": k, "start": b[0], "end": b[1]}


def _part_amounts(c: Mapping[str, Any]) -> Obj:
    rate, cap, applied = _int(c["rate"]), _int(c["cap"]), _int(c["cap_applied"])
    w = ZBit.parse(c["z"]).weight
    dues = []
    for n in c["notes"]:
        ident = bytes.fromhex(n["identity"])
        if len(ident) != 32:
            raise ValueError("identity")
        dues.append(snp04.Due(ident, ZBit.parse(n["zbit"]).weight))
    paid, spent = snp04.spend_cap(rate, cap, w, applied, dues)
    owed, _ = snp04.part_amounts(rate, cap, w, applied, dues)
    return {"paid": [str(p) for p in paid], "spent": str(spent), "amounts": [[o.identity.hex(), str(o.amount)] for o in owed]}


def _ln_guest(c: Mapping[str, Any]) -> Obj:
    pay, rest = snp04.ln_guest_pay(_int(c["rate"]), ZBit.parse(c["z"]).weight, _int(c["carry"]),
                                   [ZBit.parse(s).weight for s in c["shares"]])
    return {"pay": str(pay), "rest": str(rest)}


def _username(c: Mapping[str, Any]) -> Obj:
    try:
        u = snp04.parse_username(c["input"])
    except snp04.BadUsername as e:
        return {"error": snp04.CODE_BAD_USERNAME, "why": e.why, "identity": None, "key": None, "name": None,
                "worker": None}
    return {"error": None, "why": None, "identity": u.kind.value, "key": u.key, "name": u.name, "worker": u.worker}


def _options(c: Mapping[str, Any]) -> Obj:
    try:
        opts = snp04.parse_options(c["password"], c["known"] or ())
    except snp04.BadOption:
        return {"error": snp04.CODE_BAD_OPTION, "options": None}
    return {"error": None, "options": [[o.key, o.value, o.critical] for o in opts]}


def _rig_auth(c: Mapping[str, Any]) -> Obj:
    """A rig-name connection on a server that takes rig names (it knows the option rig) with rig secret rig_secret:
    the mining.authorize error message, or null when it connects (P3R2-UX-L02)."""
    err: Any = None
    try:
        opts = snp04.parse_options(c["password"], (snp04.OPTION_RIG,))
        snp04.check_rig(opts, c["rig_secret"])
    except SharenoteError as e:
        err = e
    a = snp04.authorize_error(err)
    return {"error": a[1] if a else None}


def _answer(c: Mapping[str, Any]) -> Obj:
    o = snp04.Offer.from_event(Event.from_dict(c["offer"]))
    ev = Event.from_dict(c["via_event"]) if c.get("via_event") else None
    a = snp04.answer(o, bytes.fromhex(c["record"]), ev)
    return {"answers": a.ok, "fails": a.failed.value if a.failed else None}


def _contributions(c: Mapping[str, Any]) -> Obj:
    o = snp04.Offer.from_event(Event.from_dict(c["offer"]))
    cs = snp04.Contributions(o)
    for r in c["records"]:
        cs.add(bytes.fromhex(r))
    ws = dict(sorted(cs.workers().items()))
    split = snp04.reward_split(o, ws)
    return {"workers": [[i, str(w.weight), str(w.zbit), w.tally.count] for i, w in ws.items()],
            "split": [[i, str(split[i])] for i in ws]}


KINDS: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    "offer": _offer,
    "period_of": _period_of,
    "part_amounts": _part_amounts,
    "ln_guest": _ln_guest,
    "username": _username,
    "options": _options,
    "rig_auth": _rig_auth,
    "answer": _answer,
    "contributions": _contributions,
}
