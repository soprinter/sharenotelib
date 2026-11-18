"""Run this SDK over one SNP vector file (or the parity harness's ``extra.json``) and print the canonical JSON of what
it computes, for the cross-SDK parity check (go-sharenote ``scripts/parity``; its README defines each file's output).

    python -m sharenotelib.vectors_cli tests/vectors/snp01.json

Every outcome is computed by the SDK's public API from the file's inputs; no expected value is echoed.
"""
from __future__ import annotations

import dataclasses
import json
import pathlib
import sys
from typing import Any, Callable, Mapping, Optional, Union

from . import giftwrap, snp01, snp02, snp03, snp04, snp05, snp06, snp07, snp08, snp09
from .errors import SharenoteError
from .nostr import Event, EventError
from .snp01 import ZBit

__all__ = ["run", "canonical", "main"]

Obj = dict[str, Any]
REGISTRY = snp02.REGISTRY  # SNP-01 and SNP-02 algorithms: the registry a consumer of every SNP uses


def canonical(obj: Any) -> str:
    """UTF-8 JSON with sorted keys, no whitespace, no ASCII escaping, and a trailing newline."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


def _rumor(d: Mapping[str, Any]) -> Event:
    """A rumor from its NIP-01 fields, its id computed (vector rumors carry none)."""
    return giftwrap.rumor(d["pubkey"], d["kind"], d["tags"], d["content"], d["created_at"])


def _event(d: Mapping[str, Any]) -> Event:
    return Event.from_dict(d)


# ------------------------------------------------------------------------------------------------ snp01


def _verdict(raw: bytes) -> tuple[str, Optional[int], Optional[str]]:
    """SNP-01 checks 1–5: the verdict, the deciding check (None when ATTRIBUTED) and H."""
    out = snp01.verify(raw, REGISTRY)
    if out.ok:
        assert out.h is not None
        return out.verdict.value, None, out.h.hex()
    return out.verdict.value, int(out.check) if out.check is not None else None, None


def _event_verdict(ev: Mapping[str, Any]) -> tuple[str, Optional[int]]:
    out = snp01.accept_event(ev, REGISTRY)
    return out.verdict.value, None if out.ok or out.check is None else int(out.check)


def _readback(target: int) -> Optional[str]:
    try:
        return str(ZBit.from_target(target))
    except ValueError:
        return None


def snp01_file(v: Mapping[str, Any]) -> Obj:
    zbits = []
    for c in v["zbits"]:
        z = ZBit.parse(c["zbit"])
        zbits.append({"zbit": str(z), "target": format(z.target, "064x"), "weight": str(z.weight)})
    readback = [{"zbit": str(ZBit.from_target(int(c["target"], 16)))} for c in v["readback"]]
    adding = []
    for c in v["adding"]:
        total = sum(ZBit.parse(s).weight for s in c["notes"])
        adding.append({"weight": str(total), "zbit": str(ZBit.from_weight(total))})
    records = []
    for c in v["records"]:
        vd, check, h = _verdict(bytes.fromhex(c["record"]))
        records.append({"case": c["case"], "verdict": vd, "check": check, "H": h})
    vd, _, h = _verdict(bytes.fromhex(v["worked_example"]["record"]))
    events = []
    for c in v["events"]:
        evd, check = _event_verdict(c["event"])
        events.append({"case": c["case"], "verdict": evd, "check": check})
    split = []
    for c in v["split"]:
        rs = [snp01.Recipient(ZBit.parse(s).weight, i) for i, s in enumerate(c["notes"])]
        split.append({"shares": snp01.split(c["reward"], rs)})
    one_algorithm = []
    for c in v.get("one_algorithm", []):
        # the notes verified and summed in order in the first note's algorithm: a note in another is mixed-algorithms
        tally = snp01.Tally()
        try:
            for n in c["notes"]:
                out = snp01.verify(bytes.fromhex(n))
                if out.note is None:
                    raise SharenoteError(f"{c['case']}: a note that does not verify")
                tally.add(out.note)
            one_algorithm.append({"case": c["case"], "weight": str(tally.weight), "error": None})
        except snp01.MixedAlgorithms:
            one_algorithm.append({"case": c["case"], "weight": None, "error": "mixed-algorithms"})
    return {"zbits": zbits, "readback": readback, "adding": adding, "records": records,
            "worked_example": {"verdict": vd, "H": h}, "events": events, "split": split, "one_algorithm": one_algorithm}


# ------------------------------------------------------------------------------------------------ snp02


def snp02_file(v: Mapping[str, Any]) -> Obj:
    vecs = []
    for c in v["vectors"]:
        out = snp02.verify(bytes.fromhex(c["record"]))
        if not out.ok:
            raise SharenoteError(f"{c['algorithm']}: {out.reason}")
        rec, h = out.record, out.h
        assert rec is not None and h is not None
        zh = snp02.zchain_hash(rec)
        p = snp02.Proof.unpack(rec.nonce)
        rejects = []
        for r in c["rejects"]:
            ro = snp02.verify(bytes.fromhex(r["record"]))
            rejects.append({"case": r["case"], "verdict": ro.verdict.value, "check": ro.step})
        vecs.append({"algorithm": rec.algorithm, "verdict": out.verdict.value, "H": h.hex(), "zchain_hash": zh.hex(),
                     "slot": p.aux_mask, "aux_root": snp02.branch_root(zh, p.aux_branch, p.aux_mask).hex(), "rejects": rejects})
    vd, _, _ = _verdict(bytes.fromhex(v["skip"]["record"]))
    return {"vectors": vecs, "skip": {"verdict": vd}}


# ------------------------------------------------------------------------------------------------ snp03


def _provider(ev: Mapping[str, Any]) -> Obj:
    try:
        p = snp03.Provider.from_event(_event(ev))
    except snp03.AnnouncementError:
        return {"valid": False}
    return {"valid": True, "address": p.address, "max": p.max_notes,
            "g": [[a, str(z)] for a, z in p.algorithms],
            "price": [[str(pr.amount), pr.unit, pr.algorithm, str(pr.zbit)] for pr in p.prices]}


def _nsp(ev: Mapping[str, Any]) -> Obj:
    try:
        n = snp03.Nsp.from_event(_event(ev))
    except snp03.AnnouncementError:
        return {"valid": False, "address": None, "usable": None}
    return {"valid": True, "address": n.address, "usable": n.usable_groups(snp03.default_reader())}


def _pay(ev: Mapping[str, Any]) -> Obj:
    try:
        p = snp03.Pay.from_event(_event(ev))
    except snp03.AnnouncementError:
        return {"valid": False}
    return {"valid": True, "address": p.address, "d": p.d, "pay": [[x.method, x.destination] for x in p.destinations],
            "min": [str(p.min[0]), p.min[1]] if p.min else None, "relays": list(p.relays), "content": p.content}


_ANNOUNCEMENTS: dict[int, Callable[[Event], Any]] = {snp03.PROVIDER_KIND: snp03.Provider.from_event, snp03.NSP_KIND: snp03.Nsp.from_event}


def _announcement_valid(ev: Mapping[str, Any]) -> bool:
    try:
        e = _event(ev)
        _ANNOUNCEMENTS.get(e.kind, snp03.Pay.from_event)(e)
        return True
    except snp03.AnnouncementError:
        return False


def _withdrawal(ev: Mapping[str, Any], deletions: list, now: int) -> Obj:
    e = _event(ev)
    dels = [_event(d) for d in deletions]
    try:
        at = snp03.expiration(e)
    except snp03.AnnouncementError:
        at = None
    return {"withdrawn": snp03.is_withdrawn(e, dels), "expired": at is not None and now >= at, "live": snp03.is_live(e, dels, now)}


def snp03_file(v: Mapping[str, Any]) -> Obj:
    return {"provider": _provider(v["provider"]), "nsp": _nsp(v["nsp"]), "pay": _pay(v["pay"]), "pay_lightning": _pay(v["pay_lightning"]),
            "withdrawal": [{"case": c["case"], **_withdrawal(c["announcement"], c["deletions"], c["now"])} for c in v["withdrawal"]],
            "expiration_edges": [{"case": c["case"], "valid": _announcement_valid(c["announcement"])} for c in v["expiration_edges"]],
            "provider_url": [{"case": c["case"], "valid": _announcement_valid(c["announcement"])} for c in v["provider_url"]],
            "tag_edges": [{"case": c["case"], "valid": _announcement_valid(c["announcement"])} for c in v.get("tag_edges", [])],
            "versions": [{"case": c["case"], **_versions(c["address"], c["events"])} for c in v.get("versions", [])],
            "min_payments": [{"case": c["case"], "due": _min_due(c["announcement"], c["payment"])} for c in v.get("min_payments", [])]}


def _versions(addr: str, events: list) -> Obj:
    """The newest version at the address (its id, None when none) and whether the address has a valid announcement."""
    evs = []
    for e in events:
        try:
            evs.append(_event(e))
        except EventError:
            pass  # not an event (no id, say): no version
    new = snp03.newest_version(evs, addr)
    try:
        valid = snp03.current_announcement(evs, addr) is not None
    except snp03.AnnouncementError:
        valid = False
    return {"newest": new.id if new else None, "valid": valid}


def _min_due(announcement: Mapping[str, Any], payment: list) -> str:
    return snp03.Pay.from_event(_event(announcement)).due(int(payment[0]), payment[1]).value


# ------------------------------------------------------------------------------------------------ snp04


def _answer(o: snp04.Offer, record: str, event: Optional[Mapping[str, Any]] = None) -> snp04.Answer:
    return snp04.answer(o, bytes.fromhex(record), _event(event) if event else None)


def _total_count(cs: Mapping[str, snp04.Contribution]) -> int:
    return sum(c.tally.count for c in cs.values())


def _offer_valid(ev: Mapping[str, Any]) -> bool:
    try:
        snp04.Offer.from_event(_event(ev))
        return True
    except snp04.InvalidOffer:
        return False


def snp04_file(v: Mapping[str, Any]) -> Obj:
    try:
        o = snp04.Offer.from_event(_event(v["offer"]))
    except snp04.InvalidOffer as e:
        # The file's offers predate the pricing tag (a reward without ["pricing", "pot"]): not valid now.
        return {"offer": {"valid": False, "rule": e.rule.value}, "invalid_offers": None, "offer_edges": None, "notes": None,
                "not_answering": None, "duplicate": None, "contributions": None, "split": None, "on_target": None,
                "via_events": None}
    reward = [str(o.reward.amount), o.reward.unit] if o.reward else None
    out: Obj = {"offer": {"valid": True, "mode": o.mode.value, "algorithm": o.algorithm, "z": str(o.zbit), "reward": reward}}
    invalid = []
    for c in v["invalid_offers"]:
        try:
            snp04.Offer.from_event(_event(c["offer"]))
            rule = ""
        except snp04.InvalidOffer as e:
            rule = e.rule.value
        invalid.append({"case": c["case"], "rule": rule})
    out["invalid_offers"] = invalid
    out["offer_edges"] = [{"case": c["case"], "valid": _offer_valid(c["offer"])} for c in v.get("offer_edges", [])]
    notes = []
    for c in v["notes"]:
        a = _answer(o, c["record"])
        notes.append({"worker": c["worker"], "answers": a.ok, "H": a.note.h.hex() if a.ok else None})
    out["notes"] = notes
    out["not_answering"] = [
        {"case": c["case"], "answers": a.ok, "fails": a.failed.value if a.failed else None}
        for c in v["not_answering"] for a in [_answer(o, c["record"])]
    ]
    recs = [bytes.fromhex(c["record"]) for c in v["notes"]]
    before = snp04.contributions(o, recs)
    cs = snp04.contributions(o, recs + [bytes.fromhex(v["duplicate"]["record"])])
    out["duplicate"] = {"counted": _total_count(cs) > _total_count(before)}
    out["contributions"] = {i: {"weight": str(c.weight), "zbit": str(c.zbit), "count": c.tally.count} for i, c in cs.items()}
    out["split"] = snp04.reward_split(o, cs)

    def cases(off: snp04.Offer, cs_: list, named: bool) -> list:
        res = []
        for c in cs_:
            a = _answer(off, c["record"], c.get("event"))
            res.append({"case": c["case"], "answers": a.ok, "fails": a.failed.value if a.failed else None} if named else {"answers": a.ok})
        return res

    ot = snp04.Offer.from_event(_event(v["on_target"]["offer"]))
    out["on_target"] = {"mode": ot.mode.value, "answering": cases(ot, v["on_target"]["answering"], False)}
    ov = snp04.Offer.from_event(_event(v["via_events"]["offer"]))
    out["via_events"] = {"mode": ov.mode.value, "answering": cases(ov, v["via_events"]["answering"], False),
                         "not_answering": cases(ov, v["via_events"]["not_answering"], True)}
    return out


# ------------------------------------------------------------------------------------------------ snp05


def snp05_file(v: Mapping[str, Any]) -> Obj:
    try:
        o: Optional[snp04.Offer] = snp04.Offer.from_event(_event(v["offer"]))
    except snp04.InvalidOffer:
        o = None
    if o is None or o.pricing_case != snp04.PRICING_POT:
        # The file's offer predates the pricing tag: no receipt of it is well-formed.
        return {"offer_valid": o is not None, "receipts": None, "cutoffs": None, "malformed": None, "equivocation": None,
                "equivocation_pairs": None}
    off = o

    def found_at(shown: list) -> list:
        if len(shown) != len(v["relay_notes"]):
            raise SharenoteError(f"{len(shown)} shown times for {len(v['relay_notes'])} relay notes")
        return [snp05.Found(bytes.fromhex(h), t) for h, t in zip(v["relay_notes"], shown)]

    found = found_at(v["relay_shown_at"])

    def parse(ev: Mapping[str, Any]) -> snp05.Receipt:
        return snp05.Receipt.from_event(_event(ev), off)

    def malformed(c: Mapping[str, Any]) -> bool:
        try:
            snp05.Receipt.from_event(_event(c["receipt"]), snp04.Offer.from_event(_event(c["offer"])) if c.get("offer") else off)
        except snp05.MalformedReceipt:
            return True
        return False

    receipts = [{"case": c["case"], "findings": snp05.audit(off, parse(c["receipt"]), found).labels()} for c in v["receipts"]]
    cutoffs = []
    for c in v["cutoffs"]:
        r = parse(c["receipt"])
        cutoffs.append({"case": c["case"], "cutoff": snp05.cutoff(off, r), "findings": snp05.audit(off, r, found_at(c["shown_at"])).labels()})
    a, b = (parse(x) for x in v["equivocation"]["receipts"][:2])
    pairs = []
    for c in v.get("equivocation_pairs", []):
        rs = [parse(x) for x in c["receipts"]]
        cut = snp05.latest_cutoff(off, rs)
        fs = [snp05.audit(off, r, found_at(c["shown_at"]), cutoff_at=cut).labels() for r in rs]
        pairs.append({"case": c["case"], "equivocation": snp05.equivocates(off, rs[0], rs[1]), "cutoff": cut, "findings": fs})
    return {"offer_valid": True, "receipts": receipts, "cutoffs": cutoffs,
            "malformed": [{"case": c["case"], "malformed": malformed(c)} for c in v["malformed"]],
            "equivocation": {"equivocated": snp05.equivocates(off, a, b), "second_receipt_alone": snp05.audit(off, b, found).labels()},
            "equivocation_pairs": pairs}


# ------------------------------------------------------------------------------------------------ snp06


def _terms(ev: Mapping[str, Any]) -> snp06.Terms:
    return snp06.Terms.of(snp03.Provider.from_event(_event(ev)))


def _check_out(res: snp06.NoteResult) -> Union[int, str, None]:
    """A delivery result as the vectors write it: the failing check (1–4), ``"filled"``, or None when counted."""
    return int(res) if isinstance(res, snp06.DeliveryCheck) else res


def _decision(d: snp06.Decision) -> Obj:
    return {"action": d.action.value, "reason": d.reason.value if d.reason else None}


def _message(m: snp06.Message) -> Obj:
    if isinstance(m, snp06.Quote):
        return {"kind": snp06.QUOTE_KIND, "e": m.order, "amount": str(m.amount_msat), "expiration": m.expiration}
    out: Obj = {"kind": snp06.STATUS_KIND, "e": m.order, "state": m.state.value, "notes": list(m.notes)}
    if m.from_:
        out["from"] = m.from_
    if m.reason is not None:
        out["reason"] = m.reason.value
    return out


def _quote_out(check: Callable[[], Any]) -> Obj:
    try:
        check()
        return {"pay": True, "reason": None}
    except snp06.QuoteRejected as e:
        return {"pay": False, "reason": e.reason.value}


def _provider_step(p: snp06.Provider, i: Mapping[str, Any]) -> list:
    kind, now = i["kind"], i["now"]
    if kind == "order":
        got = p.receive(_rumor(i["rumor"]), now, lambda d: int(i["amount"]))
    elif kind == "paid":
        got = p.paid(i["order"], i["settled_at"], now)
    elif kind == "start":
        got = p.start(i["order"], now)
    elif kind == "mined":
        got = p.mined(i["order"], bytes.fromhex(i["record"]), now)
    elif kind == "stop":
        got = p.stop(i["order"], snp06.Reason(i["reason"]), now)
    elif kind == "expired":
        return list(p.expired(now))  # the ids, not messages
    elif kind == "unpaid":
        got = p.unpaid(i["order"], now)
    elif kind == "forget":
        p.forget(now)
        got = []
    else:
        raise SharenoteError(f"step kind {kind!r}")
    return [_message(m) for m in got]


def _customer_step(c: snp06.Customer, i: Mapping[str, Any]) -> Optional[Obj]:
    kind = i["kind"]
    if kind == "quote":
        out = _quote_out(lambda: c.quote(_rumor(i["rumor"]), i["now"]))
        if out["reason"] is None:
            del out["reason"]
        return {**out, "state": c.phase.value}
    if kind == "paid":
        c.paid()
        return {"state": c.phase.value}
    res = c.status(_rumor(i["rumor"]))
    if res is None:
        return None
    m: Obj = {"state": res.phase.value, "checks": [_check_out(r) for _, r in res.notes]}
    if res.reason is not None:
        m["reason"] = res.reason.value
    if res.resend:
        m["resend"] = True
    return m


def snp06_file(v: Mapping[str, Any]) -> Obj:
    main, free = _terms(v["announcement"]), _terms(v["announcement_free"])
    provider = v["provider"]
    o = snp06.Order.from_rumor(_rumor(v["order"]))
    try:
        o.validate(provider, {"main": main})
        valid = True
    except snp06.OrderRefused:
        valid = False
    cap = main.cap(o)
    order = {"id": o.id, "valid": valid, "cost": cap[0] if cap else None, "unit": cap[1] if cap else None}
    services = {"main": main, "free": free}
    decisions = [{"case": c["case"], **_decision(snp06.decide(_rumor(c["rumor"]), c["now"], provider, services))}
                 for c in v["decisions"]]
    ps = v["provider_script"]
    p = snp06.Provider(provider, services, ps["max_open"] or None, ps["quote_ttl"])
    # A file written before SNP-06 quotes carried an amount (an order step with an invoice, a quote with an invoice
    # tag) has null for those sections until snps regenerates it.
    p_steps: Optional[list] = None
    if not any("invoice" in s["input"] for s in ps["steps"]):
        p_steps = [{"case": s["case"], "messages": _provider_step(p, s["input"])} for s in ps["steps"]]
    quotes: Optional[list] = None
    if not any(_has_tag(c["quote"], "invoice") for c in v["quotes"]):
        quotes = []
        for c in v["quotes"]:
            t = _terms(c["announcement"])
            qo = snp06.Order.from_rumor(_rumor(c["order"]))
            res = _quote_out(lambda: snp06.check_quote(_rumor(c["quote"]), qo, t, c["now"], c["margin"], c["paid_before"]))
            quotes.append({"case": c["case"], **res})
    statuses = [{"case": c["case"], "valid": _status_valid(c["rumor"])} for c in v["statuses"]]
    merges = [{"case": c["case"], "merged": _merged(c["earlier"], c["later"])} for c in v.get("status_merge", [])]
    splits = [{"case": c["case"], "parts": _parts(c["rumor"], c["max_bytes"])} for c in v.get("status_split", [])]
    cs = v["customer_script"]
    received: set = set()
    customers = {name: snp06.Customer(snp06.Order.from_rumor(_rumor(r)), main, received, cs["margin"])
                 for name, r in cs["orders"].items()}
    c_steps: Optional[list] = []
    for s in cs["steps"]:
        if s["input"]["kind"] == "quote" and _has_tag(s["input"]["rumor"], "invoice"):
            c_steps = None
            break
        assert c_steps is not None
        c_steps.append({"case": s["case"], "result": _customer_step(customers[s["order"]], s["input"])})
    d_received: set = set()
    d = snp06.Delivery(o, d_received)
    delivered = []
    for c in v["delivered"]:
        raw = bytes.fromhex(c["record"])
        passes = d.check(raw) is None
        out = snp01.verify(raw, REGISTRY)
        delivered.append({"passes": passes, "H": (out.h if out.ok and out.h else bytes(32)).hex()})
    o10 = dataclasses.replace(o, count=10)
    rejected = [{"case": c["case"], "check": _check_out(snp06.Delivery(o10, d_received).check(bytes.fromhex(c["record"])))}
                for c in v["rejected"]]
    return {"order": order, "decisions": decisions, "provider_script": p_steps, "quotes": quotes,
            "statuses": statuses, "status_merge": merges, "status_split": splits, "customer_script": c_steps, "delivered": delivered, "rejected": rejected}


def _has_tag(ev: Optional[Mapping[str, Any]], name: str) -> bool:
    return ev is not None and any(t and t[0] == name for t in ev.get("tags") or [])


def _merged(a: Mapping[str, Any], b: Mapping[str, Any]) -> Optional[Obj]:
    """The status replacing a by b (SNP-06 §Statuses): state, reason, from and notes; None when they do not merge."""
    try:
        m = snp06.Status.from_rumor(_rumor(a)).merge(snp06.Status.from_rumor(_rumor(b)))
    except snp06.StatusMergeError:
        return None
    return {"state": m.state.value, "reason": m.reason.value if m.reason else None, "from": m.from_, "notes": list(m.notes)}


def _parts(r: Mapping[str, Any], max_bytes: Optional[int]) -> Optional[list]:
    """The rumors a status is sent as under max_bytes (None: no limit): per part its from, part and number of notes;
    None when one note alone does not fit."""
    try:
        rs = snp06.Status.from_rumor(_rumor(r)).rumors(max_bytes)
    except snp06.StatusTooLarge:
        return None
    out = []
    for x in rs:
        p = snp06.Status.from_rumor(x)
        out.append({"from": p.from_, "part": list(p.part) if p.part else None, "notes": len(p.notes)})
    return out


def _status_valid(r: Mapping[str, Any]) -> bool:
    try:
        snp06.Status.from_rumor(_rumor(r))
        return True
    except snp06.InvalidStatus:
        return False


# ------------------------------------------------------------------------------------------------ snp07

_TEMPLATE_BYTES = ("prev_block", "coinbase_head", "coinbase_middle", "coinbase_tail")
_TEMPLATE_BRANCHES = ("coinbase_branch", "aux_branch")


# The fields of a template that carries only a time (extra.json's time_roll).
_ZERO_TEMPLATE: dict[str, Any] = {
    "id": "", "announcement": "", "height": 0, "version": 0, "prev_block": bytes(32), "time": 0, "bits": 0,
    "version_mask": 0, "clean": False, "coinbase_head": b"", "coinbase_middle": b"", "coinbase_tail": b"",
    "extranonce_size": snp07.MIN_EXTRANONCE, "coinbase_branch": (), "tree_size": 1, "merkle_nonce": 0, "slot": 0,
    "aux_branch": (),
}


def _template(d: Mapping[str, Any]) -> snp07.Template:
    f = dict(d)
    for k in _TEMPLATE_BYTES:
        f[k] = bytes.fromhex(f[k])
    for k in _TEMPLATE_BRANCHES:
        f[k] = tuple(bytes.fromhex(x) for x in f[k])
    return snp07.Template(**f)


def snp07_file(v: Mapping[str, Any]) -> Obj:
    payout, tip = bytes.fromhex(v["payout_script"]), bytes.fromhex(v["tip"])
    t = _template(v["template"])

    def check(tpl: snp07.Template, accepted: str = v["accepted_announcement"], fee: int = v["announcement_fee_ppm"]) -> Optional[int]:
        # against the version the client accepted for the stream, with its fee
        try:
            snp07.check_template(tpl, accepted, fee, payout, tip)
        except snp07.TemplateRejected as e:
            return int(e.check)
        return None

    dropped = [{"case": c["case"], "check": check(_template(c["template"]))} for c in v["dropped"]]
    versions = [{"case": c["case"], "check": check(_template(c["template"]), c["accepted"], c["fee_ppm"])} for c in v.get("versions", [])]
    j = v["job"]
    job = snp07.build_job(t, bytes.fromhex(j["identity"]), ZBit.parse(j["zbit"]), bytes.fromhex(j["binding"]), j["algorithm"],
                          bytes.fromhex(j["extranonce"]))
    hdr_in = bytes.fromhex(j["header"])
    if len(hdr_in) != 80:
        raise SharenoteError("header is 80 bytes")
    hdr = job.header(int.from_bytes(hdr_in[76:80], "little"))
    note = job.note(hdr).encode()
    out = snp02.verify(note)
    return {
        "template": {"check": check(t)},
        "dropped": dropped,
        "versions": versions,
        "job": {"zchain_hash": job.zchain_hash.hex(), "aux_root": job.aux_root.hex(), "commitment": job.commitment.hex(),
                "coinbase": job.coinbase.hex(), "merkle_root": job.merkle_root.hex(), "header": hdr.hex(), "note": note.hex(),
                "verdict": out.verdict.value, "H": out.h.hex() if out.ok and out.h else None,
                "is_block": out.ok and job.is_block(hdr), "share_target": format(job.share_target, "064x")},
        "nsp": _nsp_outcomes(v.get("nsp", {}).get("templates", {}), v.get("nsp", {}).get("submissions", [])),
        "share_targets": [{"case": c["case"], "share_target": format(snp07.share_target(ZBit.parse(c["zbit"]), c["bits"]), "064x"),
                           "block_target": format(snp02.bits_to_target(c["bits"]), "064x")} for c in v.get("share_targets", [])],
        "headers": [_header_out(c) for c in v.get("headers", [])],
    }


def _header_out(c: Mapping[str, Any]) -> Obj:
    o = snp07.classify_header(bytes.fromhex(c["H"]), ZBit.parse(c["zbit"]), c["bits"])
    return {"case": c["case"], "share": o.share, "block": o.block, "submit": o.submit}


def _nsp_outcomes(templates: Mapping[str, Any], submissions: list) -> list:
    """One NSP answering the submissions in order: a record that is not a merged one is INVALID_ARGUMENT; a block it
    already submitted answers its earlier result (earlier), whatever its template; an unserved template is NOT_FOUND;
    check_submission's refusals are INVALID_ARGUMENT; else submit."""
    submitted: set[bytes] = set()
    out = []
    for c in submissions:
        rec = bytes.fromhex(c["record"])
        res: Obj = {"case": c["case"], "answer": "INVALID_ARGUMENT", "block": None, "share": None}
        out.append(res)
        try:
            b = snp07.parse_block(rec)
            if b.id in submitted:
                res.update(answer="earlier", block=b.display_id, share=b.share)
                continue
            if c["template_id"] not in templates or c["template_id"] not in c["served"]:
                res["answer"] = "NOT_FOUND"
                continue
            b = snp07.check_submission(_template(templates[c["template_id"]]), rec)
        except snp07.SubmissionRejected:
            continue
        submitted.add(b.id)
        res.update(answer="submit", block=b.display_id, share=b.share)
    return out


# ------------------------------------------------------------------------------------------------ snp08


def _status(s: snp08.Status) -> Obj:
    m: Obj = {"d": s.d, "e": s.e, "state": s.state.value}
    if s.g is not None:
        m["g"] = s.g
    if s.z is not None:
        m["z"] = str(s.z)
    if s.queue is not None:
        m["queue"] = s.queue
    if s.progress is not None:
        m["progress"] = [s.progress[0], str(s.progress[1])]
    if s.rate is not None:
        m["rate"] = str(s.rate)
    if s.reason is not None:
        m["reason"] = s.reason.value
    return m


def _run_rig(rig_cfg: Mapping[str, Any], steps: list) -> list:
    # max_queue, max_ahead null: no bound
    rig = snp08.Rig(rig_cfg["owners"], rig_cfg["algorithms"], ZBit.parse(rig_cfg["default_z"]), max_queue=rig_cfg.get("max_queue"),
                    max_ahead=rig_cfg.get("max_ahead"))
    out = []
    for s in steps:
        i = s["input"]
        kind = i["kind"]
        if kind == "ask":
            got = rig.receive(_rumor(i["rumor"]), i["now"])
        elif kind == "tick":
            got = rig.tick(i["now"])
        elif kind == "mined":
            got = rig.mined(int(i["weight"]), i["now"])
        elif kind == "stop":
            got = rig.stop(i["owner"], i["d"], i["now"])
        elif kind == "forget":
            rig.prune(i["now"])
            got = []
        elif kind == "progress":
            got = rig.progress()
        else:
            raise SharenoteError(f"{s['case']}: input kind {kind!r}")
        out.append({"case": s["case"], "statuses": [_status(st) for st in got]})
    return out


def _ask_valid(r: Mapping[str, Any]) -> bool:
    try:
        snp08.Ask.from_rumor(_rumor(r))
        return True
    except snp08.InvalidAsk:
        return False


def _report_valid(r: Mapping[str, Any]) -> bool:
    try:
        snp08.Report.from_rumor(_rumor(r))
        return True
    except SharenoteError:
        return False


def _request_answer(r: Mapping[str, Any], now: int) -> str:
    try:
        q = snp08.ReportRequest.from_rumor(_rumor(r))
    except SharenoteError:
        return "invalid"
    return "expired" if q.expiration <= now else "valid"


def snp08_file(v: Mapping[str, Any]) -> Obj:
    return {"steps": _run_rig(v["rig"], v["steps"]),
            "ask_edges": [{"case": c["case"], "valid": _ask_valid(c["rumor"])} for c in v.get("ask_edges", [])],
            "report_requests": [{"case": c["case"], "answer": _request_answer(c["rumor"], c["now"])} for c in v.get("report_requests", [])],
            "reports": [{"case": c["case"], "valid": _report_valid(c["rumor"])} for c in v.get("reports", [])],
            "queue_bounds": [{"case": c["case"], "steps": _run_rig(c["rig"], c["steps"])} for c in v.get("queue_bounds", [])],
            "ahead_bounds": [{"case": c["case"], "steps": _run_rig(c["rig"], c["steps"])} for c in v.get("ahead_bounds", [])]}


# ------------------------------------------------------------------------------------------------ snp09


def _price(h: snp09.PriceHeader) -> Obj:
    t = h.terms
    return {"valid": True, "prices": [[p.g, str(p.z)] for p in h.prices], "epoch": t.epoch, "until": t.until, "period": t.period,
            "max": t.max, "size": t.size, "keyed": t.keyed, "session": t.session or 0}


def _service(origin: str, h: snp09.PriceHeader, size: int, spent: snp09.SpentSet) -> snp09.Service:
    t = h.terms
    return snp09.Service(origin, h.prices, snp09.Epochs(t.until - (t.epoch + 1) * t.period, t.period), t.max, size, t.keyed,
                         t.session, spent)


def _payment(res: snp09.Result) -> Obj:
    return {"status": res.status, "error": res.error.value if res.error else None, "check": res.check}


def _epoch_step(e: snp09.Epochs, st: Mapping[str, Any]) -> Obj:
    """A recovery from h gives {ok}; a window at now {advertised} (None when refused); each the highest epoch issued."""
    r: Obj
    if "recover" in st:
        try:
            e.lost_entries(st["recover"])
            r = {"ok": True}
        except snp09.EpochRangeError:
            r = {"ok": False}
    else:
        try:
            epoch, until = e.advertised(st["now"])
            r = {"advertised": {"epoch": epoch, "until": until, "accepting": not e.refusing(st["now"])}}
        except snp09.EpochRangeError:
            r = {"advertised": None}
    return {**r, "highest": e.highest}


def _schedule_edge(c: Mapping[str, Any]) -> Obj:
    """The until of an epoch, or what a fresh epoch state advertises at now (after a recovery)."""
    valid = snp09.valid_schedule(c["e0"], c["period"])
    if "epoch" in c:
        until = None
        if valid:
            try:
                until = snp09.Epochs(c["e0"], c["period"]).until(c["epoch"])
            except snp09.EpochRangeError:
                pass
        return {"case": c["case"], "valid": valid, "until": until}
    advertised = None
    if valid:
        e = snp09.Epochs(c["e0"], c["period"])
        if "recover" not in c or _epoch_step(e, {"recover": c["recover"]})["ok"]:
            advertised = _epoch_step(e, {"now": c["now"]})["advertised"]
    return {"case": c["case"], "valid": valid, "advertised": advertised}


def snp09_file(v: Mapping[str, Any]) -> Obj:
    h = snp09.PriceHeader.parse(v["price_header"])
    price = _price(h)
    price["header"] = h.format()
    spent = snp09.MemorySpentSet()
    edges = []
    for c in v.get("price_edges", []):
        try:
            snp09.PriceHeader.parse(c["header"])
            edges.append({"case": c["case"], "valid": True})
        except snp09.PriceError:
            edges.append({"case": c["case"], "valid": False})
    payments = []
    for c in v["payments"]:
        svc = _service(v["origin"], h, c["size"], spent)
        payments.append({"case": c["case"], **_payment(svc.check(c["notes"], c["now_epoch"]))})
    sched = [_schedule_edge(c) for c in v.get("schedule_edges", [])]
    keyed = []
    if "keyed" in v:
        kh = snp09.PriceHeader.parse(v["keyed"]["price_header"])
        ksvc = _service(v["origin"], kh, kh.terms.size, snp09.MemorySpentSet())
        for c in v["keyed"]["calls"]:
            res = ksvc.check(c["notes"], kh.terms.epoch, _call(c))
            keyed.append({"case": c["case"], **_payment(res)})
    sessions = []
    if "sessions" in v:
        sh = snp09.PriceHeader.parse(v["sessions"]["price_header"])
        ssvc = _service(v["origin"], sh, sh.terms.size, snp09.MemorySpentSet())
        tokens: dict[int, str] = {}
        for i, c in enumerate(v["sessions"]["calls"]):
            tok = tokens.get(c["token_from"]) if c["token_from"] is not None else c["token"]
            res = ssvc.handle(c["notes"], c["now"], session_token=tok)
            issued = res.served and res.session is not None and res.session != tok
            if issued and res.session is not None:
                tokens[i] = res.session
            sessions.append({"case": c["case"], "status": res.status, "error": res.error.value if res.error else None,
                             "issued": issued, "covered": res.served and tok is not None and res.session == tok})
    return {"price": price, "price_edges": edges, "schedule_edges": sched, "binding": snp09.binding(v["binding"]["origin"], v["binding"]["epoch"]).hex(),
            "origin": snp09.serialize_origin(v["origin"] + "/v1/call?x=1"), "payments": payments, "no_price": _no_price(v["no_price"], v["origin"]),
            "mcp_errors": [{"case": c["case"], **_mcp_error(c["json"])} for c in v.get("mcp_errors", [])],
            "keyed": keyed, "sessions": sessions}


def _call(c: Mapping[str, Any]) -> snp09.Call:
    return snp09.Call(c["auth"] or None, c["target"], c["method"], c["now"], bytes.fromhex(c["body"]) if c["body"] is not None else None)


def _caller_proof(c: Mapping[str, Any]) -> bool:
    """All notes share one identity and the Sharenote-Auth verifies for it (SNP-09 §Caller proof)."""
    try:
        recs = [bytes.fromhex(h) for h in c["notes"]]
        idents = {snp01.parse(r, REGISTRY).identity for r in recs}
    except (ValueError, snp01.RecordError):
        return False
    if len(idents) != 1:
        return False
    return snp09.check_caller(_call(c), c["origin"], next(iter(idents)).hex(), recs)


def _mcp_error(text: str) -> Obj:
    """A JSON-RPC error read from its text as a client does: no_price, or the usable price as a header and data.error."""
    try:
        _, h, e = snp09.parse_mcp_payment_required(text)
        return {"no_price": False, "price_header": h.format(), "error": e.value if e else None}
    except snp09.NoPriceError:
        return {"no_price": True, "price_header": None, "error": None}
    except snp09.PriceError:
        return {"no_price": False, "price_header": None, "error": None}


def _no_price(np: Mapping[str, Any], origin: str) -> Obj:
    """A service past its last epoch: calls in order through Service.handle on one epoch state and spent-set."""
    pr = np["price"]
    svc = snp09.Service(origin, [snp09.Price(pr["g"], snp01.ZBit.parse(pr["z"]))], snp09.Epochs(np["e0"], np["period"]), pr["max"])
    calls = []
    for c in np["calls"]:
        res = svc.handle(c["notes"], c["now"])
        calls.append({"case": c["case"], "status": res.status, "price_header": res.headers.get(snp09.PRICE_HEADER) if res.status == 402 else None})
    return {"status": snp09.NO_PRICE_STATUS, "mcp": snp09.mcp_no_price(), "calls": calls}


# ------------------------------------------------------------------------------------------------ extra.json


def _extra_case(c: Mapping[str, Any]) -> Obj:
    kind = c["kind"]
    if kind == "record":
        vd, check, _ = _verdict(bytes.fromhex(c["hex"]))
        return {"verdict": vd, "check": check}
    if kind == "readback":
        return {"zbit": _readback(int(c["target"], 16))}
    if kind == "note_event":
        evd, check = _event_verdict(c["event"])
        return {"verdict": evd, "check": check}
    if kind == "origin":
        try:
            return {"origin": snp09.serialize_origin(c["url"])}
        except SharenoteError:
            return {"origin": None}
    if kind == "price":
        try:
            h = snp09.PriceHeader.parse(c["header"])
        except snp09.PriceError:
            return {"valid": False}
        return {**_price(h), "header": h.format(), "mcp": snp09.mcp_payment_required("https://api.example", h)["data"]["prices"]}
    if kind == "nsp":
        return _nsp(c["event"])
    if kind in ("provider", "pay"):
        parsers: dict[str, Callable[[Event], Any]] = {"provider": snp03.Provider.from_event, "pay": snp03.Pay.from_event}
        try:
            parsers[kind](_event(c["event"]))
            return {"valid": True}
        except snp03.AnnouncementError:
            return {"valid": False}
    if kind == "withdrawal":
        return _withdrawal(c["announcement"], c["deletions"] or [], c["now"])
    if kind == "deletion":
        try:
            w = snp03.Withdrawal.from_event(_event(c["event"]))
        except snp03.AnnouncementError:
            return {"valid": False, "addresses": None}
        return {"valid": True, "addresses": list(w.addresses)}
    if kind == "counts_for_reward":
        offer = snp04.Offer("sha256d", ZBit(1), ("wss://relay.example",), closes=c["closes"])
        return {"counts": snp04.counts_for_reward(offer, c["first_seen"], c["published"])}
    if kind == "delivery":
        received: set = set()
        ds = [snp06.Delivery(snp06.Order.from_rumor(_rumor(o)), received) for o in c["orders"]]
        return {"checks": [_check_out(ds[x["order"]].check(bytes.fromhex(x["record"]))) for x in c["deliveries"]]}
    if kind == "order_decision":
        ann = _event(c["announcement"])
        p = snp03.Provider.from_event(ann)
        return _decision(snp06.decide(_rumor(c["rumor"]), c["now"], ann.pubkey, {p.d: snp06.Terms.of(p)}))
    if kind == "order_quote":
        o = snp06.Order.from_rumor(_rumor(c["order"]))
        t = _terms(c["announcement"])
        return _quote_out(lambda: snp06.check_quote(_rumor(c["quote"]), o, t, c["now"], c["margin"], c["paid_before"]))
    if kind == "order_status":
        return {"valid": _status_valid(c["rumor"])}
    if kind == "status":
        try:
            snp08.Status.from_rumor(_rumor(c["rumor"]))
            return {"valid": True}
        except SharenoteError:
            return {"valid": False}
    if kind == "offer":
        return {"valid": _offer_valid(c["event"])}
    if kind == "ask":
        return {"valid": _ask_valid(c["rumor"])}
    if kind == "report":
        return {"valid": _report_valid(c["rumor"])}
    if kind == "receipt":
        off = snp04.Offer.from_event(_event(c["offer"]))  # an invalid offer is an error of the file, as in Go
        try:
            snp05.Receipt.from_event(_event(c["receipt"]), off)
            return {"malformed": False}
        except snp05.MalformedReceipt:
            return {"malformed": True}
    if kind == "caller_proof":
        return {"ok": _caller_proof(c)}
    if kind == "report_request":
        try:
            snp08.ReportRequest.from_rumor(_rumor(c["rumor"]))
            return {"valid": True}
        except SharenoteError:
            return {"valid": False}
    if kind == "rig":
        return {"steps": _run_rig(c["rig"], c["steps"])}
    if kind == "block_zbit":
        try:
            mx: Optional[str] = str(snp07.max_zbit_for_bits(c["bits"]))
            clamped: Optional[str] = str(snp07.clamp_zbit(ZBit.parse(c["zbit"]), c["bits"]))
        except snp07.BitsTargetError:
            mx = clamped = None
        return {"max": mx, "clamped": clamped}
    if kind == "versions":
        return _versions(c["address"], c["events"])
    if kind == "min_due":
        return {"due": _min_due(c["announcement"], c["payment"])}
    if kind == "submissions":
        return {"submissions": _nsp_outcomes(c["templates"], c["submissions"])}
    if kind == "time_roll":
        try:
            snp07.check_time(snp07.Template(**{**_ZERO_TEMPLATE, "time": c["template_time"]}), c["time"])
            return {"in_range": True}
        except snp07.TimeRollError:
            return {"in_range": False}
    if kind == "epochs":
        if not snp09.valid_schedule(c["e0"], c["period"]):
            return {"valid": False, "steps": []}
        e = snp09.Epochs(c["e0"], c["period"])
        return {"valid": True, "steps": [_epoch_step(e, st) for st in c["steps"]]}
    if kind == "mcp_error":
        return _mcp_error(c["json"])
    if kind == "unpaid":
        h = snp09.PriceHeader.parse(c["price_header"])
        res = _service(c["origin"], h, h.terms.size, snp09.MemorySpentSet()).check([], h.terms.epoch)
        return {"status": res.status, "error": res.error.value if res.error else None}
    raise SharenoteError(f"unknown kind {kind!r}")


def extra_file(v: Mapping[str, Any]) -> Obj:
    return {"cases": [{**_extra_case(c), "case": c["case"], "kind": c["kind"]} for c in v["cases"]]}


FILES: dict[str, Callable[[Mapping[str, Any]], Obj]] = {
    "snp01": snp01_file,
    "snp02-merged": snp02_file,
    "snp03": snp03_file,
    "snp04": snp04_file,
    "snp05": snp05_file,
    "snp06": snp06_file,
    "snp07": snp07_file,
    "snp08": snp08_file,
    "snp09": snp09_file,
    "extra": extra_file,
}


def _p3_file(v: Mapping[str, Any]) -> Obj:
    from .vectors_p3 import p3_file

    return p3_file(v)



def run(path: Union[str, pathlib.Path]) -> Obj:
    """The outcomes for one file, dispatched on its base name."""
    p = pathlib.Path(path)
    v = json.loads(p.read_text(encoding="utf-8"))
    if _is_p3(v):
        # A file of cases with expectations (the P3 layout), whatever its name: snps may ship it as snpNN.json.
        return _p3_file(v)
    f = FILES.get(p.stem)
    if f is None:
        raise SharenoteError(f"no outcomes defined for {p.name}")
    return f(v)


def _is_p3(v: Any) -> bool:
    """A vector file in the P3 layout: ``{"cases": [{"case", "kind", …, "expect"}]}`` with a kind on its first case."""
    cases = v.get("cases") if isinstance(v, dict) else None
    return (isinstance(cases, list) and len(cases) > 0 and isinstance(cases[0], dict) and bool(cases[0].get("kind"))
            and "expect" in cases[0])


def main(argv: Optional[list[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m sharenotelib.vectors_cli <vector file>", file=sys.stderr)
        return 2
    try:
        out = run(args[0])
    except (OSError, ValueError, KeyError, SharenoteError) as e:
        print(f"sharenote-vectors: {e}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(canonical(out).encode("utf-8"))
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
