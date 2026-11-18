"""P3 vector kinds of SNP-08 (see the package docstring; go-sharenote ``testdata/vectors-p3/snp08-reports.json``
and ``snp08-asks.json``): report, report_request, ask, rig, authorize, interval, subscriptions, rig_report,
report_split, found."""
from __future__ import annotations

import json
from typing import Any, Callable, Mapping, Optional

from .. import snp08
from ..errors import SharenoteError
from ..giftwrap import rumor
from ..nostr import CreatedAtRangeError, Event, read_event
from ..snp01 import ZBit
from . import harness_int

Obj = dict[str, Any]


def _rumor(d: Mapping[str, Any]) -> Event:
    return rumor(d["pubkey"], d["kind"], d["tags"], d["content"], d["created_at"])


def _read_rumor(d: Mapping[str, Any]) -> Event:
    """A rumor as a rig reads it after unwrapping (SNP-01 §Reading an event): its id computed, or none when its
    created_at is past 2^53 - 1 (kept, saturated past 2^64 - 1, for the rig to refuse)."""
    try:
        ev = read_event(json.dumps(d))
    except CreatedAtRangeError as e:
        return e.event
    return rumor(ev.pubkey, ev.kind, ev.tags, ev.content, ev.created_at)


def _scope(s: str) -> snp08.Scope:
    try:
        return snp08.Scope(s)
    except ValueError:
        raise SharenoteError(f"scope {s!r}") from None


def request_answer(r: Mapping[str, Any], now: int) -> str:
    """What a rig does with a report request at ``now``: valid, invalid or expired (both dropped)."""
    try:
        snp08.ReportRequest.from_rumor(_rumor(r), now)
    except snp08.RequestExpired:
        return "expired"
    except SharenoteError:
        return "invalid"
    return "valid"


def _status_out(s: snp08.Status) -> Obj:
    m: Obj = {"d": s.d, "state": s.state.value}
    if s.e:  # a created-at-range refusal names no rumor
        m["e"] = s.e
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


def run_rig(rig_cfg: Mapping[str, Any], steps: list) -> list:
    """A rig built from ``rig_cfg``, ``steps`` fed in order: per step its case and the statuses the rig sends."""
    # max_queue, max_ahead null: no bound
    rig = snp08.Rig(rig_cfg["owners"], rig_cfg["algorithms"], ZBit.parse(rig_cfg["default_z"]), max_queue=rig_cfg.get("max_queue"),
                    max_ahead=rig_cfg.get("max_ahead"))
    out = []
    for s in steps:
        i = s["input"]
        kind = i["kind"]
        if kind == "ask":
            got = rig.receive(_read_rumor(i["rumor"]), i["now"])
        elif kind == "tick":
            got = rig.tick(i["now"])
        elif kind == "mined":
            got = rig.mined(harness_int(i["weight"]), i["now"])
        elif kind == "stop":
            got = rig.stop(i["owner"], i["d"], i["now"])
        elif kind == "forget":
            rig.prune(i["now"])
            got = []
        elif kind == "progress":
            got = rig.progress()
        else:
            raise SharenoteError(f"{s['case']}: input kind {kind!r}")
        out.append({"case": s["case"], "statuses": [_status_out(st) for st in got]})
    return out


def ask_valid(r: Mapping[str, Any]) -> bool:
    try:
        snp08.Ask.from_rumor(_rumor(r))
        return True
    except snp08.InvalidAsk:
        return False


def report(c: Mapping[str, Any]) -> Obj:
    try:
        rp = snp08.Report.from_rumor(_rumor(c["rumor"]), _scope(c["scope"]))
    except snp08.InvalidReport:
        return {"valid": False, "state": None, "work": None, "workers": None, "balances": None, "found": None, "skipped": None}
    return {
        "valid": True,
        "state": rp.state.value if rp.state else None,
        "work": rp.work.value if rp.work else None,
        "workers": [w.name for w in rp.workers],
        "balances": [[b.offer, snp08.unit_name(b.unit), b.chain, str(b.earned), str(b.paid), str(b.unpaid),
                      [f.value for f in b.flags]] for b in rp.balances],
        "found": [[f.chain, f.hash, f.state.value] + ([f.reason] if f.reason else []) for f in rp.found],
        "skipped": [t[0] for t in rp.skipped],
    }


def report_request(c: Mapping[str, Any]) -> Obj:
    return {"answer": request_answer(c["rumor"], c["now"])}


def ask(c: Mapping[str, Any]) -> Obj:
    return {"valid": ask_valid(c["rumor"])}


def ask_status(c: Mapping[str, Any]) -> Obj:
    """The SNP-08 status as an owner's client reads it (P3R3-PAR-04): its fields, or not valid."""
    try:
        st = snp08.Status.from_rumor(_rumor(c["rumor"]))
    except SharenoteError:
        return {"valid": False}
    return {"valid": True, "status": _status_out(st)}


def rig(c: Mapping[str, Any]) -> Obj:
    return {"steps": run_rig(c["rig"], c["steps"])}


def authorize(c: Mapping[str, Any]) -> Obj:
    guests = set(c["guests"])
    scope = snp08.authorize(set(c["owners"]), _rumor(c["rumor"]), lambda k: k in guests)
    return {"from": scope.value if scope else None}


def interval(c: Mapping[str, Any]) -> Obj:
    return {"interval": snp08.interval(c["every"], _scope(c["scope"]), c["own"])}


def subscriptions(c: Mapping[str, Any]) -> Obj:
    s = snp08.Subscriptions(c["guest_every"])
    results: list[Any] = []
    for st in c["steps"]:
        if st["op"] == "add":
            q = snp08.ReportRequest.from_rumor(_rumor(st["rumor"]), st["now"])
            results.append(s.add(q, _scope(st["scope"]), st["now"]))
        elif st["op"] == "due":
            seen: Mapping[str, int] = st.get("last_seen") or {}
            results.append([d.request.pubkey for d in s.due(st["now"], lambda k: seen.get(k, -1))])
        else:
            raise SharenoteError(f"op {st['op']!r}")
    return {"results": results}


def _balance(t: list) -> snp08.Balance:
    if len(t) < 6:
        raise SharenoteError(f"balance {t}")
    unit = snp08.parse_unit_name(t[1])
    if unit is None:
        raise SharenoteError(f"balance {t}")
    return snp08.Balance(t[0], unit, t[2], harness_int(t[3]), harness_int(t[4]), harness_int(t[5]), tuple(snp08.Flag(f) for f in t[6:]))


def rig_view(d: Mapping[str, Any]) -> snp08.RigView:
    """A rig_report case's rig: state and work, the running ask, the queue, workers (identity, name, algorithm, rate,
    last_share and the optional since, shares, reject, diff), balances by identity (the balance tag's elements after
    its name) and found blocks with their identities."""
    workers = []
    for w in d.get("workers") or []:
        sh = w.get("shares") or []
        diff: Optional[ZBit] = ZBit.parse(w["diff"]) if w.get("diff") else None
        workers.append(snp08.RigWorker(w.get("identity", ""), snp08.Worker(
            w["name"], w["algorithm"], harness_int(w["rate"]), w.get("last_share", 0), w.get("since", 0),
            snp08.Shares(*sh) if len(sh) == 3 else None,
            tuple(snp08.Reject(r[0], r[1]) for r in w.get("reject") or []), diff)))
    found = [snp08.RigFound(snp08.FoundBlock(f["chain"], f["hash"], snp08.BlockState(f["state"]), f.get("reason") or ""), tuple(f.get("identities") or []))
             for f in d.get("found") or []]
    return snp08.RigView(snp08.RigState(d["state"]), d.get("since", 0), snp08.Work(d["work"]) if d.get("work") else None,  # type: ignore[arg-type]
                         d.get("ask_owner", ""), d.get("ask_d", ""), d.get("queue", 0), tuple(workers),
                         {k: [_balance(t) for t in v] for k, v in (d.get("balances") or {}).items()}, tuple(found))


def rig_report(c: Mapping[str, Any]) -> Obj:
    rp = rig_view(c["rig"]).report(c["e"], c["requester"], _scope(c["scope"]))
    rs = rp.rumors(c["requester"], 0, 0)
    return {"tags": [list(t) for t in rs[0].tags]}


def report_split(c: Mapping[str, Any]) -> Obj:
    rp = rig_view(c["rig"]).report(c["e"], c["requester"], _scope(c["scope"]))
    try:
        rs = rp.rumors(c["requester"], 0, c["max_bytes"])
    except snp08.ReportItemSize:
        return {"error": "report-item-size", "parts": None}
    return {"error": None, "parts": [[t[1] if t[0] == "worker" else t[2] for t in r.tags if t[0] in ("worker", "found")]
                                     for r in rs]}


def found(c: Mapping[str, Any]) -> Obj:
    try:
        snp08.verify_found(Event.from_dict(c["event"]))
    except snp08.FoundError as e:
        return {"valid": False, "error": e.code}
    return {"valid": True, "error": None}


KINDS: dict[str, Callable[[Mapping[str, Any]], Obj]] = {
    "report": report,
    "report_request": report_request,
    "ask": ask,
    "ask_status": ask_status,
    "rig": rig,
    "authorize": authorize,
    "interval": interval,
    "subscriptions": subscriptions,
    "rig_report": rig_report,
    "report_split": report_split,
    "found": found,
}
