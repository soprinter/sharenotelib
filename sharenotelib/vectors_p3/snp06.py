"""P3 vector kinds of SNP-06 (see the package docstring): quote, where_to_pay, payment_script, and the ported
pre-P3 cases — cost, order_decision, status, status_merge, status_split, provider_script, customer_script,
delivery."""
from __future__ import annotations

import dataclasses
from typing import Any, Callable, Mapping, Optional

from .. import snp03, snp05, snp06
from ..giftwrap import rumor
from ..errors import SharenoteError
from ..nostr import Event, EventError, is_hex64
from . import harness_int

Obj = dict[str, Any]


def _rumor(d: Mapping[str, Any]) -> Event:
    return rumor(d["pubkey"], d["kind"], d["tags"], d["content"], d["created_at"])


def _provider(d: Mapping[str, Any]) -> snp03.Provider:
    return snp03.Provider.from_event(Event.from_dict(d))


def _cli() -> Any:
    from .. import vectors_cli

    return vectors_cli


def quote(c: Mapping[str, Any]) -> Obj:
    t = snp06.Terms.of(_provider(c["announcement"]))
    o = snp06.Order.from_rumor(_rumor(c["order"]))
    cli = _cli()
    return cli._quote_out(lambda: snp06.check_quote(_rumor(c["quote"]), o, t, c["now"], c["margin"], c["paid_before"],
                                                    cli.max_msat_of(c.get("max_msat"))))


def where_to_pay(c: Mapping[str, Any]) -> Obj:
    ann = _provider(c["announcement"])
    pay = None
    if c.get("pay") is not None:
        try:
            pay = snp03.Pay.from_event(Event.from_dict(c["pay"]))
        except (SharenoteError, EventError):
            pass  # P3R14-PAR-L04: a Pay announcement that is not valid is none, as payout_destination reads it
    try:
        to = snp06.where_to_pay(ann, pay)
    except snp06.NoPayTo:
        return {"address": None, "relays": None}
    return {"address": to.address, "relays": list(to.relays)}


def payment_script(c: Mapping[str, Any]) -> Obj:
    ann = _provider(c["announcement"])
    assert ann.meta.pubkey is not None
    prov = snp06.Provider(ann.meta.pubkey, {ann.d: snp06.Terms.of(ann)}, quote_ttl=600)
    price = harness_int(c["price"])
    order = _rumor(c["order"])
    try:
        prov.receive(order, c["now"], lambda d: price)
    except snp06.AskRefused:
        # N2SF-2: a price the provider refuses (not positive, over the announced cap, past MAX_ZAP_MSAT) sends nothing
        # and holds nothing: the outcome is the refusal and whether the order is kept.
        return {"refused": "ask", "kept": prov.get(order.id) is not None}
    outcomes: list[Any] = []
    for s in c["steps"]:
        op = s.get("op") or ""
        if op == "refund":
            ph = s.get("payment_hash") or ""
            h32 = bytes.fromhex(ph) if isinstance(ph, str) and is_hex64(ph.lower()) else bytes(32)
            try:
                prov.refunded(h32, s["now"])
                res = "refunded"
            except snp06.NotHeld:
                res = "not-held"
            outcomes.append([res, None])
            continue
        if op == "unpaid":
            ms = prov.unpaid(order.id, s["now"])
            outcomes.append(["unpaid", ms[0].state.value if ms and isinstance(ms[0], snp06.Status) else None])
            continue
        if op == "forget":
            prov.forget(s["now"])
            outcomes.append(["forget", prov.get(order.id) is not None])
            continue
        if op != "":
            raise ValueError(f"payment step op {op!r}")
        zr = Event.from_dict(s["zap_request"])
        if s.get("description_hash") is not None:
            h = bytes.fromhex(s["description_hash"])
        else:
            try:
                h = snp05.description_hash(zr)
            except snp05.ZapError:
                h = bytes(32)
        ph = s.get("payment_hash") or ""
        amount = harness_int(s["amount"])
        received = harness_int(s["received"]) if s.get("received") else amount
        settled = snp05.Settled(amount, s["settled_at"], h,
                                bytes.fromhex(ph) if isinstance(ph, str) and is_hex64(ph.lower()) else b"", received)
        msgs, o = prov.payment(zr, settled, s["now"])
        state = msgs[0].state.value if msgs and isinstance(msgs[0], snp06.Status) else None
        outcomes.append([o.value, state])
    e = prov.get(order.id)
    held_msat = [[bytes(r.payment_hash).hex(), str(r.held_msat)] for r in prov.held()]
    return {"outcomes": outcomes, "held": len(prov.held_for(order.id)), "held_msat": held_msat,
            "paid": bool(e and e.paid)}


def cost(c: Mapping[str, Any]) -> Obj:
    t = snp06.Terms.of(_provider(c["announcement"]))
    cap = t.cap(snp06.Order.from_rumor(_rumor(c["order"])))
    return {"cost": None, "unit": None} if cap is None else {"cost": str(cap[0]), "unit": cap[1]}


def _services(c: Mapping[str, Any]) -> tuple[str, dict[str, snp06.Terms]]:
    pk, services = "", {}
    for a in c["announcements"]:
        p = _provider(a)
        pk = p.meta.pubkey or ""
        services[p.d] = snp06.Terms.of(p)
    return pk, services


def order_decision(c: Mapping[str, Any]) -> Obj:
    pk, services = _services(c)
    return _cli()._decision(snp06.decide(_rumor(c["rumor"]), c["now"], pk, services))


def status(c: Mapping[str, Any]) -> Obj:
    return {"valid": _cli()._status_valid(c["rumor"])}


def status_merge(c: Mapping[str, Any]) -> Obj:
    return {"merged": _cli()._merged(c["earlier"], c["later"])}


def status_split(c: Mapping[str, Any]) -> Obj:
    return {"parts": _cli()._parts(c["rumor"], c["max_bytes"])}


def provider_script(c: Mapping[str, Any]) -> Obj:
    pk, services = _services(c)
    p = snp06.Provider(pk, services, c["max_open"] or None, c["quote_ttl"])
    return {"messages": [_cli()._provider_step(p, s["input"]) for s in c["steps"]]}


def customer_script(c: Mapping[str, Any]) -> Obj:
    t = snp06.Terms.of(_provider(c["announcement"]))
    received: set = set()
    customers = {name: snp06.Customer(snp06.Order.from_rumor(_rumor(r)), t, received, c["margin"]) for name, r in c["orders"].items()}
    return {"results": [_cli()._customer_step(customers[s["order"]], s["input"]) for s in c["steps"]]}


def delivery(c: Mapping[str, Any]) -> Obj:
    received: set = set()
    counts: list[Optional[int]] = list(c.get("count") or [])
    ds = []
    for i, r in enumerate(c["orders"]):
        o = snp06.Order.from_rumor(_rumor(r))
        n = counts[i] if i < len(counts) else None
        if n is not None:
            o = dataclasses.replace(o, count=n)
        ds.append(snp06.Delivery(o, received))
    return {"checks": [_cli()._check_out(ds[x["order"]].check(bytes.fromhex(x["record"]))) for x in c["deliveries"]]}


KINDS: dict[str, Callable[[Mapping[str, Any]], Obj]] = {
    "quote": quote,
    "where_to_pay": where_to_pay,
    "payment_script": payment_script,
    "cost": cost,
    "order_decision": order_decision,
    "status": status,
    "status_merge": status_merge,
    "status_split": status_split,
    "provider_script": provider_script,
    "customer_script": customer_script,
    "delivery": delivery,
}
