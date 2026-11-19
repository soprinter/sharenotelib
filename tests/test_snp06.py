"""SNP-06 Mining Providers over relays: order, quote and status rumors, the provider's decisions and order book, the
customer's quote checks and view of an order, and the delivery checks."""
import dataclasses

import pytest
from hypothesis import given, strategies as st

from sharenotelib import giftwrap, snp01, snp05, snp06
from sharenotelib.nostr import Event
from sharenotelib.snp01 import Record, ZBit
from sharenotelib.snp03 import Price, Provider as Announcement
from sharenotelib.snp06 import (
    Action,
    Customer,
    Delivery,
    DeliveryCheck,
    Order,
    OrderDropped,
    OrderRefused,
    Phase,
    Provider,
    Quote,
    QuoteReason,
    QuoteRejected,
    Reason,
    State,
    Status,
    Terms,
)

from conftest import ALICE, BOB, MALLORY, NOW, PROVIDER, legacy, pk, vector
from sharenotelib.vectors_cli import script_payment

V = legacy("snp06.json")
# The frozen pre-P3 file's quotes, provider and customer scripts predate SNP-06's zap payment (they carry invoices):
# their ported cases, with amounts, are in snps' P3 snp06.json.
P3 = vector("snp06.json")["cases"]
P = V["provider"]
A = pk(ALICE).hex()


def rumor(d) -> Event:
    """A vector rumor, its id computed."""
    return giftwrap.rumor(d["pubkey"], d["kind"], d["tags"], d["content"], d["created_at"])


def terms(ev) -> Terms:
    return Terms.of(Announcement.from_event(Event.from_dict(ev)))


MAIN, FREE = terms(V["announcement"]), terms(V["announcement_free"])
SERVICES = {"main": MAIN, "free": FREE}
ORDER = Order.from_rumor(rumor(V["order"]))


def message(m) -> dict:
    """A provider message as the vectors write it."""
    if isinstance(m, Quote):
        return {"kind": 1725, "e": m.order, "amount": str(m.amount_msat), "expiration": m.expiration}
    out = {"kind": 1731, "e": m.order, "state": m.state.value, "notes": list(m.notes)}
    if m.from_:
        out["from"] = m.from_
    if m.reason is not None:
        out["reason"] = m.reason.value
    return out


def result(r):
    return None if r is None else int(r) if isinstance(r, DeliveryCheck) else r


# ------------------------------------------------------------------------------------------------ vectors


def test_vector_order_and_cost():
    assert ORDER.id == V["order_id"] == V["order"]["id"]
    assert ORDER.rumor().to_dict() == V["order"]  # the builder writes the same rumor
    assert (ORDER.provider, ORDER.g, ORDER.z, ORDER.identity, ORDER.binding, ORDER.count) == (P, "sha256d", ZBit(12), A, "ab" * 32, 3)
    ORDER.validate(P, {"main": MAIN})
    assert MAIN.cap(ORDER) == (V["cost"]["amount"], V["cost"]["unit"]) == (1, "sat")


def test_vector_decisions():
    assert V["decisions"]
    for c in V["decisions"]:
        d = snp06.decide(rumor(c["rumor"]), c["now"], P, SERVICES)
        assert {"action": d.action.value, "reason": d.reason.value if d.reason else None} == c["expect"], c["case"]


def _p3(kind):
    cs = [c for c in P3 if c["kind"] == kind]
    assert cs
    return cs


@pytest.mark.parametrize("restart", [False, True], ids=["one", "restarted"])
def test_vector_provider_script(restart):
    """The scripted providers (snp06.json); restarted: a new provider over the same store before every step answers
    the same."""
    for c in _p3("provider_script"):
        anns = [Announcement.from_event(Event.from_dict(a)) for a in c["announcements"]]
        services = {a.d: Terms.of(a) for a in anns}
        pkey = anns[0].meta.pubkey
        store = snp06.MemoryProviderStore()
        mk = lambda: Provider(pkey, services, c["max_open"] or None, c["quote_ttl"], store=store)
        p = mk()
        for step, want in zip(c["steps"], c["expect"]["messages"]):
            if restart:
                p = mk()
            i, now = step["input"], step["input"]["now"]
            kind = i["kind"]
            if kind == "expired":  # the ids of the orders to look up, not messages
                assert p.expired(now) == want, step["case"]
                continue
            if kind == "order":
                got = p.receive(rumor(i["rumor"]), now, lambda d: int(i["amount"]))
            elif kind == "paid":
                got = script_payment(p, i["order"], i["settled_at"], now)
            elif kind == "start":
                got = p.start(i["order"], now)
            elif kind == "mined":
                got = p.mined(i["order"], bytes.fromhex(i["record"]), now)
            elif kind == "stop":
                got = p.stop(i["order"], Reason(i["reason"]), now)
            elif kind == "unpaid":
                got = p.unpaid(i["order"], now)
            else:
                assert kind == "forget"
                got = p.forget(now) or []
            assert [message(m) for m in got] == want, (c["case"], step["case"])
            for m in got:  # every message is a valid rumor of its kind, from the provider
                r = m.rumor()
                assert r.pubkey == pkey and type(m).from_rumor(r) == m


def test_vector_quotes():
    for c in _p3("quote"):
        order = Order.from_rumor(rumor(c["order"]))
        try:
            q = snp06.check_quote(rumor(c["quote"]), order, terms(c["announcement"]), c["now"], c["margin"], c["paid_before"],
                                  int(c["max_msat"]) if c.get("max_msat") else None)
            got = {"pay": True, "reason": None}
            assert q.order == order.id and q.amount_msat > 0
        except QuoteRejected as e:
            got = {"pay": False, "reason": e.reason.value}
        assert got == c["expect"], c["case"]


def test_vector_statuses():
    assert V["statuses"]
    for c in V["statuses"]:
        try:
            s = Status.from_rumor(rumor(c["rumor"]))
            # round trip: the rumor writes from only when not 0, so one spelling ["from", "0"] rebuilds without it
            assert Status.from_rumor(s.rumor()) == s
            if ["from", "0"] not in c["rumor"]["tags"]:
                assert s.rumor().id == rumor(c["rumor"]).id
            valid = True
        except snp06.InvalidStatus:
            valid = False
        assert valid is c["valid"], c["case"]


@pytest.mark.parametrize("restart", [False, True], ids=["one", "restarted"])
def test_vector_customer_script(restart):
    """The scripted customers (snp06.json); restarted: new customers over the same stores before every step answer
    the same."""
    for s in _p3("customer_script"):
        main = terms(s["announcement"])
        received: set = set()
        store = snp06.MemoryCustomerStore()
        mk = lambda: {k: Customer(Order.from_rumor(rumor(r)), main, received, s["margin"], store=store) for k, r in s["orders"].items()}
        customers = mk()
        for step, want in zip(s["steps"], s["expect"]["results"]):
            if restart:
                customers = mk()
            c, i = customers[step["order"]], step["input"]
            if i["kind"] == "quote":
                try:
                    c.quote(rumor(i["rumor"]), i["now"])
                    got = {"pay": True, "state": c.phase.value}
                except QuoteRejected as e:
                    got = {"pay": False, "reason": e.reason.value, "state": c.phase.value}
            elif i["kind"] == "paid":
                c.paid()
                got = {"state": c.phase.value}
            else:
                res = c.status(rumor(i["rumor"]))
                got = None if res is None else {"state": res.phase.value, "checks": [result(r) for _, r in res.notes]}
                if res is not None and res.reason is not None:
                    got["reason"] = res.reason.value
                if res is not None and res.resend:
                    got["resend"] = True
            assert got == want, (s["case"], step["case"])


def test_refused_order_forgotten_after_ten_minutes():
    p = Provider(P, SERVICES)
    o = order(count=101, expiration=NOW + 3000)
    assert [m.reason for m in p.receive(o.rumor(), NOW, lambda d: "")] == [Reason.COUNT_OUT_OF_RANGE]
    p.forget(NOW + snp06.KEEP_REFUSED - 1)
    assert p.get(o.id) is not None
    p.forget(NOW + snp06.KEEP_REFUSED)
    assert p.get(o.id) is None and p.store.load() == []


def test_vector_delivery():
    received = set()
    d = Delivery(ORDER, received)
    assert [d.check(bytes.fromhex(n["record"])) for n in V["delivered"]] == [None] * 3 and d.complete
    assert [n.h.hex() for n in d.counted] == [n["H"] for n in V["delivered"]]
    for c in V["rejected"]:
        fresh = Delivery(dataclasses.replace(ORDER, count=10), received)
        assert result(fresh.check(bytes.fromhex(c["record"]))) == c["check"] and not c["passes"], c["case"]


# ------------------------------------------------------------------------------------------------ the order


def order(**kw) -> Order:
    f = dict(customer=A, created_at=NOW, service=f"31724:{P}:main", version=V["announcement"]["id"], g="sha256d", z=ZBit(12),
             identity=A, count=3, expiration=NOW + 3600, binding="ab" * 32)
    f.update(kw)
    return Order(**f)


def refusal(o: Order):
    try:
        o.validate(P, SERVICES)
    except OrderRefused as e:
        return e.reason
    return None


def test_order_round_trip():
    o = order(relays=("wss://r.example",), binding=None)
    r = o.rumor()
    back = Order.from_rumor(r)
    assert back == o and back.id == o.id == r.id and back.binding is None
    assert [t[0] for t in r.tags] == ["a", "e", "g", "z", "identity", "count", "relay", "expiration"]
    with_unknown = giftwrap.rumor(A, 1724, [list(t) for t in r.tags] + [["t", "x"]], "", NOW)
    assert Order.from_rumor(with_unknown).id == with_unknown.id != o.id  # the id is the rumor's, unknown tags included


def test_order_binding_edges():
    assert refusal(order(binding=None)) is None and order(binding=None).binding_bytes() == b""
    assert refusal(order(binding="")) is Reason.INVALID_BINDING  # an empty b is not unbound: check 7
    r = order(binding="").rumor()
    assert Order.from_rumor(r).binding == "" and refusal(Order.from_rumor(r)) is Reason.INVALID_BINDING
    assert refusal(order(binding="cd" * 1024)) is None and refusal(order(binding="cd" * 1025)) is Reason.INVALID_BINDING


def test_order_checks_in_order():
    # identity, binding and relays all bad: the first failing check answers
    bad = order(identity="00" * 32, binding="abc", relays=("https://r.example",))
    assert refusal(bad) is Reason.INVALID_IDENTITY
    assert refusal(dataclasses.replace(bad, identity=A)) is Reason.INVALID_BINDING
    assert refusal(dataclasses.replace(bad, identity=A, binding=None)) is Reason.INVALID_RELAYS
    assert refusal(order(g="scrypt", z=ZBit(30), count=0)) is Reason.UNKNOWN_ALGORITHM
    assert refusal(order(z=ZBit(30), count=0)) is Reason.Z_TOO_LARGE
    assert refusal(order(count=0)) is Reason.COUNT_OUT_OF_RANGE
    assert refusal(order(service=f"31724:{P}:main:extra")) is Reason.UNKNOWN_SERVICE  # d is "main:extra"
    assert refusal(order(relays=("WSS://r.example",))) is Reason.INVALID_RELAYS
    assert refusal(order(relays=("wss://u@r.example",))) is Reason.INVALID_RELAYS


def test_order_parse_errors():
    with pytest.raises(OrderDropped):
        Order.from_rumor(giftwrap.rumor(A, 1728, order().tags(), "", NOW))
    no_exp = [t for t in order().tags() if t[0] != "expiration"]
    with pytest.raises(OrderDropped):
        Order.from_rumor(giftwrap.rumor(A, 1724, no_exp, "", NOW))
    for tags in (no_exp[1:] + [["expiration", "1"]], order().tags() + [["count", "3"]], order().tags() + [["e"]]):
        with pytest.raises(OrderRefused) as e:
            Order.from_rumor(giftwrap.rumor(A, 1724, tags, "", NOW))
        assert e.value.reason is Reason.INVALID_TAG


def test_parse_number():
    assert snp06.parse_number(str(2**53 - 1)) == 2**53 - 1
    for bad in (str(2**53), "01", "+1", "-1", "", " 1", "1.0", None, 1, "9" * 40):
        assert snp06.parse_number(bad) is None


def test_cost_examples():
    assert snp06.cost(1, 3, ZBit(12), ZBit(16)) == 1  # ceil(3 · 2^140 / 2^144)
    assert snp06.cost(1, 3, ZBit(16), ZBit(16)) == 3
    assert snp06.cost(1, 1, ZBit(20), ZBit(16)) == 16
    assert snp06.cost(0, 100, ZBit(24), ZBit(16)) == 0


@given(st.integers(1, 10**6), st.integers(1, 100), st.integers(1, 60), st.integers(0, 99), st.integers(1, 60))
def test_cost_is_ceiling(amount, count, z, cc, pz):
    c = snp06.cost(amount, count, ZBit(z, cc), ZBit(pz))
    exact = amount * count * ZBit(z, cc).weight
    assert (c - 1) * ZBit(pz).weight < exact <= c * ZBit(pz).weight


def test_terms_of_announcement():
    t = Terms.of(Announcement("x", (("sha256d", ZBit(24)),), 5, (Price(7, "usd", "sha256d", ZBit(16)),)))
    assert t.largest == {"sha256d": ZBit(24)} and t.max_notes == 5 and t.cap(order(count=1, z=ZBit(16))) == (7, "usd")
    assert t.horizon == 86400 and Terms.of(Announcement("x", (("sha256d", ZBit(24)),), 5, horizon=60)).horizon == 60
    assert Terms({"sha256d": ZBit(24)}, 5).cap(order()) is None


# ------------------------------------------------------------------------------------------------ decide, the order book


def test_decide_edges():
    r = order().rumor()
    assert snp06.decide(r, NOW, P, SERVICES).action is Action.QUOTE
    assert snp06.decide(r, NOW, P, SERVICES, held=True).action is Action.REPEAT
    assert snp06.decide(r, NOW + 3600, P, SERVICES, held=True).action is Action.REPEAT  # held: answered after expiration
    busy = snp06.decide(r, NOW, P, SERVICES, open_orders=2, max_open=2)
    assert (busy.action, busy.reason, busy.order) == (Action.REFUSE, Reason.BUSY, ORDER)
    # a malformed order received at its expiration is dropped, not refused (§Expiration comes first)
    expired_bad = giftwrap.rumor(A, 1724, [t for t in order(expiration=NOW).tags() if t[0] != "a"], "", NOW)
    assert snp06.decide(expired_bad, NOW, P, SERVICES).action is Action.DROP
    assert snp06.decide(expired_bad, NOW - 1, P, SERVICES).reason is Reason.INVALID_TAG
    q = snp06.decide(r, NOW, P, SERVICES)
    assert (q.cap, q.unit) == (1, "sat")
    free = snp06.decide(order(service=f"31724:{P}:free", count=1, expiration=NOW + 600).rumor(), NOW, P, SERVICES)
    assert (free.action, free.cap) == (Action.TAKE, 0)
    # check 9: past the service's horizon (free: 600 s) is over-limit; check 8 (relays) comes first
    far = snp06.decide(order(service=f"31724:{P}:free", count=1, expiration=NOW + 601).rumor(), NOW, P, SERVICES)
    assert (far.action, far.reason) == (Action.REFUSE, Reason.OVER_LIMIT)
    nine = tuple(f"wss://r{i}.example" for i in range(9))
    assert snp06.decide(order(relays=nine, expiration=NOW + 10**6).rumor(), NOW, P, SERVICES).reason is Reason.INVALID_RELAYS
    assert snp06.decide(order(relays=nine[:8]).rumor(), NOW, P, SERVICES).action is Action.QUOTE
    assert snp06.decide(order(expiration=NOW + 10**6).rumor(), NOW, P, SERVICES, open_orders=2, max_open=2).reason is Reason.OVER_LIMIT
    unpriced = snp06.decide(r, NOW, P, {"main": Terms({"sha256d": ZBit(24)}, 100)})
    assert (unpriced.action, unpriced.cap, unpriced.unit) == (Action.QUOTE, None, None)


def test_provider_price_failure_does_not_hold():
    p = Provider(P, SERVICES, quote_ttl=10)
    first = order(created_at=NOW - 1).rumor()
    seen = []
    assert p.receive(first, NOW, lambda d: seen.append(d) or 1000)[0].expiration == NOW + 10
    assert seen[0].quote_expiration == NOW + 10 and (seen[0].cap, seen[0].unit) == (1, "sat")

    def fail(d):
        raise RuntimeError("pricer down")

    with pytest.raises(snp06.PriceError):
        p.receive(order().rumor(), NOW + 10, fail)
    assert p.get(order().id) is None and p.open_orders == 1  # the first quote expired, not ended before its lookup
    assert p.expired(NOW + 10) == [first.id] and p.get(first.id).state is None
    # a price that is not a positive integer, or above the cap (1 sat = 1000 msat), is never quoted (SNP-06 §Pricing)
    for bad in (1001, 0, -5, None, 1.0, 1000.0, True, "1000", 10**30):
        with pytest.raises(snp06.AskRefused):
            p.receive(order().rumor(), NOW + 11, lambda d: bad)
        assert p.get(order().id) is None
    out = p.receive(order().rumor(), NOW + 11, lambda d: 1000)
    assert [type(m) for m in out] == [Quote] and p.get(order().id).quote.amount_msat == 1000
    # an unpriced algorithm: any positive price one zap can pay (N2SF-2: at most MAX_ZAP_MSAT)
    up = Provider(P, {"main": Terms({"sha256d": ZBit(24)}, 100, version=MAIN.version, address=MAIN.address)})
    for bad in (snp05.MAX_ZAP_MSAT + 1, 10**30):
        with pytest.raises(snp06.AskRefused):
            up.receive(order().rumor(), NOW, lambda d: bad)
        assert up.get(order().id) is None
    assert up.receive(order().rumor(), NOW, lambda d: snp05.MAX_ZAP_MSAT)[0].amount_msat == snp05.MAX_ZAP_MSAT


def test_provider_stop_and_bounds():
    p = Provider(P, SERVICES)
    oid = order(service=f"31724:{P}:free", count=1, expiration=NOW + 600).id
    p.receive(order(service=f"31724:{P}:free", count=1, expiration=NOW + 600).rumor(), NOW, lambda d: "")
    assert p.stop(oid, Reason.BUSY, NOW) == []  # only stopped or unavailable
    assert [m.reason for m in p.stop(oid, Reason.UNAVAILABLE, NOW)] == [Reason.UNAVAILABLE]
    assert p.stop(oid, Reason.STOPPED, NOW) == [] and p.get(oid).state is State.FAILED
    assert not hasattr(p, "paid")  # P3R3-MON-03: payment() is the only way an order becomes paid
    assert script_payment(p, "ff" * 32, NOW, NOW) == p.unpaid("ff" * 32, NOW) == p.start("ff" * 32, NOW) == p.mined("ff" * 32, b"x", NOW) == []
    for bad in (dict(pubkey="ab"), dict(quote_ttl=-1), dict(quote_ttl=0), dict(max_open=-1)):
        with pytest.raises(ValueError):
            Provider(**{"pubkey": P, "services": SERVICES, **bad})


def test_provider_keeps_taken_orders_until_ended():
    p = Provider(P, SERVICES)
    o = order(service=f"31724:{P}:free", count=1, expiration=NOW + 10)
    p.receive(o.rumor(), NOW, lambda d: "")
    p.forget(NOW + 10**6)
    assert p.get(o.id) is not None  # queued, not ended: kept past its expiration
    p.start(o.id, NOW + 20)
    p.mined(o.id, b"\x01", NOW + 21)
    p.forget(NOW + 21 + snp06.KEEP - 1)
    assert p.get(o.id) is not None
    p.forget(NOW + 21 + snp06.KEEP)
    assert p.get(o.id) is None


# ------------------------------------------------------------------------------------------------ quotes, statuses


def test_quote_round_trip_and_cap_units():
    q = Quote(P, NOW, ORDER.id, 1000, NOW + 600)
    assert Quote.from_rumor(q.rumor()) == q and ["amount", "1000"] in [list(t) for t in q.rumor().tags]
    mx = snp05.MAX_ZAP_MSAT  # P3R14-COR-01: a quote no zap can pay is not valid
    assert Quote.from_rumor(Quote(P, NOW, ORDER.id, mx, NOW + 600).rumor()).amount_msat == mx
    for a in (mx + 1, 1 << 64, 10**20 - 1):
        with pytest.raises(snp06.InvalidQuote):
            Quote.from_rumor(Quote(P, NOW, ORDER.id, a, NOW + 600).rumor())
    for tags in ([["e", ORDER.id], ["amount", "0"], ["expiration", "1"]], [["e", ORDER.id], ["amount", "01"], ["expiration", "1"]],
                 [["e", ORDER.id], ["amount", "-1"], ["expiration", "1"]], [["e", ORDER.id], ["amount", "1.0"], ["expiration", "1"]],
                 [["e", ORDER.id], ["amount", "1e3"], ["expiration", "1"]], [["e", ORDER.id], ["amount", "\u0661"], ["expiration", "1"]],
                 [["e", ORDER.id], ["amount", " 1"], ["expiration", "1"]], [["e", ORDER.id], ["amount", "1"]],
                 [["e", ORDER.id], ["amount", "1"], ["amount", "1"], ["expiration", "1"]],
                 [["e", ORDER.id], ["invoice", "lnbc10n1x"], ["expiration", "1"]]):
        with pytest.raises(snp06.InvalidQuote):
            Quote.from_rumor(giftwrap.rumor(P, 1725, tags, "", NOW))
    assert snp06.cap_msat(MAIN, ORDER) == 1000
    assert snp06.cap_msat(Terms({"sha256d": ZBit(24)}, 100), ORDER) is None
    with pytest.raises(QuoteRejected) as e:
        snp06.cap_msat(Terms({"sha256d": ZBit(24)}, 100, {"sha256d": Price(1, "eur", "sha256d", ZBit(16))}), ORDER)
    assert e.value.reason is QuoteReason.UNIT


def test_check_quote_order():
    q = Quote(P, NOW, ORDER.id, 1000, NOW + 600).rumor()
    assert snp06.check_quote(q, ORDER, MAIN, NOW, 60, False).amount_msat == 1000
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(q, ORDER, MAIN, NOW, 60, True)
    assert e.value.reason is QuoteReason.PAID_BEFORE
    over = Quote(P, NOW, ORDER.id, 1001, NOW + 600).rumor()
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(over, ORDER, MAIN, NOW, 60, False)
    assert e.value.reason is QuoteReason.OVER_CAP
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(q, ORDER, MAIN, NOW + 540, 60, False)  # exactly at the margin: expiring
    assert e.value.reason is QuoteReason.EXPIRING
    snp06.check_quote(q, ORDER, MAIN, NOW + 539, 60, False)
    forged = Quote(pk(MALLORY).hex(), NOW, ORDER.id, 1, NOW + 600).rumor()
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(forged, ORDER, MAIN, NOW, 60, False)
    assert e.value.reason is QuoteReason.NOT_FOR_ORDER


UNPRICED = dataclasses.replace(MAIN, prices={})  # the version the order names, pricing nothing


@pytest.mark.parametrize(
    "terms_, amount, limit, reason",
    [
        (UNPRICED, 1000, None, QuoteReason.UNPRICED),  # unpriced, no limit: never auto-paid, whatever the amount
        (UNPRICED, 1, None, QuoteReason.UNPRICED),
        (UNPRICED, 1000, 0, QuoteReason.OVER_OWN_LIMIT),  # a limit of 0 refuses every quote (P3F2M-4)
        (MAIN, 1000, 0, QuoteReason.OVER_OWN_LIMIT),
        (UNPRICED, 1000, -5, QuoteReason.OVER_OWN_LIMIT),
        (UNPRICED, 1001, 1000, QuoteReason.OVER_OWN_LIMIT),  # 1 msat over the limit
        (UNPRICED, 1000, 1000, None),  # at the limit
        (UNPRICED, 999, 1000, None),
        (MAIN, 1000, None, None),  # priced: the cap is the limit
        (MAIN, 1000, 999, QuoteReason.OVER_OWN_LIMIT),  # priced, over the customer's own lower limit
        (MAIN, 1000, 10**9, None),
        (MAIN, 1001, 10**9, QuoteReason.OVER_CAP),  # a limit above the cap never lifts the cap
    ],
)
def test_check_quote_max_msat(terms_, amount, limit, reason):
    """Attack (P3R1-ATT-03): an unpriced provider's quote amount is the provider's word alone — it is never paid
    without the customer's own limit, and never above it; a priced one is never above the cap nor the limit."""
    q = Quote(P, NOW, ORDER.id, amount, NOW + 600).rumor()
    if reason is None:
        assert snp06.check_quote(q, ORDER, terms_, NOW, 60, False, limit).amount_msat == amount
        return
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(q, ORDER, terms_, NOW, 60, False, limit)
    assert e.value.reason is reason


def test_check_quote_max_msat_type():
    q = Quote(P, NOW, ORDER.id, 1000, NOW + 600).rumor()
    for bad in (1000.0, "1000", True):
        with pytest.raises(TypeError):
            snp06.check_quote(q, ORDER, UNPRICED, NOW, 60, False, bad)  # type: ignore[arg-type]


def test_customer_set_limit():
    q = Quote(P, NOW, ORDER.id, 5000, NOW + 600).rumor()
    c = Customer(ORDER, UNPRICED)
    with pytest.raises(QuoteRejected) as e:
        c.quote(q, NOW)
    assert e.value.reason is QuoteReason.UNPRICED and c.phase is snp06.Phase.PLACED
    c.set_limit(4999)
    with pytest.raises(QuoteRejected) as e:
        c.quote(q, NOW)
    assert e.value.reason is QuoteReason.OVER_OWN_LIMIT
    # P3F3-3 (P3R3-COR-01): 0 is a limit no quote meets, never "no limit"
    c.set_limit(0)
    assert c.limit == 0
    with pytest.raises(QuoteRejected) as e:
        c.quote(q, NOW)
    assert e.value.reason is QuoteReason.OVER_OWN_LIMIT and c.phase is snp06.Phase.PLACED
    with pytest.raises(snp06.NegativeLimit):
        c.set_limit(-1)
    assert c.limit == 0  # unchanged
    c.set_limit(None)
    assert c.limit is None
    with pytest.raises(QuoteRejected) as e:
        c.quote(q, NOW)
    assert e.value.reason is QuoteReason.UNPRICED
    c.set_limit(5000)
    assert c.quote(q, NOW).amount_msat == 5000


def test_status_split_into_parts():
    notes = tuple(bytes([i]).hex() * 100 for i in range(10))
    s = Status(P, NOW, ORDER.id, State.MINING, notes=notes)
    assert s.rumors() == [s.rumor()] and s.rumors(10**6) == [s.rumor()]
    parts = s.rumors(1000)
    assert len(parts) > 1 and all(len(r.to_json().encode()) <= 1000 for r in parts)
    back = [Status.from_rumor(r) for r in parts]
    assert [b.part for b in back] == [(i + 1, len(parts)) for i in range(len(parts))]
    assert sum((b.notes for b in back), ()) == notes and {(b.order, b.state) for b in back} == {(ORDER.id, State.MINING)}
    with pytest.raises(snp06.SharenoteError):
        s.rumors(300)  # one note does not fit


def test_status_rules():
    for state in State:
        reason = Reason.STOPPED if state is State.FAILED else None
        s = Status(P, NOW, ORDER.id, state, reason, ("ab",), (1, 1))
        assert Status.from_rumor(s.rumor()) == s
    assert State.DONE.final and not State.MINING.final
    with pytest.raises(snp06.InvalidStatus):
        Status.from_rumor(order().rumor())


# ------------------------------------------------------------------------------------------------ the customer, delivery


def mine(ident, z, binding, alg="sha256d", start=0):
    return snp01.mine(Record(alg, pk(ident), ZBit(z), binding), start=start).encode()


def test_customer_end_to_end_with_provider():
    """A provider and a customer over gift wraps: order, quote, payment, mining, done."""
    o = order(z=ZBit(3), binding="cd", count=2)
    c = Customer(o, MAIN, set(), 60)
    p = Provider(P, SERVICES)
    wrap = snp06.send(ALICE, o.rumor(), P, NOW)
    assert ["expiration", str(o.expiration)] in [list(t) for t in wrap.tags]  # the order's expiration on the wrap
    got = giftwrap.unwrap(PROVIDER, wrap).rumor
    # the cap for two 3z00 notes rounds up to 1 sat
    [quote] = p.receive(got, NOW, lambda d: 1000)
    back = giftwrap.unwrap(ALICE, snp06.send(PROVIDER, quote.rumor(), A, NOW)).rumor
    assert c.quote(back, NOW).amount_msat == 1000 and c.phase is Phase.QUOTED
    c.paid()
    assert c.phase is Phase.PAID
    msgs = script_payment(p, o.id, NOW + 1, NOW + 1) + p.start(o.id, NOW + 2)
    notes = [mine(ALICE, 3, b"\xcd", start=i << 16) for i in range(2)]
    for n in notes:
        msgs += p.mined(o.id, n, NOW + 3)
    results = [c.status(m.rumor()) for m in msgs]
    assert [r.phase for r in results] == [Phase.QUEUED, Phase.MINING, Phase.MINING, Phase.DONE]
    assert results[-1].notes == ((notes[0], None), (notes[1], None)) and len(c.passed) == 2
    assert c.status(Status(BOB_KEY, NOW, o.id, State.FAILED, Reason.STOPPED).rumor()) is None  # another author
    assert c.status(Status(P, NOW, o.id, State.FAILED, Reason.STOPPED).rumor()).phase is Phase.DONE  # final


BOB_KEY = pk(BOB).hex()


def test_customer_failed_reason_and_constructor():
    c = Customer(order(), MAIN)
    r = c.status(Status(P, NOW, order().id, State.FAILED, Reason.UNPAID).rumor())
    assert (r.phase, r.reason, c.reason) == (Phase.FAILED, Reason.UNPAID, Reason.UNPAID)
    with pytest.raises(snp06.SharenoteError):
        Customer(order(service="31725:" + P + ":main"), MAIN)
    with pytest.raises(snp06.SharenoteError):
        Customer(order(binding=""), MAIN)
    with pytest.raises(QuoteRejected) as e:
        c.quote(Quote(pk(MALLORY).hex(), NOW, order().id, 5, NOW + 600).rumor(), NOW)
    assert e.value.reason is QuoteReason.NOT_FOR_ORDER


def test_delivery_rules():
    o = order(z=ZBit(3), binding="cd", count=2)
    received = set()
    d = Delivery(o, received)
    a, b, c = (mine(ALICE, 3, b"\xcd", start=i << 16) for i in range(3))
    bigger = mine(ALICE, 4, b"\xcd", start=9 << 16)
    assert d.check(a) is None and d.check(a) is None  # listed again: checked once, not a re-delivery
    assert d.check(b) is None and d.complete and len(d.counted) == 2
    assert d.check(c) == snp06.FILLED and len(d.counted) == 2  # at most count are counted
    d2 = Delivery(dataclasses.replace(o, count=1), received)
    assert d2.check(a) is DeliveryCheck.NEW and d2.check(bigger) is None
    gift = Delivery(order(identity=BOB_KEY, z=ZBit(3), binding=None, count=1))
    assert gift.check(mine(BOB, 3, b"")) is None
    assert gift.check(mine(ALICE, 3, b"")) is DeliveryCheck.MATCHES_ORDER
    assert gift.check(b"junk") is DeliveryCheck.ATTRIBUTED


def test_received_once_it_passes_check_1():
    received: set = set()
    cd = Delivery(order(z=ZBit(3), binding="cd", count=2), received)
    wrong_binding = mine(ALICE, 3, b"\xee")
    too_small = mine(ALICE, 1, b"\xcd", start=5 << 16)
    assert snp01.verify(too_small).record.zbit == ZBit(1)
    assert (cd.check(wrong_binding), cd.check(too_small)) == (DeliveryCheck.MATCHES_ORDER, DeliveryCheck.ZBIT)
    assert len(received) == 2  # both ATTRIBUTED, so both received
    ee = Delivery(order(z=ZBit(3), binding="ee", count=2), received)
    assert ee.check(wrong_binding) is DeliveryCheck.NEW
    assert cd.check(b"SN4U") is DeliveryCheck.ATTRIBUTED and len(received) == 2


def test_r3_a_09_terms_of_the_orders_version():
    """R3-A-09: terms carry the version and address they were read from; a customer refuses terms of another version
    or service than its order names, in the Customer and in check_quote."""
    assert MAIN.version == V["announcement"]["id"] and MAIN.address == ORDER.service
    MAIN.for_order(ORDER)
    others = [c for c in _p3("quote") if c["announcement"]["id"] != V["announcement"]["id"]]
    assert others
    for c in others:
        other = terms(c["announcement"])
        with pytest.raises(snp06.TermsVersionError):
            snp06.check_quote(rumor(c["quote"]), ORDER, other, c["now"], c["margin"], c["paid_before"])
        with pytest.raises(snp06.TermsVersionError):
            snp06.Customer(ORDER, other)
        snp06.Customer(Order.from_rumor(rumor(c["order"])), other)  # the case's own order names that version
    for bad in (dataclasses.replace(MAIN, version=""), dataclasses.replace(MAIN, address=""),
                dataclasses.replace(MAIN, address=ORDER.service + "x")):
        with pytest.raises(snp06.TermsVersionError):
            snp06.Customer(ORDER, bad)


# ------------------------------------------------------------------------------------------------ R4-B-04 status deltas


def test_r4_b_04_provider_deltas():
    """R4-B-04: a status after a note lists only that note, ``from_`` its index; done and an answer list every note."""
    o = order(service=f"31724:{P}:free", version=V["announcement_free"]["id"], count=3, expiration=NOW + 600)
    p = Provider(P, SERVICES)
    [queued] = p.receive(o.rumor(), NOW, lambda d: None)
    assert queued.state is State.QUEUED
    p.start(o.id, NOW + 1)
    notes = [d["record"] for d in V["delivered"]]
    [a] = p.mined(o.id, bytes.fromhex(notes[0]), NOW + 2)
    [b] = p.mined(o.id, bytes.fromhex(notes[1]), NOW + 3)
    [c] = p.mined(o.id, bytes.fromhex(notes[2]), NOW + 4)
    assert message(a) == {"kind": 1731, "e": o.id, "state": "mining", "notes": notes[:1]}
    assert message(b) == {"kind": 1731, "e": o.id, "state": "mining", "notes": notes[1:2], "from": 1}
    assert message(c) == {"kind": 1731, "e": o.id, "state": "done", "notes": notes}
    assert [message(m) for m in p.receive(o.rumor(), NOW + 5, lambda d: None)] == [message(c)]


def test_r4_b_04_customer_gap():
    """R4-B-04: the customer holds notes by index; a status past them applies nothing and asks for a resend, across a
    restart over the same store."""
    store, received = snp06.MemoryCustomerStore(), set()
    mk = lambda: Customer(ORDER, MAIN, received, 60, store=store)
    notes = [d["record"] for d in V["delivered"]]
    st = lambda state, start, ns: Status(P, NOW, ORDER.id, state, notes=tuple(ns), from_=start).rumor()
    assert not mk().status(st(State.MINING, 0, notes[:1])).resend and mk().held == 1
    gap = mk().status(st(State.MINING, 2, notes[2:]))
    assert gap == snp06.StatusResult(Phase.MINING, None, (), resend=True)
    assert mk().held == 1 and len(mk().passed) == 1
    c = mk()
    assert not c.status(st(State.MINING, 1, notes[1:])).resend and c.held == 3 and mk().held == 3


def test_r4_b_04_status_parts_and_finals():
    """R4-B-04: each part carries the from of its own first note; a final status or first part with another from is
    not valid."""
    notes = tuple(bytes([i]).hex() * 100 for i in range(10))
    s = Status(P, NOW, ORDER.id, State.MINING, notes=notes, from_=5)
    want = 5
    for r in s.rumors(1000):
        b = Status.from_rumor(r)
        assert b.from_ == want
        want = b.end
    assert want == 5 + len(notes)
    for bad in (Status(P, NOW, ORDER.id, State.DONE, notes=notes[:1], from_=1),
                Status(P, NOW, ORDER.id, State.FAILED, Reason.STOPPED, from_=2),
                Status(P, NOW, ORDER.id, State.DONE, notes=notes[:1], part=(1, 2), from_=1)):
        with pytest.raises(snp06.InvalidStatus):
            Status.from_rumor(bad.rumor())
    ok = Status(P, NOW, ORDER.id, State.DONE, notes=notes[:1], part=(2, 2), from_=1)
    assert Status.from_rumor(ok.rumor()) == ok


def test_r4_b_04_merge():
    """R4-B-04: a status not yet sent is replaced by a later one of the same state listing every note it listed."""
    a = Status(P, NOW, "o", State.MINING, notes=("aa", "bb"), from_=3)
    b = Status(P, NOW + 9, "o", State.MINING, notes=("cc",), from_=5)
    m = a.merge(b)
    assert (m.from_, m.notes, m.created_at) == (3, ("aa", "bb", "cc"), NOW + 9)
    assert b.merge(a).notes == ("aa", "bb", "cc") and b.merge(a).from_ == 3
    full = Status(P, NOW, "o", State.MINING, notes=("00", "11", "22", "aa", "bb", "cc"))
    assert a.merge(full) == full
    for bad in (Status(P, NOW, "o", State.MINING, notes=("ee",), from_=6), dataclasses.replace(b, order="p"),
                Status(P, NOW, "o", State.QUEUED, from_=5)):
        with pytest.raises(snp06.StatusMergeError):
            a.merge(bad)


@pytest.mark.parametrize("c", V["status_merge"], ids=lambda c: c["case"])
def test_r5_d_11_status_merge(c):
    """R5-D-11: the replacement rule (Status.merge) as the vectors state it."""
    a, b = Status.from_rumor(rumor(c["earlier"])), Status.from_rumor(rumor(c["later"]))
    if c["expect"] is None:
        with pytest.raises(snp06.StatusMergeError):
            a.merge(b)
        return
    m = a.merge(b)
    assert m.part is None
    assert {"state": m.state.value, "reason": m.reason.value if m.reason else None, "from": m.from_, "notes": list(m.notes)} == c["expect"]


@pytest.mark.parametrize("c", V["status_split"], ids=lambda c: c["case"])
def test_r5_d_11_status_split(c):
    """R5-D-11: the split (Status.rumors), each part's from that of its own first note, as the vectors state it."""
    s = Status.from_rumor(rumor(c["rumor"]))
    if c["expect"] is None:
        with pytest.raises(snp06.StatusTooLarge):
            s.rumors(c["max_bytes"])
        return
    parts = [Status.from_rumor(r) for r in s.rumors(c["max_bytes"])]
    assert [{"from": p.from_, "part": list(p.part) if p.part else None, "notes": len(p.notes)} for p in parts] == c["expect"]


# ------------------------------------------------------------------------------------------------ paying by zap (P3)

from hypothesis import settings  # noqa: E402

from sharenotelib import snp03, snp05  # noqa: E402
from sharenotelib.nostr import sign_event  # noqa: E402


def _ann(payment=(), sk=PROVIDER, d="main"):
    tags = [["d", d], ["g", "sha256d", "24z00"], ["max", "100"], ["price", "1", "sat", "sha256d", "16z00"]]
    tags += [["payment", *p] for p in payment]
    return Announcement.from_event(sign_event(sk, 31724, tags, "", NOW - 100))


def _pay(sk=PROVIDER, d="lightning", dests=(("lightning", "prov@ln.example.com"),), relays=("wss://p.example",)):
    tags = [["d", d]] + [["pay", *x] for x in dests] + [["relay", r] for r in relays]
    return snp03.Pay.from_event(sign_event(sk, 31726, tags, "", NOW - 100))


def test_where_to_pay():
    a = _ann([("bolt12", "lno1"), ("zap", "orders@prov.example.com", "wss://r.example")])
    to = snp06.where_to_pay(a, _pay())
    assert (to.payee, to.address, to.relays, to.announcement) == (P, "orders@prov.example.com", ("wss://r.example",), a.meta.event_id)
    plain = _ann()
    to = snp06.where_to_pay(plain, _pay())
    assert (to.address, to.relays) == ("prov@ln.example.com", ("wss://p.example",)) and to.announcement == _pay().meta.event_id
    for pay in (_pay(sk=MALLORY), _pay(d=snp03.LIGHTNING, dests=(("onchain", "x"),)), None):
        with pytest.raises(snp06.NoPayTo):
            snp06.where_to_pay(plain, pay)  # another key's, no lightning destination, none
    with pytest.raises(snp03.AnnouncementError, match="d is lightning"):  # P3F13-3: a chain's is no Pay at all
        _pay(d="12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2")


def test_order_zap():
    q = Quote(P, NOW, ORDER.id, 1000, NOW + 600)
    to = snp06.where_to_pay(_ann([("zap", "o@p.example", "wss://r.example")]))
    z = snp06.order_zap(q, to, ["wss://mine.example", "wss://r.example"], NOW)
    assert (z.payee, z.amount_msat, z.relays, z.tags) == (P, 1000, ("wss://r.example", "wss://mine.example"), (("e", ORDER.id),))
    ev = z.sign(BOB)  # any key may sign it
    assert snp05.received(ev, snp05.Settled(1000, NOW, snp05.description_hash(ev), b"\x01" * 32, 1000))[0].amount_msat == 1000
    with pytest.raises(snp05.ZapRelaysError):
        snp06.order_zap(q, dataclasses.replace(to, relays=()), [], NOW)
    with pytest.raises(snp05.ZapRelaysError):
        snp06.order_zap(q, to, [f"wss://x{i}.example" for i in range(9)], NOW)


def _quoted(ttl=600, price=1000):
    store = snp06.MemoryProviderStore()
    p = Provider(P, SERVICES, quote_ttl=ttl, store=store)
    o = order()
    [q] = p.receive(o.rumor(), NOW, lambda d: price)
    return p, o, q, store


def _zap(o, amount=1000, sk=BOB, extra=(), e=True):
    tags = (("e", o.id),) if e else ()
    return snp05.ZapRequest(P, amount, ("wss://r.example",), tags + tuple(extra), NOW).sign(sk)


_HASHES = iter(range(1, 1 << 60))


def _settled(zr, amount=None, at=NOW + 1, ph=None, received=None):
    """A settled payment (received: the amount unless given); each call is another payment (a new payment hash)
    unless ``ph`` names one."""
    if ph is None:
        ph = next(_HASHES).to_bytes(32, "big")
    return snp05.Settled(amount, at, snp05.description_hash(zr), ph, amount if received is None else received)


def test_payment_taken_then_second_held():
    p, o, q, store = _quoted()
    zr = _zap(o)
    msgs, out = p.payment(zr, _settled(zr, 1000, q.expiration), NOW + 10**5)  # settled at expiration, matched much later
    assert out is snp06.PaymentOutcome.TAKEN and [m.state for m in msgs] == [State.QUEUED] and p.get(o.id).paid
    msgs, out = p.payment(zr, _settled(zr, 1000), NOW + 2)  # replayed: held, never credited twice
    assert out is snp06.PaymentOutcome.SECOND and msgs == [] and len(p.held_for(o.id)) == 1
    h = p.held_for(o.id)[0]
    assert (h.outcome, h.amount_msat, h.held_msat, h.settled_at, h.zap_request) == (
        snp06.PaymentOutcome.SECOND, 1000, 1000, NOW + 1, zr.id)
    assert len(h.payment_hash) == 32 and h.order == o.id
    # restart over the store: the held payment is still there
    assert len(Provider(P, SERVICES, store=store).held_for(o.id)) == 1


@pytest.mark.parametrize(
    "amount, settled_at, outcome",
    [(999, NOW + 1, "amount"), (1001, NOW + 1, "amount"), (1000, NOW + 601, "late"), (1000, NOW + 600, "taken"), (1000, NOW - 5, "taken")],
)
def test_payment_boundaries(amount, settled_at, outcome):
    p, o, q, _ = _quoted()
    zr = _zap(o, amount)
    _, out = p.payment(zr, _settled(zr, amount, settled_at), NOW + 700)
    assert out.value == outcome
    assert p.get(o.id).paid is (outcome == "taken") and len(p.held_for(o.id)) == (0 if outcome == "taken" else 1)


def test_payment_not_counted():
    p, o, q, _ = _quoted()
    zr = _zap(o)
    bad_sig = Event(zr.pubkey, zr.created_at, zr.kind, zr.tags, zr.content, zr.id, ("1" if zr.sig[0] == "0" else "0") + zr.sig[1:])
    cases = [
        (bad_sig, _settled(zr, 1000)),  # forged
        (zr, snp05.Settled(1000, NOW + 1, b"\0" * 32, b"\7" * 32, 1000)),  # another description hash
        (zr, snp05.Settled(1000, NOW + 1, snp05.description_hash(zr), received_msat=1000)),  # no payment hash (P3F-4)
        (zr, snp05.Settled(1000, NOW + 1, snp05.description_hash(zr), bytes(32), 1000)),  # an all-zero payment hash
        (zr, snp05.Settled(1000, NOW + 1, snp05.description_hash(zr), b"\7" * 32)),  # no received amount (P3F2M-3)
        (zr, _settled(zr, 1000, received=999)),  # less received than the invoice
        (zr, _settled(zr, 999)),  # the wallet settled another amount than the request's
        (zr, _settled(zr, None)),  # an invoice without an amount
        (_zap(o, e=False, sk=1), _settled(_zap(o, e=False), 1000)),  # a forged no-e zap stays none (P3F3M-2)
    ]
    for zr_, s in cases:
        assert p.payment(zr_, s, NOW + 2) == ([], snp06.PaymentOutcome.NONE)
    assert not p.get(o.id).paid and p.held() == []  # nothing counted, nothing recorded
    other = Order(**{**dataclasses.asdict(order()), "count": 2})
    zu = _zap(other)
    assert p.payment(zu, _settled(zu, 1000), NOW + 2) == ([], snp06.PaymentOutcome.UNKNOWN)
    # P3F2M-2: a payment naming an unknown order is held by the provider, whole
    [r] = p.held()
    assert (r.order, r.outcome, r.held_msat) == (other.id, snp06.PaymentOutcome.UNKNOWN, 1000)


def test_payment_replay_is_idempotent():
    """Attack (P3F-4, P3R1-MON-01): a payment is its payment hash. The same payment re-delivered — by the wallet, a
    lookup after a restart, a malicious relay of notifications — returns the outcome it got the first time and changes
    nothing: no second status, no second held entry, never a second credit; another hash is another payment."""
    p, o, q, store = _quoted()
    zr = _zap(o)
    ph = b"\x42" * 32
    msgs, out = p.payment(zr, _settled(zr, 1000, ph=ph), NOW + 2)
    assert out is snp06.PaymentOutcome.TAKEN and len(msgs) == 1
    for _ in range(3):
        assert p.payment(zr, _settled(zr, 1000, ph=ph), NOW + 3) == ([], snp06.PaymentOutcome.TAKEN)
    assert p.held_for(o.id) == []
    # across a restart over the store: still the same payment
    p2 = Provider(P, SERVICES, store=store)
    assert p2.payment(zr, _settled(zr, 1000, ph=ph), NOW + 4) == ([], snp06.PaymentOutcome.TAKEN)
    assert p2.held_for(o.id) == []
    # another hash for the same zap request: a second payment, held once, and its replay changes nothing
    ph2 = b"\x43" * 32
    assert p2.payment(zr, _settled(zr, 1000, ph=ph2), NOW + 5) == ([], snp06.PaymentOutcome.SECOND)
    assert p2.payment(zr, _settled(zr, 1000, ph=ph2), NOW + 6) == ([], snp06.PaymentOutcome.SECOND)
    assert [h.payment_hash for h in p2.held_for(o.id)] == [ph2]


def test_held_payment_replay_keeps_its_outcome():
    """A late payment replayed is still late (its first outcome), held once — even if a replay arrives settled
    "earlier" by a lying notification: the hash, not the claimed time, decides."""
    p, o, q, _ = _quoted(ttl=10)
    zr = _zap(o)
    ph = b"\x51" * 32
    assert p.payment(zr, _settled(zr, 1000, NOW + 11, ph=ph), NOW + 12)[1] is snp06.PaymentOutcome.LATE
    assert p.payment(zr, _settled(zr, 1000, NOW + 1, ph=ph), NOW + 13) == ([], snp06.PaymentOutcome.LATE)
    assert len(p.held_for(o.id)) == 1 and not p.get(o.id).paid


def test_held_payment_blocks_forget_until_refunded():
    p, o, q, _ = _quoted(ttl=10)
    zr = _zap(o)
    _, out = p.payment(zr, _settled(zr, 1000, NOW + 11), NOW + 12)
    assert out is snp06.PaymentOutcome.LATE
    p.unpaid(o.id, NOW + 12)
    far = NOW + 10**9
    p.forget(far)
    assert p.get(o.id) is not None  # held for refund: never forgotten
    [h] = p.held_for(o.id)
    p.refunded(h.payment_hash, far)
    p.refunded(h.payment_hash, far)  # refunded already: nothing changes
    with pytest.raises(snp06.NotHeld):
        p.refunded(b"\xff" * 32, far)  # unknown: not held
    p.forget(far)
    assert p.get(o.id) is None


@settings(max_examples=60, deadline=None)
@given(st.integers(1, 5000), st.integers(-100, 1300), st.integers(0, 4))
def test_property_payment_conservation(amount, dt, replays):
    """Property: of any sequence of payments for one order, at most one is taken, and every other one is held — none
    is lost — and the order is paid iff the first exact, timely one came."""
    p, o, q, _ = _quoted()
    zr = _zap(o, amount)
    outs = [p.payment(zr, _settled(zr, amount, NOW + dt), NOW + 2000)[1] for _ in range(replays + 1)]
    taken = sum(x is snp06.PaymentOutcome.TAKEN for x in outs)
    assert taken <= 1 and taken + len(p.held_for(o.id)) == len(outs)
    assert p.get(o.id).paid is (amount == 1000 and dt <= 600)


@pytest.mark.parametrize("extra, e", [((), False), ((("e", ""),), False), ((("e", "ff" * 32),), True),
                                      ((("e",),), True)])
def test_payment_naming_no_single_order_is_held_no_order(extra, e):
    """Attack (P3F3M-2, P3R3-MON-04): a received zap naming no single order — no e, an empty e, two e (one without a
    value included) — is money that arrived: held whole for refund as no-order (order ""), never dropped as none."""
    p, o, q, _ = _quoted()
    zr = _zap(o, extra=extra, e=e)
    s = _settled(zr, 1000, received=1300)
    assert p.payment(zr, s, NOW + 2) == ([], snp06.PaymentOutcome.NO_ORDER)
    [r] = p.held_for("")
    assert (r.order, r.outcome, r.held_msat) == ("", snp06.PaymentOutcome.NO_ORDER, 1300)
    assert not p.get(o.id).paid and p.held() == [r] and p.held_for(o.id) == []
    # the same hash again changes nothing (looked up before the e check)
    assert p.payment(zr, s, NOW + 3) == ([], snp06.PaymentOutcome.NO_ORDER) and len(p.held()) == 1
    p.refunded(r.payment_hash, NOW + 4)
    assert p.held_for("") == [] and p.payment(zr, s, NOW + 5) == ([], snp06.PaymentOutcome.NO_ORDER)


def test_forget_uses_the_order_index_and_keeps_held_orders():
    """LAT-02: forget walks only a forgotten order's records; an order with a payment held is never forgotten, and a
    restart rebuilds the index from the store."""
    p, o, q, store = _quoted()
    zr = _zap(o)
    taken = _settled(zr, 1000)
    assert p.payment(zr, taken, NOW + 2)[1] is snp06.PaymentOutcome.TAKEN
    second = _settled(zr, 1000)
    assert p.payment(zr, second, NOW + 3)[1] is snp06.PaymentOutcome.SECOND
    p.stop(o.id, Reason.STOPPED, NOW + 4)
    far = NOW + 400 * 86400
    p.forget(far)
    assert p.get(o.id) is not None  # a payment held for it: never forgotten
    again = Provider(P, SERVICES, store=store)
    assert [r.payment_hash for r in again.held_for(o.id)] == [second.payment_hash]
    again.refunded(second.payment_hash, far)
    again.forget(far + 1)
    assert again.get(o.id) is None and again.held_for(o.id) == []
    # the records outlive the order HASH_KEEP: the same payments again change nothing
    assert again.payment(zr, taken, far + 2) == ([], snp06.PaymentOutcome.TAKEN)
    assert again.payment(zr, second, far + 2) == ([], snp06.PaymentOutcome.SECOND) and again.held() == []
    again.forget(far + 2 + snp06.HASH_KEEP + 1)
    assert again.payment_of(taken.payment_hash) is None and again._by_order == {}
