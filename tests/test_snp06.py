"""SNP-06 Mining Providers over relays: order, quote and status rumors, the provider's decisions and order book, the
customer's quote checks and view of an order, and the delivery checks."""
import dataclasses

import pytest
from hypothesis import given, strategies as st

from sharenotelib import giftwrap, snp01, snp06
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

from conftest import ALICE, BOB, MALLORY, NOW, PROVIDER, bolt11, pk, vector

V = vector("snp06.json")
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
        return {"kind": 1725, "e": m.order, "invoice": m.invoice, "expiration": m.expiration}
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


@pytest.mark.parametrize("restart", [False, True], ids=["one", "restarted"])
def test_vector_provider_script(restart):
    """The scripted provider; restarted: a new provider over the same store before every step answers the same."""
    s = V["provider_script"]
    store = snp06.MemoryProviderStore()
    mk = lambda: Provider(P, {k: SERVICES[k] for k in s["services"]}, s["max_open"], s["quote_ttl"], store=store)
    p = mk()
    for step in s["steps"]:
        if restart:
            p = mk()
        i, now = step["input"], step["input"]["now"]
        kind = i["kind"]
        if kind == "expired":  # the ids of the orders to look up, not messages
            assert p.expired(now) == step["expect"], step["case"]
            continue
        if kind == "order":
            got = p.receive(rumor(i["rumor"]), now, lambda d: i["invoice"])
        elif kind == "paid":
            got = p.paid(i["order"], i["settled_at"], now)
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
        assert [message(m) for m in got] == step["expect"], step["case"]
        for m in got:  # every message is a valid rumor of its kind, from the provider
            r = m.rumor()
            assert r.pubkey == P and type(m).from_rumor(r) == m


def test_vector_quotes():
    assert V["quotes"]
    for c in V["quotes"]:
        order = Order.from_rumor(rumor(c["order"]))
        try:
            q = snp06.check_quote(rumor(c["quote"]), order, terms(c["announcement"]), c["now"], c["margin"], c["network"], c["paid_before"])
            got = {"pay": True, "reason": None}
            assert q.order == order.id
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
    """The scripted customers; restarted: new customers over the same stores before every step answer the same."""
    s = V["customer_script"]
    received: set = set()
    store = snp06.MemoryCustomerStore()
    mk = lambda: {k: Customer(Order.from_rumor(rumor(r)), MAIN, received, s["network"], s["margin"], store=store) for k, r in s["orders"].items()}
    customers = mk()
    for step in s["steps"]:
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
        assert got == step["expect"], step["case"]
    o = customers["O"]
    assert o.phase is Phase.DONE and [n.h.hex() for n in o.passed] == [d["H"] for d in V["delivered"]]


def test_vector_provider_invoices():
    """SNP-06 §Paying, step 1: a provider quotes only with an invoice expiring at most at the quote's expiration."""
    assert V["provider_invoices"]
    for c in V["provider_invoices"]:
        assert snp06.snp05.invoice_expiry(c["invoice"]) == c["expiry"], c["case"]
        assert snp06.invoice_within(c["invoice"], c["now"] + c["quote_ttl"]) is c["ok"], c["case"]
        p = Provider(P, SERVICES, quote_ttl=c["quote_ttl"])
        o = order(created_at=c["now"])
        try:
            got = p.receive(o.rumor(), c["now"], lambda d: c["invoice"])
            assert got[-1].invoice == c["invoice"] and c["ok"], c["case"]
        except snp06.InvoiceError:
            assert not c["ok"] and p.get(o.id) is None, c["case"]


def test_invoice_expiry_forms():
    assert snp06.snp05.invoice_expiry(bolt11(x=None)) == NOW + 3600
    assert snp06.snp05.invoice_expiry(bolt11(x=2**40)) == NOW + 2**40
    assert snp06.snp05.invoice_expiry(bolt11().upper()) == NOW + 600
    assert snp06.snp05.invoice_expiry("lightning:" + bolt11()) is None  # a URI, not a BOLT11 invoice (as go and js)
    for bad in ("", "lnbc", "lnbc1qqqqqq", bolt11()[:-1] + "q", bolt11()[:4].upper() + bolt11()[4:]):
        assert snp06.snp05.invoice_expiry(bad) is None, bad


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


def test_provider_invoice_failure_does_not_hold():
    p = Provider(P, SERVICES, quote_ttl=10)
    first = order(created_at=NOW - 1).rumor()
    issued = []
    assert p.receive(first, NOW, lambda d: issued.append(d) or bolt11(x=10))[0].expiration == NOW + 10
    assert issued[0].quote_expiration == NOW + 10  # the wallet learns how long the invoice may last

    def fail(d):
        raise RuntimeError("wallet down")

    with pytest.raises(snp06.InvoiceError):
        p.receive(order().rumor(), NOW + 10, fail)
    assert p.get(order().id) is None and p.open_orders == 1  # the first quote expired, not ended before its lookup
    assert p.expired(NOW + 10) == [first.id] and p.get(first.id).state is None
    seen = []
    # an invoice outliving its quote, or not BOLT11, is never quoted (SNP-06 §Paying, step 1)
    for bad in (bolt11(ts=NOW + 11, x=11), "lnbc10n1x"):
        with pytest.raises(snp06.InvoiceError):
            p.receive(order().rumor(), NOW + 11, lambda d: bad)
        assert p.get(order().id) is None
    inv = bolt11(ts=NOW + 11, x=10)
    out = p.receive(order().rumor(), NOW + 11, lambda d: seen.append(d) or inv)
    assert [type(m) for m in out] == [Quote] and seen[0].cap == 1 and p.get(order().id).quote.invoice == inv


def test_provider_stop_and_bounds():
    p = Provider(P, SERVICES)
    oid = order(service=f"31724:{P}:free", count=1, expiration=NOW + 600).id
    p.receive(order(service=f"31724:{P}:free", count=1, expiration=NOW + 600).rumor(), NOW, lambda d: "")
    assert p.stop(oid, Reason.BUSY, NOW) == []  # only stopped or unavailable
    assert [m.reason for m in p.stop(oid, Reason.UNAVAILABLE, NOW)] == [Reason.UNAVAILABLE]
    assert p.stop(oid, Reason.STOPPED, NOW) == [] and p.get(oid).state is State.FAILED
    assert p.paid("ff" * 32, NOW, NOW) == p.unpaid("ff" * 32, NOW) == p.start("ff" * 32, NOW) == p.mined("ff" * 32, b"x", NOW) == []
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
    q = Quote(P, NOW, ORDER.id, "lnbc10n1x", NOW + 600)
    assert Quote.from_rumor(q.rumor()) == q
    for tags in ([["e", ORDER.id], ["invoice", ""], ["expiration", "1"]], [["e", ORDER.id], ["invoice", "x"]]):
        with pytest.raises(snp06.InvalidQuote):
            Quote.from_rumor(giftwrap.rumor(P, 1725, tags, "", NOW))
    assert snp06.cap_msat(MAIN, ORDER) == 1000
    assert snp06.cap_msat(Terms({"sha256d": ZBit(24)}, 100), ORDER) is None
    with pytest.raises(QuoteRejected) as e:
        snp06.cap_msat(Terms({"sha256d": ZBit(24)}, 100, {"sha256d": Price(1, "eur", "sha256d", ZBit(16))}), ORDER)
    assert e.value.reason is QuoteReason.UNIT


def test_check_quote_order_and_network():
    q = Quote(P, NOW, ORDER.id, "lnbc10n1x", NOW + 600).rumor()  # a bad checksum: invoice
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(q, ORDER, MAIN, NOW, 60, "lnbc", False)
    assert e.value.reason is QuoteReason.INVOICE
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(q, ORDER, MAIN, NOW, 60, "lnbc", True)  # paid-before is checked before the invoice
    assert e.value.reason is QuoteReason.PAID_BEFORE
    good = rumor(V["quotes"][0]["quote"])
    with pytest.raises(QuoteRejected) as e:
        snp06.check_quote(good, ORDER, MAIN, NOW, 60, "bc", False)  # a network is a BOLT11 prefix
    assert e.value.reason is QuoteReason.INVOICE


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
    c = Customer(o, MAIN, set(), "lnbc", 60)
    p = Provider(P, SERVICES)
    wrap = snp06.send(ALICE, o.rumor(), P, NOW)
    assert ["expiration", str(o.expiration)] in [list(t) for t in wrap.tags]  # the order's expiration on the wrap
    got = giftwrap.unwrap(PROVIDER, wrap).rumor
    inv = V["quotes"][0]["quote"]["tags"][1][1]  # a valid 1 sat invoice; the cap for two 3z00 notes rounds up to 1 sat
    [quote] = p.receive(got, NOW, lambda d: inv)
    back = giftwrap.unwrap(ALICE, snp06.send(PROVIDER, quote.rumor(), A, NOW)).rumor
    assert c.quote(back, NOW).invoice == inv and c.phase is Phase.QUOTED
    c.paid()
    assert c.phase is Phase.PAID
    msgs = p.paid(o.id, NOW + 1, NOW + 1) + p.start(o.id, NOW + 2)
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
        c.quote(Quote(pk(MALLORY).hex(), NOW, order().id, "x", NOW + 600).rumor(), NOW)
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
    others = [c for c in V["quotes"] if c["announcement"]["id"] != V["announcement"]["id"]]
    assert others
    for c in others:
        other = terms(c["announcement"])
        with pytest.raises(snp06.TermsVersionError):
            snp06.check_quote(rumor(c["quote"]), ORDER, other, c["now"], c["margin"], c["network"], c["paid_before"])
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
    mk = lambda: Customer(ORDER, MAIN, received, "lnbc", 60, store=store)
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
