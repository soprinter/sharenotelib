"""SNP-06: orders, cost, quotes, responses, order views and delivery checks."""
import json

import pytest
from hypothesis import given, strategies as st

from sharenotelib import nostr, snp01, snp06
from sharenotelib.nostr import Event
from sharenotelib.snp01 import Record, ZBit
from sharenotelib.snp03 import Price, Provider
from sharenotelib.snp06 import Accepted, Code, Delivery, DeliveryCheck, Order, OrderRefused, PaymentDue, QuoteBook, Refused

from conftest import ALICE, BOB, NOW, pk, vector

V = vector("snp06.json")
ANN = Provider.from_event(Event.from_dict(V["announcement"]))
ORDER = Order.from_json(V["order"])


# ------------------------------------------------------------------------------------------------ vectors


def test_vector_announcement_and_order():
    assert V["announcement_signature_valid"] and nostr.verify_event(Event.from_dict(V["announcement"]))
    assert ORDER == Order("sha256d", ZBit(12), pk(ALICE).hex(), "ab" * 32, 3)
    assert ORDER.to_json() == V["order"]
    snp06.check_order(ORDER, ANN)


def test_vector_cost():
    c = V["cost"]
    assert snp06.order_cost(ANN.price("sha256d"), ORDER.z, ORDER.count) == c["amount"] == 1 and c["unit"] == "sat"


def test_vector_delivery():
    d = Delivery(ORDER)
    res = d.receive(bytes.fromhex(n["record"]) for n in V["delivered"])
    assert [r for _, r in res] == [None] * 3 and d.complete
    assert [n.h.hex() for n in d.counted] == [n["H"] for n in V["delivered"]]
    for c in V["rejected"]:
        failed, _ = d.check(bytes.fromhex(c["record"]))
        assert failed == c["check"] and not c["passes"], c["case"]


# ------------------------------------------------------------------------------------------------ order


@pytest.mark.parametrize(
    "change, code",
    [
        (dict(identity="00" * 32), Code.INVALID_IDENTITY),
        (dict(identity="AB" * 32), Code.INVALID_IDENTITY),
        (dict(identity=5), Code.INVALID_IDENTITY),
        (dict(binding="abc"), Code.INVALID_BINDING),
        (dict(binding="AB"), Code.INVALID_BINDING),
        (dict(binding="00" * 1025), Code.INVALID_BINDING),
        (dict(binding=1), Code.INVALID_BINDING),
        (dict(relays=["https://r.example"]), Code.INVALID_RELAYS),
        (dict(relays="wss://r.example"), Code.INVALID_RELAYS),
        (dict(count=0), Code.COUNT_OUT_OF_RANGE),
        (dict(count=1.0), Code.COUNT_OUT_OF_RANGE),
        (dict(count=True), Code.COUNT_OUT_OF_RANGE),
        (dict(g=5), Code.UNKNOWN_ALGORITHM),
        (dict(quote="bad quote"), Code.UNKNOWN_QUOTE),
        (dict(quote=7), Code.UNKNOWN_QUOTE),
        (dict(z="12Z00"), None),
    ],
)
def test_order_body_refusals(change, code):
    with pytest.raises(OrderRefused) as e:
        Order.from_json({**V["order"], **change})
    assert e.value.code == code
    assert e.value.body()["error"] and ("code" in e.value.body()) is (code is not None)


def test_order_body_shape():
    with pytest.raises(OrderRefused):
        Order.from_json([])
    with pytest.raises(OrderRefused, match="missing count"):
        Order.from_json({k: v for k, v in V["order"].items() if k != "count"})
    full = Order.from_json({**V["order"], "binding": "", "relays": ["wss://r.example"], "quote": "q7"})
    assert full.to_json()["relays"] == ["wss://r.example"] and full.quote == "q7" and full.binding == ""
    assert json.loads(full.body()) == full.to_json()


@pytest.mark.parametrize(
    "change, code",
    [(dict(g="scrypt"), Code.UNKNOWN_ALGORITHM), (dict(z="25z00"), Code.Z_TOO_LARGE), (dict(count=101), Code.COUNT_OUT_OF_RANGE)],
)
def test_check_order_against_announcement(change, code):
    with pytest.raises(OrderRefused) as e:
        snp06.check_order(Order.from_json({**V["order"], **change}), ANN)
    assert e.value.code is code
    snp06.check_order(Order.from_json({**V["order"], "z": "24z00", "count": 100}), ANN)


def test_cost_examples():
    p = Price(1, "sat", "sha256d", ZBit(16))
    assert snp06.order_cost(p, ZBit(12), 3) == 1  # ceil(3 · 2^140 / 2^144)
    assert snp06.order_cost(p, ZBit(16), 3) == 3
    assert snp06.order_cost(p, ZBit(20), 1) == 16


@given(st.integers(1, 10**6), st.integers(1, 100), st.integers(1, 60), st.integers(0, 99), st.integers(1, 60))
def test_cost_is_ceiling(amount, count, z, cc, pz):
    p = Price(amount, "sat", "sha256d", ZBit(pz))
    c = snp06.order_cost(p, ZBit(z, cc), count)
    exact = amount * count * ZBit(z, cc).weight
    assert (c - 1) * p.zbit.weight < exact <= c * p.zbit.weight


def test_order_request_auth():
    body, hdr = snp06.order_request(ALICE, "https://prov.example", ORDER, NOW)
    ev = nostr.decode_auth_event(hdr)
    nostr.check_http_auth(ev, "https://prov.example/orders", "POST", NOW, payload=body)


# ------------------------------------------------------------------------------------------------ responses, quotes


def test_parse_responses():
    assert snp06.parse_response(202, {"order": "abc_-1"}) == Accepted("abc_-1")
    assert snp06.parse_response(400, {"error": "no", "code": "z-too-large"}) == Refused("no", "z-too-large")
    assert snp06.parse_response(400, {"error": "no"}) == Refused("no")
    assert snp06.parse_response(402, {"amount": "1", "unit": "sat", "quote": "q7"}) == PaymentDue(1, "sat", "q7")
    assert snp06.parse_response(402, {"amount": "1", "unit": "sat", "quote": "q7", "expires": NOW}).expires == NOW
    for status, body in [(202, {"order": "x" * 65}), (202, {}), (400, {}), (402, {"amount": 1, "unit": "sat", "quote": "q"}),
                         (402, {"amount": "1", "unit": "sat", "quote": "q", "expires": "1"}), (500, {})]:
        with pytest.raises(snp06.SharenoteError):
            snp06.parse_response(status, body)


def test_should_pay():
    due = PaymentDue(1, "sat", "q7")
    assert snp06.should_pay(due, ANN, ORDER, NOW)
    assert not snp06.should_pay(PaymentDue(2, "sat", "q7"), ANN, ORDER, NOW)  # above the cap
    assert not snp06.should_pay(PaymentDue(1, "msat", "q7"), ANN, ORDER, NOW)  # another unit
    assert not snp06.should_pay(PaymentDue(1, "sat", "q7", NOW + 30), ANN, ORDER, NOW)  # close to expiry
    assert snp06.should_pay(PaymentDue(1, "sat", "q7", NOW + 300), ANN, ORDER, NOW)
    unpriced = Provider("main", "https://p.example", (("sha256d", ZBit(24)),), 100)
    assert snp06.should_pay(PaymentDue(10**9, "eur", "q"), unpriced, ORDER, NOW)


def test_worked_example_quote_flow():
    """SNP-06 §Worked example: 402 q7; pay; same 202 forever; count 4 → quote-mismatch."""
    book = QuoteBook()
    key = pk(ALICE).hex()
    q = book.issue("q7", key, ORDER, 1, "sat")
    assert q.due() == PaymentDue(1, "sat", "q7")
    resend = Order.from_json({**V["order"], "quote": "q7"})
    assert book.answer(key, resend, NOW) == (402, {"amount": "1", "unit": "sat", "quote": "q7"})  # not yet matched
    book.settle("q7", "order-1")
    assert book.answer(key, resend, NOW) == (202, {"order": "order-1"})
    assert book.answer(key, resend, NOW + 10**9) == (202, {"order": "order-1"})  # a paid quote never expires
    book.settle("q7", "order-2")
    assert book.answer(key, resend, NOW) == (202, {"order": "order-1"})  # one quote, one order
    assert book.answer(key, Order.from_json({**V["order"], "quote": "q7", "count": 4}), NOW) == (400, {"error": "the quote was issued for other terms or another key", "code": "quote-mismatch"})
    assert book.answer(pk(BOB).hex(), resend, NOW)[1]["code"] == "quote-mismatch"
    assert book.answer(key, Order.from_json({**V["order"], "quote": "q8"}), NOW)[1]["code"] == "unknown-quote"
    relays = Order.from_json({**V["order"], "quote": "q7", "relays": []})
    assert book.answer(key, relays, NOW)[0] == 202  # absent relays equals []


def test_quote_expiry():
    book = QuoteBook()
    key = pk(ALICE).hex()
    book.issue("q1", key, ORDER, 1, "sat", expires=NOW + 100)
    resend = Order.from_json({**V["order"], "quote": "q1"})
    assert book.answer(key, resend, NOW)[1]["expires"] == NOW + 100
    assert book.answer(key, resend, NOW + 100)[1]["code"] == "unknown-quote"  # expired unpaid
    with pytest.raises(snp06.SharenoteError):
        book.issue("q1", key, ORDER, 1, "sat")
    with pytest.raises(snp06.SharenoteError):
        book.settle(book.issue("q2", key, ORDER, 1, "sat").id, "bad id")


# ------------------------------------------------------------------------------------------------ view, delivery


def test_order_view():
    notes = [bytes.fromhex(n["record"]) for n in V["delivered"]]
    view = snp06.OrderView(ORDER, snp06.Status.DONE, tuple(notes))
    assert snp06.OrderView.from_json(view.to_json()) == view
    failed = snp06.OrderView.from_json({**V["order"], "status": "failed", "notes": [], "error": "hardware"})
    assert failed.error == "hardware" and failed.status is snp06.Status.FAILED
    for bad in ({**V["order"], "status": "pending", "notes": []}, {**V["order"], "status": "done", "notes": ["ZZ"]}):
        with pytest.raises(snp06.SharenoteError):
            snp06.OrderView.from_json(bad)


def mine(ident, z, binding, alg="sha256d", start=0):
    return snp01.mine(Record(alg, pk(ident), ZBit(z), binding), start=start).encode()


def test_delivery_rules():
    order = Order("sha256d", ZBit(3), pk(ALICE).hex(), "cd", 2)
    received = set()
    d = Delivery(order, received)
    a, b, c = (mine(ALICE, 3, b"\xcd", start=i << 16) for i in range(3))
    bigger = mine(ALICE, 4, b"\xcd", start=9 << 16)
    assert d.receive([a]) == [(a, None)]
    assert d.receive([a, b]) == [(a, None), (b, None)]  # a listed again: checked once, not a re-delivery
    assert d.complete and len(d.counted) == 2
    assert d.receive([c]) == [(c, None)] and len(d.counted) == 2  # at most count are counted
    # a later order for the same identity: earlier notes are re-deliveries
    d2 = Delivery(Order("sha256d", ZBit(3), pk(ALICE).hex(), "cd", 1), received)
    assert d2.receive([a, bigger]) == [(a, DeliveryCheck.NEW), (bigger, None)]
    # gift: credited to Bob
    gift = Delivery(Order("sha256d", ZBit(3), pk(BOB).hex(), "", 1))
    assert gift.receive([mine(BOB, 3, b"")])[0][1] is None
    assert gift.receive([mine(ALICE, 3, b"")])[0][1] is DeliveryCheck.MATCHES_ORDER
    assert gift.receive([b"junk"])[0][1] is DeliveryCheck.ATTRIBUTED


def test_received_once_it_passes_check_1():
    # SNP-06 delivery check 4: a note is received once it passes check 1, whether or not it then counts
    received: set = set()
    cd = Delivery(Order("sha256d", ZBit(3), pk(ALICE).hex(), "cd", 2), received)
    wrong_binding = mine(ALICE, 3, b"\xee")
    too_small = mine(ALICE, 1, b"\xcd", start=5 << 16)
    assert snp01.verify(too_small).record.zbit == ZBit(1)
    assert cd.receive([wrong_binding, too_small]) == [(wrong_binding, DeliveryCheck.MATCHES_ORDER), (too_small, DeliveryCheck.ZBIT)]
    assert len(received) == 2  # both ATTRIBUTED, so both received
    ee = Delivery(Order("sha256d", ZBit(3), pk(ALICE).hex(), "ee", 2), received)
    assert ee.receive([wrong_binding]) == [(wrong_binding, DeliveryCheck.NEW)]  # failed check 2 earlier: still received
    small = Delivery(Order("sha256d", ZBit(1), pk(ALICE).hex(), "cd", 2), received)
    assert small.receive([too_small]) == [(too_small, DeliveryCheck.NEW)]
    assert cd.receive([b"SN4U"]) == [(b"SN4U", DeliveryCheck.ATTRIBUTED)] and len(received) == 2  # check 1 failed



def test_order_bodies_vector():
    """SNP-06: count is a JSON integer as written — ``3``, never ``3.0`` or ``3e0`` (json gives int only then)."""
    provider = Provider.from_event(Event.from_dict(V["announcement"]))
    assert V["order_bodies"]
    for c in V["order_bodies"]:
        try:
            snp06.check_order(Order.from_json(json.loads(c["body"])), provider)
            got = True
        except OrderRefused:
            got = False
        assert got == c["valid"], c["case"]
