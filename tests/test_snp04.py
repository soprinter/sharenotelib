"""SNP-04: offers, answering, events of a via kind, contributions and the split."""
import dataclasses

import pytest
from hypothesis import given, settings, strategies as st

from sharenotelib import snp01, snp04
from sharenotelib.nostr import Event, sign_event
from sharenotelib.snp01 import Record, ZBit
from sharenotelib.snp04 import AnswerCheck, InvalidOffer, Offer, Reward, Rule

from conftest import ALICE, BOB, CAROL, ISSUER, NOW, pk, vector

V = vector("snp04.json")
R = bytes.fromhex
OFFER = Offer.from_event(Event.from_dict(V["offer"]))


# ------------------------------------------------------------------------------------------------ vectors


def test_offer_vector():
    assert V["offer_sig_valid"]
    o = OFFER
    assert (o.algorithm, o.zbit, o.reward, o.relays, o.methods) == ("sha256d", ZBit(8), Reward(1000, "sat"), ("wss://relay.example",), ("lightning",))
    assert o.template == "count words in a text" and o.closes is None and o.target is None and o.via == ()
    assert o.id == V["offer"]["id"] and o.rewarded_binding == o.id and o.meta.pubkey == pk(ISSUER).hex()


@pytest.mark.parametrize("c", V["invalid_offers"], ids=lambda c: c["case"])
def test_invalid_offers(c):
    with pytest.raises(InvalidOffer) as e:
        Offer.from_event(Event.from_dict(c["offer"]))
    assert e.value.rule.value == c["rule"]


@pytest.mark.parametrize("c", V["offer_edges"], ids=lambda c: c["case"])
def test_offer_edges(c):
    """SNP-04: closes at most 2^53 - 1, reward unbounded, both without leading zeros (R1-A-03)."""
    try:
        Offer.from_event(Event.from_dict(c["offer"]))
        got = True
    except InvalidOffer:
        got = False
    assert got is c["valid"], c["case"]


def test_closes_builder_bound():
    with pytest.raises(InvalidOffer):
        Offer("sha256d", ZBit(8), ("wss://r.example",), "", closes=2**53)


@pytest.mark.parametrize("c", V["notes"], ids=lambda c: c["worker"] + c["H"][:8])
def test_answering_notes(c):
    a = snp04.answer(OFFER, R(c["record"]))
    assert a.ok is c["answers"] and a.note.h.hex() == c["H"]


@pytest.mark.parametrize("c", V["not_answering"], ids=lambda c: c["case"])
def test_not_answering(c):
    a = snp04.answer(OFFER, R(c["record"]))
    assert not a.ok and a.failed.value == c["fails_check"]


def test_contributions_and_split():
    recs = [R(n["record"]) for n in V["notes"]]
    dup = R(V["duplicate"]["record"])
    junk = [R(n["record"]) for n in V["not_answering"]]
    c = snp04.contributions(OFFER, recs + [dup] + junk)
    want = V["contributions"]
    assert {v["identity"] for v in want.values()} == set(c)
    for v in want.values():
        got = c[v["identity"]]
        assert str(got.weight) == v["weight"] and str(got.zbit) == v["zbit"]
    split = snp04.reward_split(OFFER, c)
    names = {v["identity"]: k for k, v in want.items()}
    assert {names[i]: a for i, a in split.items()} == V["split"]["amounts"] == {"alice": 429, "bob": 571}
    assert V["split"]["reward"] == 1000


def test_offer_modes():
    assert OFFER.mode is snp04.Mode.OFFER and snp04.Mode.OFFER.value == "offer"
    assert Offer.from_event(Event.from_dict(V["on_target"]["offer"])).mode is snp04.Mode.TARGET
    assert Offer.from_event(Event.from_dict(V["via_events"]["offer"])).mode is snp04.Mode.VIA


def test_target_offer_vector():
    t = V["on_target"]
    o = Offer.from_event(Event.from_dict(t["offer"]))
    assert o.target == t["target"]["id"] and o.rewarded_binding == o.target
    for c in t["answering"]:
        assert snp04.answer(o, R(c["record"])).ok is c["answers"]
    # a note bound to the offer itself does not answer a target offer
    n = snp01.mine(Record("sha256d", pk(BOB), ZBit(8), R(o.id)))
    assert snp04.answer(o, n.encode()).failed is AnswerCheck.BINDING_TARGET


def test_via_offer_vector():
    t = V["via_events"]
    o = Offer.from_event(Event.from_dict(t["offer"]))
    assert o.via == (7,) and o.target == t["target"]["id"] and o.rewarded_binding is None
    for c in t["answering"]:
        assert snp04.answer(o, R(c["record"]), Event.from_dict(c["event"])).ok is c["answers"]
    for c in t["not_answering"]:
        ev = Event.from_dict(c["event"]) if c["event"] else None
        a = snp04.answer(o, R(c["record"]), ev)
        assert not a.ok and a.failed.value == c["fails"]
    events = [Event.from_dict(c["event"]) for c in t["answering"] + t["not_answering"] if c["event"]]
    notes = [R(c["record"]) for c in t["answering"] + t["not_answering"]]
    contrib = snp04.contributions(o, notes, events)
    assert list(contrib) == [pk(ALICE).hex()]
    assert snp04.via_event_filter(o) == {"kinds": [7], "#e": [o.target]}


# ------------------------------------------------------------------------------------------------ validity, unit


BASE = [["g", "sha256d"], ["z", "8z00"], ["relay", "wss://relay.example"]]


def offer_ev(tags, kind=1726):
    return sign_event(ISSUER, kind, tags, "", NOW)


@pytest.mark.parametrize(
    "tags, rule",
    [
        (BASE + [["g", "scrypt"]], Rule.ONE_G),
        (BASE[1:], Rule.ONE_G),
        (BASE[:1] + BASE[2:], Rule.ONE_Z),
        (BASE + [["target", "aa" * 32], ["target", "bb" * 32]], Rule.ONE_TARGET),
        (BASE + [["g"]][:0] + [["reward", "5"]], Rule.WELL_FORMED),
        ([["g", "blake3"]] + BASE[1:], Rule.WELL_FORMED),
        ([BASE[0], ["z", "08z00"], BASE[2]], Rule.WELL_FORMED),
        ([BASE[0], ["z", "256z00"], BASE[2]], Rule.WELL_FORMED),
        (BASE + [["reward", "010", "sat"]], Rule.WELL_FORMED),
        (BASE + [["reward", "10", ""]], Rule.WELL_FORMED),
        (BASE + [["closes", "01"]], Rule.WELL_FORMED),
        (BASE + [["target", "AA" * 32]], Rule.WELL_FORMED),
        (BASE + [["target", "aa" * 32], ["via", "65536"]], Rule.WELL_FORMED),
        (BASE + [["target", "aa" * 32], ["via", "07"]], Rule.WELL_FORMED),
        (BASE[:2] + [["relay", "https://relay.example"]], Rule.WELL_FORMED),
        (BASE + [["reward", "1", "sat"], ["method", "lightning"], ["method", "lightning"]], Rule.ONE_PER_METHOD),
        (BASE + [["target", "aa" * 32], ["via", "7"], ["via", "7"]], Rule.ONE_PER_VIA),
        (BASE + [["via", "7"]], Rule.VIA_WITH_TARGET),
    ],
)
def test_validity_rules(tags, rule):
    with pytest.raises(InvalidOffer) as e:
        Offer.from_event(offer_ev(tags))
    assert e.value.rule is rule


def test_full_offer_roundtrip_and_unlisted_tags():
    o = Offer("sha256d", ZBit(8), ("wss://a.example", "wss://b.example"), "tmpl", Reward(5, "sat"), ("lightning", "onchain"),
              NOW + 3600, "aa" * 32, (7, 1111))
    ev = o.to_event(ISSUER, NOW)
    back = Offer.from_event(ev)
    assert back == o and back.meta.event_id == ev.id
    extra = Offer.from_event(offer_ev(BASE + [["t", "x"], ["closes", "0"]]))
    assert extra.closes == 0 and extra.reward is None


def test_builder_rules():
    with pytest.raises(InvalidOffer):
        Reward(0, "sat")
    with pytest.raises(InvalidOffer):
        Offer("sha256d", ZBit(1), ())
    with pytest.raises(InvalidOffer):
        Offer("sha256d", "1z00", ("wss://a.example",))
    with pytest.raises(InvalidOffer):
        Offer("sha256d", ZBit(1), ("wss://a.example",), closes=-1)
    with pytest.raises(InvalidOffer):
        Offer("sha256d", ZBit(1), ("wss://a.example",), reward=Reward(1, "s"), methods=("paypal",))
    with pytest.raises(snp04.SharenoteError):
        Offer("sha256d", ZBit(1), ("wss://a.example",)).id


@pytest.fixture(scope="module")
def offer():
    return Offer.from_event(Offer("sha256d", ZBit(4), ("wss://r.example",), reward=Reward(10, "sat")).to_event(ISSUER, NOW))


def mine(ident, z, binding, alg="sha256d", start=0):
    return snp01.mine(Record(alg, pk(ident), ZBit(z), binding), start=start).encode()


def test_answer_order(offer):
    b = R(offer.id)
    assert snp04.answer(offer, mine(ALICE, 4, b)).ok
    assert snp04.answer(offer, mine(ALICE, 5, b)).ok  # more work than asked answers
    assert snp04.answer(offer, mine(ALICE, 3, b)).failed is AnswerCheck.ZBIT
    assert snp04.answer(offer, mine(ALICE, 4, b"\x01")).failed is AnswerCheck.BINDING_OFFER
    assert snp04.answer(offer, mine(ALICE, 4, b, "scrypt")).failed is AnswerCheck.ALGORITHM
    assert snp04.answer(offer, b"junk").failed is AnswerCheck.ATTRIBUTED


def test_via_event_signature_checked():
    post = sign_event(CAROL, 1, [], "post", NOW)
    o = Offer.from_event(Offer("sha256d", ZBit(2), ("wss://r.example",), target=post.id, via=(7,)).to_event(CAROL, NOW))
    good = sign_event(BOB, 7, [["e", post.id]], "", NOW)
    forged = Event(good.pubkey, good.created_at, good.kind, good.tags, good.content, good.id, "00" * 64)
    n = mine(BOB, 2, R(good.id))
    assert snp04.answer(o, n, good).ok
    assert snp04.answer(o, n, forged).failed is AnswerCheck.EVENT_SIGNED
    assert snp04.answer(o, n, None).failed is AnswerCheck.BINDING_EVENT


def test_contributions_count_each_proof_once(offer):
    b = R(offer.id)
    a1, a2, bob = mine(ALICE, 4, b), mine(ALICE, 4, b, start=1 << 20), mine(BOB, 5, b)
    c = snp04.contributions(offer, [a1, a1, a2, bob, snp01.verify(a1)])
    assert c[pk(ALICE).hex()].tally.count == 2 and c[pk(ALICE).hex()].weight == 2 * ZBit(4).weight
    split = snp04.reward_split(offer, c)
    assert sum(split.values()) == 10
    assert snp04.reward_split(offer, {}) == {}
    no_reward = Offer.from_event(Offer("sha256d", ZBit(4), ("wss://r.example",)).to_event(ISSUER, NOW))
    assert snp04.reward_split(no_reward, c) == {}


def test_counts_for_reward():
    o = Offer.from_event(Offer("sha256d", ZBit(4), ("wss://r.example",), closes=NOW + 100).to_event(ISSUER, NOW))
    assert snp04.counts_for_reward(o, NOW) and snp04.counts_for_reward(o, NOW + 99)
    assert not snp04.counts_for_reward(o, NOW + 100) and not snp04.counts_for_reward(o, NOW - 1)
    assert snp04.counts_for_reward(o, NOW - 1, published_at=NOW - 5)
    with pytest.raises(snp04.SharenoteError):
        snp04.counts_for_reward(Offer("sha256d", ZBit(4), ("wss://r.example",)), NOW)


def test_filters(offer):
    assert snp04.note_filter([offer.id]) == {"kinds": [1723], "#b": [offer.id]}
    with pytest.raises(snp04.SharenoteError):
        snp04.via_event_filter(offer)


@settings(max_examples=150, deadline=None)
@given(st.lists(st.lists(st.text(alphabet="gzrelaywsmthodcv:/.0123456789", max_size=12), min_size=1, max_size=3), max_size=8))
def test_offer_parser_fuzz(tags):
    ev = offer_ev(tags)
    try:
        o = Offer.from_event(ev)
    except InvalidOffer as e:
        assert isinstance(e.rule, Rule)
    else:
        assert Offer.from_event(o.to_event(ISSUER, NOW)) == o


def test_r3_a_03_offer_relays():
    """R3-A-03: an offer lists 1 to 8 relays; one with more breaks "at most 8 relays" (never truncated)."""
    nine = next(c for c in V["invalid_offers"] if c["case"] == "9 relays")
    with pytest.raises(InvalidOffer) as e:
        Offer.from_event(Event.from_dict(nine["offer"]))
    assert e.value.rule is Rule.MAX_RELAYS
    eight = next(c for c in V["offer_edges"] if c["case"] == "8 relays, the most")
    o = Offer.from_event(Event.from_dict(eight["offer"]))
    assert len(o.relays) == 8
    with pytest.raises(InvalidOffer) as e:
        dataclasses.replace(o, relays=o.relays + ("wss://r8.example",))
    assert e.value.rule is Rule.MAX_RELAYS


def test_r5_d_13_add_note():
    """R5-D-13: add_note counts a note answer already checked, without verifying it again, to the same contributions
    as add; a note counted already is not counted again, and one in another algorithm is refused, nothing counted."""
    via_add, via_note = snp04.Contributions(OFFER), snp04.Contributions(OFFER)
    for n in V["notes"]:
        raw = bytes.fromhex(n["record"])
        assert via_add.add(raw)
        a = snp04.answer(OFFER, raw)
        assert a.ok and via_note.add_note(a.note)
    dup = snp04.answer(OFFER, bytes.fromhex(V["duplicate"]["record"]))
    assert dup.ok and not via_note.add_note(dup.note)
    assert len(via_note) == len(V["notes"]) and all(via_note.has(k) for c in via_note.workers().values() for k in c.tally.keys)
    got = {i: (c.weight, c.min_h, c.tally.count) for i, c in via_note.workers().items()}
    assert got == {i: (c.weight, c.min_h, c.tally.count) for i, c in via_add.workers().items()}
    assert got == {i: (c.weight, c.min_h, c.tally.count)
                   for i, c in snp04.contributions(OFFER, [bytes.fromhex(n["record"]) for n in V["notes"]]).items()}
    other = snp01.verify(bytes.fromhex(V["not_answering"][1]["record"]))
    assert other.ok and other.note.record.algorithm != OFFER.algorithm
    c = snp04.Contributions(OFFER)
    with pytest.raises(snp01.MixedAlgorithms):
        c.add_note(other.note)
    assert len(c) == 0 and not c.workers() and not c.add(bytes.fromhex(V["not_answering"][1]["record"]))
