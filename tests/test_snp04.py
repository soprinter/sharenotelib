"""SNP-04: offers, answering, events of a via kind, contributions and the split. The snps vector file predates the
pricing tag: it is read migrated (tests/migrate_legacy.py), every outcome kept."""
import dataclasses

import pytest
from hypothesis import given, settings, strategies as st

from sharenotelib import snp01, snp04
from sharenotelib.nostr import Event, sign_event
from sharenotelib.snp01 import Record, ZBit
from sharenotelib.snp04 import AnswerCheck, InvalidOffer, Offer, Reward, Rule

from conftest import ALICE, BOB, CAROL, ISSUER, NOW, pk
from migrate_legacy import snp04_migrated

V = snp04_migrated()
POT = {"pricing": snp04.Pricing("pot"), "methods": ("lightning",)}
R = bytes.fromhex
OFFER = Offer.from_event(Event.from_dict(V["offer"]))


# ------------------------------------------------------------------------------------------------ vectors


def test_offer_vector():
    assert V["offer_sig_valid"]
    o = OFFER
    assert (o.algorithm, o.zbit, o.reward, o.relays, o.methods) == ("sha256d", ZBit(8), Reward(1000, "sat"), ("wss://relay.example",), ("lightning",))
    assert o.pricing == snp04.Pricing("pot") and o.pays and not o.per_note
    assert o.template == "count words in a text" and o.closes is None and o.target is None and o.via == ()
    assert o.id == V["offer"]["id"] and o.rewarded_binding == o.id and o.meta.pubkey == pk(ISSUER).hex()


@pytest.mark.parametrize("c", V["invalid_offers"], ids=lambda c: c["case"])
def test_invalid_offers(c):
    if c["rule"] == "":  # a rule SNP-04 dropped: valid now
        Offer.from_event(Event.from_dict(c["offer"]))
        return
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
        (BASE + [["pricing", "pot"], ["method", "lightning"], ["reward", "010", "sat"]], Rule.WELL_FORMED),
        (BASE + [["pricing", "pot"], ["method", "lightning"], ["reward", "10", ""]], Rule.WELL_FORMED),
        (BASE + [["closes", "01"]], Rule.WELL_FORMED),
        (BASE + [["target", "AA" * 32]], Rule.WELL_FORMED),
        (BASE + [["target", "aa" * 32], ["via", "65536"]], Rule.WELL_FORMED),
        (BASE + [["target", "aa" * 32], ["via", "07"]], Rule.WELL_FORMED),
        (BASE[:2] + [["relay", "https://relay.example"]], Rule.WELL_FORMED),
        (BASE + [["pricing", "pot"], ["reward", "1", "sat"], ["method", "lightning"], ["method", "lightning"]], Rule.ONE_PER_METHOD),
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
              NOW + 3600, "aa" * 32, (7, 1111), snp04.Pricing("pot"))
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
        Offer("sha256d", ZBit(1), ("wss://a.example",), reward=Reward(1, "s"), methods=("paypal",))  # no pricing
    with pytest.raises(InvalidOffer):
        Offer("sha256d", ZBit(1), ("wss://a.example",), reward=Reward(1, "s"), methods=("",), pricing=snp04.Pricing("pot"))
    with pytest.raises(snp04.SharenoteError):
        Offer("sha256d", ZBit(1), ("wss://a.example",)).id


@pytest.fixture(scope="module")
def offer():
    return Offer.from_event(Offer("sha256d", ZBit(4), ("wss://r.example",), reward=Reward(10, "sat"), **POT).to_event(ISSUER, NOW))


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


# ------------------------------------------------------------------------------------------------ P3: pricing, stratum


RIG = pk(ALICE).hex()
ST = ["stratum", "stratum+tcp://pool.example.com:3333", RIG]
PN = ["pricing", "per_note", "1000", "10000", "3600"]
POT_T, LN = ["pricing", "pot"], ["method", "lightning"]
RW = ["reward", "1000", "sat"]
TARGET = ["target", "%064x" % 7]


@pytest.mark.parametrize(
    "tags, rule",
    [
        (BASE + [RW], Rule.REWARD),  # a reward without pricing
        (BASE + [POT_T, LN], Rule.REWARD),
        (BASE + [POT_T, RW], Rule.METHOD),
        (BASE + [LN], Rule.METHOD),
        (BASE + [POT_T, POT_T, RW, LN], Rule.ONE_PRICING),
        (BASE + [["pricing"], RW, LN], Rule.WELL_FORMED),
        (BASE + [["pricing", ""], RW, LN], Rule.WELL_FORMED),
        (BASE + [PN, RW, LN, ST], Rule.REWARD),
        (BASE + [PN, LN], Rule.PER_NOTE),
        (BASE + [PN, LN, ["method", "bolt12"], ST], Rule.PER_NOTE),
        (BASE + [["pricing", "per_note", "0", "1", "3600"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "1", "0", "3600"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "01", "1", "3600"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "1", "1", "3599"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "1", "1", str(2**53)], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "1", "1"], LN, ST], Rule.WELL_FORMED),
        (BASE + [TARGET, ST], Rule.STRATUM_MODE),
        (BASE + [["stratum", "ws://pool.example.com:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com:0", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com:65536", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com:3333/x", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com:3333", RIG.upper()]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com:3333", "f" * 64]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com:3333"]], Rule.WELL_FORMED),
        # P3F4-11: the host rule — the scheme lowercase, no IPv4 shorthand, no upper-case host, a canonical IPv6, no
        # leading-zero port, no user info
        (BASE + [["stratum", "STRATUM+TCP://192.0.2.1:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://127.1:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://0x7f.1:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://Pool.Example.com:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://[2001:DB8::1]:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://[2001:db8:0:0:0:0:0:1]:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com:03333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://u@pool.example.com:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [["stratum", "stratum+tcp://pool.example.com.:3333", RIG]], Rule.WELL_FORMED),
        (BASE + [ST] * 9, Rule.MAX_STRATUM),
        # attacks: a second tag of one method is named where it stands, before a later malformed tag
        (BASE + [POT_T, RW, LN, LN, ["via", "x"]], Rule.ONE_PER_METHOD),
        # unicode digits, signs, separators: never a number (int() would take them)
        (BASE + [["pricing", "per_note", "\uff11\uff10", "1", "3600"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "1_000", "1", "3600"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "+1", "1", "3600"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "1", "1", " 3600"], LN, ST], Rule.WELL_FORMED),
        (BASE + [["pricing", "per_note", "1", "1", "3600.0"], LN, ST], Rule.WELL_FORMED),
        (BASE + [TARGET, ["via", "\u0667"]], Rule.WELL_FORMED),
        (BASE + [["closes", "1e3"]], Rule.WELL_FORMED),
    ],
)
def test_p3_offer_rules(tags, rule):
    with pytest.raises(InvalidOffer) as e:
        Offer.from_event(offer_ev(tags))
    assert e.value.rule is rule


@pytest.mark.parametrize(
    "tags, pays, per_note",
    [
        (BASE + [["pricing", "auction", "x"], LN], False, False),  # unknown case: valid, pays nothing
        (BASE + [["pricing", "auction"], RW, LN], False, False),  # its reward unchecked
        (BASE + [PN, LN, ST], True, True),
        (BASE + [["pricing", "per_note", "1", "9" * 20, str(2**53 - 1)], LN, ST], True, True),
        (BASE + [PN, ["method", "bolt12"], ST], False, False),  # per_note in a method this reader does not know
        (BASE + [ST] * 8, False, False),
        (BASE + [POT_T, RW, LN, ST], True, False),
        (BASE + [["stratum", "stratum+ssl://[2001:db8::1]:443", RIG]], False, False),
    ],
)
def test_p3_offer_valid_edges(tags, pays, per_note):
    o = Offer.from_event(offer_ev(tags))
    assert (o.pays, o.per_note) == (pays, per_note)
    assert Offer.from_event(o.to_event(ISSUER, NOW)) == o  # Build round trip


def per_note_offer(created=NOW, closes=None, period=86400, rate=1000, cap=10000):
    return Offer.from_event(Offer("sha256d", ZBit(20), ("wss://r.example",), methods=("lightning",), closes=closes,
                                  pricing=snp04.Pricing("per_note", rate, cap, period),
                                  stratum=(snp04.Stratum("stratum+tcp://p.example:1", RIG),)).to_event(ISSUER, created))


def ident(b):
    return bytes([b]) + b"\0" * 31


def test_per_note_worked_example():
    """SNP-04 §Per note: rate 1000, cap 10000, z 20z00; Alice 20z00, Bob 22z00, Alice 21z00, Carol 22z00 — Alice 3000,
    Bob 4000, Carol 3000; a later part pays 0."""
    o = per_note_offer()
    w = o.w
    a, b, c = ident(1), ident(2), ident(3)
    notes = [snp04.Due(a, ZBit(20).weight), snp04.Due(b, ZBit(22).weight), snp04.Due(a, ZBit(21).weight), snp04.Due(c, ZBit(22).weight)]
    paid, spent = snp04.spend_cap(1000, 10000, w, 0, notes)
    assert paid == [1000 * w, 4000 * w, 2000 * w, 3000 * w] and spent == 10000 * w
    owed, _ = snp04.part_amounts(1000, 10000, w, 0, notes)
    assert [(x.identity, x.amount) for x in owed] == [(a, 3000), (b, 4000), (c, 3000)]
    later, s2 = snp04.part_amounts(1000, 10000, w, spent, notes[:1])
    assert later[0].amount == 0 and s2 == 0
    assert snp04.spent(1000, 10000, w, 0, sum(n.weight for n in notes)) == spent


def test_periods():
    o = per_note_offer(closes=NOW + 3 * 86400 + 100)
    assert o.period(0) == (NOW, NOW + 86400) and o.period(3) == (NOW + 3 * 86400, NOW + 3 * 86400 + 100)
    assert o.period(4) is None and o.period_of(NOW - 1) is None and o.period_of(NOW + 3 * 86400 + 100) is None
    assert o.is_period(NOW, NOW + 86400) == 0 and o.is_period(NOW, NOW + 86399) is None
    assert o.period(2**60) is None  # past 2^53 - 1
    assert OFFER.period(0) is None and OFFER.period_of(NOW) is None  # pot


def test_ln_guest_pay():
    w = ZBit(20).weight
    assert snp04.ln_guest_pay(1000, w, 0, [w, w, w, ZBit(19).weight]) == (3500, 0)
    pay, rest = snp04.ln_guest_pay(1000, w, 0, [ZBit(10).weight])
    assert pay == 0 and rest == 1000 * ZBit(10).weight


@pytest.mark.parametrize("bad", [1.0, 1000.0, True, "1000", None, -1, 2.5])
def test_attack_int_float_bool_confusion(bad):
    """Amounts are exact ints: a float (even integral), a bool, a numeric string or a negative is refused, never
    rounded."""
    w = ZBit(20).weight
    for call in (
        lambda: snp04.spend_cap(bad, 1, w, 0, []),
        lambda: snp04.spend_cap(1, bad, w, 0, []),
        lambda: snp04.spend_cap(1, 1, w, bad, []),
        lambda: snp04.spend_cap(1, 1, w, 0, [snp04.Due(ident(1), bad)]),
        lambda: snp04.ln_guest_pay(1, w, bad, []),
        lambda: snp04.ln_guest_pay(1, w, 0, [bad]),
        lambda: snp04.spent(1, 1, w, 0, bad),
    ):
        with pytest.raises(TypeError):
            call()
    with pytest.raises(InvalidOffer):
        snp04.Pricing("per_note", bad, 1, 3600)
    with pytest.raises(InvalidOffer):
        Reward(bad, "sat")
    if bad is not None:
        with pytest.raises(InvalidOffer):
            Offer("sha256d", ZBit(1), ("wss://a.example",), closes=bad if bad != -1 else 2**53)


def test_attack_huge_ints_exact():
    """A 20-digit rate and cap, the most (SNP-01 §Decimals): exact big integers, no float drift; 21 digits and 4400
    digits are refused by their length, never converted (P3F11-1)."""
    o = Offer.from_event(offer_ev(BASE + [["pricing", "per_note", "9" * 20, "9" * 20, "3600"], LN, ST]))
    assert o.pricing.rate == int("9" * 20)
    paid, spent = snp04.spend_cap(o.pricing.rate, o.pricing.cap, o.w, 0, [snp04.Due(ident(1), ZBit(255, 99).weight)])
    assert paid[0] == min(ZBit(255, 99).weight * int("9" * 20), int("9" * 20) * o.w) and spent == paid[0]
    for rate, cap in (("1" + "0" * 20, "1"), ("1", "1" + "0" * 20), ("1" + "0" * 4399, "1"), ("1", "9" * 4400)):
        with pytest.raises(InvalidOffer):
            Offer.from_event(offer_ev(BASE + [["pricing", "per_note", rate, cap, "3600"], LN, ST]))


# ------------------------------------------------------------------------------------------------ P3: guests

NPUB = "npub15exmg83fdryyns49v9d6p4hgzee55mf7d6nwe4hn4jmat8d2jypq0utlvu"
KEYHEX = "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"


@pytest.mark.parametrize(
    "s, kind, value, worker",
    [
        (KEYHEX + "/asic1", "key", KEYHEX, "asic1"),
        (NPUB, "key", KEYHEX, ""),
        ("Alice@Example.com/asic1", "nip05", "alice@example.com", "asic1"),
        ("ln:alice+tips@example.com/w", "ln", "alice+tips@example.com", "w"),
        ("rig-7", "rig", "rig-7", ""),
        ("ALICE@Example.COM", "nip05", "alice@example.com", ""),  # A-Z lowered (PY-1)
        ("ln:Alice@Example.COM/w", "ln", "alice@example.com", "w"),  # ln: ASCII-lowered (P3 R1)
        ("Rig_7b", "rig", "Rig_7b", ""),  # a rig name is kept as written
        ("r" * 64, "rig", "r" * 64, ""),
    ],
)
def test_username_ok(s, kind, value, worker):
    u = snp04.parse_username(s)
    assert u.kind.value == kind and (u.key if kind == "key" else u.name) == value and u.worker == worker


@pytest.mark.parametrize(
    "s",
    [
        "", "/w", "alice@example.com/a/b", "alice@example.com/", "alice@example.com/" + "w" * 65, "alice@example.com/w x",
        "alice@localhost", "ln:alice", "LN:alice@example.com", "btc:bc1q", "rig:7", "a@b@c.com", "rig\u202e7",
        "rig\x007", "rig\u20667", "rig\u200f", "rig\u061c", "rig\x85", "a" * 321, "é" * 161, "rig\ud800",
        "x:" + KEYHEX, "\u0130:x", NPUB + "@x", "ln:" + NPUB,
        # PY-1: A-Z only is lowered — the Kelvin sign is not "k", U+0130 is not "i"; a non-ASCII local part or domain
        # never matches the NIP-05 row, and an "@" leaves nothing else: bad-username
        "\u212aim@example.com", "\u0130@example.com", "alice@\u212aexample.com", "\u0430lice@example.com", "alice@ex\u00e4mple.com",
    ],
)
def test_username_bad(s):
    with pytest.raises(snp04.BadUsername):
        snp04.parse_username(s)


@pytest.mark.parametrize("s", [NPUB[:-1] + "q", NPUB.upper() + "x", "npub1" + "q" * 58, "ff" * 32, KEYHEX.upper(),
                               NPUB.upper(), "NpUb1x", "npub1"])
def test_username_key_looking_text_refused(s):
    """A broken npub (checksum), an uppercase or off-curve hex key: never a key and never a rig name either — refused
    ``key`` (P3 R1 UX-09: a typo in a key never mines for a rig)."""
    with pytest.raises(snp04.BadUsername) as e:
        snp04.parse_username(s)
    assert e.value.why == snp04.WHY_KEY


def test_username_bytes_and_types_refused():
    for v in (KEYHEX.encode(), bytearray(b"rig"), None, 7, ["rig"]):
        with pytest.raises(snp04.BadUsername):
            snp04.parse_username(v)
    with pytest.raises(snp04.BadUsername) as e:  # 320 bytes, not chars: a length fine, but no ASCII rig name
        snp04.parse_username("é" * 160)
    assert e.value.why == snp04.WHY_RIG_NAME


def test_options():
    assert snp04.parse_options("x,d=512,foo=1", ["d"]) == [snp04.Option("d", "512")]
    assert snp04.parse_options("!d=1", ["d"]) == [snp04.Option("d", "1", True)]
    assert snp04.parse_options("d=a=b,=x,!=y", ["d"]) == [snp04.Option("d", "a=b")]
    for pw, known in (("d=1,!mode=solo", ["d"]), ("!d=1", [])):
        with pytest.raises(snp04.BadOption):
            snp04.parse_options(pw, known)
    for v in (b"d=1", None, 1):
        with pytest.raises(snp04.BadOption):
            snp04.parse_options(v, ["d"])
    # unicode: "\uff44" (fullwidth) is not "d", and a NFC/NFD pair are different keys — no normalization
    assert snp04.parse_options("\uff44=1,é=1", ["d", "e\u0301"]) == []


# ------------------------------------------------------------------------------------------------ P3: properties


dues = st.lists(st.tuples(st.integers(0, 3), st.builds(ZBit, st.integers(1, 255), st.integers(0, 99))), max_size=12)


@settings(max_examples=200, deadline=None)
@given(dues, st.integers(1, 10**6), st.integers(1, 10**9), st.builds(ZBit, st.integers(1, 255), st.integers(0, 99)), st.integers(0, 12))
def test_property_cap(notes, rate, cap, z, cut):
    """Never above cap·W; each note at most its due; paid in full until the note crossing the cap; amounts floor per
    identity and never above cap; splitting the list into two parts at any point (carrying cap_applied) gives the same
    pay per note."""
    w = z.weight
    ds = [snp04.Due(ident(i), zb.weight) for i, zb in notes]
    paid, spent = snp04.spend_cap(rate, cap, w, 0, ds)
    assert spent == sum(paid) <= cap * w
    crossed = False
    for d, p in zip(ds, paid):
        assert 0 <= p <= d.weight * rate
        if crossed:
            assert p == 0
        crossed = crossed or p < d.weight * rate
    owed, _ = snp04.part_amounts(rate, cap, w, 0, ds)
    assert sum(o.amount for o in owed) <= cap
    for o in owed:
        assert o.amount == sum(p for d, p in zip(ds, paid) if d.identity == o.identity) // w
    cut = min(cut, len(ds))
    p1, s1 = snp04.spend_cap(rate, cap, w, 0, ds[:cut])
    p2, _ = snp04.spend_cap(rate, cap, w, s1, ds[cut:])
    assert p1 + p2 == paid
    assert snp04.spent(rate, cap, w, 0, sum(d.weight for d in ds)) == spent


@settings(max_examples=200, deadline=None)
@given(st.lists(st.lists(st.builds(ZBit, st.integers(1, 40), st.integers(0, 99)), max_size=5), min_size=1, max_size=5),
       st.integers(1, 10**6), st.builds(ZBit, st.integers(1, 40), st.integers(0, 99)))
def test_property_ln_carry_conserves(periods, rate, z):
    """Over consecutive periods, pay·W + the final carry is exactly \u03a3 weight·rate: nothing lost, nothing created."""
    w, carry, total_pay = z.weight, 0, 0
    for shares in periods:
        pay, carry = snp04.ln_guest_pay(rate, w, carry, [s.weight for s in shares])
        assert 0 <= carry < w
        total_pay += pay
    assert total_pay * w + carry == rate * sum(s.weight for p in periods for s in p)


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=40))
def test_property_username_total(s):
    """Any text parses or is refused bad-username; a parsed identity is never longer than 320 bytes."""
    try:
        u = snp04.parse_username(s)
    except snp04.BadUsername:
        return
    assert u.kind in snp04.IdentityKind and len((u.key or u.name or "").encode("utf-8")) <= 320
