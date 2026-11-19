"""SNP-05: pot receipts, the audit, equivocation; per_note parts and the period audit; zaps (canonical request,
invoice check, received) and settling. The snps vector file predates the pricing tag: it is read migrated
(tests/migrate_legacy.py), every outcome kept."""
import dataclasses
import hashlib
import json

import pytest
from hypothesis import given, settings, strategies as st
from typing import NamedTuple

from sharenotelib import snp01, snp04, snp05
from sharenotelib.nostr import Event, EventError, sign_event
from sharenotelib.snp01 import NoteKey, Record, ZBit
from sharenotelib.snp04 import Offer, Reward
from sharenotelib.snp05 import Finding, MalformedReceipt, Receipt

from conftest import ALICE, BOB, CAROL, ISSUER, NOW, pk
from migrate_legacy import snp05_migrated

V = snp05_migrated()
POT = {"pricing": snp04.Pricing("pot"), "methods": ("lightning",)}
OFFER = Offer.from_event(Event.from_dict(V["offer"]))
NOTES = [bytes.fromhex(n) for n in V["relay_notes"]]

MAX_SENDABLE = snp05.MAX_ZAP_MSAT  # the payee server takes any zap (P3R14-MON-01)


def found_at(shown):
    """The relay notes, each shown on the offer's relays at shown[i] (None: unknown)."""
    assert len(shown) == len(NOTES)
    return [snp05.Found(n, t) for n, t in zip(NOTES, shown)]


FOUND = found_at(V["relay_shown_at"])


def parse(ev_dict):
    return Receipt.from_event(Event.from_dict(ev_dict), OFFER)


# ------------------------------------------------------------------------------------------------ vectors


@pytest.mark.parametrize("c", V["receipts"], ids=lambda c: c["case"])
def test_receipt_audits(c):
    a = snp05.audit(OFFER, parse(c["receipt"]), FOUND)
    assert a.labels() == sorted(c["expect"])
    if "omitted" in c:
        assert [str(k) for k in a.omitted] == c["omitted"]


@pytest.mark.parametrize("c", V["cutoffs"], ids=lambda c: c["case"])
def test_cutoff_vectors(c):
    r = parse(c["receipt"])
    assert snp05.cutoff(OFFER, r) == c["cutoff"]
    a = snp05.audit(OFFER, r, found_at(c["shown_at"]))
    assert a.labels() == sorted(c["expect"]) and not a.provably_false
    assert (len(a.late) == 1) == ("late" in c["expect"]) and (len(a.omitted) == 1) == ("omission" in c["expect"])


@pytest.mark.parametrize("c", V["malformed"], ids=lambda c: c["case"])
def test_malformed_closed_vectors(c):
    o = Offer.from_event(Event.from_dict(c["offer"])) if "offer" in c else OFFER
    if c["malformed"]:
        with pytest.raises(MalformedReceipt):
            Receipt.from_event(Event.from_dict(c["receipt"]), o)
    else:
        Receipt.from_event(Event.from_dict(c["receipt"]), o)


@pytest.mark.parametrize("c", V["equivocation_pairs"], ids=lambda c: c["case"])
def test_equivocation_pairs(c):
    """SNP-05: two receipts equivocate when their tags or their cutoffs differ; each is audited against the latest
    cutoff of the two (R1-A-05)."""
    ra, rb = (parse(x) for x in c["receipts"])
    assert snp05.equivocates(OFFER, ra, rb) is c["equivocation"]
    assert snp05.latest_cutoff(OFFER, [ra, rb]) == c["cutoff"]
    for r, want in zip((ra, rb), c["expect"]):
        assert snp05.audit(OFFER, r, found_at(c["shown_at"]), cutoff_at=c["cutoff"]).labels() == sorted(want)


def test_latest_cutoff_needs_a_receipt():
    with pytest.raises(snp05.SharenoteError):
        snp05.latest_cutoff(OFFER, [])


def test_build_receipt_with_closed():
    c = V["cutoffs"][0]  # counts all four, closed
    r = snp05.build_receipt(OFFER, snp04.contributions(OFFER, NOTES), closed=c["cutoff"])
    ev = r.to_event(ISSUER, c["receipt"]["created_at"])
    assert sorted(map(tuple, r.tags())) == sorted(map(tuple, c["receipt"]["tags"])) and ["closed", str(c["cutoff"])] in r.tags()
    assert Receipt.from_event(ev, OFFER).closed == c["cutoff"] == snp05.cutoff(OFFER, r)
    with pytest.raises(snp05.SharenoteError):
        snp05.build_receipt(OFFER, snp04.contributions(OFFER, NOTES), closed=snp05.MAX_CLOSED + 1)
    with_closes = Offer.from_event(Offer("sha256d", ZBit(8), ("wss://relay.example",), reward=Reward(1000, "sat"), closes=NOW, **POT).to_event(ISSUER, NOW))
    with pytest.raises(snp05.SharenoteError):
        snp05.build_receipt(with_closes, {}, closed=NOW)
    # With closes, the cutoff is closes, never later than created_at.
    full = parse(V["receipts"][0]["receipt"])
    assert snp05.cutoff(with_closes, full) == NOW and snp05.cutoff(with_closes, full, created_at=NOW - 1) == NOW - 1
    with pytest.raises(snp05.SharenoteError):
        snp05.cutoff(OFFER, snp05.build_receipt(OFFER, snp04.contributions(OFFER, NOTES)))


def test_note_known_at_several_times_counts_by_earliest():
    c = V["cutoffs"][2]  # closed; Carol's note shown at it
    r = parse(c["receipt"])
    assert snp05.audit(OFFER, r, found_at(c["shown_at"])).labels() == ["late"]
    again = found_at(c["shown_at"]) + [snp05.Found(NOTES[3], c["cutoff"] - 1), NOTES[3]]
    a = snp05.audit(OFFER, r, again)
    assert a.labels() == ["omission"] and a.late == ()


def test_build_receipt_reproduces_vector():
    full = V["receipts"][0]["receipt"]
    counted = snp04.contributions(OFFER, NOTES)
    r = snp05.build_receipt(OFFER, counted)
    assert sorted(map(tuple, r.tags())) == sorted(map(tuple, full["tags"]))
    assert {p.identity: p.amount for p in r.pays} == {pk(ALICE).hex(): 333, pk(BOB).hex(): 445, pk(CAROL).hex(): 222}
    ev = r.to_event(ISSUER, NOW + 3600)
    assert snp05.audit(OFFER, Receipt.from_event(ev, OFFER), NOTES).consistent


def test_equivocation_vector():
    e = V["equivocation"]
    a, b = (parse(x) for x in e["receipts"])
    assert e["expect"] == "equivocated" and snp05.equivocates(OFFER, a, b) and not snp05.equivocates(OFFER, a, a)
    assert snp05.audit(OFFER, b, FOUND).labels() == e["second_receipt_alone"]


# ------------------------------------------------------------------------------------------------ malformed


def receipt_ev(tags, sk=ISSUER, content="", at=NOW):
    return sign_event(sk, 1727, tags, content, at)


GOOD = V["receipts"][0]["receipt"]["tags"]


@pytest.mark.parametrize(
    "tags, sk, content, msg",
    [
        (GOOD, BOB, "", "issuer"),
        (GOOD, ISSUER, "hello", "content"),
        (GOOD[1:], ISSUER, "", "e is not"),
        ([["e", "00" * 32]] + GOOD[1:], ISSUER, "", "e is not"),
        (GOOD + [GOOD[0]], ISSUER, "", "e is not"),
        (GOOD[:1] + GOOD[2:], ISSUER, "", "reward"),
        (GOOD + [GOOD[1]], ISSUER, "", "reward"),
        (GOOD[:1] + [["reward", "01000", "sat"]] + GOOD[2:], ISSUER, "", "reward"),
        (GOOD[:1] + [["reward", "1000"]] + GOOD[2:], ISSUER, "", "reward"),
        ([t for t in GOOD if t[0] != "pay"], ISSUER, "", "without pay or n"),
        ([t for t in GOOD if t[0] != "n"], ISSUER, "", "without pay or n"),
        (GOOD + [["pay", "zz", "1", "1", "00" * 32]], ISSUER, "", "form"),
        (GOOD + [["pay", "00" * 32, "1", "1", "00" * 32]], ISSUER, "", "identity"),
        (GOOD + [["pay", pk(ISSUER).hex(), "01", "1", "00" * 32]], ISSUER, "", "form"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "0", "00" * 32]], ISSUER, "", "form"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "1", "AB" * 32]], ISSUER, "", "form"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "1"]], ISSUER, "", "form"),
        (GOOD + [GOOD[2]], ISSUER, "", "share"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "1", GOOD[2][4]]], ISSUER, "", "share"),
        (GOOD + [["n", "sha256d"]], ISSUER, "", "is not <algorithm>"),
        (GOOD + [["n", "sha256d:" + "AB" * 32]], ISSUER, "", "is not <algorithm>"),
    ],
)
def test_malformed(tags, sk, content, msg):
    with pytest.raises(MalformedReceipt, match=msg):
        Receipt.from_event(receipt_ev(tags, sk, content), OFFER)


def test_malformed_signature_kind_and_offer_without_reward():
    ev = Event.from_dict(V["receipts"][0]["receipt"])
    with pytest.raises(MalformedReceipt, match="kind"):
        Receipt.from_event(Event(ev.pubkey, ev.created_at, 1, ev.tags, "", ev.id, ev.sig), OFFER)
    no_pricing = Offer.from_event(Offer("sha256d", ZBit(8), ("wss://relay.example",)).to_event(ISSUER, NOW))
    with pytest.raises(MalformedReceipt, match="priced pot or per_note"):
        Receipt.from_event(ev, no_pricing)


def test_extra_elements_and_unlisted_tags_ignored():
    tags = [t + ["extra"] for t in GOOD] + [["t", "x"]]
    r = Receipt.from_event(receipt_ev(tags), OFFER)
    assert snp05.audit(OFFER, r, NOTES).consistent


# ------------------------------------------------------------------------------------------------ audit units


def test_listed_note_not_answering_is_false():
    other = snp01.mine(Record("sha256d", pk(BOB), ZBit(8), b"\x01" * 32)).encode()
    k = snp01.verify(other).note.key
    r = parse(V["receipts"][0]["receipt"])
    r2 = Receipt(r.offer_id, r.reward, r.pays, r.notes + (k,))
    a = snp05.audit(OFFER, r2, NOTES + [other])
    assert Finding.FALSE_NOTES in a.findings and a.not_answering == (k,) and a.provably_false


def test_pay_identity_set_must_match():
    r = parse(V["receipts"][1]["receipt"])  # Alice and Bob only
    extra = snp05.PayLine(pk(CAROL).hex(), 0, 5, "ff" * 32)
    r2 = dataclasses.replace(r, pays=r.pays + (extra,))
    assert Finding.FALSE_PAY in snp05.audit(OFFER, r2, FOUND).findings
    no_notes = snp05.audit(OFFER, r, [])
    assert no_notes.findings == {Finding.UNVERIFIED} and len(no_notes.missing) == len(r.notes)


def test_tie_breaker_checked():
    r = parse(V["receipts"][0]["receipt"])
    p0 = r.pays[0]
    wrong = snp05.PayLine(p0.identity, p0.amount, p0.weight, "00" * 32)
    a = snp05.audit(OFFER, Receipt(r.offer_id, r.reward, (wrong,) + r.pays[1:], r.notes), NOTES)
    assert Finding.FALSE_PAY in a.findings


def test_reward_unit_differs():
    r = parse(V["receipts"][0]["receipt"])
    a = snp05.audit(OFFER, Receipt(r.offer_id, Reward(1000, "msat"), r.pays, r.notes), NOTES)
    assert a.findings == {Finding.FALSE_REWARD}


def test_build_receipt_requires_reward_and_notes():
    no_reward = Offer.from_event(Offer("sha256d", ZBit(8), ("wss://relay.example",)).to_event(ISSUER, NOW))
    with pytest.raises(snp05.SharenoteError):
        snp05.build_receipt(no_reward, snp04.contributions(OFFER, NOTES))
    with pytest.raises(snp05.SharenoteError):
        snp05.build_receipt(OFFER, {})
    assert snp05.receipt_filter(OFFER) == {"kinds": [1727], "authors": [pk(ISSUER).hex()], "#e": [OFFER.id]}


def test_equivocation_rules():
    base = parse(V["receipts"][0]["receipt"])
    at = base.meta.created_at
    assert snp05.equivocates(OFFER, base, Receipt.from_event(receipt_ev(GOOD), OFFER)) is (at != NOW)  # cutoffs differ
    shuffled = Receipt.from_event(receipt_ev(list(reversed(GOOD)), at=at), OFFER)
    assert not snp05.equivocates(OFFER, base, shuffled)  # same sets
    extra_elems = Receipt.from_event(receipt_ev([t + ["x"] for t in GOOD], at=at), OFFER)
    assert not snp05.equivocates(OFFER, base, extra_elems)  # only the listed elements count
    assert not snp05.equivocates(OFFER, base, base)  # the same event twice
    other_author = dataclasses.replace(base, meta=snp05._Meta(pk(BOB).hex(), base.meta.created_at, "11" * 32))
    assert not snp05.equivocates(OFFER, base, other_author)
    other_offer = dataclasses.replace(base, offer_id="22" * 32, meta=snp05._Meta(base.meta.pubkey, base.meta.created_at, "33" * 32))
    assert not snp05.equivocates(OFFER, base, other_offer)
    fewer = Receipt.from_event(receipt_ev(GOOD[:-1], at=at), OFFER)
    assert snp05.equivocates(OFFER, base, fewer)


def test_via_offer_audit():
    post = sign_event(CAROL, 1, [], "post", NOW)
    o = Offer.from_event(Offer("sha256d", ZBit(2), ("wss://r.example",), reward=Reward(10, "sat"), target=post.id, via=(7,), **POT).to_event(ISSUER, NOW))
    ev = sign_event(BOB, 7, [["e", post.id]], "", NOW)
    n = snp01.mine(Record("sha256d", pk(BOB), ZBit(2), bytes.fromhex(ev.id))).encode()
    counted = snp04.contributions(o, [n], [ev])
    r = snp05.build_receipt(o, counted)
    assert snp05.audit(o, r, [n], [ev]).consistent
    assert Finding.FALSE_NOTES in snp05.audit(o, r, [n], []).findings


@settings(max_examples=40, deadline=None)
@given(st.lists(st.integers(1, 1 << 64), min_size=1, max_size=6), st.integers(1, 10**9))
def test_true_receipts_audit_consistent_by_amounts(weights, reward):
    pays = tuple(snp05.PayLine(f"{i:064x}", 0, w, f"{i:064x}") for i, w in enumerate(weights))
    shares = snp01.split(reward, [snp01.Recipient(w, i) for i, w in enumerate(weights)])
    pays = tuple(snp05.PayLine(p.identity, s, p.weight, p.min_h) for p, s in zip(pays, shares))
    r = Receipt(OFFER.id, Reward(reward, "sat"), pays, (NoteKey("sha256d", b"\0" * 32),))
    a = snp05.audit(OFFER, r, [])
    assert Finding.FALSE_AMOUNTS not in a.findings and sum(shares) == reward




# ------------------------------------------------------------------------------------------------ P3: per_note parts

RIG = pk(ALICE).hex()
PERIOD = 3600


def per_note_offer(rate=1000, cap=10000, z=8, closes=None):
    return Offer.from_event(Offer("sha256d", ZBit(z), ("wss://r.example",), methods=("lightning",), closes=closes,
                                  pricing=snp04.Pricing("per_note", rate, cap, PERIOD),
                                  stratum=(snp04.Stratum("stratum+tcp://p.example:1", RIG),)).to_event(ISSUER, NOW))


PN = per_note_offer()


def pn_note(who, z, start=0):
    return snp01.verify(snp01.mine(Record("sha256d", pk(who), ZBit(z), bytes.fromhex(PN.id)), start=start).encode()).note


NA, NB, NA2, NC = pn_note(ALICE, 8), pn_note(BOB, 10), pn_note(ALICE, 9, 1 << 20), pn_note(CAROL, 10)
LISTED = [snp05.Listed(NA, NOW + 10), snp05.Listed(NB, NOW + 20), snp05.Listed(NA2, NOW + 30), snp05.Listed(NC, NOW + 40)]


def signed_part(r, sk=ISSUER, at=NOW + PERIOD):
    return Receipt.from_event(r.to_event(sk, at), PN)


def test_part_worked_example():
    """rate 1000, cap 10000 msat, z 8z00: Alice 8z00, Bob 10z00, Alice 9z00, Carol 10z00 — Alice 1000+2000, Bob 4000,
    Carol 3000 (the cap binds on her note); a second part pays 0 and starts at cap·W."""
    r, spent = snp05.build_part(PN, 0, 1, False, 0, list(reversed(LISTED)))  # sorted into list order
    amounts = {p.identity: p.amount for p in r.pays}
    assert amounts == {pk(ALICE).hex(): 3000, pk(BOB).hex(): 4000, pk(CAROL).hex(): 3000}
    assert [p.identity for p in r.pays] == sorted(amounts) and spent == 10000 * PN.w
    assert list(r.notes) == [n.note.key for n in LISTED]
    parsed = signed_part(r)
    assert parsed.period == snp05.Period(NOW, NOW + PERIOD, 0) and parsed.part == 1 and parsed.cap_applied == 0
    assert snp05.amounts_follow_weights(PN, parsed) == (True, True) and snp05.part_spent(PN, parsed) == spent
    found = [snp05.Found(n.note.raw, created_at=n.created_at) for n in LISTED]
    assert snp05.audit_period(PN, [parsed], found)[0].consistent
    r2, s2 = snp05.build_part(PN, 0, 2, True, spent, [snp05.Listed(pn_note(BOB, 8, 1 << 21), NOW + 50)])
    assert s2 == 0 and r2.pays[0].amount == 0


def test_build_part_refusals():
    with pytest.raises(snp05.SharenoteError):
        snp05.build_part(OFFER, 0, 1, False, 0, LISTED)  # pot offer
    for k, part, notes in ((10**18, 1, LISTED), (0, 0, LISTED), (0, 1, LISTED + LISTED[:1]),
                           (0, 1, [snp05.Listed(NA, NOW + PERIOD)]), (0, 1, [snp05.Listed(NA, NOW - 1)])):
        with pytest.raises(snp05.SharenoteError):
            snp05.build_part(PN, k, part, False, 0, notes)
    with pytest.raises(TypeError):
        snp05.build_part(PN, 0, 1, False, 0.0, LISTED)


def part_tags(**over):
    base = {"e": [PN.id], "period": [str(NOW), str(NOW + PERIOD)], "part": ["1"], "cap_applied": ["0"]}
    base.update(over)
    tags = [[k, *v] for k, v in base.items() if v is not None]
    r, _ = snp05.build_part(PN, 0, 1, False, 0, LISTED)
    return tags + [p.tag() for p in r.pays] + [["n", str(k)] for k in r.notes]


@pytest.mark.parametrize(
    "tags",
    [
        part_tags(period=[str(NOW), str(NOW + PERIOD - 1)]),
        part_tags(period=[str(NOW + 1), str(NOW + PERIOD + 1)]),
        part_tags(period=["0" + str(NOW), str(NOW + PERIOD)]),
        part_tags(period=None),
        part_tags(part=["0"]),
        part_tags(part=["01"]),
        part_tags(part=None),
        part_tags(cap_applied=["-1"]),
        part_tags(cap_applied=["1.0"]),
        part_tags(cap_applied=None),
        part_tags() + [["final"], ["final"]],
        part_tags() + [["reward", "1", "sat"]],  # a tag of the other case
        part_tags() + [["closed", str(NOW)]],
        [t for t in part_tags() if t[0] != "n"],  # pay without n
        [t for t in part_tags() if t[0] != "pay"],
        part_tags() + [["n", "sha256d:" + "00" * 32]] * 700,
    ],
)
def test_part_malformed(tags):
    with pytest.raises(MalformedReceipt):
        Receipt.from_event(sign_event(ISSUER, 1727, tags, "", NOW + PERIOD), PN)


def test_part_empty_and_pot_tags_on_part():
    empty = Receipt.from_event(sign_event(ISSUER, 1727, part_tags()[:4] + [["final"]], "", NOW + PERIOD), PN)
    assert empty.final and not empty.pays and not empty.notes  # a final part with nothing to list is well-formed
    with pytest.raises(MalformedReceipt):  # a part tag on a pot receipt
        Receipt.from_event(sign_event(ISSUER, 1727, GOOD + [["part", "1"]], "", NOW), OFFER)


def test_part_equivocation():
    r, spent = snp05.build_part(PN, 0, 1, False, 0, LISTED)
    a = signed_part(r)
    same = signed_part(r, at=NOW + PERIOD + 5)  # identical re-sign: not equivocation
    assert not snp05.equivocates(PN, a, same) and not snp05.equivocates(PN, a, a)
    other = signed_part(dataclasses.replace(r, pays=r.pays[:1] + (dataclasses.replace(r.pays[1], amount=1),) + r.pays[2:]))
    assert snp05.equivocates(PN, a, other)
    f1 = signed_part(dataclasses.replace(r, final=True))
    f2 = signed_part(dataclasses.replace(r, final=True, part=2, cap_applied=spent, pays=(), notes=()))
    assert snp05.equivocates(PN, f1, f2)  # two final parts
    assert not snp05.equivocates(PN, a, f2)  # parts 1 and 2, one final
    p2 = per_note_offer(cap=20000)
    assert not snp05.equivocates(PN, a, Receipt.from_event(snp05.build_part(p2, 0, 1, False, 0, [])[0].to_event(ISSUER, NOW), p2))


def audit_labels(parts, found):
    return [a.labels() for a in snp05.audit_period(PN, parts, found)]


FOUND_PN = [snp05.Found(n.note.raw, created_at=n.created_at) for n in LISTED]


def test_audit_period_findings():
    r1, s1 = snp05.build_part(PN, 0, 1, False, 0, LISTED[:2])
    r2, _ = snp05.build_part(PN, 0, 2, True, s1, LISTED[2:])
    p1, p2 = signed_part(r1), signed_part(r2)
    assert audit_labels([p2, p1], FOUND_PN) == [["consistent"], ["consistent"]]  # in part order
    # cap_applied off on part 2; not 0 on part 1
    bad2 = signed_part(dataclasses.replace(r2, cap_applied=s1 + 1))
    assert "provably false: cap_applied" in audit_labels([p1, bad2], FOUND_PN)[1]
    assert audit_labels([signed_part(dataclasses.replace(r1, cap_applied=1))], FOUND_PN)[0][0] == "provably false: cap_applied"
    # a note found nowhere, or without its created_at: unverified
    assert audit_labels([p1, p2], FOUND_PN[1:])[0] == ["unverified"]
    assert audit_labels([p1, p2], [snp05.Found(LISTED[0].note.raw)] + FOUND_PN[1:])[0] == ["unverified"]
    # a note outside the period / before an earlier part's note: order
    late = [snp05.Found(n.note.raw, created_at=(NOW + PERIOD + 1 if i == 3 else n.created_at)) for i, n in enumerate(LISTED)]
    assert "provably false: order" in audit_labels([p1, p2], late)[1]
    early = [snp05.Found(n.note.raw, created_at=(NOW + 1 if i == 2 else n.created_at)) for i, n in enumerate(LISTED)]
    assert "provably false: order" in audit_labels([p1, p2], early)[1]
    # a key listed in two parts
    dup = signed_part(dataclasses.replace(r2, notes=r2.notes + r1.notes[:1]))
    assert "provably false: notes" in audit_labels([p1, dup], FOUND_PN)[1]
    # the minter's omitted note, with the final part held: omission; without a final part: nothing
    mine = pn_note(BOB, 8, 1 << 22)
    claim = FOUND_PN + [snp05.Found(mine.raw, created_at=NOW + 99, minted=True)]
    assert audit_labels([p1, p2], claim)[1] == ["omission"]
    assert snp05.audit_period(PN, [p1, p2], claim)[1].omitted == (mine.key,)
    assert audit_labels([p1], claim) == [["consistent"]]
    # a note found, not minted by the auditor: no omission (only a minter's word counts)
    assert audit_labels([p1, p2], FOUND_PN + [snp05.Found(mine.raw, created_at=NOW + 99)])[1] == ["consistent"]


def test_audit_period_false_amounts_and_pay():
    r1, _ = snp05.build_part(PN, 0, 1, True, 0, LISTED)
    # amounts off where the cap does not bind: no notes needed
    small = per_note_offer(rate=1, cap=10**12)
    rs, _ = snp05.build_part(small, 0, 1, True, 0, [snp05.Listed(n.note, n.created_at) for n in LISTED[:1]])
    ps = Receipt.from_event(dataclasses.replace(rs, pays=(dataclasses.replace(rs.pays[0], amount=rs.pays[0].amount + 1),)).to_event(ISSUER, NOW), small)
    assert snp05.amounts_follow_weights(small, ps) == (False, False)
    # the cap binds: amounts recomputed from the notes in list order
    shifted = signed_part(dataclasses.replace(r1, pays=tuple(dataclasses.replace(p, amount=p.amount + (1 if i == 0 else -1 if i == 1 else 0))
                                                             for i, p in enumerate(r1.pays))))
    assert audit_labels([shifted], FOUND_PN) == [["provably false: amounts"]]
    wrong_w = signed_part(dataclasses.replace(r1, pays=(dataclasses.replace(r1.pays[0], weight=r1.pays[0].weight + 1),) + r1.pays[1:]))
    assert audit_labels([wrong_w], FOUND_PN) == [["provably false: pay"]]


# ------------------------------------------------------------------------------------------------ P3: zaps

PAYEE = pk(CAROL).hex()


def zap(amount=21000, tags=(), sk=BOB, relays=("wss://r.example",), content="", at=NOW):
    return snp05.ZapRequest(PAYEE, amount, relays, tags, at, content).sign(sk)


def test_canonical_zap_request_is_relay_independent():
    """A relay re-serializing the request (key order, \\u escapes, \\/) changes nothing: the canonical bytes, and so the
    description hash, are the same. A text with a duplicate key is not read at all (strict reading, P3R3-ATT-03)."""
    ev = zap(content='é "q" \\ \n\t</script> ')
    canon = snp05.canonical_zap_request(ev)
    assert canon.startswith(b'{"id":"' + ev.id.encode() + b'","pubkey":') and b"\\u" not in canon
    assert '"content":"é \\"q\\" \\\\ \\n\\t</script> "'.encode() in canon
    d = ev.to_dict()
    relay_text = ('{"sig":%s,"kind":9734,"tags":%s,"created_at":%d,"pubkey":"%s","id":"%s","content":%s}' % (
        json.dumps(d["sig"]), json.dumps(d["tags"]).replace("/", "\\/"), d["created_at"], d["pubkey"], d["id"],
        json.dumps(d["content"], ensure_ascii=True)))
    with pytest.raises(EventError):
        Event.from_json(relay_text.replace('"kind":9734,', '"kind":9734,"content":"x",'))
    back = Event.from_json(relay_text)
    assert snp05.canonical_zap_request(back) == canon and snp05.description_hash(back) == snp05.description_hash(ev)
    assert snp05.description_hash(ev) == hashlib.sha256(canon).digest()


@pytest.mark.parametrize("content", ["a\x00b", "\x1f", "\x7f ok? no:"])
def test_canonical_refuses_unescapable(content):
    ev = Event(pk(BOB).hex(), NOW, 9734, (("p", PAYEE), ("amount", "1"), ("relays", "wss://r.example")), content, "00" * 32, "00" * 64)
    if content.startswith("\x7f"):
        snp05.canonical_zap_request(ev)  # DEL is printable for NIP-01: kept as itself
        return
    with pytest.raises(snp05.NoCanonical):
        snp05.canonical_zap_request(ev)


def test_canonical_lone_surrogate_has_no_canonical_form():
    """An unpaired surrogate in an event's string is text that is not UTF-8 (P3F3-4): the request has no canonical
    serialization (NoCanonical), never a U+FFFD one and never UnicodeEncodeError."""
    ev = Event(pk(BOB).hex(), NOW, 9734, (("p", PAYEE), ("amount", "1"), ("relays", "wss://r.example")), "a\ud800b", "00" * 32, "00" * 64)
    with pytest.raises(snp05.NoCanonical):
        snp05.canonical_zap_request(ev)


def test_unicode_normalization_is_not_applied():
    """NFC and NFD forms of one text are different requests: different bytes, different description hashes."""
    a, b = zap(content="café"), zap(content="café")
    assert snp05.description_hash(a) != snp05.description_hash(b)


@pytest.mark.parametrize(
    "mut, reason",
    [
        (lambda t: [x for x in t if x[0] != "p"], snp05.ZapError.PAYEE),
        (lambda t: t + [["p", PAYEE]], snp05.ZapError.PAYEE),
        (lambda t: [["p", PAYEE.upper()] if x[0] == "p" else x for x in t], snp05.ZapError.PAYEE),
        (lambda t: [["amount", "0"] if x[0] == "amount" else x for x in t], snp05.ZapError.AMOUNT),
        (lambda t: [["amount", "01"] if x[0] == "amount" else x for x in t], snp05.ZapError.AMOUNT),
        (lambda t: [["amount", "1e3"] if x[0] == "amount" else x for x in t], snp05.ZapError.AMOUNT),
        (lambda t: [["amount", "1000.0"] if x[0] == "amount" else x for x in t], snp05.ZapError.AMOUNT),
        (lambda t: [["amount", "１"] if x[0] == "amount" else x for x in t], snp05.ZapError.AMOUNT),
        (lambda t: t + [["amount", "1"]], snp05.ZapError.AMOUNT),
        (lambda t: [["relays"] if x[0] == "relays" else x for x in t], snp05.ZapError.RELAYS),
        (lambda t: [["relays", "https://r.example"] if x[0] == "relays" else x for x in t], snp05.ZapError.RELAYS),
        (lambda t: [["relays"] + ["wss://r%d.example" % i for i in range(17)] if x[0] == "relays" else x for x in t], snp05.ZapError.RELAYS),
        (lambda t: t + [["e", "a\x01b"]], snp05.ZapError.CANONICAL),
    ],
)
def test_parse_zap_request_refusals(mut, reason):
    ev = sign_event(BOB, 9734, mut([["p", PAYEE], ["amount", "21000"], ["relays", "wss://r.example"]]), "", NOW)
    with pytest.raises(snp05.ZapError) as e:
        snp05.parse_zap_request(ev)
    assert e.value.reason == reason


def test_parse_zap_request_ok_and_forged():
    ev = zap(tags=(("settles", "ab" * 32, "21000"),))
    z = snp05.parse_zap_request(ev)
    assert (z.payee, z.amount_msat, z.relays, z.tags) == (PAYEE, 21000, ("wss://r.example",), (("settles", "ab" * 32, "21000"),))
    assert snp05.parse_zap_request(zap(amount=snp05.MAX_ZAP_MSAT)).amount_msat == snp05.MAX_ZAP_MSAT  # P3F13-1: the most
    for big in (snp05.MAX_ZAP_MSAT + 1, 2**63, 10**20 - 1, 10**20):  # one past, 2^63, 20 nines, 21 digits
        with pytest.raises(snp05.ZapError) as e:
            snp05.ZapRequest(PAYEE, big, ("wss://r.example",), (), NOW).sign(BOB)
        assert e.value.reason == snp05.ZapError.AMOUNT
    forged = Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content, ev.id, "00" * 64)
    with pytest.raises(snp05.ZapError) as e:
        snp05.parse_zap_request(forged)
    assert e.value.reason == snp05.ZapError.NOT_SIGNED
    with pytest.raises(snp05.ZapError):
        snp05.parse_zap_request(Event(ev.pubkey, ev.created_at, 9735, ev.tags, ev.content, ev.id, ev.sig))
    assert snp05.ZapRequest(PAYEE, 1, ("wss://r.example",)).event().pubkey == ""
    with pytest.raises(TypeError):
        snp05.ZapRequest(PAYEE, 1.0)
    with pytest.raises(TypeError):
        snp05.ZapRequest(PAYEE, True)


def test_zap_relays():
    payee = ["wss://a.example", "wss://b.example"]
    assert snp05.zap_relays(payee, ["wss://b.example", "wss://c.example"]) == payee + ["wss://c.example"]
    assert len(snp05.zap_relays(["wss://p%d.example" % i for i in range(8)], ["wss://q%d.example" % i for i in range(8)])) == 16
    for p, q in ((["wss://p%d.example" % i for i in range(9)], []), (payee, ["wss://q%d.example" % i for i in range(9)]),
                 (["https://a.example"], []), (payee, ["ws://x.example"])):
        with pytest.raises(snp05.ZapRelaysError):
            snp05.zap_relays(p, q)


SERVER = snp05.LnurlPay(1000, 10**11, True, PAYEE)  # P3F9-2: the zap request's p is the server's nostrPubkey
INV_HASH = "cd" * 32  # the invoice's payment hash


def invoice_for(ev, amount=21000, network="lnbc", h=None, payment_hash=INV_HASH):
    return snp05.Invoice(amount, snp05.description_hash(ev) if h is None else h, network, payment_hash)


def test_check_invoice_and_received():
    ev = zap()
    snp05.check_invoice(ev, SERVER, invoice_for(ev), "lnbc", None)
    cases = [
        (SERVER, invoice_for(ev, 21001), snp05.ZapError.INVOICE_AMOUNT),
        (SERVER, invoice_for(ev, 20999), snp05.ZapError.INVOICE_AMOUNT),
        (SERVER, invoice_for(ev, None), snp05.ZapError.INVOICE_AMOUNT),
        (SERVER, invoice_for(ev, 21000.0), snp05.ZapError.INVOICE_AMOUNT),  # float: never equal
        (SERVER, invoice_for(ev, True), snp05.ZapError.INVOICE_AMOUNT),
        (snp05.LnurlPay(21001, 10**11, True, PAYEE), invoice_for(ev), snp05.ZapError.INVOICE_RANGE),
        (snp05.LnurlPay(1000, 20999, True, PAYEE), invoice_for(ev), snp05.ZapError.INVOICE_RANGE),
        (snp05.LnurlPay(1000.0, 10**11, True, PAYEE), invoice_for(ev), snp05.ZapError.INVOICE_RANGE),
        (snp05.LnurlPay(None, None, True, PAYEE), invoice_for(ev), snp05.ZapError.INVOICE_RANGE),
        (SERVER, invoice_for(ev, h=b"\0" * 32), snp05.ZapError.INVOICE_HASH),
        (SERVER, invoice_for(ev, h=snp05.description_hash(ev).hex()), snp05.ZapError.INVOICE_HASH),  # str, not bytes
        (SERVER, invoice_for(ev, network="lntb"), snp05.ZapError.INVOICE_NETWORK),
        (SERVER, invoice_for(ev, network=""), snp05.ZapError.INVOICE_NETWORK),
        (snp05.LnurlPay(1000, 10**11, False, "ab" * 32), invoice_for(ev), snp05.ZapError.SERVER_NOSTR),
        (snp05.LnurlPay(1000, 10**11, "true", "ab" * 32), invoice_for(ev), snp05.ZapError.SERVER_NOSTR),
        (snp05.LnurlPay(1000, 10**11, 1, "ab" * 32), invoice_for(ev), snp05.ZapError.SERVER_NOSTR),
        (snp05.LnurlPay(1000, 10**11, True, "AB" * 32), invoice_for(ev), snp05.ZapError.SERVER_NOSTR),
    ]
    # P3F10-4: the request's p is the payee's, never compared with the server's nostrPubkey
    snp05.check_invoice(ev, snp05.LnurlPay(1000, 10**11, True, "ab" * 32), invoice_for(ev), "lnbc", None)
    for srv, inv, reason in cases:
        with pytest.raises(snp05.ZapError) as e:
            snp05.check_invoice(ev, srv, inv, "lnbc", None)
        assert e.value.reason == reason, (srv, inv)
    # a request re-serialized by a relay (another hash) is never paid
    other = snp05.Invoice(21000, hashlib.sha256(json.dumps(ev.to_dict()).encode()).digest(), "lnbc", INV_HASH)
    with pytest.raises(snp05.ZapError):
        snp05.check_invoice(ev, SERVER, other, "lnbc", None)
    # received: only the payee's own wallet's settled amount and hash
    h = snp05.description_hash(ev)
    z, excess = snp05.received(ev, snp05.Settled(21000, NOW, h, PH, 21000))
    assert z.amount_msat == 21000 and excess == 0 and z.signer == ev.pubkey
    assert snp05.received(ev, snp05.Settled(21000, NOW, h, PH, 21500))[1] == 500  # overpaid: the excess is held
    for s in (snp05.Settled(21001, NOW, h, PH, 21001), snp05.Settled(21000.0, NOW, h, PH, 21000),
              snp05.Settled(21000, NOW, b"\1" * 32, PH, 21000), snp05.Settled(21000, NOW, h.hex(), PH, 21000),
              snp05.Settled(21000, NOW, h, PH), snp05.Settled(21000, NOW, h, PH, 20999),
              snp05.Settled(21000, NOW, h, PH, 21000.0)):
        with pytest.raises(snp05.ZapError):
            snp05.received(ev, s)


PH = bytes(range(1, 33))  # a payment hash


@pytest.mark.parametrize("ph", [b"", bytes(32), b"\1" * 31, b"\1" * 33, ("01" * 32), None])
def test_received_needs_a_payment_hash(ph):
    """Attack (P3F-4): a settled payment the wallet reports without its payment hash — empty, all zero, not 32 bytes,
    hex text instead of bytes — cannot be told apart from another payment, so it never counts, whatever else holds."""
    ev = zap()
    with pytest.raises(snp05.ZapError) as e:
        snp05.received(ev, snp05.Settled(21000, NOW, snp05.description_hash(ev), ph))  # type: ignore[arg-type]
    assert e.value.reason == snp05.ZapError.PAYMENT_HASH


def test_payout_destination():
    """P3F11-5: the first lightning destination only — never a later one (a reader learns one server key per
    announcement version); a payee without one is held."""
    pay = snp03_pay(CAROL, [("lightning", "carol@ln.example"), ("lightning", "carol2@ln.example")])
    assert snp05.payout_destination(PAYEE, pay) == "carol@ln.example"
    assert snp05.payout_destination(pk(BOB).hex(), pay) is None  # another key's announcement
    assert snp05.payout_destination(PAYEE, None) is None


def snp03_pay(sk, dests):
    from sharenotelib import snp03

    tags = [["d", "lightning"]] + [["pay", m, d] for m, d in dests]
    return snp03.Pay.from_event(sign_event(sk, 31726, tags, "", NOW))


# ------------------------------------------------------------------------------------------------ P3: settling

R = ["%064x" % (i + 1) for i in range(80)]
OF = "%064x" % 0xF00  # the offer of the test ledgers' receipts: a payout zap names it in its one e tag (P3F10-5)


class D(NamedTuple):
    """A due period as the tests write it: its final part, its index and what the ledger owes for it (P3F9-4: the
    planner takes the msat from the ledger, never from the due list)."""

    receipt: str
    period: int
    msat: int

    def due(self):
        return snp05.Due(self.receipt, self.period)


SERVER_KEYS = frozenset({PAYEE, "ab" * 32})  # the payee's (and the ln: guest's) LNURL-pay server keys (P3F9-1)


class _DueLedger:
    """The ledger of a plan over ``owed`` alone: each due receipt the final part of its period, of one offer, owing
    its msat; a period not listed has no final part (so no run spans it, N2SF-27)."""

    def __init__(self, owed):
        self.refs = {d.receipt: snp05.ReceiptRef(OF, False, d.period, True) for d in owed}
        self.msat = {d.period: d.msat for d in owed}

    def issuer(self):
        return ISSUER_PK

    def server_key(self, key):
        return key in SERVER_KEYS

    def payee(self):
        return PAYEE

    def receipt(self, rid):
        return self.refs.get(rid)

    def all_final(self, s):
        return all(p in self.msat for p in range(s.from_, s.to + 1))

    def owed(self, s):
        return sum(m for p, m in self.msat.items() if s.from_ <= p <= s.to)


def plan(owed, sent=()):
    """:func:`snp05.plan_settles` over ``owed`` (:class:`D`) with the issuer's wallet payments ``sent`` (none by
    default)."""
    tags, rest, held, _ = snp05.plan_settles([d.due() for d in owed], list(sent), _DueLedger(owed), None, MAX_SENDABLE)
    assert held == []  # no period past MAX_SENDABLE on its own
    return tags, rest


def test_plan_settles_72_hourly():
    # P3F2M-5: the run with the most periods owed folds whole: 72 contiguous periods are one range tag
    owed = [D(R[i], i, 100) for i in range(72)]
    tags, rest = plan(owed)
    assert tags == [snp05.Settles(R[0], 72 * 100, R[71])] and rest == []
    assert plan(owed[:24]) == ([snp05.Settles(R[i], 100) for i in range(24)], [])
    assert plan([]) == ([], [])  # nothing owed is no error (P3F9-5)
    with pytest.raises(snp05.SettlesError):
        plan([D(R[0], 2, 1), D(R[1], 2, 1)])


@pytest.mark.parametrize(
    "tags, amount",
    [
        ([], 0),
        ([["settles", R[0], "1"]] * 2, 2),  # a receipt named twice
        ([["settles", R[0], "1", R[1]], ["settles", R[2], "1", R[3]]], 2),  # two ranges
        ([["settles", R[i], "1"] for i in range(25)], 25),
        ([["settles", R[0], "1"]], 2),  # sum != amount
        ([["settles", R[0], "01"]], 1),
        ([["settles", R[0], "1.0"]], 1),
        ([["settles", "AB" * 32, "1"]], 1),
        ([["settles", R[0], "1", "x"]], 1),
        ([["settles", R[0], "1"]], 1.0),  # a float amount never matches
        ([["settles", R[0], "1"]], None),
    ],
)
def test_parse_settles_refusals(tags, amount):
    with pytest.raises(snp05.SettlesError):
        snp05.parse_settles(tags, amount)


ISSUER_PK = pk(ISSUER).hex()  # the receipts' issuer: signs every payout zap request


class Ledger:
    """A payout judgement's ledger (receipts, owed msat). It holds no payments (P3F6-4): ``paid`` lists the periods an
    earlier issuer zap settled, which :func:`check_payout` turns into those zaps, judged first."""

    def __init__(self, refs, owed, pot_owed=0, paid=(), payee=PAYEE, not_final=(), issuer=ISSUER_PK, server_keys=SERVER_KEYS):
        self.refs, self.owed_p, self.pot_owed, self.paid_p = refs, owed, pot_owed, set(paid)
        self.payee_id, self.not_final, self.issuer_id, self.server_keys = payee, set(not_final), issuer, set(server_keys)

    def issuer(self):
        return self.issuer_id

    def server_key(self, key):
        return key in self.server_keys

    def payee(self):
        return self.payee_id

    def all_final(self, s):
        return not any(s.from_ <= p <= s.to for p in self.not_final)

    def receipt(self, rid):
        return self.refs.get(rid)

    def owed(self, s):
        return self.pot_owed if s.pot else sum(v for p, v in self.owed_p.items() if s.from_ <= p <= s.to)


class Payout(NamedTuple):
    """A good payout verdict as the tests compare it: the spans its good tags settle and the tags refused."""

    spans: tuple = ()
    refused: tuple = ()


def _earlier(led):
    """The issuer zaps that settled ``led.paid_p`` before (one single tag each, their receipts created at 0): through the period's
    final part, a final alias added when the ledger holds none."""
    out = []
    for p in sorted(led.paid_p):
        rid = next((k for k, r in led.refs.items() if not r.pot and r.final and r.period == p), None)
        if rid is None:
            rid = "%064x" % (0xA11A5000 + p)
            led.refs[rid] = snp05.ReceiptRef(next(r.offer for r in led.refs.values()), False, p, True)
        m = led.owed(snp05.Span("", False, p, p))
        out.append(snp05.ZapRequest(PAYEE, m, tags=(("payee", led.payee()), ("e", led.refs[rid].offer), ("settles", rid, str(m))),
                                    signer=led.issuer(), id="%064x" % p))
    return out


def paid_zap(z, rid, at, payment_hash=None, receipt_pubkey=None):
    """``z`` as one payment a reader holds (P3F7-4, P3F8-2): its zap receipt with id ``rid``, created at ``at``, signed
    by ``receipt_pubkey`` (by default the zap request's p, the LNURL server's key) and carrying ``payment_hash`` (by
    default one of its own: two receipts are two payments, one receipt held twice is one payment hash)."""
    if payment_hash is None:
        payment_hash = hashlib.sha256(f"{rid}:{at}:{z.id}".encode()).hexdigest()
    return snp05.PaidZap(z, payment_hash, rid, z.payee if receipt_pubkey is None else receipt_pubkey, at)


def paid(z, at=0, rid=None):
    """``z`` as one payment (P3F7-4): its zap receipt created at ``at``, with id ``rid`` (by default the request's id,
    or 64 zeros)."""
    return paid_zap(z, rid if rid is not None else (z.id or "0" * 64), at)


def judged(z, led):
    """``z``'s verdict from :func:`snp05.judge_payouts` over the earlier zaps of ``led.paid_p`` and ``z`` (its receipt
    created at 1, the earlier ones' at 0, so judged last whatever order the list has; the list is given reversed)."""
    pz = paid(z, 1)
    before = [paid(b) for b in _earlier(led)]
    for v in snp05.judge_payouts([pz, *reversed(before)], led):
        if v.paid is pz:
            return v
    raise AssertionError("no verdict for the zap")


def check_payout(z, led):
    """The judgement of one zap after the ledger's earlier ones, as (spans, refused); a zap-level refusal raised."""
    v = judged(z, led)
    if v.err is not None:
        raise v.err
    return Payout(v.spans, v.refused)


def ledger_for(n, msat=100, paid=(), finals=None):
    finals = set(range(n)) if finals is None else finals
    return Ledger({R[i]: snp05.ReceiptRef(OF, False, i, i in finals) for i in range(n)}, {i: msat for i in range(n)}, paid=paid)


def payout(tags, payee=PAYEE, signer=ISSUER_PK, offer=OF):
    ptags = ([] if payee is None else [["payee", payee]]) + ([] if offer is None else [["e", offer]])
    return snp05.ZapRequest(PAYEE, sum(int(t[2]) for t in tags), tags=tuple(map(tuple, ptags + tags)), signer=signer)


def _refused(*pairs):
    return tuple(snp05.TagRefusal(i, r) for i, r in pairs)


def test_check_payout():
    """The two levels (P3F5-4, P3F5O-2): a zap-level fault refuses the whole zap (SettlesError); a tag-level one
    refuses that tag alone (Payout.refused) and the others settle."""
    owed = [D(R[i], i, 100) for i in range(72)]
    z = payout([s.tag() for s in plan(owed)[0]])
    assert check_payout(z, ledger_for(72)) == Payout((snp05.Span(OF, False, 0, 71),))
    # any period of the range settled already: the range tag is paid, settles nothing
    assert check_payout(z, ledger_for(72, paid={30})) == Payout((), _refused((0, snp05.TAG_ALREADY_PAID)))
    # the range's msat off by one: amount
    assert check_payout(payout([["settles", R[0], "201", R[1]]]), ledger_for(2)).refused == _refused(
        (0, snp05.TAG_AMOUNT))
    # not a final part
    assert check_payout(payout([["settles", R[0], "100"]]), ledger_for(2, finals={1})).refused == _refused(
        (0, snp05.TAG_NOT_FINAL))
    # a single inside the range is cut out, so the range owes less: the range alone is refused (amount)
    po = check_payout(payout([["settles", R[0], "300", R[2]], ["settles", R[1], "100"]]), ledger_for(3))
    assert po == Payout((snp05.Span(OF, False, 1, 1),), _refused((0, snp05.TAG_AMOUNT)))
    assert check_payout(payout([["settles", R[0], "200", R[2]], ["settles", R[1], "100"]]), ledger_for(3)).spans == (
        snp05.Span(OF, False, 1, 1), snp05.Span(OF, False, 0, 0), snp05.Span(OF, False, 2, 2))
    with pytest.raises(snp05.SettlesError):  # a backwards range: zap level
        check_payout(payout([["settles", R[2], "300", R[0]]]), ledger_for(3))
    two = ledger_for(2)
    two.refs[R[1]] = snp05.ReceiptRef("other", False, 1, True)
    with pytest.raises(snp05.SettlesError):  # receipts of two offers: zap level
        check_payout(payout([["settles", R[0], "100"], ["settles", R[1], "100"]]), two)
    # an unknown receipt: that tag alone
    assert check_payout(payout([["settles", R[70], "100"]]), ledger_for(2)).refused == _refused(
        (0, snp05.TAG_UNKNOWN))
    huge = Ledger({R[0]: snp05.ReceiptRef(OF, False, 0, True), R[1]: snp05.ReceiptRef(OF, False, 2**40, True)},
                  {0: 1, 2**40: 1})
    assert check_payout(payout([["settles", R[0], "2", R[1]]]), huge).spans == (snp05.Span(OF, False, 0, 2**40),)  # no walk
    # P3F2M-6: a range end owing the payee nothing
    assert check_payout(payout([["settles", R[0], "0", R[1]]]), Ledger(huge.refs, {})).refused == _refused(
        (0, snp05.TAG_RANGE_END))
    pot = Ledger({R[0]: snp05.ReceiptRef(OF, True)}, {}, pot_owed=5)
    assert check_payout(payout([["settles", R[0], "5"]]), pot).spans == (snp05.Span(OF, True, 0, 0),)


def test_payout_tag_level_attacks():
    """P3F5-4 attacks (MON-01, COR-02, AUD-02): one good and one short tag — the good one settles, the short one is
    refused and its period stays open for a later zap; a crash retry naming a settled period says paid (before
    amount, so a retry with a changed amount still says paid); an unknown receipt beside a good tag blocks nothing;
    the reasons come in order unknown, not-final, range-end, paid, amount; <paid> sums the good tags only."""
    led = ledger_for(3)
    po = check_payout(payout([["settles", R[0], "100"], ["settles", R[1], "99"]]), led)
    assert po == Payout((snp05.Span(OF, False, 0, 0),), _refused((1, snp05.TAG_AMOUNT)))
    assert judged(payout([["settles", R[0], "100"], ["settles", R[1], "99"]]), led).paid_msat == 100  # the short tag adds nothing
    led.paid_p = {0}  # the good tag recorded; the short period 1 is still open
    assert check_payout(payout([["settles", R[1], "100"]]), led).spans == (snp05.Span(OF, False, 1, 1),)
    # the crash retry: period 0 again (even at another amount) is paid, never amount; period 2 is new and settles
    retry = check_payout(payout([["settles", R[0], "150"], ["settles", R[2], "100"]]), led)
    assert retry == Payout((snp05.Span(OF, False, 2, 2),), _refused((0, snp05.TAG_ALREADY_PAID)))
    # an unknown receipt beside a good tag
    po = check_payout(payout([["settles", "%064x" % 77, "5"], ["settles", R[2], "100"]]), led)
    assert po == Payout((snp05.Span(OF, False, 2, 2),), _refused((0, snp05.TAG_UNKNOWN)))
    # order: a non-final part that is also paid and short says not-final
    nf = ledger_for(2, paid={0}, finals={1})
    assert check_payout(payout([["settles", R[0], "1"]]), nf).refused == _refused((0, snp05.TAG_NOT_FINAL))
    # a range over a not-final period beside a good single: the single still settles
    led5 = Ledger(ledger_for(5).refs, {i: 100 for i in range(5)}, not_final={2})
    po = check_payout(payout([["settles", R[0], "100"], ["settles", R[1], "300", R[4]]]), led5)
    assert po == Payout((snp05.Span(OF, False, 0, 0),), _refused((1, snp05.TAG_NOT_FINAL)))
    # zap level still refuses the whole zap: a period named by two singles, a pot named twice
    with pytest.raises(snp05.SettlesError):
        check_payout(payout([["settles", R[1], "100"], ["settles", R[1], "100"]]), ledger_for(3))


@settings(max_examples=150, deadline=None)
@given(st.lists(st.integers(0, 10**6), min_size=1, max_size=80), st.integers(0, 3))
def test_property_plan_settles_round_trips(msats, gap):
    """Every plan of up to 80 owed periods (any gaps between them, some owing 0) is at most 24 tags, one range at most,
    passes check_payout against the ledger it came from, and pays every period owed something exactly once or leaves
    it for a later zap; a 0-msat period is never a single tag, a range end, or left over (P3F2M-5/6)."""
    periods = [i * (gap + 1) for i in range(len(msats))]
    owed = [D(R[i], p, m) for i, (p, m) in enumerate(zip(periods, msats))]
    if not any(msats):
        assert plan(owed) == ([], [])  # nothing owed something: no tag, no error (P3F9-5)
        return
    plan_, rest = plan(owed)
    tags = [s.tag() for s in plan_]
    assert len(tags) <= 24 and sum(len(t) == 4 for t in tags) <= 1
    by_receipt = {d.receipt: d for d in owed}
    for t in plan_:
        assert by_receipt[t.first].msat > 0 and (not t.is_range or by_receipt[t.last].msat > 0)
    assert all(by_receipt[d.receipt].msat > 0 for d in rest)
    led = Ledger({R[i]: snp05.ReceiptRef(OF, False, p, True) for i, p in enumerate(periods)}, dict(zip(periods, msats)))
    po = check_payout(payout(tags), led)
    assert po.refused == ()
    spans = po.spans
    covered = sorted(p for s in spans for p in periods if s.from_ <= p <= s.to)
    assert len(covered) == len(set(covered))
    owed_some = [d.period for d in owed if d.msat > 0]
    assert sorted(set(covered) & set(owed_some) | {d.period for d in rest}) == owed_some
    assert not set(covered) & {d.period for d in rest}
    # a range never spans a gap: every period between its ends is listed (contiguous)
    for t in plan_:
        if t.is_range:
            ps = [d.period for d in owed if t.first <= d.receipt <= t.last]
            assert ps == list(range(ps[0], ps[-1] + 1))


# ------------------------------------------------------------------------------------------------ P3 R1: settling attacks

OTHER = "ee" * 32


@pytest.mark.parametrize(
    "ptags",
    [
        [],  # no payee tag
        [["payee", OTHER]],  # another payee: a zap forged to look like this payee's payout
        [["payee", PAYEE], ["payee", PAYEE]],  # two, even the same
        [["payee", PAYEE], ["payee", OTHER]],
        [["payee"]],
        [["payee", ""]],
        [["payee", PAYEE.upper()]],  # not the ledger's identity byte for byte
        [["payee", "ln:" + PAYEE]],
    ],
)
def test_check_payout_payee_tag(ptags):
    """Attack (P3R1-AUD-07): a payout zap is checked against the ledger of exactly the payee its one payee tag names;
    no tag, two, another payee's, or a near miss is refused before any settles tag is read."""
    tags = [["settles", R[0], "100"]]
    z = snp05.ZapRequest(PAYEE, 100, tags=tuple(map(tuple, ptags + tags)), signer=ISSUER_PK)
    with pytest.raises(snp05.PayeeError):
        check_payout(z, ledger_for(2))
    assert check_payout(payout(tags), ledger_for(2)).spans == (snp05.Span(OF, False, 0, 0),)


def test_read_payee_count():
    assert snp05.read_payee([["payee", "ln:alice@x.example"], ["p", PAYEE]]) == "ln:alice@x.example"
    for tags in ([], [["payee"]], [["payee", ""]], [["payee", PAYEE], ["payee", PAYEE]]):
        with pytest.raises(snp05.PayeeError):
            snp05.read_payee(tags)


def test_check_payout_range_over_a_period_not_final():
    """Attack (P3R1-COR-03): a range settles every period between its ends, so it is refused when any of them has no
    final part published yet (a period still open would be closed at a guessed amount); the same range is accepted
    once every part is final."""
    tags = [["settles", R[0], "500", R[4]]]
    for nf in ({1}, {2}, {3}, {1, 3}):
        led = Ledger(ledger_for(5).refs, {i: 100 for i in range(5)}, not_final=nf)
        assert check_payout(payout(tags), led) == Payout((), _refused((0, snp05.TAG_NOT_FINAL)))
    # a period outside the range not final changes nothing
    led = Ledger(ledger_for(6).refs, {i: 100 for i in range(6)}, not_final={5})
    assert check_payout(payout(tags), led).spans == (snp05.Span(OF, False, 0, 4),)


def test_check_payout_receipt_ids_resolve_to_periods():
    """Attack (P3R1-AUD-08): paid-ness is per (offer, period, payee), never per receipt id — a part re-signed
    unchanged (another id, the same period) is the same period: naming both ids pays the period twice and is refused,
    and naming the second after the first was paid is refused."""
    led = ledger_for(2)
    alias = "%064x" % 999
    led.refs[alias] = snp05.ReceiptRef(OF, False, 0, True)  # another id of period 0's final part
    with pytest.raises(snp05.SettlesError):  # one period named by two singles: zap level
        check_payout(payout([["settles", R[0], "100"], ["settles", alias, "100"]]), led)
    led.paid_p = {0}
    assert check_payout(payout([["settles", alias, "100"]]), led).refused == _refused((0, snp05.TAG_ALREADY_PAID))


def test_plan_settles_contiguous_runs():
    """P3R1-COR-03, P3F2M-5: past 24 owed periods one range folds the contiguous run with the most periods owed (the
    oldest on a tie), whole; a gap (a period paid, or not final) is never inside a range, and what does not fit is
    left for a later zap."""
    # 30 periods with a gap after the first 5: the longer run 10..34 folds, the first five follow one each
    periods = list(range(5)) + list(range(10, 35))
    owed = [D(R[i], p, 100) for i, p in enumerate(periods)]
    tags, rest = plan(owed)
    assert tags[0] == snp05.Settles(R[5], 2500, R[29]) and tags[1:] == [snp05.Settles(R[i], 100) for i in range(5)]
    assert rest == []
    # a tie: the oldest run folds
    tie = [D(R[i], p, 100) for i, p in enumerate(list(range(13)) + list(range(20, 33)))]
    assert plan(tie)[0][0] == snp05.Settles(R[0], 1300, R[12])
    # no run of two at the start (0, 2, 4, …): no range at all, the 24 oldest one each
    sparse = [D(R[i], 2 * i, 100) for i in range(30)]
    tags, rest = plan(sparse)
    assert all(not t.is_range for t in tags) and len(tags) == 24 and [d.period for d in rest] == [2 * i for i in range(24, 30)]
    # boundary: 24 owed is one tag each, 25 contiguous folds the two oldest
    assert plan(owed[5:29]) == ([snp05.Settles(d.receipt, 100) for d in owed[5:29]], [])
    tags, rest = plan(owed[5:30])
    assert tags == [snp05.Settles(R[5], 2500, R[29])] and rest == []
    # every planned zap passes check_payout against a ledger where only owed periods are final
    led = Ledger({R[i]: snp05.ReceiptRef(OF, False, p, True) for i, p in enumerate(periods)},
                 {p: 100 for p in periods}, not_final=set(range(5, 10)))
    plan_, _ = plan(owed)
    assert check_payout(payout([t.tag() for t in plan_]), led).refused == ()


@pytest.mark.parametrize(
    "tag, ok",
    [
        (["settles", R[0], "200", R[1]], True),
        (["settles", R[0], "200", R[1], "junk"], True),  # elements after the 4th are ignored
        (["settles", R[0], "200", R[1], R[2]], True),
        (["settles", R[0], "200", ""], False),  # a 4th element always makes a range: not an id, not in form
        (["settles", R[0], "200", "x"], False),
        (["settles", R[0], "200", "AB" * 32], False),
    ],
)
def test_settles_extension_rule(tag, ok):
    """SNP-05 §Settling (P3 R1 EXT-12): a 4th element is always a range's last id; a 5th and later are ignored."""
    if ok:
        [s] = snp05.parse_settles([tag], 200)
        assert s.is_range and s.last == R[1]
    else:
        with pytest.raises(snp05.SettlesError):
            snp05.parse_settles([tag], 200)


OFF = "%064x" % 0x191


def _ln_zap(periods, guest="alice@ln.example", payee=None, extra=(), signer=ISSUER_PK):
    tags = [["payee", payee if payee is not None else "ln:" + guest]] + [["e", periods[0].offer]] * bool(periods) \
        + [p.tag() for p in periods] + list(extra)
    return snp05.ZapRequest("ab" * 32, sum(p.msat for p in periods), tags=tuple(map(tuple, tags)), signer=signer)


class LnLedger:
    """An ln: payout judgement's ledger: the issuer's periods owed. ``paid`` lists the (offer, start) an earlier issuer
    zap paid, which :func:`check_ln` turns into those zaps, judged first (P3F6-4)."""

    def __init__(self, owed, paid=(), issuer=ISSUER_PK, server_keys=SERVER_KEYS):
        self.owed_p, self.paid_p, self.issuer_id, self.server_keys = owed, set(paid), issuer, set(server_keys)

    def issuer(self):
        return self.issuer_id

    def server_key(self, key):
        return key in self.server_keys

    def period(self, offer, start):
        """The ended period starting at ``start``: ``(end, msat)``, or None."""
        return self.owed_p.get((offer, start))

    def period_end(self, offer, start):
        """The end of the ended period starting at ``start`` (N2SF-25), or None."""
        o = self.owed_p.get((offer, start))
        return None if o is None else o[0]

    def owed(self, offer, start, end):
        """The pay over ``[start, end)`` of consecutive ended periods (N2SF-17), walked over the listed periods (a
        test ledger; a real one answers by grid arithmetic). A pay that is not an int is returned as it is."""
        total, s = 0, start
        while s < end:
            o = self.owed_p.get((offer, s))
            if o is None or o[0] <= s or o[0] > end:
                return None
            if not isinstance(o[1], int) or isinstance(o[1], bool):
                return o[1]
            total, s = total + o[1], o[0]
        return total if s == end and s > start else None


class LnPayout(NamedTuple):
    periods: tuple = ()
    refused: tuple = ()


def ln_judged(z, guest, led):
    """``z``'s verdict from :func:`snp05.judge_ln_payouts` after the zaps that paid ``led.paid_p`` (their receipts
    created at 0, ``z``'s at 1)."""
    pz = paid(z, 1)
    before = []
    for offer, start in sorted(led.paid_p):
        end, m = led.period(offer, start)
        before.append(dataclasses.replace(_ln_zap([snp05.LnPeriod(offer, start, end, m)], guest=guest),
                                          signer=led.issuer(), id="%064x" % start))
    for v in snp05.judge_ln_payouts([pz, *reversed([paid(b) for b in before])], guest, led):
        if v.paid is pz:
            return v
    raise AssertionError("no verdict for the zap")


def check_ln(z, guest, led):
    v = ln_judged(z, guest, led)
    if v.err is not None:
        raise v.err
    return LnPayout(v.periods, v.refused)


def test_ln_guest_payout():
    """P3R1-MON-04: an ln: guest's payout names its periods by ["period", offer, start, end, msat]; the issuer never
    pays a period twice — not after a crash between paying and recording, not on a retry."""
    ps = [snp05.LnPeriod(OFF, 1731000000, 1731003600, 1200), snp05.LnPeriod(OFF, 1731003600, 1731007200, 800)]
    z = snp05.ln_guest_zap("alice@ln.example", "ab" * 32, ps, ["wss://r.example"], NOW)
    assert z.amount_msat == 2000 and ("payee", "ln:alice@ln.example") in z.tags
    z = dataclasses.replace(z, signer=ISSUER_PK)  # as parse_zap_request reads it back from the issuer's signature
    owed = {(OFF, 1731000000): (1731003600, 1200), (OFF, 1731003600): (1731007200, 800)}
    assert check_ln(z, "alice@ln.example", LnLedger(owed)) == LnPayout(tuple(ps))
    # a period paid before (a retry after a crash): that tag is paid, the other period settles (P3F5-4)
    lp = check_ln(z, "alice@ln.example", LnLedger(owed, paid={(OFF, 1731003600)}))
    assert lp == LnPayout((ps[0],), (snp05.TagRefusal(1, snp05.TAG_ALREADY_PAID),))
    assert ln_judged(z, "alice@ln.example", LnLedger(owed, paid={(OFF, 1731003600)})).paid_msat == 1200
    # paid before and at another amount: paid, never amount
    short = dataclasses.replace(ps[1], msat=1)
    z2 = dataclasses.replace(_ln_zap([short]), signer=ISSUER_PK)
    assert check_ln(z2, "alice@ln.example", LnLedger(owed, paid={(OFF, 1731003600)})).refused == (
        snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),)
    # a short period repaid later at its full amount
    assert check_ln(z2, "alice@ln.example", LnLedger(owed)).refused == (
        snp05.TagRefusal(0, snp05.TAG_AMOUNT),)
    with pytest.raises(snp05.PayeeError):  # another guest
        check_ln(z, "mallory@ln.example", LnLedger(owed))


@pytest.mark.parametrize(
    "tags, amount",
    [
        ([["period", OFF, "0", "3600", "100"]] * 2, 200),  # (offer, start) twice
        ([["period", OFF, "0", "3600", "100"]], 101),  # not adding up
        ([["period", OFF, "0", "3600", "100"]], 0),
        ([["period", OFF, "0", "3600", "0"]], 0),  # a zero zap
        ([["period", OFF, "3600", "3600", "100"]], 100),  # ending at its start
        ([["period", OFF, "3601", "3600", "100"]], 100),
        ([["period", OFF, "0", str(2**53), "100"]], 100),  # end past 2^53 − 1
        ([["period", OFF, "00", "3600", "100"]], 100),
        ([["period", OFF, "0", "3600", "+100"]], 100),
        ([["period", "AB" * 32, "0", "3600", "100"]], 100),
        ([["period", OFF, "0", "3600"]], 100),
        ([["period", OFF, "0", "3600", "100"], ["settles", R[0], "100"]], 200),  # a settles tag beside
        ([], 0),
        ([["period", OFF, str(i * 10), str(i * 10 + 1), "1"] for i in range(25)], 25),  # 25 periods
        ([["period", OFF, "0", "3600", "100"]], None),
        ([["period", OFF, "0", "3600", "100"]], 100.0),
        ([["period", OFF, "0", "3600", "100"], ["period", "%064x" % 0x192, "0", "3600", "100"]], 200),  # two offers
    ],
)
def test_parse_ln_periods_refusals(tags, amount):
    with pytest.raises(snp05.SettlesError):
        snp05.parse_ln_periods(tags, amount)


def test_parse_ln_periods_bounds():
    e = [["e", OFF]]
    assert snp05.parse_ln_periods(e + [["period", OFF, str(2**53 - 2), str(2**53 - 1), "1", "ignored"]], 1)[0].end == 2**53 - 1
    assert len(snp05.parse_ln_periods(e + [["period", OFF, str(i * 10), str(i * 10 + 1), "1"] for i in range(24)], 24)) == 24


# ------------------------------------------------------------------------------------------------ P3 R1: PAR-06 harness


def _invoice_case():
    import json as _json
    import pathlib as _pl

    v = _json.loads((_pl.Path(__file__).parent / "vectors" / "snp05.json").read_text(),
                    parse_int=lambda s: int(s) if len(s) <= 4000 else s)  # P3R13-ATT-01: a 4400-digit receipt input
    return next(c for c in v["cases"] if c["kind"] == "check_invoice" and c["expect"]["pay"])


@pytest.mark.parametrize(
    "where, key, bad",
    [
        ("server", "min_sendable", "01000"),
        ("server", "min_sendable", "+1000"),
        ("server", "min_sendable", "1e3"),
        ("server", "min_sendable", ""),
        ("server", "min_sendable", 1000),  # a JSON number, not a decimal string
        ("server", "max_sendable", "1000000000.0"),
        ("server", "max_sendable", " 1000000000"),
        ("server", "max_sendable", "-1"),
        ("invoice", "amount", "021000"),
        ("invoice", "amount", "21000\n"),
        ("invoice", "amount", "٢١"),  # non-ASCII digits
        ("invoice", "description_hash", "FB0E95AFE1A11D49C8885534E33CA3389FD08B96D8CC133239CDBCB4CB902C56"),
        ("invoice", "description_hash", "fb0e95"),
        ("invoice", "description_hash", "zz" * 32),
    ],
)
def test_check_invoice_harness_inputs_canonical(where, key, bad):
    """P3 R1 PAR-06: the check_invoice harness inputs (the LNURL-pay server's sendables, the invoice's amount and
    description hash) are canonical decimals / 64 lowercase hex; anything else fails the file in every SDK's CLI,
    never read leniently into a passing case."""
    from sharenotelib.vectors_p3 import snp05 as v5

    c = _invoice_case()
    assert v5._check_invoice(c) == c["expect"]
    bad_case = {**c, where: {**c[where], key: bad}}
    with pytest.raises(ValueError):
        v5._check_invoice(bad_case)
