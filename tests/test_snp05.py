"""SNP-05: receipts, the audit, equivocation, destination requests and the BOLT11 exact-amount rule."""
import dataclasses

import pytest
from hypothesis import given, settings, strategies as st

from sharenotelib import giftwrap, snp01, snp04, snp05
from sharenotelib.nostr import Event, sign_event
from sharenotelib.snp01 import NoteKey, Record, ZBit
from sharenotelib.snp04 import Offer, Reward
from sharenotelib.snp05 import Finding, MalformedReceipt, Receipt

from conftest import ALICE, BOB, CAROL, ISSUER, NOW, pk, vector

V = vector("snp05.json")
OFFER = Offer.from_event(Event.from_dict(V["offer"]))
NOTES = [bytes.fromhex(n) for n in V["relay_notes"]]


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
    a, b = (Event.from_dict(x) for x in c["receipts"])
    assert snp05.equivocates(a, b, OFFER) is c["equivocation"]
    ra, rb = (Receipt.from_event(x, OFFER) for x in (a, b))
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
    assert ev.id == c["receipt"]["id"] and r.tags()[-1] == ["closed", str(c["cutoff"])]
    assert Receipt.from_event(ev, OFFER).closed == c["cutoff"] == snp05.cutoff(OFFER, r)
    with pytest.raises(snp05.SharenoteError):
        snp05.build_receipt(OFFER, snp04.contributions(OFFER, NOTES), closed=snp05.MAX_CLOSED + 1)
    with_closes = Offer.from_event(Offer("sha256d", ZBit(8), ("wss://relay.example",), reward=Reward(1000, "sat"), closes=NOW).to_event(ISSUER, NOW))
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
    assert ev.id == full["id"]
    assert snp05.audit(OFFER, Receipt.from_event(ev, OFFER), NOTES).consistent


def test_equivocation_vector():
    e = V["equivocation"]
    a, b = (Event.from_dict(x) for x in e["receipts"])
    assert e["expect"] == "equivocated" and snp05.equivocates(a, b) and not snp05.equivocates(a, a)
    assert snp05.audit(OFFER, Receipt.from_event(b, OFFER), FOUND).labels() == e["second_receipt_alone"]


def test_destination_request_vector():
    d = V["destination_request"]
    req = d["request"]
    receipt_id = req["tags"][1][1]
    r = snp05.destination_request(ISSUER, pk(CAROL).hex(), receipt_id, 222, "sat", req["content"], req["created_at"])
    assert (r.pubkey, r.kind, [list(t) for t in r.tags], r.content, r.created_at) == (req["pubkey"], 14, req["tags"], req["content"], req["created_at"])
    dr = snp05.DestinationRequest.from_rumor(r)
    assert dr.msat == d["owed_msat"] == 222000
    for c in d["invoices"]:
        assert (snp05.hrp_amount_msat(c["hrp"]) == d["owed_msat"]) is c["pay"], c["case"]


# ------------------------------------------------------------------------------------------------ malformed


def receipt_ev(tags, sk=ISSUER, content=""):
    return sign_event(sk, 1727, tags, content, NOW)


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
        ([t for t in GOOD if t[0] != "pay"], ISSUER, "", "no pay"),
        ([t for t in GOOD if t[0] != "n"], ISSUER, "", "no n"),
        (GOOD + [["pay", "zz", "1", "1", "00" * 32]], ISSUER, "", "identity"),
        (GOOD + [["pay", "00" * 32, "1", "1", "00" * 32]], ISSUER, "", "identity"),
        (GOOD + [["pay", pk(ISSUER).hex(), "01", "1", "00" * 32]], ISSUER, "", "form"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "0", "00" * 32]], ISSUER, "", "form"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "1", "AB" * 32]], ISSUER, "", "form"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "1"]], ISSUER, "", "needs"),
        (GOOD + [GOOD[2]], ISSUER, "", "share"),
        (GOOD + [["pay", pk(ISSUER).hex(), "1", "1", GOOD[2][4]]], ISSUER, "", "share"),
        (GOOD + [["n", "sha256d"]], ISSUER, "", "n is not"),
        (GOOD + [["n", "sha256d:" + "AB" * 32]], ISSUER, "", "n is not"),
    ],
)
def test_malformed(tags, sk, content, msg):
    with pytest.raises(MalformedReceipt, match=msg):
        Receipt.from_event(receipt_ev(tags, sk, content), OFFER)


def test_malformed_signature_kind_and_offer_without_reward():
    ev = Event.from_dict(V["receipts"][0]["receipt"])
    with pytest.raises(MalformedReceipt, match="signed"):
        Receipt.from_event(Event(ev.pubkey, ev.created_at, 1, ev.tags, "", ev.id, ev.sig), OFFER)
    no_reward = Offer.from_event(Offer("sha256d", ZBit(8), ("wss://relay.example",)).to_event(ISSUER, NOW))
    with pytest.raises(MalformedReceipt, match="no reward"):
        Receipt.from_event(ev, no_reward)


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
    base = Event.from_dict(V["receipts"][0]["receipt"])
    shuffled = receipt_ev(list(reversed(GOOD)))
    assert not snp05.equivocates(base, shuffled)  # same sets
    extra_elems = receipt_ev([t + ["x"] for t in GOOD])
    assert not snp05.equivocates(base, extra_elems)  # only the listed elements count
    other_offer = receipt_ev([["e", "11" * 32]] + GOOD[1:])
    assert not snp05.equivocates(base, other_offer)
    other_author = sign_event(BOB, 1727, GOOD[:-1], "", NOW)
    assert not snp05.equivocates(base, other_author)
    assert snp05.equivocates(base, receipt_ev(GOOD[:-1]))


def test_via_offer_audit():
    post = sign_event(CAROL, 1, [], "post", NOW)
    o = Offer.from_event(Offer("sha256d", ZBit(2), ("wss://r.example",), reward=Reward(10, "sat"), target=post.id, via=(7,)).to_event(ISSUER, NOW))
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


# ------------------------------------------------------------------------------------------------ invoices


def bech32_encode(hrp, data):
    cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    vals = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data
    pm = snp05._polymod(vals + [0] * 6) ^ 1
    return hrp + "1" + "".join(cs[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


@pytest.mark.parametrize(
    "hrp, network, msat",
    [
        ("lnbc2220n", "bc", 222000),
        ("lnbc2220000p", "bc", 222000),
        ("lnbc1m", "bc", 100_000_000),
        ("lnbc1", "bc", 100_000_000_000),
        ("lnbc25u", "bc", 2_500_000),
        ("lnbc1p", "bc", None),  # sub-millisatoshi
        ("lnbc", "bc", None),
        ("lnbc0n", "bc", None),
        ("lnbc01n", "bc", None),
        ("lnbcxn", "bc", None),
        ("lntb2220n", "bc", None),
        ("lntb2220n", "tb", 222000),
        ("lnbcrt2220n", "bc", None),
        ("lnbcrt2220n", "bcrt", 222000),
        ("bc2220n", "bc", None),
    ],
)
def test_hrp_amounts(hrp, network, msat):
    assert snp05.hrp_amount_msat(hrp, network) == msat


def test_full_invoice_and_checksum():
    inv = bech32_encode("lnbc2220n", [1, 2, 3, 4, 5, 6, 7, 8])
    assert snp05.invoice_hrp(inv) == "lnbc2220n" and snp05.invoice_amount_msat(inv) == 222000
    assert snp05.invoice_amount_msat(inv.upper()) == 222000
    assert snp05.invoice_amount_msat("lightning:" + inv) is None  # a URI, not a BOLT11 invoice (as go and js)
    broken = inv[:-1] + ("q" if inv[-1] != "q" else "p")
    assert snp05.invoice_hrp(broken) is None and snp05.invoice_amount_msat(broken) is None
    for bad in ("", "lnbc", "Lnbc1qqqqqqqq", "lnbc1b" + "q" * 6, "1qqqqqqq"):
        assert snp05.bech32_decode(bad) is None


def test_may_pay_invoice():
    receipt_id = "ab" * 32
    req_r = snp05.destination_request(ISSUER, pk(CAROL).hex(), receipt_id, 222, "sat", "please", NOW)
    req = snp05.DestinationRequest.from_rumor(req_r)
    good = bech32_encode("lnbc2220n", [0] * 10)
    ans = snp05.invoice_answer(CAROL, req, good, NOW + 1)
    assert ans.first("e") == req.id and ans.first("p") == pk(ISSUER).hex()
    assert snp05.may_pay_invoice(ans, req)
    assert not snp05.may_pay_invoice(ans, req, paid={req.id})  # never twice
    assert not snp05.may_pay_invoice(ans, req, paid={good})
    assert not snp05.may_pay_invoice(snp05.invoice_answer(BOB, req, good, NOW), req)  # not the identity asked
    assert not snp05.may_pay_invoice(snp05.invoice_answer(CAROL, req, bech32_encode("lnbc2230n", [0] * 10), NOW), req)
    assert not snp05.may_pay_invoice(snp05.invoice_answer(CAROL, req, bech32_encode("lntb2220n", [0] * 10), NOW), req)
    regtest = snp05.invoice_answer(CAROL, req, bech32_encode("lnbcrt2220n", [0] * 10), NOW)
    assert not snp05.may_pay_invoice(regtest, req)  # lnbcrt… is not on lnbc: the issuer's network only
    assert snp05.may_pay_invoice(regtest, req, network="bcrt")
    other = giftwrap.private_message(CAROL, [pk(ISSUER).hex()], good, NOW, [["e", "00" * 32]])
    assert not snp05.may_pay_invoice(other, req)
    # the full round trip over NIP-17 gift wraps
    w = giftwrap.wrap(ISSUER, req_r, pk(CAROL).hex(), NOW)
    assert snp05.DestinationRequest.from_rumor(giftwrap.unwrap(CAROL, w).rumor) == req


def test_destination_request_rules():
    with pytest.raises(snp05.SharenoteError):
        snp05.destination_request(ISSUER, pk(CAROL).hex(), "ab" * 32, 5, "usd", "", NOW)
    with pytest.raises(snp05.SharenoteError):
        snp05.destination_request(ISSUER, "x", "ab" * 32, 5, "sat", "", NOW)
    assert snp05.owed_msat(5, "msat") == 5
    bad = giftwrap.private_message(ISSUER, [pk(CAROL).hex()], "", NOW, [["e", "ab" * 32], ["amount", "5", "usd"]])
    with pytest.raises(snp05.SharenoteError):
        snp05.DestinationRequest.from_rumor(bad)
    with pytest.raises(snp05.SharenoteError):
        snp05.DestinationRequest.from_rumor(giftwrap.private_message(ISSUER, [pk(CAROL).hex()], "", NOW))
