"""P3 R10 (P3F10-1…8, P3F10R-1…7): a receipt's bolt11 read by SNP-05's grammar alone (read_bolt11: its amount and its
one payment hash, never its signature, h or any other field); no lnurl tag; sig 128 lowercase hex on the receipt and
on the request inside its description (read by the strict event reader); p is the payee and the receipt signer is
judged against the ledger's server keys only; a payout's one e tag names its offer; the settled set is a chunked
sorted list. Attack tests, Python-specific ones marked."""
from __future__ import annotations

import dataclasses
import json
import random
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import bolt11fx as B
from sharenotelib import snp05
from test_p3r8 import H, _due, _sent
from test_p3r9 import RELAYS, SERVER, STRANGER, desc_of, reads, receipt, request
from test_snp05 import OF, OFF, ISSUER_PK, PAYEE, R, Ledger, LnLedger, ledger_for, paid_zap, payout

from conftest import ISSUER, NOW

P = b"\x11" * 32  # the default invoice's payment hash

MAX_SENDABLE = snp05.MAX_ZAP_MSAT  # the payee server takes any zap (P3R14-MON-01)


def rb(s):
    return snp05.read_bolt11(s)


def amount(hrp):
    b = rb(B.invoice(hrp))
    return None if b is None else b.amount_msat


# ------------------------------------------------------------------------------------------------ bolt11 grammar (P3F10-2)


def test_reads_the_amount_and_the_one_payment_hash():
    b = rb(B.invoice())
    assert b == snp05.Bolt11(100_000, P.hex())
    assert rb(B.invoice("lnbc")) == snp05.Bolt11(None, P.hex())  # no amount: reads alone (its receipt does not)
    assert rb(B.invoice(payment_hash=bytes(range(32)))).payment_hash == bytes(range(32)).hex()


@pytest.mark.parametrize("hrp, msat", [
    ("lnbc1", 10**11), ("lnbc2m", 2 * 10**8), ("lnbc3u", 300_000), ("lnbc4n", 400), ("lnbc50p", 5),
    ("lnbc0u", 0),
    ("lntb1u", 100_000), ("lnbcrt1u", 100_000), ("lnzzzzzzzz1u", 100_000),  # any currency of a–z
    ("lnbcm", None),  # currency "bcm", no amount: a multiplier needs digits
    ("lnbc9223372036854775800p", snp05.MAX_ZAP_MSAT), ("lnbc922337203685477580", None),
])
def test_amounts(hrp, msat):
    b = rb(B.invoice(hrp))
    if hrp == "lnbc922337203685477580":
        assert b is None  # × 10^11: past the cap
        return
    assert b is not None and b.amount_msat == msat


@pytest.mark.parametrize("hrp", [
    "ln1u",  # no currency
    "lnBC1u", "LNBC1U",  # upper case
    "lnbc1x", "lnbc1mm", "lnbc1m1",  # no multiplier / not one character
    "lnbc15p",  # pico not ending in 0
    "lnbc9223372036854775810p",  # one msat past the cap
    "lnbc9223372036854775811m",
    "xnbc1u", "lbc1u", "l", "ln",
    "lnbc-1u", "lnbc+1u", "lnbc1.0u", "lnbc 1u",
    "lnbc0001u", "lnbc01n",  # leading zeros no longer read (P3F11-1 reverses P3F10R-2 c)
])
def test_hrp_refusals(hrp):
    assert rb(B.invoice(hrp)) is None


def test_unicode_digits_and_letters_python_specific():
    """str.isdigit / isalpha / int() accept non-ASCII digits and letters; the grammar is ASCII only (Python-specific:
    Go and JS compare bytes)."""
    for hrp in ("lnbc١u", "lnbc１u", "lnéb1u", "lnbc1µ"):
        s = B.invoice("lnbc1u")
        assert rb(s.replace("lnbc1u", hrp, 1)) is None, hrp
    assert rb(B.invoice("lnbc1u").replace("q", "q́", 1)) is None


def test_checksum_case_and_length():
    s = B.invoice()
    assert rb(B.invoice(const=B.BECH32M)) is None  # bech32m does not read
    assert rb(s[:-1] + ("q" if s[-1] != "q" else "p")) is None
    assert rb(s.upper()) is None  # SNP-05: lowercase only
    assert rb(s[:10] + s[10:].upper()) is None
    assert rb("lightning:" + s) is None and rb(" " + s) is None and rb(s + " ") is None
    pad = [B.field("m", [1] * 1023)] * 7
    long = B.invoice(extra=pad)
    assert len(long) > snp05.MAX_BOLT11 and rb(long) is None
    # exactly at the cap: shrink an m field's data until the string is 7089 characters
    for k in range(1023, 0, -1):
        t = B.invoice(extra=pad[:6] + [B.field("m", [1] * k)])
        if len(t) <= snp05.MAX_BOLT11:
            break
    over = B.invoice(extra=pad[:6] + [B.field("m", [1] * (k + 1))])
    assert len(t) == snp05.MAX_BOLT11 and rb(t) is not None and len(over) == snp05.MAX_BOLT11 + 1 and rb(over) is None
    assert rb("") is None and rb("1") is None and rb("ln1qqqqqq") is None


@pytest.mark.parametrize("v", [None, 5, b"lnbc1u", ["lnbc1u"]])
def test_not_a_str_python_specific(v):
    assert rb(v) is None


def test_data_part_rules():
    p, s_, h = B.field("p", B.to_words(P)), B.field("s", B.to_words(b"\x33" * 32)), B.field("h", B.to_words(b"\x22" * 32))
    assert rb(B.invoice(fields=[p])) is not None  # only p
    assert rb(B.invoice(fields=[s_, h])) is None  # no p
    assert rb(B.invoice(fields=[p, B.field("p", B.to_words(b"\x44" * 32))])) is None  # two p
    assert rb(B.invoice(fields=[B.field("p", B.to_words(P)[:51])])) is None  # 51 characters
    assert rb(B.invoice(fields=[B.field("p", B.to_words(P) + [0])])) is None  # 53 characters
    last = B.to_words(P)
    assert rb(B.invoice(fields=[B.field("p", last[:-1] + [last[-1] | 1])])) is None  # its last 4 bits not 0
    assert rb(B.invoice(fields=[p, [B.CHARSET.index("m"), 0]])) is None  # a field header cut short (2 words left)
    assert rb(B.invoice(fields=[p, [B.CHARSET.index("m")]])) is None  # 1 word left
    assert rb(B.invoice(fields=[p, [B.CHARSET.index("m"), 0, 5, 1, 1]])) is None  # data cut short
    assert rb(B.invoice(fields=[p], sig=[1] * 103)) is None  # the signature one word short: p's field misread
    assert rb(B.invoice(fields=[], sig=[])) is None
    assert rb(B.invoice(fields=[p], timestamp=0)) is not None


def test_nothing_else_is_read():
    """No signature, no h, no x, no feature bits, no other field: an invoice the grammar reads whatever they hold."""
    for kw in (
        dict(sig=[0] * 104), dict(sig=[31] * 104),
        dict(extra=[B.field("h", B.to_words(b"\x44" * 32))]),  # two h
        dict(extra=[B.field("d", B.to_words(b"\xff\xfe"))]),  # d not UTF-8
        dict(extra=[B.field("x", [31] * 40)]),  # an x past 64 bits
        dict(extra=[B.field("9", [1, 0, 0, 0, 0, 0, 0])]),  # an unknown even feature bit
        dict(extra=[B.field("f", [])]), dict(extra=[B.field("r", [1] * 7)]), dict(extra=[B.field("n", [0] * 53)]),
        dict(extra=[[B.CHARSET.index("m"), 0, 0]]),  # an empty field
        dict(description_hash=None),
    ):
        assert rb(B.invoice(**kw)) == snp05.Bolt11(100_000, P.hex()), kw


@settings(max_examples=80, deadline=None)
@given(st.binary(min_size=32, max_size=32), st.integers(1, snp05.MAX_ZAP_MSAT), st.lists(st.sampled_from("sdhxcfr9m"), max_size=4))
def test_round_trip_property(ph, msat, extra):
    inv = B.invoice(B.amount_hrp(msat), payment_hash=ph, extra=[B.field(t, [3] * 10) for t in extra])
    assert rb(inv) == snp05.Bolt11(msat, ph.hex())


@settings(max_examples=150, deadline=None)
@given(st.integers(0, 400), st.sampled_from("qpzry9x8gf2tvdw0s3jn54khce6mua7l1A"))
def test_one_character_mutations_never_raise(i, c):
    s = B.invoice()
    t = s[:i % len(s)] + c + s[i % len(s) + 1:]
    b = rb(t)
    assert b is None or (t == s and b.payment_hash == P.hex())


# ------------------------------------------------------------------------------------------------ the receipt (P3F10-1/2/3)


def test_receipt_reads_by_the_grammar():
    pz = snp05.read_zap_receipt(receipt())
    assert pz.payment_hash == P.hex() and pz.zap.amount_msat == 100_000
    req = request()
    # an invoice signed by no node, with h of other bytes and an x past 64 bits: still the payment it names
    inv = B.invoice("lnbc1u", sig=[0] * 104, description_hash=b"\x00" * 32, extra=[B.field("x", [31] * 40)])
    assert reads(receipt(req, inv=inv))
    assert not reads(receipt(req, inv=B.invoice("lnbc")))  # no amount: the receipt does not read
    assert not reads(receipt(req, inv=B.invoice("lnbc1u", const=B.BECH32M)))
    assert not reads(receipt(req, inv=B.invoice("lnbc1u").upper()))


@pytest.mark.parametrize("tag", [
    ("lnurl",), ("lnurl", ""), ("lnurl", "lnurl1dp68gurn8ghj7mrw9ejhsctdwpkx2tmvde6hymrs9askc6trv5xjxwy6"),
    ("lnurl", "alice@ln.example"), ("lnurl", "https://ln.example/p", "x"),
])
def test_any_lnurl_tag_is_refused(tag):
    """P3F10-1: no URL parser decides a payout — a request with any lnurl tag, valueless included, does not read."""
    assert not reads(receipt(request(extra=(tag,))))


def test_lnurl_on_the_receipt_itself_is_not_the_requests():
    assert reads(receipt(extra=[["lnurl", "x"]]))  # the rule is the zap request's tag


def test_sig_lowercase_on_the_receipt_and_the_request():
    ev = receipt()
    assert not reads(dataclasses.replace(ev, sig=ev.sig.upper()))
    assert not reads(dataclasses.replace(ev, sig=ev.sig[:10].upper() + ev.sig[10:]))
    req = request()
    desc = desc_of(req)
    up = desc.replace(req.sig, req.sig.upper())
    assert up != desc and not reads(receipt(req, desc=up))  # the request's sig re-cased inside the description


def test_description_read_by_the_strict_reader():
    req = request()
    d = desc_of(req)
    assert reads(receipt(req, desc=d))
    for o in (d[:-1] + ',"kind":9734}',  # a key twice: the strict reader refuses it, a plain JSON parse takes the last
              d.replace('"kind":9734', '"kind":9734.0'),
              d.replace('"kind":9734', '"Kind":9734'),
              d[:-1] + ',"extra":1}'):
        assert not reads(receipt(req, desc=o)), o
    # a description whose created_at is past 2^53 − 1 is no zap request
    o = json.loads(d)
    o["created_at"] = 2**53
    assert not reads(receipt(req, desc=json.dumps(o, separators=(",", ":"))))


# ------------------------------------------------------------------------------------------------ p is the payee (P3F10-4)


def test_check_invoice_does_not_compare_p_with_the_server_key():
    ev = snp05.ZapRequest(PAYEE, 21000, RELAYS, (), NOW, "").sign(ISSUER)
    inv = snp05.Invoice(21000, snp05.description_hash(ev), "lnbc", "cd" * 32)
    snp05.check_invoice(ev, snp05.LnurlPay(1000, 10**11, True, "ab" * 32), inv, "lnbc", None)
    assert not hasattr(snp05.ZapError, "SERVER_KEY")


def test_receipt_signer_is_judged_by_the_ledger_only():
    """The request's p is the payee's; the receipt counts when a server key the ledger holds signed it, whatever p."""
    z = dataclasses.replace(payout([["settles", R[0], "100"]]), payee="ee" * 32)
    for signer, reason in ((SERVER, None), ("ee" * 32, snp05.RECEIPT_SIGNER), (STRANGER, snp05.RECEIPT_SIGNER)):
        led = Ledger(ledger_for(1).refs, {0: 100}, server_keys=(SERVER,))
        [v] = snp05.judge_payouts([paid_zap(z, "%064x" % 1, 1, payment_hash=H[0], receipt_pubkey=signer)], led)
        assert (v.err.reason if v.err else None) == reason


# ------------------------------------------------------------------------------------------------ the e tag (P3F10-5)


def _judge(z, led=None):
    led = led or ledger_for(2)
    [v] = snp05.judge_payouts([paid_zap(z, "%064x" % 1, 1, payment_hash=H[0])], led)
    return v


@pytest.mark.parametrize("etags", [
    [], [["e"]], [["e", ""]], [["e", OF.upper()]], [["e", OF[:-1]]], [["e", OF], ["e", OF]], [["e", OF], ["e", "ab" * 32]],
    [["e", " " + OF[1:]]],
])
def test_payout_without_exactly_one_e_settles_nothing(etags):
    z = dataclasses.replace(payout([["settles", R[0], "100"]], offer=None))
    z = dataclasses.replace(z, tags=z.tags + tuple(map(tuple, etags)))
    v = _judge(z)
    assert isinstance(v.err, snp05.PayoutOfferError) and not v.ok and v.paid_msat == 0


def test_e_elements_after_the_value_are_ignored():
    z = payout([["settles", R[0], "100"]], offer=None)
    z = dataclasses.replace(z, tags=z.tags + (("e", OF, "wss://r.example", "root"),))
    assert _judge(z).ok and _judge(z).paid_msat == 100


def test_e_of_another_offer():
    other = "%064x" % 0xF01
    v = _judge(payout([["settles", R[0], "100"]], offer=other))  # a held receipt of another offer: zap level
    assert v.err is not None and not v.ok and v.paid_msat == 0
    # an e naming an offer of which the reader holds no receipt: every tag unknown
    v = _judge(payout([["settles", "%064x" % 0xDEAD, "100"]], offer=other))
    assert v.ok and v.refused == (snp05.TagRefusal(0, snp05.TAG_UNKNOWN),) and v.paid_msat == 0
    # a range whose end is of another offer than the e
    led = ledger_for(3)
    led.refs[R[2]] = snp05.ReceiptRef(other, False, 2, True)
    v = _judge(payout([["settles", R[0], "300", R[2]]]), led)
    assert v.err is not None and v.paid_msat == 0


def test_issuer_books_without_e():
    led = ledger_for(2)
    no_e = payout([["settles", R[0], "100"]], offer=None)
    for state in (snp05.SentState.PENDING, snp05.SentState.SETTLED):
        tags, rest, _, _ = snp05.plan_settles(_due(2), [snp05.Sent(no_e, H[0], state, 0)], led, None, MAX_SENDABLE)
        assert [t.tag() for t in tags] == [["settles", R[0], "100"], ["settles", R[1], "100"]] and rest == []
    # the same zap with its e: period 0 is named (pending) or paid (settled)
    for state in (snp05.SentState.PENDING, snp05.SentState.SETTLED):
        tags, _, _, _ = snp05.plan_settles(_due(2), [_sent([["settles", R[0], "100"]], H[0], state)], led, None, MAX_SENDABLE)
        assert [t.tag() for t in tags] == [["settles", R[1], "100"]]
    # a pending zap whose e names another offer than a receipt it settles names nothing
    other = payout([["settles", R[0], "100"]], offer="%064x" % 0xF01)
    tags, _, _, _ = snp05.plan_settles(_due(2), [snp05.Sent(other, H[0], snp05.SentState.PENDING, 0)], led, None, MAX_SENDABLE)
    assert len(tags) == 2


def test_ln_payout_e():
    p = snp05.LnPeriod(OFF, 0, 3600, 1200)
    owed = {(OFF, 0): (3600, 1200)}
    z = dataclasses.replace(snp05.ln_guest_zap("alice@ln.example", "ab" * 32, [p], RELAYS, 0), signer=ISSUER_PK, id="%064x" % 7)
    assert ("e", OFF) in z.tags
    [v] = snp05.judge_ln_payouts([paid_zap(z, "%064x" % 1, 1)], "alice@ln.example", LnLedger(owed))
    assert v.ok and v.paid_msat == 1200
    base = tuple(t for t in z.tags if t[0] != "e")
    for etags in ((), (("e", "%064x" % 0xF01),), (("e", OFF), ("e", OFF)), (("e", "AB" * 32),), (("e",),)):
        bad = dataclasses.replace(z, tags=base + etags)
        [v] = snp05.judge_ln_payouts([paid_zap(bad, "%064x" % 1, 1)], "alice@ln.example", LnLedger(owed))
        assert isinstance(v.err, snp05.SettlesError) and v.paid_msat == 0, etags
    with pytest.raises(snp05.PayoutOfferError):
        snp05.parse_ln_periods([p.tag()], 1200)
    # an iterator of tags is read once (Python-specific): parse_ln_periods walks the tags twice
    assert snp05.parse_ln_periods(iter([("e", OFF), tuple(p.tag())]), 1200) == [p]


def test_payout_zap_builder():
    st_ = [snp05.Settles(R[0], 100), snp05.Settles(R[1], 200, R[2])]
    z = snp05.payout_zap(PAYEE, OF, st_, RELAYS, NOW)
    assert z.payee == PAYEE and z.amount_msat == 300 and z.relays == RELAYS and z.created_at == NOW
    assert z.tags == (("payee", PAYEE), ("e", OF), ("settles", R[0], "100"), ("settles", R[1], "200", R[2]))
    ev = z.sign(ISSUER)
    zz = snp05.parse_zap_request(ev)
    led = Ledger({R[i]: snp05.ReceiptRef(OF, False, i, True) for i in range(3)}, {0: 100, 1: 100, 2: 100})
    [v] = snp05.judge_payouts([paid_zap(zz, "%064x" % 1, 1, receipt_pubkey=PAYEE)], led)
    assert v.ok and v.paid_msat == 300
    for payee in (PAYEE.upper(), "ln:alice@ln.example", ""):  # P3F11P-7 (UX-L01): a bad payee is PayeeError
        with pytest.raises(snp05.PayeeError):
            snp05.payout_zap(payee, OF, st_, RELAYS, NOW)
    for offer in (OF.upper(), ""):
        with pytest.raises(snp05.PayoutOfferError):
            snp05.payout_zap(PAYEE, offer, st_, RELAYS, NOW)
    with pytest.raises(snp05.SettlesError):
        snp05.payout_zap(PAYEE, OF, [], RELAYS, NOW)
    with pytest.raises(snp05.SettlesError):
        snp05.payout_zap(PAYEE, OF, [snp05.Settles(R[0], 1.0)], RELAYS, NOW)  # Python-specific: not an int


def test_read_then_judge_end_to_end():
    """A reader's <paid> from receipts: the server's receipt of a payout carrying its e counts."""
    z = snp05.payout_zap(PAYEE, OF, [snp05.Settles(R[0], 100_000)], RELAYS, NOW)
    req = z.sign(ISSUER)
    pz = snp05.read_zap_receipt(receipt(req))
    led = Ledger({R[0]: snp05.ReceiptRef(OF, False, 0, True)}, {0: 100_000}, server_keys=(SERVER,))
    [v] = snp05.judge_payouts([pz], led)
    assert v.ok and v.paid_msat == 100_000


# ------------------------------------------------------------------------------------------------ settled set (P3F10-6)


def test_span_set_matches_a_plain_list():
    rng = random.Random(10)
    for _ in range(3):
        s = snp05._Settled()
        plain = []
        used = set()
        for round_ in range(3000):
            a = rng.randrange(0, 20000)
            b = a + rng.randrange(0, 3)
            sp = snp05.Span(OF, False, a, b)
            want = any(x.from_ <= b and a <= x.to for x in plain)
            assert s.has(sp) == want
            if not want and not any(p in used for p in range(a, b + 1)):
                s.add(sp)
                plain.append(sp)
                used.update(range(a, b + 1))
        xs = s.spans[OF]
        assert all(0 < len(blk) <= snp05._SPAN_BLOCK for blk in xs.blocks) and len(xs.blocks) > 1
        flat = [x for blk in xs.blocks for x in blk]
        assert flat == sorted(plain, key=lambda x: x.from_)
        assert xs.lasts == [blk[-1].to for blk in xs.blocks] and xs.tos == [[x.to for x in blk] for blk in xs.blocks]
    assert not snp05._Settled().has(snp05.Span("none", False, 1, 1))


def test_disjoint_merges_into_blocks():
    spans = [snp05.Span(OF, False, i, i) for i in range(0, 3000, 2)] + [snp05.Span(OF, False, 1, 1)]
    s = snp05._Settled.disjoint(spans)
    flat = [x for blk in s.spans[OF].blocks for x in blk]
    assert flat[0] == snp05.Span(OF, False, 0, 2) and len(flat) == 1499
    assert s.has(snp05.Span(OF, False, 2998, 2998)) and not s.has(snp05.Span(OF, False, 2999, 2999))


class _Hourly:
    def __init__(self, n):
        self.refs = {"%064x" % (0x40000 + i): snp05.ReceiptRef(OF, False, i, True) for i in range(n)}

    def issuer(self):
        return ISSUER_PK

    def server_key(self, key):
        return True

    def payee(self):
        return PAYEE

    def all_final(self, s):
        return True

    def receipt(self, rid):
        return self.refs.get(rid)

    def owed(self, s):
        return 0 if s.pot else 100 * (s.to - s.from_ + 1)


def test_judge_payouts_newest_first_doubling():
    """P3F10-6 (P3R10-LAT-02): every payment settles a period older than all before it (each insert at the front):
    doubling n from 40 000 to 80 000 must not quadruple the time; the best of three runs of each size is compared."""
    def best(n):
        led = _Hourly(n)
        ps = [paid_zap(payout([["settles", "%064x" % (0x40000 + k), "100"]]), "%064x" % k, 1000 + n - 1 - k,
                       payment_hash="%064x" % (0x900000 + k)) for k in range(n)]
        b = float("inf")
        for _ in range(3):
            t = time.perf_counter()
            vs = snp05.judge_payouts(ps, led)
            b = min(b, time.perf_counter() - t)
            assert all(v.ok and not v.refused and v.spans[0].from_ == n - 1 - i for i, v in enumerate(vs))
        return b
    small, large = best(40_000), best(80_000)
    assert large / small <= 3.2, (small, large)

