"""P3 R6 fixes as attacks (P3F6-1…7): the SNP-09 caller proof's exact tags, the Pay destinations' host rule and
public addresses, payouts judged order-free by one pure function, the NIP-98 shape refusal, step 2 on the wire, the
frozen v1 receipt reasons, and block reports judged by one pure function (late backed like withheld, the later
receipt from the same server)."""
from __future__ import annotations

import dataclasses
import hashlib

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import _hostrule as hr
from sharenotelib import nostr, secp256k1, snp03, snp05, snp07, snp09
from sharenotelib.snp07 import pb
from test_snp05 import OF, ISSUER_PK, PAYEE, R, Ledger, LnLedger, ledger_for, paid_zap, payout
from test_snp07_receipts import NOW as RNOW
from test_snp07_receipts import (CLIENT, KEYS, NOT_LANDED, RK, URL, WS, _report, body, check, later_by)

from conftest import ALICE, BOB, NOW, pk

# ------------------------------------------------------------------------------------------------ SNP-09 (P3F6-1)

ORIGIN = "https://api.example"
TARGET = "/v1/chat?x=1"
RECS = [b"\x01" * 40]
SUM = hashlib.sha256(b"{}").hexdigest()
EMPTY = hashlib.sha256(b"").hexdigest()


def _call(tags, body=b"{}", sk=BOB, kind=27235):
    tags = [list(t) for t in tags] + [["sharenote", snp09.notes_digest(RECS)]]
    ev = nostr.sign_event(sk, kind, tags, "", NOW)
    return snp09.Call(nostr.authorization_header(ev, scheme=False), TARGET, "POST", NOW, body)


GOOD = [("u", ORIGIN + TARGET), ("method", "POST"), ("payload", SUM)]


def test_caller_proof_good():
    assert snp09.check_caller(_call(GOOD), ORIGIN, pk(BOB).hex(), RECS)
    # no body: no payload tag, or one of the empty body's hash (P3F6O-4)
    assert snp09.check_caller(_call(GOOD[:2], body=None), ORIGIN, pk(BOB).hex(), RECS)
    assert snp09.check_caller(_call(GOOD[:2] + [("payload", EMPTY)], body=None), ORIGIN, pk(BOB).hex(), RECS)


@pytest.mark.parametrize("tags, body", [
    (GOOD + [("u", ORIGIN + TARGET)], b"{}"),  # u twice, even the same
    (GOOD + [("u", ORIGIN + "/other")], b"{}"),  # a second u for another call: never first-wins
    ([("u", ORIGIN + "/other")] + GOOD, b"{}"),
    (GOOD + [("method", "POST")], b"{}"),  # method twice
    (GOOD + [("payload", SUM)], b"{}"),  # payload twice
    (GOOD + [("u",)], b"{}"),  # a u tag without a value still counts
    ([("u", ORIGIN + TARGET, "x"), *GOOD[1:]], b"{}"),  # three elements
    ([GOOD[0], ("method", "POST", "x"), GOOD[2]], b"{}"),
    ([GOOD[0], GOOD[1], ("payload", SUM, "x")], b"{}"),
    ([GOOD[0], GOOD[1], ("payload", SUM.upper())], b"{}"),  # byte for byte: no case folding
    ([GOOD[0], ("method", "post"), GOOD[2]], b"{}"),
    (GOOD[:2], b"{}"),  # a body without a payload
    (GOOD[:2] + [("payload", SUM)], None),  # no body: the payload must be the empty body's
    (GOOD[1:], b"{}"),  # no u
    ([GOOD[0], GOOD[2]], b"{}"),  # no method
    ([("u", "https://other.example" + TARGET), *GOOD[1:]], b"{}"),  # another service
])
def test_caller_proof_tag_attacks(tags, body):
    assert not snp09.check_caller(_call(tags, body), ORIGIN, pk(BOB).hex(), RECS)


def test_caller_tags_checked_before_nip98():
    """The tag shapes are refused even when the NIP-98 checks would pass on the first tag (no lenient reader)."""
    ev = nostr.sign_event(BOB, 27235, [list(t) for t in GOOD + [("u", ORIGIN + "/b")]], "", NOW)
    assert not snp09._caller_tags(ev, b"{}")
    assert snp09._caller_tags(nostr.sign_event(BOB, 27235, [list(t) for t in GOOD], "", NOW), b"{}")


# ------------------------------------------------------------------------------------------------ SNP-03 (P3F6-2)


@pytest.mark.parametrize("ip, public", [
    ("127.0.0.1", False), ("10.1.2.3", False), ("172.31.255.255", False), ("192.168.0.1", False),
    ("169.254.169.254", False), ("100.64.0.0", False), ("100.127.255.255", False), ("0.0.0.0", False),
    ("0.255.255.255", False), ("192.0.0.255", False), ("198.19.255.255", False), ("224.0.0.251", False),
    ("239.255.255.255", False), ("240.0.0.0", False), ("255.255.255.255", False),
    ("::", False), ("::1", False), ("fe80::1%eth0", False), ("fe80::1", False), ("fc00::", False),
    ("fdff:ffff::1", False), ("ff02::1", False), ("ff01::1", False), ("fec0::1", False),
    ("::ffff:10.0.0.1", False), ("::ffff:169.254.169.254", False), ("::10.0.0.1", False), ("::8.8.8.8", False),
    ("64:ff9b::a9fe:a9fe", False), ("64:ff9b::808:808", True), ("64:ff9b:1::808:808", False),
    ("2002:808:808::", False), ("2001:0:4136:e378::1", False),
    ("8.8.8.8", True), ("100.63.255.255", True), ("198.20.0.0", True), ("223.255.255.255", True),
    ("172.15.255.255", True), ("::ffff:8.8.8.8", True), ("2606:4700:4700::1111", True), ("2001:db9::1", True),
])
def test_public_addr(ip, public):
    assert snp03.public_addr(ip) is public


def test_public_addr_refuses_what_is_not_an_ip():
    """P3R7-PAR-04: text that is not an IP address is refused, never raised on."""
    for bad in ("localhost", "0x7f.1", "127.1", "1.2.3.04", "", "::1::", "[::1]", "1.2.3.4 "):
        assert snp03.public_addr(bad) is False


def _lnurl(url: str) -> str:
    return hr.bech32_encode("lnurl", url.encode("utf-8"))


@pytest.mark.parametrize("url, ok", [
    ("https://pay.example.com/p", True),
    ("https://pay.example.com:8443/p", True),  # a port
    ("https://pay.example.com/p?x=%2F", True),  # another escape
    ("https://192.0.2.1/p", False), ("https://[2001:db8::1]/p", False), ("https://localhost/p", False),
    ("https://localhost:8443/p", False), ("https://a.0x/p", False), ("https://a.0x7f/p", False),
    ("https://0x7f.1/p", False), ("https://example.123/p", False),
    ("https://pay.example.com/p?secret=x", False), ("https://pay.example.com/p?SeCrEt=x", False),
    ("https://pay.example.com/p?%73ecret=x", False), ("https://pay.example.com/p?%2573ecret=x", False),
    ("https://pay.example.com/p?%252573ecret=x", False), ("https://pay.example.com/p?secret%3Dx", False),
    ("https://pay.example.com/secret=x", False), ("https://pay.example.com/p?a=1&%53ECRET=x", False),
])
def test_lnurl_host_and_secret(url, ok):
    assert snp03.is_lightning_destination(_lnurl(url)) is ok


def test_lnurl_data_ascii_only():
    """P3R6-PAR-04: an LNURL whose data is not ASCII is no LNURL any reader takes alike."""
    assert snp03.decode_lnurl(_lnurl("https://pay.example.com/é")) is None
    assert snp03.decode_lnurl(hr.bech32_encode("lnurl", b"https://pay.example.com/\xff")) is None
    assert snp03.decode_lnurl(_lnurl("https://pay.example.com/e")) == "https://pay.example.com/e"


def test_lightning_address_320_bytes():
    dom = ".".join(["a" * 63] * 3) + ".com"  # 195 bytes
    name = "n" * (320 - 1 - len(dom))
    assert snp03.is_lightning_address(f"{name}@{dom}")
    assert not snp03.is_lightning_address(f"{name}n@{dom}")


def _pay(tags):
    return nostr.sign_event(ALICE, snp03.PAY_KIND, [["d", "lightning"], *tags], "", NOW)


def test_lightning_method_closed_to_its_two_forms():
    """P3R6-EXT-03: a BOLT12 offer or an LUD-17 URL under lightning makes the announcement not valid; under its own
    method name it is kept and skipped; LIGHTNING is another method (byte for byte)."""
    offer = "lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrc"
    for dest in (offer, "lnurlp://pay.example.com/p"):
        with pytest.raises(snp03.AnnouncementError):
            snp03.Pay.from_event(_pay([["pay", "lightning", dest]]))
    p = snp03.Pay.from_event(_pay([["pay", "bolt12", offer], ["pay", "LIGHTNING", "x"], ["pay", "Lightning", "y"]]))
    assert p.lightning() is None


# ------------------------------------------------------------------------------------------------ SNP-05 (P3F6-4)


def _z(tags, at, zid, signer=ISSUER_PK, payee_tag=PAYEE):
    """A payment of a payout zap whose receipt is created at ``at`` with id ``zid`` (P3F7-4: the payment order)."""
    z = payout(tags, payee=payee_tag, signer=signer)
    return paid_zap(dataclasses.replace(z, created_at=0, id=zid), zid, at)


def _shape(vs):
    return [(v.paid.receipt_id, v.ok, v.spans, v.refused, v.paid_msat) for v in vs]


def test_zap_request_id_set_by_the_parser():
    z = snp05.ZapRequest(PAYEE, 1000, ("wss://r.example",), (("e", "aa" * 32),), NOW)
    ev = z.sign(ALICE)
    assert snp05.parse_zap_request(ev).id == ev.id
    assert z.event().tags == ev.tags  # the id is never written


def test_judging_order_ignores_arrival():
    """A crash retry met before the payment it retries gives the same verdicts: the first payment settles, the later
    one's tag is already-paid (P3F6-4, P3F7-4)."""
    led = ledger_for(3)
    first = _z([["settles", R[0], "100"]], 10, "%064x" % 2)
    retry = _z([["settles", R[0], "100"], ["settles", R[1], "100"]], 20, "%064x" % 1)
    a = snp05.judge_payouts([first, retry], led)
    b = snp05.judge_payouts([retry, first], led)
    assert _shape(a) == _shape(b)
    assert [v.paid for v in a] == [first, retry]
    assert a[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),) and a[1].paid_msat == 100
    assert sum(v.paid_msat for v in a) == 200


def test_tie_breaks_on_the_receipt_id_then_one_receipt_held_twice():
    led = ledger_for(2)
    lo = _z([["settles", R[0], "100"]], 5, "%064x" % 1)
    hi = _z([["settles", R[0], "100"]], 5, "%064x" % 2)
    for order in ([lo, hi], [hi, lo]):
        v = snp05.judge_payouts(order, led)
        assert [x.paid for x in v] == [lo, hi] and v[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),)
    # one receipt held twice (one payment hash, P3F8-2): the second copy is not judged and adds nothing
    same = snp05.judge_payouts([lo, lo], led)
    assert same[0].ok and same[0].spans and isinstance(same[1].err, snp05.ReceiptError)
    assert same[1].err.reason == snp05.RECEIPT_DUPLICATE and sum(v.paid_msat for v in same) == 100


def test_stranger_zap_blocks_nothing_in_any_order():
    led = ledger_for(2)
    gift = _z([["settles", R[0], "1"]], 1, "%064x" % 1, signer=pk(BOB).hex())
    good = _z([["settles", R[0], "100"]], 2, "%064x" % 2)
    for order in ([gift, good], [good, gift]):
        v = {x.paid.receipt_id: x for x in snp05.judge_payouts(order, led)}
        assert isinstance(v[gift.receipt_id].err, snp05.PayoutSignerError) and v[gift.receipt_id].paid_msat == 0
        assert v[good.receipt_id].spans == (snp05.Span(OF, False, 0, 0),)


def test_single_through_a_non_final_part_names_nothing():
    """P3F6O-3 (COR-03, MON-03): a single through a part that is not final is refused not-final; it never counts as
    naming its period twice and is never cut out of a range."""
    led = ledger_for(3)
    led.refs["%064x" % 77] = snp05.ReceiptRef(OF, False, 1, False)  # a non-final part of period 1
    [v] = snp05.judge_payouts([_z([["settles", R[1], "100"], ["settles", "%064x" % 77, "5"]], 1, "a")], led)
    assert v.ok and v.spans == (snp05.Span(OF, False, 1, 1),) and v.refused == (snp05.TagRefusal(1, snp05.TAG_NOT_FINAL),)
    [v] = snp05.judge_payouts([_z([["settles", R[0], "300", R[2]], ["settles", "%064x" % 77, "5"]], 1, "a")], led)
    assert v.ok and v.spans == (snp05.Span(OF, False, 0, 2),) and v.refused == (snp05.TagRefusal(1, snp05.TAG_NOT_FINAL),)


def test_range_end_also_named_by_a_single_is_zap_level():
    """P3R6-AUD-03: a range end whose period a single names (through its final part) makes the whole zap invalid."""
    led = ledger_for(4)
    alias = "%064x" % 99
    led.refs[alias] = snp05.ReceiptRef(OF, False, 3, True)  # another id of period 3's final part
    for tags in ([["settles", R[0], "300", R[2]], ["settles", R[0], "100"]],
                 [["settles", R[1], "200", R[3]], ["settles", alias, "100"]]):
        [v] = snp05.judge_payouts([_z(tags, 1, "a")], led)
        assert isinstance(v.err, snp05.SettlesError) and v.paid_msat == 0 and v.spans == ()


def test_not_final_before_range_end():
    """P3R6-COR-05: an end not final, or a period inside not final, is refused not-final before range-end."""
    led = Ledger(ledger_for(4).refs, {0: 100, 1: 100, 2: 100, 3: 0}, not_final={2})
    [v] = snp05.judge_payouts([_z([["settles", R[0], "200", R[3]]], 1, "a")], led)
    assert v.refused == (snp05.TagRefusal(0, snp05.TAG_NOT_FINAL),)
    led = Ledger({R[0]: snp05.ReceiptRef(OF, False, 0, False), R[1]: snp05.ReceiptRef(OF, False, 1, True)}, {1: 5})
    [v] = snp05.judge_payouts([_z([["settles", R[0], "5", R[1]]], 1, "a")], led)
    assert v.refused == (snp05.TagRefusal(0, snp05.TAG_NOT_FINAL),)


def test_ln_judging_order_free():
    off = "%064x" % 0x191
    owed = {(off, 0): (3600, 1200), (off, 3600): (7200, 800)}
    p0, p1 = snp05.LnPeriod(off, 0, 3600, 1200), snp05.LnPeriod(off, 3600, 7200, 800)

    def zap(ps, at, zid):
        tags = [["payee", "ln:alice@ln.example"], ["e", off]] + [p.tag() for p in ps]
        return paid_zap(snp05.ZapRequest("ab" * 32, sum(p.msat for p in ps), tags=tuple(map(tuple, tags)),
                                              signer=ISSUER_PK, id=zid), zid, at)

    a, b = zap([p0], 1, "a"), zap([p0, p1], 2, "b")
    x = snp05.judge_ln_payouts([a, b], "alice@ln.example", LnLedger(owed))
    y = snp05.judge_ln_payouts([b, a], "alice@ln.example", LnLedger(owed))
    assert [(v.paid, v.periods, v.refused, v.paid_msat) for v in x] == [(v.paid, v.periods, v.refused, v.paid_msat) for v in y]
    assert x[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),) and sum(v.paid_msat for v in x) == 2000


@settings(max_examples=60, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 5), st.integers(0, 3), st.integers(0, 3), st.integers(0, 2)),
                min_size=1, max_size=5), st.randoms(use_true_random=False))
def test_property_judge_payouts_order_free(spec, rnd):
    """Any history of payout zaps, met in any order, gets the same verdicts and the same <paid>; no period is ever
    settled by two good tags."""
    led = ledger_for(4)
    zaps = []
    for k, (at, a, b, kind) in enumerate(spec):
        lo, hi = min(a, b), max(a, b)
        if kind == 0 or lo == hi:
            tags = [["settles", R[lo], "100"]]
        elif kind == 1:
            tags = [["settles", R[lo], str(100 * (hi - lo + 1)), R[hi]]]
        else:
            tags = [["settles", R[lo], "100"], ["settles", R[hi], "99"]]
        zaps.append(_z(tags, at, "%064x" % k))
    want = _shape(snp05.judge_payouts(zaps, led))
    for _ in range(3):
        rs = zaps[:]
        rnd.shuffle(rs)
        assert _shape(snp05.judge_payouts(rs, led)) == want
    covered = [p for _, ok, spans, _, _ in want if ok for s in spans for p in range(s.from_, s.to + 1)]
    assert len(covered) == len(set(covered))


def test_removed_incremental_api():
    """P3F6O-2: the incremental payout API is gone — no caller can feed zaps in its own order."""
    for name in ("check_payout", "check_ln_guest_payout", "paid_msat", "ln_paid_msat", "Payout", "LnPayout"):
        assert not hasattr(snp05, name), name


# ------------------------------------------------------------------------------------------------ SNP-07 auth (P3F6-6)


def _auth(tags, kind=27235, sk=CLIENT):
    return nostr.sign_event(sk, kind, tags, "", RNOW)


REQ = b"abc"
AGOOD = [("u", URL + WS), ("method", "POST"), ("payload", hashlib.sha256(REQ).hexdigest())]


def test_shape_before_signature_and_replay():
    """The shape is refused before the signature (a forged signature over a wrong kind is shape, not bad-sig) and
    before the replay window (an old event of the wrong shape is shape)."""
    ev = _auth(AGOOD, kind=1)
    ev = dataclasses.replace(ev, sig="00" * 64)
    _, r = check().verify(ev, WS, REQ)
    assert r.code == "auth-invalid" and r.metadata["why"] == "shape"
    old = nostr.sign_event(CLIENT, 27235, AGOOD + [("u", URL + WS)], "", RNOW - 7200)
    _, r = check().verify(old, WS, REQ)
    assert r.metadata["why"] == "shape"
    # a good shape with a broken signature stays bad-sig
    _, r = check().verify(dataclasses.replace(_auth(AGOOD), sig="00" * 64), WS, REQ)
    assert r.metadata["why"] == "bad-sig"
    assert check().verify(_auth(AGOOD), WS, REQ)[1] is None


# ------------------------------------------------------------------------------------------------ SNP-07 step 2 (P3F6-5)


@pytest.fixture(scope="module")
def fx() -> F.Fixture:
    return F.new()


@pytest.fixture(scope="module")
def block(fx) -> F.Block:
    return F.mine(fx)


def _raw(block, aux=None, **kw) -> bytes:
    m = pb.BlockSubmission()
    m.CopyFrom(block.submission)
    if aux is not None:
        del m.aux[:]
        m.aux.extend(aux)
    for k, v in kw.items():
        setattr(m, k, v)
    return snp07.submission_bytes(m)


def test_read_submission_head(fx, block):
    raw = _raw(block)
    h = snp07.read_submission_head(raw)
    m = block.submission
    assert h == snp07.SubmissionHead(m.template_id, m.group.encode(), m.token, m.announcement.encode(), len(m.aux))
    assert snp07.read_submission_head(raw + b"\x08\x01") is None  # not canonical: no head
    assert fx.template.admits(h) is None


def test_admits(fx, block):
    a = block.submission.aux[0]
    r = fx.template.admits(snp07.read_submission_head(_raw(block, aux=[a, a])))
    assert r.code == "block-malformed" and not r.signable
    r = fx.template.admits(snp07.read_submission_head(_raw(block, token=b"another token")))
    assert r.code == "template-unknown" and not r.signable
    r = fx.template.admits(snp07.read_submission_head(_raw(block, announcement="b" * 64)))
    assert r.code == "template-unknown"
    # one AuxCommit naming a chain the template lacks, in its place: admitted, the aux chain then fails its check
    other = pb.AuxCommit()
    other.CopyFrom(a)
    other.chain = "litecoin-regtest"
    assert fx.template.admits(snp07.read_submission_head(_raw(block, aux=[other]))) is None
    bc, r = snp07.check_block(fx.template, F.ALGORITHM, snp07.read_submission(_raw(block, aux=[other]))[0])
    assert r is None and [c.reason for c in bc.chains] == ["", "aux-root-mismatch"]


def test_read_submission_parses_only_what_step_2_admits(fx, block, monkeypatch):
    parsed = []
    real = snp07._block._decode_submission
    monkeypatch.setattr(snp07._block, "_decode_submission", lambda raw: parsed.append(raw) or real(raw))
    a = block.submission.aux[0]
    m, r = snp07.read_submission(_raw(block, aux=[a] * 5), fx.template.admits)
    assert m is None and r.code == "block-malformed" and parsed == []
    m, r = snp07.read_submission(_raw(block), fx.template.admits)
    assert r is None and m == block.submission and len(parsed) == 1
    seen = []
    m, r = snp07.read_submission(b"\xff" * 10, lambda h: seen.append(h))  # junk: step 1 refuses, admit never runs
    assert r.code == "block-malformed" and seen == [] and len(parsed) == 1


# ------------------------------------------------------------------------------------------------ SNP-07 reasons (P3F6-7)


def test_reason_codes_a_copy_and_the_v1_list_frozen():
    rc = snp07.reason_codes()
    rc.append("future-reason")
    assert "future-reason" not in snp07.reason_codes()
    b = body()
    b.chains[0].reason = "future-reason"
    with pytest.raises(snp07.ReceiptShapeError):
        snp07.receipt_bytes(b)
    assert not hasattr(snp07, "REASON_CODES")
    b.chains[0].reason, b.chains[0].state = "", 7  # past STATE_ORPHANED (6)
    with pytest.raises(snp07.ReceiptShapeError):
        snp07.receipt_bytes(b)


# ------------------------------------------------------------------------------------------------ SNP-07 reports (P3F6-3)


def _back(claim, **fields):
    c = pb.ChainResult(chain=F.PARENT, block=b"\x01" * 32, height=120, tip_height=119)
    for k, v in fields.items():
        setattr(c, k, v)
    return snp07.backs(c, claim)


@pytest.mark.parametrize("fields, backed", [
    ({"state": pb.STATE_PENDING}, True), ({"state": pb.STATE_ACCEPTED}, True),
    ({"state": pb.STATE_PENDING, "delivered": True}, True),
    ({"state": pb.STATE_STALE}, False), ({"state": pb.STATE_STALE, "reason": "not-delivered"}, False),
    ({"state": pb.STATE_MATURED}, False), ({"state": pb.STATE_ORPHANED}, False), ({"state": pb.STATE_REJECTED}, False),
    ({"state": pb.STATE_REJECTED, "reason": "node-rejected"}, False), ({"state": pb.STATE_UNSPECIFIED}, False),
    ({"state": pb.STATE_PENDING, "reason": "untracked"}, False),
    ({"state": pb.STATE_PENDING, "reason": "node-rejected"}, False),
    ({"state": pb.STATE_ACCEPTED, "reason": "untracked"}, False),
    ({"state": pb.STATE_ACCEPTED, "tip_height": 120}, False), ({"state": pb.STATE_PENDING, "tip_height": 118}, False),
])
def test_late_backed_exactly_like_withheld(fields, backed):
    assert _back("late", **fields) is backed
    assert _back("withheld", **fields) is backed


def _later_from(field, value):
    """A report whose later receipt is the same submission 5 s on, still pending, but with ``field`` changed — for
    receipt_pubkey signed by that other key, which no announcement lists."""
    first = snp07.decode_report_content(_report("withheld", delivered=False).content).receipt
    lb = pb.ReceiptBody()
    lb.CopyFrom(first.body)
    later_by()(lb)
    sk = RK
    if field == "receipt_pubkey":
        sk = F.key("another receipt key")
        value = secp256k1.xonly_public_key(sk)
    setattr(lb, field, value)
    return _report("withheld", receipt=first, delivered=False, later=snp07.sign_receipt(lb, sk, aux=bytes(32)))


def test_later_receipt_from_the_same_server():
    """P3R6-AUD-01, P3F7-7: a later receipt under another key does not show the block still held: the report is not
    valid (why report), before any key is looked up. instance_id is never matched (see test_p3r7)."""
    with pytest.raises(snp07.ReportError) as e:
        snp07.verify_block_report(_later_from("receipt_pubkey", None), KEYS)
    assert e.value.name == "report"
    assert snp07.verify_block_report(_later_from("journal_seq", 43), KEYS).claims[0].still_held


def _vr(digest: bytes, claim="withheld", state=pb.STATE_PENDING, delivered=False, held=True, block=b"\x01" * 32):
    c = snp07.ReportClaim("x", block, claim, state, delivered, held)
    return snp07.VerifiedReport((c,), digest, b"\x0a" * 32, "a" * 64, False)


def test_judge_evidence_and_rejudging():
    """One block: the strongest standing wins; among equals the lower receipt digest, then the lower claim value, is
    the evidence shown. A reorg (landed) takes an accusation back; an unknown view leaves it unverified."""
    hi = _vr(b"\x09" * 32, "withheld")
    lo = _vr(b"\x01" * 32, "late")
    NO = lambda ch, blk: snp07.Landed.NO  # noqa: E731
    YES = lambda ch, blk: snp07.Landed.YES  # noqa: E731
    for order in ([hi, lo], [lo, hi]):
        [b] = snp07.judge(order, NO)
        assert b.receipt_digest == b"\x01" * 32 and b.claim.claim == "late" and b.text == snp07.TEXT_LATE
        assert snp07.judge(order, YES)[0].standing is snp07.Standing.LANDED
        assert snp07.judge(order, None)[0].standing is snp07.Standing.UNVERIFIED
    same = [_vr(b"\x01" * 32, "withheld"), _vr(b"\x01" * 32, "late")]
    assert snp07.judge(same, NO)[0].claim.claim == "late" == snp07.judge(same[::-1], NO)[0].claim.claim
    # the stronger standing wins over a lower digest
    weak = _vr(b"\x00" * 32, "withheld", state=pb.STATE_ACCEPTED)
    assert snp07.judge([weak, hi], NO)[0].receipt_digest == b"\x09" * 32


@settings(max_examples=40, deadline=None)
@given(st.permutations(list(range(6))))
def test_judge_is_a_pure_function_of_the_set(perm):
    reps = [_vr(bytes([d]) * 32, c, s, dl, h, bytes([b]) * 32) for d, c, s, dl, h, b in [
        (3, "withheld", pb.STATE_PENDING, False, True, 1), (1, "late", pb.STATE_ACCEPTED, False, True, 1),
        (2, "withheld", pb.STATE_PENDING, True, True, 2), (2, "late", pb.STATE_PENDING, False, False, 2),
        (5, "false-refusal", pb.STATE_REJECTED, False, False, 3), (4, "withheld", pb.STATE_PENDING, False, True, 3)]]
    view = lambda ch, blk: snp07.Landed.NO  # noqa: E731
    assert snp07.judge([reps[i] for i in perm], view) == snp07.judge(reps, view)


def test_will_count_is_judge_of_the_signed_report():
    ev = _report("withheld", delivered=False, later=later_by())
    assert snp07.will_count(ev, KEYS, view=NOT_LANDED) == snp07.judge([snp07.verify_block_report(ev, KEYS)], NOT_LANDED)
    with pytest.raises(snp07.ReportError):
        snp07.will_count(dataclasses.replace(ev, sig="00" * 64), KEYS)


def test_max_report_branch_is_30():
    assert snp07.MAX_REPORT_BRANCH == 30 == snp07.MAX_SUBMISSION_BRANCH
    with pytest.raises(snp07.ReportError):
        snp07.decode_report_content('{"template":{"coinbase_branch":[' + ",".join(['"AA=="'] * 31) + "]}}")
    snp07.decode_report_content('{"template":{"coinbase_branch":[' + ",".join(['"AA=="'] * 30) + "]}}")


def test_report_counter_removed():
    assert not hasattr(snp07, "ReportCounter")


def test_pair_rules_exported():
    """GO-SHARENOTE-0026: later_of and still_held are exported with backs, so a client judging its own kept receipts
    never mirrors them."""
    first = pb.ReceiptBody(receipt_pubkey=b"\x02" * 32, announcer=b"\x03" * 32, group="g", submitter=b"\x04" * 32,
                           template_digest=b"\x05" * 32, submission_digest=b"\x06" * 32, received_at=1_000)
    later = pb.ReceiptBody()
    later.CopyFrom(first)
    later.received_at = 1_000 + snp07.LATER_RECEIPT_GAP
    assert snp07.later_of(first, later)
    later.received_at -= 1
    assert not snp07.later_of(first, later)
    assert snp07.still_held(pb.ChainResult(state=pb.STATE_PENDING))
    assert not snp07.still_held(pb.ChainResult(state=pb.STATE_PENDING, delivered=True))
    assert not snp07.still_held(pb.ChainResult(state=pb.STATE_PENDING, reason="untracked"))
    assert not snp07.still_held(pb.ChainResult(state=pb.STATE_ACCEPTED))
