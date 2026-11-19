"""P3 R12 rules, Python side (P3F12-1…3, P3R12 port list): a zap receipt past 2^53 − 1 is not valid (no
created-at-range exemption, no "last by receipt id" order), the receipt read from its text by the vector CLI, the
receipt's own P not read, the payout zap-level read (payout_read) inside check_payout_request, a payout destination
from an announcement that is no valid Pay held, and the SNP-08 builders refusing what the readers refuse — each with
its attack cases."""
from __future__ import annotations

import dataclasses
import json

import pytest

from sharenotelib import secp256k1, snp05, snp08
from sharenotelib.errors import SharenoteError
from sharenotelib.nostr import MAX_CREATED_AT, Event, event_id, sign_event
from sharenotelib.snp08 import Balance, InvalidReport, Report, RigState, Scope, State, Status, Unit, Work, Worker
from sharenotelib.vectors_p3 import RawJSON, load, run_case
from sharenotelib.vectors_p3 import snp05 as v5
from test_p3r3 import _false_refusal, _why
from test_p3r9 import RELAYS, SERVER, SERVER_SK, reads, receipt, request
from test_p3r11 import SRV, _inv, _reason
from test_snp05 import OF, PAYEE, R, Ledger, paid_zap, snp03_pay

from conftest import CAROL, ISSUER, NOW, pk

E = "e" * 64


def _at(ev: Event, at: int) -> Event:
    """``ev`` re-signed by the server at created_at ``at`` (any int, past the bound too: the struct form)."""
    eid = event_id(ev.pubkey, at, ev.kind, ev.tags, ev.content)
    return Event(ev.pubkey, at, ev.kind, ev.tags, ev.content, eid, secp256k1.sign(SERVER_SK, bytes.fromhex(eid)).hex())


def _text(ev: Event) -> str:
    d = ev.to_dict()
    return (f'{{"id":"{d["id"]}","pubkey":"{d["pubkey"]}","created_at":{d["created_at"]},"kind":{d["kind"]},'
            f'"tags":{json.dumps(d["tags"])},"content":{json.dumps(d["content"])},"sig":"{d["sig"]}"}}')


def _signed(p: str, amount: int, tags) -> snp05.ZapRequest:
    """A zap request the issuer signs, as a payee reads it."""
    return snp05.parse_zap_request(snp05.ZapRequest(p, amount, RELAYS, tuple(tags), NOW).sign(ISSUER))


def _cli(text: str) -> dict:
    return run_case({"kind": "zap_receipt", "receipt": RawJSON(text)})


# ------------------------------------------------------------------------------------------------ created_at (P3F12-1)


@pytest.mark.parametrize("at, ok", [(MAX_CREATED_AT, True), (2**53, False), (2**53 + 1, False), (10**16, False),
                                    (2**63, False), (2**64 - 1, False)])
def test_receipt_created_at_bound(at, ok):
    """SNP-01's bound on a receipt as on every event: read as a struct and from its text alike."""
    ev = _at(receipt(), at)
    assert reads(ev) is ok
    out = _cli(_text(ev))
    assert (out["error"] is None) is ok
    if not ok:
        assert out == {"paid": None, "error": snp05.RECEIPT_INVALID}


def test_created_at_range_reason_and_order_rule_deleted():
    """Deletion: no created-at-range receipt reason, no struct-path exemption, no ordering past the bound."""
    assert not hasattr(snp05, "RECEIPT_CREATED_AT") and "RECEIPT_CREATED_AT" not in snp05.__all__
    assert not hasattr(snp05, "_receipt_signed") and not hasattr(snp05, "_receipt_in_range")


def test_a_receipt_at_the_bound_is_judged_in_its_place_last():
    """A receipt created at 2^53 − 1 reads and is judged in the payment order (last), whichever order it is met in."""
    led = Ledger({R[0]: snp05.ReceiptRef(OF, False, 0, True), R[1]: snp05.ReceiptRef(OF, False, 1, True)},
                 {0: 100, 1: 200})
    z1 = _signed(SERVER, 100, (("payee", PAYEE), ("e", OF), ("settles", R[0], "100")))
    z2 = _signed(SERVER, 200, (("payee", PAYEE), ("e", OF), ("settles", R[1], "200")))
    early, last = paid_zap(z1, "%064x" % 0xB2, 5), paid_zap(z2, "%064x" % 0xB1, MAX_CREATED_AT)
    for order in ([early, last], [last, early]):
        v = snp05.judge_payouts(order, led)
        assert [x.paid.receipt_id for x in v] == ["%064x" % 0xB2, "%064x" % 0xB1]
        assert all(x.ok for x in v) and sum(x.paid_msat for x in v) == 300


# ------------------------------------------------------------------------------------------------ text read (ATT-03)


def test_cli_reads_the_receipt_from_its_text():
    """P3R12-ATT-03 (Python-specific: json.loads would accept each of these): what the strict SNP-01 reader refuses
    is no receipt — a duplicate key, an unknown key, an exponent or a fraction created_at, a 4400-digit created_at, a
    non-object, no receipt at all."""
    ev = receipt()
    good = _text(ev)
    assert _cli(good)["error"] is None
    created = f'"created_at":{ev.created_at}'
    bad = [
        good.replace('"content":""', '"content":"","content":""'),
        good[:-1] + ',"extra":1}',
        good.replace(created, f'"created_at":{ev.created_at}e0'),
        good.replace(created, f'"created_at":{ev.created_at}.0'),
        good.replace(created, '"created_at":1' + "0" * 4399),
        good.replace(created, '"created_at":-1'),
        "null", "[]", "",
    ]
    for t in bad:
        assert _cli(t) == {"paid": None, "error": snp05.RECEIPT_INVALID}, t[:80]


def test_load_keeps_the_receipt_text_byte_for_byte():
    ev = receipt()
    t = _text(ev)
    text = "{ \n" + t[1:-1].replace('","pubkey":', '" ,\n "pubkey" : ') + "\n }"  # the file's whitespace, kept
    doc = '{"cases":[{"case":"a","kind":"zap_receipt","receipt":' + text + ',"expect":{}},' \
          '{"case":"b","kind":"zap_receipt","expect":{}},' \
          '{"case":"c","kind":"part","receipt":{"x":1},"expect":{}}]}'
    v = load(doc)
    assert v["cases"][0]["receipt"] == RawJSON(text)
    assert v["cases"][1]["receipt"] == RawJSON("")  # absent: read as no receipt
    assert v["cases"][2]["receipt"] == {"x": 1}  # only zap_receipt reads from text
    assert run_case(v["cases"][1]) == {"paid": None, "error": snp05.RECEIPT_INVALID}


def test_zap_receipt_case_without_its_text_fails_loudly():
    with pytest.raises(ValueError):
        v5._zap_receipt({"kind": "zap_receipt", "receipt": receipt().to_dict()})


# ------------------------------------------------------------------------------------------------ what is not read (ATT-02)


@pytest.mark.parametrize("extra", [(["P", "ab" * 32], ["P", "cd" * 32]), (["P", "zz"],), (["P", "AB" * 32],)])
def test_the_receipts_own_P_is_not_read(extra):
    req = request()
    ev = receipt(req, extra=list(extra))
    assert reads(ev) and _cli(_text(ev))["error"] is None


def test_an_empty_tag_in_the_request_is_read_and_not_kept():
    req = request(extra=((),))
    pz = snp05.read_zap_receipt(receipt(req))
    assert () not in pz.zap.tags and all(pz.zap.tags)


# ------------------------------------------------------------------------------------------------ payout_read (P3F12-3)

_KEY = (("payee", PAYEE), ("e", OF))


@pytest.mark.parametrize("tags, amount", [
    ((("payee", PAYEE.upper()), ("e", OF), ("settles", R[0], "100000")), 100_000),
    ((("e", OF), ("settles", R[0], "100000")), 100_000),  # no payee
    ((("payee", PAYEE), ("payee", PAYEE), ("e", OF), ("settles", R[0], "100000")), 100_000),
    ((("payee", "alice"), ("e", OF), ("settles", R[0], "100000")), 100_000),  # not a key
    ((("payee", "ln:"), ("e", OF), ("period", OF, "0", "3600", "100000")), 100_000),  # ln: without an address
    ((("payee", "ln:A@ln.example"), ("e", OF), ("period", OF, "0", "3600", "100000")), 100_000),  # mis-cased, N2SF-34
    (_KEY, 100_000),  # no settles
    (_KEY + (("settles", R[0], "0100000"),), 100_000),
    (_KEY + (("settles", R[0], "1" + "0" * 20),), 100_000),
    (_KEY + (("settles", R[0], "99999"),), 100_000),  # not adding up
    (_KEY + (("settles", R[0], "0"), ("settles", R[1], "100000")), 100_000),  # a single of 0 msat
    ((("payee", "ln:a@ln.example"), ("e", OF), ("period", OF, "0", "3600", "100000"), ("settles", R[0], "1")), 100_000),
    ((("payee", "ln:a@ln.example"), ("e", "ab" * 32), ("period", OF, "0", "3600", "100000")), 100_000),
])
def test_payout_unreadable_by_the_zap_level(tags, amount):
    zr = request(amount=amount, tags=tags)
    z = snp05.parse_zap_request(zr)
    with pytest.raises(snp05.SettlesError):
        snp05.payout_read(z)
    assert _reason(snp05.check_payout_invoice, zr, inv=_inv(zr, amount)) == snp05.ZapError.PAYOUT_UNREADABLE
    with pytest.raises(snp05.ZapError) as e:
        snp05.check_payout_request(zr)
    assert e.value.reason == snp05.ZapError.PAYOUT_UNREADABLE
    assert _reason(snp05.check_invoice, zr, inv=_inv(zr, amount)) is None  # order/access payments untouched


def test_ln_guest_of_one_period_pays():
    zr = request(tags=(("payee", "ln:a@ln.example"), ("e", OF), ("period", OF, "0", "3600", "100000")))
    assert _reason(snp05.check_payout_invoice, zr) is None
    assert snp05.check_payout_request(zr).payee == SERVER


def test_a_range_of_0_msat_is_not_a_zero_single():
    """Only a single tag of 0 msat is the zap-level refusal; a range's msat is the zap's (a range of 0 is the sum's)."""
    zr = request(amount=100_000, tags=_KEY + (("settles", R[0], "100000"), ("settles", R[1], "0", R[2])))
    snp05.payout_read(snp05.parse_zap_request(zr))


def test_parse_zap_request_error_comes_first():
    """ParseZapRequest keeps its own error before the zap-level read (P3F12-3 order)."""
    zr = request(tags=(("e", OF),))  # no payee: unreadable, but a forged signature is NOT_SIGNED first
    forged = dataclasses.replace(zr, sig=zr.sig[:-2] + ("00" if zr.sig[-2:] != "00" else "11"))
    with pytest.raises(snp05.ZapError) as e:
        snp05.check_payout_request(forged)
    assert e.value.reason == snp05.ZapError.NOT_SIGNED
    assert _reason(snp05.check_payout_invoice, zr, srv=snp05.LnurlPay(1, 10**12, False, "")) \
        == snp05.ZapError.PAYOUT_UNREADABLE  # before server-nostr


def test_payout_read_is_the_judges_zap_level():
    """A zap payout_read refuses settles nothing in judge_payouts on a ledger holding its receipt; one it reads is
    judged by its tags."""
    led = Ledger({R[0]: snp05.ReceiptRef(OF, False, 0, True)}, {0: 100})
    for tags, amount, readable in [
        (_KEY + (("settles", R[0], "100"),), 100, True),
        ((("payee", PAYEE.upper()), ("e", OF), ("settles", R[0], "100")), 100, False),
        (_KEY + (("settles", R[0], "0"), ("settles", R[0], "100")), 100, False),
        ((("payee", PAYEE),) + (("settles", R[0], "100"),), 100, False),
    ]:
        z = _signed(SERVER, amount, tags)
        try:
            snp05.payout_read(z)
            ok = True
        except snp05.SettlesError:
            ok = False
        assert ok is readable
        [v] = snp05.judge_payouts([paid_zap(z, "%064x" % 0xB1, 5)], led)
        assert v.ok is readable and (v.paid_msat == 100) is readable


def test_builders_pass_payout_read():
    z = snp05.payout_zap(PAYEE, OF, [snp05.Settles(R[0], 100)], RELAYS, NOW).sign(ISSUER)
    assert snp05.check_payout_request(z).amount_msat == 100
    g = snp05.ln_guest_zap("alice@ln.example", SERVER, [snp05.LnPeriod(OF, 0, 3600, 5)], RELAYS, NOW).sign(ISSUER)
    assert snp05.check_payout_request(g).amount_msat == 5


# ------------------------------------------------------------------------------------------------ destination (MON-01)


def test_payout_destination_of_no_valid_pay_is_held():
    """P3R12-MON-01: the CLI passes no Pay when SNP-03 refuses the announcement; the result is null, never an abort."""
    ok = snp03_pay(CAROL, [("lightning", "a@x.example")])
    assert snp05.payout_destination(pk(CAROL).hex(), ok) == "a@x.example"
    for tags in ([["d", "lightning"], ["pay", "lightning"]], [["d", "lightning"], ["pay", "lightning", "not an address"]]):
        ann = sign_event(CAROL, 31726, tags, "", NOW).to_dict()
        assert v5._payout_destination({"payee": pk(CAROL).hex(), "pay": ann}) == {"destination": None}


# ------------------------------------------------------------------------------------------------ builders (P3F12-2, UX-01)


def _owner(rate=1, worker_rate=1):
    return Report(Scope.OWNER, E, RigState.MINING, NOW, Work.USUAL, rates=(("sha256d-aux", rate),), count=1,
                  workers=(Worker("w", "sha256d-aux", worker_rate, NOW),))


def _guest(amount):
    return Report(Scope.GUEST, E, RigState.MINING, NOW, balances=(Balance(OF, Unit.LIGHTNING_MSAT, "", amount, 0, amount),))


@pytest.mark.parametrize("build, ok", [
    (lambda: _owner(rate=10**20 - 1), True),
    (lambda: _owner(rate=10**20), False),  # 21 digits: every reader refuses it
    (lambda: _owner(rate=2 * 10**20), False),  # UX-01's 200 EH/s
    (lambda: _owner(rate=10**5000), False),  # Python-specific: past CPython's str() limit, never a ValueError
    (lambda: _owner(rate=True), False),
    (lambda: _owner(worker_rate=10**20 - 1), True),
    (lambda: _owner(worker_rate=10**20), False),
    (lambda: _owner(worker_rate=10**5000), False),
    (lambda: _guest(10**40 - 1), True),
    (lambda: _guest(10**40), False),  # 41 digits
    (lambda: _guest(10**5000), False),
])
def test_report_builders_apply_the_readers_bounds(build, ok):
    rp = build()
    if ok:
        for r in rp.rumors(pk(CAROL).hex(), NOW):
            assert Report.from_rumor(r, rp.scope).e == E  # what the builder writes, the reader reads
        return
    with pytest.raises(InvalidReport):
        rp.rumors(pk(CAROL).hex(), NOW)


@pytest.mark.parametrize("rate, ok", [(10**20 - 1, True), (10**20, False), (10**5000, False), (-1, False)],
                         ids=["20-digits", "21-digits", "5001-digits", "negative"])
def test_status_builder_applies_the_readers_bound(rate, ok):
    st = Status("a" * 64, E, State.RUNNING, "scrypt-aux", snp08.ZBit(12), rate=rate)
    if ok:
        r = st.rumor(pk(CAROL).hex(), NOW)
        assert Status.from_rumor(r).rate == rate
        return
    with pytest.raises(SharenoteError):
        st.rumor(pk(CAROL).hex(), NOW)


# ------------------------------------------------------------------------------------------------ block report sig (AUD-02)


def test_block_report_upper_case_sig_refused():
    """P3R12-AUD-02 (P3F11P-6): a block report whose sig is re-cased is refused — sig is outside the id, so anyone
    could re-case it."""
    ev = _false_refusal()
    assert _why(ev) is None
    recased = dataclasses.replace(ev, sig=ev.sig.upper())
    assert _why(recased) is not None
