"""P3 R13 rules, Python side (P3F13-1…3, P3R13 port list): a Pay's d is lightning only (no per-chain Pay, no d field,
no chain in the filter), a zap amount at most MAX_ZAP_MSAT (exact ints, never a float), no payment-hash receipt reason,
the SNP-08 report builder that writes and reads back, and the vector loader that keeps a receipt's text before any
harness number is read — each with its attack cases."""
from __future__ import annotations

import dataclasses
import json

import pytest

from sharenotelib import snp03, snp05, snp06, snp08
from sharenotelib.nostr import MAX_CREATED_AT, sign_event
from sharenotelib.snp08 import (Balance, BlockState, FoundBlock, InvalidReport, Report, RigState, Scope, Unit, Work,
                                Worker)
from sharenotelib.vectors_p3 import RawJSON, load, run_case
from test_p3r9 import receipt, request
from test_p3r11 import SRV, _inv, _reason, int_limit, not_int_limit  # noqa: F401 (fixture)
from test_p3r12 import _at, _text
from test_snp05 import OF, PAYEE, R, paid_zap

from conftest import ALICE, CAROL, ISSUER, NOW, pk

E = "e" * 64
GEN = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"
LN = ["pay", "lightning", "alice@ln.example"]


def _pay(*tags, sk=ALICE):
    return sign_event(sk, 31726, [list(t) for t in tags], "", NOW)


# ------------------------------------------------------------------------------------------------ SNP-03 (P3F13-3)


@pytest.mark.parametrize("d", [GEN, "Lightning", "LIGHTNING", "", "lightning ", " lightning", "lightning\x00",
                               "lіghtning", "ｌightning", "lightning​", "bitcoin", GEN.upper()],
                         ids=["genesis", "Lightning", "upper", "empty", "trailing-space", "leading-space", "nul",
                              "cyrillic-i", "fullwidth-l", "zero-width", "name", "upper-genesis"])
def test_pay_d_is_lightning_byte_for_byte(d):
    """Any d but the exact bytes "lightning" is ErrD: no case fold, no normalisation, no chain naming."""
    with pytest.raises(snp03.AnnouncementError, match="d is lightning"):
        snp03.Pay.from_event(_pay(["d", d], LN))
    assert snp03.Pay.from_event(_pay(["d", "lightning"], LN)).address.endswith(":lightning")


def test_pay_d_shape():
    """Exactly one d, with its value: two d (even both lightning), a bare ["d"] or none at all is not valid."""
    for tags in ([["d", "lightning"], ["d", "lightning"], LN], [["d", "lightning"], ["d", GEN], LN], [["d"], LN], [LN]):
        with pytest.raises(snp03.AnnouncementError):
            snp03.Pay.from_event(_pay(*tags))


def test_pay_has_no_d_and_no_chain_api():
    """Deleted with the per-chain Pay: the d field, is_genesis_id, is_lightning and the filter's chain."""
    p = snp03.Pay.from_event(_pay(["d", "lightning"], LN))
    assert "d" not in {f.name for f in dataclasses.fields(p)} and not hasattr(p, "is_lightning")
    assert not hasattr(snp03, "is_genesis_id") and "is_genesis_id" not in snp03.__all__
    assert snp03.pay_filter("aa") == {"kinds": [31726], "authors": ["aa"], "#d": ["lightning"]}
    with pytest.raises(TypeError):
        snp03.pay_filter("aa", GEN)  # type: ignore[call-arg]
    with pytest.raises((TypeError, snp03.AnnouncementError)):  # no leading d: "lightning" is no destination list
        snp03.Pay("lightning", (snp03.Destination(*LN[1:]),))  # type: ignore[arg-type]
    assert snp03.Pay((snp03.Destination(*LN[1:]),)).tags()[0] == ["d", "lightning"]  # the builder writes the one d


def test_choose_destination_ignores_a_chain_pay():
    """A newer announcement at a chain address never stands in for, nor shadows, the lightning one."""
    a = pk(ALICE).hex()
    ln = _pay(["d", "lightning"], LN)
    chain = sign_event(ALICE, 31726, [["d", GEN], ["pay", "lightning", "chain@ln.example"]], "", NOW + 9)
    assert snp03.choose_destination([chain], a, {"lightning"}) is None
    assert snp03.choose_destination([chain, ln], a, {"lightning"})[1].destination == "alice@ln.example"


def test_payout_destination_and_where_to_pay_run_the_whole_pay_rule():
    """MON-02: what is not a valid Pay is never a destination — the dataclass refuses what the reader refuses (9
    relays, a bad expiration; a Pay has no min, N2SF-1), so no hand-built Pay reaches payout_destination or
    where_to_pay."""
    dest = (snp03.Destination(*LN[1:]),)
    for kw in ({"relays": tuple(f"wss://r{i}.example" for i in range(9))}, {"min": (1, "sat")}, {"expiration": -1},
               {"expiration": True}):
        with pytest.raises((snp03.AnnouncementError, TypeError)):
            snp03.Pay(dest, **kw)  # type: ignore[arg-type]
    for tags in ([["d", "lightning"], LN] + [["relay", f"wss://r{i}.example"] for i in range(9)],
                 [["d", "lightning"], LN, ["relay", "ws://r.example"]],
                 [["d", "lightning"], LN, ["expiration", "1"], ["expiration", "2"]],
                 [["d", GEN], LN]):
        with pytest.raises(snp03.AnnouncementError):
            snp03.Pay.from_event(_pay(*tags))
    ok = snp03.Pay.from_event(_pay(["d", "lightning"], LN, *[["relay", f"wss://r{i}.example"] for i in range(8)]))
    assert snp05.payout_destination(pk(ALICE).hex(), ok) == "alice@ln.example"
    assert snp05.payout_destination(pk(CAROL).hex(), ok) is None  # another key's announcement


# ------------------------------------------------------------------------------------------------ SNP-05 (P3F13-1)


@pytest.mark.parametrize("amount, ok", [
    ("922337203685477580", True), ("922337203685477581", False), (str(2**63), False), (str(2**63 - 1), False),
    ("9" * 19, False), ("9" * 20, False), ("1" + "0" * 20, False), ("0922337203685477580", False),
    ("+922337203685477580", False), ("922337203685477580.0", False), ("9.2e17", False), ("١", False),
    (" 1", False), ("1\n", False), ("0", False), ("-1", False),
])
def test_zap_amount_at_most_max_zap_msat(amount, ok):
    """The amount tag read as text, compared as an exact int: …580 the most, …581 and every wider or odd form the
    one reason, whose text names the bound."""
    ev = sign_event(ISSUER, 9734, [["p", PAYEE], ["amount", amount], ["relays", "wss://r.example"]], "", NOW)
    if ok:
        assert snp05.parse_zap_request(ev).amount_msat == snp05.MAX_ZAP_MSAT
        return
    with pytest.raises(snp05.ZapError) as e:
        snp05.parse_zap_request(ev)
    assert e.value.reason == snp05.ZapError.AMOUNT == \
        "not exactly one amount, a positive number of msat at most 922337203685477580"


def test_zap_amount_4400_digits_under_the_int_limit(int_limit):
    """Python-specific: a 4400-digit amount is the amount reason, never CPython's int() ValueError."""
    ev = sign_event(ISSUER, 9734, [["p", PAYEE], ["amount", "9" * 4400], ["relays", "wss://r.example"]], "", NOW)
    with pytest.raises(snp05.ZapError) as e:
        snp05.parse_zap_request(ev)
    not_int_limit(e.value)
    assert e.value.reason == snp05.ZapError.AMOUNT


def test_builder_never_signs_past_the_bound():
    """ZapRequest.sign reads back, so the builder refuses MAX_ZAP_MSAT + 1 (and a bool, which is no int of msat)."""
    assert snp05.parse_zap_request(snp05.ZapRequest(PAYEE, snp05.MAX_ZAP_MSAT, ("wss://r.example",)).sign(ISSUER))
    with pytest.raises(snp05.ZapError):
        snp05.ZapRequest(PAYEE, snp05.MAX_ZAP_MSAT + 1, ("wss://r.example",)).sign(ISSUER)
    with pytest.raises(TypeError):
        snp05.ZapRequest(PAYEE, True, ("wss://r.example",))  # type: ignore[arg-type]


def test_payout_at_the_bound_at_a_server_of_int64_max():
    """check_payout_invoice at maxSendable 2^63 − 1: …580 pays, …581 is held by the amount reason; a float
    maxSendable (what a JSON number past 2^53 becomes in a careless reader) is no range."""
    def zr(m):
        return request(amount=m, tags=(("payee", PAYEE), ("e", OF), ("settles", R[0], str(m))))
    big = snp05.LnurlPay(1, 2**63 - 1, True, SRV.nostr_pubkey)
    top = zr(snp05.MAX_ZAP_MSAT)
    assert _reason(snp05.check_payout_invoice, top, srv=big, inv=_inv(top, snp05.MAX_ZAP_MSAT)) is None
    past = snp05.ZapRequest(PAYEE, snp05.MAX_ZAP_MSAT + 1, ("wss://r.example",),
                            (("payee", PAYEE), ("e", OF), ("settles", R[0], str(snp05.MAX_ZAP_MSAT + 1))), NOW)
    past_ev = sign_event(ISSUER, 9734, past.event_tags(), "", NOW)
    assert _reason(snp05.check_payout_invoice, past_ev, srv=big, inv=_inv(past_ev, snp05.MAX_ZAP_MSAT + 1)) \
        == snp05.ZapError.AMOUNT
    floaty = snp05.LnurlPay(1, float(2**63 - 1), True, SRV.nostr_pubkey)  # type: ignore[arg-type]
    assert _reason(snp05.check_payout_invoice, top, srv=floaty, inv=_inv(top, snp05.MAX_ZAP_MSAT)) \
        == snp05.ZapError.INVOICE_RANGE


# ------------------------------------------------------------------------------------------------ payment-hash (AUD-02)


def test_no_payment_hash_receipt_reason():
    """AUD-02 (deletion): the judges trust read_zap_receipt's 64 lowercase hex; the reason and its constant are gone."""
    assert not hasattr(snp05, "RECEIPT_PAYMENT_HASH") and "RECEIPT_PAYMENT_HASH" not in snp05.__all__
    pz = snp05.read_zap_receipt(receipt())
    assert len(pz.payment_hash) == 64 and pz.payment_hash == pz.payment_hash.lower()


def test_hand_built_paid_zap_is_trusted_not_rechecked():
    """A PaidZap built by hand is judged on its fields as given (documented): an upper-case hash is no refusal of its
    own — the receipt-signer rule still runs."""
    z = snp05.parse_zap_request(request())
    v = snp05.judge_payouts([paid_zap(z, "%064x" % 1, 1, payment_hash="AB" * 32, receipt_pubkey="")], _ledger())[0]
    assert isinstance(v.err, snp05.ReceiptError) and v.err.reason == snp05.RECEIPT_SIGNER


def _ledger():
    from test_p3r8 import ledger_for

    return ledger_for(1)


# ------------------------------------------------------------------------------------------------ SNP-08 builder (UX-L03, COR-02)


def _owner(**kw):
    base = dict(scope=Scope.OWNER, e=E, state=RigState.MINING, since=NOW, work=Work.USUAL, rates=(("sha256d-aux", 1),),
                count=1, workers=(Worker("w", "sha256d-aux", 1, NOW),))
    return Report(**{**base, **kw})  # type: ignore[arg-type]


def _guest(**kw):
    base = dict(scope=Scope.GUEST, e=E, state=RigState.MINING, since=NOW,
                balances=(Balance(OF, Unit.LIGHTNING_MSAT, "", 3, 1, 2),))
    return Report(**{**base, **kw})  # type: ignore[arg-type]


_RIG = pk(CAROL).hex()


@pytest.mark.parametrize("build", [
    lambda: _owner(queue=2**53),  # COR-02: past 2^53 − 1, the reader's number bound
    lambda: _owner(queue=-1),
    lambda: _owner(queue=1.0),
    lambda: _owner(since=2**53),
    lambda: _owner(since=-1),
    lambda: _owner(e=E.upper()),
    lambda: _owner(e=None),
    lambda: _owner(state="bogus"),  # a state no reader knows: skipped by the reader, so refused here
    lambda: _owner(state=None),
    lambda: _owner(work=None),
    lambda: _owner(work="sometimes"),
    lambda: _owner(d="ab" * 32),  # d only with work ask
    lambda: _owner(rates=(("sha256d-aux", 1), ("sha256d-aux", 2))),
    lambda: _owner(rates=(("sha256d-aux", True),)),
    lambda: _owner(rates=(("sha256d-aux", 10**5000),)),  # past CPython's str() limit: InvalidReport, no ValueError
    lambda: _owner(workers=(Worker("w", "sha256d-aux", 1, NOW), Worker("w", "sha256d-aux", 1, NOW))),
    lambda: _owner(workers=(Worker(7, "sha256d-aux", 1, NOW),)),  # type: ignore[arg-type]
    lambda: _owner(workers=(Worker("w", "sha256d-aux", 1, NOW, since=-1),)),  # a negative since would vanish
    lambda: _owner(workers=(Worker("w", "sha256d-aux", 1, NOW, since=None),)),  # type: ignore[arg-type]
    lambda: _owner(workers=(Worker("w", "sha256d-aux", 1, 2**53),)),
    lambda: _owner(balances=_guest().balances),
    lambda: _owner(found=(FoundBlock("dogecoin", "1" * 64, BlockState.PENDING, "Not A Code"),)),
    lambda: _owner(found=(FoundBlock("dogecoin", "1" * 64, "lost"),)),  # type: ignore[arg-type]
    lambda: _owner(found=(FoundBlock("No-Chain", "1" * 64, BlockState.PENDING),)),
    lambda: _owner(scope="owner"),  # Python-specific: a str equal to Scope.OWNER is no Scope
    lambda: _guest(work=Work.USUAL),
    lambda: _guest(queue=1),
    lambda: _guest(workers=tuple(Worker(f"w{i}", "sha256d-aux", 1, NOW) for i in range(257)), count=257),
    lambda: _guest(balances=(Balance(OF, Unit.LIGHTNING_MSAT, "", 3, 1, 1),)),  # unpaid is not earned − paid
    lambda: _guest(balances=(Balance(OF, Unit.LIGHTNING_MSAT, "", 3, 1, 2, ("not-a-flag",)),)),  # type: ignore[arg-type]
    lambda: _guest(balances=(Balance(OF, Unit.CHAIN_SAT, "No-Chain", 3, 1, 2),)),
    lambda: _guest(balances=(Balance(OF, 99, "", 3, 1, 2),)),  # type: ignore[arg-type]
    lambda: _guest(balances=(Balance(OF, Unit.LIGHTNING_MSAT, "", 10**40, 0, 10**40),)),
    lambda: _guest(balances=(Balance(OF, Unit.LIGHTNING_MSAT, "", 3, 1, 2),) * 2),
])
def test_report_builder_refuses_what_a_reader_refuses_or_skips(build, int_limit):
    """UX-L03: check() writes the whole rumor and reads it back — anything the reader refuses or skips (an unknown
    state, work, unit or flag) is InvalidReport, never a rumor and never a bare ValueError/TypeError."""
    rp = build()
    with pytest.raises(InvalidReport) as e:
        rp.check()
    not_int_limit(e.value)
    with pytest.raises(InvalidReport):
        rp.rumors(_RIG, NOW)


@pytest.mark.parametrize("build", [
    lambda: _owner(),
    lambda: _owner(work=Work.ASK, d="ab" * 32, queue=2**53 - 1, since=2**53 - 1),
    lambda: _owner(rates=(("sha256d-aux", 10**20 - 1),)),
    lambda: _owner(found=(FoundBlock("dogecoin", "1" * 64, BlockState.STALE, "not-delivered"),)),
    lambda: _guest(),
    lambda: _guest(balances=(Balance(OF, Unit.CHAIN_MSAT, "dogecoin", 10**40 - 1, 0, 10**40 - 1, ("no-pay-address",)),)),
    lambda: _guest(workers=tuple(Worker(f"w{i}", "sha256d-aux", 1, NOW) for i in range(256)), count=256),
])
def test_report_builder_writes_what_every_reader_reads(build):
    rp = build()
    rp.check()
    for r in rp.rumors(_RIG, NOW):
        back = Report.from_rumor(r, rp.scope)
        assert back.skipped == () and back.e == E and back.workers == rp.workers


def test_report_rumors_read_back_their_created_at():
    """check() writes no created_at; rumors() reads back each part with its own, whole and split alike."""
    rp = _owner(workers=tuple(Worker(f"w{i}", "sha256d-aux", 1, NOW) for i in range(30)), count=30)
    assert len(rp.rumors(_RIG, NOW, 900)) > 1
    for max_bytes in (0, 900):
        assert rp.rumors(_RIG, MAX_CREATED_AT, max_bytes)
        with pytest.raises(InvalidReport):
            rp.rumors(_RIG, MAX_CREATED_AT + 1, max_bytes)


def test_no_digit_bound_helper_left():
    """The separate digit-bound helper is deleted: the reader is the one list of bounds."""
    assert not hasattr(snp08, "_digits_at_most")


# ------------------------------------------------------------------------------------------------ CLI loader (PAR-L01, ATT-01)


def _file(*cases) -> str:
    return '{"snp":"x","cases":[' + ",".join(cases) + "]}"


@pytest.mark.parametrize("created_at", ["-0", "-1", "1.0", "1e3", "1E2", str(2**64), "9" * 4400, str(2**53)])
def test_loader_keeps_the_receipt_text_before_any_harness_read(created_at, int_limit):
    """A zap_receipt case whose created_at no harness reads (4400 digits past even the 640-digit int limit, a float
    form, a sign) is that case's receipt-invalid, never a whole-file failure."""
    t = _text(receipt())
    t = t.replace(f'"created_at":{NOW + 5}', f'"created_at":{created_at}')
    v = load(_file('{"case":"r","kind":"zap_receipt","receipt":' + t + ',"expect":{"paid":null,"error":"receipt-invalid"}}'))
    c = v["cases"][0]
    assert isinstance(c["receipt"], RawJSON) and c["receipt"].text == t and c["expect"]["error"] == "receipt-invalid"
    assert run_case(c) == {"paid": None, "error": "receipt-invalid"}


def test_loader_reads_a_good_receipt_and_the_other_cases():
    t = _text(_at(receipt(), MAX_CREATED_AT))
    v = load(_file('{"case":"r","kind":"zap_receipt","receipt":' + t + ',"expect":{}}', '{"case":"o","kind":"other","n":12}'))
    assert run_case(v["cases"][0])["error"] is None
    assert v["cases"][1] == {"case": "o", "kind": "other", "n": 12} and v["snp"] == "x"


def test_loader_still_fails_a_harness_number_past_its_bound():
    """Outside the text kinds a 4400-digit number is no harness number: the file fails loudly, as Go's CLI."""
    with pytest.raises(ValueError, match="harness number"):
        load(_file('{"case":"r","kind":"zap_receipt","receipt":{}}', '{"case":"o","kind":"other","n":' + "9" * 4400 + "}"))
    with pytest.raises(ValueError, match="harness number"):
        load(_file('{"case":"o","kind":"other","n":' + "9" * 4400 + "}"))


def test_loader_keeps_a_repeated_key_last_and_a_missing_receipt_empty():
    v = load(_file('{"case":"a","kind":"zap_receipt","case":"b"}'))
    assert v["cases"][0]["case"] == "b" and v["cases"][0]["receipt"] == RawJSON("")
    assert json.loads('{"a":1,"a":2}')["a"] == 2  # json.loads' rule, which the loader follows


def test_where_to_pay_takes_any_valid_pay_of_the_key():
    """P3F13-3: where_to_pay no longer compares d (a valid Pay's d is lightning)."""
    from test_snp06 import _ann, _pay as pay6

    to = snp06.where_to_pay(_ann(), pay6())
    assert to.address == "prov@ln.example.com"

