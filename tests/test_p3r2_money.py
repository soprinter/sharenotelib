"""P3 R2 money (P3F2-5/6/8, P3F2M-1…8) as attacks: a stranger's zap never settles or blocks a payout; a 0-msat period
is never paid alone; an ln: payout must name exactly what is owed; an overpayment is held, never lost; a payment
hash is remembered past refund and forget, so a wallet re-reporting it changes nothing; a limit of 0 pays nothing."""
import dataclasses

import pytest

from sharenotelib import snp05, snp06
from sharenotelib.snp06 import HASH_KEEP, NotHeld, PaymentOutcome, Provider

from conftest import ALICE, BOB, ISSUER, NOW, pk
from test_snp05 import R, Ledger, LnLedger, ledger_for, payout
from test_snp06 import P, SERVICES, _quoted, _settled, _zap

ISSUER_PK = pk(ISSUER).hex()
STRANGER = pk(BOB).hex()
OFF = "%064x" % 0x191


# ------------------------------------------------------------------------------------------------ SNP-05 payouts


@pytest.mark.parametrize("signer", ["", STRANGER, ISSUER_PK.upper(), pk(ALICE).hex()])
def test_payout_signed_by_anyone_but_the_issuer_settles_nothing(signer):
    with pytest.raises(snp05.PayoutSignerError):
        snp05.check_payout(payout([["settles", R[0], "100"]], signer=signer), ledger_for(2))


def test_stranger_gift_blocks_nothing():
    # the ledger counts only the issuer's zaps as paid: a stranger's 1-msat zap naming period 0 never blocks it
    led = ledger_for(2)
    with pytest.raises(snp05.PayoutSignerError):
        snp05.check_payout(payout([["settles", R[0], "1"]], signer=STRANGER), led)
    assert snp05.check_payout(payout([["settles", R[0], "100"]]), led).spans == (snp05.Span("of", False, 0, 0),)


def test_zero_msat_single_and_range_ends_refused():
    led = Ledger(ledger_for(3).refs, {0: 100, 1: 0, 2: 100})
    with pytest.raises(snp05.SettlesError):
        snp05.check_payout(payout([["settles", R[1], "0"]]), led)  # a 0 single names nothing owed
    # a range starting or ending at a 0 period: that tag settles nothing (range-end, P3F5-4)
    assert snp05.check_payout(payout([["settles", R[1], "100", R[2]]]), led) == snp05.Payout(
        (), (snp05.TagRefusal(0, snp05.TAG_RANGE_END),))
    assert snp05.check_payout(payout([["settles", R[0], "100", R[1]]]), led).refused == (
        snp05.TagRefusal(0, snp05.TAG_RANGE_END),)
    assert snp05.check_payout(payout([["settles", R[0], "200", R[2]]]), led).spans == (snp05.Span("of", False, 0, 2),)


def test_range_last_must_be_later():
    with pytest.raises(snp05.SettlesError):
        snp05.check_payout(payout([["settles", R[1], "200", R[1]]]), ledger_for(3))


def test_plan_never_names_zero_alone_and_never_leaves_it():
    owed = [snp05.Due(R[i], i, 0 if i % 3 == 1 else 100) for i in range(40)]
    tags, rest = snp05.plan_settles(owed)
    zero = {owed[i].receipt for i in range(40) if owed[i].msat == 0}
    assert all(t.first not in zero and (not t.is_range or t.last not in zero) for t in tags)
    assert all(d.msat > 0 for d in rest)
    with pytest.raises(snp05.SettlesError):
        snp05.plan_settles([snp05.Due(R[0], 0, -1)])
    with pytest.raises(snp05.SettlesError):
        snp05.plan_settles([snp05.Due(R[0], 0, 0)])


def test_plan_isolated_periods_never_stall_the_run():
    # 24 isolated periods before a long run: the run still folds (P3F2M-5), the isolated ones wait their turn
    iso = [snp05.Due(R[i], 2 * i, 100) for i in range(24)]
    run = [snp05.Due("%064x" % (500 + i), 100 + i, 100) for i in range(30)]
    tags, rest = snp05.plan_settles(iso + run)
    assert tags[0] == snp05.Settles(run[0].receipt, 3000, run[-1].receipt) and len(tags) == 24
    assert [d.period for d in rest] == [2 * 23]


OWED = {(OFF, 0): (3600, 1200), (OFF, 3600): (7200, 800)}


def _ln(periods, signer=ISSUER_PK):
    tags = [["payee", "ln:alice@ln.example"]] + [p.tag() for p in periods]
    return snp05.ZapRequest("ab" * 32, sum(p.msat for p in periods), tags=tuple(map(tuple, tags)), signer=signer)


@pytest.mark.parametrize("p, why", [
    (snp05.LnPeriod(OFF, 0, 3600, 1199), snp05.TAG_AMOUNT), (snp05.LnPeriod(OFF, 0, 3600, 1201), snp05.TAG_AMOUNT),
    (snp05.LnPeriod(OFF, 0, 3601, 1200), snp05.TAG_UNKNOWN), (snp05.LnPeriod(OFF, 1, 3600, 1200), snp05.TAG_UNKNOWN),
    (snp05.LnPeriod("%064x" % 9, 0, 3600, 1200), snp05.TAG_UNKNOWN),
])
def test_ln_payout_must_name_exactly_what_is_owed(p, why):
    # a tag naming the wrong amount, end, start or offer settles nothing (tag level, P3F5-4)
    assert snp05.check_ln_guest_payout(_ln([p]), "alice@ln.example", LnLedger(OWED)) == snp05.LnPayout(
        (), (snp05.TagRefusal(0, why),))


def test_ln_payout_signer_and_zero():
    ok = snp05.LnPeriod(OFF, 0, 3600, 1200)
    assert snp05.check_ln_guest_payout(_ln([ok]), "alice@ln.example", LnLedger(OWED)).periods == (ok,)
    with pytest.raises(snp05.PayoutSignerError):
        snp05.check_ln_guest_payout(_ln([ok], STRANGER), "alice@ln.example", LnLedger(OWED))
    with pytest.raises(snp05.SettlesError):
        snp05.parse_ln_periods([["period", OFF, "0", "3600", "0"], ["period", OFF, "3600", "7200", "5"]], 5)
    with pytest.raises(snp05.SettlesError):
        snp05.ln_guest_zap("alice@ln.example", "ab" * 32, [snp05.LnPeriod(OFF, 0, 3600, 0)], ["wss://r.example"], NOW)


def test_parse_zap_request_sets_signer():
    ev = snp05.ZapRequest(P, 1000, ("wss://r.example",), (("e", "aa" * 32),), NOW).sign(BOB)
    assert snp05.parse_zap_request(ev).signer == STRANGER


@pytest.mark.parametrize("received", [None, 999, 0, -1, 1000.0, True])
def test_less_or_no_received_never_counts(received):
    zr = snp05.ZapRequest(P, 1000, ("wss://r.example",), (), NOW).sign(BOB)
    with pytest.raises(snp05.ZapError) as e:
        snp05.received(zr, snp05.Settled(1000, NOW, snp05.description_hash(zr), b"\1" * 32, received))
    assert e.value.reason in (snp05.ZapError.RECEIVED,)


# ------------------------------------------------------------------------------------------------ SNP-06 payments


def test_overpaid_taken_holds_the_excess():
    p, o, q, _ = _quoted()
    zr = _zap(o)
    msgs, out = p.payment(zr, _settled(zr, 1000, received=1700, ph=b"\x61" * 32), NOW + 2)
    assert out is PaymentOutcome.TAKEN and p.get(o.id).paid
    [r] = p.held_for(o.id)
    assert (r.outcome, r.held_msat, r.amount_msat) == (PaymentOutcome.TAKEN, 700, 1000)


def test_held_payment_whole_includes_excess():
    p, o, q, _ = _quoted(ttl=10)
    zr = _zap(o)
    p.payment(zr, _settled(zr, 1000, NOW + 11, ph=b"\x62" * 32, received=1500), NOW + 12)
    [r] = p.held_for(o.id)
    assert r.outcome is PaymentOutcome.LATE and r.held_msat == 1500


def test_replay_after_refund_changes_nothing():
    p, o, q, _ = _quoted(ttl=10)
    zr = _zap(o)
    ph = b"\x63" * 32
    p.payment(zr, _settled(zr, 1000, NOW + 11, ph=ph), NOW + 12)
    p.refunded(ph, NOW + 20)
    assert p.held() == []
    assert p.payment(zr, _settled(zr, 1000, NOW + 11, ph=ph), NOW + 30) == ([], PaymentOutcome.LATE)
    assert p.held() == [] and p.payment_of(ph).refunded  # never held a second time


def test_refund_is_per_payment_not_per_order():
    p, o, q, _ = _quoted(ttl=10)
    zr = _zap(o)
    a, b = b"\x64" * 32, b"\x65" * 32
    p.payment(zr, _settled(zr, 1000, NOW + 11, ph=a), NOW + 12)
    p.refunded(a, NOW + 13)
    p.payment(zr, _settled(zr, 1000, NOW + 14, ph=b), NOW + 15)  # arrives after the operator listed the first
    assert [r.payment_hash for r in p.held_for(o.id)] == [b]


def test_hash_kept_past_forget_then_dropped():
    p, o, q, store = _quoted()
    zr = _zap(o)
    ph = b"\x66" * 32
    p.payment(zr, _settled(zr, 1000, ph=ph), NOW + 2)
    p.stop(o.id, snp06.Reason.STOPPED, NOW + 3)
    t = o.expiration + snp06.KEEP + 10
    p.forget(t)
    assert p.get(o.id) is None and p.payment_of(ph) is not None  # the order is gone, its hash is not
    # a wallet re-reporting the payment after the forget: same outcome, nothing new, no unknown hold
    assert p.payment(zr, _settled(zr, 1000, ph=ph), t + 1) == ([], PaymentOutcome.TAKEN)
    assert p.held() == []
    # across a restart over the store
    assert Provider(P, SERVICES, store=store).payment_of(ph) is not None
    p.forget(t + HASH_KEEP - 1)
    assert p.payment_of(ph) is not None
    p.forget(t + HASH_KEEP + 1)
    assert p.payment_of(ph) is None and store.load_payments() == []


def test_held_record_never_dropped():
    p, o, q, _ = _quoted()
    other = snp06.Order(**{**dataclasses.asdict(o), "count": 3})
    zu = _zap(other)
    ph = b"\x67" * 32
    assert p.payment(zu, _settled(zu, 1000, ph=ph), NOW + 2)[1] is PaymentOutcome.UNKNOWN
    p.forget(NOW + 10**10)
    assert p.payment_of(ph) is not None and p.held()[0].payment_hash == ph


def test_order_with_held_payment_not_forgotten_and_hash_extended():
    p, o, q, _ = _quoted(ttl=10)
    zr = _zap(o)
    ph = b"\x68" * 32
    p.payment(zr, _settled(zr, 1000, NOW + 11, ph=ph), NOW + 12)
    p.unpaid(o.id, NOW + 12)
    far = NOW + 10**8
    p.forget(far)
    assert p.get(o.id) is not None
    p.refunded(ph, far)
    p.forget(far + 1)
    assert p.get(o.id) is None and p.payment_of(ph).until >= far + 1 + HASH_KEEP - 1


def test_refund_of_nothing_held():
    p, o, q, _ = _quoted()
    zr = _zap(o)
    ph = b"\x69" * 32
    p.payment(zr, _settled(zr, 1000, ph=ph), NOW + 2)  # taken, nothing held
    with pytest.raises(NotHeld):
        p.refunded(ph, NOW + 3)


def test_quote_limit_zero_pays_nothing():
    from test_snp06 import MAIN, ORDER, Quote
    q = Quote(P, NOW, ORDER.id, 1, NOW + 600).rumor()
    with pytest.raises(snp06.QuoteRejected) as e:
        snp06.check_quote(q, ORDER, MAIN, NOW, 60, False, 0)
    assert e.value.reason is snp06.QuoteReason.OVER_OWN_LIMIT and e.value.reason.value == "over-own-limit"
