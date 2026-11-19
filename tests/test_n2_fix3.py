"""N2 SDK fix 3 (go-sharenote ``snp05/n2sf_fix2_test.go``, ``snp05/books_test.go``): books the ledger cannot read
refuse the plan (SNPS-0062, SNPS-0063; N2SF-32), and one per-tag form is shared by the parsers and the books."""

from __future__ import annotations

import dataclasses

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp05

from test_n2_fix2 import BOOKS, MX, own, must_behind
from test_n2_followup import RID, owing
from test_n2_r2 import GUEST, H, ln_zap
from test_n2_r3 import sent_of
from test_n2_r4 import hour_grid, starts

UNHELD = ["%064x" % (0xDEAD0 + i) for i in range(4)]


def test_attack_books_behind_without_e_tag():
    """N2FIX2R1-MON-01: a settled (or pending) issuer zap with no ``e`` tag naming a receipt the ledger does not hold
    — the old whole-offer block found no offer, so the period was planned again. Now refused, whatever its ``e`` tag."""
    led, due = owing({k: 100 for k in range(30)})
    no_e = own([["settles", RID[1], "100"], ["settles", UNHELD[0], "100"]], 200, 2, e=False)
    for state in BOOKS:
        must_behind(lambda: snp05.plan_settles(due, [sent_of(no_e, state)], led, None, MX), [UNHELD[0]], [])


def test_attack_range_end_not_hex_is_read_short():
    """N2FIX2R1-MON-02: a range whose 4th element is not 64 lowercase hex is a tag not in form, so its msat is missing
    from the sum and the plan is refused naming the payment — never blocking only its first period."""
    led, due = owing({k: 100 for k in range(30)})
    for last in ("R39-UPPERCASE", RID[29].upper()):
        z = own([["settles", RID[0], "3000", last]], 3000, 3)
        s = sent_of(z, snp05.SentState.SETTLED, 3)
        must_behind(lambda: snp05.plan_settles(due, [s], led, None, MX), [], [s.payment_hash])


def test_lists_collected_over_all_payments_sorted_once():
    """Every non-failed payment is read before refusing; each list ascending, each id once; a failed payment's unheld
    receipt is no error."""
    led, due = owing({k: 100 for k in range(10)})
    a = own([["settles", UNHELD[3], "100"], ["settles", UNHELD[1], "100", RID[2]]], 200, 1)
    b = own([["settles", UNHELD[1], "100"], ["settles", UNHELD[0], "100"]], 200, 2)
    short = own([["settles", RID[5], "100"]], 150, 3)
    failed = own([["settles", UNHELD[2], "100"]], 100, 4)
    sent = [sent_of(short, snp05.SentState.PENDING, 9), sent_of(a, snp05.SentState.SETTLED, 1),
            sent_of(b, snp05.SentState.PENDING, 2), sent_of(failed, snp05.SentState.FAILED, 3)]
    must_behind(lambda: snp05.plan_settles(due, sent, led, None, MX), [UNHELD[0], UNHELD[1], UNHELD[3]],
                [sent[0].payment_hash])
    tags, _, _, _ = snp05.plan_settles(due, [sent[3]], led, None, MX)
    assert len(tags) == 10


def test_refusal_order():
    """SentError (books not a wallet's) first, then BooksBehindError, then SettlesError (the due list); siblings,
    never caught by one another's ``except``."""
    led, due = owing({k: 100 for k in range(10)})
    behind = [sent_of(own([["settles", UNHELD[0], "5"]], 5, 3), snp05.SentState.SETTLED)]
    must_behind(lambda: snp05.plan_settles(due, behind, led, None, MX), [UNHELD[0]], [])
    must_behind(lambda: snp05.plan_settles([snp05.Due(UNHELD[1], 500)], behind, led, None, MX), [UNHELD[0]], [])
    with pytest.raises(snp05.SentError):
        snp05.plan_settles(due, behind + behind, led, None, MX)
    with pytest.raises(snp05.BooksBehindError):
        try:
            snp05.plan_settles(due, behind, led, None, MX)
        except (snp05.SettlesError, snp05.SentError):
            pytest.fail("BooksBehindError caught as a SettlesError or SentError")
    g = hour_grid(2, 100)
    lz = dataclasses.replace(ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)]), amount_msat=101)
    s = sent_of(lz, snp05.SentState.SETTLED)
    must_behind(lambda: snp05.plan_ln_periods([snp05.LnDue(g.offer, 7)], [s], GUEST, g, None, MX), [],
                [s.payment_hash])
    with pytest.raises(snp05.SentError):
        snp05.plan_ln_periods(starts(0, 2), [s, s], GUEST, g, None, MX)


@pytest.mark.parametrize("tag", [
    ("period", "OF", "0", str(H)),  # no msat: the books now need it (F3-2)
    ("period", "OF", "0", str(H), "0"),  # msat not positive
    ("period", "OF", str(H), str(H), "100"),  # start not below end
    ("period", "OF", "0", "9" * 17, "100"),  # end past 2^53 − 1
    ("period", "OFFER", "0", str(H), "100"),  # offer not hex
])
def test_attack_ln_tag_not_in_form_is_read_short(tag):
    """A period tag not in form names nothing and adds no msat, so a zap whose amount it carried is read short: the
    plan is refused naming the payment, never planning the period again."""
    g = hour_grid(2, 100)
    t = tuple(g.offer if x == "OF" else x for x in tag)
    z = dataclasses.replace(ln_zap([snp05.LnPeriod(g.offer, H, 2 * H, 100)]), amount_msat=200)
    z = dataclasses.replace(z, tags=z.tags + (t,))
    for state in BOOKS:
        s = sent_of(z, state)
        must_behind(lambda: snp05.plan_ln_periods(starts(0, 2), [s], GUEST, g, None, MX), [], [s.payment_hash])


_PART = st.sampled_from(["settles", "period", "x", "", RID[0], "OF", "0", "1", "100", "01", "-1", str(H), "9" * 21,
                         "9" * 20, "3600", RID[1].upper()])


@settings(max_examples=400, deadline=None)
@given(st.lists(_PART, min_size=1, max_size=7))
def test_property_one_form_for_parsers_and_books(t):
    """``_read_settles`` / ``_read_ln_period`` are the parsers' form: a tag the helper reads parses alone at its own
    msat, and one it refuses is refused by the parser."""
    t = [RID[2] if x == "OF" else x for x in t]
    rs = snp05._read_settles(t)
    if t[0] == "settles":
        if rs is None:
            with pytest.raises(snp05.SettlesError, match="not in form"):
                snp05.parse_settles([t], 0)
        elif rs.first != rs.last:  # a range naming one receipt twice is a zap-level refusal
            assert snp05.parse_settles([t], rs.msat) == [rs]
    else:
        assert rs is None
    rp = snp05._read_ln_period(t)
    if t[0] == "period":
        tags = [t, ["e", t[1] if rp else RID[2]]]
        if rp is None:
            with pytest.raises(snp05.SettlesError, match="not in form"):
                snp05.parse_ln_periods(tags, 1)
        else:
            assert snp05.parse_ln_periods(tags, rp.msat) == [rp]
    else:
        assert rp is None
