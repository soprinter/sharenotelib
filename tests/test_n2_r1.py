"""N2 SDK follow-up R1 (go-sharenote n2/sdk-followup 4e33475): the payout planners take the payee server's
minSendable and maxSendable (N2SF-1, SNPS-0038: a Pay has no min; N2 R2 replaced the restart with one linear pass,
N2SF-10/14), a period over the bound on its own is held, a gap the run splits at (N2SF-3, SNPS-0040), and returned as
``held`` (N2SF-4, SNPS-0041); a provider never quotes a price past MAX_ZAP_MSAT and the Quote builder refuses one
(N2SF-2, SNPS-0039) — normal, edge and attack cases."""
from __future__ import annotations

import dataclasses

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import giftwrap, snp05, snp06
from sharenotelib.snp01 import ZBit
from test_n2_followup import LN_OFFER, RELAYS, RID, SERVER, covered, owing, total
from test_snp05 import ISSUER_PK, OF, PAYEE, LnLedger, judged
from test_snp06 import MAIN, P, order

from conftest import NOW

MX = snp05.MAX_ZAP_MSAT


def periods(ds: list[snp05.Due]) -> list[int]:
    return [d.period for d in ds]


# ------------------------------------------------------------------------------------------------ minSendable (N2SF-1)


def test_a_plan_below_min_sendable_is_planned_again_from_a_period_owing_it_alone():
    # N2 R2 (N2SF-14): [600 000] alone is below the least and 1 800 000 over the most: the zap pays period 1, period 0
    # is held — no zap within the server's range carries it beside what is owed now (SNP-08 no-pay-address)
    led, due = owing({0: 600_000, 1: 1_200_000})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 1_000_000, 1_500_000)
    assert [t.first for t in tags] == [RID[1]] and rest == [] and periods(held) == [0] and carried == []
    # a first period of 90 000 then five of 20 000 at [95 000, 100 000]: the oldest-first plan is [90 000] and no
    # period owes 95 000 alone: everything held — the server's range is too narrow for what is owed
    led, due = owing({0: 90_000, 1: 20_000, 2: 20_000, 3: 20_000, 4: 20_000, 5: 20_000})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 95_000, 100_000)
    assert tags == [] and rest == [] and len(held) == 6 and carried == []


def test_everything_below_min_sendable_is_carried_and_nothing_is_held():
    led, due = owing({0: 10, 1: 0, 2: 20})
    assert snp05.plan_settles(due, [], led, 31, 1000) == ([], [], [], [due[0], due[2]])  # SNP-08 below-min
    for mn in (30, None, 0, -5):  # at minSendable exactly it pays; a missing or non-positive one is 1 msat
        tags, rest, _, _ = snp05.plan_settles(due, [], led, mn, 1000)
        assert len(tags) == 2 and rest == []
    # a minSendable above maxSendable: no zap reaches that server, every period owing something held
    assert snp05.plan_settles(due, [], led, 2000, 1000) == ([], [], [due[0], due[2]], [])


# ------------------------------------------------------------------------------------------------ held is a gap (N2SF-3)


def test_a_held_period_is_a_gap_and_the_run_behind_still_folds():
    led, due = owing({0: 200, **{k: 1 for k in range(1, 49)}})
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, 100)
    assert [t.tag() for t in tags] == [["settles", RID[1], "48", RID[48]]] and rest == [] and periods(held) == [0]
    # the review's input: one range of 2970, not 24 singles of 720 that a minSendable of 1000 refuses for ever
    led, due = owing({1: 10**9, **{k: 30 for k in range(2, 101)}})
    tags, rest, held, _ = snp05.plan_settles(due, [], led, 1000, 10**8)
    assert len(tags) == 1 and tags[0].is_range and total(tags) == 2970 and rest == [] and periods(held) == [1]
    v = judged(dataclasses.replace(snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1), signer=ISSUER_PK), led)
    assert v.err is None and v.refused == ()
    # a held period in the middle splits its run: the longer side folds
    led, due = owing({k: (1000 if k == 20 else 1) for k in range(60)})
    tags, _, held, _ = snp05.plan_settles(due, [], led, None, 100)
    assert tags[0].is_range and (tags[0].first, tags[0].last) == (RID[21], RID[59]) and periods(held) == [20]


# ------------------------------------------------------------------------------------------------ held list (N2SF-4)


def test_the_held_list_and_a_server_with_no_max_sendable():
    led, due = owing({0: 2 * 10**8, **{k: 1000 for k in range(1, 24)}})  # E-SNP05-76's third guest
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, 10**8)
    assert len(tags) == 23 and rest == [] and periods(held) == [0]
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, None)  # the payee's action, not an issuer error
    assert tags == [] and rest == [] and len(held) == 24
    led, due = owing({0: 0, 1: 5})  # a period owing nothing is never held, even at bound 0
    assert snp05.plan_settles(due, [], led, None, 0) == ([], [], [due[1]], [])


@pytest.mark.parametrize("bounds", [(1, 30_000), (25_000, 30_000), (29_000, 30_000), (30_000, 30_000)])
def test_retrying_within_tight_bounds_pays_each_period_once_and_ends(bounds):
    """Attack (a payee server with tight bounds, uneven periods): retrying after each payout never plans a zap outside
    [minSendable, maxSendable], never a period twice, and ends with every period paid, held (exactly those over the
    bound, or enough owed but no zap within the range carries it), or carried below minSendable; nothing waits once
    the plan is empty (N2SF-10, N2SF-14)."""
    msat = {k: (k % 11 + 1) * 1000 for k in range(120)}
    msat[50], msat[51] = 10**9, 0
    led, due = owing(msat)
    lo, hi = bounds
    sent: list[snp05.Sent] = []
    paid: set[int] = set()
    for rnd in range(401):
        tags, rest, held, carried = snp05.plan_settles(due, sent, led, lo, hi)
        assert 50 in periods(held)
        if not tags:
            assert rest == [], "an empty plan leaves periods waiting"
            assert not carried or sum(msat[p] for p in periods(carried)) < lo, "carried while the least is owed"
            assert all(p == 50 or msat[p] < lo for p in periods(held)), "held a period that pays alone"
            assert all(p in paid or p in periods(held) + periods(carried) for p, m in msat.items() if m > 0)
            return
        assert lo <= total(tags) <= hi
        got = [p for p in covered(tags, led) if msat[p] > 0]
        assert not paid & set(got), "a period planned twice"
        paid |= set(got)
        z = dataclasses.replace(snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1), signer=ISSUER_PK, id="%064x" % (0xD000 + rnd))
        sent.append(snp05.Sent(z, "%064x" % (0xF0000 + rnd), snp05.SentState.SETTLED, rnd + 1))
    pytest.fail("no end")


@settings(max_examples=300, deadline=None)
@given(st.lists(st.integers(0, 10**6), min_size=0, max_size=60), st.integers(-5, 2 * 10**6), st.integers(-5, 3 * 10**6))
def test_property_plan_within_both_bounds(amounts, mn, mx):
    """Every period owing something is planned, left, held or carried exactly once; every period over the bound is
    held; a plan is within [lo, hi] and 24 tags; carried only when all owed within the bound is below the least; a
    held period within the bound owes less than the least (N2SF-10, N2SF-14)."""
    msat = dict(enumerate(amounts))
    led, due = owing(msat)
    tags, rest, held, carried = snp05.plan_settles(due, [], led, mn, mx)
    lo = max(mn, 1)
    hi = min(mx, MX) if mx > 0 else 0
    if lo > hi:
        hi = 0
    owed = {p for p, m in msat.items() if m > 0}
    named = [p for p in covered(tags, led) if msat[p] > 0]
    assert {p for p in owed if msat[p] > hi} <= set(periods(held))
    assert all(msat[p] < lo for p in periods(held) if msat[p] <= hi)
    assert sorted(named + periods(rest) + periods(held) + periods(carried)) == sorted(owed)
    within = sum(m for m in msat.values() if m <= hi)
    assert (carried != []) == (within < lo and any(0 < m <= hi for m in msat.values()))
    if tags:
        assert lo <= total(tags) <= hi and len(tags) <= snp05.MAX_SETTLES
        snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1)
    else:
        assert rest == []


# ------------------------------------------------------------------------------------------------ ln: guest (N2SF-1/4)


def test_ln_plan_bounds_held_and_carried():
    starts = [0, 3600, 7200, 10800, 14400, 18000, 21600, 25200]
    amounts = [90_000, 20_000, 20_000, 20_000, 20_000, 20_000, 5 * 10**8, 96_000]
    led = LnLedger({(LN_OFFER, s): (s + 3600, m) for s, m in zip(starts, amounts)})
    due = [snp05.LnDue(LN_OFFER, s) for s in starts]
    # N2 R2 (N2SF-14): the oldest-first plan [90 000] is below the least; 25200 owes 96 000 alone, so the zap pays it
    # and every older period owing something is held; 21600 is held over the most
    ps, rest, held, carried = snp05.plan_ln_periods(due, [], "alice@ln.example", led, 95_000, 100_000)
    assert [p.start for p in ps] == [25200] and rest == [] and len(held) == 7 and carried == []
    snp05.ln_guest_zap("alice@ln.example", SERVER, ps, RELAYS, 1)
    assert snp05.plan_ln_periods(due[:1], [], "alice@ln.example", led, 95_000, 100_000) == (
        [], [], [], [snp05.LnPeriod(LN_OFFER, 0, 3600, 90_000)])


# ------------------------------------------------------------------------------------------------ provider price (N2SF-2)


def test_provider_refuses_a_price_past_max_zap_msat():
    """An unpriced service whose price callback answers more than one zap carries: refused as over the cap — nothing
    sent, the order not held, no open slot spent; at MAX_ZAP_MSAT it is quoted and the quote reads back."""
    up = snp06.Provider(P, {"main": snp06.Terms({"sha256d": ZBit(24)}, 100, version=MAIN.version, address=MAIN.address)})
    for ask in (MX + 1, 1 << 64):
        with pytest.raises(snp06.AskRefused):
            up.receive(order().rumor(), NOW, lambda d: ask)
        assert up.get(order().id) is None and up.open_orders == 0
    out = up.receive(order().rumor(), NOW, lambda d: MX)
    assert len(out) == 1 and isinstance(out[0], snp06.Quote)
    assert snp06.Quote.from_rumor(out[0].rumor()).amount_msat == MX


@pytest.mark.parametrize("amount", [0, -1, MX + 1, 1 << 64, None, "5", True, 5.0])
def test_the_quote_builder_writes_only_what_the_reader_reads(amount):
    q = snp06.Quote(P, 5, "%064x" % 0x0D, amount, 10)  # type: ignore[arg-type]
    with pytest.raises(snp06.InvalidQuote):
        q.rumor()
    ok = snp06.Quote(P, 5, "%064x" % 0x0D, MX, 10).rumor()
    assert ok == giftwrap.rumor(P, snp06.QUOTE_KIND, [["e", "%064x" % 0x0D], ["amount", str(MX)], ["expiration", "10"]], "", 5)
