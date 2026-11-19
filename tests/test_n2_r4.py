"""N2 SDK follow-up R4 (go-sharenote ``snp05/n2sf_r4_test.go``): the issuer's ln: books never re-judge their own
payments (SNPS-0053; N2SF-24), ``LnDue`` is one period by its start (SNPS-0054; N2SF-25), and the planners fold across
a gap the ledger answers as final, owing nothing and unpaid (SNPS-0056; N2SF-27)."""

from __future__ import annotations

import dataclasses

import pytest

from sharenotelib import snp05

from test_n2_followup import LN_OFFER, RELAYS, RID, owing, total
from test_n2_r2 import GUEST, H, ln_verdict, ln_zap
from test_n2_r3 import GridLedger, sent_of
from test_snp05 import ISSUER_PK, OF, PAYEE, SERVER_KEYS, judged

MX = snp05.MAX_ZAP_MSAT


def hour_grid(n: int, msat: int) -> GridLedger:
    """``n`` hourly periods of LN_OFFER from 0, each owing ``msat``, all ended."""
    return GridLedger(n * H, {k * H: msat for k in range(n)})


def starts(a: int, b: int, offer: str = LN_OFFER) -> list[snp05.LnDue]:
    """The due list of every period start in hours ``[a, b)``."""
    return [snp05.LnDue(offer, k * H) for k in range(a, b)]


def hours(ps: list[snp05.LnPeriod]) -> list[int]:
    return [p.start // H for p in ps]


# ------------------------------------------------------------------------------------------------ never re-judged (N2SF-24)


def test_attack_ln_settled_never_rejudged():
    """Attack (SNPS-0053): 24 hourly periods of 30 msat paid by one settled range of 720; then (a) a late share raises
    period 23 by 1 msat, (b) the planner runs on a replica whose ledger has ended only 4 periods, (c) both. Readers
    now refuse the tag (amount / unknown), but the issuer's books keep every period of it paid; a period that ends
    later is planned alone. A failed payment, a stranger's zap or another guest's names nothing."""
    g = hour_grid(24, 30)
    paid = ln_zap([snp05.LnPeriod(LN_OFFER, 0, 24 * H, 720)], 1)
    sent = [sent_of(paid, snp05.SentState.SETTLED, 1)]
    due = starts(0, 24)

    def nothing(d: list[snp05.LnDue]) -> None:
        assert snp05.plan_ln_periods(d, sent, GUEST, g, None, MX) == ([], [], [], [])

    nothing(due)
    g.pay[23 * H] = 31  # (a) the late share
    assert ln_verdict(paid, g).refused == (snp05.TagRefusal(0, snp05.TAG_AMOUNT),)
    nothing(due)
    g.pay[23 * H], g.ended = 30, 4 * H  # (b) the ledger behind the clock
    assert ln_verdict(paid, g).refused == (snp05.TagRefusal(0, snp05.TAG_UNKNOWN),)
    nothing(due[:4])
    g.pay[3 * H] = 31  # (c) both
    nothing(due[:4])
    # the ledger catches up and period 24 ends: only it is planned, once
    g.pay[3 * H], g.ended, g.pay[24 * H] = 30, 25 * H, 30
    ps, rest, _, _ = snp05.plan_ln_periods(starts(0, 25), sent, GUEST, g, None, MX)
    assert hours(ps) == [24] and rest == []
    # the same zap failed: all 24 periods owed again
    ps, _, _, _ = snp05.plan_ln_periods(due, [sent_of(paid, snp05.SentState.FAILED, 0)], GUEST, g, None, MX)
    assert len(ps) == 24
    # signed by a stranger, or for another guest: blocks nothing
    stranger = dataclasses.replace(paid, signer=sorted(SERVER_KEYS)[0], id="%064x" % 0xE0FF)
    ps, _, _, _ = snp05.plan_ln_periods(due, [sent_of(stranger, snp05.SentState.SETTLED, 1)], GUEST, g, None, MX)
    assert len(ps) == 24
    ps, _, _, _ = snp05.plan_ln_periods(due, sent, "bob@ln.example", g, None, MX)
    assert len(ps) == 24


def test_ln_gift_plumbing_is_gone():
    """N2SF-24 deletion: the ln: judge returns its error, good tags and refused tags — no gifts."""
    g = hour_grid(2, 10)
    z = ln_zap([snp05.LnPeriod(LN_OFFER, 0, H, 10)], 1)
    assert len(snp05._judge_ln_payout(z, GUEST, g, snp05._Settled())) == 3


# ------------------------------------------------------------------------------------------------ one period (N2SF-25)


def test_attack_ln_due_is_one_period():
    """Attack (SNPS-0054): A, B, C at 100 with B paid alone: A and C are planned (a due span could hide them). A start
    inside a period, past the last ended one, of another offer, twice or descending is the settles error."""
    g = hour_grid(3, 100)
    b = ln_zap([snp05.LnPeriod(LN_OFFER, H, 2 * H, 100)], 1)
    ps, rest, held, carried = snp05.plan_ln_periods(starts(0, 3), [sent_of(b, snp05.SentState.SETTLED, 1)], GUEST, g,
                                                    None, MX)
    assert hours(ps) == [0, 2] and rest == held == carried == []
    # nothing paid, max 250: each fits alone, none held; two go, one waits
    ps, rest, held, _ = snp05.plan_ln_periods(starts(0, 3), [], GUEST, g, None, 250)
    assert held == [] and len(ps) == 2 and len(rest) == 1
    for bad in ([snp05.LnDue(LN_OFFER, H // 2)], [snp05.LnDue(LN_OFFER, 3 * H)], [snp05.LnDue("%064x" % 0x501, 0)],
                [snp05.LnDue(LN_OFFER, 0), snp05.LnDue(LN_OFFER, 0)],
                [snp05.LnDue(LN_OFFER, H), snp05.LnDue(LN_OFFER, 0)]):
        with pytest.raises(snp05.SettlesError):
            snp05.plan_ln_periods(bad, [], GUEST, g, None, MX)


@pytest.mark.parametrize("end", [None, 0, 3600 // 2, -H, 1.5 * H, True])
def test_ln_due_refuses_a_period_end_that_is_not_after_its_start(end):
    """A ledger whose ``period_end`` answers nothing, an end not after the start or not an int is the settles error."""

    class Bad(GridLedger):
        def period_end(self, offer: str, start: int):  # type: ignore[override]
            return end if start == H else super().period_end(offer, start)

    with pytest.raises(snp05.SettlesError):
        snp05.plan_ln_periods([snp05.LnDue(LN_OFFER, H)], [], GUEST, Bad(3 * H, {}), None, MX)


# ------------------------------------------------------------------------------------------------ fold across gaps (N2SF-27)


class CountingGrid(GridLedger):
    calls = 0

    def owed(self, offer: str, start: int, end: int) -> int | None:
        self.calls += 1
        return super().owed(offer, start, end)


def test_attack_planners_fold_across_gaps():
    """Attack (SNPS-0056): the planners fold across a gap between two due periods only when the ledger answers it as
    owing nothing, final (ln: ended) and unpaid — never across a paid, pending, owing or not-final period — with a
    constant number of ledger calls per due period."""
    g = CountingGrid(60 * H, {k * H: 40 for k in range(1, 60, 2)})
    odd = [snp05.LnDue(LN_OFFER, k * H) for k in range(1, 60, 2)]
    ps, rest, held, carried = snp05.plan_ln_periods(odd, [], GUEST, g, 1000, MX)
    assert ps == [snp05.LnPeriod(LN_OFFER, H, 60 * H, 1200)] and rest == held == carried == []
    assert g.calls <= 8 * len(odd)
    v = ln_verdict(ln_zap(ps, 1), g)
    assert v.err is None and v.refused == ()
    # an even period owing nothing but named by an issuer zap (settled or pending) splits the run
    for st in (snp05.SentState.SETTLED, snp05.SentState.PENDING):
        gap = ln_zap([snp05.LnPeriod(LN_OFFER, 30 * H, 31 * H, 1)], 2)
        ps, _, _, _ = snp05.plan_ln_periods(odd, [sent_of(gap, st, 1)], GUEST, g, 1000, MX)
        assert not any(p.start < 30 * H < p.end for p in ps)
    # a gap owing something (not listed, even held) is no fold
    g.pay[30 * H] = 1 << 40
    ps, _, held, _ = snp05.plan_ln_periods(odd, [], GUEST, g, 1000, 1 << 30)
    assert not any(p.start < 30 * H < p.end for p in ps) and held == []

    # settles: the same, across final periods owing nothing
    led, due = owing({k: 40 for k in range(1, 60, 2)})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 1000, MX)
    assert [t.tag() for t in tags] == [["settles", RID[1], "1200", RID[59]]] and rest == held == carried == []
    v = judged(dataclasses.replace(snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1), signer=ISSUER_PK), led)
    assert v.err is None and v.refused == ()

    def over30(ts: list[snp05.Settles]) -> bool:
        return any(t.is_range and t.first <= RID[30] <= t.last for t in ts)

    led.not_final = {30}
    assert not over30(snp05.plan_settles(due, [], led, 1000, MX)[0])
    led.not_final = set()
    # a period owing nothing that a pending zap names (its outcome unknown) is no fold either
    led.refs[RID[30]] = snp05.ReceiptRef(OF, False, 30, True)
    pend = dataclasses.replace(snp05.payout_zap(PAYEE, OF, [snp05.Settles(RID[30], 5)], RELAYS, 1), signer=ISSUER_PK)
    assert not over30(snp05.plan_settles(due, [snp05.Sent(pend, "%064x" % 0xD0, snp05.SentState.PENDING, 0)], led,
                                         1000, MX)[0])


def test_isolated_oldest_period_folds_across_a_final_zero_gap():
    """owed {3, 31…102}: with 4…30 not final, a range 31…102 and a single 3; with 4…30 final and owing nothing, one
    range 3…102 of 73 that judges clean (N2SF-27)."""
    h = {3: 1, **{k: 1 for k in range(31, 103)}}
    led, due = owing(h)
    led.not_final = set(range(4, 31))
    tags, rest, _, _ = snp05.plan_settles(due, [], led, None, MX)
    assert [t.tag() for t in tags] == [["settles", RID[31], "72", RID[102]], ["settles", RID[3], "1"]] and rest == []
    led.not_final = set()
    tags, rest, _, _ = snp05.plan_settles(due, [], led, None, MX)
    assert [t.tag() for t in tags] == [["settles", RID[3], "73", RID[102]]] and rest == [] and total(tags) == 73
    v = judged(dataclasses.replace(snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1), signer=ISSUER_PK), led)
    assert v.err is None and v.refused == ()
