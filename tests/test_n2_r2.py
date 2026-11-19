"""N2 SDK follow-up R2 (go-sharenote n2/sdk-followup b5a79f1): one linear planner frame with a fourth list ``carried``
(SNPS-0043/0044/0046; N2SF-10, N2SF-14), ``ln:`` period tags naming a range of consecutive periods (SNPS-0045;
N2SF-11, N2SF-15), and the SNP-07 client signing an identical call one second past the earlier one (SNPS-0042;
N2SF-13, N2SF-16) — normal, edge and attack cases."""
from __future__ import annotations

import dataclasses
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp05, snp07
from sharenotelib.snp07 import pb
from test_n2_followup import LN_OFFER, RELAYS, RID, SERVER, owing, total
from test_snp05 import ISSUER_PK, OF, PAYEE, Ledger, LnLedger, judged, paid_zap
from test_snp07_receipts import CLIENT, server  # noqa: F401  (the gRPC fixture)

GUEST = "alice@ln.example"
H = 3600


def periods(ds: list[snp05.Due]) -> list[int]:
    return [d.period for d in ds]


def ln_ledger(msat: list[int], offer: str = LN_OFFER) -> LnLedger:
    """Consecutive hourly periods 0, 1, … of ``offer`` owing ``msat[k]`` each."""
    return LnLedger({(offer, k * H): ((k + 1) * H, m) for k, m in enumerate(msat)})


class FastLedger(Ledger):
    """The test ledger with a per-period lookup (its owed is linear in the periods: the attack times the planner)."""

    def owed(self, s):
        if s.pot or s.from_ != s.to:
            return super().owed(s)
        return self.owed_p.get(s.from_, 0)


def ln_due(n: int, offer: str = LN_OFFER) -> list[snp05.LnDue]:
    return [snp05.LnDue(offer, k * H) for k in range(n)]


def ln_zap(ps, n: int = 1) -> snp05.ZapRequest:
    z = snp05.ln_guest_zap(GUEST, SERVER, ps, RELAYS, 1)
    return dataclasses.replace(z, signer=ISSUER_PK, id="%064x" % (0xE000 + n))


def ln_verdict(z, led, before=()):
    """``z``'s verdict after the payments ``before`` (receipts created at 0, ``z``'s at 1)."""
    pz = paid_zap(z, "%064x" % 0xFF, 1)
    pays = [paid_zap(b, "%064x" % (0xA0 + i), 0) for i, b in enumerate(before)]
    return next(v for v in snp05.judge_ln_payouts([pz, *pays], GUEST, led) if v.paid is pz)


# ------------------------------------------------------------------------------------------------ linear frame (N2SF-10/14)


def test_range_pushes_out_an_older_period_that_pays_alone():
    """N2SDKR2-ATT-02 (SNPS-0044): past 24 periods the range is planned first and pushes out period 1 (950) that fits
    the bounds alone; the plan below the least is planned again, without a range, from period 1: 950 + five × 10."""
    led, due = owing({1: 950, **{k: 10 for k in range(3, 33)}})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 900, 1000)
    assert len(tags) == 6 and tags[0].first == RID[1] and total(tags) == 1000
    assert len(rest) == 25 and held == [] and carried == []
    v = judged(dataclasses.replace(snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1), signer=ISSUER_PK), led)
    assert v.err is None and v.refused == ()


def test_600000_then_three_of_1200000():
    led, due = owing({0: 600_000, 1: 1_200_000, 2: 1_200_000, 3: 1_200_000})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 1_000_000, 1_500_000)
    assert [t.first for t in tags] == [RID[1]] and periods(rest) == [2, 3] and periods(held) == [0] and carried == []


@pytest.mark.parametrize("bound,tags_n,rest_n,held_n", [(1000, 0, 0, 100), (1998, 1, 98, 0)])
def test_min_equals_max_over_100_periods_of_999(bound, tags_n, rest_n, held_n):
    led, due = owing({k: 999 for k in range(100)})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, bound, bound)
    assert (len(tags), len(rest), len(held), carried) == (tags_n, rest_n, held_n, [])
    if tags:  # min = max = 1998: no range folds below 24 tags, so two singles; at > 24 a range of two
        assert total(tags) == 1998


def test_min_equals_max_30_over_three_of_10():
    led, due = owing({0: 10, 1: 10, 2: 10})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 30, 30)
    assert len(tags) == 3 and total(tags) == 30 and rest == held == carried == []


@pytest.mark.parametrize("ln", [False, True])
def test_attack_tight_bounds_10000_periods_is_linear(ln):
    """N2SDKR2-ATT-01 (SNPS-0043), attack: a payee whose server answers minSendable = maxSendable = 1000 and who is
    owed 999 in each of 10 000 periods never stalls the issuer's payout run (formerly one restart per period): the plan
    is one linear pass, everything held. At [1998, 1998] an ln: guest's run folds into a range of two periods."""
    n = 10_000
    t0 = time.monotonic()
    if ln:
        led = ln_ledger([999] * n)
        ps, rest, held, carried = snp05.plan_ln_periods(ln_due(n), [], GUEST, led, 1000, 1000)
    else:
        rid = ["%064x" % (0x100000 + k) for k in range(n)]
        led_s = FastLedger({rid[k]: snp05.ReceiptRef(OF, False, k, True) for k in range(n)}, {k: 999 for k in range(n)})
        due = [snp05.Due(rid[k], k) for k in range(n)]
        ps, rest, held, carried = snp05.plan_settles(due, [], led_s, 1000, 1000)
    assert time.monotonic() - t0 < 2.0
    assert ps == [] and rest == [] and len(held) == n and carried == []
    if ln:
        ps, rest, held, _ = snp05.plan_ln_periods(ln_due(n), [], GUEST, led, 1998, 1998)
        assert ps == [snp05.LnPeriod(LN_OFFER, 0, 2 * H, 1998)] and len(rest) == n - 2 and held == []


@settings(max_examples=300, deadline=None)
@given(st.lists(st.integers(0, 2000), max_size=60), st.integers(0, 3000), st.integers(0, 3000))
def test_property_frame_lists(amounts, mn, mx):
    """carried only when all owed within the bound is below the least; a held period within the bound owes less than
    the least; tags, rest, held and carried cover every period owing something once; an empty plan leaves no rest."""
    msat = dict(enumerate(amounts))
    led, due = owing(msat)
    tags, rest, held, carried = snp05.plan_settles(due, [], led, mn or None, mx or None)
    lo = max(mn, 1)
    hi = min(mx, snp05.MAX_ZAP_MSAT) if mx > 0 and lo <= mx else 0
    owed = sorted(p for p, m in msat.items() if m > 0)
    named = []
    for t in tags:
        a = led.receipt(t.first).period
        b = led.receipt(t.last).period if t.is_range else a
        named += [p for p in range(a, b + 1) if msat[p] > 0]
    assert sorted(named + periods(rest) + periods(held) + periods(carried)) == owed
    within = sum(m for m in msat.values() if m <= hi)
    if carried:
        assert within < lo and tags == [] and rest == [] and held == [p for p in due if msat[p.period] > hi]
    assert all(msat[p] < lo for p in periods(held) if msat[p] <= hi)
    if tags:
        assert lo <= total(tags) <= hi
    else:
        assert rest == []


# ------------------------------------------------------------------------------------------------ ln: ranges (N2SF-11)


def _six():
    led = ln_ledger([30, 30, 0, 30, 30, 30])  # period 2 owes nothing: only ever inside a range
    return led


def test_ln_range_over_six_periods_settles_whole():
    led = _six()
    v = ln_verdict(ln_zap([snp05.LnPeriod(LN_OFFER, 0, 6 * H, 150)]), led)
    assert v.err is None and v.refused == () and v.paid_msat == 150


@pytest.mark.parametrize("p,reason", [
    (snp05.LnPeriod(LN_OFFER, 0, 6 * H - 1, 150), snp05.TAG_UNKNOWN),  # end inside a period
    (snp05.LnPeriod(LN_OFFER, 0, 7 * H, 150), snp05.TAG_UNKNOWN),  # end past the last
    (snp05.LnPeriod(LN_OFFER, 1, 6 * H, 150), snp05.TAG_UNKNOWN),  # start inside a period
    (snp05.LnPeriod(LN_OFFER, 0, 6 * H, 149), snp05.TAG_AMOUNT),
    (snp05.LnPeriod(LN_OFFER, 0, 6 * H, 151), snp05.TAG_AMOUNT),
    (snp05.LnPeriod("%064x" % 0x501, 0, 6 * H, 150), snp05.TAG_UNKNOWN),  # another offer's periods
])
def test_ln_range_refused(p, reason):
    v = ln_verdict(ln_zap([p], 2), _six())
    assert v.err is None and [(r.index, r.reason) for r in v.refused] == [(0, reason)] and v.paid_msat == 0


def test_ln_range_over_a_period_paid_before_is_already_paid():
    one = ln_zap([snp05.LnPeriod(LN_OFFER, 3 * H, 4 * H, 30)], 3)
    v = ln_verdict(ln_zap([snp05.LnPeriod(LN_OFFER, 0, 6 * H, 150)], 4), _six(), [one])
    assert [(r.index, r.reason) for r in v.refused] == [(0, snp05.TAG_ALREADY_PAID)] and v.paid_msat == 0


@pytest.mark.parametrize("tags", [
    [["period", LN_OFFER, "0", "7200", "60"], ["period", LN_OFFER, "3600", "10800", "30"]],
    [["period", LN_OFFER, "0", "21600", "150"], ["period", LN_OFFER, "7200", "10800", "1"]],
    [["period", LN_OFFER, "0", "3600", "30"], ["period", LN_OFFER, "0", "3600", "30"]],
    [["period", LN_OFFER, "3600", "7200", "30"], ["period", LN_OFFER, "0", "3601", "30"]],  # out of order, one second
])
def test_attack_overlapping_period_tags_refused_at_the_zap_level(tags):
    with pytest.raises(snp05.SettlesError):
        snp05.parse_ln_periods(tags + [["e", LN_OFFER]], sum(int(t[4]) for t in tags))


def test_adjacent_period_tags_do_not_overlap():
    tags = [["period", LN_OFFER, "0", "7200", "60"], ["period", LN_OFFER, "7200", "21600", "90"], ["e", LN_OFFER]]
    assert len(snp05.parse_ln_periods(tags, 150)) == 2


def test_ln_plan_folds_tiny_periods_into_one_range():
    led = ln_ledger([30] * 40)
    ps, rest, held, carried = snp05.plan_ln_periods(ln_due(40), [], GUEST, led, 1000, snp05.MAX_ZAP_MSAT)
    assert ps == [snp05.LnPeriod(LN_OFFER, 0, 40 * H, 1200)] and rest == held == carried == []
    v = ln_verdict(ln_zap(ps, 5), led)
    assert v.err is None and v.refused == ()
    ps, _, _, carried = snp05.plan_ln_periods(ln_due(24), [], GUEST, led, 1000, snp05.MAX_ZAP_MSAT)
    assert ps == [] and len(carried) == 24
    # the issuer's books: after that range is paid nothing is owed; a pending range keeps all of its periods out
    paid = snp05.Sent(ln_zap([snp05.LnPeriod(LN_OFFER, 0, 40 * H, 1200)], 6), "%064x" % 6, snp05.SentState.SETTLED, 1)
    ps, rest, _, _ = snp05.plan_ln_periods(ln_due(40), [paid], GUEST, led, 1000, snp05.MAX_ZAP_MSAT)
    assert ps == rest == []
    pend = snp05.Sent(ln_zap([snp05.LnPeriod(LN_OFFER, 0, 30 * H, 900)], 7), "%064x" % 7, snp05.SentState.PENDING, 0)
    ps, _, _, carried = snp05.plan_ln_periods(ln_due(40), [pend], GUEST, led, 1000, snp05.MAX_ZAP_MSAT)
    assert ps == [] and len(carried) == 10 and carried[0].start == 30 * H


def test_ln_plan_27_open_periods_one_range_two_singles():
    """Periods 0, 1 and 4 paid before; 27 open (2, 3, 5..29): the run 5..29 folds into one range, 2 and 3 single."""
    led = ln_ledger([100] * 30)
    before = [snp05.Sent(ln_zap([snp05.LnPeriod(LN_OFFER, k * H, (k + 1) * H, 100)], 10 + k), "%064x" % (0x100 + k),
                         snp05.SentState.SETTLED, k) for k in (0, 1, 4)]
    ps, rest, held, carried = snp05.plan_ln_periods(ln_due(30), before, GUEST, led, None, snp05.MAX_ZAP_MSAT)
    assert ps == [snp05.LnPeriod(LN_OFFER, 5 * H, 30 * H, 2500), snp05.LnPeriod(LN_OFFER, 2 * H, 3 * H, 100),
                  snp05.LnPeriod(LN_OFFER, 3 * H, 4 * H, 100)]
    assert rest == held == carried == []
    v = ln_verdict(ln_zap(ps, 9), led, [b.zap for b in before])
    assert v.err is None and v.refused == ()


@settings(max_examples=200, deadline=None)
@given(st.lists(st.integers(0, 255), max_size=120), st.integers(0, 3000), st.integers(0, 2000))
def test_property_ln_plan_judged_clean_and_covering(owed, cap, mn):
    """FuzzPlanLnPeriods: within the bounds and 24 tags, never overlapping, judged without refusal; tags and the rest,
    held and carried lists cover exactly the due periods owing something."""
    msat = [(1 << 20) if b >= 0xF0 else b for b in owed]
    led = ln_ledger(msat)
    due = [snp05.LnDue(LN_OFFER, k * H) for k, b in enumerate(owed) if b % 7 != 3]
    some = sum(1 for d in due if msat[d.start // H] > 0)
    hi = cap or snp05.MAX_ZAP_MSAT
    ps, rest, held, carried = snp05.plan_ln_periods(due, [], GUEST, led, mn, hi)
    if ps:
        z = ln_zap(ps)
        assert max(mn, 1) <= z.amount_msat <= hi and len(ps) <= snp05.MAX_SETTLES
        v = ln_verdict(z, led)
        assert v.err is None and v.refused == ()
    covered = sum(1 for p in ps for s in range(p.start, p.end, H) if msat[s // H] > 0)
    assert covered + len(rest) + len(held) + len(carried) == some


# ------------------------------------------------------------------------------------------------ SNP-07 identical calls (N2SF-13)


def test_identical_calls_authenticate(server):  # noqa: F811
    grpc, ch, svc, clock = server
    c = snp07.Client(ch, CLIENT, "https://nsp1.example.com", clock=lambda: clock["now"])  # a clock that never moves
    for _ in range(3):
        assert c.chain_info(pb.ChainInfoRequest(with_events=True)).credit_cap_seconds == 31 * 86400
    for _ in range(3):  # a byte-identical resubmission
        assert not c.submit_block(pb.BlockSubmission(group="g")).HasField("auth_error")
    assert len(svc.calls) == 3


def test_distinct_calls_keep_the_clock_second():
    c = snp07.Client(None, CLIENT, "https://nsp1.example.com", clock=lambda: 1_800_000_000.5)
    m = "/sharenote.snp07.v1.Templates/ChainInfo"
    assert [c._stamp(m, bytes([i])) for i in range(3)] == [1_800_000_000] * 3
    assert [c._stamp(m, b"x") for _ in range(3)] == [1_800_000_000, 1_800_000_001, 1_800_000_002]
    assert c._stamp("/sharenote.snp07.v1.Templates/Account", b"x") == 1_800_000_000  # another method: distinct


def test_stamp_memory_is_swept():
    now = {"t": 1_800_000_000.0}
    c = snp07.Client(None, CLIENT, "https://nsp1.example.com", clock=lambda: now["t"])
    for i in range(1000):
        c._stamp("/m", i.to_bytes(4, "big"))
    now["t"] += 10
    c._stamp("/m", b"later")
    assert len(c._signed) == 1


def test_attack_identical_call_flood_is_bounded(server):  # noqa: F811
    """A client resubmitting as fast as it can: the created_at grows one second a call and the NSP's clock window
    bounds it — past 60 identical calls in one frozen second it is clock-skew, never one event id accepted twice."""
    grpc, ch, svc, clock = server
    c = snp07.Client(ch, CLIENT, "https://nsp1.example.com", clock=lambda: clock["now"])
    for i in range(200):
        try:
            c.chain_info(pb.ChainInfoRequest())
        except grpc.RpcError as e:
            r = snp07.parse_refusal(snp07.status_details_bin(e.trailing_metadata()))
            assert i > 60 and r.code in ("auth-invalid", "rate-limited"), (i, r)
            assert r.code != "auth-invalid" or r.metadata.get("why") == "clock-skew"
            return
    pytest.fail("no bound")


def test_a_client_ahead_retries_the_same_call_after_its_offset(server):  # noqa: F811
    """GO-SHARENOTE-0017: a client 2 min ahead is refused clock-skew; once its offset is set, the identical retry is
    signed on the corrected clock — not one second past the refused (future) created_at."""
    grpc, ch, svc, clock = server
    c = snp07.Client(ch, CLIENT, "https://nsp1.example.com", clock=lambda: clock["now"] + 120)
    with pytest.raises(grpc.RpcError):
        c.chain_info(pb.ChainInfoRequest())
    c.set_clock_offset(-120)
    assert c.chain_info(pb.ChainInfoRequest()).credit_cap_seconds == 31 * 86400
    assert c.chain_info(pb.ChainInfoRequest()).credit_cap_seconds == 31 * 86400  # and identical again: one second on
