"""N2 SDK follow-up R3 (go-sharenote n2/sdk-followup 56cbc57): ``LnLedger.owed`` answers a span of ended periods in
one step and ``LnDue`` has an end (SNPS-0048; N2SF-17, N2SF-22), the ``ln:`` gift rule in the issuer's books (SNPS-0049;
N2SF-18), due lists every final unpaid period, 0-owing ones included (SNPS-0050; N2SF-19), held only by the
destination (SNPS-0052; N2SF-21), and the SNP-07 client's sweep mark reset with its offset (SNPS-0051; N2SF-20) —
normal, edge and attack cases."""
from __future__ import annotations

import bisect
import dataclasses
import time

import pytest

from sharenotelib import snp05, snp07
from test_n2_followup import LN_OFFER, RELAYS, RID, owing
from test_n2_r2 import GUEST, H, ln_due, ln_ledger, ln_verdict, ln_zap, periods
from test_snp05 import ISSUER_PK, OF, PAYEE, SERVER_KEYS, judged
from test_snp07_receipts import CLIENT


class GridLedger:
    """An :class:`snp05.LnLedger` as SNP-05 asks a reader to keep one (N2SF-17): the offer's period grid (created,
    length) up to its last ended period, and the guest's pay in the few periods that owe something. ``owed`` answers by
    grid arithmetic and a binary search over the periods with pay — never one step per period."""

    def __init__(self, ended: int, pay: dict[int, int], created: int = 0, length: int = H, offer: str = LN_OFFER):
        self.offer, self.created, self.length, self.ended, self.pay = offer, created, length, ended, pay

    def issuer(self) -> str:
        return ISSUER_PK

    def server_key(self, key: str) -> bool:
        return key in SERVER_KEYS

    def owed(self, offer: str, start: int, end: int) -> int | None:
        if (offer != self.offer or start >= end or start < self.created or end > self.ended
                or (start - self.created) % self.length or (end - self.created) % self.length):
            return None
        starts = sorted(self.pay)
        i = bisect.bisect_left(starts, start)
        j = bisect.bisect_left(starts, end)
        return sum(self.pay[s] for s in starts[i:j])


def sent_of(z: snp05.ZapRequest, state: snp05.SentState, at: int) -> snp05.Sent:
    return snp05.Sent(z, "%064x" % (0xC000 + at), state, at)


# ------------------------------------------------------------------------------------------------ ln: one step (N2SF-17)


def test_attack_ln_range_of_2_40_periods_never_walks():
    """Attack (SNPS-0048): one paid issuer-signed ln: zap naming a range of 2^40 hourly periods is resolved in one step
    by every reader and by the issuer's books: past the last ended period it is unknown (a future period has no pay);
    once ended it is judged by its sum; the books keep its periods out. Neither walks the periods."""
    far = 1 << 40
    g = GridLedger(10 * H, {0: 30, 5 * H: 40})
    t0 = time.monotonic()
    past = ln_zap([snp05.LnPeriod(LN_OFFER, 0, far * H, 70)], 1)
    v = ln_verdict(past, g)
    assert v.err is None and v.refused == (snp05.TagRefusal(0, snp05.TAG_UNKNOWN),) and v.paid_msat == 0
    g.ended = far * H  # the same range once all of it has ended: one sum, judged good, paid
    v = ln_verdict(past, g)
    assert v.err is None and v.refused == () and v.paid_msat == 70
    g.pay[far * H - H] = 0  # the issuer's books: that settled range keeps its periods out
    due = [snp05.LnDue(LN_OFFER, 0, H), snp05.LnDue(LN_OFFER, 5 * H, 6 * H), snp05.LnDue(LN_OFFER, far * H - H, far * H)]
    assert snp05.plan_ln_periods(due, [sent_of(past, snp05.SentState.SETTLED, 1)], GUEST, g, None,
                                 snp05.MAX_ZAP_MSAT) == ([], [], [], [])
    assert time.monotonic() - t0 < 1.0


def test_ln_due_must_be_ended_periods_of_the_ledger():
    """A due period off the grid, overlapping the previous one, empty, not ended or of another offer is the settles
    error (the caller's input); bounds of a range of ended periods are one due entry."""
    led = ln_ledger([10, 20, 30])
    for bad in ([snp05.LnDue(LN_OFFER, 1, H)], [snp05.LnDue(LN_OFFER, 0, H), snp05.LnDue(LN_OFFER, H // 2, H)],
                [snp05.LnDue(LN_OFFER, H, H)], [snp05.LnDue(LN_OFFER, 3 * H, 4 * H)],
                [snp05.LnDue(LN_OFFER, 0, H), snp05.LnDue("%064x" % 0x501, H, 2 * H)],
                [snp05.LnDue(LN_OFFER, H, 2 * H), snp05.LnDue(LN_OFFER, 0, H)]):
        with pytest.raises(snp05.SettlesError):
            snp05.plan_ln_periods(bad, [], GUEST, led, None, snp05.MAX_ZAP_MSAT)
    ps, _, _, _ = snp05.plan_ln_periods([snp05.LnDue(LN_OFFER, 0, 3 * H)], [], GUEST, led, None, snp05.MAX_ZAP_MSAT)
    assert ps == [snp05.LnPeriod(LN_OFFER, 0, 3 * H, 60)]


# ------------------------------------------------------------------------------------------------ ln: gift (N2SF-18)


@pytest.mark.parametrize("msat, open_", [(300, []), (299, [0, 2 * H]), (301, [0, 2 * H])])
def test_ln_range_gift(msat, open_):
    """A wallet that paid B alone, then settled a range A..C, sent the guest A, B and C's pay and B's again: the range
    is refused already-paid, and the books keep A and C paid — never paid a third time. A range short or over its
    periods' pay names nothing paid."""
    led = ln_ledger([100, 100, 100])
    b = ln_zap([snp05.LnPeriod(LN_OFFER, H, 2 * H, 100)], 1)
    ac = ln_zap([snp05.LnPeriod(LN_OFFER, 0, 3 * H, msat)], 2)
    assert ln_verdict(ac, led, [b]).refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),)
    sent = [sent_of(b, snp05.SentState.SETTLED, 10), sent_of(ac, snp05.SentState.SETTLED, 11)]
    ps, rest, _, _ = snp05.plan_ln_periods(ln_due(3), sent, GUEST, led, None, snp05.MAX_ZAP_MSAT)
    assert [p.start for p in ps + rest] == open_


# ------------------------------------------------------------------------------------------------ due lists 0-owing (N2SF-19)


def test_alternate_periods_fold_when_due_lists_the_zero_owing_ones():
    """30 periods of 40 msat in the odd periods 1..59 at [1000, 10^8]: listed with the even ones owing 0, one range of
    1200 that judges clean; listed without them no run reaches the least — every period carried."""
    h = {k: 40 * (k % 2) for k in range(1, 60)}
    led, due = owing(h)
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 1000, 10**8)
    assert [t.tag() for t in tags] == [["settles", RID[1], "1200", RID[59]]] and rest == held == carried == []
    v = judged(dataclasses.replace(snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1), signer=ISSUER_PK), led)
    assert v.err is None and v.refused == ()
    odd = [d for d in due if h[d.period] > 0]
    tags, _, _, carried = snp05.plan_settles(odd, [], led, 1000, 10**8)
    assert tags == [] and len(carried) == 30
    lnl = ln_ledger([0] + [h[k] for k in range(1, 60)])
    ps, rest, held, carried = snp05.plan_ln_periods(ln_due(60)[1:], [], GUEST, lnl, 1000, 10**8)
    assert ps == [snp05.LnPeriod(LN_OFFER, H, 60 * H, 1200)] and rest == held == carried == []


# ------------------------------------------------------------------------------------------------ held (N2SF-21)


def test_held_flag_stable():
    """Whether a period is held depends only on its own msat and the server's bounds: 600 000 at [10^6, 1.5·10^6] is
    carried alone, beside a 1 200 000 that is paid, and beside two — never held between runs where it is carried."""
    for owed in ({0: 600_000}, {0: 600_000, 1: 1_200_000}, {0: 600_000, 1: 1_200_000, 2: 1_200_000}):
        led, due = owing(owed)
        tags, _, held, carried = snp05.plan_settles(due, [], led, 1_000_000, 1_500_000)
        assert held == [] and 0 in periods(carried) and all(t.first != RID[0] for t in tags)
    # 600 000 and 400 000 reach the least together and are paid; 1 200 000 waits
    led, due = owing({0: 600_000, 1: 1_200_000, 2: 400_000})
    tags, rest, held, carried = snp05.plan_settles(due, [], led, 1_000_000, 1_500_000)
    assert [t.msat for t in tags] == [600_000, 400_000] and periods(rest) == [1] and held == carried == []
    # min = max = 1000: 600 and 500 carried (the server takes zaps: no destination fault); 2000 held over the most
    led, due = owing({0: 600, 1: 500, 2: 2000})
    tags, _, held, carried = snp05.plan_settles(due, [], led, 1000, 1000)
    assert tags == [] and periods(held) == [2] and periods(carried) == [0, 1]
    # a server taking no zap holds every period owing something
    assert snp05.plan_settles(due, [], led, None, None)[2] == due


# ------------------------------------------------------------------------------------------------ SNP-07 sweep (N2SF-20)


@pytest.mark.parametrize("off", [-3600.0, -1_800_000_000.0])
def test_attack_identical_call_memory_after_negative_offset(off):
    """Attack (SNPS-0051): an NSP's refusal sets an offset moving the client's clock back (server_time is untrusted).
    The sweep mark is reset with the memory, so 100 distinct calls a second for 20 s keep at most 7 s of them."""
    now = {"t": 1_800_000_000.0}
    c = snp07.Client(None, CLIENT, "https://nsp1.example.com", clock=lambda: now["t"])
    c._stamp("/m", b"first")
    c.set_clock_offset(off)
    assert c._swept == 0
    for s in range(20):
        for i in range(100):
            c._stamp("/m", str(s * 100 + i).encode())
        now["t"] += 1
    assert len(c._signed) <= 700
