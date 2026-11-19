"""N2 SDK follow-up (go-sharenote n2/sdk-followup): one payout zap within the payee server's maxSendable and
MAX_ZAP_MSAT (P3R14-MON-01, SNPS-0001/0022), payout builders bounded (P3R14-AUD-01), a quote no zap pays is not valid
(P3R14-COR-01), a Pay min ignored (N2SF-1), and a linear SNP-08 report split with whole-report rules
(P3R14-LAT-01/02, GO-SHARENOTE-0002/0015) — normal, edge and attack cases."""
from __future__ import annotations

import dataclasses
import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import giftwrap, snp03, snp05, snp06, snp08
from sharenotelib.nostr import Event
from sharenotelib.snp01 import ZBit
from sharenotelib.snp03 import Destination, Pay
from sharenotelib.snp08 import (BlockState, FoundBlock, InvalidReport, Reject, Report, ReportItemSize, RigState, Scope,
                                Shares, Work, Worker)
from test_snp05 import ISSUER_PK, OF, PAYEE, Ledger, LnLedger, judged

from conftest import ALICE, CAROL, NOW, pk

MX = snp05.MAX_ZAP_MSAT
RID = ["%064x" % (0x5000 + i) for i in range(200)]  # final parts of periods 0…199 (one receipt each)
HASH = ["%064x" % (0xBEEF0000 + i) for i in range(400)]
RELAYS = ("wss://r.example",)
LN_OFFER = "%064x" % 0x500
SERVER = "ab" * 32


def owing(msat: dict[int, int]) -> tuple[Ledger, list[snp05.Due]]:
    """A ledger owing ``msat[p]`` for each period p (its final part RID[p]) and the due list of those periods."""
    refs = {RID[p]: snp05.ReceiptRef(OF, False, p, True) for p in msat}
    return Ledger(refs, dict(msat)), [snp05.Due(RID[p], p) for p in sorted(msat)]


def sparse(msat: dict[int, int]) -> tuple[Ledger, list[snp05.Due]]:
    """:func:`owing` where every period between the listed ones has no final part yet: a gap no run spans (N2SF-27
    folds only across a gap that is final, owes nothing and is unpaid)."""
    led, due = owing(msat)
    led.not_final = {p for p in range(due[0].period, due[-1].period) if p not in msat}
    return led, due


def covered(tags: list[snp05.Settles], led: Ledger) -> list[int]:
    """The periods a plan's tags name (a range: every period between its ends)."""
    out: list[int] = []
    for t in tags:
        a = led.receipt(t.first).period
        b = led.receipt(t.last).period if t.is_range else a
        out += range(a, b + 1)
    return out


def total(tags) -> int:
    return sum(t.msat for t in tags)


# ------------------------------------------------------------------------------------------------ zap cap (MON-01)


def test_two_periods_past_max_zap_msat_one_planned_one_left():
    led, due = owing({0: 5 * 10**17, 1: 5 * 10**17})
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, MX)
    assert [t.tag() for t in tags] == [["settles", RID[0], str(5 * 10**17)]] and rest == [due[1]] and held == []
    snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1)  # the planned zap builds
    # a maxSendable past MAX_ZAP_MSAT is capped at it
    assert snp05.plan_settles(due, [], led, None, 1 << 200) == (tags, rest, [], [])


@pytest.mark.parametrize("max_sendable, planned", [(100_000_000, 20), (99_999_999, 19), (5_000_000, 1)])
def test_24_periods_at_a_server_bound(max_sendable, planned):
    led, due = owing({p: 5_000_000 for p in range(24)})
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, max_sendable)
    assert len(tags) == planned and total(tags) <= max_sendable and len(rest) == 24 - planned and held == []
    assert [d.period for d in rest] == list(range(planned, 24))
    # one msat below a period: every period held at the destination (SNP-08 no-pay-address, N2SF-4), none waits
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, 4_999_999)
    assert tags == [] and rest == [] and held == due


@pytest.mark.parametrize("bad", [None, 0, -1, True, False, 1.0, "100", 10**18 * 1.0])
def test_max_sendable_not_a_positive_int_holds_everything(bad):
    """N2SF-4: a missing or non-positive maxSendable is a server no zap can pay — every open period held, no error;
    a paid-up payee still plans nothing."""
    led, due = owing({0: 100, 1: 0, 2: 7})
    assert snp05.plan_settles(due, [], led, None, bad) == ([], [], [due[0], due[2]], [])
    ln = LnLedger({(LN_OFFER, 0): (3600, 1)})
    assert snp05.plan_ln_periods([snp05.LnDue(LN_OFFER, 0)], [], "alice@ln.example", ln, None, bad) == (
        [], [], [snp05.LnPeriod(LN_OFFER, 0, 3600, 1)], [])
    assert snp05.plan_settles([], [], led, None, bad) == ([], [], [], [])
    # the due list is still checked: not the ledger's is the settles error
    with pytest.raises(snp05.SettlesError):
        snp05.plan_settles([due[2], due[0]], [], led, None, bad)


def test_the_range_is_cut_at_the_cap():
    """72 hourly periods of 2·10^16: the range folds 46 (9.2·10^17 ≤ MAX_ZAP_MSAT), the other 26 wait, and the zap
    judges clean."""
    led, due = owing({p: 2 * 10**16 for p in range(72)})
    tags, rest, _, _ = snp05.plan_settles(due, [], led, None, MX)
    assert [t.tag() for t in tags] == [["settles", RID[0], "920000000000000000", RID[45]]]
    assert [d.period for d in rest] == list(range(46, 72))
    v = judged(dataclasses.replace(snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1), signer=ISSUER_PK), led)
    assert v.err is None and v.refused == ()
    # too small for two periods of the run: no range, the singles that fit
    tags, rest, _, _ = snp05.plan_settles(due, [], led, None, 3 * 10**16)
    assert len(tags) == 1 and not tags[0].is_range and len(rest) == 71


def test_a_range_cut_to_one_period_is_no_range_and_zeros_never_end_it():
    """Past 24 periods owed something the run is 0..29 with zeros inside; a cap reached right after the first period
    owing something (zeros in between) leaves no range: singles only, never a zero named alone."""
    msat = {p: (0 if p % 2 else 10) for p in range(60)}
    led, due = owing(msat)
    tags, rest, _, _ = snp05.plan_settles(due, [], led, None, 15)
    assert [t.tag() for t in tags] == [["settles", RID[0], "10"]] and len(rest) == 29
    tags, _, _, _ = snp05.plan_settles(due, [], led, None, 20)  # two periods owed something fit: a range 0..2, ends owing
    assert [t.tag() for t in tags] == [["settles", RID[0], "20", RID[2]]]


def test_the_oldest_past_the_cap_is_left_and_never_blocks_the_rest():
    led, due = owing({0: 1000, 1: 10, 2: 10, 3: 10})
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, 500)
    assert [t.first for t in tags] == [RID[1], RID[2], RID[3]] and rest == [] and held == [due[0]]


def test_a_later_smaller_period_still_joins():
    """The plan does not stop at the first period that does not fit: a later, smaller one joins."""
    led, due = owing({0: 60, 1: 50, 2: 30})
    tags, rest, _, _ = snp05.plan_settles(due, [], led, None, 100)
    assert [t.first for t in tags] == [RID[0], RID[2]] and [d.period for d in rest] == [1]


def test_retrying_after_each_payout_pays_everything_that_fits_never_twice():
    """Attack (a malicious or low-cap payee server): retrying the plan after each payout pays every period that fits
    on its own, never past the bound, never a period twice; only a period past the bound on its own stays held."""
    msat = {p: (p % 7 + 1) * 1000 for p in range(100)}
    msat[50] = 10**9
    led, due = owing(msat)
    cap = 30_000
    sent: list[snp05.Sent] = []
    paid: set[int] = set()
    for rnd in range(200):
        tags, rest, held, _ = snp05.plan_settles(due, sent, led, None, cap)
        assert [d.period for d in held] == [50]
        if not tags:
            assert rest == [] and len(paid) == 99
            return
        assert total(tags) <= cap and len(tags) <= snp05.MAX_SETTLES
        got = covered(tags, led)
        assert not paid & set(got), "a period planned twice"
        paid |= set(got)
        z = snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1)
        z = dataclasses.replace(z, signer=ISSUER_PK, id="%064x" % (0xC000 + rnd))
        sent.append(snp05.Sent(z, HASH[rnd], snp05.SentState.SETTLED, rnd + 1))
    pytest.fail("no end")


@settings(max_examples=300, deadline=None)
@given(st.lists(st.integers(0, 3 * 10**17), min_size=0, max_size=70), st.integers(1, 2 * MX),
       st.sets(st.integers(0, 69), max_size=10))
def test_property_plan_within_the_cap(amounts, cap, gaps):
    """Sum ≤ min(cap, MAX_ZAP_MSAT), ≤ 24 tags, every period owed something in the tags or left exactly once, a period
    owing nothing never left nor named alone, and an empty plan only when no period fits on its own."""
    msat = {p: m for p, m in enumerate(amounts) if p not in gaps}
    led, due = owing(msat)
    tags, rest, held, _ = snp05.plan_settles(due, [], led, None, cap)
    zap_max = min(cap, MX)
    assert total(tags) <= zap_max and len(tags) <= snp05.MAX_SETTLES
    named = covered(tags, led)
    assert len(named) == len(set(named))
    owed = {p for p, m in msat.items() if m > 0}
    left, hold = [d.period for d in rest], [d.period for d in held]
    assert sorted(left) == left and len(left) == len(set(left)) and not set(left) & set(named)
    assert hold == sorted(p for p in owed if msat[p] > zap_max) and not set(hold) & (set(left) | set(named))
    assert owed == (set(named) & owed) | set(left) | set(hold)
    assert all(msat[p] > 0 for p in left)
    assert all(msat[led.receipt(t.first).period] > 0 for t in tags)
    assert all(msat[led.receipt(t.last).period] > 0 for t in tags if t.is_range)
    if not tags:
        assert left == []  # nothing planned: nothing owing something fits (no minSendable here)
    if tags:
        snp05.payout_zap(PAYEE, OF, tags, RELAYS, 1)  # always builds


# ------------------------------------------------------------------------------------------------ builders (AUD-01)


def test_payout_builders_bound_the_sum():
    half = MX >> 1  # 461168601842738790
    over = [snp05.Settles(RID[0], half), snp05.Settles(RID[1], half + 1)]
    with pytest.raises(snp05.ZapError) as e:
        snp05.payout_zap(PAYEE, OF, over, RELAYS, 1)
    assert e.value.args[0] == snp05.ZapError.AMOUNT
    assert snp05.payout_zap(PAYEE, OF, [over[0], snp05.Settles(RID[1], half)], RELAYS, 1).amount_msat == MX
    ps = [snp05.LnPeriod(LN_OFFER, 0, 3600, half), snp05.LnPeriod(LN_OFFER, 3600, 7200, half + 1)]
    with pytest.raises(snp05.ZapError) as e:
        snp05.ln_guest_zap("alice@ln.example", SERVER, ps, RELAYS, 1)
    assert e.value.args[0] == snp05.ZapError.AMOUNT
    ps[1] = dataclasses.replace(ps[1], msat=half)
    assert snp05.ln_guest_zap("alice@ln.example", SERVER, ps, RELAYS, 1).amount_msat == MX
    # one tag of 21 digits: the amount error, before the settles/periods parse (its 20-digit bound)
    with pytest.raises(snp05.ZapError):
        snp05.payout_zap(PAYEE, OF, [snp05.Settles(RID[0], 10**20)], RELAYS, 1)


# ------------------------------------------------------------------------------------------------ ln: plan (MON-01, MON-02)


def _ln_ledger(n=24, msat=5_000_000):
    return {(LN_OFFER, 3600 * k): (3600 * (k + 1), msat) for k in range(n)}


def test_ln_plan_reads_end_and_msat_from_the_ledger_and_drops_zero():
    owed = _ln_ledger()
    owed[(LN_OFFER, 3 * 3600)] = (4 * 3600, 0)  # owes nothing: dropped, no error
    due = [snp05.LnDue(LN_OFFER, 3600 * k) for k in range(24)]
    ps, rest, _, _ = snp05.plan_ln_periods(due, [], "alice@ln.example", LnLedger(owed), None, 100_000_000)
    assert len(ps) == 20 and len(rest) == 3 and ps[3].start == 4 * 3600
    assert ps[0] == snp05.LnPeriod(LN_OFFER, 0, 3600, 5_000_000)
    assert all(p.start != 3 * 3600 for p in ps + rest)
    snp05.ln_guest_zap("alice@ln.example", SERVER, ps, RELAYS, 1)
    # the oldest past the bound on its own waits; the others go
    owed[(LN_OFFER, 0)] = (3600, 2 * 10**8)
    ps, rest, held, _ = snp05.plan_ln_periods(due, [], "alice@ln.example", LnLedger(owed), None, 100_000_000)
    assert len(ps) == 20 and ps[0].start == 3600 and len(rest) == 2 and held == [snp05.LnPeriod(LN_OFFER, 0, 3600, 2 * 10**8)]
    # two periods of 5·10^17 at no server bound: one planned, one left
    two = {(LN_OFFER, 0): (3600, 5 * 10**17), (LN_OFFER, 3600): (7200, 5 * 10**17)}
    ps, rest, _, _ = snp05.plan_ln_periods([snp05.LnDue(LN_OFFER, 0), snp05.LnDue(LN_OFFER, 3600)], [], "alice@ln.example",
                                     LnLedger(two), None, MX)
    assert len(ps) == 1 and len(rest) == 1


@pytest.mark.parametrize("owed_value", [None, (3600, -1), (3600, 1.0), (3600, True), (3600, None)])
def test_ln_plan_refuses_a_ledger_amount_that_is_no_msat(owed_value):
    """Attack (an insider's broken ledger): a negative or non-int msat is never planned — the settles error."""
    owed = {} if owed_value is None else {(LN_OFFER, 0): owed_value}
    with pytest.raises(snp05.SettlesError):
        snp05.plan_ln_periods([snp05.LnDue(LN_OFFER, 0)], [], "alice@ln.example", LnLedger(owed), None, MX)


def test_ln_due_is_one_period_by_its_start():
    """N2SF-25: a due period is named by its start; its end and msat are always the ledger's."""
    assert [f.name for f in dataclasses.fields(snp05.LnDue)] == ["offer", "start"]


# ------------------------------------------------------------------------------------------------ quote (COR-01)


@pytest.mark.parametrize("amount, ok", [(MX, True), (MX + 1, False), (1 << 64, False), (10**20 - 1, False)])
def test_a_quote_no_zap_can_pay_is_not_valid(amount, ok):
    order = "%064x" % 0x0D
    r = giftwrap.rumor(pk(ALICE).hex(), snp06.QUOTE_KIND, [["e", order], ["amount", str(amount)], ["expiration", "9"]],
                       "", NOW)
    if ok:
        assert snp06.Quote.from_rumor(r).amount_msat == amount
    else:
        with pytest.raises(snp06.InvalidQuote):
            snp06.Quote.from_rumor(r)


# ------------------------------------------------------------------------------------------------ Pay min (N2SF-1)


@pytest.mark.parametrize("m", [["2", "msat"], ["2", "usd"], ["01", "SAT"], ["2"], [], ["-0", "sat", "x"]])
def test_a_pay_min_tag_is_ignored(m):
    """N2SF-1 (deletion): a Pay has no min — a min tag of any shape, once or twice, is ignored, as any other name."""
    from sharenotelib.nostr import sign_event
    tags = [["d", "lightning"], ["pay", "lightning", "alice@ln.example"], ["min"] + m, ["min", "1", "sat"]]
    p = Pay.from_event(sign_event(ALICE, snp03.PAY_KIND, tags, "", NOW))
    assert p.destinations == (Destination("lightning", "alice@ln.example"),) and not hasattr(p, "min")
    assert not hasattr(snp03, "Due") and not hasattr(p, "due")
    assert ["min"] not in [t[:1] for t in p.tags()]


# ------------------------------------------------------------------------------------------------ SNP-08 report split (LAT-01/02)

E = "e" * 64
RIG = pk(CAROL).hex()
NAMES = ["rig", "a<b>&c", 'q"uote', "back\\slash", "nl\nx", "é-ü", " sep", "x" * 40]


def _worker(rnd: random.Random, i: int) -> Worker:
    name = f"{rnd.choice(NAMES)}-{i}"
    return Worker(name, rnd.choice(["sha256d-aux", "scrypt-aux"]), rnd.randrange(10**12), NOW - rnd.randrange(10**6),
                  since=rnd.choice([0, NOW - 100]),
                  shares=rnd.choice([None, Shares(rnd.randrange(10**6), rnd.randrange(100), rnd.randrange(100))]),
                  rejects=tuple(Reject(r, rnd.randrange(1, 99)) for r in rnd.sample(["low-diff", "stale", "dup"], rnd.randrange(3))),
                  diff=rnd.choice([None, ZBit(20)]))


def sample_report(rnd: random.Random, scope: Scope) -> Report:
    n = rnd.randrange(0, 40)
    workers = tuple(_worker(rnd, i) for i in range(n))
    found = tuple(FoundBlock("flokicoin-regtest", "%064x" % (0xF0 + i), BlockState.ACCEPTED,
                             rnd.choice(["", "not-delivered"])) for i in range(rnd.randrange(0, 5)))
    kw: dict = dict(scope=scope, e=E, state=RigState.MINING, since=NOW, rates=(("sha256d-aux", 1),), workers=workers,
                    found=found)
    if scope is Scope.OWNER:
        kw.update(work=Work.USUAL, queue=rnd.randrange(5))
    return Report(**kw)


def trial_split(rp: Report, max_bytes: int):
    """The packer :meth:`Report.rumors` had before P3R14-LAT-01, kept as the reference: greedy, each item tried by
    building the part with it and measuring the JSON. The number of items in each part, or None when one fits nowhere."""
    rp = dataclasses.replace(rp, count=len(rp.workers))
    items = [w.tags() for w in rp.workers] + [[f.tag()] for f in rp.found]
    glob = rp._global_tags()

    def fits(group) -> bool:
        tags = list(glob) + [t for it in group for t in it] + [["part", "99999", "99999"]]
        return snp08.rumor_size(giftwrap.rumor(RIG, snp08.REPORT_KIND, tags, "", 1)) <= max_bytes

    if not fits([]):
        return None
    sizes, cur = [], []
    for it in items:
        if fits(cur + [it]):
            cur = cur + [it]
            continue
        if not fits([it]):
            return None
        if cur:
            sizes.append(len(cur))
        cur = [it]
    return sizes + [len(cur)]


def _items_in(r: Event) -> int:
    return len(r.all("worker")) + len(r.all("found"))


@settings(max_examples=200, deadline=None)
@given(st.integers(0, 2**32), st.integers(1, 6000), st.sampled_from([Scope.OWNER, Scope.GUEST]))
def test_linear_split_equals_the_trial_build_packer(seed, max_bytes, scope):
    rp = sample_report(random.Random(seed), scope)
    whole = snp08.rumor_size(rp.rumors(RIG, 1)[0])
    try:
        out = rp.rumors(RIG, 1, max_bytes)
    except ReportItemSize:
        out = None
    if whole <= max_bytes:
        assert out is not None and len(out) == 1
        return
    want = trial_split(rp, max_bytes)
    if want is None:
        assert out is None
        return
    assert out is not None and [_items_in(r) for r in out] == want
    assert all(snp08.rumor_size(r) <= max_bytes for r in out)
    if len(out) > 1:
        assert [list(r.all("part")[0]) for r in out] == [[str(i + 1), str(len(out))] for i in range(len(out))]


def test_tag_size_adds():
    """A rumor's JSON is its size without tags plus each tag's size and one comma between tags, escapes, non-ASCII
    text, HTML characters and U+2028 included."""
    tags = [["e", E], ["worker", 'a<b>&"\\\né   ', "x"], [], ["part", "1", "2"]]
    empty = snp08.rumor_size(giftwrap.rumor(RIG, snp08.REPORT_KIND, [], "", 1)) - 2  # "[]"
    want = empty + 2 + len(tags) - 1 + sum(snp08.tag_size(t) for t in tags)
    assert snp08.rumor_size(giftwrap.rumor(RIG, snp08.REPORT_KIND, tags, "", 1)) == want


def _big(n: int) -> Report:
    return Report(Scope.OWNER, E, RigState.MINING, 1, Work.USUAL, queue=1,
                  workers=tuple(Worker(f"rig-{i}", "scrypt-aux", i * 1000, 1731000000, since=1730000000,
                                       shares=Shares(i, 1, 2)) for i in range(n)))


def test_split_is_linear(monkeypatch):
    """Scale (P3R14-LAT-01): a split builds the whole rumor, the envelope and each final part once — never one trial
    build per worker — and reads back the whole and each part once."""
    builds, reads = [0], [0]
    rumor, from_rumor = giftwrap.rumor, Report.from_rumor.__func__  # type: ignore[attr-defined]

    def counting_rumor(*a, **kw):
        builds[0] += 1
        return rumor(*a, **kw)

    def counting_read(cls, *a, **kw):
        reads[0] += 1
        return from_rumor(cls, *a, **kw)

    monkeypatch.setattr(snp08.giftwrap, "rumor", counting_rumor)
    monkeypatch.setattr(Report, "from_rumor", classmethod(counting_read))
    out = _big(4000).rumors(RIG, 1, 65536)
    assert len(out) > 1 and builds[0] == len(out) + 2 and reads[0] == len(out) + 1
    builds[0] = reads[0] = 0
    assert len(_big(4000).rumors(RIG, 1)) == 1 and builds[0] == 1 and reads[0] == 1  # unsplit: one build, one read


@pytest.mark.parametrize("max_bytes", [0, 1000])
def test_rules_only_the_whole_report_shows_split_or_not(max_bytes):
    """P3R14-LAT-02 (attack: a rig hiding a worker twice across parts): a worker named twice or a block found twice is
    refused whether the report is split or not."""
    rp = _big(40)
    workers = list(rp.workers)
    workers[39] = dataclasses.replace(workers[39], name=workers[0].name)
    with pytest.raises(InvalidReport) as e:
        dataclasses.replace(rp, workers=tuple(workers)).rumors(RIG, 1, max_bytes)
    assert not isinstance(e.value, ReportItemSize)
    with pytest.raises(InvalidReport):
        dataclasses.replace(rp, workers=tuple(workers)).check()
    fb = FoundBlock("dogecoin-regtest", E, BlockState.ACCEPTED)
    with pytest.raises(InvalidReport) as e:
        dataclasses.replace(rp, found=(fb, fb)).rumors(RIG, 1, max_bytes)
    assert not isinstance(e.value, ReportItemSize)
    # the same block on two chains is two blocks
    other = dataclasses.replace(fb, chain="flokicoin-regtest")
    assert dataclasses.replace(rp, found=(fb, other)).rumors(RIG, 1, max_bytes)


def test_a_value_no_reader_reads_comes_before_the_item_size():
    """Go's fuzz found the order matters: a queue of 2^53 with an oversize worker is the report error, never
    report-item-size, wherever the oversize worker stands."""
    rp = dataclasses.replace(_big(3), queue=2**53)
    for ws in (rp.workers + (Worker("x" * 2000, "scrypt-aux", 1, NOW),), (Worker("x" * 2000, "scrypt-aux", 1, NOW),) + rp.workers):
        with pytest.raises(InvalidReport) as e:
            dataclasses.replace(rp, workers=ws).rumors(RIG, 1, 1000)
        assert not isinstance(e.value, ReportItemSize)
    with pytest.raises(ReportItemSize):
        dataclasses.replace(_big(3), workers=(Worker("x" * 2000, "scrypt-aux", 1, NOW),)).rumors(RIG, 1, 1000)
