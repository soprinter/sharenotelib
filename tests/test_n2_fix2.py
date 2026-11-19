"""N2 SDK fix 2 and fix 3 (go-sharenote ``snp05/n2sf_fix2_test.go``): the issuer's settles books never judge its own
payments (SNPS-0057; N2SF-29), each tag in form is read on its own whatever the zap level (SNPS-0058), the pot is
planned alone (SNPS-0061), and books the ledger cannot read refuse the plan (SNPS-0062, SNPS-0063; N2SF-32)."""

from __future__ import annotations

import dataclasses

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp05

from test_n2_followup import RID, owing
from test_n2_r2 import GUEST, H, ln_verdict, ln_zap
from test_n2_r3 import sent_of
from test_n2_r4 import hour_grid, hours, starts
from test_snp05 import ISSUER_PK, OF, PAYEE, paid_zap

MX = snp05.MAX_ZAP_MSAT
OTHER = "%064x" % 0xF01
POT = "%064x" % 0x5050
STRANGER = "11" * 32
U64 = (1 << 64) - 1


def own(tags, amount: int, n: int = 1, e: bool = True, signer: str = ISSUER_PK) -> snp05.ZapRequest:
    """A payout zap request the issuer signed for PAYEE: its payee tag, its e tag (unless ``e`` is False), then
    ``tags`` as given, at ``amount`` — built directly, so a zap no SDK builder would build (a later version's)."""
    head = [("payee", PAYEE)] + ([("e", OF)] if e else [])
    return snp05.ZapRequest(PAYEE, amount, ("wss://r.example",), tuple(head + [tuple(t) for t in tags]), 1,
                            signer=signer, id="%064x" % (0xF1F2000 + n))


def zap_of(tags: list[snp05.Settles], n: int = 1) -> snp05.ZapRequest:
    return own([t.tag() for t in tags], sum(t.msat for t in tags), n)


def verdict(z: snp05.ZapRequest, led) -> snp05.PayoutVerdict:
    return snp05.judge_payouts([paid_zap(z, "%064x" % 0x900, 1)], led)[0]


BOOKS = (snp05.SentState.SETTLED, snp05.SentState.PENDING)


def test_attack_settles_ledger_behind_its_receipts():
    """SNPS-0062 (N2SF-32): 40 periods of 100 paid by one settled (or pending) range 0..39; the ledger then falls behind
    (the final parts of 30..39 missing) and due is 0..29: the range's last receipt is unknown, so the plan is refused
    naming it (:class:`BooksBehindError`), never empty like a paid-up payee — 0..29 are never paid twice and the
    operator is told. Caught up, only period 40 is planned."""
    led, due = owing({k: 100 for k in range(40)})
    tags, _, _, _ = snp05.plan_settles(due, [], led, None, MX)
    assert [t.tag() for t in tags] == [["settles", RID[0], "4000", RID[39]]]
    for state in BOOKS:
        sent = [sent_of(zap_of(tags), state)]
        assert snp05.plan_settles(due, sent, led, None, MX) == ([], [], [], [])
        behind, _ = owing({k: 100 for k in range(30)})
        must_behind(lambda: snp05.plan_settles(due[:30], sent, behind, None, MX), [RID[39]], [])
        ahead, all41 = owing({k: 100 for k in range(41)})
        again, rest, _, _ = snp05.plan_settles(all41, sent, ahead, None, MX)
        assert [t.tag() for t in again] == [["settles", RID[40], "100"]] and rest == []
    # a receipt that never returns (a restore re-minted the part under a new id): refused every run, for every offer
    # of the payee — never a silent stop, never a period paid twice; a failed payment names nothing
    led.refs[POT] = snp05.ReceiptRef(OTHER, False, 0, True)
    gone_id = "%064x" % 0xDEAD
    gone = own([["settles", gone_id, "100"]], 100, 2)
    for _ in range(2):
        must_behind(lambda: snp05.plan_settles([snp05.Due(POT, 0)], [sent_of(gone, snp05.SentState.SETTLED)], led,
                                               None, MX), [gone_id], [])
        must_behind(lambda: snp05.plan_settles(due[:3], [sent_of(gone, snp05.SentState.SETTLED)], led, None, MX),
                    [gone_id], [])
    assert len(snp05.plan_settles([snp05.Due(POT, 0)], [sent_of(gone, snp05.SentState.FAILED)], led, None, MX)[0]) == 1
    assert len(snp05.plan_settles(due[:3], [sent_of(gone, snp05.SentState.FAILED)], led, None, MX)[0]) == 3


def must_behind(plan, receipts: list[str], payments: list[str]) -> None:
    """``plan()`` raises a :class:`BooksBehindError` (never a SettlesError or SentError) naming exactly ``receipts``
    and the payment hashes ``payments``."""
    with pytest.raises(snp05.BooksBehindError) as ei:
        plan()
    assert not isinstance(ei.value, (snp05.SettlesError, snp05.SentError))
    assert (ei.value.receipts, ei.value.payments) == (receipts, payments)


def test_attack_settles_own_range_never_rejudged():
    """SNPS-0057: 30 periods of 40 paid by one settled range of 1200; the ledger then answers a middle period as not
    final, a range end as owing nothing, a period as owing more — a reader refuses the tag each time, yet the issuer
    plans nothing: no period is paid twice."""
    led, due = owing({k: 40 for k in range(30)})
    tags, _, _, _ = snp05.plan_settles(due, [], led, None, MX)
    assert len(tags) == 1 and tags[0].msat == 1200
    sent = [sent_of(zap_of(tags), snp05.SentState.SETTLED)]
    for change in (lambda: led.not_final.add(12), lambda: led.owed_p.__setitem__(29, 0),
                   lambda: led.owed_p.__setitem__(5, 41)):
        change()
        v = verdict(sent[0].zap, led)
        assert v.err is None and len(v.refused) == 1
        open_ = [d for d in due if d.period not in led.not_final and led.owed_p[d.period] > 0]
        assert snp05.plan_settles(open_, sent, led, None, MX) == ([], [], [], [])


def test_attack_own_zap_of_a_newer_form_blocks():
    """SNPS-0058, SNPS-0063 (N2SF-29, N2SF-32): the issuer's zap whose zap level this SDK does not read still names
    each tag in form on its own — 25 tags, no e tag —, settled or pending. When its tags in form do not add up to its
    amount (a later version's tag such as settles2 or period2 carrying msat, a bonus tag) the books cannot know what it
    paid: the plan is refused naming the payment, never planned again; a reader settles nothing of such a zap. A failed
    one names and reads nothing."""
    led, due = owing({k: 100 for k in range(30)})
    wide = own([["settles", RID[k], "100"] for k in range(4, 29)], 2500, 2)
    no_e = own([["settles", RID[29], "100"]], 100, 3, e=False)
    for state in BOOKS:
        sent = [sent_of(own([["settles", RID[0], "100"], ["settles", RID[1], "300", RID[3]]], 400, 1), state, 1),
                sent_of(wide, state, 2), sent_of(no_e, state, 3)]
        assert snp05.plan_settles(due, sent, led, None, MX) == ([], [], [], []), state
    bonus = own([["settles", RID[0], "100"], ["settles", RID[1], "300", RID[3]], ["bonus", "50"]], 450, 4)
    settles2 = own([["settles", RID[0], "100"], ["settles2", RID[1], "200", RID[2]]], 300, 5)
    only2 = dataclasses.replace(own([], 300, 6), tags=(("payee", PAYEE), ("settles2", RID[0], "300", RID[2])))
    for z in (bonus, settles2, only2):
        v = verdict(z, led)
        assert v.err is not None or not v.spans
        for state in BOOKS:
            s = sent_of(z, state, 7)
            must_behind(lambda: snp05.plan_settles(due, [s, sent_of(no_e, state, 3)], led, None, MX), [],
                        [s.payment_hash])
        assert snp05.plan_settles(due, [sent_of(z, snp05.SentState.FAILED)], led, None, MX)[0]
    g = hour_grid(2, 100)
    lz = ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)])
    lz = dataclasses.replace(lz, tags=lz.tags + (("bonus", "50"),), amount_msat=150)
    assert ln_verdict(lz, g).err is not None
    l2 = ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)], 2)
    l2 = dataclasses.replace(l2, tags=tuple(("period2",) + t[1:] if t[0] == "period" else t for t in l2.tags))
    for z in (lz, l2):
        for state in BOOKS:
            s = sent_of(z, state)
            must_behind(lambda: snp05.plan_ln_periods(starts(0, 2), [s], GUEST, g, None, MX), [], [s.payment_hash])
    ps, _, _, _ = snp05.plan_ln_periods(starts(0, 2), [sent_of(lz, snp05.SentState.FAILED)], GUEST, g, None, MX)
    assert len(ps) == 2
    good = ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)], 3)
    ps, rest, _, _ = snp05.plan_ln_periods(starts(0, 2), [sent_of(good, snp05.SentState.SETTLED)], GUEST, g, None, MX)
    assert hours(ps) == [1] and rest == []


def test_another_signer_or_payee_names_nothing():
    led, due = owing({k: 100 for k in range(3)})
    for z in (own([["settles", RID[0], "100"]], 100, signer=STRANGER),
              dataclasses.replace(own([["settles", RID[0], "100"]], 100), tags=(("payee", STRANGER), ("e", OF),
                                                                                 ("settles", RID[0], "100")))):
        b = snp05._Behind()
        assert snp05._named(sent_of(z, snp05.SentState.SETTLED), led, b) == [] and not b.receipts | b.payments
        assert len(snp05.plan_settles(due, [sent_of(z, snp05.SentState.SETTLED)], led, None, MX)[0]) == 3


@pytest.mark.parametrize("due", [
    [snp05.Due(POT, 0)] + [snp05.Due(RID[k], k) for k in range(1, 26)],
    [snp05.Due(RID[k], k) for k in range(1, 26)] + [snp05.Due(POT, 26)],
    [snp05.Due(POT, 0), snp05.Due(RID[1], 1)],
])
def test_pot_is_planned_alone(due):
    """SNPS-0061: a due list holding the pot and periods is refused (in either order): no range ever ends at a pot."""
    led, periods = owing({k: 100 for k in range(1, 26)})
    led.refs[POT], led.pot_owed = snp05.ReceiptRef(OF, True), 445000
    with pytest.raises(snp05.SettlesError, match="pot"):
        snp05.plan_settles(due, [], led, None, MX)
    tags, _, _, _ = snp05.plan_settles([snp05.Due(POT, 0)], [], led, None, MX)
    assert [t.tag() for t in tags] == [["settles", POT, "445000"]]
    tags, _, _, _ = snp05.plan_settles(periods, [], led, None, MX)
    assert [t.tag() for t in tags] == [["settles", RID[1], "2500", RID[25]]]


def _all(s, offer=OF) -> list[snp05.Span]:
    return [x for b in s.spans[offer].blocks for x in b]


ALL = snp05.Span(OF, False, 0, U64)


@pytest.mark.parametrize("spans", [
    [ALL],
    [snp05.Span(OF, False, 3, 7), ALL, snp05.Span(OF, False, U64, U64)],
    [snp05.Span(OF, False, 0, 0), snp05.Span(OF, False, 1, U64 - 1), snp05.Span(OF, False, U64, U64)],
])
def test_disjoint_at_the_bounds(spans):
    """Span merge up to the last 64-bit period: a span 0..2^64 − 1 beside any other span is one span."""
    s = snp05._Settled.disjoint(spans)
    assert _all(s) == [snp05.Span(OF, False, 0, U64)]
    for p in (0, 1, 1 << 40, U64):
        assert s.has(snp05.Span(OF, False, p, p))
    assert not s.has(snp05.Span(OTHER, False, 0, 0))
    gap = snp05._Settled.disjoint([snp05.Span(OF, False, 0, 2), snp05.Span(OF, False, 4, 5)])
    assert len(_all(gap)) == 2 and not gap.has(snp05.Span(OF, False, 3, 3))


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 4), st.integers(0, 255)), max_size=30), st.integers(0, 2000))
def test_property_named(ops, amount):
    """FuzzNamed: for any tags of its own zap the books name spans whose periods the ledger holds, never raise, list
    every receipt id a tag in form names that the ledger does not hold, list the payment iff its tags in form do not
    add up to its amount, and name and list nothing for another signer."""
    led, _ = owing({k: 100 for k in range(12)})
    led.refs[POT] = snp05.ReceiptRef(OF, True)
    tags: list[tuple[str, ...]] = [("payee", PAYEE)]
    lacks: set[str] = set()
    total = 0

    def ref(k: int) -> str:
        if led.receipt(RID[k]) is None:
            lacks.add(RID[k])
        return RID[k]

    for kind, b in ops:
        if kind == 0:
            tags.append(("settles", ref(b % 64), "1"))
            total += 1
        elif kind == 1:
            tags.append(("settles", ref(b % 16), "1", ref(b // 16)))
            total += 1
        elif kind == 2:
            tags.append(("e", "%064x" % (0xF00 + b % 2)))
        elif kind == 3:
            tags.append(("settles2", RID[b % 64], "1"))
        else:
            tags.append(("settles", POT, str(b)))
            total += b
    s = sent_of(snp05.ZapRequest(PAYEE, amount, tags=tuple(tags), signer=ISSUER_PK), snp05.SentState.SETTLED)
    bh = snp05._Behind()
    for sp in snp05._named(s, led, bh):
        assert sp.pot or (sp.from_ <= sp.to < 12)
    assert bh.receipts == lacks and bh.payments == ({s.payment_hash} if total != amount else set())
    bh = snp05._Behind()
    assert snp05._named(dataclasses.replace(s, zap=dataclasses.replace(s.zap, signer=STRANGER)), led, bh) == []
    assert not bh.receipts | bh.payments


@settings(max_examples=200, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 9), st.integers(0, 9), st.sampled_from(list(snp05.SentState)),
                          st.booleans()), max_size=8))
def test_property_plan_settles_books(zs):
    """FuzzPlanSettlesBooks: no period a non-failed payment names is planned; every other due period is planned or
    left."""
    led, due = owing({k: 100 for k in range(10)})
    sent, blocked = [], set()
    for i, (a, b, state, rng) in enumerate(zs):
        t = ["settles", RID[a], "1", RID[b]] if rng else ["settles", RID[a], "1"]
        sent.append(sent_of(own([t], 1, i), state, i))
        if state is not snp05.SentState.FAILED:
            blocked.update(range(min(a, b), max(a, b) + 1) if rng else {a})
    tags, rest, held, carried = snp05.plan_settles(due, sent, led, None, MX)
    planned: set[int] = set()
    for t in tags:
        lo = led.receipt(t.first).period
        planned.update(range(lo, (led.receipt(t.last).period if t.is_range else lo) + 1))
    assert not planned & blocked
    assert planned | {d.period for d in rest} == set(range(10)) - blocked and held == carried == []
