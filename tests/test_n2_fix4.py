"""N2 SDK fix 4 (go-sharenote ``snp05/n2sf_fix4_test.go``, ``snp05/n2sf_fix2_test.go`` FuzzNamed): an issuer-signed,
non-failed payment whose payee tag the books cannot read is books-behind, on every offer of the payee (SNPS-0065;
N2SF-34), and a ``Sent`` without its signer is no wallet's (N2SF-34)."""

from __future__ import annotations

import dataclasses

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp05

from test_n2_fix2 import BOOKS, MX, OTHER, STRANGER, must_behind, own
from test_n2_followup import RID, owing
from test_n2_r2 import GUEST, H, ln_zap
from test_n2_r3 import sent_of
from test_n2_r4 import hour_grid, starts
from test_snp05 import ISSUER_PK, PAYEE

UNREADABLE_KEY = {
    "no payee": (),
    "two payee": (("payee", PAYEE), ("payee", PAYEE)),
    "payee2": (("payee2", PAYEE),),
    "empty payee": (("payee", ""),),
    "upper-case payee": (("payee", PAYEE.upper()),),
    "payee of 1 element": (("payee",),),
}

UNREADABLE_LN = {
    "two payee": (("payee", "ln:" + GUEST), ("payee", "ln:" + GUEST)),
    "LN: upper": (("payee", "LN:ALICE@LN.EXAMPLE"),),
    "address cased": (("payee", "ln:Alice@ln.example"),),
    "no payee": (),
    "ln: alone": (("payee", "ln:"),),
}


def with_payee(z: snp05.ZapRequest, payees) -> snp05.ZapRequest:
    """``z`` with its payee tags replaced by ``payees`` (first), the rest of its tags kept in order."""
    return dataclasses.replace(z, tags=tuple(payees) + tuple(t for t in z.tags if not t or t[0] != "payee"))


def range_zap(n: int = 1) -> snp05.ZapRequest:
    return own([["settles", RID[0], "300", RID[2]]], 300, n)


@pytest.mark.parametrize("name", sorted(UNREADABLE_KEY))
def test_attack_own_payment_with_an_unreadable_payee(name):
    """SNPS-0065: an own payment whose payee tag the books cannot read may have paid this payee — books-behind
    naming it, settled or pending, for every offer of the payee (a due receipt of another offer too); failed plans."""
    led, due = owing({k: 100 for k in range(3)})
    other_rid = "%064x" % 0x9090
    led.refs[other_rid] = snp05.ReceiptRef(OTHER, False, 0, True)
    z = with_payee(range_zap(), UNREADABLE_KEY[name])
    for state in BOOKS:
        s = sent_of(z, state)
        must_behind(lambda: snp05.plan_settles(due, [s], led, None, MX), [], [s.payment_hash])
        must_behind(lambda: snp05.plan_settles([snp05.Due(other_rid, 0)], [s], led, None, MX), [], [s.payment_hash])
    tags, _, _, _ = snp05.plan_settles(due, [sent_of(z, snp05.SentState.FAILED)], led, None, MX)
    assert len(tags) == 3


def test_readable_other_payee_or_signer_plans():
    """Another payee's readable zap, and another signer's zap with no payee, name nothing and refuse nothing."""
    led, due = owing({k: 100 for k in range(3)})
    other = with_payee(range_zap(2), (("payee", STRANGER),))
    stranger = dataclasses.replace(with_payee(range_zap(3), ()), signer=STRANGER)
    for z in (other, stranger):
        tags, _, _, _ = snp05.plan_settles(due, [sent_of(z, snp05.SentState.SETTLED)], led, None, MX)
        assert len(tags) == 3


@pytest.mark.parametrize("name", sorted(UNREADABLE_LN))
def test_attack_own_ln_payment_with_an_unreadable_payee(name):
    g = hour_grid(2, 100)
    z = with_payee(ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)]), UNREADABLE_LN[name])
    for state in BOOKS:
        s = sent_of(z, state)
        must_behind(lambda: snp05.plan_ln_periods(starts(0, 2), [s], GUEST, g, None, MX), [], [s.payment_hash])
    ps, _, _, _ = snp05.plan_ln_periods(starts(0, 2), [sent_of(z, snp05.SentState.FAILED)], GUEST, g, None, MX)
    assert len(ps) == 2


def test_ln_another_guest_plans():
    g = hour_grid(2, 100)
    bob = with_payee(ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)], 2), (("payee", "ln:bob@ln.example"),))
    ps, _, _, _ = snp05.plan_ln_periods(starts(0, 2), [sent_of(bob, snp05.SentState.SETTLED)], GUEST, g, None, MX)
    assert len(ps) == 2


@pytest.mark.parametrize("state", list(snp05.SentState))
def test_attack_sent_without_its_signer(state):
    """N2FIX3R1-ATT-01: a Sent built from wallet rows without the signer would drop every own payment and pay every
    period again; it is no wallet's list (SentError) in both planners, whatever its state."""
    led, due = owing({k: 100 for k in range(3)})
    z = dataclasses.replace(range_zap(), signer="")
    with pytest.raises(snp05.SentError, match="signer"):
        snp05.plan_settles(due, [sent_of(z, state)], led, None, MX)
    g = hour_grid(2, 100)
    lz = dataclasses.replace(ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)]), signer="")
    with pytest.raises(snp05.SentError, match="signer"):
        snp05.plan_ln_periods(starts(0, 2), [sent_of(lz, state)], GUEST, g, None, MX)


@pytest.mark.parametrize("payee, ok", [
    (PAYEE, True), ("ln:" + GUEST, True), ("ln:a.b-c@x.example", True),
    (PAYEE.upper(), False), ("ln:", False), ("ln:Alice@ln.example", False), ("LN:alice@ln.example", False),
    ("alice", False), ("", False),
])
def test_read_payee(payee, ok):
    """:func:`read_payee` (go-sharenote ``ReadPayee``): one payee tag, 64 lowercase hex or ln: and SNP-04 row 3's
    address."""
    if ok:
        assert snp05.read_payee([("payee", payee)]) == payee
    else:
        with pytest.raises(snp05.PayeeError):
            snp05.read_payee([("payee", payee)])
    for tags in ([("payee", payee), ("payee", payee)], [("payee2", payee)]):
        with pytest.raises(snp05.PayeeError):
            snp05.read_payee(tags)


_FORMS = [None, (("payee", STRANGER),), (), (("payee", PAYEE), ("payee", PAYEE)), (("payee", PAYEE.upper()),),
          (("payee2", PAYEE),), (("payee", ""),), (("payee",),)]


@settings(max_examples=300, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 1), st.integers(0, 255)), max_size=20), st.integers(0, 50),
       st.integers(0, len(_FORMS) - 1))
def test_property_named_payee_forms(ops, amount, form):
    """FuzzNamed's payee input, read once by :func:`split_sent` (N2SF-37): an own zap whose payee tag is not the good
    one is in no bucket of the payee; it is books-behind naming the payment iff the payee is unreadable (not for
    another payee's readable one)."""
    led, _ = owing({k: 100 for k in range(12)})
    tags: list[tuple[str, ...]] = [("payee", PAYEE)]
    for kind, b in ops:
        tags.append(("settles", RID[b % 64], "1") if kind == 0 else ("settles", RID[b % 16], "1", RID[b // 16]))
    pt = _FORMS[form]
    if pt is not None:
        tags = list(pt) + tags[1:]
    s = sent_of(snp05.ZapRequest(PAYEE, amount, tags=tuple(tags), signer=ISSUER_PK), snp05.SentState.SETTLED)
    if pt is None:
        return  # the good payee: test_n2_fix2.test_property_named
    if form == 1:
        assert PAYEE not in snp05.split_sent([s], ISSUER_PK)
        return
    with pytest.raises(snp05.BooksBehindError) as e:
        snp05.split_sent([s], ISSUER_PK)
    assert e.value.receipts == [] and e.value.payments == [s.payment_hash]
