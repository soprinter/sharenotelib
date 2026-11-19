"""N2 SDK fix 6 (go-sharenote ``snp05/n2sf_fix6_test.go``): both planners check the payee or guest form before the
books (SNPS-0074; N2SF-44: sent, payee form, books-behind, due), and a round reads the wallet once and gives each
planner its payee's bucket (SNPS-0073; N2SF-43)."""

from __future__ import annotations

import dataclasses

import pytest

from sharenotelib import snp05

from test_n2_fix2 import MX, must_behind, own
from test_n2_fix4 import with_payee
from test_n2_followup import RID, owing
from test_n2_r2 import GUEST, H, ln_zap
from test_n2_r3 import sent_of
from test_n2_r4 import hour_grid, starts
from test_snp05 import ISSUER_PK, PAYEE


def ln_paid() -> snp05.Sent:
    return sent_of(ln_zap([snp05.LnPeriod(hour_grid(2, 100).offer, 0, H, 100)], 1), snp05.SentState.SETTLED, 1)


def unreadable() -> snp05.Sent:
    z = with_payee(own([["settles", RID[1], "100"]], 100, 2), [("payee", "LN:BOB@LN.EXAMPLE")])
    return sent_of(z, snp05.SentState.SETTLED, 2)


def no_wallet() -> snp05.Sent:
    z = dataclasses.replace(own([["settles", RID[2], "100"]], 100, 3), signer=ISSUER_PK.upper())
    return sent_of(z, snp05.SentState.SETTLED, 3)


def _strict(e: BaseException, want: type) -> None:
    """``e`` is ``want`` and none of the other plan errors (siblings, never one another)."""
    others = {snp05.SettlesError, snp05.SentError, snp05.BooksBehindError} - {want}
    assert isinstance(e, want) and not isinstance(e, tuple(others)), e


@pytest.mark.parametrize("payee,sent,want", [
    ("ln:" + GUEST, "ln_paid", snp05.SettlesError),
    (PAYEE.upper(), "unreadable", snp05.SettlesError),
    (PAYEE.upper(), "unreadable+no_wallet", snp05.SentError),
    (PAYEE, "unreadable", snp05.BooksBehindError),
])
def test_attack_payee_form_before_books(payee, sent, want):
    """N2SF-44 (SNPS-0074), attack: plan_settles refuses in the order sent → payee form → books-behind → due. A ledger
    payee ``ln:…`` with a good ln: payout of its own (whose period tags plan_settles' books read as short) is
    SettlesError, never books-behind; a mis-cased payee beside an unreadable own payment is SettlesError; books that
    are not a wallet's still come first; a payee in form beside unreadable books is still books-behind."""
    led, due = owing({k: 100 for k in range(3)})
    led.payee_id = payee
    mk = {"ln_paid": ln_paid, "unreadable": unreadable, "no_wallet": no_wallet}
    with pytest.raises(Exception) as e:
        snp05.plan_settles(due, [mk[k]() for k in sent.split("+")], led, None, MX)
    _strict(e.value, want)


def test_attack_books_behind_before_due():
    """N2SF-44: books it cannot read come before a due list that is not the ledger's, in both planners."""
    led, _ = owing({k: 100 for k in range(3)})
    u = unreadable()
    must_behind(lambda: snp05.plan_settles([snp05.Due("f" * 64, 9)], [u], led, None, MX), [], [u.payment_hash])
    g = hour_grid(2, 100)
    must_behind(lambda: snp05.plan_ln_periods([snp05.LnDue(g.offer, 7)], [u], GUEST, g, None, MX), [],
                [u.payment_hash])


@pytest.mark.parametrize("guest,sent,want", [
    ("Alice@ln.example", "ln_paid+unreadable", snp05.SettlesError),
    ("alice", "unreadable", snp05.SettlesError),
    ("Alice@ln.example", "no_wallet", snp05.SentError),
    (GUEST, "ln_paid+unreadable", snp05.BooksBehindError),
])
def test_attack_guest_form_before_books(guest, sent, want):
    """N2SF-44 (SNPS-0074), attack: plan_ln_periods refuses a guest read_payee does not read before the books, after
    books that are not a wallet's; a guest in form beside an unreadable own payment is books-behind."""
    g = hour_grid(2, 100)
    mk = {"ln_paid": ln_paid, "unreadable": unreadable, "no_wallet": no_wallet}
    with pytest.raises(Exception) as e:
        snp05.plan_ln_periods(starts(0, 2), [mk[k]() for k in sent.split("+")], guest, g, None, MX)
    _strict(e.value, want)


def test_split_sent_raises_what_the_planners_collect():
    """split_sent keeps its behaviour (N2SF-44): an unreadable own payment is BooksBehindError at the split itself."""
    u = unreadable()
    must_behind(lambda: snp05.split_sent([ln_paid(), u], ISSUER_PK), [], [u.payment_hash])


def test_one_split_per_round():
    """N2SF-43 (SNPS-0073): a round reads the wallet once (split_sent) and gives each planner its payee's bucket; a
    bucket, the whole wallet and a bucket with a failed payment appended all plan alike (the planners' own split is a
    guard only), and a never-paid guest's missing bucket plans every period."""
    led, due = owing({k: 100 for k in range(3)})
    g = hour_grid(3, 100)
    mine = sent_of(own([["settles", RID[0], "100"]], 100, 1), snp05.SentState.SETTLED, 1)
    guest = sent_of(ln_zap([snp05.LnPeriod(g.offer, 0, H, 100)], 2), snp05.SentState.PENDING, 2)
    failed = sent_of(own([["settles", RID[1], "100"]], 100, 3), snp05.SentState.FAILED, 3)
    wallet = [guest, mine, failed]
    b = snp05.split_sent(wallet, ISSUER_PK)
    for sent in (wallet, b[PAYEE], b[PAYEE] + [failed]):
        tags, _, _, _ = snp05.plan_settles(due, sent, led, None, MX)
        assert [t.tag()[1] for t in tags] == [RID[1], RID[2]]
    for sent in (wallet, b["ln:" + GUEST]):
        ps, _, _, _ = snp05.plan_ln_periods(starts(0, 3), sent, GUEST, g, None, MX)
        assert [p.start for p in ps] == [H, 2 * H]
    ps, _, _, _ = snp05.plan_ln_periods(starts(0, 3), b.get("ln:carol@ln.example", []), "carol@ln.example", g, None, MX)
    assert len(ps) == 3
