"""N2 SDK fix 5 (go-sharenote ``snp05/n2sf_fix5_test.go``): one ASCII payee reader everywhere (SNPS-0067, SNPS-0070;
N2SF-36, N2SF-39), the whole wallet read once per round by :func:`split_sent` (SNPS-0068; N2SF-37), and a ``Sent``
signer or issuer key not 64 lowercase hex is no wallet's (SNPS-0069; N2SF-38)."""

from __future__ import annotations

import dataclasses

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from sharenotelib import snp04, snp05
from sharenotelib.nostr import is_hex64

from test_n2_fix2 import MX, STRANGER, must_behind, own
from test_n2_fix4 import with_payee
from test_n2_followup import RID, owing
from test_n2_r2 import GUEST, H, ln_verdict, ln_zap
from test_n2_r3 import GridLedger, sent_of
from test_n2_r4 import hour_grid, starts
from test_snp05 import ISSUER_PK, PAYEE, Ledger, paid_zap

SERVER = "ab" * 32
NPUB = "npub1" + "q" * 58


def long(n: int) -> str:
    return "ln:" + "a" * n + "@x.example"


READ = {
    PAYEE: True,
    "ln:alice@ln.example": True,
    "ln:a.b_c+d-e@x-y.example": True,
    long(307): True,  # 320 bytes in all, SNP-04's most
    long(308): False,
    "ln:Ɤ@x.example": False,  # a capital since Unicode 16
    "ln:Kim@x.example": False,  # the Kelvin sign
    "ln:É@x.com": False,
    "ln:é@x.com": False,
    "ln:alice": False,
    "ln:al ice@x.example": False,
    "ln:a@b@c.example": False,
    "ln:Alice@ln.example": False,
    "ln:alice@LN.example": False,
    "LN:alice@ln.example": False,
    "ln:alice@localhost": False,
    "ln:alice@10.0.0.1": False,
    "ln:alice@ln.example/w": False,
    "ln:": False,
    "": False,
    PAYEE.upper(): False,
    NPUB: False,
}


def one_ln(n: int = 1) -> snp05.ZapRequest:
    return ln_zap([snp05.LnPeriod(hour_grid(1, 100).offer, 0, H, 100)], n)


@pytest.mark.parametrize("v", sorted(READ))
def test_attack_read_payee_ascii(v):
    """N2SF-36 (SNPS-0067), attack: an ln: payee is read by SNP-04 row 3's ASCII grammar, never by a runtime's Unicode
    case tables; the payer holds a value it does not read (payout_read) and an own payment with it refuses the plan."""
    tags = [("payee", v, "extra")]
    if READ[v]:
        assert snp05.read_payee(tags) == v
    else:
        with pytest.raises(snp05.PayeeError):
            snp05.read_payee(tags)
    if not v.startswith("ln:"):
        return
    z = with_payee(one_ln(), [("payee", v)])
    if READ[v]:
        snp05.payout_read(z)
        return
    with pytest.raises(snp05.PayeeError):
        snp05.payout_read(z)
    s = sent_of(z, snp05.SentState.SETTLED)
    must_behind(lambda: snp05.plan_ln_periods(starts(0, 1), [s], GUEST, hour_grid(1, 100), None, MX),
                [], [s.payment_hash])


def _row3(v: str) -> bool:
    """SNP-04 row 3 writes ``v``: parse_username reads it as a Lightning address with no worker, unchanged."""
    try:
        u = snp04.parse_username(v)
    except snp04.BadUsername:
        return False
    return u.kind is snp04.IdentityKind.LIGHTNING and u.worker == "" and u.name is not None and "ln:" + u.name == v


@settings(max_examples=2000, deadline=None)
@given(st.one_of(st.text(), st.text().map(lambda t: "ln:" + t),
                 st.from_regex(r"ln:[a-zA-Z0-9._+ -]{0,8}@[a-zA-Z0-9.-]{0,12}", fullmatch=True),
                 st.from_regex(r"[0-9a-fA-F]{64}", fullmatch=True)))
@example(PAYEE)
@example("ln:alice@ln.example")
@example("ln:\uA7CB@x.example")
@example("ln:\u212A@x.example")
@example("ln:alice")
@example("LN:alice@ln.example")
@example("ln:Alice@ln.example")
@example("ln:a@b.c/w")
@example("ln: a@b.example")
@example("ln:a@b.example\n")
def test_property_read_payee_is_snp04_row3(v):
    """FuzzReadPayee: read_payee reads an ln: value exactly when SNP-04 row 3 writes it, any other value only when it
    is 64 lowercase hex; what it reads is ASCII with no A-Z."""
    try:
        p: str | None = snp05.read_payee([("payee", v)])
    except snp05.PayeeError:
        p = None
    want = _row3(v) if v.startswith("ln:") else is_hex64(v)
    assert (p is not None) is want
    if p is not None:
        assert p.isascii() and not any("A" <= c <= "Z" for c in p)


class IssuerAs(Ledger):
    def __init__(self, k: str) -> None:
        led, _ = owing({k: 100 for k in range(3)})
        super().__init__(led.refs, led.owed_p, issuer=k)


class GridIssuerAs(GridLedger):
    def __init__(self, k: str) -> None:
        super().__init__(2 * H, {0: 100, H: 100})
        self.k = k

    def issuer(self) -> str:
        return self.k


@pytest.mark.parametrize("signer", [ISSUER_PK.upper(), NPUB, " " + ISSUER_PK, ISSUER_PK[1:], ""])
def test_attack_sent_signer_form(signer):
    """N2SF-38 (SNPS-0069), attack: a Sent whose signer is not 64 lowercase hex would name nothing and its periods be
    paid again; it is no wallet's list (SentError) in split_sent and both planners, whatever its state."""
    led, due = owing({k: 100 for k in range(3)})
    z = dataclasses.replace(own([["settles", RID[0], "300", RID[2]]], 300), signer=signer)
    g = hour_grid(2, 100)
    lz = dataclasses.replace(one_ln(), signer=signer)
    for state in snp05.SentState:
        with pytest.raises(snp05.SentError, match="signer"):
            snp05.split_sent([sent_of(z, state)], ISSUER_PK)
        with pytest.raises(snp05.SentError, match="signer"):
            snp05.plan_settles(due, [sent_of(z, state)], led, None, MX)
        with pytest.raises(snp05.SentError, match="signer"):
            snp05.plan_ln_periods(starts(0, 2), [sent_of(lz, state)], GUEST, g, None, MX)


@pytest.mark.parametrize("k", [ISSUER_PK.upper(), "", NPUB])
def test_attack_issuer_form(k):
    """N2SF-38: an issuer key in another form is SentError, even with no payment."""
    _, due = owing({k: 100 for k in range(3)})
    with pytest.raises(snp05.SentError, match="issuer"):
        snp05.plan_settles(due, [], IssuerAs(k), None, MX)
    with pytest.raises(snp05.SentError, match="issuer"):
        snp05.plan_ln_periods(starts(0, 2), [], GUEST, GridIssuerAs(k), None, MX)
    with pytest.raises(snp05.SentError, match="issuer"):
        snp05.split_sent([], k)


def test_split_sent_whole_wallet():
    """N2SF-37 (SNPS-0068): the whole wallet is read once into per-payee buckets; a plan over the whole wallet equals
    the plan over its bucket; one own payment whose payee cannot be read refuses every payee's plan; a failed one
    names nothing; a bad issuer is SentError."""
    led, due = owing({k: 100 for k in range(3)})
    g = hour_grid(3, 100)
    mine = sent_of(own([["settles", RID[0], "100"]], 100, 1), snp05.SentState.SETTLED, 1)
    bobs = sent_of(with_payee(own([["settles", RID[1], "100"]], 100, 2), [("payee", STRANGER)]),
                   snp05.SentState.PENDING, 2)
    alices = sent_of(one_ln(3), snp05.SentState.SETTLED, 3)
    failed = sent_of(own([["settles", RID[1], "100"]], 100, 4), snp05.SentState.FAILED, 4)
    stranger = sent_of(own([["settles", RID[2], "100"]], 100, 5, signer=STRANGER), snp05.SentState.SETTLED, 5)
    wallet = [stranger, mine, alices, bobs, failed]
    assert snp05.split_sent(wallet, ISSUER_PK) == {PAYEE: [mine], STRANGER: [bobs], "ln:" + GUEST: [alices]}
    whole = snp05.plan_settles(due, wallet, led, None, MX)
    assert whole == snp05.plan_settles(due, [mine], led, None, MX)
    assert [t.tag()[1] for t in whole[0]] == [RID[1], RID[2]] and whole[1] == []
    lw = snp05.plan_ln_periods(starts(0, 3), wallet, GUEST, g, None, MX)
    assert lw == snp05.plan_ln_periods(starts(0, 3), [alices], GUEST, g, None, MX)
    assert [p.start for p in lw[0]] == [H, 2 * H]
    bad = sent_of(with_payee(own([["settles", RID[1], "100"]], 100, 6), [("payee", "LN:BOB@LN.EXAMPLE")]),
                  snp05.SentState.SETTLED, 6)
    wallet.append(bad)
    must_behind(lambda: snp05.split_sent(wallet, ISSUER_PK), [], [bad.payment_hash])
    must_behind(lambda: snp05.plan_settles(due, wallet, led, None, MX), [], [bad.payment_hash])
    must_behind(lambda: snp05.plan_ln_periods(starts(0, 3), wallet, GUEST, g, None, MX), [], [bad.payment_hash])
    wallet[-1] = dataclasses.replace(bad, state=snp05.SentState.FAILED)
    assert snp05.split_sent(wallet, ISSUER_PK)[PAYEE] == [mine]
    with pytest.raises(snp05.SentError):
        snp05.split_sent([], "x")


@pytest.mark.parametrize("guest", ["Alice@ln.example", "alice", "alice@LN.example", "Klice@ln.example"])
def test_attack_one_payee_reader_guest(guest):
    """N2SF-39 (SNPS-0070), attack: a guest read_payee does not read is refused at the call — the planner
    SettlesError (its own payments would name nothing), the builder PayeeError, and the judge settles nothing."""
    g = hour_grid(2, 100)
    paid = sent_of(one_ln(1), snp05.SentState.SETTLED)
    with pytest.raises(snp05.SettlesError, match="guest") as e:
        snp05.plan_ln_periods(starts(0, 2), [paid], guest, g, None, MX)
    assert not isinstance(e.value, snp05.PayeeError)
    with pytest.raises(snp05.PayeeError):
        snp05.ln_guest_zap(guest, SERVER, [snp05.LnPeriod(g.offer, 0, H, 100)], (), 1)
    z = with_payee(one_ln(2), [("payee", "ln:" + guest)])
    v = snp05.judge_ln_payouts([paid_zap(z, "%064x" % 0xFF, 1)], guest, g)[0]
    assert isinstance(v.err, snp05.PayeeError) and not v.periods and v.paid_msat == 0


@pytest.mark.parametrize("p", [PAYEE.upper(), "ln:" + GUEST, ""])
def test_attack_one_payee_reader_ledger_payee(p):
    """N2SF-39: a ledger payee that is not 64 lowercase hex — plan_settles SettlesError, judge_payouts PayeeError
    (an ln: ledger payee settles nothing there: ln: is judge_ln_payouts')."""
    led, due = owing({k: 100 for k in range(3)})
    led.payee_id = p
    with pytest.raises(snp05.SettlesError, match="payee") as e:
        snp05.plan_settles(due, [], led, None, MX)
    assert not isinstance(e.value, snp05.PayeeError)
    z = with_payee(own([["settles", RID[0], "100"]], 100), [("payee", p)])
    v = snp05.judge_payouts([paid_zap(z, "%064x" % 0x900, 1)], led)[0]
    assert isinstance(v.err, snp05.PayeeError)


def test_ln_verdict_guest_mis_cased():
    """F5-4 judge_ln_payouts case: guest ``Alice@ln.example``, zap payee ``ln:Alice@ln.example`` — not ok, 0 paid."""
    g = hour_grid(1, 100)
    z = with_payee(one_ln(), [("payee", "ln:Alice@ln.example")])
    v = snp05.judge_ln_payouts([paid_zap(z, "%064x" % 0xFF, 1)], "Alice@ln.example", g)[0]
    assert isinstance(v.err, snp05.PayeeError) and v.paid_msat == 0
    assert ln_verdict(one_ln(), g).err is None
