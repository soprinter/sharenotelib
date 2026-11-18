"""JS-1: every parser refuses an event or rumor whose created_at is above 2^53 − 1 (``created-at-range``); at
2^53 − 1 the same event is taken. A bool, a negative or a huge int is never a created_at in range."""
from __future__ import annotations

import pytest

from sharenotelib import giftwrap, snp01, snp03, snp04, snp05, snp06, snp08
from sharenotelib.nostr import MAX_CREATED_AT, Event, created_at_in_range, sign_event, verify_event
from sharenotelib.snp01 import Record, ZBit

from conftest import ALICE, ISSUER, PROVIDER, pk

OVER = (2**53, 2**64 - 1, 2**200)
A = pk(ALICE).hex()


def test_bound_and_python_types():
    assert MAX_CREATED_AT == 2**53 - 1
    ev = sign_event(ALICE, 1, [], "", MAX_CREATED_AT)
    assert created_at_in_range(ev) and verify_event(ev)
    for bad in OVER:
        e = sign_event(ALICE, 1, [], "", bad)  # a validly signed event: refused for its created_at alone
        assert not created_at_in_range(e) and not verify_event(e)
    for bad in (True, -1, 1.0):
        assert not created_at_in_range(Event(A, bad, 1, (), "", "00" * 32))  # type: ignore[arg-type]


def test_note_event_check_6():
    rec = snp01.mine(Record("sha256d", pk(ALICE), ZBit(1), b"\x01" * 32))
    assert snp01.accept_event(snp01.note_event(rec, MAX_CREATED_AT)).ok
    out = snp01.accept_event(snp01.note_event(rec, 2**53))
    assert not out.ok and out.check == snp01.Check.ENVELOPE and "created-at-range" in out.reason


@pytest.mark.parametrize("at", OVER)
def test_announcements(at):
    tags = [["d", "main"], ["g", "sha256d", "24z00"], ["max", "100"]]
    snp03.Provider.from_event(sign_event(PROVIDER, 31724, tags, "", MAX_CREATED_AT))
    with pytest.raises(snp03.AnnouncementError, match="created-at-range"):
        snp03.Provider.from_event(sign_event(PROVIDER, 31724, tags, "", at))
    pay = [["d", "lightning"], ["pay", "lightning", "a@b.example"]]
    with pytest.raises(snp03.AnnouncementError, match="created-at-range"):
        snp03.Pay.from_event(sign_event(ALICE, 31726, pay, "", at))
    w = sign_event(PROVIDER, 5, [["a", f"31724:{pk(PROVIDER).hex()}:main"]], "", at)
    with pytest.raises(snp03.AnnouncementError, match="created-at-range"):
        snp03.Withdrawal.from_event(w)
    # versions past the bound never count: a newest one with such a created_at is no version
    good = sign_event(ALICE, 31726, pay, "", 100)
    addr = f"31726:{A}:lightning"
    assert snp03.newest_version([good, sign_event(ALICE, 31726, pay, "", at)], addr) == good


@pytest.mark.parametrize("at", OVER)
def test_offer_receipt_zap(at):
    tags = [["g", "sha256d"], ["z", "8z00"], ["relay", "wss://relay.example"]]
    snp04.Offer.from_event(sign_event(ISSUER, 1726, tags, "", MAX_CREATED_AT))
    with pytest.raises(snp04.InvalidOffer) as e:
        snp04.Offer.from_event(sign_event(ISSUER, 1726, tags, "", at))
    assert e.value.rule.value == "created-at-range"
    zr = snp05.ZapRequest(A, 1000, ("wss://r.example",), (), at)
    with pytest.raises(snp05.ZapError) as z:
        zr.sign(ALICE)
    assert z.value.reason == "created-at-range"
    ok = snp05.ZapRequest(A, 1000, ("wss://r.example",), (), MAX_CREATED_AT).sign(ALICE)
    assert snp05.parse_zap_request(ok).amount_msat == 1000


@pytest.mark.parametrize("at", OVER)
def test_rumors(at):
    order = snp06.Order(customer=A, created_at=at, service=f"31724:{pk(PROVIDER).hex()}:main", version="ab" * 32,
                        g="sha256d", z=ZBit(12), identity=A, count=1, expiration=at + 10, binding=None)
    r = order.rumor()
    with pytest.raises(snp06.OrderDropped, match="created-at-range"):
        snp06.Order.from_rumor(r)
    assert snp06.decide(r, at, pk(PROVIDER).hex(), {}).action is snp06.Action.DROP
    q = snp06.Quote(pk(PROVIDER).hex(), at, "ab" * 32, 1, at + 600).rumor()
    with pytest.raises(snp06.InvalidQuote, match="created-at-range"):
        snp06.Quote.from_rumor(q)
    s = giftwrap.rumor(A, 1731, [["e", "ab" * 32], ["state", "queued"]], "", at)
    with pytest.raises(snp06.InvalidStatus, match="created-at-range"):
        snp06.Status.from_rumor(s)
    snp06.Status.from_rumor(giftwrap.rumor(A, 1731, [["e", "ab" * 32], ["state", "queued"]], "", MAX_CREATED_AT))
    ask = giftwrap.rumor(A, 1728, [["d", "a" * 64], ["expiration", "2000"], ["b", "cd" * 32]], "", at)
    with pytest.raises(snp08.InvalidAsk, match="created-at-range"):
        snp08.Ask.from_rumor(ask)
    st = giftwrap.rumor(A, 1729, [["d", "a" * 64], ["e", "e" * 64], ["state", "done"]], "", at)
    with pytest.raises(snp08.SharenoteError, match="created-at-range"):
        snp08.Status.from_rumor(st)
    req = giftwrap.rumor(A, 1730, [["expiration", "2000"]], "", at)
    with pytest.raises(snp08.SharenoteError, match="created-at-range"):
        snp08.ReportRequest.from_rumor(req)
    rep = giftwrap.rumor(A, 1730, [["e", "e" * 64]], "", at)
    for scope in snp08.Scope:
        with pytest.raises(snp08.SharenoteError, match="created-at-range"):
            snp08.Report.from_rumor(rep, scope)
