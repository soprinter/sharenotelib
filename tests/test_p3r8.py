"""P3 R8 fixes as attacks (P3F8-1…6, P3F8P-1…9): the issuer's books are its own wallet (plan_settles /
plan_ln_periods over Sent payments, the reopen rule, ErrSent), one counting zap receipt per payment (created-at-range,
payment-hash, receipt-signer, receipt-duplicate), a request paid twice with a retry between, the payer's whole-fetch
deadline, byte cap and redirect count, one receipt key per endpoint url, a coinbase lock time below its height and a
payload always required by SNP-07 auth."""
from __future__ import annotations

import base64
import dataclasses
import inspect
import socket
import socketserver
import threading
import time
import http.client

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import snp03, snp05, snp07
from sharenotelib.nostr import MAX_CREATED_AT
from sharenotelib.snp03 import Nsp
from test_snp03_nsp import content_with, groups, raw
from test_snp05 import ISSUER_PK, PAYEE, R, Ledger, LnLedger, ledger_for, paid_zap, payout
from test_snp07_p3r1 import check_err

from conftest import BOB, NOW, pk

H = ["%064x" % (0xC0FFEE00 + i) for i in range(80)]  # payment hashes


def _sent(tags, h, state=snp05.SentState.SETTLED, at=0):
    return snp05.Sent(payout(tags), h, state, at)


def _tags(plan):
    return [t.tag() for t in plan[0]], [d.period for d in plan[1]]


def _due(n, msat=100):
    return [snp05.Due(R[i], i, msat) for i in range(n)]


# ------------------------------------------------------------------------------------------------ issuer books (P3F8-1)


def test_plan_settles_takes_the_wallet_and_no_owed_only_planner_is_public():
    """P3F8P-1 (PREFER DELETION): one entry point, fed the issuer's wallet; the owed-only planner is private."""
    assert list(inspect.signature(snp05.plan_settles).parameters) == ["due", "sent", "ledger"]
    assert list(inspect.signature(snp05.plan_ln_periods).parameters) == ["due", "sent", "guest", "ledger"]
    assert "_plan_owed" not in snp05.__all__ and "plan_owed" not in dir(snp05)
    assert "refused tags' periods owed again" not in (snp05.plan_settles.__doc__ or "")


def test_att01_a_payee_reordering_receipts_never_gets_a_range_paid_twice():
    """P3R8-ATT-01: Z1 (period 3) failed in the issuer's wallet, Z2 (range 1..5) settled. The payee pays Z1 itself and
    back-dates its receipt: readers may judge Z1 first, but the issuer's books are its wallet, so nothing of 1..5 is
    owed again and nothing is paid twice."""
    led = ledger_for(8)
    z1 = [["settles", R[3], "100"]]
    z2 = [["settles", R[1], "500", R[5]]]
    sent = [_sent(z1, H[1], snp05.SentState.FAILED), _sent(z2, H[2], at=50)]
    tags, rest = _tags(snp05.plan_settles(_due(8), sent, led))
    assert tags == [["settles", R[0], "100"], ["settles", R[6], "100"], ["settles", R[7], "100"]] and rest == []
    # the readers' view, with Z1's receipt back-dated before Z2's: Z1 settles 3, Z2 is refused already-paid
    v = snp05.judge_payouts([paid_zap(payout(z2), "%064x" % 2, 10), paid_zap(payout(z1), "%064x" % 1, 5)], led)
    assert v[0].spans == (snp05.Span("of", False, 3, 3),)
    assert v[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),)
    # the issuer, whose wallet shows Z2 settled first, sees the same refusal as a gift: 1..5 stay out of the plan
    sent = [_sent(z2, H[2], at=1), _sent(z1, H[1], at=2)]
    assert _tags(snp05.plan_settles(_due(8), sent, led))[0] == [["settles", R[i], "100"] for i in (0, 6, 7)]


@pytest.mark.parametrize("reason, tags, reopens", [
    (snp05.TAG_AMOUNT, [["settles", R[2], "99"]], {2}),
    (snp05.TAG_NOT_FINAL, [["settles", R[60], "100"]], {2}),  # R[60]: a part of period 2 that is not final
    (snp05.TAG_AMOUNT, [["settles", R[1], "299", R[3]]], {1, 2, 3}),
    (snp05.TAG_NOT_FINAL, [["settles", R[1], "300", R[3]], ["settles", R[0], "100"]], {1, 2, 3}),
])
def test_reopen_rule_order_free_refusals_owe_again(reason, tags, reopens):
    """P3F8-1: a tag refused for an order-free reason names nothing paid: its periods are owed again in full, while
    the zap's good tags stay paid."""
    led = ledger_for(4)
    led.refs[R[60]] = snp05.ReceiptRef("of", False, 2, False)
    due = _due(4)
    if len(tags) == 2:  # period 2 has no final part: never due, and the range over it is refused not-final
        led.not_final, due = {2}, [d for d in due if d.period != 2]
    v = snp05.judge_payouts([paid_zap(payout(tags), "%064x" % 1, 1)], led)
    assert v[0].refused == (snp05.TagRefusal(0, reason),)
    planned = {R.index(t[1]) for t in _tags(snp05.plan_settles(due, [_sent(tags, H[0])], led))[0]}
    assert reopens - led.not_final <= planned and (len(tags) == 1 or 0 not in planned)


def test_already_paid_is_never_repaid_but_a_zap_refused_whole_is():
    led = ledger_for(3)
    a = [["settles", R[0], "100"]]
    b = [["settles", R[0], "100"], ["settles", R[1], "100"]]  # its tag for 0 refused already-paid
    sent = [_sent(a, H[0], at=1), _sent(b, H[1], at=2)]
    assert _tags(snp05.plan_settles(_due(3), sent, led))[0] == [["settles", R[2], "100"]]
    # the same zap signed by a stranger is refused whole: it names nothing paid
    stranger = snp05.Sent(dataclasses.replace(payout(a), signer=pk(BOB).hex()), H[2], snp05.SentState.SETTLED, 1)
    assert _tags(snp05.plan_settles(_due(3), [stranger], led))[0] == [["settles", R[i], "100"] for i in range(3)]


def test_p3f8_3_a_request_paid_twice_with_a_retry_between():
    """P3F8-3: A refused amount, the retry C settles, A paid again is refused already-paid (no "first's reason again")
    — and the issuer, whose wallet shows all three, owes nothing."""
    led = ledger_for(1)
    za = payout([["settles", R[0], "90"]])
    zc = payout([["settles", R[0], "100"]])
    a1, c, a2 = paid_zap(za, "%064x" % 1, 1), paid_zap(zc, "%064x" % 2, 2), paid_zap(za, "%064x" % 3, 3)
    v = snp05.judge_payouts([a2, c, a1], led)
    assert [x.refused for x in v] == [(snp05.TagRefusal(0, snp05.TAG_AMOUNT),), (),
                                      (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),)]
    assert [x.paid_msat for x in v] == [0, 100, 0]
    sent = [_sent([["settles", R[0], "90"]], H[1], at=1), _sent([["settles", R[0], "100"]], H[2], at=2),
            _sent([["settles", R[0], "90"]], H[3], at=3)]
    with pytest.raises(snp05.SettlesError, match="nothing owed"):
        snp05.plan_settles(_due(1), sent, led)


def test_pending_names_every_held_receipt_and_a_range_end_to_end():
    """P3F8P-4: a pending single names its receipt even through a part that is not final; a pending range names both
    ends and every period between; a pending zap that settles nothing names nothing."""
    led = ledger_for(10)
    led.refs[R[60]] = snp05.ReceiptRef("of", False, 7, False)  # a non-final part of period 7
    pend = snp05.SentState.PENDING
    sent = [_sent([["settles", R[60], "100"]], H[0], pend), _sent([["settles", R[1], "300", R[3]]], H[1], pend),
            snp05.Sent(dataclasses.replace(payout([["settles", R[5], "100"]]), signer=pk(BOB).hex()), H[2], pend),
            _sent([["settles", R[8], "100"]], H[3], snp05.SentState.FAILED)]
    tags, _ = _tags(snp05.plan_settles(_due(10), sent, led))
    assert {t[1] for t in tags} == {R[0], R[4], R[5], R[6], R[8], R[9]}


@pytest.mark.parametrize("sent", [
    [_sent([["settles", R[0], "100"]], H[0]), _sent([["settles", R[1], "100"]], H[0], snp05.SentState.FAILED)],
    [_sent([["settles", R[0], "100"]], H[0].upper())],
    [_sent([["settles", R[0], "100"]], H[0][:-1])],
    [_sent([["settles", R[0], "100"]], H[0], at=MAX_CREATED_AT + 1)],
    [_sent([["settles", R[0], "100"]], H[0], at=-1)],
    [_sent([["settles", R[0], "100"]], H[0], at=True)],  # a bool is no settle time (Python-specific)
    [snp05.Sent(payout([["settles", R[0], "100"]]), H[0], "settled")],  # type: ignore[arg-type]  # a str, not a state
    [snp05.Sent(None, H[0], snp05.SentState.SETTLED)],  # type: ignore[arg-type]
])
def test_err_sent_books_that_are_not_a_wallets(sent):
    with pytest.raises(snp05.SentError):
        snp05.plan_settles(_due(2), sent, ledger_for(2))
    assert issubclass(snp05.SentError, snp05.SettlesError)


def test_a_pending_or_failed_settle_time_is_not_read():
    led = ledger_for(2)
    sent = [_sent([["settles", R[0], "100"]], H[0], snp05.SentState.PENDING, MAX_CREATED_AT + 9)]
    assert _tags(snp05.plan_settles(_due(2), sent, led))[0] == [["settles", R[1], "100"]]


def test_err_settles_due_not_held_final_or_two_offers():
    led = ledger_for(3, finals={0, 1})
    with pytest.raises(snp05.SettlesError):
        snp05.plan_settles(_due(3), [], led)  # period 2's receipt not final
    with pytest.raises(snp05.SettlesError):
        snp05.plan_settles([snp05.Due(R[0], 1, 100)], [], led)  # at another period
    led = ledger_for(2)
    led.refs[R[1]] = snp05.ReceiptRef("of2", False, 1, True)
    with pytest.raises(snp05.SettlesError, match="two offers"):
        snp05.plan_settles(_due(2), [], led)


def test_wallet_order_not_receipt_order_nor_list_order():
    """Settled payments are judged by settled_at then payment hash, whatever order the list has."""
    led = ledger_for(2)
    x = _sent([["settles", R[0], "100"], ["settles", R[1], "100"]], H[5], at=7)
    y = _sent([["settles", R[0], "100"]], H[4], at=7)  # lower hash on the tie: judged first
    for sent in ([x, y], [y, x]):
        with pytest.raises(snp05.SettlesError, match="nothing owed"):
            snp05.plan_settles(_due(2), sent, led)


@settings(max_examples=150, deadline=None)
@given(st.lists(st.tuples(st.integers(0, 9), st.integers(1, 3), st.sampled_from(list(snp05.SentState)),
                          st.integers(0, 5)), max_size=8), st.randoms())
def test_property_plan_never_names_a_period_a_settled_good_tag_or_pending_zap_names(zs, rnd):
    led = ledger_for(10)
    sent = []
    for i, (first, n, state, at) in enumerate(zs):
        last = min(first + n - 1, 9)
        t = [["settles", R[first], "100"]] if first == last else [["settles", R[first], str(100 * (last - first + 1)), R[last]]]
        sent.append(_sent(t, H[i], state, at))
    order = list(sent)
    rnd.shuffle(order)
    try:
        a = snp05.plan_settles(_due(10), sent, led)
    except snp05.SettlesError:
        a = None
    try:
        b = snp05.plan_settles(_due(10), order, led)
    except snp05.SettlesError:
        b = None
    assert a == b  # the wallet's order, never the list's
    if a is None:
        return
    blocked = set()
    for s in sent:
        if s.state is snp05.SentState.FAILED:
            continue
        for t in s.zap.tags:
            if t[0] == "settles":
                lo = R.index(t[1])
                hi = R.index(t[3]) if len(t) > 3 else lo
                blocked.update(range(lo, hi + 1))
    planned = {R.index(t.first) for t in a[0]}
    assert not planned & blocked


# ------------------------------------------------------------------------------------------------ ln: guests (P3F8P-2)

OFF = "%064x" % 0x191


def _ln(n=26, msat=1200):
    owed = {(OFF, 3600 * i): (3600 * (i + 1), msat) for i in range(n)}
    due = [snp05.LnPeriod(OFF, 3600 * i, 3600 * (i + 1), msat) for i in range(n)]
    return owed, due


def _ln_zap(periods):
    z = snp05.ln_guest_zap("alice@ln.example", "ab" * 32, periods, ["wss://r.example"], 0)
    return dataclasses.replace(z, signer=ISSUER_PK)


def _ln_sent(periods, h, state=snp05.SentState.SETTLED, at=0):
    return snp05.Sent(_ln_zap(periods), h, state, at)


def test_ln_plan_24_oldest_and_the_rest_wait():
    owed, due = _ln()
    ps, rest = snp05.plan_ln_periods(due, [], "alice@ln.example", LnLedger(owed))
    assert ps == due[:24] and rest == due[24:]


def test_ln_one_msat_short_owed_again_pending_held_failed_nothing():
    owed, due = _ln(4)
    short = dataclasses.replace(due[0], msat=1199)
    sent = [_ln_sent([short], H[0]), _ln_sent([due[1]], H[1]), _ln_sent([due[2]], H[2], snp05.SentState.PENDING),
            _ln_sent([due[3]], H[3], snp05.SentState.FAILED)]
    ps, rest = snp05.plan_ln_periods(due, sent, "alice@ln.example", LnLedger(owed))
    assert ps == [due[0], due[3]] and rest == []
    with pytest.raises(snp05.SentError):
        snp05.plan_ln_periods(due, sent + [_ln_sent([due[3]], H[3])], "alice@ln.example", LnLedger(owed))
    # another guest's payments name nothing of alice's
    ps, _ = snp05.plan_ln_periods(due, sent, "bob@ln.example", LnLedger(owed))
    assert ps == due


@pytest.mark.parametrize("bad", [
    lambda d: [dataclasses.replace(d[0], end=d[0].end + 1)] + d[1:],
    lambda d: [dataclasses.replace(d[0], msat=1199)] + d[1:],
    lambda d: [dataclasses.replace(d[0], msat=0)] + d[1:],
    lambda d: [d[1], d[0]] + d[2:],
    lambda d: [d[0], d[0]],
    lambda d: [],
])
def test_ln_plan_refuses_a_due_list_not_the_ledgers(bad):
    owed, due = _ln(3)
    with pytest.raises(snp05.SettlesError):
        snp05.plan_ln_periods(bad(due), [], "alice@ln.example", LnLedger(owed))


# ------------------------------------------------------------------------------------------------ receipts (P3F8-2)


def test_receipt_reasons_in_order():
    led = ledger_for(1)
    z = payout([["settles", R[0], "100"]])
    cases = [
        (paid_zap(z, "%064x" % 1, MAX_CREATED_AT + 1, payment_hash="x", receipt_pubkey="y"), snp05.RECEIPT_CREATED_AT),
        (paid_zap(z, "%064x" % 1, 1, payment_hash=H[0].upper(), receipt_pubkey="y"), snp05.RECEIPT_PAYMENT_HASH),
        (paid_zap(z, "%064x" % 1, 1, payment_hash=H[0], receipt_pubkey=pk(BOB).hex()), snp05.RECEIPT_SIGNER),
        (paid_zap(z, "%064x" % 1, 1, payment_hash=H[0], receipt_pubkey=""), snp05.RECEIPT_SIGNER),
    ]
    for p, reason in cases:
        v = snp05.judge_payouts([p], led)[0]
        assert isinstance(v.err, snp05.ReceiptError) and v.err.reason == reason and not v.ok
        assert v.spans == () and v.refused == () and v.paid_msat == 0


@pytest.mark.parametrize("at", [MAX_CREATED_AT + 1, -1, True, 1.0, 2**64 + 5])
def test_created_at_range_python_specific(at):
    """An int above 2^53 − 1, a negative one, a bool or a float is no SNP number: not judged, ordered last."""
    led = ledger_for(1)
    z = payout([["settles", R[0], "100"]])
    v = snp05.judge_payouts([paid_zap(z, "%064x" % 1, at, payment_hash=H[0]), paid_zap(z, "%064x" % 9, 3, payment_hash=H[1])], led)
    assert v[0].paid.receipt_id == "%064x" % 9 and v[0].ok and v[0].paid_msat == 100
    assert v[1].err.reason == snp05.RECEIPT_CREATED_AT


def test_out_of_range_receipts_after_the_others_by_receipt_id():
    """P3F8P-6: exact in every SDK — past 2^53 the order is the receipt id, never the rounded created_at."""
    led = ledger_for(2)
    z1, z2 = payout([["settles", R[0], "100"]]), payout([["settles", R[0], "200", R[1]]])
    big = [paid_zap(z1, "%064x" % 0xB001, 2**53 + 1, payment_hash=H[1]),
           paid_zap(z2, "%064x" % 0xB002, 2**53, payment_hash=H[2])]
    ok = paid_zap(z2, "%064x" % 0xB003, MAX_CREATED_AT, payment_hash=H[3])
    for order in ([*big, ok], [ok, *reversed(big)]):
        v = snp05.judge_payouts(order, led)
        assert [x.paid.receipt_id for x in v] == ["%064x" % 0xB003, "%064x" % 0xB001, "%064x" % 0xB002]
        assert v[0].paid_msat == 200 and sum(x.paid_msat for x in v) == 200


def test_a_strangers_earlier_receipt_and_the_servers_duplicates():
    """A stranger's earlier receipt does not count (receipt-signer) and does not shadow the server's; the server's later
    duplicate of one hash is receipt-duplicate; its earlier second receipt counts (only its key can reorder)."""
    led = ledger_for(1)
    z = payout([["settles", R[0], "100"]])
    stranger = paid_zap(z, "%064x" % 1, 1, payment_hash=H[0], receipt_pubkey=pk(BOB).hex())
    server = paid_zap(z, "%064x" % 2, 5, payment_hash=H[0])
    later = paid_zap(z, "%064x" % 3, 9, payment_hash=H[0])
    v = snp05.judge_payouts([later, server, stranger], led)
    assert [x.err.reason if x.err else None for x in v] == [snp05.RECEIPT_SIGNER, None, snp05.RECEIPT_DUPLICATE]
    assert sum(x.paid_msat for x in v) == 100
    earlier = paid_zap(z, "%064x" % 4, 2, payment_hash=H[0])
    v = snp05.judge_payouts([server, earlier], led)
    assert v[0].paid is earlier and v[0].ok and v[1].err.reason == snp05.RECEIPT_DUPLICATE


def test_ln_receipts_counted_alike():
    owed, due = _ln(1)
    z = _ln_zap(due)
    v = snp05.judge_ln_payouts([paid_zap(z, "%064x" % 2, 2**53, payment_hash=H[0]),
                                paid_zap(z, "%064x" % 1, 5, payment_hash=H[0], receipt_pubkey=pk(BOB).hex()),
                                paid_zap(z, "%064x" % 3, 6, payment_hash=H[1])], "alice@ln.example", LnLedger(owed))
    assert [x.err.reason if x.err else None for x in v] == [snp05.RECEIPT_SIGNER, None, snp05.RECEIPT_CREATED_AT]
    assert v[1].paid_msat == 1200


# ------------------------------------------------------------------------------------------------ SNP-03 keys (P3F8-5)

K = lambda b: base64.b64encode(bytes([b]) * 32).decode()  # noqa: E731


def _nsp(mut):
    return Nsp.from_event(raw(content_with(mut)))


def test_one_receipt_key_at_two_urls_no_group_usable():
    n = _nsp(lambda d: groups(d)[0]["endpoints"][1].update(receipt_pubkey=K(1)))  # nsp2 with nsp1's key
    with pytest.raises(snp03.UnusableError) as e:
        n.usable("scrypt-main")
    assert e.value.code == snp03.WHY_RECEIPT_KEY_SHARED and n.usable_groups() == []
    assert snp03.unusable_text(snp03.WHY_RECEIPT_KEY_SHARED) == "the version lists one receipt key at two endpoint urls"


def test_a_skipped_endpoint_is_compared_too():
    n = _nsp(lambda d: groups(d)[1]["endpoints"].append({"url": "http://nsp9.example.com", "receipt_pubkey": K(2)}))
    assert n.usable_groups() == []


def test_one_url_with_one_key_in_two_groups_or_two_keys_is_one_server():
    assert _nsp(lambda d: None).usable_groups() == ["scrypt-main", "other"]
    n = _nsp(lambda d: groups(d)[1]["endpoints"][0].update(receipt_pubkey=K(3)))
    assert n.usable_groups() == ["scrypt-main", "other"]


def test_keys_not_32_bytes_are_not_compared():
    short = base64.b64encode(b"\x01" * 16).decode()
    n = _nsp(lambda d: groups(d)[0]["endpoints"].extend([{"url": "https://nsp8.example.com", "receipt_pubkey": short},
                                                         {"url": "https://nsp9.example.com", "receipt_pubkey": short}]))
    assert n.usable_groups() == ["scrypt-main", "other"]


def test_no_endpoint_comes_before_receipt_key_shared():
    def m(d):
        e = groups(d)[0]["endpoints"]
        e[0]["url"], e[1]["url"], e[1]["receipt_pubkey"] = "http://nsp1.example.com", "http://nsp2.example.com", K(1)
    with pytest.raises(snp03.UnusableError) as e:
        _nsp(m).usable("scrypt-main")
    assert e.value.code == snp03.WHY_NO_ENDPOINT


# ------------------------------------------------------------------------------------------------ payer dial (P3F8-4)


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@pytest.fixture
def server(monkeypatch):
    """A local plain-HTTP peer behind every payer connection (the dial checks are tested apart): ``handle(path,
    wfile)`` answers each request."""
    state = {"handle": None, "paths": []}

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline().decode()
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            path = line.split(" ")[1] if " " in line else "/"
            state["paths"].append(path)
            try:
                state["handle"](path, self.wfile)
            except OSError:
                pass

    srv = _Server(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    class Conn(http.client.HTTPConnection):
        def __init__(self, host, p=None, timeout=None, context=None):
            super().__init__("127.0.0.1", port, timeout=timeout)

    monkeypatch.setattr(snp03, "_PayerConnection", Conn)
    yield state
    srv.shutdown()
    srv.server_close()


def _answer(body=b"{}", status="200 OK", extra=b""):
    return b"HTTP/1.1 " + status.encode() + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n" + extra + \
        b"Connection: close\r\n\r\n" + body


def test_a_slow_drip_is_cut_at_the_whole_fetch_deadline(server):
    """P3R8-ATT-02: one byte per period below the idle timeout never ends a read; the deadline does."""
    def drip(path, w):
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n")
        w.flush()
        for _ in range(1000):
            w.write(b"x")
            w.flush()
            time.sleep(0.05)
    server["handle"] = drip
    t0 = time.monotonic()
    with pytest.raises(snp03.PayerDialError) as e:
        snp03.payer_fetch("https://ln.example/.well-known/lnurlp/alice", 0.5)
    assert e.value.reason == "timeout" and time.monotonic() - t0 < 2


def test_slow_headers_are_cut_too(server):
    def drip(path, w):
        for b in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"y" * 1000:
            w.write(bytes([b]))
            w.flush()
            time.sleep(0.05)
    server["handle"] = drip
    t0 = time.monotonic()
    with pytest.raises(snp03.PayerDialError) as e:
        snp03.payer_fetch("https://ln.example/x", 0.5)
    assert e.value.reason == "timeout" and time.monotonic() - t0 < 2


def test_the_byte_cap(server):
    server["handle"] = lambda path, w: w.write(_answer(b"z" * 101))
    with pytest.raises(snp03.PayerDialError) as e:
        snp03.payer_fetch("https://ln.example/x", 5, max_bytes=100)
    assert e.value.reason == "too-large"
    server["handle"] = lambda path, w: w.write(_answer(b"z" * 100, extra=b"X-A: 1\r\nX-A: 2\r\n"))
    a = snp03.payer_fetch("https://ln.example/x?q=1", 5, max_bytes=100)
    assert a.status == 200 and a.body == b"z" * 100 and a.headers["x-a"] == "1, 2" and server["paths"][-1] == "/x?q=1"
    # no Content-Length: read until the close, still capped
    server["handle"] = lambda path, w: w.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"z" * (snp03.MAX_PAYER_ANSWER + 1))
    with pytest.raises(snp03.PayerDialError) as e:
        snp03.payer_fetch("https://ln.example/x", 5)
    assert e.value.reason == "too-large"


def _hops(n, loop=False):
    def handle(path, w):
        k = int(path.rsplit("/", 1)[1])
        if loop:
            w.write(_answer(b"", "302 Found", f"Location: https://ln.example/hop/{1 - k}\r\n".encode()))
        elif k < n:
            w.write(_answer(b"", "302 Found", f"Location: /hop/{k + 1}\r\n".encode()))
        else:
            w.write(_answer(b"done"))
    return handle


@pytest.mark.parametrize("n", range(6))
def test_zero_to_five_redirects_are_followed(server, n):
    server["handle"] = _hops(n)
    a = snp03.payer_fetch("https://ln.example/hop/0", 5)
    assert a.body == b"done" and a.url == f"https://ln.example/hop/{n}" and len(server["paths"]) == n + 1


def test_the_sixth_redirect_and_a_loop_are_refused(server):
    server["handle"] = _hops(6)
    with pytest.raises(snp03.PayerRedirectError):
        snp03.payer_fetch("https://ln.example/hop/0", 5)
    assert len(server["paths"]) == 6  # the 6th Location never dialled
    server["paths"].clear()
    server["handle"] = _hops(0, loop=True)  # A -> B -> A ...: every hop counts (P3R8-PAR-02)
    with pytest.raises(snp03.PayerRedirectError) as e:
        snp03.payer_fetch("https://ln.example/hop/0", 5)
    assert e.value.reason == "redirect" and len(server["paths"]) == 6


@pytest.mark.parametrize("status", ["300 Multiple Choices", "304 Not Modified", "305 Use Proxy", "399 X"])
def test_only_301_302_303_307_308_redirect(server, status):
    body = b"" if status.startswith("304") else b"b"
    server["handle"] = lambda path, w: w.write(_answer(body, status, b"Location: https://ln.example/elsewhere\r\n"))
    a = snp03.payer_fetch("https://ln.example/x", 5)
    assert a.status == int(status[:3]) and len(server["paths"]) == 1


def test_a_redirect_to_http_is_refused(server):
    server["handle"] = lambda path, w: w.write(_answer(b"", "307 Temporary Redirect", b"Location: http://ln.example/x\r\n"))
    with pytest.raises(snp03.PayerRedirectError):
        snp03.payer_fetch("https://ln.example/x", 5)


def test_the_deadline_covers_the_redirects(server):
    def slow_hops(path, w):
        time.sleep(0.2)
        _hops(5)(path, w)
    server["handle"] = slow_hops
    with pytest.raises(snp03.PayerDialError) as e:
        snp03.payer_fetch("https://ln.example/hop/0", 0.5)
    assert e.value.reason == "timeout"


def test_the_opener_is_deleted():
    """PREFER DELETION: the per-connection-timeout opener had no whole-fetch deadline and no byte cap."""
    assert not hasattr(snp03, "payer_opener") and not hasattr(snp03, "_PayerRedirect")


# ------------------------------------------------------------------------------------------------ SNP-07 (P3F8-6, UX-L01)


def _lock(t, lock, seq=None):
    tail = bytearray(t.coinbase_tail)
    if seq is not None:
        tail[0] = seq
    tail[-4:] = lock.to_bytes(4, "little")
    return dataclasses.replace(t, coinbase_tail=bytes(tail))


@pytest.mark.parametrize("lock, seq, want", [
    (0, None, None),
    (119, 0xFE, None),  # BIP54: height − 1 with a non-final sequence
    (119, None, None),
    (120, 0xFE, (1, "coinbase-shape")),
    (121, None, (1, "coinbase-shape")),
    (snp07.MAX_HEIGHT_LOCK, 0xFE, (1, "coinbase-shape")),
    (0xFFFFFFFF, None, (1, "coinbase-shape")),
])
def test_coinbase_lock_time_below_its_height(lock, seq, want):
    fx = F.new()
    assert check_err(_lock(fx.template, lock, seq), fx.terms) == want
    assert snp07.MAX_HEIGHT_LOCK == 500_000_000


def test_a_template_at_height_0_has_no_lock_time_below_it():
    fx = F.new()
    from sharenotelib.snp07._check import _check_coinbase_shape
    from sharenotelib.snp02 import parse_coinbase
    cb = fx.template.coinbase(bytes(44), bytes(fx.template.extranonce_size))
    p = parse_coinbase(cb)
    assert _check_coinbase_shape(cb, p, 120) and not _check_coinbase_shape(cb, p, 0)


def test_auth_payload_always_required_and_the_body_hashed_once(monkeypatch):
    from sharenotelib.snp07 import _auth
    url, method = "https://nsp1.example.com", "/sharenote.snp07.v1.TemplateService/ChainInfo"
    ac = snp07.AuthCheck(url, now=lambda: float(NOW))
    ok = snp07.auth_event(BOB, url, method, b"", NOW)
    assert ac.verify(ok, method, b"") == (pk(BOB).hex(), None)
    calls = []
    real = _auth.payload_hash
    monkeypatch.setattr(_auth, "payload_hash", lambda b: calls.append(b) or real(b))
    ac.verify(ok, method, b"")
    assert calls == [b""]
    from sharenotelib.nostr import sign_event
    bare = sign_event(BOB, 27235, [t for t in ok.tags if t[0] != "payload"], "", NOW)
    _, r = ac.verify(bare, method, b"")
    assert r is not None and r.metadata["why"] == snp07.WHY_PAYLOAD_MISMATCH
    # payload-mismatch is the last why: a wrong url and no payload is url
    wrong = sign_event(BOB, 27235, [["u", url + "/x"], ["method", "POST"]], "", NOW)
    assert ac.verify(wrong, method, b"")[1].metadata["why"] == snp07.WHY_URL
