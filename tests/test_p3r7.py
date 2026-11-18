"""P3 R7 fixes as attacks (P3F7-1…11, P3R7 lows): bounded Pay destinations decoded once, the payer's dial guard and
LNURL-pay callback grammar, payouts judged in payment order with bisected settled spans, keyed prices without
sessions and a 0-byte body read as none, the called endpoint's receipt key, later receipts matched by key only, the
handed-on standing, the NIP-98 tag rule and CheckBlock's step order."""
from __future__ import annotations

import dataclasses
import hashlib
import socket
import time
import urllib.error
import urllib.request

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import _hostrule as hr
from sharenotelib import nostr, secp256k1, snp03, snp05, snp07, snp09
from sharenotelib.snp07 import pb
from test_snp05 import ISSUER_PK, PAYEE, R, Ledger, LnLedger, ledger_for, payout
from test_snp07_receipts import (CLIENT, KEYS, NOT_LANDED, RK, SUBMITTED, URL, WS, _report, body, check, later_by,
                                 signed)
from test_snp07_receipts import NOW as RNOW

from conftest import ALICE, BOB, NOW, pk

GEN = "aa" * 32

# ------------------------------------------------------------------------------------------------ SNP-03 Pay (P3F7-1)


def _pay(*pays):
    return nostr.sign_event(ALICE, snp03.PAY_KIND, [["d", "lightning"], *map(list, pays)], "", NOW)


def _valid(*pays) -> bool:
    try:
        snp03.Pay.from_event(_pay(*pays))
    except snp03.AnnouncementError:
        return False
    return True


LNADDR = "alice@ln.example"


@pytest.mark.parametrize("pays, ok", [
    ([("pay", "bolt12", "lno1%41")], True),  # one escape, decoded once: no secret
    ([("pay", "bolt12", "lno1%2541")], False),  # an escape left after one pass: counts as a secret
    ([("pay", "bolt12", "x%2573ecret=1")], False),  # the double escape of secret=
    ([("pay", "bolt12", "x%73ecret=1")], False),  # one escape of secret=
    ([("pay", "bolt12", "a" * 2048)], True),
    ([("pay", "bolt12", "a" * 2049)], False),
    ([("pay", "bolt12", "é" * 1024)], True),  # 2048 bytes
    ([("pay", "bolt12", "é" * 1025)], False),  # 1025 characters, 2050 bytes: the bound is in bytes
    ([("pay", "bolt12")], True),  # another method: skipped whatever its shape (P3R7-EXT-01)
    ([("pay", "bolt12", "")], True),
    ([("pay",)], True),  # "no pay tag" counts tags
    ([("pay", "", "x")], True),
    ([("pay", "bolt12", "lno1x", "secret=1")], False),  # a fourth element carries no secret either (P3F7O-5)
    ([("pay", "bolt12", "lno1x", "a" * 2049)], False),  # nor is past the bound
    ([("pay", "lightning")], False),  # a lightning tag without a destination
    ([("pay", "lightning", "")], False),
    ([("pay", "lightning", LNADDR, "secret=1")], False),
    ([("pay", "lightning", LNADDR, "extra")], True),
    ([("pay", "LIGHTNING", "not a destination")], True),  # another method, byte for byte
])
def test_pay_tag_rules(pays, ok):
    assert _valid(*pays) is ok


def test_another_method_only_pays_nothing():
    p = snp03.Pay.from_event(_pay(("pay", "bolt12")))
    assert p.destinations == () and p.lightning() is None
    p = snp03.Pay.from_event(_pay(("pay", "bolt12", "lno1x"), ("pay", "lightning", LNADDR)))
    assert [d.method for d in p.destinations] == ["bolt12", "lightning"] and p.lightning().destination == LNADDR


def test_no_pay_tag_and_building_without_one():
    with pytest.raises(snp03.AnnouncementError, match="no pay tag"):
        snp03.Pay.from_event(_pay())
    with pytest.raises(snp03.AnnouncementError, match="no pay tag"):
        snp03.Pay("lightning", ()).to_event(ALICE, NOW)
    with pytest.raises(snp03.AnnouncementError, match="2048 bytes"):
        snp03.Destination("bolt12", "a" * 2049)


def test_escapes_decoded_once():
    assert snp03._percent_decoded_once(b"a%41%2541") == (b"aA%41", True)
    assert snp03._percent_decoded_once(b"a%4") == (b"a%4", False)
    assert snp03._percent_decoded_once(b"%%414") == (b"%A4", True)  # %A4 is an escape again
    assert snp03._percent_decoded_once(b"%4%1") == (b"%4%1", False)
    assert snp03.is_secret_destination("lno1%2541") and not snp03.is_secret_destination("lno1%41")


def test_a_64_kib_escape_ladder_is_refused_in_linear_time():
    """The Go attack test's input: 64 KiB of %2525…41 is refused at the bound, never decoded; 2047 bytes of it are
    refused because an escape is left after one pass. Both well under 50 ms."""
    big = "%" + "25" * (65536 // 2) + "41"
    small = "%" + "25" * 1022 + "41"
    assert len(small) == 2047 and len(big) > 65536
    for dest in (big, small):
        t = time.perf_counter()
        assert not _valid(("pay", "bolt12", dest))
        assert time.perf_counter() - t < 0.05
    t = time.perf_counter()
    assert snp03.is_secret_destination(big)  # the check alone is linear too
    assert time.perf_counter() - t < 0.05


@given(st.text(alphabet="%0123456789abcdefABCDEFsecrt=xyz", max_size=60))
@settings(max_examples=300, deadline=None)
def test_property_once_decoding_never_lets_an_escape_through(s):
    dec, left = snp03._percent_decoded_once(s.encode())
    if not snp03.is_secret_destination(s):
        assert not left and b"secret=" not in dec.lower() and "secret=" not in s.lower()


# ------------------------------------------------------------------------------------------------ public addresses, dial guard (P3F7-2)


@pytest.mark.parametrize("ip, public", [
    ("::8.8.8.8", False), ("::808:808", False), ("::1.2.3.4", False),  # IPv4-compatible ::/96: never public
    ("::ffff:8.8.8.8", True), ("8.8.8.8", True),
    ("not an ip", False), ("", False), ("8.8.8.8:443", False), ("[::1]", False), (None, False),
])
def test_public_addr_r7(ip, public):
    assert snp03.public_addr(ip) is public


def _gai(*ips):
    def gai(host, port, *a, **kw):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (ip, port, 0, 0) if ":" in ip else (ip, port)) for ip in ips]
    return gai


class _Sock:
    made: list = []

    def __init__(self, *a):
        self.connected = None
        _Sock.made.append(self)

    def settimeout(self, t):
        pass

    def bind(self, a):
        pass

    def connect(self, sa):
        self.connected = sa

    def close(self):
        pass


@pytest.mark.parametrize("ips", [("127.0.0.1",), ("10.0.0.1",), ("169.254.169.254",), ("::ffff:127.0.0.1",),
                                 ("::1",), ("fe80::1%eth0",), ("64:ff9b::a9fe:a9fe",), ("::10.0.0.1",)])
def test_dial_guard_refuses_every_internal_address(monkeypatch, ips):
    """A name that resolves (at dialling, after any earlier check: DNS rebinding) to an internal address is never
    connected to: no socket is even made."""
    _Sock.made = []
    monkeypatch.setattr(socket, "getaddrinfo", _gai(*ips))
    monkeypatch.setattr(socket, "socket", _Sock)
    with pytest.raises(snp03.NotPublicError):
        snp03._dial_public(("ln.example", 443), 1)
    assert _Sock.made == []
    with pytest.raises(urllib.error.URLError) as e:
        snp03.payer_opener(1).open("https://ln.example/.well-known/lnurlp/alice")
    assert isinstance(e.value.reason, snp03.NotPublicError) and _Sock.made == []


def test_dial_guard_connects_only_to_the_public_address_checked(monkeypatch):
    _Sock.made = []
    monkeypatch.setattr(socket, "getaddrinfo", _gai("10.0.0.1", "93.184.216.34", "127.0.0.1"))
    monkeypatch.setattr(socket, "socket", _Sock)
    s = snp03._dial_public(("ln.example", 443), 1)
    assert [x.connected for x in _Sock.made] == [("93.184.216.34", 443)] and s.connected == ("93.184.216.34", 443)


def test_dial_guard_uses_no_proxy(monkeypatch):
    """HTTPS_PROXY is ignored: a proxy would dial for the payer, past the check."""
    monkeypatch.setenv("HTTPS_PROXY", "http://93.184.216.34:3128")
    monkeypatch.setenv("https_proxy", "http://93.184.216.34:3128")
    monkeypatch.setattr(socket, "getaddrinfo", _gai("10.0.0.1"))
    o = snp03.payer_opener(1)
    assert not any(isinstance(h, urllib.request.ProxyHandler) for h in o.handlers)
    with pytest.raises(urllib.error.URLError) as e:
        o.open("https://ln.example/x")
    assert isinstance(e.value.reason, snp03.NotPublicError) and "10.0.0.1" in str(e.value.reason)
    with pytest.raises(snp03.NotPublicError):
        snp03._PayerConnection("ln.example").set_tunnel("ln.example", 443)


def test_dial_guard_speaks_https_only():
    for url in ("http://ln.example/x", "ftp://ln.example/x", "file:///etc/passwd"):
        with pytest.raises(urllib.error.URLError, match="unknown url type"):
            snp03.payer_opener(1).open(url)


def test_redirects_only_to_https_at_most_five():
    h = snp03._PayerRedirect()
    req = urllib.request.Request("https://ln.example/a")
    for bad in ("http://ln.example/b", "ftp://ln.example/b", "file:///etc/passwd", "//", "javascript:x"):
        with pytest.raises(snp03.PayerRedirectError):
            h.redirect_request(req, None, 302, "Found", {}, bad)
    assert h.redirect_request(req, None, 302, "Found", {}, "https://ln.example/b").full_url == "https://ln.example/b"
    req.redirect_dict = {f"https://ln.example/{i}": 1 for i in range(4)}  # 4 followed: the 5th is allowed
    assert h.redirect_request(req, None, 302, "Found", {}, "https://ln.example/5") is not None
    req.redirect_dict = {f"https://ln.example/{i}": 1 for i in range(5)}  # 5 followed: the 6th is refused
    with pytest.raises(snp03.PayerRedirectError):
        h.redirect_request(req, None, 302, "Found", {}, "https://ln.example/6")
    assert snp03.MAX_PAYER_REDIRECTS == 5


# ------------------------------------------------------------------------------------------------ SNP-05 callback (P3F7-2)


@pytest.mark.parametrize("cb, ok", [
    ("https://ln.example/cb", True), ("https://ln.example", True), ("https://ln.example?amount=1", True),
    ("https://ln.example:443/cb", True), ("https://ln.example:1", True), ("https://ln.example:99999/x", True),
    ("https://LN.Example-1.com/cb?a=b&c=%41", True), ("https://169.254.169.254/latest", True),  # the dial guard decides
    ("https://[::1]/cb", True), ("https://[2001:db8::1]:8443/cb", True), ("https://[::ffff:1.2.3.4]", True),
    ("https://u:p@ln.example/cb", False), ("https://u@ln.example/cb", False),
    ("http://ln.example/cb", False), ("HTTPS://ln.example/cb", False), ("Https://ln.example/cb", False),
    ("wss://ln.example/cb", False), ("//ln.example/cb", False), ("ln.example/cb", False), ("", False),
    ("https://", False), ("https:///cb", False), ("https://?x", False), ("https://:443/cb", False),
    ("https://ln.example:/cb", False), ("https://ln.example:123456/cb", False), ("https://ln.example:-1/cb", False),
    ("https://ln.example:44a/cb", False), ("https://ln.example:443:443/cb", False),
    ("https://ln.example/c b", False), ("https://ln.examplé/cb", False), ("https://ln.example/é", False),
    ("https://ln_x.example/cb", False), ("https://ln.example/cb#frag", False), ("https://ln.example\\@evil/cb", False),
    ("https://ln.example/\t", False), ("https://ln.example/\x7f", False), ("https://ln.example/\x00", False),
    ("https://[::1/cb", False), ("https://[]/cb", False), ("https://[::1]x/cb", False), ("https://[::1]:/cb", False),
    ("https://[::g]/cb", False), ("https://[::1]:123456", False), ("https://ln.example%2f@evil/cb", False),
    (None, False), (b"https://ln.example/cb", False),
])
def test_callback_grammar(cb, ok):
    try:
        snp05.check_callback(cb)
        got = True
    except snp05.ZapError as e:
        assert e.reason == snp05.ZapError.CALLBACK
        got = False
    assert got is ok


@given(st.text(max_size=40))
@settings(max_examples=300, deadline=None)
def test_property_callback_visible_ascii_https_only(s):
    cb = "https://" + s
    try:
        snp05.check_callback(cb)
    except snp05.ZapError:
        return
    assert all("\x21" <= c <= "\x7e" and c not in "\\#" for c in cb) and "@" not in cb.split("/")[2].split("?")[0]


# ------------------------------------------------------------------------------------------------ SNP-05 payment order (P3F7-4/5/8)


def _paid(tags, at, rid, signer=ISSUER_PK, req_at=0, zid=None):
    z = dataclasses.replace(payout(tags, signer=signer), created_at=req_at, id=zid or rid)
    return snp05.PaidZap(z, rid, at)


def _all_orders(paid, led):
    """The verdicts, the same for the payments met in order and in reverse (every vector history comes twice)."""
    a = snp05.judge_payouts(paid, led)
    b = snp05.judge_payouts(list(reversed(paid)), led)
    shape = [(v.paid, v.ok, v.spans, v.refused, v.paid_msat) for v in a]
    assert shape == [(v.paid, v.ok, v.spans, v.refused, v.paid_msat) for v in b]
    return a


def test_a_failed_request_paid_after_its_retry():
    """The first zap actually paid settles: an earlier request (lower created_at and id) paid late, after the retry
    that replaced it, is refused already-paid; it never voids the retry (P3F7-4)."""
    led = ledger_for(2)
    late = _paid([["settles", R[0], "100"]], 20, "%064x" % 1, req_at=1)
    retry = _paid([["settles", R[0], "100"], ["settles", R[1], "100"]], 10, "%064x" % 2, req_at=2)
    v = _all_orders([late, retry], led)
    assert [x.paid for x in v] == [retry, late]
    assert v[0].spans == (snp05.Span("of", False, 0, 0), snp05.Span("of", False, 1, 1)) and v[0].refused == ()
    assert v[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),) and v[1].paid_msat == 0
    assert sum(x.paid_msat for x in v) == 200


def test_never_paid_request_retry_alone():
    led = ledger_for(3)
    retry = _paid([["settles", R[0], "300", R[2]]], 10, "%064x" % 2, req_at=2)
    [v] = snp05.judge_payouts([retry], led)
    assert v.spans == (snp05.Span("of", False, 0, 2),) and v.paid_msat == 300


def test_one_request_paid_twice_is_two_payments():
    led = ledger_for(2)
    z = payout([["settles", R[0], "100"]])
    a, b = snp05.PaidZap(z, "%064x" % 7, 5), snp05.PaidZap(z, "%064x" % 3, 5)
    v = _all_orders([a, b], led)
    assert [x.paid.receipt_id for x in v] == [b.receipt_id, a.receipt_id]  # one created_at: the lower receipt id
    assert v[0].spans and v[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),)
    # one tag short: refused amount both times, nothing settles, the period stays owed
    short = payout([["settles", R[0], "99"]])
    v = _all_orders([snp05.PaidZap(short, "%064x" % 7, 5), snp05.PaidZap(short, "%064x" % 3, 5)], led)
    assert [x.refused for x in v] == [(snp05.TagRefusal(0, snp05.TAG_AMOUNT),)] * 2


def test_request_order_orders_nothing():
    """The zap request's created_at and id are ignored: only the receipt's key places a payment."""
    led = ledger_for(1)
    x = _paid([["settles", R[0], "100"]], 5, "%064x" % 2, req_at=1, zid="%064x" % 1)
    y = _paid([["settles", R[0], "100"]], 5, "%064x" % 1, req_at=9, zid="%064x" % 9)
    v = _all_orders([x, y], led)
    assert [p.paid for p in v] == [y, x] and v[0].spans and not v[1].spans
    assert snp05.paid_before(y.__class__(x.zap, "%064x" % 1, 4), x)


def test_refused_range_repaid_later():
    """A range refused amount blocks nothing: its periods are owed again in full and a later zap settles them."""
    led = ledger_for(3)
    bad = _paid([["settles", R[0], "200", R[2]]], 1, "%064x" % 1)
    good = _paid([["settles", R[0], "300", R[2]]], 2, "%064x" % 2)
    v = _all_orders([bad, good], led)
    assert v[0].refused == (snp05.TagRefusal(0, snp05.TAG_AMOUNT),) and v[0].paid_msat == 0
    assert v[1].spans == (snp05.Span("of", False, 0, 2),) and v[1].paid_msat == 300


def test_period_0_of_two_offers_both_settle():
    """Paid-ness is keyed by (offer, period): period 0 of one offer never blocks period 0 of another."""
    ra, rb = "%064x" % 0xA0, "%064x" % 0xB0
    led = Ledger({ra: snp05.ReceiptRef("oa", False, 0, True), rb: snp05.ReceiptRef("ob", False, 0, True)}, {0: 100})
    v = _all_orders([_paid([["settles", ra, "100"]], 1, "%064x" % 1), _paid([["settles", rb, "100"]], 2, "%064x" % 2)],
                    led)
    assert [x.spans for x in v] == [(snp05.Span("oa", False, 0, 0),), (snp05.Span("ob", False, 0, 0),)]
    pa, pb_ = "%064x" % 0xA1, "%064x" % 0xB1  # the pots of two offers likewise
    led = Ledger({pa: snp05.ReceiptRef("oa", True), pb_: snp05.ReceiptRef("ob", True)}, {}, pot_owed=7)
    v = _all_orders([_paid([["settles", pa, "7"]], 1, "%064x" % 1), _paid([["settles", pb_, "7"]], 2, "%064x" % 2)], led)
    assert all(x.paid_msat == 7 for x in v)


@pytest.mark.parametrize("end_at", ["first", "last"])
def test_range_end_through_a_non_final_part_a_single_names(end_at):
    """P3F7-5 (COR-01): a single and a range end conflict only when both name the period through its final part; a
    range end through a non-final part is refused not-final, tag level, and the single settles."""
    led = ledger_for(3)
    nf = "%064x" % 0x77
    p = 0 if end_at == "first" else 2
    led.refs[nf] = snp05.ReceiptRef("of", False, p, False)
    rng = ["settles", nf, "300", R[2]] if end_at == "first" else ["settles", R[0], "300", nf]
    [v] = snp05.judge_payouts([_paid([["settles", R[p], "100"], rng], 1, "%064x" % 1)], led)
    assert v.ok and v.spans == (snp05.Span("of", False, p, p),)
    assert v.refused == (snp05.TagRefusal(1, snp05.TAG_NOT_FINAL),)


def test_range_from_the_pot_to_a_receipt_not_held():
    pot = "%064x" % 0xA1
    led = Ledger({pot: snp05.ReceiptRef("of", True)}, {}, pot_owed=5)
    [v] = snp05.judge_payouts([_paid([["settles", pot, "5", "%064x" % 0x41]], 1, "%064x" % 1)], led)
    assert v.ok and v.refused == (snp05.TagRefusal(0, snp05.TAG_UNKNOWN),) and v.paid_msat == 0


def test_ln_payment_order():
    off = "%064x" % 0x191
    owed = {(off, 0): (3600, 1200)}
    p0 = snp05.LnPeriod(off, 0, 3600, 1200)

    def zap(at, rid, req_at):
        tags = (("payee", "ln:alice@ln.example"), tuple(p0.tag()))
        return snp05.PaidZap(snp05.ZapRequest("ab" * 32, 1200, tags=tags, signer=ISSUER_PK, created_at=req_at, id=rid), rid, at)

    late, retry = zap(20, "%064x" % 1, 1), zap(10, "%064x" % 2, 2)
    for order in ([late, retry], [retry, late]):
        v = snp05.judge_ln_payouts(order, "alice@ln.example", LnLedger(owed))
        assert [x.paid for x in v] == [retry, late] and v[0].paid_msat == 1200
        assert v[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),)


def test_removed_request_order_api():
    """P3F7O-3: the request order is gone (no caller can order by the request); the reason is already-paid."""
    for name in ("zap_before", "TAG_PAID"):
        assert not hasattr(snp05, name), name
    assert snp05.TAG_ALREADY_PAID == "already-paid"
    assert "zap" not in {f.name for f in dataclasses.fields(snp05.PayoutVerdict)}
    assert "zap" not in {f.name for f in dataclasses.fields(snp05.LnPayoutVerdict)}


@given(st.lists(st.tuples(st.integers(0, 60), st.integers(0, 6)), max_size=40),
       st.lists(st.tuples(st.integers(0, 70), st.integers(0, 8)), max_size=30))
@settings(max_examples=200, deadline=None)
def test_property_settled_bisect_equals_a_scan(adds, queries):
    """The bisected settled spans (P3F7-8) answer exactly as a linear overlap scan, spans added only when free (as
    judging adds them)."""
    s, kept = snp05._Settled(), []
    for frm, n in adds:
        sp = snp05.Span("of", False, frm, frm + n)
        free = not any(sp.from_ <= x.to and x.from_ <= sp.to for x in kept)
        assert s.has(sp) is not free
        if free:
            s.add(sp)
            kept.append(sp)
    for frm, n in queries:
        sp = snp05.Span("of", False, frm, frm + n)
        assert s.has(sp) is any(sp.from_ <= x.to and x.from_ <= sp.to for x in kept)
        assert not s.has(snp05.Span("other", False, frm, frm + n))


class _FastLedger:
    def __init__(self, n):
        self.refs = {R10K[i]: snp05.ReceiptRef("of", False, i, True) for i in range(n)}

    def issuer(self):
        return ISSUER_PK

    def payee(self):
        return PAYEE

    def all_final(self, s):
        return True

    def receipt(self, rid):
        return self.refs.get(rid)

    def owed(self, s):
        return 0 if s.pot else 100 * (s.to - s.from_ + 1)


R10K = ["%064x" % (0x10000 + i) for i in range(10_000)]


def test_judging_10k_payments_is_not_quadratic():
    """LAT-01 (P3F7-8): 10 000 payments, each settling one period, judged in well under a second's budget; doubling
    the history does not quadruple the time."""
    def run(n):
        led = _FastLedger(n)
        paid = [snp05.PaidZap(payout([["settles", R10K[i], "100"]]), "%064x" % i, i) for i in reversed(range(n))]
        t = time.perf_counter()
        v = snp05.judge_payouts(paid, led)
        dt = time.perf_counter() - t
        assert len(v) == n and all(x.paid_msat == 100 for x in v)
        return dt
    small, big = run(5_000), run(10_000)
    assert big < 3.0 and big < 4 * small + 0.2


# ------------------------------------------------------------------------------------------------ SNP-09 (P3F7-3, P3F7-11, PAR-06)

ORIGIN = "https://api.example"
TARGET = "/v1/chat?x=1"
RECS = [b"\x01" * 40]
EMPTY = hashlib.sha256(b"").hexdigest()


def test_keyed_with_a_session_has_no_usable_price():
    base = "g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16"
    assert snp09.PriceHeader.parse(base + ";keyed=1").terms.keyed
    assert snp09.PriceHeader.parse(base + ";session=600").terms.session == 600
    for h in (base + ";keyed=1;session=600", base + ";session=1;keyed=1", base + ";keyed=1;session=600,g=scrypt;z=8z00;"
              "epoch=7;until=1731003600;period=3600;max=16;keyed=1;session=600"):
        with pytest.raises(snp09.PriceError, match="keyed and session"):
            snp09.PriceHeader.parse(h)
    with pytest.raises(snp09.PriceError):
        snp09.Terms(7, 1, 3600, 16, 256, True, 600)


def test_a_keyed_service_never_sells_sessions():
    """A service is configured keyed or with sessions, never both: no call is charged, whatever token it presents."""
    kw = dict(prices=[snp09.Price("sha256d", snp09.ZBit(12))], epochs=snp09.Epochs(NOW - 3600 * 7, 3600))
    with pytest.raises(snp09.PriceError):
        snp09.Service(ORIGIN, keyed=True, session=600, **kw)
    with pytest.raises(snp09.PriceError):
        snp09.Service(ORIGIN, keyed=True, sessions=snp09.Sessions(600), **kw)
    assert snp09.Service(ORIGIN, keyed=True, **kw).sessions is None


def _auth(tags, sk=BOB):
    ev = nostr.sign_event(sk, 27235, [list(t) for t in tags], "", NOW)
    return nostr.authorization_header(ev, scheme=False)


def _ok(auth, body):
    return snp09.check_caller(snp09.Call(auth, TARGET, "POST", NOW, body), ORIGIN, pk(BOB).hex(), RECS)


SN = ("sharenote", snp09.notes_digest(RECS))
UM = [("u", ORIGIN + TARGET), ("method", "POST")]


@pytest.mark.parametrize("body", [None, b""])
def test_a_zero_length_body_is_no_body(body):
    """P3F7-11: b"" and None read alike, on the send side and the read side."""
    a = snp09.caller_auth(BOB, ORIGIN, TARGET, "POST", RECS, NOW, body=body)
    assert "payload" not in {t[0] for t in nostr.read_base64_event(a, snp09.MAX_AUTH).tags}
    assert _ok(a, None) and _ok(a, b"")
    assert _ok(_auth(UM + [SN]), body)
    assert _ok(_auth(UM + [("payload", EMPTY), SN]), body)
    assert not _ok(_auth(UM + [("payload", hashlib.sha256(b"{}").hexdigest()), SN]), body)
    assert not _ok(_auth(UM + [("payload", EMPTY.upper()), SN]), body)


def test_sharenote_tag_exactly_two_elements():
    assert _ok(_auth(UM + [SN]), None)
    assert not _ok(_auth(UM + [(*SN, "x")]), None)
    assert not _ok(_auth(UM + [SN, SN]), None)
    assert not _ok(_auth(UM + [("sharenote",)]), None)


# ------------------------------------------------------------------------------------------------ SNP-07 receipts (P3F7-7)


OTHER_RK = F.key("the other endpoint's receipt key")
TWO = [snp07.AnnouncedVersion(v.announcer, v.service, v.id, v.created_at,
                              (*v.receipt_keys, secp256k1.xonly_public_key(OTHER_RK)), v.groups) for v in KEYS]


def _by(sk):
    return snp07.sign_receipt(body(receipt_pubkey=secp256k1.xonly_public_key(sk)), sk, aux=bytes(32))


def test_a_receipt_under_another_endpoints_key_counts_as_missing():
    r = _by(OTHER_RK)
    snp07.verify_receipt(r, TWO)  # valid: the version lists that key
    with pytest.raises(snp07.ReceiptOtherError) as e:
        snp07.receipt_names(r, SUBMITTED)  # SUBMITTED called the RK endpoint
    assert e.value.name == "receipt-other"
    with pytest.raises(snp07.ReceiptOtherError):
        snp07.answer_counts(r, TWO, SUBMITTED)
    called_other = dataclasses.replace(SUBMITTED, receipt_pubkey=secp256k1.xonly_public_key(OTHER_RK))
    snp07.receipt_names(r, called_other)  # the client called that endpoint: the receipt names the submission
    with pytest.raises(snp07.ReceiptOtherError):
        snp07.receipt_names(signed(), called_other)  # the first endpoint's receipt for a call to the other


def test_receipt_key_checked_first():
    """The key is checked before every other field: a receipt for another submission under another key is
    receipt-other too, never a time or false-refusal finding."""
    b = body(receipt_pubkey=secp256k1.xonly_public_key(OTHER_RK), received_at=1)
    with pytest.raises(snp07.ReceiptOtherError):
        snp07.receipt_names(snp07.sign_receipt(b, OTHER_RK, aux=bytes(32)), SUBMITTED)


# ------------------------------------------------------------------------------------------------ SNP-07 reports (P3F7-7, P3F7-9)


@pytest.mark.parametrize("instance", ["nspd-2", "", "x" * 64])
def test_a_rotating_instance_id_is_still_accused(instance):
    """instance_id is never matched: a server writing a new one per answer cannot escape an accusation."""
    r = snp07.verify_block_report(_report("withheld", delivered=False, later=later_by(instance_id=instance)), KEYS)
    assert all(c.still_held for c in r.claims)
    assert {c.standing(NOT_LANDED) for c in r.claims} == {snp07.Standing.ACCUSATION}


def test_handed_on_texts():
    assert snp07.Standing.HANDED_ON.value == "handed-on" and not hasattr(snp07.Standing, "NOT_LANDED")
    assert snp07.TEXT_ACCEPTED == "its node accepted the block"
    assert snp07.TEXT_SAID_DELIVERED == "said it delivered the block"
    acc = snp07.ReportClaim("x", b"\x01" * 32, "withheld", pb.STATE_ACCEPTED)
    said = snp07.ReportClaim("x", b"\x01" * 32, "late", pb.STATE_PENDING, delivered=True)
    for c, text in ((acc, snp07.TEXT_ACCEPTED), (said, snp07.TEXT_SAID_DELIVERED)):
        assert c.standing(NOT_LANDED) is snp07.Standing.HANDED_ON and c.text(NOT_LANDED) == text
        assert c.standing() is snp07.Standing.HANDED_ON  # says nothing of landing: the view may not know yet


# ------------------------------------------------------------------------------------------------ SNP-07 auth (COR-05, ATT-04)


REQ = b"abc"
PAY = ("payload", hashlib.sha256(REQ).hexdigest())
AGOOD = [("u", URL + WS), ("method", "POST"), PAY]


def _ev(tags, at=RNOW):
    return nostr.sign_event(CLIENT, 27235, tags, "", at)


@pytest.mark.parametrize("tags, why", [
    ([(*AGOOD[0], "x"), *AGOOD[1:]], "shape"),
    ([AGOOD[0], (*AGOOD[1], "x"), PAY], "shape"),
    ([*AGOOD[:2], (*PAY, "x")], "shape"),
    ([*AGOOD, PAY], "shape"),  # the payload twice, one value
    ([*AGOOD[:2], ("payload",)], "shape"),
    ([*AGOOD[:2], ("payload", PAY[1].upper())], "payload-mismatch"),  # byte for byte
    (AGOOD[:2], "payload-mismatch"),
])
def test_nip98_tag_rule(tags, why):
    assert check().verify(_ev(tags), WS, REQ)[1].metadata["why"] == why


def test_shape_before_clock_skew():
    assert check().verify(_ev([*AGOOD, PAY], at=RNOW + 7200), WS, REQ)[1].metadata["why"] == "shape"
    assert check().verify(_ev(AGOOD, at=RNOW + 7200), WS, REQ)[1].metadata["why"] == "clock-skew"
    assert check().verify(_ev(AGOOD), WS, REQ)[1] is None


# ------------------------------------------------------------------------------------------------ SNP-07 CheckBlock order (COR-06)


@pytest.fixture(scope="module")
def fx() -> F.Fixture:
    return F.new()


@pytest.fixture(scope="module")
def block(fx) -> F.Block:
    return F.mine(fx)


def _sub(block, aux=None, **kw) -> pb.BlockSubmission:
    m = pb.BlockSubmission()
    m.CopyFrom(block.submission)
    if aux is not None:
        del m.aux[:]
        m.aux.extend(aux)
    for k, v in kw.items():
        setattr(m, k, v)
    return m


def test_check_block_runs_step_2_before_the_sizes(fx, block):
    """One refusal per input, as the wire path gives: step 2 (admits) before step 3's sizes."""
    a = block.submission.aux[0]
    for bad in (dict(header=b"\x00" * 79), dict(zchain_leaf=b"\x00" * 31)):
        _, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, token=b"another token", **bad))
        assert r.code == "template-unknown"
        _, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, announcement="b" * 64, **bad))
        assert r.code == "template-unknown"
        _, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, aux=[a, a], **bad))
        assert r.code == "block-malformed" and not r.signable and "size" not in r.message
        _, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, **bad))
        assert r.code == "block-malformed" and "wrong size" in r.message
    assert snp07.check_block(fx.template, F.ALGORITHM, block.submission)[1] is None


def test_lightning_destination_still_follows_the_host_rule():
    """The bound and the once-decoding sit in front of the R6 host rule, never in place of it."""
    assert _valid(("pay", "lightning", hr.bech32_encode("lnurl", b"https://ln.example/p")))
    assert not _valid(("pay", "lightning", hr.bech32_encode("lnurl", b"https://ln.example/p?x=%2541")))
    assert not _valid(("pay", "lightning", hr.bech32_encode("lnurl", b"https://127.0.0.1/p")))
