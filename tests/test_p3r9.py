"""P3 R9 (P3F9-1…8, P3F9P-1…12): zap receipts read in full (read_zap_receipt, a port of go-sharenote's reader on
nmilat nip57 and nip57/bolt11), signed by a payee's LNURL server key the ledger holds; a stranger's zap request never
takes a payout's payment hash; the payer refuses another p and a reused hash; the planner takes every amount from the
ledger and nothing owed is no error; one url, one receipt key. Attack tests, Python-specific ones marked."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import bolt11fx as B
from sharenotelib import _bolt11, secp256k1, snp03, snp05
from sharenotelib.errors import SharenoteError
from sharenotelib.nostr import Event, event_id, sign_event
from test_p3r8 import H, _due, _nsp, _sent
from test_snp03_nsp import groups
from test_snp05 import ISSUER_PK, PAYEE, R, Ledger, LnLedger, ledger_for, paid_zap, payout

from conftest import ALICE, BOB, CAROL, ISSUER, NOW, pk

SERVER_SK = CAROL  # the payee's LNURL-pay server: its nostrPubkey is the zap request's p (PAYEE)
SERVER = pk(SERVER_SK).hex()
assert SERVER == PAYEE
STRANGER_SK = BOB
STRANGER = pk(BOB).hex()
RELAYS = ("wss://r.example",)


# ------------------------------------------------------------------------------------------------ helpers


def request(amount=100_000, tags=(("payee", PAYEE), ("settles", R[0], "100000")), sk=ISSUER, p=SERVER, extra=()):
    """A payout zap request signed by ``sk`` (the issuer by default) paying ``amount`` msat to server key ``p``."""
    z = snp05.ZapRequest(p, amount, RELAYS, tuple(tags) + tuple(extra), NOW, "")
    return sign_event(sk, 9734, z.event_tags(), "", NOW)


def desc_of(req: Event) -> str:
    return snp05.canonical_zap_request(req).decode()


def receipt(req=None, desc=None, inv=None, sk=SERVER_SK, tags=None, at=NOW + 5, amount=100_000, extra=()):
    """The server's kind:9735 for ``req``: p, bolt11 (an invoice for ``amount`` whose h is the description's hash),
    description (the canonical request)."""
    req = request() if req is None else req
    desc = desc_of(req) if desc is None else desc
    if inv is None:
        inv = B.invoice(B.amount_hrp(amount), description_hash=hashlib.sha256(desc.encode()).digest())
    if tags is None:
        tags = [["p", req.first("p") or ""], ["bolt11", inv], ["description", desc], *extra]
    return sign_event(sk, 9735, tags, "", at)


def reads(ev) -> bool:
    try:
        snp05.read_zap_receipt(ev)
    except snp05.ReceiptError as e:
        assert e.reason == snp05.RECEIPT_INVALID  # one code whatever failed (P3F9P-2)
        return False
    return True


def resign(ev: Event, sk=SERVER_SK, **kw) -> Event:
    d = {**ev.to_dict(), **kw}
    return sign_event(sk, d["kind"], d["tags"], d["content"], d["created_at"])


# ------------------------------------------------------------------------------------------------ read_zap_receipt


def test_the_servers_receipt_reads_into_a_paid_zap():
    req = request()
    ev = receipt(req)
    pz = snp05.read_zap_receipt(ev)
    assert pz.zap.id == req.id and pz.zap.signer == ISSUER_PK and pz.zap.payee == SERVER and pz.zap.amount_msat == 100_000
    assert pz.payment_hash == "11" * 32 and pz.receipt_id == ev.id and pz.receipt_pubkey == SERVER
    assert pz.receipt_created_at == NOW + 5
    assert pz.zap.tags == (("payee", PAYEE), ("settles", R[0], "100000"))
    # it judges as the payout it is
    led = Ledger({R[0]: snp05.ReceiptRef("of", False, 0, True)}, {0: 100_000})
    [v] = snp05.judge_payouts([pz], led)
    assert v.ok and v.paid_msat == 100_000


def test_not_an_event_or_not_9735():
    assert not reads(None)
    assert not reads(receipt().to_dict())  # a dict, not an Event (Python-specific)
    assert not reads(resign(receipt(), kind=9734))
    assert not reads(resign(receipt(), kind=1))


@pytest.mark.parametrize("mut", [
    lambda t: t + [t[0]],  # two p
    lambda t: t + [t[1]],  # two bolt11
    lambda t: t + [t[2]],  # two description
    lambda t: t + [["p"]],  # a second p of one element still counts as a second p tag
    lambda t: [x for x in t if x[0] != "p"],
    lambda t: [x for x in t if x[0] != "bolt11"],
    lambda t: [x for x in t if x[0] != "description"],
    lambda t: [["p", ""], t[1], t[2]],
    lambda t: [t[0], ["bolt11"], t[2]],
    lambda t: [t[0], t[1], ["description", ""]],
    lambda t: t + [["nonce", "1", "0"]],  # P3F9P-3
    lambda t: [["p", STRANGER], t[1], t[2]],  # the receipt's p not the request's
])
def test_receipt_tags(mut):
    ev = receipt()
    t = [list(x) for x in ev.tags]
    assert not reads(sign_event(SERVER_SK, 9735, mut(t), "", ev.created_at))


def test_receipt_tags_beside_the_three_are_read():
    ev = receipt(extra=[["preimage", "00" * 32], ["e", "ab" * 32]])
    assert reads(ev)


def test_signature_and_id():
    ev = receipt()
    assert not reads(dataclasses.replace(ev, sig=ev.sig[:-1] + ("0" if ev.sig[-1] != "0" else "1")))
    assert not reads(dataclasses.replace(ev, sig=None))
    assert not reads(dataclasses.replace(ev, id=ev.id.upper()))  # go-sharenote: id and pubkey lowercase
    assert not reads(dataclasses.replace(ev, content="x"))  # the id no longer its hash
    # nmilat Event.Verify decodes the signature as hex of either case: an upper-case sig verifies (parity with Go)
    assert reads(dataclasses.replace(ev, sig=ev.sig.upper()))


def _raw_receipt(at):
    """A receipt at any created_at, signed without sign_event's checks."""
    req = request()
    ev = receipt(req)
    eid = event_id(ev.pubkey, at, ev.kind, ev.tags, ev.content)
    sig = secp256k1.sign(SERVER_SK, bytes.fromhex(eid)).hex()
    return Event(ev.pubkey, at, ev.kind, ev.tags, ev.content, eid, sig)


@pytest.mark.parametrize("at, ok", [(2**53, True), (2**64 - 1, True), (2**64, False), (-1, False), (True, False)])
def test_receipt_created_at_python_specific(at, ok):
    """created_at is not bounded by the reader (judge_payouts places one past 2^53 − 1); it is a uint64 as in Go — a
    bool, a negative int or one past 2^64 − 1 is no receipt (Python-specific)."""
    if isinstance(at, bool) or at < 0:
        ev = dataclasses.replace(receipt(), created_at=at)
    else:
        ev = _raw_receipt(at)
    assert reads(ev) is ok
    if ok:
        led = Ledger({R[0]: snp05.ReceiptRef("of", False, 0, True)}, {0: 100_000})
        [v] = snp05.judge_payouts([snp05.read_zap_receipt(ev)], led)
        assert v.err.reason == snp05.RECEIPT_CREATED_AT


def test_description_byte_for_byte_canonical():
    """P3F9P-5: the description is the request's canonical serialization byte for byte — another key order, an
    escape another serializer writes, whitespace, an extra or a duplicate key: not read."""
    req = request(extra=(("note", "é/x"),))
    canon = desc_of(req)
    assert reads(receipt(req, canon))
    d = json.loads(canon)
    others = [
        json.dumps(dict(reversed(list(d.items()))), separators=(",", ":"), ensure_ascii=False),
        json.dumps(d, separators=(",", ":")),  # é
        canon.replace("/", "\\/"),
        canon.replace(",", ", ", 1),
        canon[:-1] + ',"x":1}',
        canon[:-1] + ',"sig":"' + req.sig + '"}',
        canon + " ",
        "[" + canon + "]",
        "null",
        "not json",
        canon[:20],
    ]
    for o in others:
        assert o != canon
        assert not reads(receipt(req, o)), o


def test_description_request_rules():
    # another key's signature in the description (a forged request), a non-9734, a request a payee does not count
    req = request()
    forged = dataclasses.replace(req, sig=req.sig[:-2] + "00")
    assert not reads(receipt(forged, json.dumps(forged.to_dict(), separators=(",", ":"))))
    assert not reads(receipt(request(amount=0, tags=(("payee", PAYEE),)), amount=1000))
    assert not reads(receipt(request(extra=(("nonce", "1", "0"),))))  # P3F9P-3 on the request
    # NIP-57's strict reading: at most one e and one P, each 64 hex (either case)
    assert reads(receipt(request(extra=(("e", "AB" * 32),))))
    assert reads(receipt(request(extra=(("P", "ab" * 32),))))
    for extra in ((("e", "ab" * 32), ("e", "cd" * 32)), (("P", "ab" * 32), ("P", "ab" * 32)), (("e", "ab" * 31),),
                  (("P", "zz" * 32),)):
        assert not reads(receipt(request(extra=extra))), extra
    assert reads(receipt(request(extra=(("e",),))))  # a tag of one element is skipped, as nmilat skips it


def _lnurl(url: str) -> str:
    return B.bech32("lnurl", B.to_words(url.encode()))


@pytest.mark.parametrize("value, ok", [
    (_lnurl("https://ln.example/lnurlp/alice"), True),
    (_lnurl("https://ln.example/lnurlp/alice").upper(), True),
    ("  " + _lnurl("https://ln.example/p") + "\n", True),  # Go's TrimSpace
    (_lnurl("HTTPS://ln.example/p"), True),  # Go's url parser lowers the scheme
    (_lnurl("http://abc.onion/p"), True),
    (_lnurl("http://abc.onion:80/p"), True),
    (_lnurl("http://ln.example/p"), False),
    (_lnurl("ftp://ln.example/p"), False),
    (_lnurl("//ln.example/p"), False),
    (_lnurl("https://ln.example/%zz"), False),
    (_lnurl("https://ln.ex ample/p"), False),
    (_lnurl("https://ln.example:x/p"), False),
    (_lnurl("https://ln.example/p\x01"), False),
    ("alice@ln.example", False),  # a Lightning address is no LNURL under the strict reading
    (_lnurl("https://ln.example/p")[:-1] + "q", False),  # checksum
    (B.bech32("lnurx", B.to_words(b"https://ln.example/p")), False),
])
def test_lnurl_tag(value, ok):
    """NIP-57's strict lnurl rule (nmilat utils.DecodeLNURL), whenever the request carries an lnurl tag."""
    assert reads(receipt(request(extra=(("lnurl", value),)))) is ok


def test_request_amount_int64_python_specific():
    """P3F9P-11: a request amount above 2^63 − 1 is not read (Python ints are unbounded; nmilat's are int64)."""
    ok = request(amount=2**63 - 1, tags=(("payee", PAYEE), ("settles", R[0], str(2**63 - 1))))
    big = request(amount=2**63, tags=(("payee", PAYEE), ("settles", R[0], str(2**63))))
    assert snp05._nip57_request_ok(ok) and not snp05._nip57_request_ok(big)
    assert not reads(receipt(big, amount=10**11))


def test_binding_hash_amount_and_p():
    req = request()
    desc = desc_of(req)
    other = desc_of(request(amount=100_000, tags=(("payee", PAYEE), ("settles", R[1], "100000"))))
    assert not reads(receipt(req, inv=B.invoice("lnbc1u", description_hash=hashlib.sha256(other.encode()).digest())))
    assert not reads(receipt(req, inv=B.invoice("lnbc1u", description_hash=hashlib.sha256(desc.encode() + b" ").digest())))
    assert not reads(receipt(req, amount=99_999))  # one msat short
    assert not reads(receipt(req, amount=100_001))
    # an invoice with a d field and no h: no description hash, not read
    assert not reads(receipt(req, inv=B.invoice("lnbc1u", description_hash=None, extra=[B.field("d", B.to_words(desc.encode()[:50]))])))
    # an invoice with no amount
    assert not reads(receipt(req, inv=B.invoice("lnbc", description_hash=hashlib.sha256(desc.encode()).digest())))


# ------------------------------------------------------------------------------------------------ BOLT 11 (P3F9P-4)


def dec(**kw):
    return _bolt11.decode(B.invoice(**kw))


def test_bolt11_reads_and_any_feature_bit():
    inv = dec()
    assert inv is not None and inv.amount_msat == 100_000 and inv.payment_hash == "11" * 32 and inv.description_hash == "22" * 32
    for bits in ([1 << 4], [1, 0, 0, 0, 0, 0, 0], [21, 2, 0]):  # even (required) bits a reader cannot know
        assert dec(extra=[B.field("9", bits)]) is not None
    s = B.invoice()
    assert _bolt11.decode(s.upper()) is not None  # one case


@pytest.mark.parametrize("kw", [
    dict(extra=[B.field("p", B.to_words(b"\x44" * 32))]),  # two p
    dict(extra=[B.field("s", B.to_words(b"\x44" * 32))]),  # two s
    dict(extra=[B.field("h", B.to_words(b"\x44" * 32))]),  # two h
    dict(extra=[B.field("d", B.to_words(b"memo"))]),  # d and h
    dict(fields=[B.field("s", B.to_words(b"\x33" * 32)), B.field("h", B.to_words(b"\x22" * 32))]),  # no p
    dict(fields=[B.field("p", B.to_words(b"\x11" * 32)), B.field("h", B.to_words(b"\x22" * 32))]),  # no s
    dict(description_hash=None),  # neither d nor h
    dict(fields=[B.field("p", B.to_words(b"\x11" * 31)), B.field("s", B.to_words(b"\x33" * 32)), B.field("h", B.to_words(b"\x22" * 32))]),
    dict(extra=[B.field("x", [0, 1])]),  # x not minimal
    dict(extra=[B.field("x", [1]), B.field("x", [2])]),
    dict(extra=[B.field("x", B.uint_words(9223372037))]),  # past a Go duration
    dict(extra=[B.field("x", [16] + [0] * 12)]),  # past 64 bits
    dict(extra=[B.field("c", [0, 9])]),
    dict(extra=[B.field("9", [0, 1])]),  # 9 not minimal
    dict(extra=[B.field("9", [1]), B.field("9", [2])]),
    dict(extra=[B.field("d", B.to_words(b"\xff\xfe"))]),  # d not UTF-8 (and beside h)
    dict(extra=[B.field("r", B.to_words(b"\x01" * 50))]),  # not whole route hops
    dict(extra=[B.field("f", [])]),  # an empty f
    dict(extra=[B.field("f", [0, 31])]),  # a known version's program not regrouping
    dict(extra=[B.field("m", [31])]),
    dict(hrp="lnbc01u"),  # a leading zero
    dict(hrp="lnbc1x"),  # no multiplier
    dict(hrp="lnbc15p"),  # not a whole msat
    dict(hrp="lnbc9223372036854775810p"),  # a whole msat in an int64, its pico digits not (nmilat nip57's reading)
    dict(hrp="lnbc922337203685477581n"),  # past an int64 of msat
    dict(hrp="ln1u"),  # no currency
    dict(hrp="xnbc1u"),
    dict(high_s=True, payee_n=B.compressed(B.SK)),  # high S with an n field
    dict(payee_n=B.compressed(B.SK + 1)),  # n not the signer
    dict(payee_n=b"\x04" + b"\x01" * 32),  # n not a compressed key
    dict(sig=b"\x00" * 64 + b"\x00"),  # r = s = 0
    dict(sig=b"\x01" * 64 + b"\x04"),  # recovery id past 3
])
def test_bolt11_refusals(kw):
    assert dec(**kw) is None


def test_bolt11_bounds_accepted():
    assert dec(hrp="lnbc9223372036854775800p") is not None  # pico digits at most 2^63 − 1
    assert dec(extra=[B.field("x", B.uint_words(9223372036))]) is not None  # the longest Go duration in seconds
    assert dec(extra=[B.field("c", [15] + [31] * 12)]) is not None  # 64 bits
    assert dec(extra=[B.field("x", [])]) is not None  # an empty x is 0, minimal
    assert dec(extra=[B.field("f", [19, 1])]) is not None  # an unknown fallback version is skipped
    assert dec(extra=[B.field("r", B.to_words(b"\x02" * 51))]) is not None


def test_bolt11_signature_forms():
    assert dec(high_s=True) is not None  # no n: any S recovers
    assert dec(payee_n=B.compressed(B.SK)) is not None  # n verifies in low S
    s = B.invoice()
    assert _bolt11.decode(s[:-1] + ("q" if s[-1] != "q" else "p")) is None  # checksum
    assert _bolt11.decode("lightning:" + s) is None  # nmilat nip57's reader takes no prefix
    assert _bolt11.decode(" " + s) is None
    assert _bolt11.decode(s[:10] + s[10:].upper()) is None  # mixed case
    assert _bolt11.decode(B.invoice(extra=[B.field("m", [1] * 1023)] * 6)) is None  # past 7089 characters
    trunc = B.invoice(extra=[[B.CHARSET.index("m"), 0]])  # a field header cut short
    assert _bolt11.decode(trunc) is None


@settings(max_examples=60, deadline=None)
@given(st.binary(min_size=32, max_size=32), st.integers(1, 2**40), st.booleans())
def test_bolt11_round_trip_property(ph, msat, high_s):
    inv = _bolt11.decode(B.invoice(B.amount_hrp(msat), payment_hash=ph, high_s=high_s))
    assert inv is not None and inv.amount_msat == msat and inv.payment_hash == ph.hex()


# ------------------------------------------------------------------------------------------------ server keys, order (P3F9P-1, P3F9P-6)


def test_a_strangers_request_never_takes_the_payouts_hash():
    """P3R9-PAR-01: a stranger's own zap request carrying the payout's payment hash, with a receipt earlier than the
    issuer's — even one the server signed — is refused at zap level (PayoutSignerError, receipt None) before the
    one-receipt-per-hash slot, so the issuer's payment still counts; met in either order."""
    led = ledger_for(1)
    z = payout([["settles", R[0], "100"]])
    rogue = dataclasses.replace(z, signer=STRANGER, id="%064x" % 0xBAD)
    a = paid_zap(rogue, "%064x" % 1, 1, payment_hash=H[0])  # signed by the server key, earlier, lower id
    b = paid_zap(z, "%064x" % 2, 1, payment_hash=H[0])
    for order in ([a, b], [b, a]):
        v = snp05.judge_payouts(order, led)
        assert isinstance(v[0].err, snp05.PayoutSignerError) and not v[0].ok and v[0].paid is a
        assert v[1].ok and v[1].paid_msat == 100 and v[1].paid is b
    # the same with the stranger's own receipt key: receipt-signer, and still no slot taken
    c = paid_zap(rogue, "%064x" % 0, 0, payment_hash=H[0], receipt_pubkey=STRANGER)
    v = snp05.judge_payouts([c, b], led)
    assert v[0].err.reason == snp05.RECEIPT_SIGNER and v[1].ok


def test_ln_strangers_request_never_takes_the_hash():
    owed = {("%064x" % 0x191, 0): (3600, 1200)}
    p = snp05.LnPeriod("%064x" % 0x191, 0, 3600, 1200)
    z = dataclasses.replace(snp05.ln_guest_zap("alice@ln.example", "ab" * 32, [p], RELAYS, 0), signer=ISSUER_PK, id="%064x" % 7)
    rogue = dataclasses.replace(z, signer=STRANGER, id="%064x" % 8)
    for order in ([paid_zap(rogue, "%064x" % 1, 1, payment_hash=H[0]), paid_zap(z, "%064x" % 2, 2, payment_hash=H[0])],
                  [paid_zap(z, "%064x" % 2, 2, payment_hash=H[0]), paid_zap(rogue, "%064x" % 1, 1, payment_hash=H[0])]):
        v = snp05.judge_ln_payouts(order, "alice@ln.example", LnLedger(owed))
        assert isinstance(v[0].err, snp05.PayoutSignerError) and v[1].ok and v[1].paid_msat == 1200


def test_receipt_signer_is_a_ledger_server_key():
    """P3F9-1: the receipt counts only signed by a key the ledger's server_key names that is also the request's p —
    the p alone is the zap signer's choice."""
    z = payout([["settles", R[0], "100"]])
    pz = paid_zap(z, "%064x" % 1, 1, payment_hash=H[0])
    for keys, reason in (((), snp05.RECEIPT_SIGNER), (("ee" * 32,), snp05.RECEIPT_SIGNER), ((PAYEE,), None)):
        led = Ledger(ledger_for(1).refs, {0: 100}, server_keys=keys)
        [v] = snp05.judge_payouts([pz], led)
        assert (v.err.reason if v.err else None) == reason
    # the issuer's own key as p and signer: still not a server key
    zi = dataclasses.replace(z, payee=ISSUER_PK)
    [v] = snp05.judge_payouts([paid_zap(zi, "%064x" % 1, 1, payment_hash=H[0])], ledger_for(1))
    assert v.err.reason == snp05.RECEIPT_SIGNER
    # p the server's key, the receipt signed by the issuer
    [v] = snp05.judge_payouts([paid_zap(z, "%064x" % 1, 1, payment_hash=H[0], receipt_pubkey=ISSUER_PK)], ledger_for(1))
    assert v.err.reason == snp05.RECEIPT_SIGNER


def test_two_server_keys_an_address_change_keeps_old_receipts():
    """E-SNP05-41: a payee that moved its Lightning address keeps the receipts under both servers' keys counting."""
    old, new = PAYEE, pk(ALICE).hex()
    z1 = payout([["settles", R[0], "100"]])
    z2 = dataclasses.replace(payout([["settles", R[1], "100"]]), payee=new, id="%064x" % 2)
    led = Ledger(ledger_for(2).refs, {0: 100, 1: 100}, server_keys=(old, new))
    v = snp05.judge_payouts([paid_zap(z1, "%064x" % 1, 1, payment_hash=H[0]), paid_zap(z2, "%064x" % 2, 2, payment_hash=H[1])], led)
    assert all(x.ok for x in v) and sum(x.paid_msat for x in v) == 200
    only_new = Ledger(led.refs, {0: 100, 1: 100}, server_keys=(new,))
    v = snp05.judge_payouts([paid_zap(z1, "%064x" % 1, 1, payment_hash=H[0]), paid_zap(z2, "%064x" % 2, 2, payment_hash=H[1])], only_new)
    assert v[0].err.reason == snp05.RECEIPT_SIGNER and v[1].ok


def test_read_then_judge_end_to_end():
    """A reader's <paid>: only receipts read_zap_receipt accepts, by a key of the payee's server."""
    good = snp05.read_zap_receipt(receipt())
    stranger = snp05.read_zap_receipt(receipt(sk=STRANGER_SK))  # a well-formed receipt by another key
    led = Ledger({R[0]: snp05.ReceiptRef("of", False, 0, True)}, {0: 100_000}, server_keys=(SERVER,))
    v = snp05.judge_payouts([stranger, good], led)
    assert [x.err.reason if x.err else None for x in v] == [None, snp05.RECEIPT_SIGNER] or \
        [x.err.reason if x.err else None for x in v] == [snp05.RECEIPT_SIGNER, None]
    assert sum(x.paid_msat for x in v) == 100_000


# ------------------------------------------------------------------------------------------------ the payer (P3F9-2)


def _zr():
    return snp05.ZapRequest(PAYEE, 21000, RELAYS, (), NOW, "").sign(BOB)


def _inv(ev, ph="cd" * 32):
    return snp05.Invoice(21000, snp05.description_hash(ev), "lnbc", ph)


def test_check_invoice_p_and_reused_hash():
    ev = _zr()
    srv = snp05.LnurlPay(1000, 10**11, True, PAYEE)
    snp05.check_invoice(ev, srv, _inv(ev), "lnbc", None)
    seen = []
    snp05.check_invoice(ev, srv, _inv(ev), "lnbc", lambda h: seen.append(h) or False)
    assert seen == ["cd" * 32]  # asked once, with the invoice's hash
    for inv, tried, reason in (
        (_inv(ev), lambda h: h == "cd" * 32, snp05.ZapError.INVOICE_PAYMENT_HASH),  # already paid or tried
        (_inv(ev, "CD" * 32), None, snp05.ZapError.INVOICE_PAYMENT_HASH),  # upper case
        (_inv(ev, ""), None, snp05.ZapError.INVOICE_PAYMENT_HASH),
        (_inv(ev, "cd" * 31), None, snp05.ZapError.INVOICE_PAYMENT_HASH),
        (_inv(ev, None), None, snp05.ZapError.INVOICE_PAYMENT_HASH),  # Python-specific: no str at all
    ):
        with pytest.raises(snp05.ZapError) as e:
            snp05.check_invoice(ev, srv, inv, "lnbc", tried)
        assert e.value.reason == reason
    # p not the server's key: refused right after allowsNostr, before any invoice check (even a wrong amount)
    with pytest.raises(snp05.ZapError) as e:
        snp05.check_invoice(ev, snp05.LnurlPay(1000, 10**11, True, "ab" * 32), snp05.Invoice(1, b"", "", ""), "lnbc", None)
    assert e.value.reason == snp05.ZapError.SERVER_KEY
    with pytest.raises(snp05.ZapError) as e:
        snp05.check_invoice(ev, snp05.LnurlPay(1000, 10**11, False, "ab" * 32), _inv(ev), "lnbc", None)
    assert e.value.reason == snp05.ZapError.SERVER_NOSTR
    # the hash check is last: a tried hash on the wrong network says network
    with pytest.raises(snp05.ZapError) as e:
        snp05.check_invoice(ev, srv, snp05.Invoice(21000, snp05.description_hash(ev), "lntb", "cd" * 32), "lnbc", lambda h: True)
    assert e.value.reason == snp05.ZapError.INVOICE_NETWORK


# ------------------------------------------------------------------------------------------------ the planner (P3F9-3/4/5, COR-03)


def test_due_has_no_msat_and_every_amount_is_the_ledgers():
    assert [f.name for f in dataclasses.fields(snp05.Due)] == ["receipt", "period"]
    led = Ledger(ledger_for(2).refs, {0: 123, 1: 456})
    tags, rest = snp05.plan_settles(_due(2), [], led)
    assert [t.tag() for t in tags] == [["settles", R[0], "123"], ["settles", R[1], "456"]] and rest == []


def test_nothing_owed_is_no_error():
    led = ledger_for(2)
    assert snp05.plan_settles([], [], led) == ([], [])
    assert snp05.plan_settles(_due(2), [_sent([["settles", R[0], "200", R[1]]], H[0])], led) == ([], [])
    assert snp05.plan_settles(_due(2), [], Ledger(led.refs, {0: 0, 1: 0})) == ([], [])
    owed = {("%064x" % 0x191, 0): (3600, 1200)}
    assert snp05.plan_ln_periods([], [], "alice@ln.example", LnLedger(owed)) == ([], [])


@pytest.mark.parametrize("ledger_msat", [-1, 1.0, True, None, "100"])
def test_a_ledger_amount_not_a_non_negative_int_python_specific(ledger_msat):
    """P3F9P-9: what the ledger owes is an int msat; a negative, a float, a bool, None or a str is a ledger the planner
    refuses (SettlesError) — never a tag of a guessed amount."""
    led = Ledger(ledger_for(1).refs, {0: 100})
    led.owed = lambda s: ledger_msat  # type: ignore[method-assign]
    with pytest.raises(snp05.SettlesError):
        snp05.plan_settles(_due(1), [], led)


def test_due_not_ascending_and_a_pot_owing_nothing():
    led = ledger_for(3)
    for due in ([snp05.Due(R[1], 1), snp05.Due(R[0], 0)], [snp05.Due(R[0], 0), snp05.Due(R[0], 0)]):
        with pytest.raises(snp05.SettlesError, match="ascending"):
            snp05.plan_settles(due, [], led)
    pot = Ledger({R[0]: snp05.ReceiptRef("of", True)}, {}, pot_owed=0)
    with pytest.raises(snp05.SettlesError, match="pot"):
        snp05.plan_settles([snp05.Due(R[0], 0)], [], pot)
    pot.pot_owed = 7
    assert [t.tag() for t in snp05.plan_settles([snp05.Due(R[0], 0)], [], pot)[0]] == [["settles", R[0], "7"]]


def test_sent_error_is_a_sibling_of_settles_error():
    assert issubclass(snp05.SentError, SharenoteError) and not issubclass(snp05.SentError, snp05.SettlesError)
    assert not issubclass(snp05.SettlesError, snp05.SentError)
    with pytest.raises(snp05.SentError):
        try:
            snp05.plan_settles(_due(1), [_sent([["settles", R[0], "100"]], "x")], ledger_for(1))
        except snp05.SettlesError:  # a caller catching SettlesError alone never swallows bad books
            pytest.fail("SentError caught as SettlesError")


def test_cor03_a_wrong_msat_tag_over_a_paid_period_reopens():
    """P3R9-COR-03: a tag refused already-paid is a gift only when its msat is what its periods owe; a short one over a
    paid period reopens nothing paid and its periods stay out only while a good tag paid them."""
    led = ledger_for(3)
    # A pays 0 and 1; B's range over 0..2 is refused already-paid at the right msat (a gift: 2 is kept out), C's at a
    # wrong msat (no gift: 2 is owed again)
    a = _sent([["settles", R[0], "100"], ["settles", R[1], "100"]], H[0], at=1)
    gift = _sent([["settles", R[0], "300", R[2]]], H[1], at=2)
    short = _sent([["settles", R[0], "250", R[2]]], H[1], at=2)
    assert snp05.plan_settles(_due(3), [a, gift], led) == ([], [])
    assert [t.tag() for t in snp05.plan_settles(_due(3), [a, short], led)[0]] == [["settles", R[2], "100"]]
    # the same for a single: already paid at another msat reopens nothing of others, and is no gift
    b = _sent([["settles", R[0], "100"]], H[0], at=1)
    single_short = _sent([["settles", R[0], "99"], ["settles", R[1], "100"]], H[1], at=2)
    assert [t.tag() for t in snp05.plan_settles(_due(3), [b, single_short], led)[0]] == [["settles", R[2], "100"]]
    # readers agree: the short range is refused already-paid and settles nothing
    v = snp05.judge_payouts([paid_zap(a.zap, "%064x" % 1, 1, payment_hash=H[0]),
                             paid_zap(short.zap, "%064x" % 2, 2, payment_hash=H[1])], led)
    assert v[1].refused == (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),) and v[1].spans == ()


def test_p3f9_3_a_timed_out_pay_stays_pending():
    """P3F9-3: a pay call that errored or timed out stays PENDING (its periods kept out, never repaid); once the wallet
    shows it settled after the timeout, nothing is paid twice; FAILED is final only from the wallet."""
    led = ledger_for(2)
    t = [["settles", R[0], "100"]]
    assert [x.tag() for x in snp05.plan_settles(_due(2), [_sent(t, H[0], snp05.SentState.PENDING)], led)[0]] == [
        ["settles", R[1], "100"]]
    assert [x.tag() for x in snp05.plan_settles(_due(2), [_sent(t, H[0], at=99)], led)[0]] == [["settles", R[1], "100"]]
    assert len(snp05.plan_settles(_due(2), [_sent(t, H[0], snp05.SentState.FAILED)], led)[0]) == 2


def test_plan_settles_20k_payments_scale():
    """P3F9-7: 20 000 settled payments and 20 000 due periods plan in well under a few seconds — the books are judged
    once, in wallet order, with bisection over disjoint spans (never quadratic)."""
    n = 20_000
    rids = ["%064x" % (0x200000 + i) for i in range(n + 1)]

    class Big:
        def __init__(self):
            self.refs = {rids[i]: snp05.ReceiptRef("of", False, i, True) for i in range(n + 1)}

        def issuer(self):
            return ISSUER_PK

        def server_key(self, key):
            return True

        def payee(self):
            return PAYEE

        def all_final(self, s):
            return True

        def receipt(self, rid):
            return self.refs.get(rid)

        def owed(self, s):
            return 0 if s.pot else 100 * (s.to - s.from_ + 1)

    sent = [snp05.Sent(snp05.ZapRequest(PAYEE, 100, tags=(("payee", PAYEE), ("settles", rids[i], "100")), signer=ISSUER_PK),
                       "%064x" % (0x900000 + i), snp05.SentState.SETTLED, i) for i in range(n)]
    due = [snp05.Due(rids[i], i) for i in range(n + 1)]
    t0 = time.perf_counter()
    tags, rest = snp05.plan_settles(due, sent, Big())
    took = time.perf_counter() - t0
    assert [x.tag() for x in tags] == [["settles", rids[n], "100"]] and rest == []
    assert took < 2, took  # Go: about 80 ms under the same 2 s bound (E-SNP05-43)


# ------------------------------------------------------------------------------------------------ SNP-03: one url, one key (AUD-04, P3F9-8)

K = lambda b: base64.b64encode(bytes([b]) * 32).decode()  # noqa: E731


def test_one_url_two_keys_no_group_usable():
    n = _nsp(lambda d: groups(d)[0]["endpoints"].append({"url": groups(d)[0]["endpoints"][0]["url"], "receipt_pubkey": K(9)}))
    with pytest.raises(snp03.UnusableError) as e:
        n.usable("scrypt-main")
    assert e.value.code == snp03.WHY_RECEIPT_KEY_SHARED and n.usable_groups() == []


def test_one_url_two_keys_in_two_groups():
    def m(d):
        url = groups(d)[0]["endpoints"][0]["url"]
        groups(d)[1]["endpoints"].append({"url": url, "receipt_pubkey": K(9)})
    assert _nsp(m).usable_groups() == []


def test_one_url_a_short_second_key_not_compared():
    short = base64.b64encode(b"\x03").decode()
    n = _nsp(lambda d: groups(d)[0]["endpoints"].append({"url": groups(d)[0]["endpoints"][0]["url"], "receipt_pubkey": short}))
    assert n.usable_groups() == ["scrypt-main", "other"]


def test_a_malformed_group_lists_no_key():
    """P3F9-8: a group that does not decode lists no endpoint for receipt-key-shared."""
    def m(d):
        url = groups(d)[0]["endpoints"][0]["url"]
        groups(d).append({"id": "broken", "label": 5, "endpoints": [{"url": url, "receipt_pubkey": K(9)}]})
    n = _nsp(m)
    assert "scrypt-main" in n.usable_groups()
