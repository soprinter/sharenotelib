"""P3 R5 fixes as attacks (P3F4-11, P3F5-1…11, P3F5S7-*, P3F5O-*): the linear string scan and the collector left
alone (LAT-01), one host rule for relays, stratum and LNURLs, the strict Sharenote-Auth reader, why header, step 1 on
the wire with list bounds, v1-only receipt values, the credit refusal order, report standings with a later receipt
and a chain view, the sender-side U+FFFD refusal and SNP-04's help texts."""
from __future__ import annotations

import base64
import gc
import json
import os
import pathlib
import threading
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import _hostrule as hr
from sharenotelib import _strictjson as sj
from sharenotelib import giftwrap as gw
from sharenotelib import nostr, secp256k1, snp03, snp04, snp07, snp09
from sharenotelib.snp07 import pb
from test_p3r4 import (BOB_PK, _ReplacingSigner, _conv, _encrypt_bytes, _rumor_text, _tag, _uv, _wrap_bytes, sub)  # noqa: F401
from test_snp07_access import CAP, U64, V1, book, pay, ver
from test_snp07_access import NOW as ANOW
from test_snp07_receipts import KEYS, NOT_LANDED, RK, _report, body, later_by, signed

from conftest import ALICE, BOB, NOW

# ------------------------------------------------------------------------------------------------ LAT-01


def _ms(f) -> float:
    best = float("inf")
    for _ in range(3):
        t = time.perf_counter()
        try:
            f()
        except Exception:
            pass
        best = min(best, time.perf_counter() - t)
    return best * 1000


def _unterminated(n: int) -> str:
    return "[" + "," * 70_000 + '"' + '\\"' * n


@pytest.mark.parametrize("read", [sj.parse, nostr.read_event, snp07.decode_report_content],
                         ids=["parse", "read_event", "decode_report_content"])
def test_unterminated_string_scan_is_linear(read):
    """P3R5-LAT-01: 70 000 commas pass the quick bound, then one unterminated string of escaped quotes (~1 MiB). The
    old pattern restarted at every escaped quote (O(n²): 390 kB took 279 s); every opening quote now matches, so the
    text is refused in one pass (≈ 50 ms here)."""
    text = _unterminated(450_000)
    assert len(text) > 900_000
    with pytest.raises(Exception):
        read(text)
    assert _ms(lambda: read(text)) < 1000
    # linear: four times the escapes costs far less than sixteen times
    small = _ms(lambda: read(_unterminated(50_000)))
    big = _ms(lambda: read(_unterminated(200_000)))
    assert big < 8 * small + 50, (small, big)


_OLD_STRING = r'"[^"\\]*(?:\\.[^"\\]*)*"'


@settings(max_examples=300, deadline=None)
@given(st.recursive(st.none() | st.booleans() | st.integers() | st.text(),
                    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=5), c, max_size=4),
                    max_leaves=12))
def test_string_pattern_unchanged_on_valid_json(v):
    """On a valid text the linear pattern removes exactly what the old one removed: counts and depths are the same."""
    import re

    text = json.dumps(v, ensure_ascii=False)
    assert sj._STRING.sub('""', text) == re.compile(_OLD_STRING, re.DOTALL).sub('""', text)


def test_parse_leaves_the_collector_alone():
    """LAT-01 (gc judged unsafe under threads): gc.disable() is process-wide, so a parse never touches it — an
    application that disabled the collector keeps it disabled, and parses on many threads leave it enabled."""
    text = '{"a":[' + ",".join(["{}"] * 60_000) + "]}"
    assert gc.isenabled()
    gc.disable()
    try:
        sj.parse(text)
        assert not gc.isenabled()
    finally:
        gc.enable()
    seen: list[bool] = []

    def worker():
        for _ in range(3):
            sj.parse(text)
            seen.append(gc.isenabled())

    ts = [threading.Thread(target=worker) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert all(seen) and gc.isenabled()


# ------------------------------------------------------------------------------------------------ hosts (P3F4-11, P3F5-10)


@pytest.mark.parametrize("url, ok", [
    ("wss://relay.example.com", True), ("wss://relay.example.com/", True), ("wss://relay.example.com/a/b", True),
    ("wss://relay.example.com:7447/x", True), ("wss://192.0.2.1", True), ("wss://[2001:db8::1]:443", True),
    ("wss://localhost", True),  # a single label, as for endpoints (P3F5O-5)
    ("wss://0x7f.1", False), ("wss://127.1", False), ("wss://2130706433", False), ("wss://example.123", False),
    ("wss://Relay.example.com", False), ("WSS://relay.example.com", False), ("ws://relay.example.com", False),
    ("wss://relay.example.com?x=1", False), ("wss://relay.example.com/#f", False), ("wss://u@relay.example.com", False),
    ("wss://[2001:DB8::1]", False), ("wss://[::ffff:192.0.2.1]", False), ("wss://relay.example.com:07447", False),
    ("wss://relay.example.com./", False), ("wss://relay.example.com/a b", False), ("wss://réseau.example", False),
    ("wss://relay.example.com/%zz", False), ("wss://relay.example.com\\x", False), ("wss://", False),
])
def test_relay_url_host_rule(url, ok):
    """P3F4-11, P3F5O-5: every relay URL in every SNP — wss://, the host rule, an optional path, nothing else."""
    assert snp03.is_relay_url(url) is ok
    with pytest.raises(snp03.AnnouncementError) if not ok else _nullctx():
        snp03.check_relays([url])


class _nullctx:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.mark.parametrize("url, ok", [
    ("stratum+tcp://pool.example.com:3333", True), ("stratum+ssl://192.0.2.1:443", True),
    ("stratum+tcp://[2001:db8::1]:3333", True), ("stratum+tcp://pool.example.com:65535", True),
    ("stratum+tcp://127.1:3333", False), ("stratum+tcp://0x7f.0.0.1:3333", False),
    ("STRATUM+TCP://pool.example.com:3333", False), ("stratum+tcp://POOL.example.com:3333", False),
    ("stratum+tcp://[2001:db8:0::1]:3333", False), ("stratum+tcp://pool.example.com:03333", False),
    ("stratum+tcp://pool.example.com", False), ("stratum+tcp://u:p@pool.example.com:3333", False),
    ("stratum+tcp://pool.example.com:3333/", False), ("stratum+tcp://pool.example.com:0", False),
])
def test_stratum_url_host_rule(url, ok):
    assert snp04.is_stratum_url(url) is ok


LUD01 = ("LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPN"
         "XSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS")


def _lnurl(url: str, upper=False) -> str:
    s = hr.bech32_encode("lnurl", url.encode())
    return s.upper() if upper else s


@pytest.mark.parametrize("dest, ok", [
    (LUD01, True), (LUD01.lower(), True),
    (_lnurl("https://192.0.2.1/lnurlp/alice"), False),  # an LNURL host is a DNS name (P3F6O-6 amends P3F5O-4)
    (_lnurl("https://pay.example.com/lnurlp/alice?tag=payRequest&x=%2F"), True),
    (_lnurl("https://pay.example.com:8443"), True),
    (_lnurl("https://pay.example.com/" + "a" * 1100), True),  # past BIP-173's 90 characters
    ("alice@pay.example.com", True),
    (_lnurl("https://0x7f.1/p"), False), (_lnurl("https://127.1/p"), False), (_lnurl("http://pay.example.com/p"), False),
    (_lnurl("https://u@pay.example.com/p"), False), (_lnurl("https://pay.example.com/p#f"), False),
    (_lnurl("https://pay.example.com/p?secret=x"), False), (_lnurl("https://PAY.example.com/p"), False),
    (_lnurl("https://pay.example.com/a b"), False), (_lnurl("https://pay.example.com/" + "a" * 2100), False),
    (LUD01[:10] + LUD01[10:].lower(), False),  # mixed case
    (LUD01[:-1] + ("Q" if LUD01[-1] != "Q" else "P"), False),  # bad checksum
    (hr.bech32_encode("lnbc", b"https://pay.example.com/p"), False),  # another hrp
    ("alice@127.0.0.1", False), ("alice@0x7f.1", False), ("Alice@pay.example.com", False), ("alice@", False),
    ("pay.example.com", False), ("lightning:alice@pay.example.com", False),
])
def test_pay_lightning_destination(dest, ok):
    """P3F5-10, P3F5O-1/4: a Pay announcement's lightning destination is a Lightning address or an LUD-01 LNURL under
    the host rule; anything else makes the whole announcement not valid."""
    assert snp03.is_lightning_destination(dest) is ok
    if ok:
        snp03.Destination("lightning", dest)
    else:
        with pytest.raises(snp03.AnnouncementError):
            snp03.Destination("lightning", dest)
    snp03.Destination("future-method", "anything@0x7f.1")  # another method is kept and skipped by payers


def test_lud01_example_decodes():
    assert snp03.decode_lnurl(LUD01) == ("https://service.com/api?q=3fc3645b439ce8e7f2553a69e5267081d96dcd340693afabe04be"
                                          "7b0ccd178df")


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=300))
def test_bech32_round_trip(data):
    s = hr.bech32_encode("lnurl", data)
    assert hr.bech32_decode(s, 2048) == ("lnurl", data)
    assert hr.bech32_decode(s.upper(), 2048) == ("lnurl", data)
    if len(s) > 8:
        flip = s[:-3] + ("q" if s[-3] != "q" else "p") + s[-2:]
        assert hr.bech32_decode(flip, 2048) is None


# ------------------------------------------------------------------------------------------------ Sharenote-Auth (P3F5-1)

ORIGIN = "https://api.example"


def _auth_event_text() -> str:
    ev = nostr.sign_event(BOB, nostr.HTTP_AUTH_KIND, [["u", ORIGIN + "/v1/x"], ["method", "GET"], ["sharenote", "00"]],
                          "", NOW)
    return ev.to_json()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _sharenote_auth_attacks() -> dict[str, str]:
    t = _auth_event_text()
    enc = _b64(t.encode())
    unpadded = enc.rstrip("=")
    # a text whose base64 has padding, so its pad bits can be set
    padded_text = (t + " " * ((1 - len(t.encode())) % 3)).encode()
    pe = _b64(padded_text)
    assert pe.endswith("=")
    last = pe.rstrip("=")[-1]
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    nonzero = pe.rstrip("=")[:-1] + alpha[alpha.index(last) | 1] + "=" * (len(pe) - len(pe.rstrip("=")))
    return {
        "key twice": _b64(t.replace('"content":""', '"content":"","content":""').encode()),
        "case-variant key": _b64(t.replace('"content"', '"Content"').encode()),
        "unknown key": _b64(t.replace('"content":""', '"content":"","relay":"x"').encode()),
        "KIND": _b64(t.replace('"kind"', '"KIND"').encode()),
        "FF byte": _b64(t.replace('"content":""', '"content":"\xff"').encode("latin-1")),
        "overlong C0 AF": _b64(t.encode().replace(b'"content":""', b'"content":"\xc0\xaf"')),
        "unpadded": unpadded if unpadded != enc else enc[:-4],
        "non-zero pad bits": nonzero,
        "CRLF": enc[:40] + "\r\n" + enc[40:],
        "base64url": base64.urlsafe_b64encode(t.encode()).decode().replace("=", "") + "-_",
        "past 16 KiB": _b64((t[:-1] + "," + '"x":"' + "a" * 16_400 + '"}').encode()),
        "empty": "",
        "scheme": "Nostr " + enc,
    }


@pytest.mark.parametrize("name", list(_sharenote_auth_attacks()))
def test_sharenote_auth_read_strictly(name):
    """P3F5-1, P3F5O-6: a value no SNP reader takes fails check 9 (caller) — never nmilat-style lenient decoding."""
    v = _sharenote_auth_attacks()[name]
    with pytest.raises(snp09.AuthReadError):
        snp09.read_auth(v)
    call = snp09.Call(v, "/v1/x", "GET", NOW)
    assert not snp09.check_caller(call, ORIGIN, secp256k1.xonly_public_key(BOB).hex(), [])


def test_sharenote_auth_bound_and_valid():
    t = _auth_event_text()
    assert snp09.read_auth(_b64(t.encode())).pubkey == secp256k1.xonly_public_key(BOB).hex()
    # exactly 16 KiB of base64 is read; one character more is not (the value, no scheme)
    filler = t[:-1] + ',"x":"'
    n = (snp09.MAX_AUTH // 4) * 3 - len(filler.encode()) - 2
    at = _b64((filler + "a" * n + '"}').encode())
    assert len(at) == snp09.MAX_AUTH
    with pytest.raises(snp09.AuthReadError):  # read, then refused as an event (an unknown key) — never by its length
        snp09.read_auth(at)
    with pytest.raises(snp09.AuthReadError, match="base64"):
        snp09.read_auth(at + "AAAA")


def test_one_base64_reader_for_both_paths():
    """SNP-01's bytes paths share one reader: SNP-07's header is "Nostr " + the SNP-09 value's reading."""
    for name, v in _sharenote_auth_attacks().items():
        if name in ("scheme", "past 16 KiB"):
            continue
        with pytest.raises(snp07.AuthHeaderError):
            snp07.read_auth_header("Nostr " + v)


# ------------------------------------------------------------------------------------------------ why header (P3F5-8)


@pytest.mark.parametrize("metadata", [[], [("authorization", "nostr abc")], [("authorization", "Nostr e30=")],
                                      [("authorization", "Nostr " + "A" * 20_000)]])
def test_unreadable_or_missing_authorization_is_why_header(metadata):
    """P3F5-8, P3F5S7-5: no value at all, or one no SNP reader takes, is auth-invalid why header — never bad-sig."""
    v = snp07.Verifier(snp07.AuthCheck("https://nsp.example", now=lambda: NOW))
    a = v.call_auth(metadata, "/sharenote.snp07.v1.Templates/ChainInfo", b"", pb.ChainInfoRequest())
    key, r = a.verify()
    assert a.claimed is None and key is None and r.code == "auth-invalid" and r.metadata["why"] == "header"


def test_forged_signature_stays_bad_sig():
    ev = nostr.sign_event(BOB, nostr.HTTP_AUTH_KIND, [["u", "https://nsp.example/x"], ["method", "POST"]], "", NOW)
    forged = nostr.Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content, ev.id, "00" * 64)
    _, r = snp07.AuthCheck("https://nsp.example", now=lambda: NOW).verify(forged, "/x", b"")
    assert r.metadata["why"] == "bad-sig"


# ------------------------------------------------------------------------------------------------ step 1 on the wire (P3F5-6)


def _with_aux(raw: bytes, n: int, entry: bytes = b"") -> bytes:
    """raw (no aux field) + n AuxCommits (field 10) of ``entry`` bytes each."""
    return raw + (_tag(10, 2) + _uv(len(entry)) + entry) * n


def _strip(raw: bytes, num: int) -> bytes:
    from test_p3r4 import _fields

    return b"".join(f for n, f in _fields(raw) if n != num)


def test_wire_bounds(sub):
    """255 AuxCommits pass step 1, 256 do not; 30 branch hashes pass, 31 do not (submission and AuxCommit)."""
    base = _strip(sub, 10)
    assert snp07.canonical_submission_wire(_with_aux(base, 255))
    assert not snp07.canonical_submission_wire(_with_aux(base, 256))
    m, r = snp07.read_submission(_with_aux(base, 256))
    assert m is None and r.code == "block-malformed" and not r.signable
    branch = lambda n: (_tag(7, 2) + _uv(32) + b"\x11" * 32) * n  # noqa: E731
    head = _strip(_strip(sub, 10), 7)
    # fields in number order: up to 6, then the branch (7), then 8, 9
    from test_p3r4 import _fields

    fs = _fields(head)
    lo = b"".join(f for n, f in fs if n < 7)
    hi = b"".join(f for n, f in fs if n > 7)
    assert snp07.canonical_submission_wire(lo + branch(30) + hi)
    assert not snp07.canonical_submission_wire(lo + branch(31) + hi)
    aux_entry = lambda n: _tag(1, 2) + _uv(1) + b"a" + (_tag(7, 2) + _uv(32) + b"\x22" * 32) * n  # noqa: E731
    assert snp07.canonical_submission_wire(_with_aux(base, 1, aux_entry(30)))
    assert not snp07.canonical_submission_wire(_with_aux(base, 1, aux_entry(31)))


def test_64k_empty_aux_refused_cheaply(sub):
    """P3R5-LAT-02: 64 KiB of empty AuxCommits is refused at the 256th entry, before any message is built — about
    the cost of reading the honest submission, not of building 32 768 messages."""
    flood = _strip(sub, 10) + b"\x52\x00" * ((snp07.MAX_SUBMISSION - len(sub)) // 2)
    assert len(flood) <= snp07.MAX_SUBMISSION
    m, r = snp07.read_submission(flood)
    assert m is None and r.code == "block-malformed"
    honest, attack = _ms(lambda: snp07.read_submission(sub)), _ms(lambda: snp07.read_submission(flood))
    assert attack < 20 or attack < 20 * honest, (honest, attack)


@pytest.mark.parametrize("name, mk", [
    ("varint past 64 bits", lambda s: s + _tag(19000, 0) + b"\xff" * 10 + b"\x01"),
    ("11-byte height", lambda s: s + _tag(10, 2) + _uv(12) + _tag(4, 0) + b"\xff" * 10 + b"\x01"),
    ("overlong tag", lambda s: bytes([s[0] | 0x80, 0]) + s[1:]),
    ("group", lambda s: s + _tag(11, 3) + _tag(11, 4)),
    ("fixed64 unknown", lambda s: s + _tag(11, 1) + bytes(8)),
    ("enum default written", lambda s: s + _tag(10, 2) + _uv(2) + _tag(2, 0) + b"\x00"),
    ("slot past 2^32", lambda s: s + _tag(10, 2) + _uv(6) + _tag(3, 0) + _uv(1 << 32)),
    ("scheme -1 as 5 bytes", lambda s: s + _tag(10, 2) + _uv(6) + _tag(2, 0) + b"\xff\xff\xff\xff\x0f"),
    ("invalid UTF-8 chain", lambda s: s + _tag(10, 2) + _uv(3) + _tag(1, 2) + _uv(1) + b"\xff"),
    ("length past the end", lambda s: s + _tag(10, 2) + _uv(5) + b"\x00"),
    ("AuxCommit nested message", lambda s: s + _tag(10, 2) + _uv(2) + _tag(9, 2) + b"\x00"),
])
def test_wire_refusals(sub, name, mk):
    raw = mk(sub)
    assert raw != sub and not snp07.canonical_submission_wire(raw) and not _oracle(raw), name


def _oracle(raw: bytes) -> bool:
    from google.protobuf.message import DecodeError

    m = pb.BlockSubmission()
    try:
        m.ParseFromString(raw)
    except (DecodeError, ValueError, RecursionError):
        return False
    return (snp07.is_canonical_submission(m, raw) and len(m.aux) <= 255 and len(m.coinbase_branch) <= 30
            and all(len(a.coinbase_branch) <= 30 for a in m.aux))


@settings(max_examples=400, deadline=None)
@given(st.data())
def test_wire_pass_equals_the_oracle(sub, data):
    """The one-pass wire check accepts exactly the canonical, in-bounds bytes (the re-encoding oracle), on random
    edits of a real submission."""
    raw = bytearray(sub)
    for _ in range(data.draw(st.integers(1, 3))):
        op = data.draw(st.sampled_from(["flip", "insert", "delete", "append"]))
        i = data.draw(st.integers(0, max(0, len(raw) - 1)))
        if op == "flip" and raw:
            raw[i] ^= 1 << data.draw(st.integers(0, 7))
        elif op == "insert":
            raw[i:i] = data.draw(st.binary(min_size=1, max_size=4))
        elif op == "delete" and raw:
            del raw[i]
        else:
            raw += data.draw(st.binary(min_size=1, max_size=6))
    raw_b = bytes(raw)
    assert snp07.canonical_submission_wire(raw_b) == _oracle(raw_b)


@settings(max_examples=200, deadline=None)
@given(st.lists(st.tuples(st.text(max_size=4), st.integers(-3, 3), st.integers(0, 2**32 - 1), st.integers(0, 2**64 - 1),
                          st.lists(st.binary(max_size=3), max_size=3)), max_size=5),
       st.lists(st.binary(max_size=3), max_size=4), st.binary(max_size=5))
def test_wire_accepts_every_canonical_message(aux, branch, header):
    m = pb.BlockSubmission(header=header, coinbase_branch=branch)
    for chain, scheme, slot, height, br in aux:
        m.aux.add(chain=chain, scheme=scheme, slot=slot, height=height, coinbase_branch=br)
    raw = m.SerializeToString(deterministic=True)
    assert snp07.canonical_submission_wire(raw) and _oracle(raw)


# ------------------------------------------------------------------------------------------------ v1 receipts (P3F5-9)


@pytest.mark.parametrize("edit", [
    lambda c: setattr(c, "state", -1), lambda c: setattr(c, "state", 7), lambda c: setattr(c, "state", 2**31 - 1),
    lambda c: setattr(c, "reason", "future-reason"), lambda c: setattr(c, "reason", "target-not-met"),
    lambda c: setattr(c, "reason", "Untracked"), lambda c: setattr(c, "reason", "untracked "),
], ids=["state -1", "state 7", "state max", "future reason", "refusal code", "upper case", "trailing space"])
def test_receipt_v1_values_only(edit):
    """P3F5-9: under snp07-receipt-v1 a chain's state is 0–6 and its reason a v1 code or empty: anything else has no
    encoding (receipt-shape) — never signed, never valid, never a digest to count by."""
    b = body()
    edit(b.chains[0])
    with pytest.raises(snp07.ReceiptShapeError):
        snp07.receipt_bytes(b)
    with pytest.raises(snp07.ReceiptShapeError):
        snp07.sign_receipt(b, RK, aux=bytes(32))


def test_receipt_every_v1_value_encodes():
    for st_ in range(7):
        for reason in ("", *snp07.reason_codes()):
            b = body()
            b.chains[0].state, b.chains[0].reason = st_, reason
            snp07.receipt_bytes(b)


# ------------------------------------------------------------------------------------------------ credits (P3F5-7)


@pytest.mark.parametrize("cap", [2**64, -1, 2**64 - 1, 0])
def test_cap_range_before_overflow(cap):
    """P3R5-MON-02: a cap of 2^64, a negative one, or any outside 31–400 d is cap-range — even beside an input no
    uint64 holds (overflow comes after it)."""
    b = book(ver(V1, ANOW - 100, ANOW - 100))
    o = snp07.credit(snp07.Account(), pay(2**64, ANOW), b, ANOW, cap)
    assert isinstance(o.error, snp07.CapRangeError)


def test_credit_refusal_order():
    """P3F5-7: cap-range, overflow, duplicate, payment-horizon, unmappable, received."""
    b = book(ver(V1, ANOW - 100, ANOW - 100))
    p = pay(50_000, ANOW)
    first = snp07.credit(snp07.Account(), p, b, ANOW, CAP)
    assert first.credited
    short = snp07.Payment(p.hash, 50_000, ANOW, V1, received_msat=1, order=b"\x0f" * 16)
    assert isinstance(snp07.credit(first.account, short, b, ANOW, CAP).error, snp07.DuplicateError)
    old = snp07.Payment(b"\x77" * 32, 50_000, ANOW - CAP, V1, received_msat=1, order=b"\x0f" * 16)
    assert isinstance(snp07.credit(snp07.Account(), old, b, ANOW, CAP).error, snp07.PaymentHorizonError)
    unknown = snp07.Payment(b"\x78" * 32, 50_000, ANOW, "9" * 64, received_msat=30_000, order=b"\x0f" * 16)
    o = snp07.credit(snp07.Account(), unknown, b, ANOW, CAP)
    assert isinstance(o.error, snp07.UnmappableError)
    assert o.held.msat == 30_000 and o.held.whole and o.excess is None  # held at what arrived, never wrapped
    mappable = snp07.Payment(b"\x79" * 32, 50_000, ANOW, V1, received_msat=30_000, order=b"\x0f" * 16)
    assert isinstance(snp07.credit(snp07.Account(), mappable, b, ANOW, CAP).error, snp07.ReceivedError)
    twice = snp07.credit(o.account, unknown, b, ANOW, CAP)  # a duplicate unmappable payment
    assert isinstance(twice.error, snp07.DuplicateError) and twice.held is None
    assert U64 == 2**64 - 1


# ------------------------------------------------------------------------------------------------ report standings (P3F5-2/3)


def _verify(ev):
    return snp07.verify_block_report(ev, KEYS)


def _why(ev):
    try:
        _verify(ev)
    except snp07.Snp07Error as e:
        return e.name
    return None


def test_later_receipt_makes_withheld_count():
    """P3F5-3: pending + not delivered, a later receipt 5 s on still so, the view not landed: an accusation; the same
    under an unknown view is unverified, under a landed view landed; without the later receipt unconfirmed."""
    r = _verify(_report("withheld", delivered=False, later=later_by()))
    assert all(c.still_held for c in r.claims)
    assert {c.standing(NOT_LANDED) for c in r.claims} == {snp07.Standing.ACCUSATION}
    assert {c.standing(None) for c in r.claims} == {snp07.Standing.UNVERIFIED}
    assert {c.standing(lambda ch, b: snp07.Landed.YES) for c in r.claims} == {snp07.Standing.LANDED}
    r0 = _verify(_report("withheld", delivered=False))
    assert {c.standing(NOT_LANDED) for c in r0.claims} == {snp07.Standing.UNCONFIRMED}
    # an honest NSP whose node took over 2 s: delivered on the resubmission — unconfirmed, never counted
    def delivered_later(b):
        later_by()(b)
        for c in b.chains:
            c.delivered = True
        return b
    r1 = _verify(_report("withheld", delivered=False, later=delivered_later))
    assert {c.standing(NOT_LANDED) for c in r1.claims} == {snp07.Standing.UNCONFIRMED}
    # P3F5-2: late over a said-delivered answer is handed-on, never counted
    r2 = _verify(_report("late", delivered=True, later=later_by()))
    assert {c.standing(NOT_LANDED) for c in r2.claims} == {snp07.Standing.HANDED_ON}


@pytest.mark.parametrize("label, later, why", [
    ("4 999 ms", later_by(4999), "report"),
    ("before the first", later_by(-5000), "report"),
    ("other submission", later_by(submission_digest=b"\x09" * 32), "report"),
    ("other template", later_by(template_digest=b"\x09" * 32), "report"),
    ("other group", later_by(group="other"), "report"),
    ("other submitter", later_by(submitter=secp256k1.xonly_public_key(ALICE)), "report"),
    ("other announcer", later_by(announcer=b"\x05" * 32), "report"),
    ("exactly 5 000 ms", later_by(5000), None),
])
def test_later_receipt_mismatch(label, later, why):
    """P3F5S7-2: wrong evidence is not weak evidence — a later receipt that is not the same submission received at
    least 5 000 ms later makes the report not valid."""
    assert _why(_report("withheld", delivered=False, later=later)) == why, label


def test_later_receipt_bad_signature_is_receipt_sig():
    lb = body()
    later_by()(lb)
    bad = signed(lb)
    bad.body.journal_seq += 1  # signed over other bytes
    r = _report("withheld", delivered=False, later=bad)
    assert _why(r) == "receipt-sig"


def _later_content(mut):
    def mutate(tags, content):
        d = json.loads(content)
        mut(d["later_receipt"])
        return tags, json.dumps(d)
    return mutate


@pytest.mark.parametrize("label, mut, why", [
    ("unknown key", lambda lr: lr["body"].__setitem__("v2_field", "x"), "report"),
    ("lowerCamel key", lambda lr: lr["body"].__setitem__("receivedAt", lr["body"].pop("received_at")), "report"),
    ("unknown tag", lambda lr: lr.__setitem__("tag", "snp07-receipt-v9"), "receipt-version"),
])
def test_later_receipt_is_read_as_signed(label, mut, why):
    """P3F5S7-2: later_receipt's subtree is signed: an unknown key in it is not valid, an unknown tag unknown-version."""
    ev = _report("withheld", delivered=False, later=later_by())
    ev2 = _report("withheld", delivered=False, later=later_by(), mutate=_later_content(mut))
    assert _why(ev) is None and _why(ev2) == why, label


@pytest.mark.parametrize("name, extra", [("x", ["x", "extra"]), ("p", ["p", "extra"])])
def test_x_and_p_exact_arity(name, extra):
    """P3F5S7-7: x exactly three elements, p exactly two."""
    def mutate(tags, content):
        out = []
        for t in tags:
            if t[0] == name and len(out) < 99:
                t = t + extra[1:]
            out.append(t)
        return out, content
    assert _why(_report(mutate=mutate)) == "report"


def test_judge_keeps_the_strongest_standing_in_any_order():
    a = _verify(_report("withheld", delivered=False, later=later_by()))
    b = _verify(_report("withheld", delivered=False))
    for order in ((a, b), (b, a)):
        j = snp07.judge(order, NOT_LANDED)
        assert j.against(a.announcer) == len(a.claims) and j.count(a.announcer, snp07.Standing.UNCONFIRMED) == 0


def test_will_count():
    """P3F6-3: will_count is judge on the single signed report the client is about to publish — every claim's
    standing and text under its own view; an invalid report raises its error, never "will count"."""
    j = snp07.will_count(_report("withheld", delivered=False, later=later_by()), KEYS, view=NOT_LANDED)
    assert j and all(b.standing is snp07.Standing.ACCUSATION and b.text == snp07.TEXT_WITHHELD for b in j)
    j = snp07.will_count(_report("withheld", delivered=False), KEYS, view=NOT_LANDED)  # no later receipt
    assert j.against(j[0].announcer) == 0 and all(b.text == snp07.TEXT_UNCONFIRMED for b in j)
    j = snp07.will_count(_report("late"), KEYS)  # said delivered: not landed, whatever the view
    assert all(b.standing is snp07.Standing.HANDED_ON and b.text == snp07.TEXT_SAID_DELIVERED for b in j)
    with pytest.raises(snp07.ReportClaimError):  # a false-refusal on a chain not refused
        snp07.will_count(_report("false-refusal"), KEYS)


def test_standing_texts_are_the_specs():
    """P3F5-8: one display text per standing, SNP-07's table word for word."""
    spec = _spec("SNP-07.md")
    for claim, state, dl, held, view in [("withheld", pb.STATE_PENDING, False, True, NOT_LANDED),
                                         ("late", pb.STATE_PENDING, False, True, NOT_LANDED),
                                         ("false-refusal", pb.STATE_REJECTED, False, False, None),
                                         ("withheld", pb.STATE_ACCEPTED, False, True, None),
                                         ("withheld", pb.STATE_PENDING, True, True, None),
                                         ("withheld", pb.STATE_PENDING, False, False, None),
                                         ("withheld", pb.STATE_PENDING, False, True, None),
                                         ("withheld", pb.STATE_PENDING, False, True, lambda c, b: snp07.Landed.YES)]:
        text = snp07.ReportClaim("c", bytes(32), claim, state, dl, held).text(view)
        assert f'"{text}"' in spec, text


# ------------------------------------------------------------------------------------------------ sender side (PAR-02)


@pytest.mark.parametrize("content, tags", [("fee �", []), ("x", [["d", "ask�"]]), ("\ud800", []),
                                           ("x", [["\udfff"]])])
def test_wrap_refuses_rumor_every_reader_drops(content, tags):
    """P3R5-PAR-02: a rumor holding U+FFFD or a lone surrogate is refused at the sender, never sent to vanish."""
    r = gw.rumor(secp256k1.xonly_public_key(ALICE).hex(), 1728, tags, content, NOW)
    with pytest.raises(gw.RumorTextError):
        gw.wrap(ALICE, r, BOB_PK, NOW)
    with pytest.raises(gw.RumorTextError):
        gw.seal(ALICE, r, BOB_PK, NOW)
    ok = gw.rumor(secp256k1.xonly_public_key(ALICE).hex(), 1728, [["d", "ask"]], "fee ￾", NOW)
    assert gw.unwrap(BOB, gw.wrap(ALICE, ok, BOB_PK, NOW)).rumor.content == "fee ￾"


@pytest.mark.parametrize("where", ["tag", "content escape"])
def test_unwrap_replacement_in_seal_dropped(where):
    """P3R5 parity note: a seal (not only a rumor) holding U+FFFD is dropped on both paths (local key, remote
    signer)."""
    inner = _encrypt_bytes(_rumor_text(b"x"), _conv(ALICE, BOB_PK))
    tags = [["x", "�"]] if where == "tag" else []
    seal = nostr.sign_event(ALICE, gw.SEAL_KIND, tags, inner, NOW)
    text = seal.to_json().encode()
    if where == "content escape":
        text = text.replace(b'"tags":[]', b'"tags":[["x","\\ufffd"]]')
    w = _wrap_bytes(seal=text)
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap(BOB, w)
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap_with(_ReplacingSigner(BOB), w)


# ------------------------------------------------------------------------------------------------ SNP-04 help texts


def _spec(name: str) -> str:
    snps = os.environ.get("SNPS_DIR") or str(pathlib.Path(__file__).resolve().parents[1].parent / "snps")
    p = pathlib.Path(snps) / name
    if not p.exists():
        pytest.skip(f"snps checkout not found at {snps}")
    return " ".join(p.read_text().split())


def test_help_texts_are_the_specs():
    """P3R5-UX-L02: the SHOULD texts are SNP-04's, word for word."""
    spec = _spec("SNP-04.md")
    for h in (snp04.HELP_POOL_USERNAME, snp04.HELP_NIP05_ROOT):
        assert f'"{h}"' in spec, h
