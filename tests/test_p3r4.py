"""P3 R4 rules, Python side (P3F4-1…10, P3F4S7-1…7, P3F4O-1…5; the py findings LAT-01, PAR-02, MON-03): seal and
rumor plaintexts with U+FFFD, the unwrap of invalid UTF-8 through both decrypt paths, the value budget counted before
json.loads, numeric last labels and nip05-root, paid_msat, the strict NIP-98 header, canonical submission bytes, claim
answers and counting, report list caps and verdict order, credits (cap-range, duplicate before horizon, stored state)
and the error-code table pinned to SNP-07 — each with its attack cases."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import os
import pathlib
import random
import re
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import _strictjson as sj
from sharenotelib import giftwrap as gw
from sharenotelib import nostr, secp256k1, snp03, snp04, snp05, snp07
from sharenotelib.snp07 import pb
from test_snp05 import OF, ISSUER_PK, OFF, PAYEE, R, LnLedger, Ledger, Payout, check_payout, judged, ledger_for, paid, payout
from test_snp07_access import CAP, U64, V1, book, pay, ver
from test_snp07_access import NOW as ANOW
from test_snp07_receipts import CLIENT, KEYS, URL, _report, server  # noqa: F401  (server: a fixture)

from conftest import ALICE, BOB, NOW


def _best_ms(f, n=3):
    best = float("inf")
    for _ in range(n):
        t = time.perf_counter()
        try:
            f()
        except Exception:
            pass
        best = min(best, time.perf_counter() - t)
    return best * 1000


# ------------------------------------------------------------------------------------------------ SNP-01 plaintexts

PK_A = secp256k1.xonly_public_key(ALICE).hex()


def _rumor_text(content: bytes, tags: bytes = b'[["d","ask"]]', created: bytes = b"1731000000") -> bytes:
    return (b'{"pubkey":"' + PK_A.encode() + b'","created_at":' + created + b',"kind":1728,"tags":' + tags
            + b',"content":"' + content + b'"}')


@pytest.mark.parametrize("content", [b"x", "\u00e9".encode(), "\ufffe\ufffc".encode(), rb"\ud83d\ude00"])
def test_read_plaintext_clean(content):
    ev = nostr.read_plaintext(_rumor_text(content))
    assert ev == nostr.read_event(_rumor_text(content))


@pytest.mark.parametrize("text", [
    _rumor_text("fee \ufffd".encode()),                       # raw EF BF BD in content
    _rumor_text(rb"\ufffd"), _rumor_text(rb"\uFFFD"),          # the escape, either case
    _rumor_text(rb"\ud800"), _rumor_text(rb"\udfff"),          # unpaired surrogate escapes
    _rumor_text(b"x", tags='[["\ufffd"]]'.encode()),          # a tag's name
    _rumor_text(b"x", tags=rb'[["d","ask\udbff"]]'),           # a tag value
])
def test_read_plaintext_refuses_replacement(text):
    """P3F4-10: U+FFFD anywhere, however written, is malformed — while read_event reads the same text as an event."""
    nostr.read_event(text)
    with pytest.raises(nostr.MalformedEventError):
        nostr.read_plaintext(text)
    with pytest.raises(nostr.MalformedEventError):
        nostr.read_plaintext(text.decode())  # the string path (a remote signer's plaintext)


def test_read_plaintext_replacement_before_created_at():
    far = b"18446744073709551616"
    with pytest.raises(nostr.CreatedAtRangeError):
        nostr.read_plaintext(_rumor_text(b"x", created=far))
    with pytest.raises(nostr.MalformedEventError):  # malformed, never created-at-range
        nostr.read_plaintext(_rumor_text(rb"\ufffd", created=far))


# ------------------------------------------------------------------------------------------------ PAR-02: unwrap

BAD_UTF8 = [b"\xe2\x82", b"\x80", b"\xf0\x9f\x98", b"\xed\xa0\x80"]  # the four R3 byte strings


def _encrypt_bytes(plain: bytes, conv_key: bytes) -> str:
    """NIP-44 v2 over raw bytes (giftwrap.encrypt takes str only)."""
    nonce = bytes(range(32))
    ck, cn, hk = gw.message_keys(conv_key, nonce)
    ct = gw.chacha20(ck, cn, gw._pad(plain))
    mac = hmac.new(hk, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(b"\x02" + nonce + ct + mac).decode()


def _decrypt_bytes(payload: str, conv_key: bytes) -> bytes:
    data = base64.b64decode(payload)
    nonce, ct = data[1:33], data[33:-32]
    ck, cn, _ = gw.message_keys(conv_key, nonce)
    return gw._unpad(gw.chacha20(ck, cn, ct))


def _conv(a, b_pub_hex: str) -> bytes:
    return gw.conversation_key(a, bytes.fromhex(b_pub_hex))


BOB_PK = secp256k1.xonly_public_key(BOB).hex()
EPH = 0xE9E9


def _wrap_bytes(rumor: bytes | None = None, seal: bytes | None = None) -> nostr.Event:
    """A gift wrap to BOB whose seal (or, when ``seal`` is None, whose rumor inside a valid seal by ALICE) is the given
    bytes as its NIP-44 plaintext."""
    if seal is None:
        s = nostr.sign_event(ALICE, gw.SEAL_KIND, [], _encrypt_bytes(rumor or b"", _conv(ALICE, BOB_PK)), NOW)
        seal = s.to_json().encode()
    return nostr.sign_event(EPH, gw.WRAP_KIND, [["p", BOB_PK]], _encrypt_bytes(seal, _conv(EPH, BOB_PK)), NOW)


class _ReplacingSigner:
    """A NIP-46-style remote signer: it opens the payload itself and hands back text it decoded with its own
    replacement policy (invalid bytes become U+FFFD) — the string Sealer path."""

    def __init__(self, sk):
        self._sk, self.public_key = sk, secp256k1.xonly_public_key(sk).hex()

    def sign(self, kind, tags, content, created_at):
        return nostr.sign_event(self._sk, kind, tags, content, created_at)

    def encrypt(self, peer, plaintext):
        return gw.encrypt(plaintext, _conv(self._sk, peer))

    def decrypt(self, peer, ciphertext):
        return _decrypt_bytes(ciphertext, _conv(self._sk, peer)).decode("utf-8", "replace")


def test_unwrap_control_case():
    w = _wrap_bytes(rumor=_rumor_text(b"x"))
    assert gw.unwrap(BOB, w).rumor.content == "x"
    assert gw.unwrap_with(_ReplacingSigner(BOB), w).rumor.content == "x"


@pytest.mark.parametrize("bad", BAD_UTF8)
@pytest.mark.parametrize("layer", ["rumor", "seal"])
def test_unwrap_invalid_utf8(bad, layer):
    """P3R4-PAR-02: invalid UTF-8 in the seal or the rumor drops the wrap — through the local key (strict decode) and
    through a remote signer that already replaced the bytes (U+FFFD rule, P3F4-10)."""
    rep = bad.decode("utf-8", "replace")  # what a replacing decoder reads: the seal is signed over it
    if layer == "rumor":
        w = _wrap_bytes(rumor=_rumor_text(b"fee " + bad))
    else:
        seal = nostr.sign_event(ALICE, gw.SEAL_KIND, [["x", rep]],
                                _encrypt_bytes(_rumor_text(b"x"), _conv(ALICE, BOB_PK)), NOW)
        text = json.dumps(seal.to_dict(), ensure_ascii=False, separators=(",", ":")).encode()
        assert text.count(rep.encode()) == 1
        w = _wrap_bytes(seal=text.replace(rep.encode(), bad))
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap(BOB, w)
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap_with(_ReplacingSigner(BOB), w)


@pytest.mark.parametrize("content", ["fee \ufffd".encode(), rb"\ufffd", rb"\ud800"])
def test_unwrap_replacement_in_rumor_dropped(content):
    """A rumor holding U+FFFD (as a remote signer would hand back for bytes it replaced) is dropped on both paths."""
    w = _wrap_bytes(rumor=_rumor_text(content))
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap(BOB, w)
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap_with(_ReplacingSigner(BOB), w)


# ------------------------------------------------------------------------------------------------ LAT-01: the budget

FLOOD = '{"zz":[' + ",".join(["0"] * 524_000) + "]}"  # 1 MiB, ~524k values


def test_flood_refused_before_json_loads():
    """P3R4-LAT-01: a 1 MiB flood is refused before any value is built — parse, report content and event reader."""
    assert len(FLOOD) > 1_000_000
    with pytest.raises(sj.StrictJSONError):
        sj.parse(FLOOD)
    with pytest.raises(snp07.ReportError):
        snp07.decode_report_content(FLOOD)
    with pytest.raises(nostr.MalformedEventError):
        nostr.read_event(FLOOD)
    empties = "[" + ",".join(["{}"] * 349_000) + "]"
    for f in (lambda: sj.parse(FLOOD), lambda: snp07.decode_report_content(FLOOD), lambda: sj.parse(empties),
              lambda: nostr.read_event(FLOOD.encode())):
        assert _best_ms(f) < 30


def _exact(n: int, shape: str) -> str:
    """A valid text of exactly n values in a shape that stresses the count."""
    if shape == "zeros":
        return "[" + ",".join(["0"] * (n - 1)) + "]"
    if shape == "empties":  # empty containers with JSON whitespace inside
        return "[" + ", ".join(["[ \t]", "{\n}"] * ((n - 1) // 2) + ["[]"] * ((n - 1) % 2)) + "]"
    if shape == "objects":  # keys are not values; strings hold , [ { and escaped quotes
        return "{" + ",".join(f'"k{i},[{{\\"":"v[{{,"' for i in range(n - 1)) + "}"
    raise ValueError(shape)


@pytest.mark.parametrize("shape", ["zeros", "empties", "objects"])
def test_budget_boundary_exact(shape):
    assert sj.parse(_exact(65_536, shape)) is not None
    with pytest.raises(sj.StrictJSONError):
        sj.parse(_exact(65_537, shape))


def test_strings_full_of_commas_are_two_values():
    assert sj.parse('["' + "," * 200_000 + '"]') == ["," * 200_000]
    assert sj.parse('["' + "[{" * 100_000 + '\\""]') == ["[{" * 100_000 + '"']


def _count(v) -> int:
    if isinstance(v, dict):
        return 1 + sum(_count(x) for x in v.values())
    if isinstance(v, list):
        return 1 + sum(_count(x) for x in v)
    return 1


_JSON = st.recursive(
    st.none() | st.booleans() | st.integers(-10**6, 10**6) | st.text(alphabet=',[]{}"\\ :abé\n', max_size=8),
    lambda kids: st.lists(kids, max_size=6) | st.dictionaries(st.text(alphabet=',[{"\\a', max_size=4), kids,
                                                                  max_size=6),
    max_leaves=60)


@settings(max_examples=400, deadline=None)
@given(_JSON, st.sampled_from([(",", ":"), (", ", ": "), (" ,\n", " :\t")]), st.booleans())
def test_property_formula_is_the_exact_count(v, seps, ascii_only):
    """The pre-count is exact on every valid text: with the budget set to n − 1 the text is refused, at n read."""
    text = json.dumps(v, separators=seps, ensure_ascii=ascii_only)
    n = _count(v)
    old = sj.MAX_VALUES
    try:
        sj.MAX_VALUES = n
        assert not sj._too_many_values(text)
        sj.MAX_VALUES = n - 1
        assert sj._too_many_values(text)
    finally:
        sj.MAX_VALUES = old


# ------------------------------------------------------------------------------------------------ SNP-03/04 domains


@pytest.mark.parametrize("d", ["1.2.3.4", "example.123", "0x7f.1", "a.0x", "a.0xab", "example.0", "a.99999999999"])
def test_numeric_last_label_is_no_domain(d):
    """P3F4-6 / P3F4O-2: one domain rule for NIP-05, ln: and SNP-03 Lightning addresses — never an IP address."""
    assert not snp03.is_domain(d)
    assert not snp03.is_lightning_address("bob@" + d)
    with pytest.raises(snp04.BadUsername) as e:
        snp04.parse_username("bob@" + d)
    assert e.value.why == "nip05-domain"
    with pytest.raises(snp04.BadUsername) as e:
        snp04.parse_username("ln:bob@" + d)
    assert e.value.why == "ln-address"


@pytest.mark.parametrize("d", ["0xab.example.com", "123.example", "a.0x1g", "xn--a.com", "a.b1"])
def test_names_ending_in_a_name_stay_domains(d):
    assert snp03.is_domain(d) and snp04.parse_username("bob@" + d).kind is snp04.IdentityKind.NIP05


@pytest.mark.parametrize("s, why", [
    ("example.com", "nip05-root"), ("Example.COM", "nip05-root"), ("bob.rig1", "nip05-root"),
    ("bob.rig1/asic1", "nip05-root"), ("a.b", "nip05-root"),
    ("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.rig1", "pool-username"),  # a coin-address user: unambiguous
    ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.w1", "pool-username"),
    ("Rig_7.b", "pool-username"),          # "_" is no DNS label character
    ("example.123", "pool-username"),      # a numeric last label is no DNS name
    ("1.2.3.4", "pool-username"),
    # UX-L02: bech32 detection is ASCII only, before lowercasing: the Kelvin-sign spelling is no address
    ("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7\u212aV8F3T4", "rig-name"),
])
def test_nip05_root_before_pool_username(s, why):
    with pytest.raises(snp04.BadUsername) as e:
        snp04.parse_username(s)
    assert e.value.why == why


# ------------------------------------------------------------------------------------------------ SNP-05 paid_msat


def test_paid_msat_counts_a_range_once():
    """P3F4-7: <paid> adds a range tag's msat once, never once per period it covers; a refused payout adds 0."""
    led = ledger_for(3)
    v = judged(payout([["settles", R[0], "300", R[2]]]), led)
    assert v.spans == (snp05.Span(OF, False, 0, 2),) and v.paid_msat == 300
    assert judged(payout([["settles", R[0], "100"], ["settles", R[1], "200", R[2]]]), led).paid_msat == 300
    assert judged(payout([["settles", R[0], "300", R[2]]], signer=PAYEE), led).paid_msat == 0  # refused whole
    assert judged(payout([["settles", R[0], "200", R[2]]]), led).paid_msat == 0  # its one tag refused
    pot = Ledger({R[0]: snp05.ReceiptRef(OF, True)}, {}, pot_owed=5)
    assert judged(payout([["settles", R[0], "5"]]), pot).paid_msat == 5


def test_range_all_or_none():
    """A range one period short of what it names is refused whole (never part-settled): the tag settles nothing, its
    periods stay open (P3F5-4)."""
    po = check_payout(payout([["settles", R[0], "200", R[2]]]), ledger_for(3))
    assert po == Payout((), (snp05.TagRefusal(0, snp05.TAG_AMOUNT),))
    # one period of the range already paid: nothing settles
    po = check_payout(payout([["settles", R[0], "300", R[2]]]), ledger_for(3, paid={1}))
    assert po == Payout((), (snp05.TagRefusal(0, snp05.TAG_ALREADY_PAID),))


def test_ln_paid_msat_each_tag_once():
    ps = [snp05.LnPeriod(OFF, 1731000000, 1731003600, 1200), snp05.LnPeriod(OFF, 1731003600, 1731007200, 800)]
    owed = {(p.offer, p.start): (p.end, p.msat) for p in ps}
    z = dataclasses.replace(snp05.ln_guest_zap("alice@ln.example", "ab" * 32, ps, ["wss://r.example"], 1), signer=ISSUER_PK)
    [v] = snp05.judge_ln_payouts([paid(z)], "alice@ln.example", LnLedger(owed))
    assert v.paid_msat == 2000
    [v] = snp05.judge_ln_payouts([paid(dataclasses.replace(z, signer=PAYEE))], "alice@ln.example", LnLedger(owed))
    assert v.paid_msat == 0 and v.err is not None


# ------------------------------------------------------------------------------------------------ NIP-98 header


def _auth_text(content: str = "", pad: bool = False) -> bytes:
    """A signed kind:27235 text (deterministic signature); ``pad``: trailing JSON whitespace until its base64 has
    padding."""
    ev = nostr.sign_event(CLIENT, nostr.HTTP_AUTH_KIND, [["u", URL], ["method", "POST"]], content, NOW, aux=bytes(32))
    b = ev.to_json().encode()
    return b + b" " * ((1 - len(b)) % 3) if pad else b


def _hdr(b: bytes) -> str:
    return "Nostr " + base64.b64encode(b).decode()


def test_auth_header_valid():
    ev = snp07.read_auth_header(_hdr(_auth_text()))
    assert ev.pubkey == secp256k1.xonly_public_key(CLIENT).hex() and nostr.verify_event(ev)


def _swap(t: bytes, a: bytes, b: bytes) -> bytes:
    assert t.count(a) == 1
    return t.replace(a, b, 1)


_VALID = _hdr(_auth_text())


@pytest.mark.parametrize("value", [
    _hdr(_swap(_auth_text("x"), b'"content":"x"', b'"content":"","Content":"x"')),   # case-variant key
    _hdr(_swap(_auth_text("x"), b'"content":"x"', b'"content":"","content":"x"')),   # content twice
    _hdr(_swap(_auth_text("\ufffd"), "\ufffd".encode(), b"\xff")),                 # a byte FF
    _hdr(_swap(_auth_text("\ufffd\ufffd"), "\ufffd\ufffd".encode(), b"\xc0\xaf")),  # overlong C0 AF
    "Nostr " + base64.b64encode(_auth_text(pad=True)).decode().rstrip("="),         # unpadded
    "nostr " + base64.b64encode(_auth_text()).decode(),                             # scheme case
    "Nostr  " + base64.b64encode(_auth_text()).decode(),                            # two spaces
    "Nostr ", "Nostr", "", "Bearer x",
    "Nostr " + base64.urlsafe_b64encode(_auth_text()).decode(),                     # another alphabet (if it differs)
    _hdr(_auth_text().replace(b'"created_at":1731000000', b'"created_at":18446744073709551616')),
    "Nostr " + base64.b64encode(b"{}" + b" " * 16_400).decode(),                    # past 16 KiB
])
def test_auth_header_attacks(value):
    """P3F4-5 / COR-01: the strict reader (base64, then SNP-01's event reader) — never a lenient NIP-98 parser."""
    if value == _VALID:
        pytest.skip("this spelling equals the standard one")
    with pytest.raises(snp07.AuthHeaderError):
        snp07.read_auth_header(value)


def test_auth_header_line_break_and_noncanonical_padding():
    v = _hdr(_auth_text())
    with pytest.raises(snp07.AuthHeaderError):
        snp07.read_auth_header(v[:40] + "\n" + v[40:])
    # non-zero padding bits: the same bytes under a lenient decoder, never the canonical spelling
    b = _auth_text(pad=True)
    enc = base64.b64encode(b).decode()
    assert enc.endswith("==") and snp07.read_auth_header("Nostr " + enc).pubkey
    alt = enc[:-3] + chr(ord(enc[-3]) + 1) + "=="
    assert base64.b64decode(alt) == b
    with pytest.raises(snp07.AuthHeaderError):
        snp07.read_auth_header("Nostr " + alt)


def test_verifier_claims_no_key_for_a_lenient_header():
    """The NSP's call auth reads the header strictly: a duplicated content key carries no claimed key (why header,
    P3F5-8)."""
    v = snp07.Verifier(snp07.AuthCheck(URL, now=lambda: NOW))
    bad = _hdr(_swap(_auth_text("x"), b'"content":"x"', b'"content":"","content":"x"'))
    a = v.call_auth([("authorization", bad)], "/sharenote.snp07.v1.Templates/ChainInfo", b"", pb.ChainInfoRequest())
    assert a.claimed is None
    key, r = a.verify()
    assert key is None and r.code == "auth-invalid" and r.metadata["why"] == "header"


# ------------------------------------------------------------------------------------------------ canonical submission


def _tag(n: int, wt: int) -> bytes:
    return _uv(n << 3 | wt)


def _uv(v: int) -> bytes:
    out = bytearray()
    while v >= 0x80:
        out.append(v & 0x7F | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def _fields(raw: bytes) -> list[tuple[int, bytes]]:
    from sharenotelib.snp07._adjust import _field_end, _varint

    out, i = [], 0
    while i < len(raw):
        start = i
        tag, i = _varint(raw, i)
        i = _field_end(raw, i, tag >> 3, tag & 7)
        out.append((tag >> 3, raw[start:i]))
    return out


@pytest.fixture(scope="module")
def sub():
    fx = F.new()
    return snp07.submission_bytes(F.mine(fx).submission)


def _overlong_len(field: bytes) -> bytes:
    """A length-delimited field whose length varint is written one byte too long."""
    from sharenotelib.snp07._adjust import _varint

    tag, i = _varint(field, 0)
    n, j = _varint(field, i)
    assert n < 0x80
    return field[:i] + bytes([n | 0x80, 0]) + field[j:]


def _variants(raw: bytes) -> dict[str, bytes]:
    fs = _fields(raw)
    hdr = next(f for n, f in fs if n == pb.BlockSubmission.DESCRIPTOR.fields_by_name["header"].number)
    deep = lambda d: _tag(5, 3) * d + _tag(5, 4) * d  # noqa: E731
    return {
        "unknown varint field": raw + _tag(19000, 0) + b"\x01",
        "unknown empty bytes field": raw + _tag(99, 2) + b"\x00",
        "unknown groups 100 deep": raw + deep(100),
        "unknown groups 150 deep": raw + deep(150),
        "varint above 64 bits": raw + _tag(19000, 0) + b"\xff" * 10 + b"\x01",
        "varint10_hi (ATT-04)": raw + _tag(19000, 0) + b"\xff" * 9 + b"\x02",
        "header twice": raw + hdr,
        "fields out of order": b"".join(f for _, f in [fs[1], fs[0], *fs[2:]]),
        "overlong length": _overlong_len(fs[0][1]) + b"".join(f for _, f in fs[1:]),
        "overlong tag": bytes([fs[0][1][0] | 0x80, 0]) + fs[0][1][1:] + b"".join(f for _, f in fs[1:]),
        "truncated": raw[:-1],
    }


def test_canonical_submission_read(sub):
    m, r = snp07.read_submission(sub)
    assert r is None and m is not None and snp07.submission_bytes(m) == sub
    assert snp07.is_canonical_submission(m, sub)


@pytest.mark.parametrize("name", ["unknown varint field", "unknown empty bytes field", "unknown groups 100 deep",
                                  "unknown groups 150 deep", "varint above 64 bits", "varint10_hi (ATT-04)",
                                  "header twice", "fields out of order", "overlong length", "overlong tag",
                                  "truncated"])
def test_non_canonical_submissions_refused(sub, name):
    """P3F4-1 / ATT-01 / ATT-04: every spelling but the canonical one is block-malformed, unsigned, at step 1 — Python's
    parser alone reads some of them (an overlong varint, a field twice)."""
    raw = _variants(sub)[name]
    assert raw != sub
    m, r = snp07.read_submission(raw)
    assert m is None and r.code == "block-malformed" and not r.signable


def test_own_check_and_digest_use_canonical_bytes(sub):
    m = pb.BlockSubmission()
    m.ParseFromString(sub)
    assert snp07.submission_digest(m) == hashlib.sha256(sub).digest()
    m.ParseFromString(sub + _tag(19000, 0) + b"\x01")  # an unknown field: no canonical bytes
    with pytest.raises(snp07.SubmissionFormError):
        snp07.submission_bytes(m)
    fx = F.new()
    assert snp07.own_check(fx.template, F.ALGORITHM, m)[1] == "block-malformed"


def test_grpc_submit_non_canonical_refused_block_malformed(server, sub):  # noqa: F811
    """P3F4S7-2: bytes that are not the canonical submission — no parse at all included — are refused block-malformed,
    never a transport error, before the handler runs."""
    grpc, ch, svc, clock = server
    for raw in (sub + _tag(19000, 0) + b"\x01", sub + _tag(19000, 0) + b"\xff" * 10 + b"\x01", b"\xff"):
        with pytest.raises(grpc.RpcError) as e:
            ch.unary_unary("/sharenote.snp07.v1.Templates/SubmitBlock")(raw)
        assert snp07.parse_refusal(snp07.status_details_bin(e.value.trailing_metadata())).code == "block-malformed"
    assert svc.calls == []


# ------------------------------------------------------------------------------------------------ report claims


S = snp07.Standing
YES, NO, UNKNOWN = snp07.Landed.YES, snp07.Landed.NO, snp07.Landed.UNKNOWN


@pytest.mark.parametrize("claim, state, delivered, held, landed, standing", [
    ("withheld", pb.STATE_PENDING, False, True, NO, S.ACCUSATION),
    ("withheld", pb.STATE_PENDING, False, True, UNKNOWN, S.UNVERIFIED),
    ("withheld", pb.STATE_PENDING, False, True, YES, S.LANDED),
    ("withheld", pb.STATE_PENDING, False, False, NO, S.UNCONFIRMED),     # no later receipt still pending
    ("withheld", pb.STATE_PENDING, True, True, NO, S.HANDED_ON),        # said delivered: shown, never counted
    ("withheld", pb.STATE_ACCEPTED, False, True, NO, S.HANDED_ON),      # accepted: a lost race reads the same
    ("late", pb.STATE_ACCEPTED, True, True, NO, S.HANDED_ON),           # P3F5-2: late is judged like withheld
    ("late", pb.STATE_PENDING, False, True, NO, S.ACCUSATION),
    ("late", pb.STATE_PENDING, False, False, UNKNOWN, S.UNCONFIRMED),
    ("false-refusal", pb.STATE_REJECTED, False, False, YES, S.ACCUSATION),  # its evidence is the re-run
])
def test_claim_standing(claim, state, delivered, held, landed, standing):
    """P3F5-2/3, P3F5S7-1: the first standing that applies."""
    c = snp07.ReportClaim("c", bytes(32), claim, state, delivered, held)
    assert c.standing(lambda ch, blk: landed) is standing
    assert c.standing(None) is c.standing(lambda ch, blk: UNKNOWN)  # no view: every block unknown
    assert c.text(lambda ch, blk: landed)  # one display text per standing


def test_verified_claims_carry_the_answer():
    r = snp07.verify_block_report(_report("withheld", delivered=False), KEYS)
    assert all(c.state == pb.STATE_PENDING and not c.delivered and not c.still_held for c in r.claims)
    assert all(c.standing(lambda ch, blk: NO) is S.UNCONFIRMED for c in r.claims)  # no later receipt
    r = snp07.verify_block_report(_report("withheld"), KEYS)
    j = snp07.judge([r], lambda ch, blk: NO)
    assert j.against(r.announcer) == 0 and j.count(r.announcer, S.HANDED_ON) == len(r.claims)


def _vr(announcer: bytes, claims) -> snp07.VerifiedReport:
    return snp07.VerifiedReport(tuple(snp07.ReportClaim(ch, blk, cl, st, dl, True) for ch, blk, cl, st, dl in claims),
                                bytes(32), announcer, "a" * 64, False)


@settings(max_examples=50, deadline=None)
@given(st.randoms(use_true_random=False))
def test_judge_order_independent(rnd):
    """P3F4S7-1, P3F5S7-1, P3F6-3: shuffles of the same reports give the same judgement: each block keeps its
    strongest standing, whichever report came first."""
    a, b = b"\x0a" * 32, b"\x0b" * 32
    blocks = [bytes([i]) * 32 for i in range(4)]
    reports = [
        _vr(a, [("x", blocks[0], "withheld", pb.STATE_ACCEPTED, True)]),
        _vr(a, [("x", blocks[0], "withheld", pb.STATE_PENDING, False)]),
        _vr(a, [("x", blocks[1], "withheld", pb.STATE_PENDING, True)]),
        _vr(a, [("x", blocks[1], "withheld", pb.STATE_ACCEPTED, False)]),
        _vr(a, [("y", blocks[2], "late", pb.STATE_ACCEPTED, True), ("x", blocks[2], "withheld", pb.STATE_ACCEPTED, True)]),
        _vr(b, [("x", blocks[3], "withheld", pb.STATE_ACCEPTED, True)]),
        _vr(b, [("x", blocks[3], "false-refusal", pb.STATE_REJECTED, False)]),
    ]
    view = lambda ch, blk: NO  # noqa: E731
    want = None
    for _ in range(4):
        rs = reports[:]
        rnd.shuffle(rs)
        j = snp07.judge(rs, view)
        got = (j, j.against(a), j.count(a, S.HANDED_ON), j.against(b), j.count(b, S.HANDED_ON))
        assert want is None or got == want
        want = got
    assert want is not None and want[1:] == (1, 3, 1, 0)


def test_judge_rejudges_a_changed_view():
    """P3F5S7-1/3, P3F6-3: judging is pure — a block met unverified (view unknown) is an accusation once the view says
    not landed, and landed (the accusation taken back) once a reorg puts it in the main chain."""
    a = b"\x0a" * 32
    r = _vr(a, [("x", b"\x01" * 32, "withheld", pb.STATE_PENDING, False)])
    assert snp07.judge([r], None).count(a, S.UNVERIFIED) == 1
    assert snp07.judge([r], lambda ch, blk: NO).against(a) == 1
    j = snp07.judge([r], lambda ch, blk: YES)
    assert j.against(a) == 0 and j.count(a, S.LANDED) == 1 and j[0].text == snp07.TEXT_LANDED


def _claim_tags(claims):
    def mutate(tags, content):
        return [t for t in tags if t[0] != "claim"] + [list(c) for c in claims], content
    return mutate


@pytest.mark.parametrize("claim", [("claim", F.PARENT, "withheld", "extra"), ("claim", F.PARENT, "withheld", "")])
def test_claim_tag_exactly_three(claim):
    """P3F4-9: a new meaning comes as a new claim value, never an element: four elements are invalid."""
    with pytest.raises(snp07.ReportError) as e:
        snp07.verify_block_report(_report(mutate=_claim_tags([claim])), KEYS)
    assert e.value.name == "report"


@pytest.mark.parametrize("order", [0, 1])
def test_claim_chain_checked_before_any_backing(order):
    """P3F4S7-6 / COR-04: an unbacked claim beside a claim on a chain not in the receipt is `report` in any tag order."""
    claims = [("claim", F.PARENT, "false-refusal"), ("claim", "bitcoin", "censored")]
    if order:
        claims.reverse()
    with pytest.raises(snp07.ReportError) as e:
        snp07.verify_block_report(_report(mutate=_claim_tags(claims)), KEYS)
    assert e.value.name == "report"


def test_template_chain_must_be_the_parent_chain():
    """ATT-05 / COR-06: the re-run's algorithm comes from the parent chain, which must be the template's."""
    def mutate(tags, content):
        d = json.loads(content)
        d["template"] = {"chain": "bitcoin-regtest"}
        return tags, json.dumps(d)
    with pytest.raises(snp07.ReportError) as e:
        snp07.verify_block_report(_report(mutate=mutate), KEYS)
    assert e.value.name == "report" and "template's chain" in str(e.value)


# ------------------------------------------------------------------------------------------------ report list caps


@pytest.mark.parametrize("make, n, limit", [
    (lambda n: {"aux": [{}] * n}, 256, 255),
    (lambda n: {"receipt": {"body": {"chains": [{}] * n}}}, 256, 255),
    (lambda n: {"template": {"aux": [{}] * n}}, 256, 255),
    (lambda n: {"template": {"coinbase_branch": ["AA=="] * n}}, 31, 30),
    (lambda n: {"template": {"aux_branch": ["AA=="] * n}}, 31, 30),
    (lambda n: {"template": {"aux": [{"coinbase_branch": ["AA=="] * n}]}}, 31, 30),
])
def test_report_list_caps(make, n, limit):
    """P3F4-8: the lists are capped before any entry is read; at the cap the content decodes."""
    with pytest.raises(snp07.ReportError) as e:
        snp07.decode_report_content(json.dumps(make(n)))
    assert f"at most {limit}" in str(e.value)
    snp07.decode_report_content(json.dumps(make(limit)))


def test_report_32760_aux_refused_cheaply():
    """P3R4-LAT-02 / E-SNP07-106: a content of 32 760 aux headers (inside the value budget) is refused as a cheap
    check, within the Python budget (< 50 ms)."""
    content = '{"aux":[' + ",".join(['{"chain":"a"}'] * 32_760) + "]}"
    with pytest.raises(snp07.ReportError):
        snp07.decode_report_content(content)
    ours = _best_ms(lambda: snp07.decode_report_content(content), 7)
    # 50 ms on an idle host (≈ 8× a bare json.loads of the text); on a loaded one the bound scales with that json.loads
    plain = _best_ms(lambda: json.loads(content), 7)
    assert ours < 50 or ours < 10 * plain, (ours, plain)


# ------------------------------------------------------------------------------------------------ credits

DAY = 86400


def test_duplicate_before_horizon():
    """P3F4-4 / MON-01: a payment credited at T0, re-delivered at T0 + 36 d under a 31-d cap, is duplicate — never
    payment-horizon, which an operator would credit by hand a second time."""
    b = book(ver(V1, ANOW - 100, ANOW - 100))
    p = pay(50_000, ANOW)
    o = snp07.credit(snp07.Account(), p, b, ANOW, CAP)
    assert o.credited
    again = snp07.credit(o.account, p, b, ANOW + 36 * DAY, CAP)
    assert isinstance(again.error, snp07.DuplicateError) and again.account == o.account
    fresh = snp07.credit(o.account, pay(50_000, ANOW), b, ANOW + 36 * DAY, CAP)
    assert isinstance(fresh.error, snp07.PaymentHorizonError)


@pytest.mark.parametrize("cap", [0, 31 * DAY - 1, 400 * DAY + 1, U64])
def test_cap_range(cap):
    """P3F4S7-4 / MON-02: a cap outside 31–400 d is cap-range, checked first, the account unchanged."""
    b = book(ver(V1, ANOW - 100, ANOW - 100))
    acc = snp07.Account(credit_seq=3, carry=7)
    o = snp07.credit(acc, dataclasses.replace(pay(50_000, ANOW), received_msat=1), b, ANOW, cap)  # received too
    assert isinstance(o.error, snp07.CapRangeError) and o.error.name == "cap-range"
    assert not o.credited and o.account == acc


@pytest.mark.parametrize("cap", [31 * DAY, 400 * DAY])
def test_cap_bounds_credit(cap):
    b = book(ver(V1, ANOW - 100, ANOW - 100))
    assert snp07.credit(snp07.Account(), pay(50_000, ANOW), b, ANOW, cap).credited


@pytest.mark.parametrize("acc", [
    snp07.Account(grace_used={V1: -10**9}),
    snp07.Account(grace_used={V1: 2**64}),
    snp07.Account(zaps=[snp07.ZapRecord(-1, 3600)]),
    snp07.Account(zaps=[snp07.ZapRecord(ANOW, 2**64)]),
    snp07.Account(payments=[snp07.PaymentRecord(bytes(32), -5)]),
    snp07.Account(ent=snp07.Entitlement(V1, -1)),
    snp07.Account(ent=snp07.Entitlement(V1, ANOW, snp07.Next(V1, 2**64))),
])
def test_stored_state_out_of_range_is_overflow(acc):
    """P3R4-MON-03: corrupted stored state never buys time: refused overflow, the account unchanged."""
    b = book(ver(V1, ANOW - 100, ANOW - 100))
    o = snp07.credit(acc, pay(50_000, ANOW), b, ANOW, CAP)
    assert isinstance(o.error, snp07.CreditOverflowError) and not o.credited and o.account == acc


# ------------------------------------------------------------------------------------------------ error codes

SNPS = pathlib.Path(os.environ.get("SNPS_DIR", pathlib.Path(__file__).parent.parent.parent / "snps"))


def _subclasses(base):
    out = set()
    for c in base.__subclasses__():
        out.add(c)
        out |= _subclasses(c)
    return out


def test_error_code_table_is_snp07s():
    """P3F4S7-5 / PAR-04: the codes the package returns are exactly SNP-07 §Error codes — no listed code that nothing
    returns, no returned code the table lacks (go-sharenote TestErrorCodeTable)."""
    spec = SNPS / "SNP-07.md"
    if not spec.is_file():
        pytest.skip(f"snps checkout not found at {SNPS}")
    text = spec.read_text()
    i = text.index("### Error codes")
    j = text.index("\n## ", i)
    listed: set[str] = set()
    for line in text[i:j].split("\n"):
        cols = line.split("|")
        if len(cols) < 4 or cols[1].strip().startswith(("Where", "---")):
            continue
        listed |= set(re.findall(r"`([a-z0-9-]+)`", cols[2]))
    returned = {c.name for c in _subclasses(snp07.Snp07Error) if isinstance(c.name, str)} - {"other"}
    returned.add(snp07.GroupCheckError("x", "group_algorithm").name)
    assert returned == listed
    for gone in ("version-field", "adjust-mismatch", "adjust-delta"):
        assert gone not in returned
    assert snp07.TimeRollError("x").name == "time-roll" and snp07.DeltaParentError("x").name == "delta-parent"


def _depth(v) -> int:
    if isinstance(v, dict):
        return 1 + max((_depth(x) for x in v.values()), default=0)
    if isinstance(v, list):
        return 1 + max((_depth(x) for x in v), default=0)
    return 0


@settings(max_examples=300, deadline=None)
@given(_JSON, st.integers(0, 6))
def test_property_depth_check_is_the_nesting(v, wrap):
    """The C-speed nesting check (no walk of the values) agrees with the nesting of every valid text."""
    for _ in range(wrap):
        v = [v]
    text = json.dumps(v)
    d = _depth(v)
    old = sj.MAX_DEPTH
    try:
        sj.MAX_DEPTH = d
        assert sj._depth_ok(text)
        if d:
            sj.MAX_DEPTH = d - 1
            assert not sj._depth_ok(text)
    finally:
        sj.MAX_DEPTH = old


def test_brackets_in_strings_never_change_the_depth():
    assert sj.parse('["' + "[" * 100 + '"]' + "," * 0) == ["[" * 100]
    deep = "[" * 64 + '"]]]]]]]]"' + "]" * 64
    assert sj.parse(deep) is not None
    with pytest.raises(sj.StrictJSONError):
        sj.parse("[" * 65 + '"]]]]]]]]"' + "]" * 65)
    with pytest.raises(sj.StrictJSONError):  # the same through the escape path (every string visited)
        sj.parse("[" * 65 + '"\\u0041]]]"' + "]" * 65)
