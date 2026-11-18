"""P3 R11 (P3F11-1…7, P3F11D-1…4, P3F11P-1…7): every decimal bounded by its length before it is converted (one
helper, ``sharenotelib._dec``); a receipt reads only with the request's one ``e`` copied; a payout no reader reads is
held (``payout-unreadable``); a payout pays only the first lightning destination; no reading depends on a bolt11
decoder; every signature check reads ``sig`` as lowercase hex. Attack tests, Python-specific ones marked."""
from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import json
import pathlib
import sys

import pytest

import bolt11fx as B
from sharenotelib import _dec, _hostrule, _json, nostr, snp01, snp03, snp03_terms, snp04, snp05, snp06, snp07, snp08, snp09
from sharenotelib import types as T
from sharenotelib import vectors_cli
from sharenotelib.nostr import CreatedAtRangeError, Event, EventError, read_event, sign_event
from sharenotelib.vectors_p3 import run_case
from test_p3r9 import RELAYS, SERVER, SERVER_SK, desc_of, reads, receipt, request
from test_snp05 import OF, PAYEE, R, Ledger
from test_snp05 import snp03_pay

from conftest import ALICE, BOB, CAROL, ISSUER, NOW, pk

HERE = pathlib.Path(__file__).parent
PKG = HERE.parent / "sharenotelib"
LONG = "1" + "0" * 4399  # 4400 digits: past CPython's 4300-digit int() limit
ZEROS = "0" * 4400 + "1"


@pytest.fixture
def int_limit():
    """Python-specific: CPython's int(str) limit lowered to its minimum (640 digits) for the test, so any conversion of
    a long text — not only one past 4300 digits — raises the bare ValueError the bound exists to prevent."""
    if not hasattr(sys, "set_int_max_str_digits"):  # before CPython 3.11: no limit, nothing can raise
        yield
        return
    old = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        yield
    finally:
        sys.set_int_max_str_digits(old)


def not_int_limit(e: BaseException) -> None:
    assert "Exceeds the limit" not in str(e) and "integer string conversion" not in str(e), e


# ------------------------------------------------------------------------------------------------ the helper (P3F11-1)


@pytest.mark.parametrize("s, n, ok", [
    ("0", 20, True), ("1", 20, True), ("9" * 20, 20, True), ("1" + "0" * 20, 20, False), (LONG, 20, False),
    ("01", 20, False), ("", 20, False), ("-1", 20, False), ("+1", 20, False), ("1 ", 20, False), (" 1", 20, False),
    ("9" * 160, 160, True), ("1" + "0" * 160, 160, False), (LONG, 160, False), (ZEROS, 160, False),
    ("9" * 40, 40, True), ("1" + "0" * 40, 40, False),
    ("١", 20, False), ("１", 20, False), ("1_0", 20, False),  # Python-specific: int() reads these; the bound does not
    (None, 20, False), (1, 20, False), (b"1", 20, False),
])
def test_dec(s, n, ok, int_limit):
    assert _dec.is_dec(s, n) is ok
    assert _dec.dec(s, n) == (int(s) if ok else None)


def test_u64_number_and_json_int(int_limit):
    assert _dec.u64(str(2**64 - 1)) == 2**64 - 1 and _dec.u64(str(2**64)) is None  # 20 digits, past 64 bits (P3F11D-4)
    assert _dec.number(str(2**53 - 1)) == 2**53 - 1 and _dec.number(str(2**53)) is None and _dec.number(LONG) is None
    assert _dec.pos("0") is None and _dec.pos("7") == 7
    assert _dec.json_int("9" * 20) == int("9" * 20)
    assert _dec.json_int(LONG) == 2**64 and _dec.json_int("-" + LONG) == -(2**64)  # read past every bound, never converted


def test_one_helper_before_every_int():
    """P3F11-1 (Python): ``int()`` on text is called only inside the bounded-decimal helper (``_dec``) and the vector
    harness's own reader (``vectors_p3.harness_int``, length-bounded); every other call converts a value that is not
    untrusted text (an int, an enum, hex of a fixed width, a regex group of fixed width). A new ``int(`` fails here
    until it is routed through ``_dec`` or reviewed into this list."""
    allowed = {
        ("_dec.py", "dec"), ("_dec.py", "json_int"), ("vectors_p3/__init__.py", "harness_int"),
        ("snp01.py", "parse"),  # ZBit cc: the regex group [0-9]{2}, after the length bound
        ("snp01.py", "__init__"),  # CheckError: an IntEnum check number
        ("nostr.py", "serialize_for_id"),  # created_at and kind of an Event: ints
        ("vectors_cli.py", "_check_out"), ("vectors_cli.py", "_verdict"), ("vectors_cli.py", "_event_verdict"),  # IntEnum checks
        ("vectors_cli.py", "snp01_file"), ("vectors_cli.py", "_extra_case"),  # 64-hex targets, base 16
        ("snp03.py", "_percent_decoded_once"),  # a %HH escape: two hex digits, base 16
        ("snp05.py", "audit"),  # a 64-hex min H, base 16
        ("_descriptors.py", "_snp03"),  # field numbers of the built-in descriptors
        ("types/amount.py", "__init__"), ("types/amount.py", "proto"),  # an int value, an IntEnum unit
        ("types/registry.py", "__init__"),  # an IntEnum network
        ("snp07/_auth.py", "verify"), ("snp07/_auth.py", "_refusal"), ("snp07/_auth.py", "_prepare"),  # the clock
        ("snp08.py", "tag_key"), ("snp08.py", "key"),  # an IntEnum unit
    }
    found = set()

    class Scan(ast.NodeVisitor):
        def __init__(self, rel):
            self.rel, self.fn = rel, ["<module>"]

        def visit_FunctionDef(self, n):
            self.fn.append(n.name)
            self.generic_visit(n)
            self.fn.pop()

        def visit_Call(self, n):
            if isinstance(n.func, ast.Name) and n.func.id == "int":
                found.add((self.rel, self.fn[-1]))
            self.generic_visit(n)

    for p in sorted(PKG.rglob("*.py")):
        rel = p.relative_to(PKG).as_posix()
        if rel != "_uts46_table.py":
            Scan(rel).visit(ast.parse(p.read_text(encoding="utf-8")))
    stray = found - allowed
    assert not allowed - found, f"stale entries: {sorted(allowed - found)}"
    assert not stray, f"int() outside the bounded-decimal helper: {sorted(stray)}"


# ------------------------------------------------------------------------------------------------ 4400 digits, every reader


def _vector_files():
    return sorted((HERE / "vectors").glob("*.json"))


@pytest.mark.parametrize("path", _vector_files(), ids=lambda p: p.stem)
def test_every_vector_file_under_the_lowest_int_limit(path, int_limit):
    """Python-specific (P3R11-PAR-01): every vector file — the 4400-digit case of each kind among them — runs through
    the CLI with int(str) limited to 640 digits: no ValueError escapes any reader, and every P3 case is its expect."""
    out = vectors_cli.run(path)
    v = json.loads(path.read_text())
    if vectors_cli._is_p3(v):
        for c, o in zip(v["cases"], out["cases"]):
            assert {k: x for k, x in o.items() if k not in ("case", "kind")} == c["expect"], c["case"]


def test_long_cases_exist_in_every_kind_the_bound_touches():
    """The vectors carry a past-the-bound case for every reader of P3F11-1 (the port list's field table)."""
    names = []
    for p in _vector_files():
        v = json.loads(p.read_text())
        names += [f"{p.stem}:{c.get('kind', '')}:{c.get('case', '')}" for c in (v["cases"] if "cases" in v else
                  [x for s in v.values() if isinstance(s, list) for x in s if isinstance(x, dict)])]
    long = [n for n in names if "4400" in n or "21 digits" in n or "41 digits" in n or "161 digits" in n]
    for kind in ("offer", "zap_request", "part", "receipt", "bolt11", "zap_receipt", "judge_payouts", "judge_ln_payouts",
                 "quote", "report", "ask_status"):
        assert any(f":{kind}:" in n for n in long), kind


def _raises(exc, f, *a):
    with pytest.raises(exc) as e:
        f(*a)
    not_int_limit(e.value)


def test_event_reader_4400_digits(int_limit):
    base = {"pubkey": pk(ALICE).hex(), "created_at": 1, "kind": 1, "tags": [], "content": ""}

    def text(field, lit):
        return json.dumps(base).replace(f'"{field}": {base[field]}', f'"{field}": {lit}')

    with pytest.raises(CreatedAtRangeError) as e:  # by its length alone (P3F11-1): never converted
        read_event(text("created_at", LONG))
    assert e.value.event.created_at == 2**64 - 1
    with pytest.raises(CreatedAtRangeError) as e:
        read_event(text("created_at", "1" + "0" * 16))  # 17 digits
    assert e.value.event.created_at == 2**64 - 1
    for lit in (LONG, "1" + "0" * 20, "100000"):
        _raises(EventError, read_event, text("kind", lit))
    assert _json.loads("[" + LONG + "]") == [2**64]  # Python-specific: json.loads(parse_int=json_int)
    assert snp03_terms.parse_json('{"a": ' + LONG + "}") is not None


def test_announcements_4400_digits(int_limit):
    g = [["d", "main"], ["g", "sha256d", "24z00"]]
    for tags in (g + [["max", LONG]], g + [["max", "1"], ["horizon", LONG]], g + [["max", "1"], ["price", LONG, "sat", "sha256d", "16z00"]],
                 g + [["max", "1"], ["expiration", LONG]], g + [["max", "1"], ["price", "1" + "0" * 20, "msat", "sha256d", "16z00"]]):
        _raises(snp03.AnnouncementError, snp03.Provider.from_event, sign_event(ALICE, snp03.PROVIDER_KIND, tags, "", NOW))
    pay = [["d", "lightning"], ["pay", "lightning", "alice@ln.example"], ["relay", "wss://r.example"]]
    for mn in (LONG, "1" + "0" * 20):
        _raises(snp03.AnnouncementError, snp03.Pay.from_event, sign_event(ALICE, snp03.PAY_KIND, pay + [["min", mn, "msat"]], "", NOW))
    assert snp03.Pay.from_event(sign_event(ALICE, snp03.PAY_KIND, pay + [["min", "9" * 20, "msat"]], "", NOW)).min == (int("9" * 20), "msat")
    with pytest.raises(snp03_terms.TermsError):
        snp03_terms._uint(LONG, 64)
    assert snp03.is_decimal("9" * 20) and not snp03.is_decimal("1" + "0" * 20) and not snp03.is_decimal(LONG)


def test_offer_4400_digits(int_limit):
    base = [["g", "sha256d"], ["z", "8z00"], ["relay", "wss://relay.example"], ["method", "lightning"]]
    st = ["stratum", "stratum+tcp://pool.example.com:3333", pk(ALICE).hex()]
    for tags in ([["pricing", "per_note", LONG, "1", "3600"], st], [["pricing", "per_note", "1", LONG, "3600"], st],
                 [["pricing", "per_note", "1", "1", LONG], st], [["pricing", "pot"], ["reward", LONG, "sat"]],
                 [["pricing", "pot"], ["reward", "1", "sat"], ["closes", LONG]], [["pricing", "pot"], ["reward", "1", "sat"], ["via", LONG]]):
        _raises(snp04.InvalidOffer, snp04.Offer.from_event, sign_event(ISSUER, 1726, base + tags, "", NOW))


def _zr(amount: str, extra=()):
    tags = [["p", PAYEE], ["amount", amount], ["relays", "wss://r.example"], *extra]
    return sign_event(BOB, 9734, tags, "", NOW)


def test_zaps_4400_digits(int_limit):
    for a in (LONG, "1" + "0" * 20, ZEROS):
        with pytest.raises(snp05.ZapError) as e:
            snp05.parse_zap_request(_zr(a))
        assert e.value.reason == snp05.ZapError.AMOUNT
    for tags in ([["settles", R[0], LONG]], [["settles", R[0], "1" + "0" * 20]]):
        _raises(snp05.SettlesError, snp05.parse_settles, tags, 1)
    for t in (["period", OF, LONG, "2", "1"], ["period", OF, "1", "2", LONG], ["period", OF, "1", LONG, "1"]):
        _raises(snp05.SettlesError, snp05.parse_ln_periods, [t, ["e", OF]], 1)
    for hrp in ("lnbc" + "0" * 4400 + "1n", "lnbc" + LONG + "n", "lnbc" + "9" * 20 + "p", "lnbc001n", "lnbc01n"):
        assert snp05.read_bolt11(B.invoice(hrp)) is None, hrp[:12]
    assert snp05.read_bolt11(B.invoice("lnbc0n")).amount_msat == 0  # "0" alone is canonical
    assert snp05.read_bolt11(B.invoice("lnbc9223372036854775800p")).amount_msat == snp05.MAX_ZAP_MSAT  # 19 digits


def test_receipt_reader_4400_digits_before_any_signature(int_limit):
    """Python-specific (P3R11-ATT-01): a stranger's unsigned kind:9735 with a 4400-digit hrp, or a request amount of
    4400 digits, is receipt-invalid — never a ValueError out of read_zap_receipt."""
    req = request()
    long_inv = B.invoice("lnbc" + "0" * 4400 + "1n", description_hash=hashlib.sha256(desc_of(req).encode()).digest())
    ev = receipt(req, inv=long_inv)
    assert not reads(ev)
    assert not reads(dataclasses.replace(ev, sig="00" * 64))  # unsigned: refused all the same
    big = sign_event(ISSUER, 9734, [["p", SERVER], ["amount", LONG], ["relays", *RELAYS], ["payee", PAYEE], ["e", OF]], "", NOW)
    assert not reads(receipt(big, desc=json.dumps(big.to_dict(), separators=(",", ":"))))


def test_judge_payouts_4400_digit_settles_is_one_zap_settling_nothing(int_limit):
    """P3R11-PAR-01: an issuer-signed payout whose settles msat has 4400 digits stops no judgement in Python: it
    settles nothing, every other payment is judged."""
    led = Ledger({R[0]: snp05.ReceiptRef(OF, False, 0, True), R[1]: snp05.ReceiptRef(OF, False, 1, True)}, {0: 100_000, 1: 100_000})
    bad = snp05.parse_zap_request(snp05.ZapRequest(PAYEE, 100_000, RELAYS, (("payee", PAYEE), ("e", OF), ("settles", R[0], LONG)), NOW).sign(ISSUER))
    good = snp05.parse_zap_request(snp05.payout_zap(PAYEE, OF, [snp05.Settles(R[1], 100_000)], RELAYS, NOW + 1).sign(ISSUER))
    from test_snp05 import paid_zap
    vs = snp05.judge_payouts([paid_zap(bad, "%064x" % 1, 1, receipt_pubkey=PAYEE), paid_zap(good, "%064x" % 2, 2, receipt_pubkey=PAYEE)], led)
    assert [v.ok for v in vs] == [False, True] and vs[1].paid_msat == 100_000
    assert isinstance(vs[0].err, snp05.SettlesError)
    not_int_limit(vs[0].err)


def test_quote_report_status_4400_digits(int_limit):
    assert snp06.parse_number(LONG) is None and snp08.parse_number(LONG) is None
    assert snp07.reaction_of("Mine", snp07.CODES.RATE_LIMITED, {"retry_after": LONG}) == snp07.reaction_of(
        "Mine", snp07.CODES.RATE_LIMITED, {"retry_after": "1"})
    # 01 is not a decimal any more (go-sharenote ParseDecimal): the default retry_after, like any unreadable value
    assert snp07.reaction_of("Mine", snp07.CODES.RATE_LIMITED, {"retry_after": "07"}) == snp07.reaction_of(
        "Mine", snp07.CODES.RATE_LIMITED, {"retry_after": "1"})


def test_other_text_readers_4400_digits(int_limit):
    for f in (T.parse_amount,):
        _raises(T.AmountError, f, 2, "dogecoin", LONG)
        _raises(T.AmountError, f, 2, "dogecoin", "1" + "0" * 40)
    with pytest.raises(ValueError) as e:  # ZBit.parse's own refusal is ValueError: never the int() limit's
        snp01.ZBit.parse(LONG + "z00")
    not_int_limit(e.value)
    assert not _hostrule.is_port(LONG) and not _hostrule.is_port("0") and _hostrule.is_port("65535") and not _hostrule.is_port("65536")
    assert not _hostrule.is_dotted_quad(LONG + ".0.0.1") and _hostrule.is_dotted_quad("1.2.3.4")
    with pytest.raises(snp09.PriceError) as pe:
        snp09.PriceHeader.parse(f"g=sha256d;z=20z00;epoch=0;until={LONG};period=60;max=1")
    not_int_limit(pe.value)


# ------------------------------------------------------------------------------------------------ the receipt's e (P3F11-3)


def _tags(ev):
    return [list(t) for t in ev.tags]


def test_receipt_e_copy_rule():
    req = request()
    ev = receipt(req)
    assert reads(ev) and ["e", OF] in _tags(ev)
    t = _tags(ev)

    def with_e(*es):
        return receipt(req, tags=[x for x in t if x[0] != "e"] + [list(e) for e in es])

    assert not reads(with_e())  # no e: the server did not copy it
    assert not reads(with_e(("e", "ab" * 32)))  # another offer's
    assert not reads(with_e(("e", OF), ("e", "ab" * 32)))  # two
    assert not reads(with_e(("e", OF), ("e", OF)))  # two, even equal
    assert not reads(with_e(("e", OF.upper())))  # case-folded: the #e filter would not return it
    assert reads(with_e(("e", OF, "wss://relay.example")))  # a relay hint is allowed
    assert reads(with_e(("e",), ("e", OF, "wss://relay.example")))  # a 1-element e is skipped


def test_request_e_rule():
    NO_E = (("payee", PAYEE), ("settles", R[0], "100000"))
    assert not reads(receipt(request(tags=NO_E)))  # the request has no e
    two = request(tags=NO_E, extra=(("e", OF), ("e", "ab" * 32)))
    assert not reads(receipt(two))  # two e on the request, the receipt copies both
    assert not reads(receipt(two, tags=[["p", SERVER], ["e", OF], ["bolt11", B.invoice("lnbc1u")], ["description", desc_of(two)]]))


# ------------------------------------------------------------------------------------------------ payout-unreadable (P3F11-4)

SRV = snp05.LnurlPay(1, 10**12, True, "aa" * 32)
SRV_NO_NOSTR = snp05.LnurlPay(1, 10**12, False, "")


def _inv(zr, amount=100_000):
    return snp05.Invoice(amount, snp05.description_hash(zr), "lnbc", "11" * 32)


def _reason(f, zr, srv=SRV, inv=None):
    try:
        f(zr, srv, inv or _inv(zr), "lnbc", None)
    except snp05.ZapError as e:
        return e.reason
    return None


@pytest.mark.parametrize("extra, tags", [
    ((("lnurl", "lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcenxc6r2c35xvukxefcv5mkvv34x5ekzd3ev56nyd3hxqurzepexejxxepnxscrvwfnv9nxzcn9xq6xyefhvgcxxcmyxymnserxfq5fns"),), None),
    ((("lnurl",),), None),
    ((("nonce", "1", "0"),), None),
    ((), (("payee", PAYEE), ("settles", R[0], "100000"))),  # no e
    ((("e", "ab" * 32),), None),  # two e
    ((("e",),), None),  # a 1-element e beside its e
    ((("P", "ab" * 32), ("P", "cd" * 32)), None),
    ((("P", "zz" * 32),), None),
])
def test_payout_unreadable_held(extra, tags):
    kw = {"extra": extra} if tags is None else {"tags": tags, "extra": extra}
    zr = request(**kw)
    assert _reason(snp05.check_payout_invoice, zr) == snp05.ZapError.PAYOUT_UNREADABLE
    with pytest.raises(snp05.ZapError):
        snp05.check_payout_request(zr)
    # order and access payments are not affected (UX-01): check_invoice pays the same request
    assert _reason(snp05.check_invoice, zr) is None


def test_payout_upper_case_e_unreadable():
    zr = request(tags=(("payee", PAYEE), ("e", OF.upper()), ("settles", R[0], "100000")))
    assert _reason(snp05.check_payout_invoice, zr) == snp05.ZapError.PAYOUT_UNREADABLE


def test_payout_unreadable_order_of_checks():
    """ParseZapRequest's reason first, then payout-unreadable, then the CheckInvoice checks (P3F11P-4)."""
    zr = request(extra=(("lnurl", "x"),))
    assert _reason(snp05.check_payout_invoice, zr, srv=SRV_NO_NOSTR) == snp05.ZapError.PAYOUT_UNREADABLE  # before server-nostr
    assert _reason(snp05.check_payout_invoice, zr, inv=_inv(zr, 1)) == snp05.ZapError.PAYOUT_UNREADABLE  # before the amount
    forged = dataclasses.replace(zr, sig=zr.sig[:-2] + ("00" if zr.sig[-2:] != "00" else "11"))
    assert _reason(snp05.check_payout_invoice, forged) == snp05.ZapError.NOT_SIGNED  # the request's own reason first
    good = request()
    assert _reason(snp05.check_payout_invoice, good) is None
    assert _reason(snp05.check_payout_invoice, good, srv=SRV_NO_NOSTR) == snp05.ZapError.SERVER_NOSTR


def test_builders_always_pass_check_payout_request():
    z = snp05.payout_zap(PAYEE, OF, [snp05.Settles(R[0], 100)], RELAYS, NOW).sign(ISSUER)
    snp05.check_payout_request(z)
    g = snp05.ln_guest_zap("alice@ln.example", SERVER, [snp05.LnPeriod(OF, 0, 3600, 5)], RELAYS, NOW).sign(ISSUER)
    snp05.check_payout_request(g)


# ------------------------------------------------------------------------------------------------ one destination (P3F11-5)


def test_payout_destination_is_the_first_lightning_only():
    assert list(inspect.signature(snp05.payout_destination).parameters) == ["payee", "pay"]  # no zappable fallback
    pay = snp03_pay(CAROL, [("onchain", "bc1qexample"), ("lightning", "a@x.example"), ("lightning", "b@y.example")])
    assert snp05.payout_destination(pk(CAROL).hex(), pay) == "a@x.example"  # never b@y, whatever a@x answers
    assert snp05.payout_destination(pk(CAROL).hex(), snp03_pay(CAROL, [("onchain", "bc1qexample")])) is None  # held


# ------------------------------------------------------------------------------------------------ no bolt11 decoder (P3F11-6)


def test_no_module_imports_a_bolt11_decoder():
    """P3F11-6 (Python): no reading depends on a library's bolt11 decoder — sharenotelib imports none (the Go test swaps
    in a decoder that always fails; Python has nothing to swap)."""
    for p in PKG.rglob("*.py"):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
            for m in names:
                assert not any(x in m.lower() for x in ("bolt11", "lnurl", "lightning", "bech32")), (p.name, m)


def test_receipt_reads_what_a_strict_decoder_refuses():
    """The grammar only: a bolt11 whose node signature is garbage and whose fields a strict decoder would refuse reads
    (P3F10-2), and the receipt's p must still be the request's p."""
    req = request()
    inv = B.invoice("lnbc1u", description_hash=hashlib.sha256(desc_of(req).encode()).digest())
    assert reads(receipt(req, inv=inv))
    t = [["p", "cd" * 32] if x[0] == "p" else x for x in _tags(receipt(req, inv=inv))]
    assert not reads(receipt(req, tags=t))  # receipt p not the request's p


def test_receipt_past_2_53_reads_and_is_placed_created_at_range():
    """P3F11P-1: the receipt's signature check has no created_at bound; judge_payouts places it created-at-range."""
    from sharenotelib import secp256k1
    from sharenotelib.nostr import event_id
    ev = receipt()
    at = 2**53
    eid = event_id(ev.pubkey, at, ev.kind, ev.tags, ev.content)
    raw = Event(ev.pubkey, at, ev.kind, ev.tags, ev.content, eid, secp256k1.sign(SERVER_SK, bytes.fromhex(eid)).hex())
    pz = snp05.read_zap_receipt(raw)
    led = Ledger({R[0]: snp05.ReceiptRef(OF, False, 0, True)}, {0: 100_000})
    [v] = snp05.judge_payouts([pz], led)
    assert not v.ok and isinstance(v.err, snp05.ReceiptError) and v.err.reason == snp05.RECEIPT_CREATED_AT


# ------------------------------------------------------------------------------------------------ sig case (P3F11-2)


def test_auth_struct_forms_before_replay():
    """P3F11-2 (go-sharenote AuthCheck.Verify): an event handed in as a struct with an upper-case sig, id or pubkey is
    auth-invalid bad-sig, checked before the replay window, so a re-cased old event is not reported as a replay."""
    ac = snp07.AuthCheck("https://nsp.example", now=lambda: NOW)
    body = b""
    ev = snp07.auth_event(ALICE, "https://nsp.example", "/sharenote.snp07.v1.Template/ChainInfo", body, NOW)
    key, ref = ac.verify(ev, "/sharenote.snp07.v1.Template/ChainInfo", body)
    assert ref is None and key == pk(ALICE).hex()
    ac.started = NOW + 10  # after a restart: this event predates it
    for bad in (dataclasses.replace(ev, sig=ev.sig.upper()), dataclasses.replace(ev, id=ev.id.upper()),
                dataclasses.replace(ev, pubkey=ev.pubkey.upper())):
        _, ref = ac.verify(bad, "/sharenote.snp07.v1.Template/ChainInfo", body)
        assert ref is not None and ref.code == snp07.CODES.AUTH_INVALID and ref.metadata.get("why") == snp07.WHY_BAD_SIG
    _, ref = ac.verify(ev, "/sharenote.snp07.v1.Template/ChainInfo", body)
    assert ref is not None and ref.code == snp07.CODES.AUTH_REPLAYED  # the lowercase one is the replay


def test_found_upper_case_sig_refused():
    """P3F11-2: one letter of a found event's sig upper-cased (anyone can make that copy: sig is outside the id)."""
    c = next(c for c in json.loads((HERE / "vectors" / "snp08.json").read_text())["cases"] if c["kind"] == "found" and c["expect"]["valid"])
    ev = Event.from_dict(c["event"])
    snp08.Found.from_event(ev)
    i = next(k for k, ch in enumerate(ev.sig) if ch in "abcdef")
    with pytest.raises(snp08.FoundError) as e:
        snp08.Found.from_event(dataclasses.replace(ev, sig=ev.sig[:i] + ev.sig[i].upper() + ev.sig[i + 1:]))
    assert e.value.code == "signature"
