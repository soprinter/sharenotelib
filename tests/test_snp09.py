"""SNP-09: price header, binding, caller proof, service checks 1-10, spent-set, epochs, sessions, MCP."""
import json
import threading

import pytest
from hypothesis import given, settings, strategies as st

from sharenotelib import snp01, snp09
from sharenotelib.snp01 import Record, ZBit
from sharenotelib.snp09 import Call, Epochs, Price, PriceError, PriceHeader, Refusal, Service, Terms

from conftest import ALICE, BOB, NOW, pk, vector

V = vector("snp09.json")
ORIGIN = "https://api.example"
E0 = 1731003600 - 8 * 3600  # epoch 7 ends at the vector's until


def service(**kw):
    args = dict(origin=ORIGIN, prices=[Price("sha256d", ZBit(12))], epochs=Epochs(E0, 3600))
    args.update(kw)
    return Service(**args)


# ------------------------------------------------------------------------------------------------ vectors


def test_price_header_vector():
    h = PriceHeader.parse(V["price_header"])
    assert h.prices == (Price("sha256d", ZBit(12)),) and h.terms == Terms(7, 1731003600, 3600, 16)
    assert h.format() == V["price_header"]
    assert service().price_header(E0 + 7 * 3600 + 5).format() == V["price_header"]


def test_binding_vector():
    b = V["binding"]
    assert snp09.binding(b["origin"], b["epoch"]).hex() == b["hex"]
    assert snp09.serialize_origin(V["origin"]) == V["origin"]


def test_payments_vector_in_order():
    svc = service()
    for c in V["payments"]:
        assert c["size"] == 256
        res = svc.check(c["notes"], c["now_epoch"])
        assert res.status == c["status"], c["case"]
        assert (res.error.value if res.error else None) == c["error"], c["case"]
        if c["status"] == 402:
            assert res.check == c["check"] and res.headers[snp09.ERROR_HEADER] == c["error"], c["case"]
            assert snp09.PRICE_HEADER in res.headers
        else:
            assert c["check"] is None and len(res.spent) == len(c["notes"])


def test_keyed_vector_in_order():
    """SNP-09 §Caller proof, check 9: keyed calls in order on one spent-set (R1-A-08, R1-A-09)."""
    k = V["keyed"]
    h = PriceHeader.parse(k["price_header"])
    assert h.terms.keyed
    svc = service(keyed=True)
    for c in k["calls"]:
        call = Call(c["auth"] or None, c["target"], c["method"], c["now"], bytes.fromhex(c["body"]) if c["body"] is not None else None)
        res = svc.check(c["notes"], 7, call)
        assert (res.status, res.error.value if res.error else None, res.check) == (c["status"], c["error"], c["check"]), c["case"]


class _CountingSessions:
    """A caller-supplied :class:`snp09.SessionStore` with predictable tokens."""

    def __init__(self, seconds):
        self.seconds, self.issued = seconds, {}

    def issue(self, now):
        t = f"t{len(self.issued)}"
        self.issued[t] = now
        return t

    def valid(self, token, now):
        return token in self.issued and now < self.issued[token] + self.seconds


@pytest.mark.parametrize("store", ["memory", "caller"])
def test_sessions_vector_in_order(store):
    """SNP-09 §Sessions: a token covers calls for 600 s, its notes ignored; expired or unknown tokens (R1-A-09)."""
    sv = V["sessions"]
    h = PriceHeader.parse(sv["price_header"])
    sessions = _CountingSessions(h.terms.session) if store == "caller" else None
    svc = service(session=h.terms.session, sessions=sessions)
    tokens = {}
    for i, c in enumerate(sv["calls"]):
        tok = tokens.get(c["token_from"]) if c["token_from"] is not None else c["token"]
        res = svc.handle(c["notes"], c["now"], session_token=tok)
        issued = res.served and res.session is not None and res.session != tok
        covered = res.served and tok is not None and res.session == tok
        assert (res.status, res.error.value if res.error else None, issued, covered) == (c["status"], c["error"], c["issued"], c["covered"]), c["case"]
        if issued:
            tokens[i] = res.session
            assert res.session and all(0x21 <= ord(ch) <= 0x7E for ch in res.session)  # visible ASCII
        if covered:
            assert res.spent == ()


def test_session_store_seconds_must_match():
    with pytest.raises(snp09.SharenoteError):
        service(session=600, sessions=_CountingSessions(60))
    assert service(sessions=_CountingSessions(60)).price_header(E0 + 7 * 3600).terms.session == 60


# ------------------------------------------------------------------------------------------------ price header


@pytest.mark.parametrize(
    "value",
    [
        "",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600",
        "g=sha256d;z=12z00;epoch=07;until=1;period=3600;max=16",
        "g=sha256d;z=12z00;epoch=+7;until=1;period=3600;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=0;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=15",
        "g=sha256d;z=12z00;epoch=4294967296;until=1;period=3600;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=255",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;keyed=yes",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;keyed=0",  # keyed is only 1
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;keyed=2",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;session=0",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;session=4294967296",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;session=18446744073709551616",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;session=060",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;session=" + "9" * 5000,  # refused, not converted
        "g=sha256d;z=12z00;epoch=7;until=9007199254740992;period=3600;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=9007199254740992;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=9007199254740992",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=9007199254740992",
        "g=sha256d;z=12z00;epoch=7;until=" + "1" * 5000 + ";period=3600;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=256,g=scrypt;z=8z00;epoch=7;until=1;period=3600;max=16;size=512",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16,g=scrypt;z=8z00;epoch=7;until=1;period=3600;max=16;session=60",
        "g=sha256d;z=12Z00;epoch=7;until=1;period=3600;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;max=17",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;bare",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16,g=scrypt;z=12z00;epoch=8;until=1;period=3600;max=16",
        "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16,g=sha256d;z=13z00;epoch=7;until=1;period=3600;max=16",
        "g=sha256d-aux;z=12z00;epoch=7;until=1;period=3600;max=16",
        "g=sha256d-aux;z=12z00;epoch=7;until=1;period=3600;max=16;size=2047",
    ],
)
def test_price_header_rejects(value):
    with pytest.raises(PriceError):
        PriceHeader.parse(value)


def test_price_header_http_list_rules():
    lines = [" g = sha256d ; z=12z00;epoch=7;until=10;period=3600;max=16;size=2048;keyed=1;session=60;x-unknown=1 ",
             "g=sha256d-aux;size=2048;z=11z00;max=16;epoch=7;until=10;period=3600;keyed=1;session=60"]
    h = PriceHeader.parse(lines)
    assert [p.g for p in h.prices] == ["sha256d", "sha256d-aux"] and h.terms.keyed and h.terms.session == 60 and h.terms.size == 2048
    assert PriceHeader.parse(h.format()) == h and h.price("sha256d-aux").z == ZBit(11) and h.price("scrypt") is None
    assert PriceHeader.parse(",," + V["price_header"] + ",").prices == (Price("sha256d", ZBit(12)),)
    assert h.terms.record_size == 2048 and Terms(1, 1, 1, 16).record_size == 256


def test_service_fields_compared_after_defaults():
    h = PriceHeader.parse("g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16,g=scrypt;z=8z00;epoch=7;until=1;period=3600;max=16;size=256")
    assert h.terms.size == 256 and len(h.prices) == 2
    # the formatter sends size exactly when it is not 256
    assert "size" not in h.format() and PriceHeader.parse(h.format()) == h
    big = PriceHeader.parse("g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=4096")
    assert big.format() == "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=4096"
    assert "size" not in snp09.mcp_payment_required(ORIGIN, h)["data"]["prices"][0]
    assert snp09.mcp_payment_required(ORIGIN, big)["data"]["prices"][0]["size"] == 4096
    # unknown keys are ignored, even repeated
    assert PriceHeader.parse("g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;x=1;x=2").terms == h.terms


def test_price_vector_edges():
    assert V["price_edges"]
    for c in V["price_edges"]:
        try:
            PriceHeader.parse(c["header"])
            valid = True
        except PriceError:
            valid = False
        assert valid == c["valid"], c["case"]


def test_largest_numbers():
    h = PriceHeader.parse("g=sha256d;z=12z00;epoch=4294967295;until=9007199254740991;period=9007199254740991;"
                          "max=9007199254740991;size=9007199254740991;session=4294967295")
    t = h.terms
    assert (t.until, t.period, t.max, t.size, t.session) == (snp09.MAX_NUMBER,) * 4 + (snp09.MAX_SESSION,)
    assert PriceHeader.parse(h.format()) == h


def test_terms_rules():
    big = 2**53
    for kw in (dict(until=-1), dict(session=-1), dict(session=0), dict(size=255), dict(session=2**32),
               dict(until=big), dict(period=big), dict(max=big), dict(size=big)):
        with pytest.raises(PriceError):
            Terms(**{**dict(epoch=1, until=1, period=1, max=16), **kw})
    with pytest.raises(PriceError):
        PriceHeader((), Terms(1, 1, 1, 16))


# ------------------------------------------------------------------------------------------------ origin, binding, headers


@pytest.mark.parametrize(
    "url, origin",
    [
        ("https://api.example", "https://api.example"),
        ("HTTPS://API.Example/path?q=1", "https://api.example"),
        ("https://api.example:443/x", "https://api.example"),
        ("https://api.example:8443", "https://api.example:8443"),
        ("https://api.example:0443", "https://api.example"),
        ("https://api.example:/x", "https://api.example"),
        ("https://api.example#frag", "https://api.example"),
        ("https://api.example?q=a@b", "https://api.example"),
        ("https://bücher.example", "https://xn--bcher-kva.example"),
        # UTS #46 non-transitional — every SDK maps these identically
        ("https://bücher.example/", "https://xn--bcher-kva.example"),
        ("https://BÜCHER.Example", "https://xn--bcher-kva.example"),
        ("https://faß.de", "https://xn--fa-hia.de"),
        ("https://例え.テスト", "https://xn--r8jz45g.xn--zckzah"),
        ("https://ПРИМЕР.рф:8443", "https://xn--e1afmkfd.xn--p1ai:8443"),
        ("https://a．example", "https://a.example"),
        ("https://ﬁ.example", "https://fi.example"),
        ("https://xn--bcher-kva.example", "https://xn--bcher-kva.example"),
        ("https://aẞb.example", "https://assb.example"),  # Unicode 15.0 maps U+1E9E to "ss"
        ("https://1.example", "https://1.example"),
        ("https://example.0x7g", "https://example.0x7g"),
    ],
)
def test_serialize_origin(url, origin):
    assert snp09.serialize_origin(url) == origin


def test_origin_and_binding_errors():
    for bad in ("ftp://a.example", "http://api.example", "https://", "/relative", "https:api.example",
                "https:/api.example", "mailto:a@b", "::", "https://#x", "https://:443", "https://xn--zz.example",
                "https://a\u200db.example", "https://a:port", "https://127.0.0.1", "https://127.0.0.1:8080",
                "https://127.1", "https://0x7f.1", "https://0X7F.1", "https://2130706433", "https://a.0x",
                "https://a.0x7F", "https://１２７.０.０.１", "https://[::1]", "https://[2001:db8::1]:443/",
                "https://[v1.x]", "https://user@api.example", "https://user:pw@api.example", "https://@api.example",
                "https://b%C3%BCcher.example", "https://api%2eexample", "https://api.example\\x",
                "https://api.example\tx", "https://api .example", "https://api.example/a b", "https://api.example\n",
                "https://api.example\u00a0", "https://api.example/\u3000", "https://api.example:65536",
                "https://api.example:-1", "https://api.example:+443", "https://api.example:1bb", "https://a:b:443",
                "https://api.example:４４３", "https://under_score.example", "https://-lead.example",
                "https://ab--cd.example", "https://☃.example", "https://xn--n3h.example", "https://a..b",
                "https://api.example./", "https://api.example.:443", "https://\U0002EBF0.example",
                "https://xn--8g0n.example", "https://\U000105C0.example", "https://" + "a" * 64 + ".example"):
        with pytest.raises(snp09.SharenoteError):
            snp09.serialize_origin(bad)
    with pytest.raises(ValueError):
        snp09.binding(ORIGIN, 1 << 32)
    with pytest.raises(snp09.SharenoteError):
        service(origin="https://API.example")


def test_payment_header():
    recs = [b"\x01\x02", b"\xab"]
    h = snp09.payment_header(recs)
    assert h == "0102,ab" and snp09.parse_payment_header(h) == ["0102", "ab"]
    assert snp09.parse_payment_header([" 0102 , ", "ab"]) == ["0102", "ab"]


# ------------------------------------------------------------------------------------------------ service checks units


def note(z, epoch=7, ident=ALICE, origin=ORIGIN, alg="sha256d", start=0):
    return snp01.mine(Record(alg, pk(ident), ZBit(z), snp09.binding(origin, epoch)), start=start).encode()


@pytest.fixture(scope="module")
def notes():
    return {k: note(z, start=i << 18) for i, (k, z) in enumerate([("n12", 12), ("a11", 11), ("b11", 11), ("c11", 11), ("d12", 12)])}


def test_heaviest_first_and_partial_record(notes):
    svc = service()
    forged = Record("sha256d", pk(ALICE), ZBit(13), snp09.binding(ORIGIN, 7), b"\0").encode()
    res = svc.check([notes["a11"].hex(), forged.hex(), notes["b11"].hex()], 7)
    # 13z00 (forged) is checked first and fails: nothing passed before it, nothing recorded
    assert (res.error, res.check, res.spent) == (Refusal.PROOF, 10, ())
    forged_small = Record("sha256d", pk(ALICE), ZBit(11), snp09.binding(ORIGIN, 7), b"\0").encode()
    res = svc.check([notes["a11"].hex(), notes["d12"].hex(), forged_small.hex()], 7)
    # 12z00 then 11z00 (header order) pass, then the forged 11z00 fails: the two genuine notes are recorded
    assert res.error is Refusal.PROOF and res.spent == (snp09.spent_key(notes["d12"]), snp09.spent_key(notes["a11"]))
    assert svc.check([notes["d12"].hex()], 7).error is Refusal.SPENT


def test_nothing_recorded_on_checks_1_to_9(notes):
    svc = service()
    assert svc.check([notes["c11"].hex()], 7).error is Refusal.AMOUNT
    assert len(svc.spent) == 0
    assert svc.check([notes["c11"].hex(), notes["c11"].hex()], 7).error is Refusal.DUPLICATE


def test_skip_and_uppercase_fail_proof(notes):
    svc = service()
    unknown = Record("blake3", pk(ALICE), ZBit(12), snp09.binding(ORIGIN, 7)).encode()
    assert svc.check([unknown.hex()], 7).check == 3
    assert svc.check([notes["n12"].hex().upper()], 7).check == 3
    assert svc.check([""], 7).check == 3


def test_mixed_and_unpriced_algorithms(notes):
    svc = service(prices=[Price("sha256d", ZBit(12)), Price("scrypt", ZBit(2))])
    sc = note(2, alg="scrypt")
    assert svc.check([notes["a11"].hex(), sc.hex()], 7).error is Refusal.ALGORITHM
    assert svc.check([sc.hex()], 7).served


def test_epoch_zero_has_no_previous():
    svc = service(prices=[Price("sha256d", ZBit(1))])
    assert svc.check([note(1, epoch=0).hex()], 0).served
    assert svc.check([note(1, epoch=1).hex()], 0).error is Refusal.BINDING  # the next epoch, too early


def test_concurrent_spend_fails_whole_payment(notes):
    class Racy(snp09.MemorySpentSet):
        def add_all(self, keys, epoch):
            return False  # a concurrent call took one of them

    res = service(spent=Racy()).check([notes["n12"].hex()], 7)
    assert (res.error, res.check) == (Refusal.SPENT, 7)


def test_memory_spent_set_atomic_and_prune():
    s = snp09.MemorySpentSet()
    assert s.add_all([b"a", b"b"], 7) and not s.add_all([b"b", b"c"], 8) and b"c" not in s and len(s) == 2
    assert s.contains_any([b"x", b"a"]) and not s.contains_any([b"x"])
    s.add_all([b"c"], 9)
    s.drop_through(7)
    assert len(s) == 1 and b"c" in s
    results = []
    k = [bytes([i]) for i in range(50)]
    ts = [threading.Thread(target=lambda: results.append(s.add_all(k, 10))) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results.count(True) == 1


def test_service_prune():
    svc = service()
    svc.spent.add_all([b"x"], 5)
    svc.prune(7)
    assert len(svc.spent) == 0


# ------------------------------------------------------------------------------------------------ keyed


def test_keyed_caller_proof(notes):
    svc = service(keyed=True)
    assert svc.price_header(NOW).terms.keyed
    rec = note(12, ident=BOB, start=1 << 22)
    recs = [rec]
    auth = snp09.caller_auth(BOB, ORIGIN, "/v1/chat?x=1", "POST", recs, NOW, body=b"{}")
    assert not auth.startswith("Nostr")
    good = Call(auth, "/v1/chat?x=1", "POST", NOW, b"{}")
    assert snp09.check_caller(good, ORIGIN, pk(BOB).hex(), recs)
    for bad in (Call(auth, "/v1/chat", "POST", NOW, b"{}"), Call(auth, "/v1/chat?x=1", "GET", NOW, b"{}"),
                Call(auth, "/v1/chat?x=1", "POST", NOW + 120, b"{}"), Call(auth, "/v1/chat?x=1", "POST", NOW, b"[]"),
                Call(None, "/v1/chat?x=1", "POST", NOW, b"{}"), Call("garbage", "/v1/chat?x=1", "POST", NOW, b"{}")):
        assert not snp09.check_caller(bad, ORIGIN, pk(BOB).hex(), recs)
    assert not snp09.check_caller(good, ORIGIN, pk(ALICE).hex(), recs)  # signed by another identity
    assert not snp09.check_caller(good, ORIGIN, pk(BOB).hex(), [notes["n12"]])  # covers other notes
    no_payload = snp09.caller_auth(BOB, ORIGIN, "/v1/chat?x=1", "POST", recs, NOW)
    assert not snp09.check_caller(Call(no_payload, "/v1/chat?x=1", "POST", NOW, b"{}"), ORIGIN, pk(BOB).hex(), recs)
    # through the service: two identities fail check 9; the right proof is served
    assert svc.check([notes["a11"].hex(), note(11, ident=BOB, start=3 << 22).hex()], 7, good).check == 9
    assert svc.check([rec.hex()], 7, None).check == 9
    assert svc.check([rec.hex()], 7, good).served


# ------------------------------------------------------------------------------------------------ epochs, sessions, handle


def test_epochs():
    e = Epochs(1000, 100)
    assert e.current(1000) == 0 and e.current(1099) == 0 and e.current(1100) == 1 and e.until(1) == 1200
    assert e.current(5000) == 40 and e.current(1100) == 40  # the clock stepped back: the epoch holds
    assert e.advertised(1100) == (40, e.until(40))
    e.lost_entries(40)
    assert e.refusing(5000) and e.advertised(5000) == (42, 1000 + 43 * 100)
    assert e.refusing(1000 + 41 * 100)
    assert not e.refusing(1000 + 42 * 100) and e.recovering_from is None
    with pytest.raises(ValueError):
        Epochs(0, 0)


def test_epoch_schedule_validated():
    for e0, period in [(-1, 3600), (E0, 0), (E0, -3600), (2**53 - 3600, 3600), (0, 2**53), (1.5, 3600), (E0, 3600.0), (True, 1)]:
        assert not snp09.valid_schedule(e0, period), (e0, period)
        with pytest.raises(snp09.EpochScheduleError):
            Epochs(e0, period)
    assert snp09.valid_schedule(2**53 - 1 - 3600, 3600) and snp09.valid_schedule(0, 2**53 - 1)
    for highest in (-1, 2**32):
        with pytest.raises(snp09.EpochRangeError):
            Epochs(E0, 3600, highest=highest)
    with pytest.raises(snp09.EpochRangeError):
        Epochs(0, 1, recovering_from=2**32 - 2)
    assert Epochs(0, 1, recovering_from=2**32 - 3).advertised(0) == (2**32 - 1, 2**32)


def test_epoch_range_refused_where_advertised():
    assert Epochs(2**52 - 1, 2**20).until(2**32 - 1) == 2**53 - 1
    e = Epochs(2**52, 2**20)
    assert e.until(2**32 - 2) == 2**53 - 2**20
    for bad in (2**32 - 1, 2**32, -1):
        with pytest.raises(snp09.EpochRangeError):
            e.until(bad)
    # the clock: refused, and nothing changes
    c = Epochs(0, 1)
    assert c.advertised(2**32 - 2) == (2**32 - 2, 2**32 - 1)
    for call in (c.current, c.advertised, c.refusing):
        with pytest.raises(snp09.EpochRangeError):
            call(2**32)
    assert c.highest == 2**32 - 2
    # recovery: h + 2 must be advertisable, else nothing is recorded
    for h in (2**32 - 2, 2**32 - 1):
        with pytest.raises(snp09.EpochRangeError):
            c.lost_entries(h)
    assert c.recovering_from is None and not c.refusing(2**32 - 2)
    with pytest.raises(snp09.EpochRangeError):
        e.lost_entries(2**32 - 3)
    e.lost_entries(2**32 - 4)
    assert e.advertised(2**52) == (2**32 - 2, 2**53 - 2**20) and e.refusing(2**52) and e.highest == 0
    with pytest.raises(snp09.EpochRangeError):
        Epochs(2**52, 2**20).advertised(2**53 - 2**20)


def test_service_without_an_epoch_has_no_price():
    svc = service(epochs=Epochs(0, 1), session=600)
    with pytest.raises(snp09.EpochRangeError):
        svc.price_header(2**32)
    tok = svc.handle([note(12, epoch=2**32 - 1, start=11 << 20).hex()], 2**32 - 1).session
    n = note(12, epoch=2**32 - 1, start=12 << 20).hex()
    for notes, token in (([], None), ([n], None), ([], "nope"), ([n], "nope")):
        res = svc.handle(notes, 2**32, session_token=token)
        assert res == snp09.Result(snp09.NO_PRICE_STATUS) and res.headers == {}, (notes, token)
    assert svc.handle([n], 2**32, session_token=tok).served  # a session already bought stays served
    assert svc.handle([n], 2**32 + 600, session_token=tok).status == 503  # once expired, no price
    assert not svc.spent.contains_any([snp09.spent_key(bytes.fromhex(n))])
    assert svc.epochs.highest == 2**32 - 1


def test_no_price_vector():
    np = V["no_price"]
    assert np["status"] == snp09.NO_PRICE_STATUS and snp09.mcp_no_price() == np["mcp"]
    with pytest.raises(snp09.NoPriceError):
        snp09.parse_mcp_payment_required(json.dumps(np["mcp"]))
    pr = np["price"]
    svc = Service(V["origin"], [Price(pr["g"], ZBit.parse(pr["z"]))], Epochs(np["e0"], np["period"]), pr["max"])
    assert np["calls"]
    for c in np["calls"]:
        res = svc.handle(c["notes"], c["now"])
        assert res.status == c["status"], c["case"]
        assert res.headers.get(snp09.PRICE_HEADER) == c["price_header"], c["case"]


def test_schedule_vector_edges():
    assert V["schedule_edges"]
    for c in V["schedule_edges"]:
        assert snp09.valid_schedule(c["e0"], c["period"]) == c["valid"], c["case"]
        if not c["valid"]:
            with pytest.raises(snp09.EpochScheduleError):
                Epochs(c["e0"], c["period"])
            continue
        e = Epochs(c["e0"], c["period"])
        if "epoch" in c:
            if c["until"] is None:
                with pytest.raises(snp09.EpochRangeError):
                    e.until(c["epoch"])
            else:
                assert e.until(c["epoch"]) == c["until"], c["case"]
            continue
        try:
            if "recover" in c:
                e.lost_entries(c["recover"])
            got = e.advertised(c["now"])
        except snp09.EpochRangeError:
            assert c["advertised"] is None, c["case"]
            continue
        a = c["advertised"]
        assert a is not None and got == (a["epoch"], a["until"]) and e.refusing(c["now"]) is not a["accepting"], c["case"]


def test_handle_recovery_refuses_with_binding():
    svc = service()
    now = E0 + 7 * 3600 + 1
    n = note(12, epoch=7, start=5 << 20)
    svc.epochs.lost_entries(7)
    res = svc.handle([n.hex()], now)
    assert res.error is Refusal.BINDING and res.check == 4 and "epoch=9;until=%d" % (E0 + 10 * 3600) in res.headers[snp09.PRICE_HEADER]
    # refused at check 4: checks 1-3 answer first, and a note bound to the advertised epoch is refused too
    assert (svc.handle([n.hex()] * 17, now).error, svc.handle([n.hex()] * 17, now).check) == (Refusal.COUNT, 1)
    assert svc.handle(["zz"], now).check == 3
    assert svc.handle([note(12, epoch=9, start=7 << 20).hex()], now).check == 4
    assert not svc.spent.contains_any([snp09.spent_key(n)])
    later = E0 + 9 * 3600 + 1
    assert svc.handle([note(12, epoch=9, start=6 << 20).hex()], later).served
    assert svc.handle([n.hex()], later).error is Refusal.BINDING  # epoch 7 notes are void


def test_handle_unpaid_and_sessions():
    svc = service(session=600)
    now = E0 + 7 * 3600
    unpaid = svc.handle([], now)
    assert unpaid.status == 402 and unpaid.error is None and "session=600" in unpaid.headers[snp09.PRICE_HEADER]
    assert svc.handle([], now, session_token="nope").error is Refusal.SESSION
    n = note(12, start=7 << 20)
    paid = svc.handle([n.hex()], now)
    tok = paid.session
    assert paid.served and tok and paid.headers[snp09.SESSION_HEADER] == tok and all(33 <= ord(c) <= 126 for c in tok)
    other = note(12, start=8 << 20)
    covered = svc.handle([other.hex()], now + 10, session_token=tok)
    assert covered.served and covered.spent == () and snp09.spent_key(other) not in svc.spent  # ignored, not spent
    expired = svc.handle([other.hex()], now + 600, session_token=tok)
    assert expired.served and expired.spent  # expired token: the notes go through the checks
    assert service().handle([note(12, start=9 << 20).hex()], now).session is None


def test_session_bounds():
    longest = service(session=snp09.MAX_SESSION)
    now = E0 + 7 * 3600
    tok = longest.handle([note(12, start=10 << 20).hex()], now).session
    assert longest.sessions is not None and tok is not None
    assert longest.sessions.valid(tok, now + snp09.MAX_SESSION - 1) and not longest.sessions.valid(tok, now + snp09.MAX_SESSION)
    for bad in (0, 2**32):
        with pytest.raises(PriceError):
            service(session=bad)
        with pytest.raises(PriceError):
            snp09.Sessions(bad)


# ------------------------------------------------------------------------------------------------ MCP


def test_mcp_error_and_parse():
    h = PriceHeader.parse(V["price_header"])
    err = snp09.mcp_payment_required(ORIGIN, h)
    assert err == {"code": 402, "message": "Payment Required", "data": {"origin": ORIGIN, "prices": [
        {"g": "sha256d", "z": "12z00", "epoch": 7, "until": 1731003600, "period": 3600, "max": 16}]}}
    origin, back, e = snp09.parse_mcp_payment_required(json.dumps(err))
    assert (origin, back, e) == (ORIGIN, h, None)
    assert snp09.parse_mcp_payment_required(json.dumps(err).encode()) == (ORIGIN, h, None)
    keyed = PriceHeader(h.prices, Terms(7, 1, 3600, 16, 512, True, 60))
    err2 = snp09.mcp_payment_required(ORIGIN, keyed, Refusal.SPENT)
    assert err2["data"]["error"] == "spent" and err2["data"]["prices"][0]["size"] == 512
    assert "keyed" not in err2["data"]["prices"][0] and "session" not in err2["data"]["prices"][0]
    assert snp09.parse_mcp_payment_required(json.dumps(err2))[2] is Refusal.SPENT
    for bad in ({"code": 400}, {"code": 402, "data": {"prices": []}}, {"code": 402, "data": {"origin": ORIGIN, "prices": [{"g": 1, "z": "1z00"}]}},
                {"code": 402, "data": {"origin": ORIGIN, "prices": [{"g": "sha256d", "z": "1z00", "epoch": "7"}]}},
                {"code": 402, "data": {"origin": ORIGIN, "error": "weird", "prices": err["data"]["prices"]}},
                {"code": 402, "data": {"origin": ORIGIN, "error": None, "prices": err["data"]["prices"]}},
                {"code": 402, "data": {"origin": ORIGIN, "prices": [{**err["data"]["prices"][0], "g": "sha256d;x=1"}]}},
                {"code": 402, "data": {"origin": ORIGIN, "prices": [{**err["data"]["prices"][0], "g": "SHA256D"}]}},
                {"code": 402, "data": {"origin": ORIGIN, "prices": [{**err["data"]["prices"][0], "z": "12z00 "}]}}):
        with pytest.raises(PriceError):
            snp09.parse_mcp_payment_required(json.dumps(bad))


def test_mcp_numbers_as_written():
    """SNP-09 §MCP: the error's numbers, code included, count only as JSON integers in digits."""
    price = '{"g": "sha256d", "z": "12z00", "epoch": 7, "until": 1731003600, "period": 3600, "max": 16}'
    err = lambda code="402", p=price: f'{{"code": {code}, "message": "Payment Required", "data": {{"origin": "{ORIGIN}", "prices": [{p}]}}}}'
    h = PriceHeader.parse(V["price_header"])
    assert snp09.parse_mcp_payment_required(err(" 402 ")) == (ORIGIN, h, None)
    for code in ("402.0", "4.02e2", "-402", '"402"', "NaN"):
        with pytest.raises(PriceError):
            snp09.parse_mcp_payment_required(err(code))
    for frm, to in (('"epoch": 7', '"epoch": 7.0'), ('"epoch": 7', '"epoch": 7e0'), ('"epoch": 7', '"epoch": -0'),
                    ('"epoch": 7', '"epoch": null'), ('"epoch": 7,', ""), ('"epoch"', '"EPOCH"'),
                    ('"until": 1731003600', '"until": 1.7310036e9'), ('"max": 16', '"max": 16.0'),
                    ('"max": 16', '"max": 16, "size": 0'), ('"max": 16', '"max": 16, "size": 2048.0'),
                    ('"max": 16', '"max": 16, "size": null'), ('"max": 16', '"max": Infinity')):
        with pytest.raises(PriceError):
            snp09.parse_mcp_payment_required(err(p=price.replace(frm, to)))
    assert snp09.parse_mcp_payment_required(err(p=price.replace('"max": 16', '"max": 16, "size": 256, "session": 1.5')))[1] == h
    for bad in ("[402]", "not json", "[" * 100000):
        with pytest.raises(PriceError):
            snp09.parse_mcp_payment_required(bad)


def test_mcp_errors_vector():
    assert V["mcp_errors"]
    for c in V["mcp_errors"]:
        try:
            _, h, e = snp09.parse_mcp_payment_required(c["json"])
            got = (False, h.format(), e.value if e else None)
        except snp09.NoPriceError:
            got = (True, None, None)
        except PriceError:
            got = (False, None, None)
        assert got == (c["no_price"], c["price_header"], c["error"]), c["case"]


def test_header_g_is_an_algorithm_id():
    for g in ("", "SHA256D", "a=b", "sha256d\x7f"):
        with pytest.raises(PriceError):
            PriceHeader.parse(f"g={g};z=12z00;epoch=7;until=1;period=1;max=16")


def test_mcp_no_price():
    assert snp09.mcp_no_price() == {"code": 503, "message": "Service Unavailable"}
    for e in (json.dumps(snp09.mcp_no_price()), '{"code": 503, "message": "x", "data": {"prices": "x"}}', '{"code" :\n 503 }'):
        with pytest.raises(snp09.NoPriceError):
            snp09.parse_mcp_payment_required(e)
    for e in ('{"code": "503"}', '{"code": 500}', '{"message": "Service Unavailable"}', '{"code": true}', '{"code": 503.0}',
              '{"code": 5.03e2}', '{"code": -503}', '{"code": "503 "}', '{"code": NaN}', "503", "null"):
        with pytest.raises(PriceError) as exc:
            snp09.parse_mcp_payment_required(e)
        assert not isinstance(exc.value, snp09.NoPriceError), e


def test_mcp_notes_and_origin_rule():
    assert snp09.mcp_notes({"_meta": {"sharenote": ["ab"]}}) == ["ab"] and snp09.mcp_notes({}) == []
    with pytest.raises(snp09.SharenoteError):
        snp09.mcp_notes({"_meta": {"sharenote": "ab"}})
    assert snp09.mcp_may_pay("https://API.example/", ORIGIN)
    assert not snp09.mcp_may_pay(None, ORIGIN) and not snp09.mcp_may_pay("https://evil.example", ORIGIN)


@settings(max_examples=200)
@given(st.text(alphabet="gz=;,0123456789abcdehmnpstuxyikrvl -", max_size=80))
def test_price_header_fuzz(s):
    try:
        h = PriceHeader.parse(s)
    except PriceError:
        return
    assert PriceHeader.parse(h.format()) == h


def test_check_without_notes_is_unpaid():
    svc = service()
    res = svc.check([], 7)
    assert res.status == 402 and res.error is None and res.check is None
    assert snp09.ERROR_HEADER not in res.headers and snp09.PRICE_HEADER in res.headers

