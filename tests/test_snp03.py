"""SNP-03: provider, NSP and pay announcements — vectors, every rule, lookup."""
import pytest

from sharenotelib import snp03
from sharenotelib.nostr import Event, sign_event
from sharenotelib.snp01 import ZBit
from sharenotelib.snp03 import AnnouncementError, Destination, Nsp, Pay, Price, Provider

from conftest import ALICE, BOB, NOW, PROVIDER, SERVICE, pk, vector

V = vector("snp03.json")
GEN = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"


def ev(k):
    return Event.from_dict(V[k])


def legacy_nsp(e: Event) -> bool:
    """An NSP announcement of the snps vector file written before SNP-03 terms became NspTerms protojson: its content
    is not a JSON object. It is not valid now; withdrawal and expiration are read from its tags alone."""
    return e.kind == snp03.NSP_KIND and not e.content.strip().startswith("{")


def _legacy_nsp_parse(e: Event):
    """Parse a legacy NSP: refused for its content (or its expiration); returns an object with is_expired."""
    with pytest.raises(AnnouncementError, match="content is NspTerms|expiration"):
        Nsp.from_event(e)
    at = snp03.expiration(e)

    class _Exp:
        def is_expired(self, now):
            return at is not None and now >= at

    return _Exp()


# ------------------------------------------------------------------------------------------------ vectors


def test_provider_vector():
    p = Provider.from_event(ev("provider"))
    assert (p.d, p.max_notes) == ("main", 100) and not hasattr(p, "url")
    assert p.algorithms == (("sha256d", ZBit(24)),) and p.largest("sha256d") == ZBit(24) and p.largest("scrypt") is None
    assert p.price("sha256d") == Price(1, "sat", "sha256d", ZBit(16)) and p.price("scrypt") is None
    assert p.address == V["addresses"]["provider"] == snp03.address(ev("provider"))
    assert p.meta.event_id == V["provider"]["id"]
    assert p.to_event(PROVIDER, NOW).to_dict() | {"sig": None} == V["provider"] | {"sig": None}


def test_nsp_vector():
    # NspTerms content (snps 96d071e on): both groups usable by a v1 reader; a file of snps before that carries a
    # legacy NSP announcement, not valid now.
    if legacy_nsp(ev("nsp")):
        with pytest.raises(AnnouncementError, match="content is NspTerms"):
            Nsp.from_event(ev("nsp"))
    else:
        n = Nsp.from_event(ev("nsp"))
        assert n.usable_groups() == ["scrypt-main", "other"] and n.address == V["addresses"]["nsp"]
    assert snp03.address(ev("nsp")) == V["addresses"]["nsp"]


@pytest.mark.parametrize("k", ["pay", "pay_lightning"])
def test_pay_vectors(k):
    p = Pay.from_event(ev(k))
    assert p.address == V["addresses"][k]
    assert p.destinations == (Destination("lightning", "alice@ln.example"),) and p.relays == ("wss://alice.example",)
    assert p.is_lightning is (k == "pay_lightning")
    assert p.to_event(ALICE, NOW).id == V[k]["id"]
    if k == "pay":
        assert p.d == GEN and p.min == (100, "sat")


# ------------------------------------------------------------------------------------------------ rules


def signed(sk, kind, tags, content=""):
    return sign_event(sk, kind, tags, content, NOW)


PROV = [["d", "main"], ["g", "sha256d", "24z00"], ["max", "100"]]


@pytest.mark.parametrize(
    "tags, msg",
    [
        (PROV[1:], "exactly one d"),
        (PROV + [["d", "x"]], "exactly one d"),
        (PROV + [["url", "https://prov.example"]], "no url"),
        (PROV + [["url", ""]], "no url"),
        (PROV + [["url"]], "no url"),
        (PROV[:1] + PROV[2:], "at least 1 g"),
        (PROV[:1] + [["g", "sha256d"]] + PROV[2:], "needs 2"),
        (PROV[:1] + [["g", "sha256d", "24Z00"]] + PROV[2:], "canonical"),
        (PROV[:1] + [["g", "blake3", "24z00"]] + PROV[2:], "registry"),
        (PROV[:2], "exactly one max"),
        (PROV[:2] + [["max", "010"]], "max is decimal"),
        (PROV[:2] + [["max", "-1"]], "max is decimal"),
        (PROV[:2] + [["max", "0"]], "at least 1"),
        (PROV + [["price", "1", "sat", "scrypt", "16z00"]], "no g tag lists"),
        (PROV + [["price", "1", "sat", "sha256d"]], "needs 4"),
        (PROV + [["price", "x", "sat", "sha256d", "16z00"]], "amount"),
        (PROV + [["price", "1", "sat", "sha256d", "16z00"], ["price", "2", "sat", "sha256d", "17z00"]], "one price per algorithm"),
        (PROV + [["price", "1", "", "sha256d", "16z00"]], "unit"),
        (PROV + [["price", "1", "sat", "blake3", "16z00"]], "registry"),
    ],
)
def test_provider_rules(tags, msg):
    with pytest.raises(AnnouncementError, match=msg):
        Provider.from_event(signed(PROVIDER, 31724, tags))


def test_provider_url_vectors():
    """SNP-03 §Provider: a provider has no url; one with a url tag is not valid. Other kinds keep theirs."""
    assert V["provider_url"]
    for c in V["provider_url"]:
        e = Event.from_dict(c["announcement"])
        if legacy_nsp(e):
            _legacy_nsp_parse(e)
            continue
        parse = Provider.from_event if e.kind == snp03.PROVIDER_KIND else Nsp.from_event
        try:
            parse(e)
            got = True
        except AnnouncementError:
            got = False
        assert got is c["valid"], c["case"]


@pytest.mark.parametrize("c", V["tag_edges"], ids=lambda c: c["case"])
def test_tag_edges(c):
    """SNP-03 tag rules at their edges: numbers, one g per algorithm, horizon, fee, min (R1-A-01, -02, -20)."""
    e = Event.from_dict(c["announcement"])
    if legacy_nsp(e):
        with pytest.raises(AnnouncementError, match="content is NspTerms"):
            Nsp.from_event(e)
        return
    parse = {snp03.PROVIDER_KIND: Provider.from_event, snp03.NSP_KIND: Nsp.from_event, snp03.PAY_KIND: Pay.from_event}[e.kind]
    try:
        parse(e)
        got = True
    except AnnouncementError:
        got = False
    assert got is c["valid"], c["case"]


def test_provider_horizon_and_duplicate_g():
    p = Provider.from_event(ev("provider"))
    assert p.horizon is None and p.effective_horizon == 86400
    h = Provider("main", (("sha256d", ZBit(24)),), 100, horizon=600)
    assert h.effective_horizon == 600 and ["horizon", "600"] in h.tags()
    assert Provider.from_event(h.to_event(PROVIDER, NOW)).horizon == 600
    for bad in (0, 2**53):
        with pytest.raises(AnnouncementError):
            Provider("main", (("sha256d", ZBit(24)),), 100, horizon=bad)
    with pytest.raises(AnnouncementError):
        Provider("main", (("sha256d", ZBit(24)), ("sha256d", ZBit(20))), 100)
    with pytest.raises(AnnouncementError):
        Provider("main", (("sha256d", ZBit(24)),), 2**53)


def test_provider_builds_no_url():
    p = Provider("main", (("sha256d", ZBit(24)),), 100)
    assert [t[0] for t in p.to_event(PROVIDER, NOW).tags] == ["d", "g", "max"]
    assert Provider.from_event(p.to_event(PROVIDER, NOW)) == p


def test_provider_extra_tags_ignored_and_aux_allowed():
    p = Provider.from_event(signed(PROVIDER, 31724, PROV + [["t", "x"], ["g", "scrypt-aux", "12z00"]], "desc"))
    assert p.largest("scrypt-aux") == ZBit(12) and p.content == "desc"


def test_signature_and_kind_checked():
    e = ev("provider")
    with pytest.raises(AnnouncementError, match="signature"):
        Provider.from_event(Event(e.pubkey, e.created_at, e.kind, e.tags, "changed", e.id, e.sig))
    with pytest.raises(AnnouncementError, match="kind"):
        Nsp.from_event(e)


def test_provider_builder_rules():
    with pytest.raises(AnnouncementError):
        Provider("main", (), 1)
    with pytest.raises(AnnouncementError):
        Provider("main", (("SHA", ZBit(1)),), 1)
    with pytest.raises(AnnouncementError):
        Provider("main", (("sha256d", "1z00"),), 1)
    with pytest.raises(AnnouncementError):
        Provider("main", (("sha256d", ZBit(1)),), -1)
    with pytest.raises(AnnouncementError, match="at least 1"):
        Provider("main", (("sha256d", ZBit(1)),), 0)
    with pytest.raises(AnnouncementError, match="no g tag lists"):
        Provider("main", (("sha256d", ZBit(1)),), 1, (Price(1, "sat", "scrypt", ZBit(1)),))
    with pytest.raises(AnnouncementError):
        Price(-1, "sat", "sha256d", ZBit(1))
    with pytest.raises(AnnouncementError, match="author"):
        Provider("main", (("sha256d", ZBit(1)),), 1).address


PAY = [["d", GEN], ["pay", "lightning", "alice@ln.example"]]


@pytest.mark.parametrize(
    "tags, msg",
    [
        (PAY[1:], "exactly one d"),
        ([["d", "bitcoin"]] + PAY[1:], "genesis id or lightning"),
        (PAY[:1], "at least 1 pay"),
        (PAY[:1] + [["pay", "lightning"]], "needs 2"),
        (PAY[:1] + [["pay", "", "x"]], "method is not empty"),
        (PAY[:1] + [["pay", "lightning", "nostr+walletconnect://abc?relay=wss://r&secret=1"]], "secret"),
        (PAY[:1] + [["pay", "lightning", "x?Secret=1"]], "secret"),
        (PAY[:1] + [["pay", "onchain", "NOSTR+WalletConnect:abc"]], "secret"),  # a secret under any method
        (PAY[:1] + [["pay", "paypal", "x?a=1&secret=2"]], "secret"),
        (PAY[:1] + [["pay", "onchain", ""]], "destination is not empty"),
        (PAY + [["min", "1", "sat"], ["min", "2", "sat"]], "at most one min"),
        (PAY + [["min", "1"]], "min is a decimal"),
        (PAY + [["min", "1.5", "sat"]], "min is a decimal"),
        (PAY + [["relay", "https://r.example"]], "wss"),
    ],
)
def test_pay_rules(tags, msg):
    with pytest.raises(AnnouncementError, match=msg):
        Pay.from_event(signed(ALICE, 31726, tags))


def test_pay_content_is_a_description():
    p = Pay.from_event(signed(ALICE, 31726, PAY, "tips welcome"))
    assert p.content == "tips welcome"
    again = Pay.from_event(p.to_event(ALICE, NOW))
    assert again == p and again.content == "tips welcome"
    assert Pay.from_event(signed(ALICE, 31726, PAY)).content == ""


def test_pay_other_methods_skipped():
    """G-4: a method other than lightning is kept and skipped, not refused; with no lightning destination the
    announcement is valid and pays nothing."""
    for tags in (PAY[:1] + [["pay", "paypal", "x"]], [["d", "lightning"], ["pay", "onchain", "bc1qxyz"]]):
        p = Pay.from_event(signed(ALICE, 31726, tags))
        assert p.lightning() is None
    p = Pay.from_event(signed(ALICE, 31726, PAY[:1] + [["pay", "onchain", "a"], ["pay", "lightning", "x@y.example"]]))
    assert p.lightning() == Destination("lightning", "x@y.example") and p.meta.event_id


def test_lightning_address():
    assert snp03.is_lightning_address("alice@ln.example") and snp03.is_lightning_address("a.b+c_d-e@x.y.example")
    for bad in ("alice", "Alice@ln.example", "alice@LN.example", "@ln.example", "a@example", "a@-x.example",
                "a@x-.example", "a@x..example", "a@" + "x" * 64 + ".example", "a@b@c.example", "a@xn--bcher-kva.example\u200b",
                "a@b.example ", 5, None, b"a@b.example", "\uff41@b.example", "a@\u0430.example", "a" * 311 + "@b.example"):
        assert not snp03.is_lightning_address(bad), bad
    assert snp03.is_lightning_address("a@xn--bcher-kva.example")
    assert snp03.is_lightning_address("a" * 308 + "@b.example") and snp03.is_lightning_address("a" * 310 + "@b.example") and not snp03.is_lightning_address("a" * 310 + "@bb.example")


def test_url_helpers():
    assert snp03.is_https_url("https://a.example/path") and not snp03.is_https_url("https://a.example/path/")
    assert not snp03.is_https_url("https://a b.example") and not snp03.is_https_url(None)
    assert snp03.is_relay_url("wss://r.example") and not snp03.is_relay_url("ws://r.example") and not snp03.is_relay_url("wss://")
    assert snp03.is_relay_url("wss://r.example/x") and not snp03.is_relay_url("WSS://r.example") and not snp03.is_relay_url("wss://u@r.example")
    assert not snp03.is_https_url("HTTPS://a.example") and not snp03.is_https_url("https://u:p@a.example")
    assert snp03.is_decimal("0") and not snp03.is_decimal("00") and not snp03.is_decimal("+1")


# ------------------------------------------------------------------------------------------------ lookup


def pay(sk, d, dests, at=NOW):
    return Pay.from_event(Pay(d, dests).to_event(sk, at))


def pay_event(sk, d, dests, at=NOW):
    return Pay(d, dests).to_event(sk, at)


def test_choose_destination_order():
    a = pk(ALICE).hex()
    ln = pay_event(ALICE, "lightning", [Destination("lightning", "alice@ln.example")])
    chain = pay_event(ALICE, GEN, [Destination("onchain", "addr1"), Destination("lightning", "chain@ln.example")])
    other = pay_event(BOB, "lightning", [Destination("lightning", "bob@ln.example")])
    evs = [ln, chain, other]
    assert snp03.choose_destination(evs, a, {"onchain", "lightning"}, GEN)[1] == Destination("onchain", "addr1")
    assert snp03.choose_destination(evs, a, {"lightning"}, GEN)[1] == Destination("lightning", "chain@ln.example")
    assert snp03.choose_destination(evs, a, {"lightning"})[1] == Destination("lightning", "alice@ln.example")
    assert snp03.choose_destination([chain], a, {"lightning"}) is None  # not tied to a chain: lightning only
    assert snp03.choose_destination(evs, a, {"onchain"}) is None
    assert snp03.choose_destination([other], a, {"lightning"}) is None  # only the identity's own announcements


def test_invalid_newest_version_voids_the_address():
    """R2-A-06: an invalid newest version leaves its address with no announcement; the older one is not paid."""
    a = pk(ALICE).hex()
    old = pay_event(ALICE, "lightning", [Destination("lightning", "old@ln.example")], NOW)
    broken = sign_event(ALICE, 31726, [["d", "lightning"], ["pay", "lightning", "new@ln.example"], ["min", "1", "sat"], ["min", "2", "sat"]], "", NOW + 1)
    assert snp03.choose_destination([old, broken], a, {"lightning"}) is None
    assert snp03.newest_version([old, broken], f"31726:{a}:lightning") == broken
    with pytest.raises(snp03.AnnouncementError):
        snp03.current_announcement([old, broken], f"31726:{a}:lightning")
    chain = pay_event(ALICE, GEN, [Destination("onchain", "addr1")], NOW)
    assert snp03.choose_destination([old, broken, chain], a, {"onchain", "lightning"}, GEN)[1] == Destination("onchain", "addr1")


def test_vector_versions_and_min():
    v = vector("snp03.json")
    assert v["versions"] and v["min_payments"]
    for c in v["versions"]:
        evs = [Event.from_dict(e) for e in c["events"]]
        new = snp03.newest_version(evs, c["address"])
        assert (new.id if new else None) == c["newest"], c["case"]
        try:
            ok = snp03.current_announcement(evs, c["address"]) is not None
        except snp03.AnnouncementError:
            ok = False
        assert ok == c["valid"], c["case"]
    for c in v["min_payments"]:
        p = Pay.from_event(Event.from_dict(c["announcement"]))
        assert p.due(int(c["payment"][0]), c["payment"][1]).value == c["expect"], c["case"]
    assert Pay("lightning", [Destination("lightning", "a@b.example")], (1, "sat")).due(-1, "sat") is snp03.Due.NONE


def test_latest_version_wins():
    a = pk(ALICE).hex()
    old = pay(ALICE, "lightning", [Destination("lightning", "old@ln.example")], NOW)
    new = pay(ALICE, "lightning", [Destination("lightning", "new@ln.example")], NOW + 1)
    assert snp03.latest([new, old]) == [new] and snp03.latest([old, new]) == [new]
    assert snp03.choose_destination([old.to_event(ALICE, NOW), new.to_event(ALICE, NOW + 1)], a, {"lightning"})[1].destination == "new@ln.example"
    t1 = pay(ALICE, "lightning", [Destination("lightning", "x@ln.example")], NOW + 5)
    t2 = pay(ALICE, "lightning", [Destination("lightning", "y@ln.example")], NOW + 5)
    lowest = min((t1, t2), key=lambda p: p.meta.event_id)
    assert snp03.latest([t1, t2]) == [lowest] and snp03.latest([t2, t1]) == [lowest]


def test_filters():
    assert snp03.provider_filter("sha256d") == {"kinds": [31724], "#g": ["sha256d"]}
    assert snp03.nsp_filter(GEN) == {"kinds": [31725], "#c": [GEN]}
    assert snp03.pay_filter("aa", GEN) == {"kinds": [31726], "authors": ["aa"], "#d": [GEN, "lightning"]}
    assert snp03.pay_filter("aa") == {"kinds": [31726], "authors": ["aa"], "#d": ["lightning"]}
    with pytest.raises(AnnouncementError):
        snp03.address(sign_event(ALICE, 31726, [], "", NOW))


# ------------------------------------------------------------------------------------------------ withdrawal, expiration

_PARSE = {31724: Provider.from_event, 31725: lambda e: _legacy_nsp_parse(e) if legacy_nsp(e) else Nsp.from_event(e), 31726: Pay.from_event}


@pytest.mark.parametrize("c", V["withdrawal"], ids=lambda c: c["case"])
def test_withdrawal_vectors(c):
    e = Event.from_dict(c["announcement"])
    dels = [Event.from_dict(d) for d in c["deletions"]]
    a = _PARSE[e.kind](e)
    assert snp03.is_withdrawn(e, dels) is c["withdrawn"]
    assert a.is_expired(c["now"]) is c["expired"]
    assert snp03.is_live(e, dels, c["now"]) is (not c["withdrawn"] and not c["expired"])


@pytest.mark.parametrize("c", V["expiration_edges"], ids=lambda c: c["case"])
def test_expiration_edges(c):
    e = Event.from_dict(c["announcement"])
    if c["valid"]:
        _PARSE[e.kind](e)
        snp03.expiration(e)
    else:
        if not legacy_nsp(e):
            with pytest.raises(AnnouncementError, match="expiration"):
                _PARSE[e.kind](e)
        with pytest.raises(AnnouncementError):
            snp03.expiration(e)


def _addr(kind, sk, d="main"):
    return f"{kind}:{pk(sk).hex()}:{d}"


def test_withdrawal_round_trip():
    nsp = V["addresses"]["nsp"]
    w = snp03.Withdrawal((nsp, _addr(31725, SERVICE, "other"), _addr(31724, SERVICE)), "closed")
    e = w.to_event(SERVICE, NOW + 10)
    assert e.kind == snp03.DELETION_KIND
    assert [list(t) for t in e.tags] == [["a", nsp], ["a", _addr(31725, SERVICE, "other")], ["a", _addr(31724, SERVICE)], ["k", "31725"], ["k", "31724"]]
    back = snp03.Withdrawal.from_event(e)
    assert back.addresses == w.addresses and back.content == "closed" and back.meta.pubkey == pk(SERVICE).hex()
    assert back.withdraws(nsp, NOW) and back.withdraws(nsp, NOW + 10) and not back.withdraws(nsp, NOW + 11)
    assert not w.withdraws(nsp, NOW)  # not parsed from an event: no created_at
    assert snp03.is_withdrawn(ev("nsp"), [e]) and not snp03.is_live(ev("nsp"), [e], NOW)
    assert snp03.is_announcement_kind(31726) and not snp03.is_announcement_kind(30023)


def test_withdrawal_ignores():
    nsp = V["addresses"]["nsp"]
    e = sign_event(SERVICE, 5, [["a", nsp]], "", NOW + 10)
    tampered = Event(e.pubkey, e.created_at, e.kind, e.tags, e.content, e.id, ("1" if e.sig[0] == "0" else "0") + e.sig[1:])
    with pytest.raises(AnnouncementError):
        snp03.Withdrawal.from_event(tampered)
    assert not snp03.is_withdrawn(ev("nsp"), [tampered])
    k1 = sign_event(SERVICE, 1, [["a", nsp]], "", NOW + 10)
    with pytest.raises(AnnouncementError):
        snp03.Withdrawal.from_event(k1)
    svc = pk(SERVICE).hex()
    mixed = sign_event(SERVICE, 5, [["a", _addr(31725, PROVIDER)], ["a", f"30023:{svc}:main"], ["a", f"031725:{svc}:main"], ["a", f"31725:{svc}"],
                                    ["a"], ["e", V["nsp"]["id"]], ["a", nsp, "wss://relay.example"], ["a", nsp]], "", NOW + 10)
    assert snp03.Withdrawal.from_event(mixed).addresses == (nsp,)
    for addrs in ((), (_addr(31725, PROVIDER),), (f"30023:{svc}:main",)):
        with pytest.raises(AnnouncementError):
            snp03.Withdrawal(addrs).to_event(SERVICE, NOW)


def test_expiration_round_trip():
    from test_snp03_nsp import TERMS

    n = Nsp.from_event(snp03.build_nsp(SERVICE, "main", TERMS, NOW))
    assert n.expiration is None and not n.is_expired(snp03.MAX_EXPIRATION)
    e = snp03.build_nsp(SERVICE, "main", TERMS, NOW, NOW + 1000)
    assert list(e.tags[-1]) == ["expiration", str(NOW + 1000)]
    back = Nsp.from_event(e)
    assert back.expiration == NOW + 1000 and not back.is_expired(NOW + 999) and back.is_expired(NOW + 1000)
    assert snp03.is_live(e, [], NOW + 999) and not snp03.is_live(e, [], NOW + 1000)
    p = Provider.from_event(ev("provider"))
    assert Provider.from_event(Provider(p.d, p.algorithms, p.max_notes, p.prices, expiration=0).to_event(PROVIDER, NOW)).expiration == 0
    for bad in (snp03.MAX_EXPIRATION + 1, -1, True, "1"):
        with pytest.raises(AnnouncementError):
            Pay(GEN, (Destination("lightning", "alice@ln.example"),), expiration=bad)
    broken = sign_event(SERVICE, 31725, [list(t) for t in ev("nsp").tags] + [["expiration", "01"]], "", NOW)
    assert not snp03.is_live(broken, [], 0)


def test_r3_a_03_pay_relays():
    """R3-A-03: a pay announcement carries at most 8 relay tags, each wss (check_relays); one with more is not
    valid, never truncated."""
    rs = [f"wss://r{i}.example" for i in range(9)]
    assert snp03.MAX_RELAYS == 8
    snp03.check_relays(rs[:8])
    for bad in (rs, ["https://r.example"], [""]):
        with pytest.raises(AnnouncementError):
            snp03.check_relays(bad)
    edge = {c["case"]: Event.from_dict(c["announcement"]) for c in V["tag_edges"]}
    assert len(Pay.from_event(edge["pay: 8 relays, the most"]).relays) == 8
    with pytest.raises(AnnouncementError):
        Pay.from_event(edge["pay: 9 relays"])
    with pytest.raises(AnnouncementError):
        Pay(snp03.LIGHTNING, (Destination("lightning", "alice@ln.example"),), relays=tuple(rs))
