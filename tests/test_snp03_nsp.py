"""SNP-03 NSP terms (NspTerms protojson): strict parse by scope, usable groups, versions, group ids, auto-accept,
provider payment tags — unit, attack (Python-specific included) and property tests. The cross-SDK cases are in
tests/vectors/snp03-nsp.json (test_vectors_p3)."""
from __future__ import annotations

import base64
import dataclasses
import json
import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp03
from sharenotelib import snp03_terms as T
from sharenotelib.nostr import Event, sign_event
from sharenotelib.snp03 import AnnouncementError, Nsp

from conftest import ALICE, BOB, NOW, PROVIDER, SERVICE, pk

P2PKH = bytes.fromhex("76a914" + "11" * 20 + "88ac")
P2WPKH = bytes.fromhex("0014" + "db" * 20)
KEY1, KEY2 = b"\x01" * 32, b"\x02" * 32

GROUP = T.Group(
    id="scrypt-main", label="Flokicoin + Dogecoin", algorithm="scrypt-aux", parent="flokicoin", aux=("dogecoin",),
    endpoints=(T.Endpoint(url="https://nsp1.example.com", weight=1, receipt_pubkey=KEY1),
               T.Endpoint(url="https://nsp2.example.com", priority=1, weight=1, receipt_pubkey=KEY2)),
    service=T.ServiceTerms(
        fees=(T.ChainFee("flokicoin", ppm_fee=T.PpmFee(10000, P2WPKH)), T.ChainFee("dogecoin", no_fee=T.NoFee())),
        hourly=T.Hourly(T.Amount(3, "", "50000"), 24)),
)
OTHER = T.Group(
    id="other", algorithm="scrypt-aux", parent="flokicoin", endpoints=(T.Endpoint(url="https://nsp1.example.com", receipt_pubkey=KEY1),),
    service=T.ServiceTerms(fees=(T.ChainFee("flokicoin", ppm_fee=T.PpmFee(5000, P2PKH)),), fee_only=T.FeeOnly()),
)
ZAP = T.PaymentMethod(T.Zap("billing@nsp.example.com", ("wss://relay.example.com",)))
TERMS = T.NspTerms(groups=(GROUP, OTHER), payment=(ZAP,), info=T.Info("Example NSP", "ops@nsp.example.com"))


def build(terms=TERMS, d="main", at=NOW, sk=SERVICE):
    return Nsp.from_event(snp03.build_nsp(sk, d, terms, at))


def raw(content: str, tags=None, sk=SERVICE, at=NOW) -> Event:
    """A signed kind:31725 of ``content`` with the tags it gives (or ``tags``)."""
    return sign_event(sk, 31725, tags if tags is not None else snp03.nsp_tags("main", content), content, at)


def content_with(mut) -> str:
    """The base content as JSON, mutated by ``mut(dict)``."""
    d = json.loads(T.marshal(TERMS))
    mut(d)
    return json.dumps(d)


def groups(d):
    return d["groups"]


# ------------------------------------------------------------------------------------------------ build and parse


def test_build_round_trip_and_tags():
    n = build()
    assert n.usable_groups() == ["scrypt-main", "other"]
    assert n.chains == ("dogecoin", "flokicoin") and n.algorithms == ("scrypt-aux",) and n.models == ("fee-only", "hourly")
    assert n.terms() == TERMS and n.address == f"31725:{pk(SERVICE).hex()}:main"
    u = n.usable("scrypt-main")
    assert u.parent.id == "flokicoin" and [c.id for c in u.aux] == ["dogecoin"] and u.price.value == 50000
    assert [e.url for e in u.endpoints] == ["https://nsp1.example.com", "https://nsp2.example.com"]
    assert n.usable("other").price is None
    assert n.zap() == ZAP.zap


def test_marshal_matches_go_form():
    # go-sharenote writes the base terms of snp03-nsp.json byte for byte the same way.
    vec = json.loads(open("tests/vectors/snp03-nsp.json").read())["cases"][0]["event"]
    assert T.marshal(Nsp.from_event(Event.from_dict(vec)).terms()) == vec["content"]


@pytest.mark.parametrize(
    "content, msg",
    [
        ("", "protojson"),
        ("[]", "not an object"),
        ('{"groups":[]}', "one or more groups"),
        ("{}", "one or more groups"),
        ('{"groups":5}', "groups is not a list"),
        ('{"payment":{}}', "payment is not a list"),
        ('{"payment":[{"zap":{"relays":"x"}}]}', "protojson"),
        ('{"info":{"label":5}}', "protojson"),
        ('{"required_capabilities":[null]}', "protojson"),
        ('{"groups":[],"groups":[]}', "duplicate key"),
        ('{"groups":[{}]} x', "protojson"),
        ("NaN", "protojson"),
    ],
)
def test_version_invalid(content, msg):
    with pytest.raises(AnnouncementError, match=msg):
        Nsp.from_event(raw(content, [["d", "main"]]))


def test_tags_must_equal_content_sets():
    c = T.marshal(TERMS)
    good = snp03.nsp_tags("main", c)
    Nsp.from_event(raw(c, good))
    Nsp.from_event(raw(c, list(reversed(good[1:])) + good[:1]))  # sets: any order
    for tags in (good[:-1], good + [["c", "litecoin"]], good + [["c", "flokicoin"]], [t for t in good if t[0] != "g"],
                 good + [["g", "sha256d-aux"]], [t for t in good if t != ["m", "hourly"]], good + [["c"]]):
        with pytest.raises(AnnouncementError, match="c, g and m"):
            Nsp.from_event(raw(c, tags))
    Nsp.from_event(raw(c, good + [["m", "auction"]]))  # an m value the reader does not know is not compared
    with pytest.raises(AnnouncementError, match="exactly one d"):
        Nsp.from_event(raw(c, good[1:]))


def test_group_scope_unknowns_kept_not_fatal():
    c = content_with(lambda d: groups(d)[0].update({"future": {"x": 1}, "endpoints": [dict(groups(d)[0]["endpoints"][0], newField=2)]}))
    n = Nsp.from_event(raw(c))
    g = n.group("scrypt-main")
    assert [u.path for u in g.unknowns] == ['endpoints["https://nsp1.example.com"].newField', "future"]
    assert g.unknowns[1].value == '{"x":1}'
    assert n.usable_groups() == ["scrypt-main", "other"]  # an unknown field does not make a group unusable


def test_unknown_payment_case_skipped():
    c = content_with(lambda d: d.update(payment=[{"lightning_offer": {"bolt12": "lno1"}}] + d["payment"]))
    n = Nsp.from_event(raw(c))
    assert [p.case for p in n.payment] == ["lightning_offer", "zap"] and not n.payment[0].known
    assert n.zap().lightning_address == "billing@nsp.example.com"
    only = Nsp.from_event(raw(content_with(lambda d: d.update(payment=[{"bolt12": {}}]))))
    assert only.zap() is None and only.usable_groups() == ["other"]  # hourly needs a known payment method


@pytest.mark.parametrize(
    "mut, why",
    [
        (lambda g: g.pop("service"), snp03.WHY_MODEL),
        (lambda g: g.update(service={"fees": g["service"]["fees"]}), snp03.WHY_PRICING),
        (lambda g: g["service"].update(auction={}) or g["service"].pop("hourly"), snp03.WHY_PRICING),
        (lambda g: g["service"]["fees"][0].pop("ppm_fee"), snp03.WHY_PARENT_FEE),
        (lambda g: g["service"]["fees"].pop(), snp03.WHY_FEE_ENTRIES),
        (lambda g: g["service"]["fees"].append({"chain": "pepecoin", "no_fee": {}}), snp03.WHY_FEE_ENTRIES),
        (lambda g: g["service"]["fees"].append(g["service"]["fees"][0]), snp03.WHY_FEE_ENTRIES),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm=0), snp03.WHY_PPM),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm=1000001), snp03.WHY_PPM),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(script="qRQREREREREREREREREREREREREREYc="), snp03.WHY_FEE_SCRIPT),
        (lambda g: g.update(parent="bitcoin"), snp03.WHY_PARENT),
        (lambda g: g.update(parent="dogecoin"), snp03.WHY_PARENT),  # dogecoin is aux only
        (lambda g: g.update(algorithm="sha256d-aux"), snp03.WHY_ALGORITHM),
        (lambda g: g.update(aux=["dogecoin", "dogecoin"]), snp03.WHY_AUX),
        (lambda g: g.update(aux=["flokicoin"]), snp03.WHY_AUX),
        (lambda g: g["service"]["hourly"]["price"].update(value="0"), snp03.WHY_PRICE),
        (lambda g: g["service"]["hourly"]["price"].update(value="050"), snp03.WHY_PRICE),
        (lambda g: g["service"]["hourly"]["price"].update(unit="UNIT_CHAIN_MSAT", chain="flokicoin"), snp03.WHY_PRICE),
        (lambda g: g["service"]["hourly"]["price"].update(unit="UNIT_FUTURE"), snp03.WHY_PRICE),
        (lambda g: g["service"]["hourly"].pop("min_hours"), snp03.WHY_PRICE),
        (lambda g: g["service"]["hourly"].pop("price"), snp03.WHY_PRICE),
        (lambda g: g.update(required_capabilities=["x-new"]), snp03.WHY_CAPABILITY),
        (lambda g: [e.pop("receipt_pubkey") for e in g["endpoints"]], snp03.WHY_NO_ENDPOINT),
        # each its own key (P3F8-5): the other group's nsp1 keeps KEY1 to itself
        (lambda g: [e.update(url=e["url"] + "/path", receipt_pubkey=base64.b64encode(bytes([0x50 + i]) * 32).decode())
                    for i, e in enumerate(g["endpoints"])], snp03.WHY_NO_ENDPOINT),
        (lambda g: [e.update(receipt_pubkey="AQE=") for e in g["endpoints"]], snp03.WHY_NO_ENDPOINT),
        (lambda g: [e.update(required_capabilities=["x"]) for e in g["endpoints"]], snp03.WHY_NO_ENDPOINT),
        (lambda g: g.update(endpoints=5), snp03.WHY_MALFORMED),
        (lambda g: g["service"].update(fee_only={}), snp03.WHY_MALFORMED),  # two cases of one oneof
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm="1.5"), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm="+5000"), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm="05000"), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm="-0"), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm="0x1388"), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(script="dqkUERERERERERERERERERERERERERGIrA"), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["hourly"]["price"].update(unit=2), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm=-1), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm=True), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(ppm=2**32), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["fees"][0]["ppm_fee"].update(script="!!"), snp03.WHY_MALFORMED),
        (lambda g: g.update(label=5), snp03.WHY_MALFORMED),
        (lambda g: g["service"]["hourly"]["price"].update(unit=True), snp03.WHY_MALFORMED),
    ],
)
def test_group_unusable(mut, why):
    def m(d):
        g = groups(d)[0]
        mut(g)
        # keep tag/content consistency: the parent may change
    c = content_with(m)
    n = Nsp.from_event(raw(c))
    with pytest.raises(snp03.UnusableError) as e:
        n.usable("scrypt-main")
    assert e.value.reason.startswith(why) and e.value.group == "scrypt-main"
    assert "other" in n.usable_groups()  # one group's fault never touches another


def test_bad_group_id_unusable():
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[1].update(id="Other"))))
    with pytest.raises(snp03.UnusableError, match="id is not"):
        n.usable("Other")
    assert n.usable_groups() == ["scrypt-main"]


def test_unknown_aux_or_fee_case_not_offered_group_usable():
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[0].update(aux=["dogecoin", "futurecoin"]) or
                                         groups(d)[0]["service"]["fees"].append({"chain": "futurecoin", "no_fee": {}}))))
    assert [c.id for c in n.usable("scrypt-main").aux] == ["dogecoin"]
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[0]["service"]["fees"][1].update(no_fee=None, future_fee={}))))
    assert n.usable("scrypt-main").aux == ()
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[0].update(aux=["dogecoin_regtest"]) or
                                         groups(d)[0]["service"]["fees"][1].update(chain="dogecoin_regtest"))))
    assert n.usable("scrypt-main").aux == ()  # another network: not offered


def test_duplicate_group_id_neither_usable_and_top_capability():
    n = Nsp.from_event(raw(content_with(lambda d: groups(d).append(dict(groups(d)[1], id="scrypt-main")))))
    assert n.usable_groups() == ["other"]
    n = Nsp.from_event(raw(content_with(lambda d: d.update(required_capabilities=["snp03.v2"]))))
    assert n.usable_groups() == []
    r = snp03.Reader(snp03.default_reader().registry, ("snp03.v2",))
    assert n.usable_groups(r) == ["scrypt-main", "other"]


def test_endpoint_url_rules():
    ok = "https://nsp.example.com"
    assert snp03.is_endpoint_url(ok) and snp03.is_endpoint_url("https://nsp.example.com:8443")
    for bad in (ok + "/", ok + "/x", ok + "?", ok + "?a=1", "http://nsp.example.com", "https://u@nsp.example.com",
                "HTTPS://nsp.example.com", "https://", 5, None, "https://nsp.example.com\n"):
        assert not snp03.is_endpoint_url(bad), bad


# ------------------------------------------------------------------------------------------------ protojson reading


@pytest.mark.parametrize(
    "value, want",
    [
        ("1", 1), ('"1"', 1), ("4294967295", 4294967295), ('"4294967295"', 4294967295), ("0", 0), ('"0"', 0),
        ("null", "absent"),
        # SNP-03 §Encoding (P3F2E-3): one form — an integer literal as a number or as a string holding exactly it
        ('"1e2"', None), ('"1.50e1"', None), ('"-0"', None), ("-0", "content"), ('" 1"', None), ('"1 "', None),
        ('"0x10"', None), ('"1.5"', None), ("-1", None), ("4294967296", None), ('"4294967296"', None), ("true", None),
        ("[1]", None), ("{}", None), ('""', None), ('"+1"', None), ('"01"', None), ('"1e"', None), ('"\\u0661"', None),
        # a number that is not an integer literal refuses the whole content, wherever it is
        ("1.0", "content"), ("100e-2", "content"), ("1e2", "content"), ("1.5", "content"),
    ],
)
def test_uint32_one_form(value, want):
    text = '{"ppm":' + value + "}"
    if want == "content":
        with pytest.raises(T.TermsError, match="integer literal"):
            T.parse_json(text)
        return
    v = T.parse_json(text)
    if want is None:
        with pytest.raises(T.TermsError):
            T.strict_decode(v, T.PpmFee)
    else:
        m, _ = T.strict_decode(v, T.PpmFee)
        assert m.ppm == (0 if want == "absent" else want)


@pytest.mark.parametrize(
    "s", ["12 34", "5000,garbage", "5000]", "5000}", "5000/", "5000:", "5000\u0000", "5000\t", "\t5000", "5000\u00a0",
          "5000\u2028", "5000x", "5000.", "5e", "5e+", "1 2", "[5000]", "\"5000\"", "5000 5000", "5000,", "-", "5000null",
          "0x10", "+1", "01", "1.5", "true", "null", "{}", "5000\n"],
)
def test_number_string_with_junk_is_malformed(s):
    # P3 R1 ATT-01: a quoted number is exactly one JSON number token — Go protojson refuses anything after it.
    with pytest.raises(T.TermsError):
        T.strict_decode(T.parse_json('{"ppm":"' + s + '"}'), T.PpmFee)


@pytest.mark.parametrize("s, want", [("5000", 5000), ("4294967295", 2**32 - 1), ("0", 0), ("1e3", None),
                                     ("1.5e1", None), ("-0", None), ("100e-2", None), ("1E2", None)])
def test_number_string_exact_literal_only(s, want):
    v = T.parse_json('{"ppm":"' + s + '"}')
    if want is None:
        with pytest.raises(T.TermsError):
            T.strict_decode(v, T.PpmFee)
    else:
        assert T.strict_decode(v, T.PpmFee)[0].ppm == want


def test_number_string_with_junk_makes_only_that_group_malformed():
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[1]["service"]["fees"][0]["ppm_fee"].update(ppm="5000,x"))))
    assert n.usable_groups() == ["scrypt-main"]
    with pytest.raises(snp03.UnusableError) as e:
        n.usable("other")
    assert e.value.code == snp03.WHY_MALFORMED


@pytest.mark.parametrize(
    "b64, want",
    [
        ("AQID", b"\x01\x02\x03"), ("AQI=", b"\x01\x02"), ("AQ==", b"\x01"), ("+/8=", b"\xfb\xff"), ("", b""),
        # canonical padded standard base64 only (P3F2E-3): unpadded, URL-safe, line breaks and non-zero spare bits refuse
        ("AQI", None), ("AQ", None), ("-_8=", None), ("-_8", None), ("AQID\n", None), ("AR==", None), ("AQJ=", None),
        ("AQ=", None), ("A", None), ("AQ===", None), ("A===", None), ("AQ==AQ==", None), ("-/8=", None), ("A Q==", None),
        ("AQI=\n", None), ("АQI=", None), (5, None),
    ],
)
def test_bytes_like_protojson(b64, want):
    v = T.parse_json(json.dumps({"script": b64}))
    if want is None:
        with pytest.raises(T.TermsError):
            T.strict_decode(v, T.PpmFee)
    else:
        assert T.strict_decode(v, T.PpmFee)[0].script == want


def test_enum_names_only():
    # SNP-03 §Encoding (P3F2E-3): an enum by its value name; a number is the wrong JSON type, a string that names no
    # value (the string "3" included) is an unknown value.
    for v, unit, unknown in (('"UNIT_LIGHTNING_MSAT"', 3, False), ('"UNIT_FUTURE"', 0, True),
                             ('"unit_lightning_msat"', 0, True), ('"3"', 0, True)):
        m, unk = T.strict_decode(T.parse_json('{"unit":' + v + "}"), T.Amount)
        assert m.unit == unit and bool(unk) is unknown, v
    for v in ("3", "9", "0", "true", "[]", "{}", "[3]"):
        with pytest.raises(T.TermsError):
            T.strict_decode(T.parse_json('{"unit":' + v + "}"), T.Amount)


def test_json_attacks():
    with pytest.raises(T.TermsError, match="duplicate"):
        T.parse_json('{"a":1,"a":1}')
    with pytest.raises(T.TermsError, match="duplicate"):
        T.parse_json('{"a":{"b":1,"b":2}}')
    # a duplicate written with an escape is still the same key
    with pytest.raises(T.TermsError, match="duplicate"):
        T.parse_json('{"id":1,"\\u0069d":2}')
    for bad in ("NaN", "Infinity", "-Infinity", "[1,]", "{'a':1}", "1 2", "﻿{}", '{"a":"\x01"}', "[" * 5000 + "]" * 5000):
        with pytest.raises(T.TermsError):
            T.parse_json(bad)
    assert T.parse_json(b'{"a":1}').vals["a"] == T.Num("1")
    # Invalid UTF-8 is not JSON: never read as U+FFFD (P3F3-4).
    with pytest.raises(T.TermsError, match="UTF-8"):
        T.parse_json(b'{"a":"\xff"}')
    # A lone surrogate is read as U+FFFD, as Go reads it: two different ones compare equal.
    assert T.parse_json('"\\ud800"') == T.parse_json('"\\udbff"') == "�"
    # Numbers are kept as written; an unknown key holding a non-integer number refuses the whole content (ATT-05).
    a = T.strict_decode(T.parse_json('{"x":1}'), T.Info)[1]
    assert a[0].value == "1"
    for bad in ('{"x":1.0}', '{"x":1.5}', '{"x":[5e3]}', '{"x":{"y":-0.0}}'):
        with pytest.raises(T.TermsError, match="integer literal"):
            T.parse_json(bad)


def test_unicode_keys_and_ids_not_normalized():
    # A fullwidth or NFKC-equivalent key is not a proto field name: it is an unknown, never read as the field.
    m, unk = T.strict_decode(T.parse_json('{"ｉd":"x","id":"y"}'), T.Group)
    assert m.id == "y" and [u.path for u in unk] == ["ｉd"]
    assert not snp03.is_group_id("scrypt‐main") and not snp03.is_group_id("ｓcrypt") and not snp03.is_group_id("x" * 65)
    assert snp03.is_group_id("a.b_c-1") and not snp03.is_group_id("") and not snp03.is_group_id(b"abc")
    # A homoglyph parent is no registry chain.
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[1].update(parent="flokіcoin"))))
    with pytest.raises(snp03.UnusableError, match="parent"):
        n.usable("other")


def test_nesting_depth_64():
    """PY-2: content nested deeper than 64 (the outermost value at depth 1) is refused by every SDK alike."""
    ok = '{"x":' + "[" * 63 + "]" * 63 + "}"
    assert T.parse_json(ok) is not None
    for bad in ('{"x":' + "[" * 64 + "]" * 64 + "}", "[" * 65 + "]" * 65, '{"a":' * 64 + "{}" + "}" * 64):
        with pytest.raises(T.TermsError, match="deeper than 64"):
            T.parse_json(bad)
    deep = content_with(lambda d: groups(d)[0].update(zzz=json.loads("[" * 62 + "1" + "]" * 62)))  # depth 65
    with pytest.raises(AnnouncementError, match="deeper than 64"):
        Nsp.from_event(raw(deep, [["d", "main"]]))  # the whole version: not protojson this reader takes


def test_canonical_json_is_gos():
    assert T.canonical_json(T.parse_json('{"b":"<&>","a":[10," "]}')) == '{"a":[10,"\\u2028"],"b":"\\u003c\\u0026\\u003e"}'
    assert T.canonical_json({"é": 1, "z": 2}) == '{"z":2,"é":1}'


# ------------------------------------------------------------------------------------------------ versions, group ids


def test_versions_and_group_ids():
    a = build(at=NOW)
    b = build(dataclasses.replace(TERMS, groups=(GROUP,)), at=NOW + 1)
    assert snp03.newer(b, a) and not snp03.newer(a, b)
    assert snp03.group_newest([a, b], "other").id == a.id and snp03.group_newest([a, b], "scrypt-main").id == b.id
    assert snp03.group_newest([a, b], "nope") is None
    assert [v.id for v in snp03.sort_versions([b, a])] == [a.id, b.id]
    t1, t2 = build(at=NOW + 5), build(dataclasses.replace(TERMS, info=None), at=NOW + 5)
    lower = min(t1, t2, key=lambda v: v.id)
    assert snp03.group_newest([t1, t2], "other").id == lower.id
    second = build(d="second", at=NOW + 10)
    with pytest.raises(snp03.GroupIdTakenError, match="group-id-taken"):
        snp03.check_group_id(second, [a], "other")
    snp03.check_group_id(a, [second], "other")  # the oldest holder keeps it
    foreign = build(sk=BOB, at=NOW - 10)
    snp03.check_group_id(a, [foreign], "other")  # another announcer's id is its own
    assert snp03.group_holder([a, second, foreign], pk(SERVICE).hex(), "other") == a.address


# ------------------------------------------------------------------------------------------------ auto-accept


def _rotate_key(d, key):
    """Give the first endpoint's url a new receipt key wherever the version lists it, and that endpoint weight 9."""
    url = groups(d)[0]["endpoints"][0]["url"]
    groups(d)[0]["endpoints"][0]["weight"] = 9
    for g in groups(d):
        for e in g.get("endpoints", []):
            if e["url"] == url:
                e["receipt_pubkey"] = key


def _with(mut) -> Nsp:
    return Nsp.from_event(raw(content_with(mut), at=NOW + 100))


@pytest.mark.parametrize(
    "mut, ok, why",
    [
        (lambda d: groups(d)[0]["service"]["fees"][0]["ppm_fee"].update(ppm=9000), True, None),
        (lambda d: groups(d)[0]["service"]["fees"][0]["ppm_fee"].update(ppm=10001), False, snp03.ASK_HIGHER_FEE),
        (lambda d: groups(d)[0]["service"]["fees"][1].update(no_fee=None, ppm_fee={"ppm": 1, "script": "dqkUERERERERERERERERERERERERERGIrA=="}),
         False, snp03.ASK_HIGHER_FEE),
        (lambda d: groups(d)[0]["service"]["hourly"]["price"].update(value="40000"), True, None),
        (lambda d: groups(d)[0]["service"]["hourly"]["price"].update(value="50001"), False, snp03.ASK_HIGHER_PRICE),
        (lambda d: groups(d)[0]["service"]["hourly"].update(min_hours=25), False, snp03.ASK_HIGHER_PRICE),
        (lambda d: groups(d)[0]["service"].pop("hourly") and groups(d)[0]["service"].update(fee_only={}), False, snp03.ASK_PRICING),
        (lambda d: groups(d)[0]["service"]["fees"][0]["ppm_fee"].update(script="dqkUERERERERERERERERERERERERERGIrA=="), False, snp03.ASK_SCRIPT),
        # endpoint 1, whose key no other endpoint lists (P3F8-5)
        (lambda d: groups(d)[0]["endpoints"][1].update(url="https://nsp3.example.com"), False, snp03.ASK_ENDPOINTS),
        (lambda d: groups(d)[0]["endpoints"][0].update(priority=5), False, snp03.ASK_ENDPOINTS),
        # a key rotation at one url, in every group listing it (P3R9-AUD-04: a url has one key)
        (lambda d: _rotate_key(d, "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="), True, None),
        (lambda d: groups(d)[0]["endpoints"].reverse(), True, None),
        (lambda d: groups(d)[0].update(label="x", capabilities=["y"]), True, None),
        (lambda d: groups(d)[0].update(newfield=1), False, snp03.ASK_UNKNOWN),
        (lambda d: groups(d)[1].update(newfield=1), True, None),
        (lambda d: d.update(info={"label": "z", "motd": "hi"}), True, None),
        (lambda d: d["payment"][0]["zap"].update(relays=["wss://other.example"]), True, None),
        (lambda d: d["payment"][0]["zap"].update(lightning_address="thief@evil.example"), False, snp03.ASK_PAYMENT),
        (lambda d: d["payment"].append(d["payment"][0]), False, snp03.ASK_PAYMENT),
        (lambda d: d["payment"].append({"bolt12": {}}), False, snp03.ASK_UNKNOWN),
        (lambda d: d.update(required_capabilities=["x"]), False, snp03.ASK_UNUSABLE),
        (lambda d: groups(d).pop(0), False, snp03.ASK_REMOVED),
        (lambda d: groups(d)[0].pop("service"), False, snp03.ASK_UNUSABLE),
    ],
)
def test_auto_accept(mut, ok, why):
    old = build()
    new = _with(mut)
    assert snp03.auto_acceptable(old, new, "scrypt-main") is ok
    if not ok:
        with pytest.raises(snp03.AskError) as e:
            snp03.auto_accept(old, new, "scrypt-main")
        assert e.value.reason == why


def test_auto_accept_unknown_in_old_identically():
    old = _with(lambda d: groups(d)[0].update(newfield={"a": 1}))
    assert snp03.auto_acceptable(old, _with(lambda d: groups(d)[0].update(newfield={"a": 1})), "scrypt-main")
    assert not snp03.auto_acceptable(old, _with(lambda d: groups(d)[0].update(newfield={"a": 2})), "scrypt-main")
    with pytest.raises(AnnouncementError, match="integer literal"):
        _with(lambda d: groups(d)[0].update(newfield={"a": 1.0}))


def test_auto_accept_identity():
    v = build()
    for g in ("scrypt-main", "other"):
        assert snp03.auto_acceptable(v, v, g)


@settings(max_examples=150, deadline=None)
@given(st.data())
def test_property_any_raise_asks_any_lowering_accepts(data):
    """Property: raising the client's ppm, price or min_hours always asks; lowering (or keeping) them never does."""
    ppm = data.draw(st.integers(1, 1_000_000))
    price = data.draw(st.integers(1, 10**12))
    hours = data.draw(st.integers(1, 10**6))

    def at(p, v, h):
        def m(d):
            s = groups(d)[0]["service"]
            s["fees"][0]["ppm_fee"]["ppm"] = p
            s["hourly"]["price"]["value"] = str(v)
            s["hourly"]["min_hours"] = h
        return Nsp.from_event(raw(content_with(m)))

    old = at(ppm, price, hours)
    dp, dv, dh = (data.draw(st.integers(0, 3)) for _ in range(3))
    lower = at(max(1, ppm - dp), max(1, price - dv), max(1, hours - dh))
    assert snp03.auto_acceptable(old, lower, "scrypt-main")
    which = data.draw(st.sampled_from(["ppm", "price", "hours"]))
    up = at(min(1_000_000, ppm + 1) if which == "ppm" else ppm, price + 1 if which == "price" else price,
            hours + 1 if which == "hours" else hours)
    if which == "ppm" and ppm == 1_000_000:
        return
    assert not snp03.auto_acceptable(old, up, "scrypt-main")


def test_property_random_json_never_crashes():
    """Seeded fuzz: random JSON shapes inside a group never raise anything but a malformed group or invalid version."""
    rnd = random.Random(1724)
    atoms = [None, True, 0, -1, 1.5, "x", "", [], {}, [None], {"a": None}, 2**70, "UNIT_LIGHTNING_MSAT", "AQ=="]
    keys = ["id", "parent", "aux", "endpoints", "service", "fees", "ppm_fee", "ppm", "script", "hourly", "price", "unit",
            "value", "min_hours", "url", "receipt_pubkey", "label", "zzz", "fee_only", "no_fee"]

    def rand(depth=0):
        r = rnd.random()
        if depth > 3 or r < 0.4:
            return rnd.choice(atoms)
        if r < 0.7:
            return {rnd.choice(keys): rand(depth + 1) for _ in range(rnd.randint(0, 4))}
        return [rand(depth + 1) for _ in range(rnd.randint(0, 3))]

    for _ in range(400):
        def m(d):
            g = groups(d)[0]
            path = g
            for _ in range(rnd.randint(0, 2)):
                ks = [k for k, v in path.items() if isinstance(v, dict)]
                if not ks:
                    break
                path = path[rnd.choice(ks)]
            path[rnd.choice(keys)] = rand()
        try:
            n = Nsp.from_event(raw(content_with(m)))
        except AnnouncementError:
            continue
        n.usable_groups()
        assert "other" in n.usable_groups()
        snp03.auto_acceptable(build(), n, "scrypt-main")


# ------------------------------------------------------------------------------------------------ provider payment


PROV = [["d", "main"], ["g", "sha256d", "24z00"], ["max", "100"]]


def test_provider_payment_tags():
    p = snp03.Provider.from_event(sign_event(PROVIDER, 31724, PROV + [["payment", "bolt12", "lno1x"], ["payment", "zap", "o@p.example", "wss://r.example"]], "", NOW))
    assert [x.case for x in p.payment] == ["bolt12", "zap"] and p.zap().address == "o@p.example" and p.zap().relays == ("wss://r.example",)
    assert snp03.Provider.from_event(p.to_event(PROVIDER, NOW)) == p
    assert snp03.Provider.from_event(sign_event(PROVIDER, 31724, PROV, "", NOW)).zap() is None
    for bad in (["payment"], ["payment", ""], ["payment", "zap"], ["payment", "zap", "O@p.example"],
                ["payment", "zap", "o@p.example", "ws://r.example"], ["payment", "zap", "o@p.example"] + [f"wss://r{i}.example" for i in range(9)]):
        with pytest.raises(AnnouncementError, match="payment tags"):
            snp03.Provider.from_event(sign_event(PROVIDER, 31724, PROV + [bad], "", NOW))


def test_nsp_bytes_vs_str_and_bool_inputs():
    # bytes content is no event content; a bool where a uint32 goes is refused (protojson reads JSON true as a bool).
    with pytest.raises(T.TermsError):
        T.strict_decode(T.parse_json('{"priority":true}'), T.Endpoint)
    with pytest.raises(T.TermsError):
        T.strict_decode(T.parse_json('{"url":["https://a.example"]}'), T.Endpoint)
    with pytest.raises(T.TermsError):
        T.parse_json(5)  # type: ignore[arg-type]
    assert not snp03.endpoint_usable(T.Endpoint(url="https://a.example", receipt_pubkey="1" * 32))  # type: ignore[arg-type]
    assert snp03.endpoint_usable(T.Endpoint(url="https://a.example", receipt_pubkey=b"1" * 32))


def test_alice_cannot_reuse_bob_id_only_within_announcer():
    a = build(sk=ALICE, d="x")
    b = build(sk=BOB, d="y", at=NOW - 1)
    snp03.check_group_id(a, [b], "other")
