"""P3 R2 (P3F2-1, P3F2E-1/2/5): one strict reading of events, rumors and JSON text (SNP-01 §Reading JSON, §Reading an
event), the gift-wrap path that uses it, and the SNP-08 status that names no rumor on a created-at-range refusal.
Attack angle: a text two SDKs would read as two different events (case-variant or duplicate keys, 1.0, 2^53+1,
upper-case hex, deep nesting, lone surrogates) is malformed here, never silently normalised."""
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import _strictjson as sj
from sharenotelib import giftwrap, snp08
from sharenotelib.nostr import (CreatedAtRangeError, MalformedEventError, event_id, make_event, read_code, read_event,
                                sign_event)
from sharenotelib.secp256k1 import xonly_public_key

SK = 0x3
PK = xonly_public_key(SK).hex()
RIG_SK = 0x5
RIG = xonly_public_key(RIG_SK).hex()


def text(**over):
    ev = {"pubkey": PK, "created_at": 1700000000, "kind": 1, "tags": [["t", "x"]], "content": "hi"}
    ev.update(over)
    return json.dumps(ev)


def code(t):
    try:
        read_event(t)
        return ""
    except Exception as e:  # noqa: BLE001
        return read_code(e)


# ------------------------------------------------------------------------------------------------ strict JSON


@pytest.mark.parametrize("bad", [
    '{"a":1,"a":2}', '{"a":1} {}', "[1,]", "NaN", "[Infinity]", "01", "﻿{}", "", "[1] x", '{"a":1,}',
    '"\x01"', "[" * 65 + "]" * 65,
])
def test_strictjson_refuses(bad):
    with pytest.raises(sj.StrictJSONError):
        sj.parse(bad)


def test_strictjson_depth_bound_exact():
    assert sj.parse("[" * 64 + "]" * 64) is not None
    with pytest.raises(sj.StrictJSONError):
        sj.parse("{\"a\":" * 64 + "1" + "}" * 64 + "x")
    with pytest.raises(sj.StrictJSONError):
        sj.parse("[" * 5000 + "]" * 5000)  # far past Python's recursion: still a refusal, never a crash


def test_strictjson_lone_surrogates_are_one_key():
    # Go reads both escapes as U+FFFD: the same key twice, a duplicate.
    with pytest.raises(sj.StrictJSONError):
        sj.parse('{"\\ud800":1,"\\udc00":2}')
    assert sj.parse('["\\ud800x"]') == ["�x"]


@pytest.mark.parametrize("raw", [b'["a\xe2\x82b"]', b'["\xff"]', b'["\xed\xa0\x80"]', b'["\xc0\xaf"]',
                                 b'["\xf0\x9f\x98"]', b'["a"]\xff', b'["\x80"]'])
def test_strictjson_invalid_utf8_is_not_json(raw):
    """Attack (P3F3-4): invalid UTF-8 — truncated, stray, encoded surrogate, overlong, after the value — is not JSON,
    never a U+FFFD that would make two byte strings one text."""
    with pytest.raises(sj.StrictJSONError, match="UTF-8"):
        sj.parse(raw)
    assert sj.parse('["\\ud800"]') == ["\ufffd"]  # an escape still reads as U+FFFD


@pytest.mark.parametrize("lit,u,i", [("0", True, True), ("10", True, True), ("-1", False, True), ("-0", False, False),
                                     ("01", False, False), ("1.0", False, False), ("1e2", False, False),
                                     ("+1", False, False), ("١", False, False), ("", False, False)])
def test_integer_literals(lit, u, i):
    assert sj.is_uint(lit) is u and sj.is_int(lit) is i


def test_all_integers():
    assert sj.all_integers(sj.parse('{"a":[1,-2,{"b":3}]}'))
    assert not sj.all_integers(sj.parse('{"a":[1,{"b":1.5}]}'))
    assert not sj.all_integers(sj.parse('{"x":5e3}'))


@given(st.recursive(st.none() | st.booleans() | st.integers() | st.text(),
                    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=5), c, max_size=4),
                    max_leaves=20))
@settings(max_examples=200, deadline=None)
def test_strictjson_reads_what_json_writes(v):
    """Property: any JSON value Python writes reads back (as Obj/Num) to the same value."""
    def plain(x):
        if isinstance(x, sj.Obj):
            return {k: plain(x.vals[k]) for k in x.keys}
        if isinstance(x, list):
            return [plain(e) for e in x]
        if isinstance(x, sj.Num):
            return int(x.raw)
        return x

    def clean(x):
        if isinstance(x, str):
            return sj._clean(x)
        if isinstance(x, dict):
            return {sj._clean(k): clean(e) for k, e in x.items()}
        if isinstance(x, list):
            return [clean(e) for e in x]
        return x
    v = clean(v)
    if isinstance(v, dict) and len({k for k in v}) != len(v):
        return
    assert plain(sj.parse(json.dumps(v))) == v


# ------------------------------------------------------------------------------------------------ read_event


def test_read_event_ok_and_absent_id_sig():
    ev = read_event(text())
    assert ev.id == "" and ev.sig is None and ev.tags == (("t", "x"),)
    assert read_event(text(id="", sig="")).sig is None  # "" reads as absent


@pytest.mark.parametrize("over", [
    {"Kind": 1}, {"extra": 1}, {"kind": 1.0}, {"kind": 65536}, {"kind": -1}, {"created_at": 1e9},
    {"created_at": -1}, {"pubkey": PK.upper()}, {"id": "AB" * 32}, {"sig": "00" * 63}, {"tags": None},
    {"tags": [["a", 1]]}, {"tags": ["a"]}, {"content": 5}, {"kind": True},
])
def test_read_event_malformed(over):
    t = text(**{k: v for k, v in over.items()})
    assert code(t) == "malformed"


def test_read_event_case_variant_key_is_unknown():
    t = text().replace('"kind"', '"Kind"')
    assert code(t) == "malformed"
    t2 = text()[:-1] + ', "kind": 2}'
    assert code(t2) == "malformed"  # duplicate kind: one text, two events in other readers


def test_read_event_missing_required():
    for k in ("pubkey", "created_at", "kind", "tags", "content"):
        d = json.loads(text())
        del d[k]
        assert code(json.dumps(d)) == "malformed", k


def test_empty_tag_is_a_tag():
    ev = read_event(text(tags=[[], ["t", "x"]]))
    assert ev.tags == ((), ("t", "x"))
    assert event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content) != event_id(
        ev.pubkey, ev.created_at, ev.kind, (("t", "x"),), ev.content)
    assert ev.first("t") == "x" and ev.count("") == 0


@pytest.mark.parametrize("at", [2**53, 2**53 + 1, 2**63 + 5, 2**64 - 1, 2**64, 10**40])
def test_created_at_range_saturates_and_names_no_id(at):
    t = text(created_at=at, id="ab" * 32)
    with pytest.raises(CreatedAtRangeError) as e:
        read_event(t)
    # P3F11-1: a literal longer than 2^53 − 1's 16 digits is past the bound by its length alone, never converted
    assert e.value.event.created_at == (at if len(str(at)) <= 16 else 2**64 - 1)
    assert code(t) == "created-at-range"


def test_created_at_boundary():
    assert read_event(text(created_at=2**53 - 1)).created_at == 2**53 - 1


def test_malformed_wins_over_range():
    t = text(created_at=2**60, kind=1.5)
    assert code(t) == "malformed"
    assert code(text(created_at=2**60).replace('"content"', '"Content"')) == "malformed"


def test_read_event_lone_surrogate_content():
    ev = read_event('{"pubkey":"%s","created_at":1,"kind":1,"tags":[],"content":"\\ud800"}' % PK)
    assert ev.content == "�"


# ------------------------------------------------------------------------------------------------ gift wrap


def _wrap_text(rumor_json: str, seal_created_at=1700000000) -> "giftwrap.Event":
    """A gift wrap to RIG around rumor_json exactly as written (an attacker's text)."""
    sender = giftwrap.SecretKey(SK)
    seal_content = sender.encrypt(RIG, rumor_json)
    seal = sign_event(SK, giftwrap.SEAL_KIND, [], seal_content, seal_created_at)
    eph = 0x77
    wrap_content = giftwrap.SecretKey(eph).encrypt(RIG, seal.to_json())
    return sign_event(eph, giftwrap.WRAP_KIND, [["p", RIG]], wrap_content, seal_created_at)


def test_unwrap_refuses_malformed_rumor_text():
    for t in (text().replace('"kind"', '"KIND"'), text()[:-1] + ',"kind":2}', text(kind=1.0)):
        with pytest.raises(giftwrap.GiftWrapError):
            giftwrap.unwrap(RIG_SK, _wrap_text(t))


def test_unwrap_computes_rumor_id_and_checks_given_one():
    u = giftwrap.unwrap(RIG_SK, _wrap_text(text()))
    assert u.rumor.id == make_event(PK, 1, [["t", "x"]], "hi", 1700000000).id
    with pytest.raises(giftwrap.GiftWrapError):
        giftwrap.unwrap(RIG_SK, _wrap_text(text(id="00" * 32)))


def test_unwrap_range_rumor_has_no_id_and_author_check():
    u = giftwrap.unwrap(RIG_SK, _wrap_text(text(created_at=2**64 + 7)))
    assert u.rumor.id == "" and u.rumor.created_at == 2**64 - 1
    other = xonly_public_key(0x9).hex()
    with pytest.raises(giftwrap.GiftWrapError):
        giftwrap.unwrap(RIG_SK, _wrap_text(text(created_at=2**64 + 7, pubkey=other)))


# ------------------------------------------------------------------------------------------------ SNP-08 statuses

D = "dd" * 32
E = "ee" * 32


def _status_rumor(tags):
    return make_event(RIG, snp08.STATUS_KIND, tags, "", 1700000000)


def test_status_without_e_only_for_created_at_range():
    ok = _status_rumor([["d", D], ["state", "refused"], ["reason", "created-at-range"]])
    assert snp08.Status.from_rumor(ok).e == ""
    with pytest.raises(Exception):
        snp08.Status.from_rumor(_status_rumor([["d", D], ["e", E], ["state", "refused"], ["reason", "created-at-range"]]))
    with pytest.raises(Exception):
        snp08.Status.from_rumor(_status_rumor([["d", D], ["state", "refused"], ["reason", "invalid-tag"]]))
    with pytest.raises(Exception):
        snp08.Status.from_rumor(_status_rumor([["d", D], ["e", E], ["e", E], ["state", "refused"],
                                               ["reason", "invalid-tag"]]))
    assert snp08.Status(D, "", snp08.State.REFUSED, reason=snp08.Reason.CREATED_AT_RANGE).tags()[:2] == [
        ["d", D], ["state", "refused"]]


def test_rig_refuses_range_ask_naming_no_rumor():
    owner_pk = PK
    rig = snp08.Rig({owner_pk: 1}, ["sha256d"], snp08.ZBit.parse("12z00"))
    tags = [["d", D], ["expiration", "1700001000"], ["b", ""]]
    r = make_event(owner_pk, snp08.ASK_KIND, tags, "", 1700000000)
    big = type(r)(r.pubkey, 2**64 - 1, r.kind, r.tags, r.content, "", None)
    out = rig.receive(big, 1700000000)
    assert len(out) == 1 and out[0].e == "" and out[0].reason is snp08.Reason.CREATED_AT_RANGE
    # a forged id on an out-of-range rumor is never named either
    rig2 = snp08.Rig({owner_pk: 1}, ["sha256d"], snp08.ZBit.parse("12z00"))
    forged = type(r)(r.pubkey, 2**53 + 1, r.kind, r.tags, r.content, "ab" * 32, None)
    assert rig2.receive(forged, 1700000000)[0].e == ""
