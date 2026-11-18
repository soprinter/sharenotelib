"""NIP-01 events and ids, signatures, NIP-98 HTTP auth."""
import hashlib
import json

import pytest

from sharenotelib import nostr
from sharenotelib.nostr import Event, EventError, HttpAuthError

from conftest import ALICE, BOB, NOW, pk, vector


def test_vector_events_ids_and_signatures():
    d = vector("snp03.json")
    for k in ("provider", "nsp", "pay", "pay_lightning"):
        ev = Event.from_dict(d[k])
        assert nostr.id_matches(ev) and nostr.verify_event(ev)
        assert json.loads(ev.to_json()) == d[k]


def test_note_event_id_vector():
    ev = Event.from_dict(vector("snp01.json")["events"][0]["event"])
    assert ev.sig is None and nostr.id_matches(ev) and not nostr.verify_event(ev)


def test_escaping_follows_nip01():
    # SNP-01 §Event ids: the short escapes \n " \ \r \t \b \f, every other control as \u00XX (lowercase hex),
    # everything else verbatim (U+007F, U+2028, "/", HTML characters, non-ASCII)
    s = nostr.serialize_for_id("ab", 1, 1, [["t", 'a"b\\c\n\r\t\b\f\x01\x1bé€/<&>\x7f']], "x\u2028")
    assert s == '[0,"ab",1,1,[["t","a\\"b\\\\c\\n\\r\\t\\b\\f\\u0001\\u001bé€/<&>\x7f"]],"x\u2028"]'
    assert nostr.event_id("ab", 1, 1, [], "") == hashlib.sha256(b'[0,"ab",1,1,[],""]').hexdigest()


@pytest.mark.parametrize("c", range(0x20))
def test_every_control_without_a_short_escape_is_u00xx(c):
    short = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"}
    assert nostr.serialize_for_id("ab", 1, 1, [], chr(c)) == '[0,"ab",1,1,[],"%s"]' % short.get(c, "\\u%04x" % c)


def _raw_event(value: str) -> str:
    return '{"id":"%s","pubkey":"%s","created_at":1,"kind":1,"tags":[["t",%s]],"content":%s,"sig":"%s"}' % (
        "0" * 64, "0" * 64, value, value, "0" * 128)


# PAR-02: an unpaired surrogate is U+FFFD wherever it comes from; computing an id or verifying never raises.
@pytest.mark.parametrize("text", [r'"x\ud800y"', r'"x\udfffy"', r'"\udc00\ud800"', r'"\ud83d"'])
def test_lone_surrogate_escape_reads_as_replacement(text):
    ev = Event.from_json(_raw_event(text))
    for s in (ev.content, ev.tags[0][1]):
        assert "�" in s and not any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)
    assert nostr.verify_event(ev) is False  # wrong id and signature, and no UnicodeEncodeError
    ev.to_json().encode()


def test_surrogate_pair_escape_is_the_character():
    assert Event.from_json(_raw_event(r'"😀"')).content == "\U0001F600"


def test_lone_surrogate_in_a_python_str_is_not_valid():
    """Attack (P3F3-4): a lone surrogate code point — Python's form of text that is not UTF-8 — makes an event not
    valid, never a U+FFFD one: two different strings never verify as one event. Hashing never raises."""
    ev = nostr.sign_event(ALICE, 1, [["t", "a\ud800"]], "x\udfff", NOW)
    assert ev.content == "x\udfff" and not nostr.verify_event(ev)
    # the id serialization never fails: the surrogate is hashed as U+FFFD
    assert nostr.event_id(ev.pubkey, NOW, 1, [["t", "a\udbff"]], "x\ud800") == ev.id
    ok = nostr.sign_event(ALICE, 1, [["t", "a\ufffd"]], "x\ufffd", NOW)
    assert ok.id == ev.id and nostr.verify_event(ok)
    for bad in (Event(ok.pubkey, NOW, 1, ok.tags, "x\ud800", ok.id, ok.sig),
                Event(ok.pubkey, NOW, 1, (("t", "a\ud800"),), ok.content, ok.id, ok.sig)):
        assert nostr.verify_event(bad) is False
    with pytest.raises(EventError):
        Event.from_dict({**ok.to_dict(), "content": "x\ud800"})


def test_id_over_another_serialization_does_not_verify():
    # an id signed over the control character written verbatim (the old serialization) is not this event's id
    from sharenotelib import secp256k1
    pub = pk(ALICE).hex()
    wrong = hashlib.sha256(('[0,"%s",%d,1,[],"a\x01b"]' % (pub, NOW)).encode()).hexdigest()
    sig = secp256k1.sign(ALICE, bytes.fromhex(wrong)).hex()
    assert not nostr.verify_event(Event(pub, NOW, 1, (), "a\x01b", wrong, sig))


@pytest.mark.parametrize("field", ["created_at", "kind", "content", "pubkey", "sig", "id"])
def test_verify_never_raises_on_wrong_types(field):
    ev = nostr.sign_event(ALICE, 1, [], "hi", NOW)
    bad = {**ev.__dict__, field: "1" if field in ("created_at", "kind") else [1]}
    assert nostr.verify_event(Event(**bad)) is False


def test_sign_and_tamper():
    ev = nostr.sign_event(ALICE, 1, [["p", "x"]], "hi", NOW)
    assert ev.pubkey == pk(ALICE).hex() and nostr.verify_event(ev)
    tampered = Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, "ho", ev.id, ev.sig)
    assert not nostr.verify_event(tampered)
    resigned_id = nostr.make_event(ev.pubkey, 1, ev.tags, "ho", NOW)
    assert not nostr.verify_event(Event(**{**resigned_id.__dict__, "sig": ev.sig}))
    assert not nostr.verify_event(Event(ev.pubkey, NOW, 1, ev.tags, "hi", ev.id, "zz"))
    assert not nostr.verify_event(Event(ev.pubkey, NOW, 1, ev.tags, "hi", ev.id, None))


def test_tag_helpers():
    ev = nostr.make_event("aa", 1, [["e", "1"], ["e", "2", "r"], ["p", "3"], []], "", 0)
    assert ev.all("e") == [("1",), ("2", "r")] and ev.first("p") == "3" and ev.first("q") is None
    assert ev.count("e") == 2


@pytest.mark.parametrize(
    "bad",
    [
        [],
        {"pubkey": "a", "created_at": 1, "kind": 1, "tags": []},
        {"pubkey": "a", "created_at": 1, "kind": 1, "tags": [], "content": "", "id": 5},
        {"pubkey": "a", "created_at": -1, "kind": 1, "tags": [], "content": "", "id": "x"},
        {"pubkey": "a", "created_at": True, "kind": 1, "tags": [], "content": "", "id": "x"},
        {"pubkey": "a", "created_at": 1, "kind": 1, "tags": ["x"], "content": "", "id": "x"},
        {"pubkey": "a", "created_at": 1, "kind": 1, "tags": [[1]], "content": "", "id": "x"},
        {"pubkey": "a", "created_at": 1, "kind": 1, "tags": [], "content": "", "id": "x", "sig": 3},
    ],
)
def test_from_dict_rejects(bad):
    with pytest.raises(EventError):
        Event.from_dict(bad)


def test_from_json_rejects_garbage():
    with pytest.raises(EventError):
        Event.from_json("{")


def test_from_json_numbers_as_written():
    """kind and created_at are JSON integers as written; NaN and Infinity are not JSON, even in an unknown field."""
    ok = '{"pubkey": "%s", "created_at": 1, "kind": 1, "tags": [], "content": "", "id": "%s"%%s}' % ("ab" * 32, "cd" * 32)
    assert Event.from_json(ok % "").kind == 1
    for bad in ('"kind": 1.0', '"kind": 1e0', '"created_at": 1.0'):
        with pytest.raises(EventError):
            Event.from_json(ok.replace(bad.split(":")[0] + ": 1", bad) % "")
    for extra in (', "x": NaN', ', "x": Infinity', ', "x": -Infinity'):
        with pytest.raises(EventError):
            Event.from_json(ok % extra)


def test_hex_helpers():
    assert nostr.is_hex64("ab" * 32) and not nostr.is_hex64("AB" * 32) and not nostr.is_hex64(5)
    assert nostr.is_lower_hex("") and nostr.is_lower_hex("0a") and not nostr.is_lower_hex("0") and not nostr.is_lower_hex("0A")


class TestNip98:
    URL = "https://api.example/orders"

    def ev(self, **kw):
        args = dict(sk=ALICE, url=self.URL, method="POST", created_at=NOW, payload=b"{}")
        args.update(kw)
        return nostr.http_auth_event(**args)

    def test_roundtrip(self):
        ev = self.ev()
        hdr = nostr.authorization_header(ev)
        assert hdr.startswith("Nostr ")
        back = nostr.decode_auth_event(hdr)
        assert back == ev
        nostr.check_http_auth(back, self.URL, "POST", NOW + 30, payload=b"{}", pubkey=pk(ALICE).hex())
        bare = nostr.authorization_header(ev, scheme=False)
        assert nostr.decode_auth_event(bare, scheme=False) == ev

    @pytest.mark.parametrize(
        "change, msg",
        [
            (dict(url="https://api.example/other"), "u does not match"),
            (dict(method="GET"), "method"),
            (dict(created_at=NOW - 61), "time window"),
            (dict(payload=b"[]"), "payload"),
            (dict(sk=BOB), "another key"),
        ],
    )
    def test_failures(self, change, msg):
        with pytest.raises(HttpAuthError, match=msg):
            nostr.check_http_auth(self.ev(**change), self.URL, "POST", NOW, payload=b"{}", pubkey=pk(ALICE).hex())

    def test_wrong_kind_and_signature(self):
        ev = nostr.sign_event(ALICE, 1, [["u", self.URL], ["method", "POST"]], "", NOW)
        with pytest.raises(HttpAuthError, match="kind"):
            nostr.check_http_auth(ev, self.URL, "POST", NOW)
        good = self.ev()
        forged = Event(good.pubkey, good.created_at, good.kind, good.tags, good.content, good.id, "00" * 64)
        with pytest.raises(HttpAuthError, match="signature"):
            nostr.check_http_auth(forged, self.URL, "POST", NOW)

    def test_decode_failures(self):
        with pytest.raises(HttpAuthError):
            nostr.decode_auth_event("Basic abc")
        with pytest.raises(HttpAuthError):
            nostr.decode_auth_event("Nostr !!!")
        with pytest.raises(HttpAuthError):
            nostr.decode_auth_event("Nostr " + "e30=")  # "{}": not an event
