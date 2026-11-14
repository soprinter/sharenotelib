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
    # NIP-01 escapes \n " \ \r \t \b \f and leaves every other character as is
    s = nostr.serialize_for_id("ab", 1, 1, [["t", 'a"b\\c\n\r\t\b\f\x01é€']], "x ")
    assert s == '[0,"ab",1,1,[["t","a\\"b\\\\c\\n\\r\\t\\b\\f\x01é€"]],"x "]'
    assert nostr.event_id("ab", 1, 1, [], "") == hashlib.sha256(b'[0,"ab",1,1,[],""]').hexdigest()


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
    ok = '{"pubkey": "a", "created_at": 1, "kind": 1, "tags": [], "content": "", "id": "x"%s}'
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
