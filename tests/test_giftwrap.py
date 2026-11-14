"""NIP-44 v2 against the upstream vectors; NIP-59 gift wraps; NIP-17 messages."""
import hashlib
import json

import pytest

from sharenotelib import giftwrap as gw, secp256k1
from sharenotelib.nostr import Event, sign_event

from conftest import ALICE, BOB, EXTERNAL, MALLORY, NOW, pk

V = json.loads((EXTERNAL / "nip44.vectors.json").read_text())["v2"]
H = bytes.fromhex


@pytest.mark.parametrize("c", V["valid"]["get_conversation_key"], ids=lambda c: c["conversation_key"][:8])
def test_conversation_key(c):
    assert gw.conversation_key(H(c["sec1"]), H(c["pub2"])).hex() == c["conversation_key"]


def test_message_keys():
    mk = V["valid"]["get_message_keys"]
    for k in mk["keys"]:
        ck, cn, hk = gw.message_keys(H(mk["conversation_key"]), H(k["nonce"]))
        assert (ck.hex(), cn.hex(), hk.hex()) == (k["chacha_key"], k["chacha_nonce"], k["hmac_key"])


@pytest.mark.parametrize("n, padded", V["valid"]["calc_padded_len"])
def test_padded_len(n, padded):
    assert gw.calc_padded_len(n) == padded


@pytest.mark.parametrize("c", V["valid"]["encrypt_decrypt"], ids=lambda c: c["payload"][:10])
def test_encrypt_decrypt(c):
    ck = gw.conversation_key(H(c["sec1"]), secp256k1.xonly_public_key(H(c["sec2"])))
    assert ck.hex() == c["conversation_key"]
    assert gw.encrypt(c["plaintext"], ck, H(c["nonce"])) == c["payload"]
    assert gw.decrypt(c["payload"], ck) == c["plaintext"]


@pytest.mark.parametrize("c", V["valid"]["encrypt_decrypt_long_msg"], ids=lambda c: str(c["repeat"]))
def test_long_messages(c):
    plain = c["pattern"] * c["repeat"]
    assert hashlib.sha256(plain.encode()).hexdigest() == c["plaintext_sha256"]
    payload = gw.encrypt(plain, H(c["conversation_key"]), H(c["nonce"]))
    assert hashlib.sha256(payload.encode()).hexdigest() == c["payload_sha256"]


@pytest.mark.parametrize("n", V["invalid"]["encrypt_msg_lengths"])
def test_invalid_lengths(n):
    with pytest.raises(gw.Nip44Error):
        gw.encrypt("a" * n, b"\x01" * 32, b"\x02" * 32)


@pytest.mark.parametrize("c", V["invalid"]["get_conversation_key"], ids=lambda c: c["note"])
def test_invalid_conversation_keys(c):
    with pytest.raises((gw.Nip44Error, ValueError)):
        gw.conversation_key(H(c["sec1"]), H(c["pub2"]))


@pytest.mark.parametrize("c", V["invalid"]["decrypt"], ids=lambda c: c["note"])
def test_invalid_decrypt(c):
    with pytest.raises(gw.Nip44Error):
        gw.decrypt(c["payload"], H(c["conversation_key"]))


def test_chacha20_rfc8439():
    # RFC 8439 §2.4.2
    key = bytes(range(32))
    nonce = H("000000000000004a00000000")
    plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    ct = gw.chacha20(key, nonce, plain, counter=1)
    assert ct.hex().startswith("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b")
    with pytest.raises(ValueError):
        gw.chacha20(b"", nonce, b"")


# ------------------------------------------------------------------------------------------------ gift wrap


def test_wrap_unwrap():
    r = gw.rumor(pk(ALICE).hex(), 1728, [["d", "a" * 64]], "", NOW)
    w = gw.wrap(ALICE, r, pk(BOB).hex(), NOW, extra_tags=[["expiration", str(NOW + 60)]])
    assert w.kind == 1059 and w.pubkey != pk(ALICE).hex() and w.first("p") == pk(BOB).hex() and w.first("expiration") == str(NOW + 60)
    assert NOW - 2 * 86400 < w.created_at <= NOW
    u = gw.unwrap(BOB, w)
    assert u.rumor == r and u.seal.kind == 13 and u.seal.pubkey == pk(ALICE).hex() and u.seal.tags == ()
    fixed = gw.wrap(ALICE, r, pk(BOB).hex(), NOW, randomize=False)
    assert fixed.created_at == NOW


class Keyring:
    """A Sealer that never exposes its secret and can be locked."""

    class Locked(Exception):
        pass

    def __init__(self, sk):
        self._key, self.locked = gw.SecretKey(sk), False

    @property
    def public_key(self):
        return self._key.public_key

    def _gate(self):
        if self.locked:
            raise Keyring.Locked("key locked")

    def sign(self, kind, tags, content, created_at):
        self._gate()
        return self._key.sign(kind, tags, content, created_at)

    def encrypt(self, peer, plaintext):
        self._gate()
        return self._key.encrypt(peer, plaintext)

    def decrypt(self, peer, ciphertext):
        self._gate()
        return self._key.decrypt(peer, ciphertext)


def test_wrap_unwrap_with_a_sealer():
    alice, bob = Keyring(ALICE), Keyring(BOB)
    r = gw.rumor(alice.public_key, 1728, [["d", "a" * 64]], "", NOW)
    w = gw.wrap_with(alice, r, bob.public_key, NOW, extra_tags=[["expiration", str(NOW + 60)]])
    assert w.first("p") == bob.public_key and w.first("expiration") == str(NOW + 60)
    assert gw.unwrap(BOB, w).rumor == r  # the same construction as the secret-key functions, both ways
    u = gw.unwrap_with(bob, gw.wrap(ALICE, r, bob.public_key, NOW))
    assert u.rumor == r and u.seal.pubkey == alice.public_key
    with pytest.raises(gw.GiftWrapError, match="not addressed"):
        gw.unwrap_with(alice, w)
    with pytest.raises(gw.GiftWrapError, match="x-only"):
        gw.wrap_with(alice, r, "zz", NOW)
    bob.locked = alice.locked = True
    with pytest.raises(Keyring.Locked):
        gw.unwrap_with(bob, w)  # the key's own error, not a malformed wrap
    with pytest.raises(Keyring.Locked):
        gw.wrap_with(alice, r, bob.public_key, NOW)


def test_unwrap_rejects_impersonation():
    # Mallory seals a rumor claiming to be Alice: the seal pubkey differs from the rumor pubkey
    r = gw.rumor(pk(ALICE).hex(), 1728, [], "", NOW)
    w = gw.wrap(MALLORY, r, pk(BOB).hex(), NOW)
    with pytest.raises(gw.GiftWrapError, match="differs"):
        gw.unwrap(BOB, w)


def test_unwrap_rejects_garbage():
    r = gw.rumor(pk(ALICE).hex(), 1, [], "", NOW)
    w = gw.wrap(ALICE, r, pk(BOB).hex(), NOW)
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap(ALICE, w)  # not the recipient
    with pytest.raises(gw.GiftWrapError):
        gw.unwrap(BOB, Event(w.pubkey, w.created_at, w.kind, w.tags, w.content, w.id, "00" * 64))
    not_seal = sign_event(ALICE, 1, [], gw.encrypt("{}", gw.conversation_key(ALICE, pk(BOB))), NOW)
    eph = 0x1234
    w2 = sign_event(eph, 1059, [["p", pk(BOB).hex()]], gw.encrypt(not_seal.to_json(), gw.conversation_key(eph, pk(BOB))), NOW)
    with pytest.raises(gw.GiftWrapError, match="seal"):
        gw.unwrap(BOB, w2)
    bad_rumor = json.dumps({**r.to_dict(), "content": "changed"})
    s = sign_event(ALICE, 13, [], gw.encrypt(bad_rumor, gw.conversation_key(ALICE, pk(BOB))), NOW)
    w3 = sign_event(eph, 1059, [["p", pk(BOB).hex()]], gw.encrypt(s.to_json(), gw.conversation_key(eph, pk(BOB))), NOW)
    with pytest.raises(gw.GiftWrapError, match="id"):
        gw.unwrap(BOB, w3)


def test_private_message():
    m = gw.private_message(ALICE, [pk(BOB).hex()], "hi", NOW, [["e", "ab" * 32]])
    assert m.kind == 14 and m.sig is None and m.tags == (("p", pk(BOB).hex()), ("e", "ab" * 32))
    assert gw.unwrap(BOB, gw.wrap(ALICE, m, pk(BOB).hex(), NOW)).rumor == m
