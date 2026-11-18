"""Private messaging the SNPs use: NIP-44 v2 encryption, NIP-59 gift wraps, NIP-17 ``kind:14`` messages.

Pure Python (ChaCha20, HKDF and HMAC-SHA256 on ``hashlib``/``hmac``). SNP-05 asks for a payment destination
with NIP-17 messages; SNP-08 asks, statuses and reports travel as NIP-59 gift wraps.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Iterable, Optional, Protocol, Sequence

from . import secp256k1
from .errors import SharenoteError
from .nostr import CreatedAtRangeError, Event, EventError, is_hex64, make_event, read_plaintext, sign_event, verify_event

__all__ = [
    "Nip44Error",
    "conversation_key",
    "message_keys",
    "calc_padded_len",
    "encrypt",
    "decrypt",
    "chacha20",
    "SEAL_KIND",
    "WRAP_KIND",
    "DM_KIND",
    "GiftWrapError",
    "RumorTextError",
    "check_rumor_text",
    "Sealer",
    "SecretKey",
    "rumor",
    "seal",
    "seal_with",
    "wrap",
    "wrap_with",
    "unwrap",
    "unwrap_with",
    "Unwrapped",
    "private_message",
]


class Nip44Error(SharenoteError):
    pass


# ------------------------------------------------------------------------------------------------ ChaCha20 (RFC 8439)


def _rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _block(key: bytes, counter: int, nonce: bytes) -> bytes:
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce)]
    x = list(s)

    def qr(a: int, b: int, c: int, d: int) -> None:
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = _rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = _rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF
        x[d] = _rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF
        x[b] = _rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            qr(a, b, c, d)
    return struct.pack("<16I", *((x[i] + s[i]) & 0xFFFFFFFF for i in range(16)))


def chacha20(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """ChaCha20 (RFC 8439) keystream XOR ``data``; 32-byte key, 12-byte nonce."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 needs a 32-byte key and a 12-byte nonce")
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _block(key, counter + i // 64, nonce)
        chunk = data[i : i + 64]
        out[i : i + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


# ------------------------------------------------------------------------------------------------ NIP-44 v2


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def conversation_key(sk: "int | bytes", pubkey: bytes) -> bytes:
    """HKDF-extract(salt ``nip44-v2``, ECDH x-coordinate)."""
    try:
        shared = secp256k1.shared_x(sk, pubkey)
    except ValueError as e:
        raise Nip44Error(str(e)) from None
    return hmac.new(b"nip44-v2", shared, hashlib.sha256).digest()


def message_keys(conv_key: bytes, nonce: bytes) -> tuple[bytes, bytes, bytes]:
    """(chacha key, chacha nonce, hmac key) = HKDF-expand(conversation key, nonce, 76)."""
    if len(conv_key) != 32 or len(nonce) != 32:
        raise Nip44Error("conversation key and nonce are 32 bytes")
    k = _hkdf_expand(conv_key, nonce, 76)
    return k[:32], k[32:44], k[44:76]


def calc_padded_len(n: int) -> int:
    if n < 1:
        raise Nip44Error("message too short")
    if n <= 32:
        return 32
    nxt = 1 << ((n - 1).bit_length())
    chunk = 32 if nxt <= 256 else nxt // 8
    return chunk * ((n - 1) // chunk + 1)


def _pad(plain: bytes) -> bytes:
    n = len(plain)
    if not 1 <= n <= 65535:
        raise Nip44Error("plaintext must be 1 to 65535 bytes")
    return n.to_bytes(2, "big") + plain + bytes(calc_padded_len(n) - n)


def _unpad(padded: bytes) -> bytes:
    n = int.from_bytes(padded[:2], "big")
    plain = padded[2 : 2 + n]
    if n == 0 or len(plain) != n or len(padded) != 2 + calc_padded_len(n):
        raise Nip44Error("invalid padding")
    return plain


def encrypt(plaintext: str, conv_key: bytes, nonce: Optional[bytes] = None) -> str:
    """NIP-44 v2 payload (base64)."""
    nonce = secrets.token_bytes(32) if nonce is None else nonce
    ck, cn, hk = message_keys(conv_key, nonce)
    ct = chacha20(ck, cn, _pad(plaintext.encode("utf-8")))
    mac = hmac.new(hk, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(b"\x02" + nonce + ct + mac).decode()


def decrypt(payload: str, conv_key: bytes) -> str:
    """Decrypt a NIP-44 v2 payload. Raises :class:`Nip44Error`."""
    if not payload or payload[0] == "#":
        raise Nip44Error("unknown encryption version")
    if not 132 <= len(payload) <= 87472:
        raise Nip44Error("invalid payload size")
    try:
        data = base64.b64decode(payload, validate=True)
    except ValueError:
        raise Nip44Error("invalid base64") from None
    if not 99 <= len(data) <= 65603:
        raise Nip44Error("invalid data size")
    if data[0] != 2:
        raise Nip44Error(f"unknown version {data[0]}")
    nonce, ct, mac = data[1:33], data[33:-32], data[-32:]
    ck, cn, hk = message_keys(conv_key, nonce)
    if not hmac.compare_digest(hmac.new(hk, nonce + ct, hashlib.sha256).digest(), mac):
        raise Nip44Error("invalid MAC")
    try:
        return _unpad(chacha20(ck, cn, ct)).decode("utf-8")
    except UnicodeDecodeError:
        raise Nip44Error("plaintext is not UTF-8") from None


# ------------------------------------------------------------------------------------------------ NIP-59, NIP-17

SEAL_KIND = 13
WRAP_KIND = 1059
DM_KIND = 14
_TWO_DAYS = 2 * 24 * 3600


class GiftWrapError(SharenoteError):
    pass


class RumorTextError(GiftWrapError):
    """A rumor :func:`seal_with` / :func:`wrap_with` refuses to send (go-sharenote ``snp08.ErrRumorText``): a string of
    it (content or a tag element) holds U+FFFD or a lone surrogate (which JSON writes as an escape every reader reads as
    U+FFFD). Every reader drops such a seal or rumor (SNP-01 §Reading JSON, P3F4-10), so the sender is told now instead
    of the message vanishing (P3R5-PAR-02)."""


def _sendable_text(s: str) -> bool:
    if "\ufffd" in s:
        return False
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate: no UTF-8 at all
        return False
    return True


def check_rumor_text(r: Event) -> None:
    """Raise :class:`RumorTextError` when a string of rumor ``r`` holds U+FFFD or a lone surrogate."""
    if not _sendable_text(r.content) or not all(_sendable_text(v) for t in r.tags for v in t):
        raise RumorTextError("a rumor string holds U+FFFD or a lone surrogate: every reader would drop it")


def rumor(pubkey: str, kind: int, tags: Iterable[Sequence[str]], content: str, created_at: int) -> Event:
    """An unsigned event with its id: what a gift wrap carries."""
    return make_event(pubkey, kind, tags, content, created_at)


def _rumor_json(r: Event) -> str:
    d = r.to_dict()
    d.pop("sig", None)
    return json.dumps(d, separators=(",", ":"), ensure_ascii=False)


def _jitter(now: int) -> int:
    return now - secrets.randbelow(_TWO_DAYS)


class Sealer(Protocol):
    """A key that signs and holds NIP-44 v2 conversations: what a gift wrap needs of its sender (to seal) and of its
    recipient (to open). Its secret need not leave it — a keyring or a NIP-46 remote signer can be one;
    :class:`SecretKey` is one for a plain secret key. A failure (such as a locked key) raises its own error."""

    @property
    def public_key(self) -> str:
        """The key's x-only public key, 64 lowercase hex."""
        ...

    def sign(self, kind: int, tags: Iterable[Sequence[str]], content: str, created_at: int) -> Event:
        """The event signed by the key."""
        ...

    def encrypt(self, peer: str, plaintext: str) -> str:
        """``plaintext`` encrypted for ``peer`` under the NIP-44 v2 conversation key of this key and ``peer``'s."""
        ...

    def decrypt(self, peer: str, ciphertext: str) -> str:
        """A NIP-44 v2 payload ``peer`` sent to this key, opened. Raises :class:`Nip44Error` when it does not open."""
        ...


class SecretKey:
    """The :class:`Sealer` of a plain secret key, for tests and simple callers."""

    def __init__(self, sk: "int | bytes") -> None:
        self._sk = sk
        self._pub = secp256k1.xonly_public_key(sk).hex()

    @property
    def public_key(self) -> str:
        return self._pub

    def sign(self, kind: int, tags: Iterable[Sequence[str]], content: str, created_at: int) -> Event:
        return sign_event(self._sk, kind, tags, content, created_at)

    def encrypt(self, peer: str, plaintext: str) -> str:
        return encrypt(plaintext, conversation_key(self._sk, bytes.fromhex(peer)))

    def decrypt(self, peer: str, ciphertext: str) -> str:
        return decrypt(ciphertext, conversation_key(self._sk, bytes.fromhex(peer)))


def seal_with(sender: Sealer, r: Event, recipient: str, now: int, randomize: bool = True) -> Event:
    """``kind:13``: the rumor encrypted to ``recipient`` and signed by ``sender``; ``created_at`` is tweaked into
    the past (NIP-59) unless ``randomize`` is False. A rumor holding U+FFFD or a lone surrogate in any string raises
    :class:`RumorTextError`: every reader would drop it (SNP-01 §Reading JSON)."""
    check_rumor_text(r)
    return sender.sign(SEAL_KIND, [], sender.encrypt(recipient, _rumor_json(r)), _jitter(now) if randomize else now)


def seal(sender_sk: "int | bytes", r: Event, recipient: str, now: int, randomize: bool = True) -> Event:
    """:func:`seal_with` for a sender's secret key."""
    return seal_with(SecretKey(sender_sk), r, recipient, now, randomize)


def wrap_with(
    sender: Sealer,
    r: Event,
    recipient: str,
    now: int,
    extra_tags: Iterable[Sequence[str]] = (),
    randomize: bool = True,
) -> Event:
    """``kind:1059``: the seal by ``sender`` encrypted to ``recipient`` by a fresh key, tagged ``p`` (plus
    ``extra_tags``, e.g. an ``expiration``). Raises :class:`GiftWrapError` when ``recipient`` is not an x-only key, and
    :class:`RumorTextError` for a rumor holding U+FFFD or a lone surrogate (P3R5-PAR-02)."""
    if not (is_hex64(recipient) and secp256k1.is_valid_xonly(bytes.fromhex(recipient))):
        raise GiftWrapError("the recipient is not an x-only key")
    s = seal_with(sender, r, recipient, now, randomize)
    eph = SecretKey(secp256k1.generate_secret_key())
    tags = [["p", recipient], *[list(t) for t in extra_tags]]
    return eph.sign(WRAP_KIND, tags, eph.encrypt(recipient, s.to_json()), _jitter(now) if randomize else now)


def wrap(
    sender_sk: "int | bytes",
    r: Event,
    recipient: str,
    now: int,
    extra_tags: Iterable[Sequence[str]] = (),
    randomize: bool = True,
) -> Event:
    """:func:`wrap_with` for a sender's secret key."""
    return wrap_with(SecretKey(sender_sk), r, recipient, now, extra_tags, randomize)


@dataclass(frozen=True)
class Unwrapped:
    rumor: Event
    seal: Event
    wrap: Event


def unwrap_with(recipient: Sealer, w: Event) -> Unwrapped:
    """Open a gift wrap: it must be signed and name ``recipient`` in a ``p`` tag, the seal signed, and it is dropped
    when the seal's ``pubkey`` differs from the rumor's. The seal's and the rumor's JSON are read under SNP-01
    §Reading JSON as plaintexts (:func:`~sharenotelib.nostr.read_plaintext`), so a text another SDK reads differently —
    keys in another case or twice, a non-integer number, upper-case hex, invalid UTF-8, or U+FFFD in any string (which
    a remote signer's plaintext may hold for bytes it replaced, P3F4-10) — is never a seal or rumor here. The rumor comes back with its
    id computed (an id it carries must be that hash); a rumor whose created_at is past 2^53 − 1 comes back without an
    id and with created_at saturated at 2^64 − 1, for a rig to refuse ``created-at-range`` naming no rumor.

    Raises :class:`GiftWrapError`; an error of ``recipient`` other than :class:`Nip44Error` (such as a locked key)
    propagates.
    """
    try:
        if w.kind != WRAP_KIND or not verify_event(w):
            raise GiftWrapError("not a valid kind:1059 gift wrap")
        if not any(t and t[0] == recipient.public_key for t in w.all("p")):
            raise GiftWrapError("the gift wrap is not addressed to this key")
        try:
            s = read_plaintext(recipient.decrypt(w.pubkey, w.content))
        except EventError as e:  # created-at-range included: a seal past 2^53 - 1 is not one
            raise GiftWrapError(f"seal: {e}") from None
        if s.kind != SEAL_KIND or not s.id or not verify_event(s):
            raise GiftWrapError("not a valid kind:13 seal")
        plain = recipient.decrypt(s.pubkey, s.content)
    except (Nip44Error, EventError, ValueError) as e:
        raise GiftWrapError(str(e)) from None
    try:
        r = read_plaintext(plain)
    except CreatedAtRangeError as e:
        # SNP-01 §Reading an event: no id is computed over such a created_at; the rumor is returned without one so a
        # rig can refuse it created-at-range naming no rumor, and every other reader drops it.
        if e.event.pubkey != s.pubkey:
            raise GiftWrapError("the seal's pubkey differs from the rumor's") from None
        return Unwrapped(e.event, s, w)
    except EventError as e:
        raise GiftWrapError(f"rumor: {e}") from None
    if r.pubkey != s.pubkey:
        raise GiftWrapError("the seal's pubkey differs from the rumor's")
    rid = make_event(r.pubkey, r.kind, r.tags, r.content, r.created_at).id
    if r.id and r.id != rid:
        raise GiftWrapError("the rumor's id is not its NIP-01 id")
    return Unwrapped(Event(r.pubkey, r.created_at, r.kind, r.tags, r.content, rid, r.sig), s, w)


def unwrap(recipient_sk: "int | bytes", w: Event) -> Unwrapped:
    """:func:`unwrap_with` for a recipient's secret key. Raises :class:`GiftWrapError`."""
    try:
        recipient = SecretKey(recipient_sk)
    except ValueError as e:
        raise GiftWrapError(str(e)) from None
    return unwrap_with(recipient, w)


def private_message(
    sender_sk: "int | bytes", recipients: Sequence[str], content: str, created_at: int, tags: Iterable[Sequence[str]] = ()
) -> Event:
    """A NIP-17 ``kind:14`` rumor to ``recipients`` (``p`` tags first, then ``tags``)."""
    pub = secp256k1.xonly_public_key(sender_sk).hex()
    return rumor(pub, DM_KIND, [["p", p] for p in recipients] + [list(t) for t in tags], content, created_at)
