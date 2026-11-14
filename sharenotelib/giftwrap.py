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
from typing import Iterable, Optional, Sequence

from . import secp256k1
from .errors import SharenoteError
from .nostr import Event, EventError, make_event, sign_event, verify_event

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
    "rumor",
    "seal",
    "wrap",
    "unwrap",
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


def rumor(pubkey: str, kind: int, tags: Iterable[Sequence[str]], content: str, created_at: int) -> Event:
    """An unsigned event with its id: what a gift wrap carries."""
    return make_event(pubkey, kind, tags, content, created_at)


def _rumor_json(r: Event) -> str:
    d = r.to_dict()
    d.pop("sig", None)
    return json.dumps(d, separators=(",", ":"), ensure_ascii=False)


def _jitter(now: int) -> int:
    return now - secrets.randbelow(_TWO_DAYS)


def seal(sender_sk: "int | bytes", r: Event, recipient: str, now: int, randomize: bool = True) -> Event:
    """``kind:13``: the rumor encrypted to ``recipient`` and signed by the sender; ``created_at`` is tweaked into
    the past (NIP-59) unless ``randomize`` is False."""
    ck = conversation_key(sender_sk, bytes.fromhex(recipient))
    return sign_event(sender_sk, SEAL_KIND, [], encrypt(_rumor_json(r), ck), _jitter(now) if randomize else now)


def wrap(
    sender_sk: "int | bytes",
    r: Event,
    recipient: str,
    now: int,
    extra_tags: Iterable[Sequence[str]] = (),
    randomize: bool = True,
) -> Event:
    """``kind:1059``: the seal encrypted to ``recipient`` by a fresh key, tagged ``p`` (plus ``extra_tags``, e.g.
    an ``expiration``)."""
    s = seal(sender_sk, r, recipient, now, randomize)
    eph = secp256k1.generate_secret_key()
    ck = conversation_key(eph, bytes.fromhex(recipient))
    tags = [["p", recipient], *[list(t) for t in extra_tags]]
    return sign_event(eph, WRAP_KIND, tags, encrypt(s.to_json(), ck), _jitter(now) if randomize else now)


@dataclass(frozen=True)
class Unwrapped:
    rumor: Event
    seal: Event
    wrap: Event


def unwrap(recipient_sk: "int | bytes", w: Event) -> Unwrapped:
    """Open a gift wrap: check both signatures and drop it when the seal's ``pubkey`` differs from the rumor's.

    Raises :class:`GiftWrapError`.
    """
    try:
        if w.kind != WRAP_KIND or not verify_event(w):
            raise GiftWrapError("not a valid kind:1059 gift wrap")
        s = Event.from_json(decrypt(w.content, conversation_key(recipient_sk, bytes.fromhex(w.pubkey))))
        if s.kind != SEAL_KIND or not verify_event(s):
            raise GiftWrapError("not a valid kind:13 seal")
        r = Event.from_json(decrypt(s.content, conversation_key(recipient_sk, bytes.fromhex(s.pubkey))))
    except (Nip44Error, EventError, ValueError) as e:
        raise GiftWrapError(str(e)) from None
    if r.pubkey != s.pubkey:
        raise GiftWrapError("the seal's pubkey differs from the rumor's")
    if r.id != make_event(r.pubkey, r.kind, r.tags, r.content, r.created_at).id:
        raise GiftWrapError("the rumor's id is not its NIP-01 id")
    return Unwrapped(r, s, w)


def private_message(
    sender_sk: "int | bytes", recipients: Sequence[str], content: str, created_at: int, tags: Iterable[Sequence[str]] = ()
) -> Event:
    """A NIP-17 ``kind:14`` rumor to ``recipients`` (``p`` tags first, then ``tags``)."""
    pub = secp256k1.xonly_public_key(sender_sk).hex()
    return rumor(pub, DM_KIND, [["p", p] for p in recipients] + [list(t) for t in tags], content, created_at)
