"""A BOLT 11 writer for the receipt tests (P3F9-1): any field, in any order, signed with any key, low or high S — so
every refusal of sharenotelib._bolt11 can be reached. Test code only: a deterministic nonce, not RFC 6979."""
from __future__ import annotations

import hashlib
from typing import Iterable, Optional, Sequence

from sharenotelib.secp256k1 import G, N, _mul

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values: Iterable[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if top >> i & 1:
                chk ^= _GEN[i]
    return chk


def bech32(hrp: str, words: Sequence[int]) -> str:
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + list(words)
    chk = _polymod(values + [0] * 6) ^ 1
    return hrp + "1" + "".join(CHARSET[w] for w in words) + "".join(CHARSET[chk >> 5 * (5 - i) & 31] for i in range(6))


def to_words(b: bytes) -> list[int]:
    acc = bits = 0
    out: list[int] = []
    for x in b:
        acc = acc << 8 | x
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(acc >> bits & 31)
    if bits:
        out.append(acc << (5 - bits) & 31)
    return out


def from_words(words: Sequence[int]) -> bytes:
    acc = bits = 0
    out = bytearray()
    for v in words:
        acc = acc << 5 | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append(acc >> bits & 0xFF)
    if bits:
        out.append(acc << (8 - bits) & 0xFF)
    return bytes(out)


def uint_words(v: int, n: Optional[int] = None) -> list[int]:
    out: list[int] = []
    while v:
        out.insert(0, v & 31)
        v >>= 5
    if n is not None:
        out = [0] * (n - len(out)) + out
    return out


def field(letter: str, words: Sequence[int]) -> list[int]:
    return [CHARSET.index(letter), len(words) >> 5, len(words) & 31, *words]


def compressed(sk: int) -> bytes:
    pt = _mul(G, sk)
    assert pt is not None
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def sign(sk: int, digest: bytes, high_s: bool = False) -> bytes:
    """ECDSA over secp256k1 with a recovery id: 64 bytes r ‖ s, then the id; low S unless ``high_s``."""
    e = int.from_bytes(digest, "big") % N
    k = int.from_bytes(hashlib.sha256(sk.to_bytes(32, "big") + digest).digest(), "big") % N or 1
    rp = _mul(G, k)
    assert rp is not None
    r = rp[0] % N
    s = pow(k, -1, N) * (e + r * sk) % N
    recid = (rp[1] & 1) | (2 if rp[0] >= N else 0)
    if (s > N // 2) != high_s:
        s, recid = N - s, recid ^ 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recid])


SK = 0x1D5D1A7E  # the payee node's key


def invoice(hrp: str = "lnbc1u", payment_hash: bytes = b"\x11" * 32, description_hash: Optional[bytes] = b"\x22" * 32,
            secret: bytes = b"\x33" * 32, extra: Sequence[Sequence[int]] = (), fields: Optional[Sequence[Sequence[int]]] = None,
            sk: int = SK, high_s: bool = False, payee_n: Optional[bytes] = None, timestamp: int = 1_700_000_000,
            sig: Optional[bytes] = None) -> str:
    """An invoice: ``fields`` (each from :func:`field`) or the default p, s and h (and ``extra`` after them), an n
    field when ``payee_n`` is given, signed by ``sk``."""
    if fields is None:
        fs = [field("p", to_words(payment_hash)), field("s", to_words(secret))]
        if description_hash is not None:
            fs.append(field("h", to_words(description_hash)))
        fs += [list(x) for x in extra]
    else:
        fs = [list(x) for x in fields]
    if payee_n is not None:
        fs.append(field("n", to_words(payee_n)))
    data = uint_words(timestamp, 7) + [w for f in fs for w in f]
    digest = hashlib.sha256(hrp.encode() + from_words(data)).digest()
    return bech32(hrp, data + to_words(sig if sig is not None else sign(sk, digest, high_s)))


def amount_hrp(msat: int, prefix: str = "lnbc") -> str:
    """The shortest hrp naming ``msat``."""
    for suffix, unit in (("", 10**11), ("m", 10**8), ("u", 10**5), ("n", 100)):
        if msat % unit == 0:
            return f"{prefix}{msat // unit}{suffix}"
    return f"{prefix}{msat * 10}p"
