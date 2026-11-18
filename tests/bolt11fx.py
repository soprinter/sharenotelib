"""A bolt11 writer for the receipt tests (P3F9-1, P3F10-2): any human-readable part, any field in any order, any
signature words, a bech32 or bech32m checksum — so every rule of SNP-05's bolt11 grammar (snp05.read_bolt11) can be
reached. A reader never checks the signature, so it is 104 words of filler."""
from __future__ import annotations

from typing import Iterable, Optional, Sequence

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


BECH32M = 0x2BC830A3


def bech32(hrp: str, words: Sequence[int], const: int = 1) -> str:
    """``hrp``, ``1``, the words and their checksum: bech32 (const 1), or bech32m (:data:`BECH32M`)."""
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + list(words)
    chk = _polymod(values + [0] * 6) ^ const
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


SIG = [1] * 104  # the signature's 104 words: never read


def invoice(hrp: str = "lnbc1u", payment_hash: bytes = b"\x11" * 32, description_hash: Optional[bytes] = b"\x22" * 32,
            secret: bytes = b"\x33" * 32, extra: Sequence[Sequence[int]] = (), fields: Optional[Sequence[Sequence[int]]] = None,
            timestamp: int = 1_700_000_000, sig: Sequence[int] = SIG, const: int = 1) -> str:
    """An invoice: ``fields`` (each from :func:`field`, or any words) or the default p, s and h (and ``extra`` after
    them), then the signature words ``sig``, under a bech32 (or with ``const``, bech32m) checksum."""
    if fields is None:
        fs = [field("p", to_words(payment_hash)), field("s", to_words(secret))]
        if description_hash is not None:
            fs.append(field("h", to_words(description_hash)))
        fs += [list(x) for x in extra]
    else:
        fs = [list(x) for x in fields]
    data = uint_words(timestamp, 7) + [w for f in fs for w in f]
    return bech32(hrp, data + list(sig), const)


def amount_hrp(msat: int, prefix: str = "lnbc") -> str:
    """The shortest hrp naming ``msat``."""
    for suffix, unit in (("", 10**11), ("m", 10**8), ("u", 10**5), ("n", 100)):
        if msat % unit == 0:
            return f"{prefix}{msat // unit}{suffix}"
    return f"{prefix}{msat * 10}p"
