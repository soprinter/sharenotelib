"""Base58check and segwit (BIP173 bech32 for version 0, BIP350 bech32m for 1–16) codecs, as go-sharenote types."""
from __future__ import annotations

from ..snp01 import sha256d

__all__ = ["base58check_encode", "base58check_decode", "segwit_encode", "segwit_decode", "convert_bits",
           "BECH32_CONST", "BECH32M_CONST", "CodecError"]

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(B58)}
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


class CodecError(ValueError):
    """Why a string is not base58check or segwit (an internal reason, wrapped by the address errors)."""


def base58check_encode(payload: bytes) -> str:
    b = bytes(payload) + sha256d(bytes(payload))[:4]
    n = int.from_bytes(b, "big")
    out = []
    while n > 0:
        n, m = divmod(n, 58)
        out.append(B58[m])
    for x in b:
        if x != 0:
            break
        out.append("1")
    return "".join(reversed(out))


def base58check_decode(s: str) -> bytes:
    n = 0
    for ch in s:
        d = _B58_INDEX.get(ch)
        if d is None:
            raise CodecError(f"character {ch!r} is not base58")
        n = n * 58 + d
    zeros = len(s) - len(s.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    b = b"\x00" * zeros + body
    if len(b) < 5:
        raise CodecError("base58 string too short")
    payload, check = b[:-4], b[-4:]
    if sha256d(payload)[:4] != check:
        raise CodecError("bad base58 checksum")
    return payload


def _polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def convert_bits(data: bytes | list[int], frm: int, to: int, pad: bool) -> bytes:
    acc = nbits = 0
    maxv = (1 << to) - 1
    out = bytearray()
    for v in data:
        if v >> frm:
            raise CodecError("bad data value")
        acc = (acc << frm) | v
        nbits += frm
        while nbits >= to:
            nbits -= to
            out.append((acc >> nbits) & maxv)
    if pad and nbits > 0:
        out.append((acc << (to - nbits)) & maxv)
    elif not pad and (nbits >= frm or (acc << (to - nbits)) & maxv):
        raise CodecError("bad padding")
    return bytes(out)


def segwit_decode(s: str) -> tuple[str, int, bytes]:
    """(hrp, version, program) of a segwit address, the checksum variant checked against the version."""
    if s.lower() != s and s.upper() != s:
        raise CodecError("mixed case")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        raise CodecError("no separator or too short")
    hrp = s[:pos]
    data = []
    for ch in s[pos + 1:]:
        d = BECH32_CHARSET.find(ch) if len(ch) == 1 and ch.isascii() else -1
        if d < 0:
            raise CodecError(f"character {ch!r} is not bech32")
        data.append(d)
    for ch in hrp:
        if not 33 <= ord(ch) <= 126:
            raise CodecError("bad prefix character")
    chk = _polymod(_hrp_expand(hrp) + data)
    data = data[:-6]
    if not data:
        raise CodecError("no witness version")
    ver = data[0]
    if ver > 16:
        raise CodecError("witness version above 16")
    if (ver == 0 and chk != BECH32_CONST) or (ver > 0 and chk != BECH32M_CONST):
        raise CodecError("bad bech32 checksum")
    prog = convert_bits(data[1:], 5, 8, False)
    if len(prog) < 2 or len(prog) > 40:
        raise CodecError("witness program size")
    if ver == 0 and len(prog) not in (20, 32):
        raise CodecError("version 0 program is neither 20 nor 32 bytes")
    return hrp, ver, prog


def segwit_encode(hrp: str, ver: int, prog: bytes, const: int | None = None) -> str:
    """The segwit address of (hrp, ver, prog); ``const`` overrides the checksum constant (for tests)."""
    data = [ver] + list(convert_bits(prog, 8, 5, True))
    k = const if const is not None else (BECH32_CONST if ver == 0 else BECH32M_CONST)
    mod = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ k
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data) + "".join(
        BECH32_CHARSET[(mod >> (5 * (5 - i))) & 31] for i in range(6))
