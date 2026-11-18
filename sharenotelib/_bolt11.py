"""BOLT 11 as a reader of a paid invoice reads it (SNP-05 §Settling, P3F9-1, P3F9P-4): a port of nmilat's
``nip57/bolt11.DecodeWith`` with every feature bit accepted, plus the one rule of nmilat's lenient
``nip57.DecodeBolt11`` (which ``nip57.ValidateZapReceipt`` runs) that it does not hold: a pico amount's digits fit an
int64. go-sharenote ``snp05.ReadZapReceipt`` runs both, so a Python reader refuses what either refuses.

Private: :func:`sharenotelib.snp05.read_zap_receipt` is its one caller. Not a general invoice library: it keeps the
amount, the payment hash and the description hash, and checks everything else only so far as a refusal goes.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

from .secp256k1 import G, N, P, _add, _mul, lift_x

#: The longest invoice string read (nmilat ``bolt11.MaxLength``).
MAX_LENGTH = 7089
_MAX_INT64 = 2**63 - 1

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_VAL = {c: i for i, c in enumerate(_CHARSET)}
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

# Tagged field types (BOLT 11 "Tagged Fields"): the bech32-charset index of their letter.
_P, _R, _9, _X, _F, _D, _S, _N, _H, _C, _M = 1, 3, 5, 6, 9, 13, 16, 19, 23, 24, 27
_TIMESTAMP_WORDS = 7
_SIGNATURE_WORDS = 104
_HASH_WORDS = 52
_PAYEE_WORDS = 53
_ROUTE_HOP = 51
# The largest x a Go time.Duration holds in seconds (nmilat: secs > MaxInt64 / time.Second is refused).
_MAX_EXPIRY = _MAX_INT64 // 1_000_000_000
# pico-units per unit of each multiplier letter; a whole coin is 10^12 pico-units.
_PICO = {"m": 10**9, "u": 10**6, "n": 10**3, "p": 1}


@dataclass(frozen=True)
class Invoice:
    """What a receipt reader keeps of a BOLT 11 invoice: the amount in msat (0 when it names none), the payment hash
    (64 lowercase hex) and the description hash (64 lowercase hex, "" when it carries a ``d`` field instead)."""

    amount_msat: int
    payment_hash: str
    description_hash: str


def _polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if top >> i & 1:
                chk ^= _GEN[i]
    return chk


def bech32_words(s: str) -> Optional[tuple[str, list[int]]]:
    """BIP-173 bech32 of any length (go-flokicoin ``bech32.DecodeNoLimit``): at least 8 characters, each 33–126, not
    mixed case, a human-readable part of 1 or more characters before the last ``1``, at least 6 data characters after
    it, a bech32 (not bech32m) checksum. The lowercase hrp and the 5-bit data words without the checksum, or None."""
    if len(s) < 8 or any(not 33 <= ord(c) <= 126 for c in s):
        return None
    if s.lower() != s and s.upper() != s:
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        return None
    hrp = s[:pos]
    d: list[int] = []
    for c in s[pos + 1:]:
        v = _VAL.get(c)
        if v is None:
            return None
        d.append(v)
    if _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + d) != 1:
        return None
    return hrp, d[:-6]


def convert_bits(words: list[int], pad: bool) -> Optional[bytes]:
    """5-bit words regrouped to bytes (go-flokicoin ``bech32.ConvertBits(…, 5, 8, pad)``): with ``pad`` the last
    partial byte zero-filled; without, a leftover group must be at most 4 bits, all zero. None for a bad leftover."""
    acc = bits = 0
    out = bytearray()
    for v in words:
        acc = acc << 5 | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append(acc >> bits & 0xFF)
            acc &= (1 << bits) - 1
    if pad:
        if bits:
            out.append(acc << (8 - bits) & 0xFF)
    elif bits > 4 or acc:
        return None
    return bytes(out)


def _parse_amount(amount: str) -> Optional[int]:
    """nmilat ``bolt11.ParseAmount``: "" is no amount (0); else a positive decimal without leading zeros and an
    optional multiplier (m, u, n, p), a whole msat that fits an int64. Plus nmilat ``nip57.decodeBolt11Amount``'s
    reading of a pico amount: its digits themselves an int64."""
    if amount == "":
        return 0
    digits, per_unit = amount, 10**12
    if amount[-1] in _PICO:
        digits, per_unit = amount[:-1], _PICO[amount[-1]]
    if digits == "" or digits[0] == "0" or any(c not in "0123456789" for c in digits):
        return None
    if per_unit == 1 and int(digits) > _MAX_INT64:
        return None
    pico = int(digits) * per_unit
    if pico % 10 or pico // 10 > _MAX_INT64:
        return None
    return pico // 10


def _parse_hrp(hrp: str) -> Optional[int]:
    """nmilat ``bolt11.ParseHRP``: ``ln``, a currency of 1 or more characters up to the first digit, then the
    amount. The amount in msat, or None."""
    if not hrp.startswith("ln"):
        return None
    i = 2
    while i < len(hrp) and not "0" <= hrp[i] <= "9":
        i += 1
    if i == 2:
        return None
    return _parse_amount(hrp[i:])


def _fixed32(field: list[int]) -> Optional[bytes]:
    if len(field) != _HASH_WORDS:
        return None
    b = convert_bits(field, False)
    return b if b is not None and len(b) == 32 else None


def _minimal_uint(field: list[int]) -> Optional[int]:
    """An x or c field: at most 64 bits, no leading zero word."""
    if len(field) > 13 or (len(field) == 13 and field[0] > 15):
        return None
    if field and field[0] == 0:
        return None
    v = 0
    for w in field:
        v = v << 5 | w
    return v


def _payee_point(b: bytes) -> Optional[tuple[int, int]]:
    """A 33-byte compressed secp256k1 public key (decred ``secp256k1.ParsePubKey``), or None."""
    if len(b) != 33 or b[0] not in (2, 3):
        return None
    pt = lift_x(int.from_bytes(b[1:], "big"))
    if pt is None:
        return None
    return pt if pt[1] % 2 == b[0] % 2 else (pt[0], P - pt[1])


def _signature_ok(hrp: str, data: list[int], sig_words: list[int], payee: Optional[tuple[int, int]]) -> bool:
    """nmilat ``bolt11.checkSignature``: the 65-byte signature over sha256(hrp ‖ data), verifying in low-S form
    against the n field when there is one (decred ``ecdsa.Verify``), else recovering a key (``ecdsa.RecoverCompact``,
    any S)."""
    sig = convert_bits(sig_words, False)
    if sig is None or len(sig) != 65 or sig[64] > 3:
        return False
    msg = convert_bits(data, True)
    assert msg is not None
    e = int.from_bytes(hashlib.sha256(hrp.encode("ascii") + msg).digest(), "big") % N
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    if payee is not None:
        if s > N // 2:
            return False
        w = pow(s, -1, N)
        x = _add(_mul(G, e * w % N) if e * w % N else None, _mul(payee, r * w % N))
        return x is not None and x[0] % N == r
    fx = r + (N if sig[64] & 2 else 0)
    if fx >= P:
        return False
    rp = lift_x(fx)
    if rp is None:
        return False
    if rp[1] % 2 != sig[64] & 1:
        rp = (rp[0], P - rp[1])
    sr = _mul(rp, s)
    eg = _mul(G, (N - e) % N) if e else None
    q = _add(sr, eg)
    if q is None:
        return False
    return _mul(q, pow(r, -1, N)) is not None


def decode(s: str) -> Optional[Invoice]:
    """Read an invoice as nmilat's ``bolt11.DecodeWith`` reads it with every feature bit accepted, the string as it
    stands (the lenient reader takes no ``lightning:`` prefix nor space): at most 7089 characters, the bech32
    checksum, the amount, exactly one p and one s field (52 words each), a d or an h field but not both (h 52 words,
    d UTF-8), at most one n (53 words, a public key), x, c and 9 — x and c minimal and at most 64 bits, x within a Go
    duration, 9 without a leading zero word —, every m, f (a known version's program) and r (whole route hops) field
    regrouping to bytes, no truncated field, and the signature. None for anything else."""
    if not isinstance(s, str) or len(s) > MAX_LENGTH:
        return None
    got = bech32_words(s)
    if got is None:
        return None
    hrp, words = got
    amount = _parse_hrp(hrp)
    if amount is None or len(words) < _TIMESTAMP_WORDS + _SIGNATURE_WORDS:
        return None
    data, sig_words = words[:-_SIGNATURE_WORDS], words[-_SIGNATURE_WORDS:]
    counts: dict[int, int] = {}
    payment_hash = desc_hash = b""
    payee: Optional[tuple[int, int]] = None
    rest = data[_TIMESTAMP_WORDS:]
    while rest:
        if len(rest) < 3:
            return None
        typ, n = rest[0], rest[1] << 5 | rest[2]
        if len(rest) < 3 + n:
            return None
        field, rest = rest[3:3 + n], rest[3 + n:]
        if typ in (_P, _S, _H, _D, _N, _X, _C, _9):
            counts[typ] = counts.get(typ, 0) + 1
            if counts[typ] > 1:
                return None
        if typ in (_P, _S, _H):
            b = _fixed32(field)
            if b is None:
                return None
            if typ == _P:
                payment_hash = b
            elif typ == _H:
                desc_hash = b
        elif typ == _D:
            b = convert_bits(field, False)
            if b is None:
                return None
            try:
                b.decode("utf-8")
            except UnicodeDecodeError:
                return None
        elif typ == _N:
            b = convert_bits(field, False) if len(field) == _PAYEE_WORDS else None
            payee = _payee_point(b) if b is not None else None
            if payee is None:
                return None
        elif typ == _X:
            secs = _minimal_uint(field)
            if secs is None or secs > _MAX_EXPIRY:
                return None
        elif typ == _C:
            if _minimal_uint(field) is None:
                return None
        elif typ == _9:
            if field and field[0] == 0:
                return None
        elif typ == _M:
            if convert_bits(field, False) is None:
                return None
        elif typ == _F:
            if not field or (field[0] <= 18 and convert_bits(field[1:], False) is None):
                return None
        elif typ == _R:
            b = convert_bits(field, False)
            if b is None or not b or len(b) % _ROUTE_HOP:
                return None
    if counts.get(_P) != 1 or counts.get(_S) != 1 or counts.get(_D, 0) + counts.get(_H, 0) != 1:
        return None
    if not _signature_ok(hrp, data, sig_words, payee):
        return None
    return Invoice(amount, payment_hash.hex(), desc_hash.hex())
