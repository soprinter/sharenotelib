"""SNP-03 §NSP's host rule — the one spelling of a host every SDK reads alike — and the URL forms built on it: an
endpoint (https), a relay (wss, P3F4-11), a stratum server (P3F4-11) and the https URL inside an LNURL (P3F5-10).
go-sharenote ``internal/hostrule``; every check here is byte for byte, never a general URL parser."""
from __future__ import annotations

import ipaddress

_DIGITS = frozenset("0123456789")
_HEX = frozenset("0123456789abcdef")
_HEX_ANY = frozenset("0123456789abcdefABCDEF")
_LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
_IPV6_CHARS = frozenset("0123456789abcdef:")
_PATH = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@/")


def authority(s: str, need_port: bool) -> bool:
    """``host[:port]`` under the host rule: a lowercase LDH DNS name — labels of 1 to 63 of a-z 0-9 -, not starting or
    ending with -, joined by single dots, at most 253 in all (A-labels only: an ``xn--`` label is checked as LDH only),
    no trailing dot — whose last label, when all digits or ``0x`` and hex digits, makes it an IPv4 address that must be
    a dotted quad (four decimal octets 0–255, no leading zero); or a bracketed IPv6 address in its RFC 5952 canonical
    text (lowercase hex, the longest zero run compressed, no zone, no embedded IPv4). The port is 1 to 65535 in decimal
    without sign or leading zero, required when ``need_port``. Nothing else."""
    port = ""
    has_port = False
    if s.startswith("["):
        i = s.find("]")
        if i < 0:
            return False
        host, rest = s[1:i], s[i + 1:]
        if rest:
            if rest[0] != ":":
                return False
            port, has_port = rest[1:], True
        if not is_canonical_ipv6(host):
            return False
    else:
        host = s
        i = s.find(":")
        if i >= 0:
            host, port, has_port = s[:i], s[i + 1:], True
        if not is_ldh_name(host) or ends_in_number(host) and not is_dotted_quad(host):
            return False
    if need_port and not has_port:
        return False
    return not has_port or is_port(port)


def url(s: str, scheme: str, need_port: bool, query: bool) -> bool:
    """``scheme://`` :func:`authority`, then nothing, a path ("/" and path characters) or, with ``query``, a path and
    a ``?`` query. Path and query characters are a-z A-Z 0-9 and ``- . _ ~ ! $ & ' ( ) * + , ; = : @ /``, and ``%``
    followed by two hex digits; the query also ``?``. No fragment, backslash, space, control or non-ASCII character."""
    prefix = scheme + "://"
    if not isinstance(s, str) or not s.startswith(prefix):
        return False
    rest = s[len(prefix):]
    end = len(rest)
    for j, c in enumerate(rest):
        if c in "/?":
            end = j
            break
    if not authority(rest[:end], need_port):
        return False
    path, has_q, q = rest[end:].partition("?")
    if has_q and not query:
        return False
    return _path_chars(path, False) and (not has_q or _path_chars(q, True))


def _path_chars(s: str, query: bool) -> bool:
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in _PATH or c == "?" and query:
            i += 1
        elif c == "%" and i + 2 < n and s[i + 1] in _HEX_ANY and s[i + 2] in _HEX_ANY:
            i += 3
        else:
            return False
    return True


def ends_in_number(h: str) -> bool:
    """A host whose last label is all digits, or ``0x`` and hex digits — one a WHATWG URL parser (browsers, Node) and
    ``inet_aton`` (Python) read as an IPv4 address in one of its shorthand forms (P3R3-PAR-03)."""
    last = h[h.rfind(".") + 1:]
    if last.startswith("0x"):
        return all(c in _HEX for c in last[2:])
    return all(c in _DIGITS for c in last)


def is_dotted_quad(h: str) -> bool:
    """Four decimal octets 0–255 joined by dots, none with a leading zero: the one IPv4 spelling every stack reads as
    the same address."""
    parts = h.split(".")
    return len(parts) == 4 and all(
        p != "" and len(p) <= 3 and all(c in _DIGITS for c in p) and (p == "0" or p[0] != "0") and int(p) <= 255
        for p in parts)


def is_ldh_name(h: str) -> bool:
    """A lowercase LDH DNS name of A-labels, at most 253 bytes."""
    if h == "" or len(h) > 253:
        return False
    for label in h.split("."):
        if label == "" or len(label) > 63 or label[0] == "-" or label[-1] == "-":
            return False
        if any(c not in _LDH for c in label):
            return False
    return True


def is_canonical_ipv6(h: str) -> bool:
    """An IPv6 address written exactly as RFC 5952 writes it, without zone or embedded IPv4."""
    if any(c not in _IPV6_CHARS for c in h):
        return False
    try:
        a = ipaddress.IPv6Address(h)
    except ValueError:
        return False
    # Python writes RFC 5952 text (lowercase, the first longest run of two or more zero groups compressed).
    return a.ipv4_mapped is None and str(a) == h


def is_port(p: str) -> bool:
    """1 to 65535 in decimal, no sign or leading zero."""
    if p == "" or len(p) > 5 or p[0] == "0" or any(c not in _DIGITS for c in p):
        return False
    return int(p) <= 65535


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_VAL = {c: i for i, c in enumerate(_BECH32)}
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if top >> i & 1:
                chk ^= _GEN[i]
    return chk


def bech32_decode(s: str, max_len: int) -> tuple[str, bytes] | None:
    """BIP-173 bech32 of any length up to ``max_len`` (go-sharenote ``internal/bech32.Decode``): ASCII, not mixed
    case, a human-readable part of 1 or more characters 33–126 before the last ``1``, at least 6 data characters
    after it and a bech32 (not bech32m) checksum. Returns the lowercase hrp and the data regrouped from 5-bit groups
    to bytes (the padding at most 4 zero bits), or None."""
    if len(s) > max_len or not s.isascii():
        return None
    if s.lower() != s and s.upper() != s:
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or len(s) - pos - 1 < 6:
        return None
    hrp = s[:pos]
    if any(not 33 <= ord(c) <= 126 for c in hrp):
        return None
    d: list[int] = []
    for c in s[pos + 1:]:
        v = _BECH32_VAL.get(c)
        if v is None:
            return None
        d.append(v)
    if _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + d) != 1:
        return None
    acc = bits = 0
    out = bytearray()
    for v in d[:-6]:
        acc = acc << 5 | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append(acc >> bits & 0xFF)
            acc &= (1 << bits) - 1
    if bits >= 5 or acc != 0:
        return None
    return hrp, bytes(out)


def bech32_encode(hrp: str, data: bytes) -> str:
    """Lowercase bech32 (not bech32m) of ``data`` under ``hrp``: the inverse of :func:`bech32_decode` (for tests and
    building LNURLs)."""
    d: list[int] = []
    acc = bits = 0
    for b in data:
        acc = acc << 8 | b
        bits += 8
        while bits >= 5:
            bits -= 5
            d.append(acc >> bits & 31)
        acc &= (1 << bits) - 1
    if bits:
        d.append(acc << (5 - bits) & 31)
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + d + [0] * 6
    chk = _polymod(values) ^ 1
    return hrp + "1" + "".join(_BECH32[v] for v in d) + "".join(_BECH32[chk >> 5 * (5 - i) & 31] for i in range(6))
