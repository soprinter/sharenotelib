"""BIP-340 Schnorr signatures and x-only public keys on secp256k1 — pure Python, stdlib only.

Correct, constant-structure arithmetic over Python integers; not hardened against side channels. It is what the
SDK needs to check SN4U identities (SNP-01 check 4), sign and verify NIP-01 events, and derive NIP-44 shared
secrets.
"""
from __future__ import annotations

import hashlib
import secrets
from typing import Optional, Tuple

__all__ = [
    "P",
    "N",
    "G",
    "lift_x",
    "is_valid_xonly",
    "secret_key",
    "generate_secret_key",
    "xonly_public_key",
    "sign",
    "verify",
    "shared_x",
    "tagged_hash",
]

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Point = Tuple[int, int]
_Jac = Tuple[int, int, int]  # Jacobian (X, Y, Z); Z == 0 is infinity


def _jdouble(p: _Jac) -> _Jac:
    x, y, z = p
    if z == 0 or y == 0:
        return (0, 1, 0)
    ysq = y * y % P
    s = 4 * x * ysq % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * ysq * ysq) % P
    nz = 2 * y * z % P
    return (nx, ny, nz)


def _jadd(p: _Jac, q: _Jac) -> _Jac:
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        return _jdouble(p) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    u1h2 = u1 * h2 % P
    nx = (r * r - h3 - 2 * u1h2) % P
    ny = (r * (u1h2 - nx) - s1 * h3) % P
    nz = h * z1 * z2 % P
    return (nx, ny, nz)


def _affine(p: _Jac) -> Optional[Point]:
    if p[2] == 0:
        return None
    zi = pow(p[2], -1, P)
    zi2 = zi * zi % P
    return (p[0] * zi2 % P, p[1] * zi2 * zi % P)


def _mul(pt: Point, k: int) -> Optional[Point]:
    acc: _Jac = (0, 1, 0)
    add: _Jac = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jadd(acc, add)
        add = _jdouble(add)
        k >>= 1
    return _affine(acc)


def _add(p: Optional[Point], q: Optional[Point]) -> Optional[Point]:
    jp: _Jac = (p[0], p[1], 1) if p else (0, 1, 0)
    jq: _Jac = (q[0], q[1], 1) if q else (0, 1, 0)
    return _affine(_jadd(jp, jq))


def tagged_hash(tag: str, msg: bytes) -> bytes:
    """BIP-340 tagged hash: SHA-256(SHA-256(tag) || SHA-256(tag) || msg)."""
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def lift_x(x: int) -> Optional[Point]:
    """The point with x-coordinate ``x`` and even y, or None when there is none (BIP-340 ``lift_x``)."""
    if not 0 <= x < P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return (x, y if y % 2 == 0 else P - y)


def is_valid_xonly(key: bytes) -> bool:
    """True when ``key`` is 32 bytes and a valid BIP-340 x-only public key."""
    return isinstance(key, (bytes, bytearray)) and len(key) == 32 and lift_x(int.from_bytes(key, "big")) is not None


def secret_key(sk: "int | bytes") -> int:
    """Normalise a secret key (int or 32 bytes) and check it is in [1, n-1]."""
    if isinstance(sk, (bytes, bytearray)):
        if len(sk) != 32:
            raise ValueError("secret key must be 32 bytes")
        sk = int.from_bytes(sk, "big")
    if not 1 <= sk < N:
        raise ValueError("secret key out of range")
    return sk


def generate_secret_key() -> bytes:
    """A fresh random secret key, 32 bytes."""
    while True:
        b = secrets.token_bytes(32)
        if 1 <= int.from_bytes(b, "big") < N:
            return b


def xonly_public_key(sk: "int | bytes") -> bytes:
    """The 32-byte x-only public key of a secret key."""
    pt = _mul(G, secret_key(sk))
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def sign(sk: "int | bytes", msg: bytes, aux: Optional[bytes] = None) -> bytes:
    """A 64-byte BIP-340 signature of ``msg``. ``aux`` is 32 bytes of auxiliary randomness (random if omitted)."""
    d0 = secret_key(sk)
    aux = secrets.token_bytes(32) if aux is None else aux
    if len(aux) != 32:
        raise ValueError("aux must be 32 bytes")
    pt = _mul(G, d0)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else N - d0
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    px = pt[0].to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % N
    if k0 == 0:
        raise ValueError("nonce is zero")  # negligible probability
    r = _mul(G, k0)
    assert r is not None
    k = k0 if r[1] % 2 == 0 else N - k0
    rx = r[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    sig = rx + ((k + e * d) % N).to_bytes(32, "big")
    if not verify(px, msg, sig):
        raise ValueError("signature self-check failed")
    return sig


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP-340 verification of a 64-byte signature over ``msg`` by a 32-byte x-only key."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    pt = lift_x(int.from_bytes(pubkey, "big"))
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if pt is None or r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % N
    rr = _add(_mul(G, s), _mul(pt, N - e) if e else None)
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r


def shared_x(sk: "int | bytes", pubkey: bytes) -> bytes:
    """ECDH: the 32-byte x-coordinate of ``sk`` times the point lifted from x-only ``pubkey`` (NIP-44)."""
    pt = lift_x(int.from_bytes(pubkey, "big")) if len(pubkey) == 32 else None
    if pt is None:
        raise ValueError("invalid x-only public key")
    q = _mul(pt, secret_key(sk))
    assert q is not None
    return q[0].to_bytes(32, "big")
