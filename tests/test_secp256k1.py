"""BIP-340 against the upstream test vectors, plus key handling and ECDH."""
import csv

import pytest
from hypothesis import given, settings, strategies as st

from sharenotelib import secp256k1 as ec

from conftest import EXTERNAL

ROWS = list(csv.DictReader((EXTERNAL / "bip340.csv").open()))


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["index"])
def test_bip340_vectors(row):
    pub = bytes.fromhex(row["public key"])
    msg = bytes.fromhex(row["message"])
    sig = bytes.fromhex(row["signature"])
    expect = row["verification result"] == "TRUE"
    assert ec.verify(pub, msg, sig) is expect
    if row["secret key"]:
        sk = bytes.fromhex(row["secret key"])
        assert ec.xonly_public_key(sk) == pub
        assert ec.sign(sk, msg, bytes.fromhex(row["aux_rand"])) == sig


def test_valid_xonly():
    assert ec.is_valid_xonly(bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
    assert not ec.is_valid_xonly(b"\0" * 32)
    assert not ec.is_valid_xonly(b"\xff" * 32)  # x >= p
    assert not ec.is_valid_xonly(b"\x01" * 31)  # wrong length
    assert not ec.is_valid_xonly("00" * 32)  # not bytes


def test_secret_key_range():
    for bad in (0, ec.N, ec.N + 1, -1):
        with pytest.raises(ValueError):
            ec.secret_key(bad)
    with pytest.raises(ValueError):
        ec.secret_key(b"\x01" * 31)
    assert ec.secret_key(b"\x00" * 31 + b"\x05") == 5
    k = ec.generate_secret_key()
    assert len(k) == 32 and 1 <= int.from_bytes(k, "big") < ec.N


def test_sign_rejects_bad_aux():
    with pytest.raises(ValueError):
        ec.sign(1, b"m", b"short")


def test_verify_rejects_wrong_lengths():
    sig = ec.sign(7, b"x" * 32, b"\0" * 32)
    pub = ec.xonly_public_key(7)
    assert ec.verify(pub, b"x" * 32, sig)
    assert not ec.verify(pub[:31], b"x" * 32, sig)
    assert not ec.verify(pub, b"x" * 32, sig[:63])
    assert not ec.verify(pub, b"y" * 32, sig)


def test_shared_x_symmetric():
    a, b = 0xA11CE, 0xB0B
    assert ec.shared_x(a, ec.xonly_public_key(b)) == ec.shared_x(b, ec.xonly_public_key(a))
    with pytest.raises(ValueError):
        ec.shared_x(a, b"\0" * 32)


@settings(max_examples=25, deadline=None)
@given(st.integers(min_value=1, max_value=ec.N - 1), st.binary(max_size=64), st.binary(min_size=32, max_size=32))
def test_sign_verify_roundtrip(sk, msg, aux):
    sig = ec.sign(sk, msg, aux)
    assert ec.verify(ec.xonly_public_key(sk), msg, sig)
    bad = bytes([sig[0] ^ 1]) + sig[1:]
    assert not ec.verify(ec.xonly_public_key(sk), msg, bad)
