"""Shared test helpers: the SNP vectors (copied from the snps repo) and the fixed keys they use."""
from __future__ import annotations

import json
import pathlib
from functools import lru_cache

import pytest

from sharenotelib import secp256k1

HERE = pathlib.Path(__file__).parent
VECTORS = HERE / "vectors"  # exactly the snps vectors/ set, byte for byte (test_vectors_sync)
# snps' SNP-04, SNP-05 and SNP-06 files as they stood before the P3 specs (offers without the pricing tag, quotes with
# an invoice), frozen: byte for byte go-sharenote internal/vectors/legacy, never synced. The package tests read
# snp04/snp05 migrated (migrate_legacy.py) and take snp06's announcement, order and notes as inputs.
LEGACY = HERE / "legacy"
EXTERNAL = HERE / "external"

# The secret keys the snps vector builder uses (snps/vectors/build.py).
ALICE, BOB, CAROL, MALLORY, ISSUER, SERVICE, PROVIDER = 0xA11CE, 0xB0B, 0xCA401, 0xBAD, 0x155E, 0x5E4, 0x9A0
NOW = 1731000000


@lru_cache(maxsize=None)
def pk(sk: int) -> bytes:
    return secp256k1.xonly_public_key(sk)


@lru_cache(maxsize=None)
def _load(name: str):
    return json.loads((VECTORS / name).read_text())


def vector(name: str):
    """A parsed SNP vector file, e.g. ``vector("snp01.json")``."""
    return _load(name)


@lru_cache(maxsize=None)
def legacy(name: str):
    """A parsed frozen pre-P3 file of tests/legacy, e.g. ``legacy("snp06.json")``."""
    return json.loads((LEGACY / name).read_text())


def case(file: str, name: str):
    """The case named ``name`` of a P3-layout vector file."""
    return next(c for c in vector(file)["cases"] if c["case"] == name)


@pytest.fixture
def v01():
    return vector("snp01.json")


def bolt11(hrp: str = "lnbc10n", ts: int = NOW, x: "int | None" = 600, tag: int = 0) -> str:
    """A BOLT11 invoice in form, as the snps vector builder writes them: hrp, timestamp, payment hash (its first word
    ``tag``) and secret, an ``x`` field (none when None), a zero 104-word signature and a bech32 checksum."""
    from sharenotelib.snp05 import _BECH32, _polymod

    def words(n: int, k: int) -> list[int]:
        return [(n >> 5 * (k - 1 - i)) & 31 for i in range(k)]

    data = words(ts, 7) + [1] + words(52, 2) + [tag] + [0] * 51 + [16] + words(52, 2) + [0] * 52
    if x is not None:
        xw = words(x, max(1, (x.bit_length() + 4) // 5))
        data += [6] + words(len(xw), 2) + xw
    data += [0] * 104
    mod = _polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data + [0] * 6) ^ 1
    return hrp + "1" + "".join(_BECH32[d] for d in data + [(mod >> 5 * (5 - i)) & 31 for i in range(6)])
