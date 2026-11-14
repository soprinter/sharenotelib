"""Shared test helpers: the SNP vectors (copied from the snps repo) and the fixed keys they use."""
from __future__ import annotations

import json
import pathlib
from functools import lru_cache

import pytest

from sharenotelib import secp256k1

HERE = pathlib.Path(__file__).parent
VECTORS = HERE / "vectors"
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


@pytest.fixture
def v01():
    return vector("snp01.json")
