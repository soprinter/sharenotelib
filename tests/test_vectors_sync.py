"""tests/vectors must be byte-identical to the snps repository's vectors/ (the shared conformance suite).

The snps checkout is found at $SNPS_DIR, else next to this repository (../snps). CI checks it out there.
"""
import os
import pathlib

HERE = pathlib.Path(__file__).parent
SNPS = pathlib.Path(os.environ.get("SNPS_DIR", HERE.parent.parent / "snps"))


def test_snps_checkout_present():
    assert (SNPS / "vectors").is_dir(), f"snps checkout not found at {SNPS} (set SNPS_DIR)"


def test_same_files():
    ours = sorted(p.name for p in (HERE / "vectors").glob("*.json"))
    theirs = sorted(p.name for p in (SNPS / "vectors").glob("*.json"))
    assert ours == theirs


def test_identical_bytes():
    for p in (SNPS / "vectors").glob("*.json"):
        assert (HERE / "vectors" / p.name).read_bytes() == p.read_bytes(), p.name

