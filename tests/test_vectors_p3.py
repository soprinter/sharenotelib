"""Every case of go-sharenote's P3 vector files (tests/vectors-p3, copies of go-sharenote testdata/vectors-p3):
the SDK's outcome equals the case's ``expect`` exactly (same keys, same values)."""
from __future__ import annotations

import json
import pathlib

import pytest

from sharenotelib.vectors_p3 import run_case

HERE = pathlib.Path(__file__).parent / "vectors-p3"
FILES = ["snp03-nsp.json", "snp04-pricing.json", "snp05-zaps.json", "snp06-zap.json"]


def _cases():
    for f in FILES:
        for i, c in enumerate(json.loads((HERE / f).read_text())["cases"]):
            yield pytest.param(c, id=f"{f[:-5]}[{i}] {c['kind']}: {c['case']}")


@pytest.mark.parametrize("case", list(_cases()))
def test_p3_case(case):
    assert run_case(case) == case["expect"]
