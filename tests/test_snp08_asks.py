"""SNP-08 ask side as a P3 file (decision INT-2): every case of tests/vectors-p3/snp08-asks.json (a copy of
go-sharenote testdata/vectors-p3) gives exactly its expect, through the CLI glue (``run_case``) and through the
package API directly — the rig scripts also on a rig restarted over the same store before every step."""
from __future__ import annotations

import json
import pathlib

import pytest

from sharenotelib import giftwrap, snp08
from sharenotelib.nostr import Event
from sharenotelib.snp01 import ZBit
from sharenotelib.snp08 import Ask, InvalidAsk, ReportRequest, Rig, Status
from sharenotelib.vectors_p3 import run_case

from conftest import BOB, NOW, pk

HERE = pathlib.Path(__file__).parent / "vectors-p3"
P3 = json.loads((HERE / "snp08-asks.json").read_text())["cases"]
B = pk(BOB).hex()


def _rumor(d):
    return Event.from_dict({**d, "id": giftwrap.rumor(d["pubkey"], d["kind"], d["tags"], d["content"], d["created_at"]).id})


def test_vector_file_size():
    kinds = [c["kind"] for c in P3]
    assert len(P3) == 39
    assert (kinds.count("rig"), kinds.count("ask"), kinds.count("report_request")) == (6, 17, 16)


@pytest.mark.parametrize("case", P3, ids=lambda c: f"{c['kind']}: {c['case']}")
def test_p3_case(case):
    assert run_case(case) == case["expect"]


def _step(rig: Rig, i) -> list:
    k = i["kind"]
    if k == "ask":
        return rig.receive(_rumor(i["rumor"]), i["now"])
    if k == "tick":
        return rig.tick(i["now"])
    if k == "mined":
        return rig.mined(int(i["weight"]), i["now"])  # one note of that weight
    if k == "stop":
        return rig.stop(i["owner"], i["d"], i["now"])
    if k == "forget":
        rig.prune(i["now"])
        return []
    if k == "progress":
        return rig.progress()
    raise AssertionError(f"input kind {k!r}")


@pytest.mark.parametrize("restart", [False, True], ids=["one", "restarted"])
@pytest.mark.parametrize("case", [c for c in P3 if c["kind"] == "rig"], ids=lambda c: c["case"])
def test_rig_direct(case, restart):
    """The rig scripts through snp08.Rig; restarted: a new rig over the same store before every step answers the
    same, and every status round-trips through its rumor."""
    cfg = case["rig"]
    store = snp08.MemoryRigStore()

    def mk() -> Rig:
        return Rig(cfg["owners"], cfg["algorithms"], ZBit.parse(cfg["default_z"]), max_queue=cfg.get("max_queue"),
                   max_ahead=cfg.get("max_ahead"), store=store)

    rig = mk()
    want = {s["case"]: s["statuses"] for s in case["expect"]["steps"]}
    assert [s["case"] for s in case["steps"]] == list(want)
    for step in case["steps"]:
        if restart:
            rig = mk()
        got = _step(rig, step["input"])
        assert [g.to_dict() for g in got] == want[step["case"]], step["case"]
        for g in got:
            assert Status.from_rumor(g.rumor(B, NOW)) == g, step["case"]


@pytest.mark.parametrize("case", [c for c in P3 if c["kind"] == "ask"], ids=lambda c: c["case"])
def test_ask_direct(case):
    try:
        Ask.from_rumor(_rumor(case["rumor"]))
        ok = True
    except InvalidAsk:
        ok = False
    assert ok is case["expect"]["valid"]


@pytest.mark.parametrize("case", [c for c in P3 if c["kind"] == "report_request"], ids=lambda c: c["case"])
def test_report_request_direct(case):
    try:
        ReportRequest.from_rumor(_rumor(case["rumor"]), case["now"])
        got = "valid"
    except snp08.RequestExpired:
        got = "expired"
    except snp08.SharenoteError:
        got = "invalid"
    assert got == case["expect"]["answer"]
