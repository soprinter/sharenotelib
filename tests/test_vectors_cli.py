"""The parity CLI (``python -m sharenotelib.vectors_cli``): its outcomes over tests/vectors agree with what each
vector file states, its output is canonical, and extra.json kinds run (the full cross-SDK comparison is go-sharenote's
scripts/parity/run.sh, run in CI)."""
import json
import pathlib
import subprocess
import sys

import pytest

from sharenotelib import snp01, vectors_cli
from sharenotelib.nostr import sign_event
from sharenotelib.snp01 import Record, ZBit

from conftest import ALICE, NOW, pk

HERE = pathlib.Path(__file__).parent
FILES = sorted((HERE / "vectors").glob("*.json"))


def cli(path) -> str:
    p = subprocess.run([sys.executable, "-m", "sharenotelib.vectors_cli", str(path)], capture_output=True, check=True)
    return p.stdout.decode("utf-8")


@pytest.fixture(scope="module")
def got():
    return {p.stem: json.loads(cli(p)) for p in FILES}


def want(name):
    return json.loads((HERE / "vectors" / f"{name}.json").read_text())


def test_every_vector_file_has_outcomes():
    assert {p.stem for p in FILES} == set(vectors_cli.FILES) - {"extra"}


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_output_is_canonical(path):
    out = cli(path)
    assert out.endswith("\n") and out.count("\n") == 1
    assert out == json.dumps(json.loads(out), sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    assert out == vectors_cli.canonical(vectors_cli.run(path))  # deterministic


def test_snp01(got):
    g, w = got["snp01"], want("snp01")
    assert [r["verdict"] for r in g["records"]] == [r["verdict"] for r in w["records"]]
    for r, v in zip(g["records"], w["records"]):
        if r["verdict"] != "ATTRIBUTED" and v["section"].startswith("Verification check "):
            assert r["check"] == int(v["section"].rsplit(" ", 1)[1]), v["case"]
        assert (r["H"] is None) is (r["verdict"] != "ATTRIBUTED")
    assert [e["verdict"] for e in g["events"]] == [e["verdict"] for e in w["events"]]
    assert [s["shares"] for s in g["split"]] == [s["shares"] for s in w["split"]]
    assert [z["zbit"] for z in g["readback"]] == [r["zbit"] for r in w["readback"]]
    assert [a["zbit"] for a in g["adding"]] == [a["zbit"] for a in w["adding"]]
    assert g["worked_example"]["H"] == w["worked_example"]["H"]


def test_snp02(got):
    for g, w in zip(got["snp02-merged"]["vectors"], want("snp02-merged")["vectors"]):
        assert (g["H"], g["zchain_hash"], g["aux_root"], g["slot"]) == (w["H"], w["zchain_hash"], w["aux_root"], w["slot"])
        assert [r["check"] for r in g["rejects"]] == [r["check"] for r in w["rejects"]]
    assert got["snp02-merged"]["skip"]["verdict"] == "SKIP"


def test_snp03(got):
    g, w = got["snp03"], want("snp03")
    for k in ("provider", "nsp", "pay", "pay_lightning"):
        assert g[k]["valid"] and g[k]["address"] == w["addresses"][k], k
    assert g["withdrawal"] == [{"case": c["case"], "withdrawn": c["withdrawn"], "expired": c["expired"], "live": not (c["withdrawn"] or c["expired"])}
                               for c in w["withdrawal"]]
    assert g["expiration_edges"] == [{"case": c["case"], "valid": c["valid"]} for c in w["expiration_edges"]]
    assert w["provider_url"] and g["provider_url"] == [{"case": c["case"], "valid": c["valid"]} for c in w["provider_url"]]
    assert "url" not in g["provider"]
    assert w["tag_edges"] and g["tag_edges"] == [{"case": c["case"], "valid": c["valid"]} for c in w["tag_edges"]]


def test_snp04(got):
    g, w = got["snp04"], want("snp04")
    assert [r["rule"] for r in g["invalid_offers"]] == [r["rule"] for r in w["invalid_offers"]]
    assert w["offer_edges"] and g["offer_edges"] == [{"case": c["case"], "valid": c["valid"]} for c in w["offer_edges"]]
    assert [r["fails"] for r in g["not_answering"]] == [r["fails_check"] for r in w["not_answering"]]
    assert [(n["answers"], n["H"]) for n in g["notes"]] == [(n["answers"], n["H"]) for n in w["notes"]]
    amounts = w["split"]["amounts"]
    for name, c in w["contributions"].items():
        assert g["split"][c["identity"]] == amounts[name]
        assert g["contributions"][c["identity"]]["weight"] == c["weight"]
    assert g["duplicate"]["counted"] is False
    assert [a["answers"] for a in g["on_target"]["answering"]] == [a["answers"] for a in w["on_target"]["answering"]]
    assert [a["fails"] for a in g["via_events"]["not_answering"]] == [a["fails"] for a in w["via_events"]["not_answering"]]


def test_snp05(got):
    g, w = got["snp05"], want("snp05")
    assert [r["findings"] for r in g["receipts"]] == [sorted(r["expect"]) for r in w["receipts"]]
    assert g["equivocation"] == {"equivocated": True, "second_receipt_alone": w["equivocation"]["second_receipt_alone"]}
    assert g["malformed"] == [{"case": c["case"], "malformed": c["malformed"]} for c in w["malformed"]]
    assert w["equivocation_pairs"] and g["equivocation_pairs"] == [
        {"case": c["case"], "equivocation": c["equivocation"], "cutoff": c["cutoff"], "findings": [sorted(x) for x in c["expect"]]}
        for c in w["equivocation_pairs"]]
    assert g["destination_request"]["owed_msat"] == w["destination_request"]["owed_msat"]
    assert [i["pay"] for i in g["destination_request"]["invoices"]] == [i["pay"] for i in w["destination_request"]["invoices"]]


def test_snp06(got):
    g, w = got["snp06"], want("snp06")
    assert g["order"] == {"id": w["order_id"], "valid": True, "cost": w["cost"]["amount"], "unit": w["cost"]["unit"]}
    assert g["decisions"] == [{"case": c["case"], **c["expect"]} for c in w["decisions"]]
    assert g["provider_script"] == [{"case": s["case"], "messages": s["expect"]} for s in w["provider_script"]["steps"]]
    assert g["quotes"] == [{"case": c["case"], **c["expect"]} for c in w["quotes"]]
    assert w["provider_invoices"] and g["provider_invoices"] == [{"case": c["case"], "expiry": c["expiry"], "ok": c["ok"]} for c in w["provider_invoices"]]
    assert g["statuses"] == [{"case": c["case"], "valid": c["valid"]} for c in w["statuses"]]
    assert g["customer_script"] == [{"case": s["case"], "result": s["expect"]} for s in w["customer_script"]["steps"]]
    assert [(d["passes"], d["H"]) for d in g["delivered"]] == [(d["passes"], d["H"]) for d in w["delivered"]]
    assert [r["check"] for r in g["rejected"]] == [r["check"] for r in w["rejected"]]


def test_snp07(got):
    g, w = got["snp07"], want("snp07")
    assert g["template"]["check"] is None
    assert [d["check"] for d in g["dropped"]] == [d["check"] for d in w["dropped"]]
    for k in ("zchain_hash", "aux_root", "commitment", "coinbase", "merkle_root", "header"):
        assert g["job"][k] == w["job"][k], k
    assert (g["job"]["note"], g["job"]["verdict"], g["job"]["H"], g["job"]["is_block"]) == (
        w["note"]["record"], w["note"]["verdict"], w["note"]["H"], w["note"]["is_block"])


def test_snp08(got):
    g, w = got["snp08"], want("snp08")
    assert [s["statuses"] for s in g["steps"]] == [s["expect"] for s in w["steps"]]
    assert w["ask_edges"] and g["ask_edges"] == [{"case": c["case"], "valid": c["valid"]} for c in w["ask_edges"]]
    assert w["report_requests"] and g["report_requests"] == [{"case": c["case"], "answer": c["expect"]} for c in w["report_requests"]]
    # R-0: the file's reports predate the state and work tags (a mining tag): not valid now, and
    # tests/vectors-p3/snp08-reports.json ports them.
    assert w["reports"] and g["reports"] == [{"case": c["case"], "valid": False} for c in w["reports"]]
    assert all(any(t[0] == "mining" for t in c["rumor"]["tags"]) for c in w["reports"])


def test_snp09(got):
    g, w = got["snp09"], want("snp09")
    assert g["price"]["header"] == w["price_header"] and g["origin"] == w["origin"]
    assert [(p["status"], p["error"], p["check"]) for p in g["payments"]] == [(p["status"], p["error"], p["check"]) for p in w["payments"]]
    assert w["price_edges"] and g["price_edges"] == [{"case": e["case"], "valid": e["valid"]} for e in w["price_edges"]]
    key = lambda e: "until" if "epoch" in e else "advertised"  # noqa: E731
    assert g["keyed"] == [{"case": c["case"], "status": c["status"], "error": c["error"], "check": c["check"]} for c in w["keyed"]["calls"]]
    assert g["sessions"] == [{k: c[k] for k in ("case", "status", "error", "issued", "covered")} for c in w["sessions"]["calls"]]
    assert w["schedule_edges"] and g["schedule_edges"] == [{"case": e["case"], "valid": e["valid"], key(e): e[key(e)]} for e in w["schedule_edges"]]


# ------------------------------------------------------------------------------------------------ extra.json kinds


def test_extra_kinds(tmp_path):
    a = pk(ALICE).hex()
    w4, w5, w8, w9 = want("snp04"), want("snp05"), want("snp08"), want("snp09")
    k9 = w9["keyed"]["calls"]
    note = snp01.mine(Record("sha256d", pk(ALICE), ZBit(1), b"\xb1" * 32)).encode()
    ask = {"kind": 1728, "pubkey": a, "created_at": 1000, "tags": [["d", "a" * 64], ["expiration", "2000"], ["b", "cd" * 32]], "content": ""}
    status = {"kind": 1729, "pubkey": a, "created_at": 1000, "tags": [["d", "a" * 64], ["e", "e" * 64], ["state", "done"], ["g", "sha256d"]], "content": ""}
    pay = sign_event(ALICE, 31726, [["d", "lightning"], ["pay", "lightning", "alice@ln.example"]], "a description", NOW).to_dict()
    ev = snp01.note_event(snp01.parse(note), NOW).to_dict()
    del ev["id"]
    ann = sign_event(ALICE, 31724, [["d", "main"], ["g", "sha256d", "24z00"], ["max", "10"]], "", NOW).to_dict()
    # the order relies on that announcement version (its a and e): a customer checks quotes against its terms only
    order = {"kind": 1724, "pubkey": a, "created_at": NOW, "content": "", "tags": [
        ["a", "31724:" + a + ":main"], ["e", ann["id"]], ["g", "sha256d"], ["z", "1z00"], ["identity", a], ["b", "b1" * 32],
        ["count", "1"], ["expiration", str(NOW + 600)]]}
    order_id = vectors_cli._rumor(order).id
    quote = {"kind": 1725, "pubkey": a, "created_at": NOW, "content": "", "tags": [
        ["e", order_id], ["invoice", "lnbc1x"], ["expiration", str(NOW + 600)]]}
    order_status = {"kind": 1731, "pubkey": a, "created_at": NOW, "content": "", "tags": [["e", order_id], ["state", "queued"]]}
    cases = [
        {"case": "r", "kind": "record", "hex": "534e3455"},
        {"case": "rb", "kind": "readback", "target": "00" * 31 + "01"},
        {"case": "ev", "kind": "note_event", "event": ev},
        {"case": "o", "kind": "origin", "url": "https://a．example"},
        {"case": "o2", "kind": "origin", "url": "https://xn--zz.example"},
        {"case": "p", "kind": "price", "header": ["g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=4096"]},
        {"case": "p256", "kind": "price", "header": ["g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=256"]},
        {"case": "p2", "kind": "price", "header": ["g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;keyed=0"]},
        {"case": "pay", "kind": "pay", "event": pay},
        {"case": "c", "kind": "counts_for_reward", "closes": None, "first_seen": 100, "published": 100},
        {"case": "d", "kind": "delivery", "orders": [order], "deliveries": [{"order": 0, "record": note.hex()}] * 2},
        {"case": "s", "kind": "status", "rumor": status},
        {"case": "od", "kind": "order_decision", "rumor": order, "announcement": ann, "now": NOW},
        {"case": "od-late", "kind": "order_decision", "rumor": order, "announcement": ann, "now": NOW + 600},
        {"case": "oq", "kind": "order_quote", "quote": quote, "order": order, "announcement": ann, "now": NOW, "network": "lnbc",
         "margin": 60, "paid_before": False},
        {"case": "os", "kind": "order_status", "rumor": order_status},
        {"case": "rig", "kind": "rig", "rig": {"algorithms": ["scrypt-aux"], "default_z": "12z00", "max_queue": 1, "owners": {a: 1}},
         "steps": [{"case": "ask", "input": {"kind": "ask", "now": 1000, "rumor": ask}}, {"case": "p", "input": {"kind": "progress", "now": 1001}}]},
        {"case": "i", "kind": "invoice", "hrp": "lnbcrt2220n", "network": "lnbc", "owed_msat": 222000},
        {"case": "bz", "kind": "block_zbit", "bits": 0x207FFFFF, "zbit": "20z00"},
        {"case": "bz0", "kind": "block_zbit", "bits": 0, "zbit": "1z00"},
        {"case": "t600", "kind": "time_roll", "template_time": 1000, "time": 1600},
        {"case": "t601", "kind": "time_roll", "template_time": 1000, "time": 1601},
        {"case": "ep", "kind": "epochs", "e0": 0, "period": 1, "steps": [{"now": 2**32 - 2}, {"now": 2**32}, {"recover": 2**32 - 2}, {"recover": 1}]},
        {"case": "ep0", "kind": "epochs", "e0": -1, "period": 1, "steps": [{"now": 0}]},
        {"case": "of", "kind": "offer", "event": w4["offer"]},
        {"case": "of-bad", "kind": "offer", "event": w4["offer_edges"][2]["offer"]},
        {"case": "ask", "kind": "ask", "rumor": ask},
        {"case": "ask-neg", "kind": "ask", "rumor": {**ask, "tags": ask["tags"] + [["priority", "-1"]]}},
        {"case": "rc", "kind": "receipt", "receipt": w5["receipts"][0]["receipt"], "offer": w5["offer"]},
        {"case": "rc-bad", "kind": "receipt", "receipt": w5["malformed"][-2]["receipt"], "offer": w5["offer"]},
        {"case": "rp", "kind": "report", "rumor": {**w8["reports"][0]["rumor"], "tags": [
            ["state", "mining", "1"] if t[0] == "mining" else t for t in w8["reports"][0]["rumor"]["tags"]] + [["work", "ask"]]}},
        {"case": "cp", "kind": "caller_proof", "origin": w9["origin"], **{k: k9[0][k] for k in ("notes", "auth", "target", "method", "body", "now")}},
        {"case": "cp-two", "kind": "caller_proof", "origin": w9["origin"], **{k: k9[7][k] for k in ("notes", "auth", "target", "method", "body", "now")}},
        {"case": "u", "kind": "unpaid", "price_header": "g=sha256d;z=12z00;epoch=7;until=1731003600;period=3600;max=16", "origin": "https://api.example"},
    ]
    path = tmp_path / "extra.json"
    path.write_text(json.dumps({"cases": cases}))
    out = {c["case"]: c for c in json.loads(cli(path))["cases"]}
    assert [c["case"] for c in json.loads(cli(path))["cases"]] == [c["case"] for c in cases]
    assert out["r"] == {"case": "r", "kind": "record", "verdict": "REJECT", "check": 1}
    assert out["rb"]["zbit"] is None
    assert (out["ev"]["verdict"], out["ev"]["check"]) == ("REJECT", 6)  # no id: check 6
    assert out["o"]["origin"] == "https://a.example" and out["o2"]["origin"] is None
    assert out["p"]["size"] == 4096 and out["p"]["mcp"][0]["size"] == 4096 and out["p2"] == {"case": "p2", "kind": "price", "valid": False}
    assert out["p"]["header"] == "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16;size=4096"
    assert out["p256"]["header"] == "g=sha256d;z=12z00;epoch=7;until=1;period=3600;max=16"  # size 256 is not sent
    assert "size" not in out["p256"]["mcp"][0]
    assert out["pay"]["valid"] is True and out["c"]["counts"] is True
    assert out["d"]["checks"] == [None, None]  # listed again: checked once
    assert out["s"]["valid"] is False  # g on a done status
    assert (out["od"]["action"], out["od"]["reason"]) == ("quote", None)  # unpriced: a quote is due
    assert (out["od-late"]["action"], out["od-late"]["reason"]) == ("drop", None)  # received at its expiration
    assert (out["oq"]["pay"], out["oq"]["reason"]) == (False, "invoice")  # not a valid invoice
    assert out["os"]["valid"] is True
    assert [s["statuses"][-1]["state"] for s in out["rig"]["steps"]] == ["running", "running"]
    assert "progress" not in out["rig"]["steps"][1]["statuses"][0]
    assert out["i"]["pay"] is False
    assert (out["u"]["status"], out["u"]["error"]) == (402, None)
    assert (out["bz"]["max"], out["bz"]["clamped"]) == ("1z00", "1z00") and out["bz0"]["max"] is out["bz0"]["clamped"] is None
    assert out["t600"]["in_range"] is True and out["t601"]["in_range"] is False
    assert out["ep"]["valid"] is True and out["ep"]["steps"] == [
        {"advertised": {"epoch": 2**32 - 2, "until": 2**32 - 1, "accepting": True}, "highest": 2**32 - 2},
        {"advertised": None, "highest": 2**32 - 2}, {"ok": False, "highest": 2**32 - 2}, {"ok": True, "highest": 2**32 - 2}]
    assert out["ep0"] == {"case": "ep0", "kind": "epochs", "valid": False, "steps": []}
    assert out["of"]["valid"] is True and out["of-bad"]["valid"] is False
    assert out["ask"]["valid"] is True and out["ask-neg"]["valid"] is False
    assert out["rc"]["malformed"] is False and out["rc-bad"]["malformed"] is True
    assert out["rp"]["valid"] is True
    assert k9[7]["case"].startswith("two sharenote") and out["cp"]["ok"] is True and out["cp-two"]["ok"] is False


def test_unknown_file_and_usage(tmp_path):
    other = tmp_path / "other.json"
    other.write_text("{}")
    p = subprocess.run([sys.executable, "-m", "sharenotelib.vectors_cli", str(other)], capture_output=True)
    assert p.returncode == 1 and b"no outcomes" in p.stderr
    assert vectors_cli.main([]) == 2
