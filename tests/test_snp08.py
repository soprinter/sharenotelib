"""SNP-08: ask/status/report rumors, the rig's state machine (vector replay and units), wraps and checking."""
import pytest

from sharenotelib import giftwrap, snp01, snp08
from sharenotelib.nostr import Event
from sharenotelib.snp01 import Record, ZBit
from sharenotelib.snp08 import Ask, InvalidAsk, Mining, Reason, Report, ReportRequest, Rig, State, Status, Worker

from conftest import ALICE, BOB, MALLORY, NOW, pk, vector

V = vector("snp08.json")
A, B = pk(ALICE).hex(), pk(BOB).hex()


# ------------------------------------------------------------------------------------------------ vector replay


def test_vector_replay():
    cfg = V["rig"]
    rig = Rig(cfg["owners"], cfg["algorithms"], ZBit.parse(cfg["default_z"]), max_queue=cfg["max_queue"])
    w12 = ZBit(12).weight
    for step in V["steps"]:
        i = step["input"]
        if i["kind"] == "ask":
            got = rig.receive(Event.from_dict({**i["rumor"], "id": giftwrap.rumor(**i["rumor"]).id}), i["now"])
        elif i["kind"] == "tick":
            got = rig.tick(i["now"])
        elif i["kind"] == "mined":
            got = rig.mined(int(i["weight"]), i["now"], notes=int(i["weight"]) // w12)
        else:
            got = rig.stop(i["owner"], i["d"], i["now"])
        assert len(got) == len(step["expect"]), step["case"]
        for g, want in zip(got, step["expect"]):
            gd = g.to_dict()
            assert {k: gd.get(k) for k in want} == want, step["case"]
            assert set(gd) - set(want) <= {"g", "z", "progress", "rate"}, step["case"]


def test_vector_rumor_ids():
    # the statuses' e is the NIP-01 id of the rumor version applied
    first = V["steps"][0]
    assert giftwrap.rumor(**first["input"]["rumor"]).id == first["expect"][0]["e"]


# ------------------------------------------------------------------------------------------------ rumors


def ask_rumor(owner=A, at=NOW, **tags):
    t = {"d": "a" * 64, "expiration": str(NOW + 3600), "b": "cd" * 32}
    t.update(tags)
    return giftwrap.rumor(owner, 1728, [[k, v] for k, v in t.items() if v is not None], "", at)


def test_ask_roundtrip():
    ask = Ask("a" * 64, NOW + 10, "cd", ("wss://r.example",), ZBit(20), ZBit(12), "scrypt-aux", B, 5)
    assert Ask.from_rumor(ask.rumor(A, NOW)) == ask
    minimal = Ask.from_rumor(ask_rumor())
    assert minimal.priority == 0 and minimal.g is None and minimal.want is None and minimal.relays == ()


@pytest.mark.parametrize(
    "tags",
    [
        dict(d=None),
        dict(d="A" * 64),
        dict(d="aa"),
        dict(expiration=None),
        dict(expiration="-1"),
        dict(expiration="01"),
        dict(b=None),
        dict(b="xyz"),
        dict(want="13Z00"),
        dict(z="0z00"),
        dict(g="SHA256D"),
        dict(identity="00" * 32),
        dict(priority="1.5"),
        dict(priority="01"),
        dict(relay="https://r.example"),
    ],
)
def test_invalid_asks(tags):
    with pytest.raises(InvalidAsk):
        Ask.from_rumor(ask_rumor(**tags))


def test_invalid_ask_shapes():
    r = giftwrap.rumor(A, 1728, [["d", "a" * 64], ["d", "b" * 64], ["expiration", "1"], ["b", ""]], "", NOW)
    with pytest.raises(InvalidAsk):
        Ask.from_rumor(r)
    with pytest.raises(InvalidAsk):
        Ask.from_rumor(giftwrap.rumor(A, 1, [], "", NOW))
    with pytest.raises(InvalidAsk):
        Ask.from_rumor(giftwrap.rumor(A, 1728, [["d", "a" * 64], ["expiration", "1"], ["b", ""], ["relay"]], "", NOW))
    assert Ask.from_rumor(ask_rumor(priority="-3")).priority == -3


def test_status_roundtrip():
    s = Status("a" * 64, "e" * 64, State.RUNNING, "scrypt-aux", ZBit(12), None, (7, ZBit(14, 80)), 1000)
    assert Status.from_rumor(s.rumor(B, NOW)) == s
    r = Status("a" * 64, "e" * 64, State.REFUSED, reason=Reason.QUEUE_FULL)
    assert Status.from_rumor(r.rumor(B, NOW)) == r and r.to_dict() == {"d": "a" * 64, "e": "e" * 64, "state": "refused", "reason": "queue-full"}
    with pytest.raises(snp08.SharenoteError):
        Status.from_rumor(giftwrap.rumor(B, 1729, [["state", "weird"]], "", NOW))
    with pytest.raises(snp08.SharenoteError):
        Status.from_rumor(giftwrap.rumor(B, 1728, [], "", NOW))


def test_report_request_rules():
    rr = ReportRequest(NOW + 600, 60)
    assert ReportRequest.from_rumor(rr.rumor(A, NOW)) == rr
    with pytest.raises(snp08.SharenoteError):
        ReportRequest(NOW, 59)
    for tags in ([], [["expiration", "x"]], [["expiration", "1"], ["every", "x"]], [["expiration", "1"], ["expiration", "2"]]):
        with pytest.raises(snp08.SharenoteError):
            ReportRequest.from_rumor(giftwrap.rumor(A, 1730, tags, "", NOW))


def test_report_tags_and_split():
    workers = tuple(Worker(f"w{i:03d}", "scrypt-aux", 1000 + i, NOW) for i in range(40))
    rep = Report("e" * 64, (("scrypt-aux", 40000),), workers, Mining.ASK, 2, "a" * 64)
    assert Report.from_rumor(rep.rumor(B, NOW)) == rep
    tags = rep.tags()
    assert tags[:5] == [["e", "e" * 64], ["rate", "scrypt-aux", "40000"], ["workers", "40"], ["mining", "ask"], ["d", "a" * 64]]
    assert rep.split(10**6) == [rep]
    parts = rep.split(800)
    assert len(parts) > 1 and all(p.part == (i + 1, len(parts)) for i, p in enumerate(parts))
    assert sum(len(p.workers) for p in parts) == 40 and all(p.worker_count == 40 and p.e == rep.e for p in parts)
    import json

    assert all(len(json.dumps(p.tags(), separators=(",", ":"))) <= 800 for p in parts)
    with pytest.raises(snp08.SharenoteError):
        rep.split(50)
    with pytest.raises(snp08.SharenoteError):
        Report.from_rumor(giftwrap.rumor(B, 1730, [["e", "x"], ["mining", "nope"]], "", NOW))


# ------------------------------------------------------------------------------------------------ rig units


def rig(**kw):
    args = dict(owners={A: 2, B: 1}, algorithms=["scrypt-aux"], default_z=ZBit(12))
    args.update(kw)
    return Rig(**args)


def states(out):
    return [(s.d[0], s.state.value, s.reason.value if s.reason else None) for s in out]


def test_refusals():
    r = rig(algorithms=["scrypt-aux", "sha256d-aux"], max_queue=1, max_ahead=3600)
    assert states(r.receive(ask_rumor(d="1" * 64), NOW)) == [("1", "refused", "ambiguous-algorithm")]
    assert states(r.receive(ask_rumor(d="2" * 64, g="scrypt"), NOW)) == [("2", "refused", "unsupported-algorithm")]
    assert states(r.receive(ask_rumor(d="3" * 64, g="scrypt-aux", expiration=str(NOW + 3601)), NOW)) == [("3", "refused", "over-limit")]
    assert states(r.receive(ask_rumor(d="4" * 64, g="scrypt-aux"), NOW))[-1] == ("4", "running", None)
    assert states(r.receive(ask_rumor(d="5" * 64, g="scrypt-aux"), NOW)) == [("5", "refused", "queue-full")]
    assert states(r.receive(ask_rumor(d="6" * 64, b="x"), NOW)) == [("6", "refused", "invalid-tag")]


def test_refused_first_version_is_final():
    r = rig(max_ahead=60)
    first = r.receive(ask_rumor(), NOW)
    assert states(first) == [("a", "refused", "over-limit")]
    r.max_ahead = None
    again = r.receive(ask_rumor(at=NOW + 1), NOW + 1)  # a newer, valid version: the same refusal, same e
    assert states(again) == [("a", "refused", "over-limit")] and again[0].e == first[0].e


def test_queue_full_is_not_kept():
    r = rig(max_queue=0)
    assert states(r.receive(ask_rumor(), NOW)) == [("a", "refused", "queue-full")]
    r.max_queue = None
    assert states(r.receive(ask_rumor(at=NOW + 1), NOW + 1))[-1] == ("a", "running", None)


def test_expired_asks_end_before_a_message():
    r = rig()
    r.receive(ask_rumor(d="1" * 64, expiration=str(NOW + 10)), NOW)
    out = r.receive(ask_rumor(d="2" * 64), NOW + 10)
    assert states(out) == [("1", "done", None), ("2", "queued", None), ("2", "running", None)]
    # a newer version of the ask that just ended gets its final status
    assert states(r.receive(ask_rumor(d="1" * 64, at=NOW + 11, expiration=str(NOW + 99)), NOW + 11)) == [("1", "done", None)]


def test_refused_later_version_leaves_ask():
    r = rig()
    r.receive(ask_rumor(), NOW)
    out = r.receive(ask_rumor(at=NOW + 1, identity=B), NOW + 1)
    assert states(out) == [("a", "refused", "immutable")] and r.state(A, "a" * 64) is State.RUNNING
    out = r.receive(ask_rumor(at=NOW + 2, g="scrypt-aux", priority="3"), NOW + 2)  # resolved g unchanged: fine
    assert states(out) == [("a", "running", None)]
    out = r.receive(ask_rumor(at=NOW + 3, b="zz"), NOW + 3)
    assert states(out) == [("a", "refused", "invalid-tag")] and r.state(A, "a" * 64) is State.RUNNING


def test_versions_latest_created_at_then_larger_id():
    r = rig()
    r.receive(ask_rumor(), NOW)
    v1 = ask_rumor(at=NOW + 5, priority="1")
    v2 = ask_rumor(at=NOW + 5, priority="2")
    lo, hi = sorted((v1, v2), key=lambda x: x.id)
    assert r.receive(hi, NOW + 5)[0].e == hi.id
    assert r.receive(lo, NOW + 5) == []  # same created_at, smaller id: ignored
    assert r.receive(hi, NOW + 6) == []  # the same version again


def test_rank_then_priority_then_arrival():
    r = rig()
    r.receive(ask_rumor(B, d="1" * 64, priority="100"), NOW)
    out = r.receive(ask_rumor(A, d="2" * 64), NOW)  # Alice outranks Bob whatever his priority
    assert states(out) == [("2", "queued", None), ("1", "queued", None), ("2", "running", None)]
    r.receive(ask_rumor(A, d="3" * 64), NOW)
    assert [a.d[0] for a in r.queue()] == ["2", "3", "1"]  # same rank and priority: arrival order
    out = r.receive(ask_rumor(A, d="3" * 64, at=NOW + 1, priority="1"), NOW + 1)  # a new version raises 3's priority
    assert states(out) == [("3", "queued", None), ("2", "queued", None), ("3", "running", None)]
    assert out[0].queue == 1 and out[1].queue == 2


def test_never_starts_expired_and_expiry_states():
    r = rig()
    r.receive(ask_rumor(A, d="1" * 64, expiration=str(NOW + 10), want="20z00"), NOW)
    r.receive(ask_rumor(B, d="2" * 64, expiration=str(NOW + 5)), NOW)
    out = r.tick(NOW + 10)  # both reached: Bob's (queued, no want) done, Alice's (want unmet) expired; none started
    assert states(out) == [("1", "expired", None), ("2", "done", None)] and r.head is None and r.mining is Mining.USUAL


def test_progress_and_want():
    r = rig()
    r.receive(ask_rumor(want="13z00"), NOW)
    assert r.mined(ZBit(12).weight, NOW + 1) == []
    p = r.progress(rate=500)
    assert p[0].progress == (1, ZBit.from_weight(ZBit(12).weight)) and p[0].rate == 500 and p[0].state is State.RUNNING
    out = r.mined(ZBit(12).weight, NOW + 2)
    assert states(out) == [("a", "done", None)] and out[0].progress[0] == 2
    assert rig().progress() == [] and rig().mined(5, NOW) == []


def test_fail_unavailable_and_stop_unknown():
    r = rig()
    r.receive(ask_rumor(), NOW)
    assert states(r.fail(A, "a" * 64, NOW)) == [("a", "failed", "unavailable")]
    assert r.stop(A, "a" * 64, NOW) == [] and r.stop(B, "f" * 64, NOW) == []
    out = r.receive(ask_rumor(at=NOW + 1), NOW + 1)
    assert states(out) == [("a", "failed", "unavailable")]
    assert r.receive(ask_rumor(at=NOW - 1), NOW + 1) == []  # an older version of a final ask: ignored


def test_cancel_queued_and_received_expired_update():
    r = rig()
    r.receive(ask_rumor(d="1" * 64), NOW)
    r.receive(ask_rumor(d="2" * 64), NOW)
    out = r.receive(ask_rumor(d="2" * 64, at=NOW + 1, expiration=str(NOW)), NOW + 1)
    assert states(out) == [("2", "expired", None)] and r.state(A, "1" * 64) is State.RUNNING


def test_drops():
    r = rig()
    assert r.receive(ask_rumor(pk(MALLORY).hex()), NOW) == []
    assert r.receive(giftwrap.rumor(A, 1729, [], "", NOW), NOW) == []
    assert r.receive(ask_rumor(expiration=str(NOW)), NOW) == []


def test_prune():
    r = rig()
    r.receive(ask_rumor(expiration=str(NOW + 10)), NOW)
    r.tick(NOW + 10)
    r.prune(NOW + 10)
    assert r.state(A, "a" * 64) is None


def test_reports():
    r = rig(usual=Mining.STANDBY)
    workers = [Worker("cpu", "scrypt-aux", 100, NOW)]
    assert not r.report_request(ReportRequest(NOW + 600).rumor(pk(MALLORY).hex(), NOW), NOW)
    assert not r.report_request(ReportRequest(NOW).rumor(A, NOW), NOW)  # received expired
    assert not r.report_request(giftwrap.rumor(A, 1730, [], "", NOW), NOW)
    once = ReportRequest(NOW + 600).rumor(B, NOW)
    assert r.report_request(once, NOW)
    every = ReportRequest(NOW + 600, 60).rumor(A, NOW)
    assert r.report_request(every, NOW)
    r.receive(ask_rumor(), NOW)
    due = dict(r.reports_due(NOW, [("scrypt-aux", 100)], workers))
    assert due[B].mining is Mining.ASK and due[B].d is None and due[B].e == once.id  # not Bob's ask: no d
    assert due[A].d == "a" * 64 and due[A].queue == 0
    assert dict(r.reports_due(NOW + 30, [], workers)) == {}  # Bob answered once; Alice not yet due
    assert list(dict(r.reports_due(NOW + 60, [], workers))) == [A]
    older = ReportRequest(NOW + 900).rumor(A, NOW - 10)
    assert not r.report_request(older, NOW + 61)
    assert dict(r.reports_due(NOW + 600, [], workers)) == {}
    r2 = rig(usual=Mining.STANDBY)
    r2.report_request(ReportRequest(NOW + 600).rumor(A, NOW), NOW)
    assert r2.reports_due(NOW, [], [])[0][1].mining is Mining.STANDBY


def test_rig_needs_algorithm():
    with pytest.raises(ValueError):
        Rig({A: 1}, [], ZBit(12))


# ------------------------------------------------------------------------------------------------ transport, checking


def test_send_and_open():
    r = Ask("a" * 64, NOW + 60, "cd").rumor(A, NOW)
    w = snp08.send(ALICE, r, B, NOW)
    assert w.first("expiration") == str(NOW + 60) and w.first("p") == B
    assert snp08.open_wrap(BOB, w) == r
    forged = snp08.send(MALLORY, r, B, NOW)  # Mallory seals a rumor claiming Alice
    with pytest.raises(giftwrap.GiftWrapError):
        snp08.open_wrap(BOB, forged)
    assert snp08.send(ALICE, ReportRequest(NOW + 5).rumor(A, NOW), B, NOW).first("expiration") == str(NOW + 5)
    assert snp08.send(ALICE, Status("a" * 64, "e" * 64, State.DONE).rumor(A, NOW), B, NOW).first("expiration") is None


def test_count_progress():
    b = bytes.fromhex("cd" * 4)
    good = [snp01.mine(Record("sha256d", pk(ALICE), ZBit(z), b), start=i << 16).encode() for i, z in enumerate((3, 4))]
    small = snp01.mine(Record("sha256d", pk(ALICE), ZBit(1), b)).encode()
    other = snp01.mine(Record("sha256d", pk(BOB), ZBit(3), b)).encode()
    t = snp08.count_progress(good + good + [small, other, b"junk"], A, "cd" * 4, "sha256d", ZBit(3))
    assert t.count == 2 and t.weight == ZBit(3).weight + ZBit(4).weight
    assert snp08.progress_filter(A, "cd") == {"kinds": [1723], "authors": [A], "#b": ["cd"]}
