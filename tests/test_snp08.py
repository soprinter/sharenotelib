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


@pytest.mark.parametrize("restart", [False, True], ids=["one", "restarted"])
def test_vector_replay(restart):
    """The scripted rig; restarted: a new rig over the same store before every step answers the same (R1-A-12)."""
    cfg = V["rig"]
    store = snp08.MemoryRigStore()
    mk = lambda: Rig(cfg["owners"], cfg["algorithms"], ZBit.parse(cfg["default_z"]), max_queue=cfg["max_queue"], store=store)
    rig = mk()
    for step in V["steps"]:
        if restart:
            rig = mk()
        i = step["input"]
        if i["kind"] == "ask":
            got = rig.receive(Event.from_dict({**i["rumor"], "id": giftwrap.rumor(**i["rumor"]).id}), i["now"])
        elif i["kind"] == "tick":
            got = rig.tick(i["now"])
        elif i["kind"] == "mined":
            got = rig.mined(int(i["weight"]), i["now"])  # one note
        elif i["kind"] == "forget":
            rig.prune(i["now"])
            got = []
        else:
            got = rig.stop(i["owner"], i["d"], i["now"])
        assert len(got) == len(step["expect"]), step["case"]
        for g, want in zip(got, step["expect"]):
            assert g.to_dict() == want, step["case"]  # exactly the tags of the state, no more
            assert Status.from_rumor(g.rumor(B, NOW)) == g, step["case"]


def _rumor(d):
    return Event.from_dict({**d, "id": giftwrap.rumor(d["pubkey"], d["kind"], d["tags"], d["content"], d["created_at"]).id})


@pytest.mark.parametrize("c", V["ask_edges"], ids=lambda c: c["case"])
def test_ask_edges(c):
    """SNP-08: priority a number (0 to 2^53 - 1), b at most 65535 bytes, empty allowed (R1-A-04, R1-A-21)."""
    try:
        Ask.from_rumor(_rumor(c["rumor"]))
        got = True
    except InvalidAsk:
        got = False
    assert got is c["valid"], c["case"]


@pytest.mark.parametrize("c", V["report_requests"], ids=lambda c: c["case"])
def test_report_request_vectors(c):
    try:
        q = ReportRequest.from_rumor(_rumor(c["rumor"]))
        got = "expired" if q.expiration <= c["now"] else "valid"
    except snp08.SharenoteError:
        got = "invalid"
    assert got == c["expect"], c["case"]


@pytest.mark.parametrize("c", V["reports"], ids=lambda c: c["case"])
def test_report_vectors(c):
    try:
        Report.from_rumor(_rumor(c["rumor"]))
        got = True
    except snp08.SharenoteError:
        got = False
    assert got is c["valid"], c["case"]


def test_rig_restores_head_and_arrivals():
    store = snp08.MemoryRigStore()
    rig = Rig({A: 1}, ["scrypt-aux"], ZBit(12), store=store)
    r1 = ask_rumor(d="1" * 64)
    r2 = ask_rumor(d="2" * 64)
    rig.receive(r1, NOW)
    rig.receive(r2, NOW + 1)
    back = Rig({A: 1}, ["scrypt-aux"], ZBit(12), store=store)
    assert back.head is not None and back.head.d == "1" * 64 and [a.d for a in back.queue()] == ["1" * 64, "2" * 64]
    assert back.receive(r1, NOW + 2) == []  # the same version replayed after a restart does nothing
    back.stop(A, "1" * 64, NOW + 3)
    assert Rig({A: 1}, ["scrypt-aux"], ZBit(12), store=store).head.d == "2" * 64
    back.prune(2**53 - 1)
    assert all(e.d == "2" * 64 for e in store.load())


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
        dict(expiration=str(2**53)),
        dict(expiration="9" * 5000),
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
    with pytest.raises(InvalidAsk):  # SNP-08 number rule: priority is not negative (R1-A-04)
        Ask.from_rumor(ask_rumor(priority="-3"))
    assert Ask.from_rumor(ask_rumor(priority=str(2**53 - 1))).priority == 2**53 - 1
    assert Ask.from_rumor(ask_rumor(expiration=str(2**53 - 1))).expiration == snp08.MAX_EXPIRATION
    with pytest.raises(InvalidAsk):
        Ask("a" * 64, 2**53, "cd")


def test_status_roundtrip():
    s = Status("a" * 64, "e" * 64, State.RUNNING, "scrypt-aux", ZBit(12), None, (7, ZBit(14, 80)), 1000)
    assert Status.from_rumor(s.rumor(B, NOW)) == s
    r = Status("a" * 64, "e" * 64, State.REFUSED, reason=Reason.QUEUE_FULL)
    assert Status.from_rumor(r.rumor(B, NOW)) == r and r.to_dict() == {"d": "a" * 64, "e": "e" * 64, "state": "refused", "reason": "queue-full"}
    with pytest.raises(snp08.SharenoteError):
        Status.from_rumor(giftwrap.rumor(B, 1729, [["state", "weird"]], "", NOW))
    with pytest.raises(snp08.SharenoteError):
        Status.from_rumor(giftwrap.rumor(B, 1728, [], "", NOW))


def status_rumor(state, **tags):
    t = {"d": "a" * 64, "e": "e" * 64, "state": state}
    t.update(tags)
    return giftwrap.rumor(B, 1729, [[k, *v] if isinstance(v, list) else [k, v] for k, v in t.items() if v is not None], "", NOW)


LIVE = dict(g="scrypt-aux", z="12z00")


@pytest.mark.parametrize(
    "state, tags",
    [
        ("queued", dict(LIVE, queue="1")),
        ("queued", dict(LIVE, queue="3", progress=["2", "13z00"])),
        ("running", LIVE),
        ("running", dict(LIVE, progress=["1", "12z00"], rate="5000")),
        ("done", {}),
        ("done", dict(progress=["4", "14z00"])),
        ("expired", {}),
        ("failed", dict(reason="stopped")),
        ("failed", dict(reason="unavailable")),
        ("refused", dict(reason="queue-full")),
        ("refused", dict(reason="invalid-tag")),
    ],
)
def test_status_shape_valid(state, tags):
    st = Status.from_rumor(status_rumor(state, **tags))
    assert st.state.value == state and Status.from_rumor(st.rumor(B, NOW)) == st


@pytest.mark.parametrize(
    "state, tags",
    [
        ("queued", LIVE),  # no queue
        ("queued", dict(LIVE, queue="0")),
        ("queued", dict(LIVE, queue="01")),
        ("queued", dict(g="scrypt-aux", queue="1")),  # no z
        ("running", dict(z="12z00")),  # no g
        ("running", dict(LIVE, queue="1")),
        ("running", dict(LIVE, g="Scrypt-aux")),
        ("running", dict(LIVE, z="12Z00")),
        ("queued", dict(LIVE, queue="1", rate="5")),  # rate only while running
        ("running", dict(LIVE, rate="x")),
        ("done", LIVE),  # g and z only while queued or running
        ("done", dict(progress=["0", "12z00"])),  # progress has at least one note
        ("done", dict(progress=["1", "nope"])),
        ("done", dict(progress=["1"])),
        ("expired", dict(reason="stopped")),
        ("failed", dict(reason="queue-full")),  # a refusal code
        ("failed", {}),
        ("refused", {}),
        ("refused", dict(reason="stopped")),
        ("refused", dict(reason="weird")),
        ("refused", dict(reason="invalid-tag", g="scrypt-aux")),
        ("done", dict(e="E" * 64)),
        ("done", dict(e=None)),
        ("done", dict(d=None)),
        ("paused", {}),
    ],
)
def test_status_shape_invalid(state, tags):
    with pytest.raises(snp08.SharenoteError):
        Status.from_rumor(status_rumor(state, **tags))


def test_status_tags_repeated():
    r = giftwrap.rumor(B, 1729, [["d", "a" * 64], ["e", "e" * 64], ["state", "done"], ["progress", "1", "1z00"], ["progress", "1", "1z00"]], "", NOW)
    with pytest.raises(snp08.SharenoteError):
        Status.from_rumor(r)


def test_report_request_rules():
    rr = ReportRequest(NOW + 600, 60)
    assert ReportRequest.from_rumor(rr.rumor(A, NOW)) == rr
    with pytest.raises(snp08.SharenoteError):
        ReportRequest(NOW, 59)
    assert ReportRequest.from_rumor(giftwrap.rumor(A, 1730, [["expiration", str(2**53 - 1)]], "", NOW)).expiration == 2**53 - 1
    with pytest.raises(snp08.SharenoteError):
        ReportRequest(2**53)
    for tags in ([], [["expiration", "x"]], [["expiration", str(2**53)]], [["expiration", "1"], ["every", "x"]], [["expiration", "1"], ["expiration", "2"]]):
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


def test_ask_without_valid_d_is_dropped():
    r = rig()
    for d in (None, "", "abc", "A" * 64, "a" * 63, "g" * 64):
        assert r.receive(ask_rumor(d=d), NOW) == []
    assert r.receive(giftwrap.rumor(A, 1728, [["d"], ["expiration", str(NOW + 3600)], ["b", "cd" * 32]], "", NOW), NOW) == []
    assert r.receive(ask_rumor(d="abc", b=None), NOW) == []  # invalid otherwise too: still no status
    assert r.queue() == []


def test_refused_first_version_is_final():
    r = rig(max_ahead=60)
    first = r.receive(ask_rumor(), NOW)
    assert states(first) == [("a", "refused", "over-limit")]
    r.max_ahead = None
    again = r.receive(ask_rumor(at=NOW + 1), NOW + 1)  # a newer, valid version: the same refusal, same e
    assert states(again) == [("a", "refused", "over-limit")] and again[0].e == first[0].e


def test_queue_full_is_not_kept():
    r = rig(max_queue=1)
    assert states(r.receive(ask_rumor(d="b" * 64), NOW))[-1] == ("b", "running", None)
    assert states(r.receive(ask_rumor(), NOW)) == [("a", "refused", "queue-full")]
    r.max_queue = None
    assert states(r.receive(ask_rumor(at=NOW + 1), NOW + 1))[-1] == ("a", "queued", None)


@pytest.mark.parametrize("c", V["queue_bounds"], ids=lambda c: c["case"])
def test_r3_a_15_queue_bounds(c):
    """R3-A-15: a rig with no queue bound set (None, or 0) takes every ask; one with a bound refuses past it with
    queue-full (SNP-08 §Queue), as go and js."""
    cfg = c["rig"]
    for mq in ([cfg["max_queue"]] if cfg["max_queue"] is not None else [None, 0, -1]):
        r = Rig(cfg["owners"], cfg["algorithms"], ZBit.parse(cfg["default_z"]), max_queue=mq)
        for step in c["steps"]:
            got = r.receive(_rumor(step["input"]["rumor"]), step["input"]["now"])
            assert [g.to_dict() for g in got] == step["expect"], (mq, step["case"])


@pytest.mark.parametrize("c", V["ahead_bounds"], ids=lambda c: c["case"])
def test_r4_a_07_ahead_bounds(c):
    """R4-A-07: a rig with no expiration bound set (None, 0 or less) accepts any expiration; one with a bound refuses
    an expiration past it with over-limit (SNP-08 §Expiration), as go and js."""
    cfg = c["rig"]
    for ma in ([cfg["max_ahead"]] if cfg["max_ahead"] else [None, 0, -1]):
        r = Rig(cfg["owners"], cfg["algorithms"], ZBit.parse(cfg["default_z"]), max_ahead=ma)
        for step in c["steps"]:
            got = r.receive(_rumor(step["input"]["rumor"]), step["input"]["now"])
            assert [g.to_dict() for g in got] == step["expect"], (ma, step["case"])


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
    assert states(out) == [("a", "done", None)] and out[0].progress == (2, ZBit(13))  # state changes carry it too
    assert rig().progress() == [] and rig().mined(5, NOW) == []


def test_progress_on_every_status_once_it_has_notes():
    r = rig()
    r.receive(ask_rumor(B, want="14z00"), NOW)
    r.mined(ZBit(12).weight, NOW + 1)
    pre = r.receive(ask_rumor(d="b" * 64), NOW + 2)  # Alice outranks Bob: his ask is preempted
    assert states(pre) == [("b", "queued", None), ("a", "queued", None), ("b", "running", None)]
    assert [s.progress for s in pre] == [None, (1, ZBit(12)), None]
    refused = r.receive(ask_rumor(B, at=NOW + 3, want="14z00", identity=A), NOW + 3)
    assert states(refused) == [("a", "refused", "immutable")] and refused[0].progress == (1, ZBit(12))
    resumed = r.stop(A, "b" * 64, NOW + 4)
    assert states(resumed) == [("b", "failed", "stopped"), ("a", "running", None)] and resumed[1].progress == (1, ZBit(12))
    failed = r.fail(B, "a" * 64, NOW + 5)
    assert states(failed) == [("a", "failed", "unavailable")] and failed[0].progress == (1, ZBit(12))
    assert r.receive(ask_rumor(B, at=NOW + 6), NOW + 6) == failed  # the final status again, with its progress
    for st in pre + refused + resumed + failed:
        assert Status.from_rumor(st.rumor(B, NOW)) == st


def test_weight_below_1z00_is_no_note():
    r = rig()
    w1 = ZBit(1).weight
    r.receive(ask_rumor(), NOW)
    for weight, notes in ((1, 1), (w1 - 1, 1), (2 * w1 - 1, 2), (w1, 0), (w1, -1)):
        assert r.mined(weight, NOW, notes) == []
    assert r.progress()[0].progress is None
    r.mined(w1, NOW)
    r.mined(2 * w1, NOW, 2)
    assert r.progress()[0].progress == (3, ZBit(2, 58))


def test_ask_without_valid_expiration_is_dropped():
    r = rig()
    for exp in ("soon", "+100", "0100", "-1", "", "1.5", " 100", str(2**53), "9" * 5000):
        assert r.receive(ask_rumor(expiration=exp), NOW) == [], exp
    assert r.receive(ask_rumor(expiration=None), NOW) == []
    assert r.state(A, "a" * 64) is None  # nothing kept
    assert states(r.receive(ask_rumor(at=NOW + 1, expiration=str(NOW + 10)), NOW + 1))[-1] == ("a", "running", None)
    assert r.receive(ask_rumor(at=NOW + 2, expiration="later", identity=B), NOW + 2) == []  # dropped, not refused
    assert states(r.tick(NOW + 10)) == [("a", "done", None)]
    assert r.receive(ask_rumor(at=NOW + 11, expiration="x"), NOW + 11) == []  # even a final ask is not answered


def test_refused_first_version_kept_until_its_expiration():
    r = rig()
    rumor = giftwrap.rumor(A, 1728, [["d", "a" * 64], ["want", "x"], ["expiration", str(NOW + 50)], ["b", "cd" * 32]], "", NOW)
    first = r.receive(rumor, NOW)
    assert states(first) == [("a", "refused", "invalid-tag")] and first[0].e == rumor.id
    r.prune(NOW + 49)
    assert r.state(A, "a" * 64) is State.REFUSED
    assert r.receive(ask_rumor(at=NOW + 1), NOW + 1) == first
    r.prune(NOW + 50)
    assert r.state(A, "a" * 64) is None


def test_fail_unavailable_and_stop_unknown():
    r = rig()
    r.receive(ask_rumor(), NOW)
    assert states(r.fail(A, "a" * 64, NOW)) == [("a", "failed", "unavailable")]
    assert r.stop(A, "a" * 64, NOW) == [] and r.stop(B, "f" * 64, NOW) == []
    out = r.receive(ask_rumor(at=NOW + 1), NOW + 1)
    assert states(out) == [("a", "failed", "unavailable")]
    again = r.receive(ask_rumor(at=NOW - 1), NOW + 1)  # even an older version of a final ask gets the final status
    assert states(again) == [("a", "failed", "unavailable")]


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
    r.prune(NOW + 9)
    assert r.state(A, "a" * 64) is State.DONE  # kept until its expiration
    r.prune(NOW + 10)
    assert r.state(A, "a" * 64) is None  # forgotten once it has come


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


def test_send_and_open_with_a_sealer():
    r = Ask("a" * 64, NOW + 60, "cd").rumor(A, NOW)
    w = snp08.send_with(giftwrap.SecretKey(ALICE), r, B, NOW)
    assert w.first("expiration") == str(NOW + 60)
    assert snp08.open_wrap(BOB, w) == r
    assert snp08.open_wrap_with(giftwrap.SecretKey(BOB), snp08.send(ALICE, r, B, NOW)) == r


def test_count_progress():
    b = bytes.fromhex("cd" * 4)
    good = [snp01.mine(Record("sha256d", pk(ALICE), ZBit(z), b), start=i << 16).encode() for i, z in enumerate((3, 4))]
    small = snp01.mine(Record("sha256d", pk(ALICE), ZBit(1), b)).encode()
    other = snp01.mine(Record("sha256d", pk(BOB), ZBit(3), b)).encode()
    t = snp08.count_progress(good + good + [small, other, b"junk"], A, "cd" * 4, "sha256d", ZBit(3))
    assert t.count == 2 and t.weight == ZBit(3).weight + ZBit(4).weight
    assert snp08.progress_filter(A, "cd") == {"kinds": [1723], "authors": [A], "#b": ["cd"]}


def test_status_tags_by_state():
    r = rig(max_queue=8)
    first = r.receive(ask_rumor(d="1" * 64, owner=B), NOW)
    assert [st.to_dict() for st in first] == [
        {"d": "1" * 64, "e": first[0].e, "state": "queued", "g": "scrypt-aux", "z": "12z00", "queue": 1},
        {"d": "1" * 64, "e": first[0].e, "state": "running", "g": "scrypt-aux", "z": "12z00"},
    ]
    second = r.receive(ask_rumor(d="2" * 64, owner=B), NOW)
    assert second[0].queue == 2  # its place in the queue order, the running ask being 1
    done = r.stop(B, "1" * 64, NOW)
    assert done[0].to_dict() == {"d": "1" * 64, "e": first[0].e, "state": "failed", "reason": "stopped"}


def test_refused_first_status_names_the_refused_rumor():
    r = rig(max_ahead=60)
    rumor = ask_rumor()
    out = r.receive(rumor, NOW)
    assert out[0].e == rumor.id and out[0].to_dict() == {"d": "a" * 64, "e": rumor.id, "state": "refused", "reason": "over-limit"}
    older = r.receive(ask_rumor(at=NOW - 5), NOW)  # final: even an older version gets the final status, its reason
    assert older[0].to_dict() == out[0].to_dict()


def test_inputs_end_expired_asks_first():
    r = rig()
    r.receive(ask_rumor(d="1" * 64, expiration=str(NOW + 10), want="30z00"), NOW)
    out = r.mined(ZBit(40).weight, NOW + 10)  # the ask ended expired before the note could count
    assert states(out) == [("1", "expired", None)] and r.state(A, "1" * 64) is State.EXPIRED
    r.receive(ask_rumor(d="2" * 64, expiration=str(NOW + 20)), NOW + 10)
    assert states(r.stop(A, "2" * 64, NOW + 20)) == [("2", "done", None)]  # done at its expiration, not stopped
    r.receive(ask_rumor(d="3" * 64, expiration=str(NOW + 30)), NOW + 20)
    r.receive(ask_rumor(d="4" * 64, expiration=str(NOW + 40)), NOW + 20)
    assert r.progress() and r.head is not None and r.head.d == "3" * 64
    assert states(r.tick(NOW + 30)) == [("3", "done", None), ("4", "running", None)]


def test_two_expired_asks_none_started():
    # SNP-08 §Expiration: never start or resume an expired ask — all expired asks end before rescheduling
    r = rig()
    r.receive(ask_rumor(d="1" * 64, expiration=str(NOW + 10), want="20z00"), NOW)
    r.receive(ask_rumor(d="2" * 64, expiration=str(NOW + 5)), NOW)
    assert states(r.tick(NOW + 10)) == [("1", "expired", None), ("2", "done", None)] and r.head is None


def test_progress_status():
    r = rig()
    r.receive(ask_rumor(), NOW)
    p = r.progress()
    assert p[0].progress is None and p[0].rate is None and p[0].state is State.RUNNING  # no notes yet: no progress
    assert r.progress(rate=10)[0].to_dict() == {"d": "a" * 64, "e": p[0].e, "state": "running", "g": "scrypt-aux", "z": "12z00", "rate": 10}
    r.mined(ZBit(12).weight, NOW + 1)
    assert r.progress()[0].progress == (1, ZBit.from_weight(ZBit(12).weight))
    assert Status.from_rumor(r.progress(rate=10)[0].rumor(B, NOW)).progress == (1, ZBit.from_weight(ZBit(12).weight))


def test_report_part_is_one_based():
    rep = Report("e" * 64, (("scrypt-aux", 1),), (), Mining.ASK, 0)
    for part in (["0", "2"], ["3", "2"], ["x", "2"], ["1"]):
        tags = [list(t) for t in rep.tags()] + [["part", *part]]
        with pytest.raises(snp08.SharenoteError):
            Report.from_rumor(giftwrap.rumor(B, 1730, tags, "", NOW))
    ok = [list(t) for t in rep.tags()] + [["part", "2", "2"]]
    assert Report.from_rumor(giftwrap.rumor(B, 1730, ok, "", NOW)).part == (2, 2)

