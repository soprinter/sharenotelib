"""SNP-08 (plan-nspd P3.6 part C, ported from go-sharenote p3/snp08): guest reports, the new report tags, the rig's
side (authorize, interval, subscriptions, RigView.report) and the kind:1732 found event with its AuxPoW.

Every case of tests/vectors/snp08.json (snps vectors/, go-sharenote testdata/vectors-p3/snp08-reports.json) gives
exactly its expect; then units, attacks (malicious rig, guest, stranger, relay, forger) and property tests."""
from __future__ import annotations

import json
import pathlib
import threading
from dataclasses import replace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import giftwrap, snp01, snp02, snp08
from sharenotelib.types import default as registry
from sharenotelib.nostr import Event, sign_event
from sharenotelib.snp01 import ZBit
from sharenotelib.snp08 import (AuxPoW, AuxPoWError, Balance, BlockState, Flag, Found, FoundBlock, FoundError,
                                InvalidReport, Reject, Report, ReportRequest, RequestExpired, RigFound, RigState,
                                RigView, RigWorker, Scope, Shares, Subscriptions, Unit, Work, Worker, authorize,
                                interval, verify_found)
from sharenotelib.vectors_p3 import run_case

import foundfx as fx
from conftest import ALICE, BOB, CAROL, MALLORY, NOW, pk

HERE = pathlib.Path(__file__).parent / "vectors"
P3 = json.loads((HERE / "snp08.json").read_text())["cases"]
RIG, OWNER, OWNER2 = 0x816, ALICE, BOB
R, A, B, C, M = pk(RIG).hex(), pk(ALICE).hex(), pk(BOB).hex(), pk(CAROL).hex(), pk(MALLORY).hex()
E, D = "e" * 64, "d" * 64
OF, OF2 = "0f" * 32, "f0" * 32  # SNP-04 offer ids a balance names
REG = registry()


# ------------------------------------------------------------------------------------------------ vectors


def test_vector_file_size():
    assert len(P3) == 191


@pytest.mark.parametrize("case", P3, ids=lambda c: f"{c['kind']}: {c['case']}")
def test_p3_case(case):
    assert run_case(case) == case["expect"]


@pytest.mark.parametrize("case", [c for c in P3 if c["kind"] in ("report", "found")], ids=lambda c: c["case"])
def test_p3_case_direct(case):
    """The report and found cases read through the package API (not the CLI glue)."""
    if case["kind"] == "report":
        r = case["rumor"]
        rumor = giftwrap.rumor(r["pubkey"], r["kind"], r["tags"], r["content"], r["created_at"])
        try:
            Report.from_rumor(rumor, Scope(case["scope"]))
            ok = True
        except InvalidReport:
            ok = False
        assert ok is case["expect"]["valid"]
    else:
        try:
            verify_found(Event.from_dict(case["event"]), REG)
            code = None
        except FoundError as e:
            code = e.code
        assert code == case["expect"]["error"]


# ------------------------------------------------------------------------------------------------ reports


def rumor(tags, created_at=NOW, kind=1730, who=R):
    return giftwrap.rumor(who, kind, tags, "", created_at)


def owner_tags(*extra):
    return [["e", E], ["state", "mining", str(NOW)], ["work", "ask"], ["d", D], ["queue", "1"],
            ["rate", "scrypt-aux", "30"], ["workers", "1"], ["worker", "w1", "scrypt-aux", "30", str(NOW)], *extra]


def guest_tags(*extra, workers=1):
    t = [["e", E], ["state", "mining", str(NOW)], ["rate", "scrypt-aux", "30"], ["workers", str(workers)]]
    t += [["worker", f"w{i}", "scrypt-aux", "30", str(NOW)] for i in range(1, workers + 1)]
    return t + list(extra)


def valid(tags, scope):
    try:
        Report.from_rumor(rumor(tags), scope)
        return True
    except InvalidReport:
        return False


def test_owner_and_guest_reports():
    rp = Report.from_rumor(rumor(owner_tags(["since", "w1", "1"], ["shares", "w1", "3", "1", "0"],
                                            ["reject", "w1", "low-diff", "1"], ["diff", "w1", "12z00"])), Scope.OWNER)
    assert (rp.state, rp.since, rp.work, rp.d, rp.queue, rp.count) == (RigState.MINING, NOW, Work.ASK, D, 1, 1)
    w = rp.workers[0]
    assert (w.since, w.shares, w.rejects, w.diff) == (1, Shares(3, 1, 0), (Reject("low-diff", 1),), ZBit(12))
    g = Report.from_rumor(rumor(guest_tags(["balance", OF, "lightning-msat", "", "10", "4", "6", "no-pay-address"],
                                           ["balance", OF, "chain-sat", "dogecoin", "9", "0", "9", "below-min", "cap-reached"],
                                           ["balance", OF2, "chain-sat", "dogecoin", "1", "1", "0"],
                                           ["found", "dogecoin", "1" * 64, "pending"])), Scope.GUEST)
    assert g.balances == (Balance(OF, Unit.LIGHTNING_MSAT, "", 10, 4, 6, (Flag.NO_PAY_ADDRESS,)),
                          Balance(OF, Unit.CHAIN_SAT, "dogecoin", 9, 0, 9, (Flag.BELOW_MIN, Flag.CAP_REACHED)),
                          Balance(OF2, Unit.CHAIN_SAT, "dogecoin", 1, 1, 0))  # one balance per (offer, unit, chain)
    assert g.found == (FoundBlock("dogecoin", "1" * 64, BlockState.PENDING),) and g.work is None and g.d is None


@pytest.mark.parametrize("tags", [
    owner_tags(["mining", "ask"])[:1] + [["mining", "ask"]] + owner_tags()[2:],  # the old mining tag, no state (R-0)
    owner_tags(["state", "standby", "1"]),  # two state tags
    [t for t in owner_tags() if t[0] != "work"],  # an owner's report without work
    [t for t in owner_tags() if t[0] != "queue"],
    owner_tags(["d", D]),  # d twice
    [["work", "usual"] if t[0] == "work" else t for t in owner_tags()],  # d with no ask running
    owner_tags(["balance", OF, "lightning-msat", "", "1", "0", "1"]),  # balances are a guest's
    owner_tags(["balance", OF, "nope", "", "1", "0", "1"]),  # even of an unknown unit
    owner_tags(["since", "w9", "1"]),  # per-worker tag naming an absent worker
    owner_tags(["shares", "w1", "1", "1"]),
    owner_tags(["diff", "w1", "12z00"], ["diff", "w1", "13z00"]),
    owner_tags(["reject", "w1", "low-diff", "1"], ["reject", "w1", "low-diff", "2"]),
    owner_tags(["worker", "w1", "scrypt-aux", "1", "1"]),  # one name twice
    owner_tags(["found", "Dogecoin", "1" * 64, "pending"]),
    owner_tags(["found", "dogecoin", "1" * 64, "pending"], ["found", "dogecoin", "1" * 64, "weird"]),
    owner_tags(["part", "1", "2"], ["part", "2", "2"]),
    [["state", "mining", str(2**53)] if t[0] == "state" else t for t in owner_tags()],
    [["workers", "2"] if t[0] == "workers" else t for t in owner_tags()],  # count off, unsplit
    [["rate", "scrypt-aux", "-1"] if t[0] == "rate" else t for t in owner_tags()],
])
def test_owner_report_attacks(tags):
    """A malicious rig's report spoofing state or another reader's view: not valid for the owner."""
    assert not valid(tags, Scope.OWNER)


@pytest.mark.parametrize("tags", [
    guest_tags(["work", "usual"]), guest_tags(["d", D]), guest_tags(["queue", "0"]),
    guest_tags(["work", "nope"]),  # even an unknown work value: a guest's report has none
    guest_tags(["balance", OF, "lightning-msat", "flokicoin", "1", "0", "1"]),  # lightning names no chain
    guest_tags(["balance", OF, "chain-sat", "", "1", "0", "1"]),  # a chain unit names one
    guest_tags(["balance", OF, "chain-sat", "dogecoin", "10", "4", "5"]),  # unpaid is not earned - paid
    guest_tags(["balance", OF, "chain-sat", "dogecoin", "1", "0", "1", "below-min", "below-min"]),

    guest_tags(["balance", OF, "chain-sat", "dogecoin", "1", "0", "1"], ["balance", OF, "chain-sat", "dogecoin", "2", "0", "2"]),
    guest_tags(["balance", OF, "chain-sat", "dogecoin", "01", "0", "1"]),
    # UX-05: the offer is an event id, whatever the unit (even one this reader does not know)
    guest_tags(["balance", "chain-sat", "dogecoin", "1", "0", "1"]),  # the old layout, without the offer
    guest_tags(["balance", OF.upper(), "chain-sat", "dogecoin", "1", "0", "1"]),
    guest_tags(["balance", OF[:62], "chain-sat", "dogecoin", "1", "0", "1"]),
    guest_tags(["balance", "", "lightning-msat", "", "1", "0", "1"]),
    guest_tags(["balance", "x" * 64, "future-unit", "", "1", "0", "1"]),
    guest_tags(["balance", OF, "chain-sat", "dogecoin", "1", "0"]),  # six elements after the name, not five
    guest_tags(workers=257),
])
def test_guest_report_attacks(tags):
    assert not valid(tags, Scope.GUEST)


def test_guest_report_bound():
    assert valid(guest_tags(workers=256), Scope.GUEST)
    big = [t for t in guest_tags(workers=257) if t[0] != "worker" or t[1] != "w257"]
    assert not valid(big + [["part", "1", "2"]], Scope.GUEST)  # the count counts every part


def test_extension_rule():
    """Unknown tags, and known tags holding an unknown value, are skipped and kept; the rest is read."""
    rp = Report.from_rumor(rumor(guest_tags(["future", "x"], ["balance", OF, "lightning-sat", "", "1", "0", "1"],
                                            ["balance", OF, "chain-sat", "dogecoin", "1", "0", "1", "frozen"],
                                            ["found", "dogecoin", "2" * 64, "confirming"],
                                            ["reject", "w1", "Low_Diff", "1"])), Scope.GUEST)
    assert [t[0] for t in rp.skipped] == ["future", "balance", "balance", "found", "reject"]
    assert rp.balances == () and rp.found == () and rp.workers[0].rejects == ()
    st_ = Report.from_rumor(rumor([["state", "paused", "1"] if t[0] == "state" else t for t in owner_tags()]), Scope.OWNER)
    assert st_.state is None and st_.skipped == (("state", "paused", "1"),)


def test_created_at_range():
    """JS-1: every SNP-08 rumor with created_at 2^53 is refused; 2^53 - 1 is read."""
    assert Report.from_rumor(rumor(owner_tags(), created_at=2**53 - 1), Scope.OWNER).count == 1
    with pytest.raises(InvalidReport, match="created-at-range"):
        Report.from_rumor(rumor(owner_tags(), created_at=2**53), Scope.OWNER)
    with pytest.raises(snp08.InvalidReportRequest, match="created-at-range"):
        ReportRequest.from_rumor(rumor([["expiration", str(NOW + 60)]], created_at=2**53))
    with pytest.raises(snp08.InvalidAsk):
        snp08.Ask.from_rumor(rumor([["d", D], ["expiration", str(NOW + 60)], ["b", ""]], created_at=2**53, kind=1728))
    with pytest.raises(snp08.SharenoteError):
        snp08.Status.from_rumor(rumor([["d", D], ["e", E], ["state", "done"]], created_at=2**53, kind=1729))


def workers(n, identity=C, alg="scrypt-aux"):
    return tuple(RigWorker(identity, Worker(f"{identity[:4]}/w{i}", alg, 1, NOW)) for i in range(n))


def test_rumors_round_trip_and_split():
    """A 300-worker owner report split under a relay's size limit: parts with one e, every worker's tags in its part,
    the parts reassemble to every worker; a guest's lists its first 256."""
    ws = tuple(RigWorker(C if i % 2 else A, Worker(f"w{i}", "scrypt-aux", i, NOW, NOW - 5, Shares(i, 0, 0),
                                                    (Reject("low-diff", 1),), ZBit(12))) for i in range(300))
    view = RigView(RigState.MINING, NOW, Work.USUAL, workers=ws, found=(RigFound(FoundBlock("dogecoin", "1" * 64, BlockState.ACCEPTED), (C,)),))
    rp = view.report(E, A, Scope.OWNER)
    whole = rp.rumors(R, NOW)
    assert len(whole) == 1 and Report.from_rumor(whole[0], Scope.OWNER) == replace(rp, scope=Scope.OWNER)
    parts = rp.rumors(R, NOW, 4000)
    assert len(parts) > 1 and all(snp08.rumor_size(p) <= 4000 for p in parts)
    got, seen = [], set()
    for i, p in enumerate(parts):
        q = Report.from_rumor(p, Scope.OWNER)
        assert q.e == E and q.part == (i + 1, len(parts)) and q.count == 300
        got += q.workers
        for t in p.tags:
            if t[0] in ("since", "shares", "reject", "diff"):
                assert t[1] in {w.name for w in q.workers}
        seen |= set(q.found)
    assert [w.name for w in got] == [w.worker.name for w in ws] and seen == {rp.found[0]}
    with pytest.raises(snp08.ReportItemSize):
        rp.rumors(R, NOW, 200)  # one worker alone does not fit
    g = view.report(E, C, Scope.GUEST)
    assert g.count == 150 and all(w.name in {x.worker.name for x in ws if x.identity == C} for w in g.workers)
    big = RigView(RigState.MINING, NOW, Work.USUAL, workers=workers(300))
    assert big.report(E, C, Scope.GUEST).count == 256


@pytest.mark.parametrize("at", [0, 5, 9])
def test_split_oversized_item_any_position(at):
    """A worker too big for a part alone is refused wherever it stands (first, middle, last): never a part above the
    limit (go-sharenote c8acd30)."""
    ws = [RigWorker(A, Worker(f"w{i}", "scrypt-aux", 1, NOW)) for i in range(10)]
    ws[at] = RigWorker(A, Worker("x" * 900, "scrypt-aux", 1, NOW))
    rp = RigView(RigState.MINING, NOW, Work.USUAL, workers=tuple(ws)).report(E, A, Scope.OWNER)
    with pytest.raises(snp08.ReportItemSize):
        rp.rumors(R, NOW, 700)
    assert all(snp08.rumor_size(p) <= 2000 for p in rp.rumors(R, NOW, 2000))


def test_rig_view_scopes():
    """Guest A sees none of guest B's workers, balances or blocks; an owner sees d only for its own ask."""
    view = RigView(RigState.MINING, NOW, Work.ASK, A, D, 2, workers(2, C) + workers(1, M) + (RigWorker("", Worker("cpu", "scrypt-aux", 7, NOW)),),
                   {C: [Balance(OF, Unit.LIGHTNING_MSAT, "", 10, 4, 6)], M: [Balance(OF, Unit.CHAIN_SAT, "dogecoin", 9, 0, 9)]},
                   (RigFound(FoundBlock("dogecoin", "1" * 64, BlockState.PENDING), (C,)),
                    RigFound(FoundBlock("flokicoin", "2" * 64, BlockState.ACCEPTED), (M,))))
    c = view.report(E, C, Scope.GUEST)
    assert [w.name for w in c.workers] == [f"{C[:4]}/w0", f"{C[:4]}/w1"]
    assert c.balances == (Balance(OF, Unit.LIGHTNING_MSAT, "", 10, 4, 6),) and [f.chain for f in c.found] == ["dogecoin"]
    m = view.report(E, M, Scope.GUEST)
    assert [w.name for w in m.workers] == [f"{M[:4]}/w0"] and m.balances[0].chain == "dogecoin"
    stranger = view.report(E, pk(0x5).hex(), Scope.GUEST)
    assert (stranger.workers, stranger.balances, stranger.found, stranger.count) == ((), (), (), 0)
    assert view.report(E, A, Scope.OWNER).d == D and view.report(E, B, Scope.OWNER).d is None
    assert len(view.report(E, B, Scope.OWNER).workers) == 4
    tags = view.report(E, C, Scope.GUEST).rumors(R, NOW)[0].tags
    assert not any(t[0] in ("work", "d", "queue") for t in tags)
    with pytest.raises(InvalidReport):
        replace(view, balances={C: [Balance(OF, Unit.CHAIN_SAT, "dogecoin", 5, 1, 1)]}).report(E, C, Scope.GUEST)


def test_check_refusals():
    base = Report(Scope.OWNER, E, RigState.MINING, NOW, Work.ASK)
    base.check()
    for bad in (replace(base, e="E" * 64), replace(base, state=None), replace(base, work=None),
                replace(base, d="x"), replace(base, work=Work.USUAL, d=D), replace(base, queue=-1),
                replace(base, balances=(Balance(OF, Unit.LIGHTNING_MSAT, "", 1, 0, 1),)),
                replace(base, rates=(("scrypt-aux", 1), ("scrypt-aux", 2))),
                replace(base, workers=(Worker("a", "scrypt-aux", 1, 1), Worker("a", "scrypt-aux", 1, 1)), count=2),
                replace(base, workers=(Worker("a", "scrypt-aux", 1, 2**53),), count=1),
                replace(base, workers=(Worker("a", "scrypt-aux", 1, 1, rejects=(Reject("Bad", 1),)),), count=1),
                replace(base, found=(FoundBlock("dogecoin", "1" * 64, "weird"),)),  # type: ignore[arg-type]
                replace(base, scope=Scope.GUEST), replace(base, scope="admin")):  # type: ignore[arg-type]
        with pytest.raises(InvalidReport):
            bad.check()


def test_guest_balance_check():
    """UX-05/13: a balance names its offer; one per (offer, unit, chain); flags no-pay-address, cap-reached,
    below-min only, each once. A rig writing anything else is refused before it is sent."""
    g = Report(Scope.GUEST, E, RigState.MINING, NOW)
    ok = Balance(OF, Unit.CHAIN_SAT, "dogecoin", 3, 1, 2, (Flag.NO_PAY_ADDRESS, Flag.BELOW_MIN, Flag.CAP_REACHED))
    replace(g, balances=(ok, replace(ok, offer=OF2), replace(ok, unit=Unit.CHAIN_MSAT))).check()
    for bad in ((replace(ok, offer=OF.upper()),), (replace(ok, offer=""),), (replace(ok, offer=OF + "00"),),
                (ok, replace(ok, earned=5, paid=3)),  # the same (offer, unit, chain) twice
                (replace(ok, flags=("held",)),), (replace(ok, flags=(Flag.BELOW_MIN, Flag.BELOW_MIN)),)):
        with pytest.raises(InvalidReport):
            replace(g, balances=bad).check()  # type: ignore[arg-type]
    rp = replace(g, balances=(ok,))
    back = Report.from_rumor(rp.rumors(R, NOW)[0], Scope.GUEST)
    assert back.balances == (ok,) and ok.tag()[:3] == ["balance", OF, "chain-sat"]


# ------------------------------------------------------------------------------------------------ rig side


def test_authorize():
    owners = {A: 1, B: 1}
    guests = {C, A}
    g = lambda k: k in guests  # noqa: E731
    ask = rumor([["d", D], ["expiration", str(NOW + 60)], ["b", ""]], kind=1728, who=A)
    req = lambda who, *t: rumor([["expiration", str(NOW + 60)], *t], who=who)  # noqa: E731
    assert authorize(owners, ask, g) is Scope.OWNER
    assert authorize(owners, replace(ask, pubkey=C), g) is None  # a guest never asks
    assert authorize(owners, req(C), g) is Scope.GUEST
    assert authorize(owners, req(A), g) is Scope.OWNER  # owner and guest: an owner
    assert authorize(owners, req(M), g) is None  # a stranger
    assert authorize(owners, req(C, ["e", E]), g) is None  # a report injected to the rig
    assert authorize(owners, rumor([["d", D], ["e", E], ["state", "done"]], kind=1729, who=A), g) is None
    assert authorize(owners, req(C), None) is None


def test_interval():
    assert interval(60, Scope.OWNER, 300) == 60
    assert interval(60, Scope.GUEST, 400) == 300  # capped at 300
    assert interval(600, Scope.GUEST, 100) == 600  # never shortened
    assert interval(60, Scope.GUEST, 0) == 60


def req(who, created_at, every=None, exp=NOW + 3600):
    r = ReportRequest(exp, every).rumor(who, created_at)
    return ReportRequest.from_rumor(r, NOW)


def test_request_expired_and_replay():
    with pytest.raises(RequestExpired) as e:
        ReportRequest.from_rumor(ReportRequest(NOW).rumor(C, NOW), NOW)
    assert e.value.request.pubkey == C
    s = Subscriptions(guest_every=400)
    q = req(C, NOW, 60)
    assert s.add(q, Scope.GUEST, NOW) and not s.add(q, Scope.GUEST, NOW + 1)  # a replay
    assert not s.add(req(C, NOW - 1), Scope.GUEST, NOW + 2)  # an older request
    assert s.held(C).interval == 300
    assert s.due(NOW + 299, lambda k: NOW + 200) == []
    assert [x.request.pubkey for x in s.due(NOW + 300, lambda k: NOW + 300)] == [C]
    assert s.due(NOW + 900, lambda k: NOW + 300) == [] and s.held(C) is None  # 10 minutes without a connection
    s.add(req(A, NOW, 60, exp=NOW + 120), Scope.OWNER, NOW)
    assert [x.request.pubkey for x in s.due(NOW + 60, lambda k: -1)] == [A]  # owners never idle out
    assert s.due(NOW + 120, lambda k: -1) == [] and s.held(A) is None  # expired
    s.add(req(B, NOW, 60), Scope.GUEST, NOW)
    assert s.due(NOW + 60, lambda k: -1) == []  # a guest never connected


def test_subscriptions_concurrent():
    s = Subscriptions()
    qs = [req(pk(0x100 + i).hex(), NOW, 60) for i in range(40)]

    def run(q):
        for _ in range(20):
            s.add(q, Scope.OWNER, NOW)
            s.due(NOW + 60, lambda k: NOW)

    ts = [threading.Thread(target=run, args=(q,)) for q in qs]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert all(s.held(q.pubkey) is not None for q in qs)


# ------------------------------------------------------------------------------------------------ found events


FLOKI, DOGE, LTC = REG.lookup("flokicoin-regtest"), REG.lookup("dogecoin-regtest"), REG.lookup("litecoin-regtest")


def found_event(chain, hdr, auxpow=None, sk=RIG, created_at=NOW, block=None):
    return Found(pk(sk).hex(), created_at, chain, block or fx.block_hash(hdr), hdr, auxpow).sign(sk)


def code(ev):
    try:
        verify_found(ev, REG)
    except FoundError as e:
        return e.code
    return None


def test_found_parent_and_aux():
    hdr = fx.parent_header(FLOKI, fx.REGTEST_BITS, 1)
    ev = found_event("flokicoin-regtest", hdr)
    f = verify_found(ev, REG)
    assert f.rig == R and f.auxpow is None and Found.from_event(ev).event().id == ev.id
    a = fx.aux_block(DOGE, FLOKI, 7)
    assert code(found_event("dogecoin-regtest", a.header, a.proof())) is None
    assert a.auxpow().encode() == a.proof() and AuxPoW.parse(a.proof()) == a.auxpow()
    assert snp08.found_filter(R, "dogecoin") == {"kinds": [1732], "authors": [R], "#c": ["dogecoin"]}


def test_found_attacks():
    hdr = fx.parent_header(FLOKI, fx.REGTEST_BITS, 1)
    ev = found_event("flokicoin-regtest", hdr)
    forged = Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content, ev.id, sign_event(MALLORY, 1732, ev.tags, "", NOW).sig)
    assert code(forged) == "signature"
    tampered = Event(ev.pubkey, ev.created_at, ev.kind, ev.tags + (("x", "y"),), ev.content, ev.id, ev.sig)
    assert code(tampered) == "signature"
    assert code(found_event("flokicoin-regtest", hdr, block="0" * 64)) == "hash"
    assert code(found_event("flokicoin-regtest", hdr[:79], block="0" * 64)) == "hash"
    weak = fx.mine("scrypt", fx.parent_header(FLOKI, fx.HARD_BITS, 1, False), fx.HARD_BITS, fail=True)
    assert code(found_event("flokicoin-regtest", weak)) == "work"
    assert code(found_event("bitcoin", hdr)) == "chain"
    assert code(found_event("zchain", hdr)) == "chain"
    assert code(found_event("flokicoin-regtest", hdr, created_at=2**53)) == "created-at-range"
    assert code(found_event("flokicoin-regtest", hdr, created_at=2**53 - 1)) is None
    flagged = fx.mine("scrypt", fx.header(4 | 0x100 | fx.version_field(FLOKI), b"\1" * 32, b"\2" * 32, NOW, fx.REGTEST_BITS, 0), fx.REGTEST_BITS)
    assert code(found_event("flokicoin-regtest", flagged)) == "auxpow"  # flag set, no proof
    for tags in ([["c", "flokicoin-regtest"], ["block", "0" * 64]], [["c", "Floki"], ["block", "0" * 64], ["header", "00"]],
                 [["c", "a"], ["c", "a"], ["block", "0" * 64], ["header", "00"]],
                 [["c", "a"], ["block", "0" * 64], ["header", "0"]], [["c", "a"], ["block", "0" * 64], ["header", "AA"]],
                 [["c", "a"], ["block", "0" * 64], ["header", "aa"], ["auxpow", ""]],
                 [["c", "a"], ["block", "0" * 64], ["header", "aa"], ["auxpow", "aa"], ["auxpow", "aa"]]):
        assert code(sign_event(RIG, 1732, tags, "", NOW)) == "malformed", tags
    assert code(sign_event(RIG, 1733, [], "", NOW)) == "malformed"


def test_found_aux_attacks():
    a = fx.aux_block(DOGE, FLOKI, 7)

    def aux_code(x, hdr=None, chain="dogecoin-regtest"):
        return code(found_event(chain, hdr or x.header, x.proof()))

    def link_code(x, hdr=None):
        try:
            AuxPoW.parse(x.proof()).link(snp01.sha256d(hdr or x.header), DOGE)
        except AuxPoWError as e:
            return e.code
        return None

    assert link_code(a) is None
    zslot = snp02.slot(0, len(a.aux_branch))
    wrong = next(i for i in range(1 << len(a.aux_branch)) if i not in (a.aux_index, zslot))
    cases = [
        (fx.aux_block(DOGE, FLOKI, 7, place=wrong), None, "slot"),  # the branch reaches the root, from another slot
        (replace(a, aux_index=a.aux_index ^ 1), None, "root"),
        (replace(a, coinbase_index=1), None, "index"),
        (replace(a, coinbase_branch=(b"\0" * 32,)), None, "branch"),  # does not reach the merkle root
        (a, fx.aux_block(DOGE, FLOKI, 9).header, "root"),  # another block's header
        (fx.aux_block(DOGE, FLOKI, 7, commitment=snp02.MARKER * 2 + bytes(40)), None, "commitment"),  # marker twice
        (fx.aux_block(DOGE, FLOKI, 7, commitment=snp02.Commitment(
            snp02.find_commitment(snp02.parse_coinbase(a.coinbase).first_script).root, 1 << 4, 0).encode()), None, "size"),
        (fx.aux_block(DOGE, DOGE, 7), None, "parent-id"),  # the parent carries dogecoin's own chain id
    ]
    for x, hdr, why in cases:
        assert link_code(x, hdr) == why
        assert aux_code(x, hdr) == "auxpow", why
    assert aux_code(a, chain="litecoin-regtest") == "auxpow"  # AuxPoW for a parent-only chain
    lt = fx.parent_header(LTC, fx.REGTEST_BITS, 3)
    assert code(found_event("litecoin-regtest", lt, a.proof())) == "auxpow"  # AuxPoW on a parent-only chain
    unmined = fx.aux_block(DOGE, FLOKI, 7, bits=fx.HARD_BITS, do_mine=False)
    assert aux_code(unmined) == "work"  # the parent's work vs the aux header's bits
    noflag = fx.header(4 | fx.version_field(DOGE), b"\7" * 32, b"\x09" * 32, 1731000000, fx.REGTEST_BITS, 0)
    assert aux_code(a, hdr=noflag) == "auxpow"
    assert aux_code(replace(a, parent=a.parent[:79])) == "auxpow"  # encoding


def test_auxpow_cap():
    """MAX_AUXPOW = 65 535: a proof of exactly that size verifies; one byte more is auxpow-size, checked before
    decoding (the hex length)."""
    ok = fx.aux_block(DOGE, FLOKI, 7, proof_size=snp08.MAX_AUXPOW)
    assert len(ok.proof()) == 65535 and code(found_event("dogecoin-regtest", ok.header, ok.proof())) is None
    big = fx.aux_block(DOGE, FLOKI, 7, proof_size=snp08.MAX_AUXPOW + 1)
    assert code(found_event("dogecoin-regtest", big.header, big.proof())) == "auxpow-size"
    with pytest.raises(AuxPoWError) as e:
        AuxPoW.parse(big.proof())
    assert e.value.code == "too-large"
    with pytest.raises(AuxPoWError):
        big.auxpow().encode()
    huge = sign_event(RIG, 1732, [["c", "dogecoin-regtest"], ["block", "0" * 64], ["header", "00" * 80], ["auxpow", "zz" * 70000]], "", NOW)
    assert code(huge) == "auxpow-size"  # never decoded


def test_auxpow_encoding():
    a = fx.aux_block(DOGE, FLOKI, 7)
    p = a.proof()
    with pytest.raises(AuxPoWError):
        AuxPoW.parse(p + b"\0")  # left over
    with pytest.raises(AuxPoWError):
        AuxPoW.parse(p[:-1])
    cbl = len(a.coinbase) + 32
    nonmin = p[:cbl] + b"\xfd\x01\x00" + p[cbl + 1:]
    with pytest.raises(AuxPoWError):
        AuxPoW.parse(nonmin)
    branch31 = a.coinbase + a.parent_hash + snp02.compact_size(31) + bytes(32 * 31) + bytes(4) + b"\0" + bytes(4) + a.parent
    with pytest.raises(AuxPoWError):
        AuxPoW.parse(branch31)
    with pytest.raises(AuxPoWError):
        replace(a.auxpow(), aux_branch=(bytes(32),) * 31).encode()


def test_split_coinbase():
    cb = fx.coinbase(b"\x01\x02")
    assert snp02.split_coinbase(cb + b"rest") == (cb, b"rest")
    with pytest.raises(snp02.CoinbaseError):
        snp02.parse_coinbase(cb + b"x")
    with pytest.raises(snp02.CoinbaseError):
        snp02.split_coinbase(cb[:-1])


# ------------------------------------------------------------------------------------------------ properties

_name = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789/-._", min_size=1, max_size=12)
_worker = st.builds(Worker, _name, st.sampled_from(["scrypt-aux", "sha256d-aux"]), st.integers(0, 10**18),  # 40 rates sum to under 20 digits
                    st.integers(0, 2**53 - 1), st.integers(0, 2**53 - 1),
                    st.none() | st.builds(Shares, st.integers(0, 2**53 - 1), st.integers(0, 99), st.integers(0, 99)),
                    st.lists(st.builds(Reject, st.sampled_from(["low-diff", "stale", "dup"]), st.integers(0, 9)), max_size=3,
                             unique_by=lambda r: r.reason).map(tuple),
                    st.none() | st.integers(1, 60).map(ZBit))


@settings(max_examples=60, deadline=None)
@given(st.lists(st.tuples(st.sampled_from([A, C, M]), _worker), max_size=40, unique_by=lambda t: t[1].name),
       st.sampled_from([Scope.OWNER, Scope.GUEST]), st.sampled_from([A, C, M]), st.integers(0, 6000))
def test_report_round_trip_property(ws, scope, requester, max_bytes):
    """Any rig view's report, written and split under any size, reads back to the same workers in the reader's
    scope, the guest seeing only its own."""
    view = RigView(RigState.MINING, NOW, Work.ASK, A, D, 3, tuple(RigWorker(i, w) for i, w in ws))
    rp = view.report(E, requester, scope)
    if scope is Scope.GUEST:
        assert all(w in [x for i, x in ws if i == requester] for w in rp.workers)
    try:
        parts = rp.rumors(R, NOW, max_bytes)
    except snp08.ReportItemSize:
        return  # one worker does not fit
    assert max_bytes == 0 or all(snp08.rumor_size(p) <= max_bytes for p in parts)  # never above the limit
    got = []
    for p in parts:
        q = Report.from_rumor(p, scope)
        assert q.count == len(rp.workers) and q.e == E and q.skipped == ()
        got += q.workers
    assert got == list(rp.workers)


_tag = st.lists(st.sampled_from(["e", "state", "work", "d", "queue", "rate", "workers", "worker", "since", "shares",
                                 "reject", "diff", "balance", "found", "part", "x", "mining", E, "1", "0", "", "mining",
                                 "ask", "chain-sat", "lightning-msat", "dogecoin", "below-min", OF, "scrypt-aux", "12z00",
                                 "w1", str(2**53)]), max_size=7)


@settings(max_examples=300, deadline=None)
@given(st.lists(_tag, max_size=14), st.sampled_from([Scope.OWNER, Scope.GUEST]))
def test_report_parser_total(tags, scope):
    """Whatever the tags, a report either reads (and then checks as written) or is InvalidReport — never a crash."""
    try:
        rp = Report.from_rumor(rumor(tags), scope)
    except InvalidReport:
        return
    if rp.state is not None and (scope is Scope.GUEST or rp.work is not None) and rp.part is None:
        rp.check()


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=600))
def test_auxpow_parse_total(b):
    try:
        a = AuxPoW.parse(b)
    except AuxPoWError:
        return
    assert a.encode() == b


@settings(max_examples=200, deadline=None)
@given(st.integers(60, 2**53 - 1), st.integers(0, 2**53 - 1), st.sampled_from([Scope.OWNER, Scope.GUEST]))
def test_interval_property(every, own, scope):
    iv = interval(every, scope, own)
    assert iv >= every and (iv == every or scope is Scope.GUEST and iv <= max(every, snp08.MAX_GUEST_EVERY))
