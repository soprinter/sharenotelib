"""SPEC-1 (SNP-07 §Heartbeat, §Status receipts, §Payment receipts, orders): the heartbeat's canonical bytes, a heartbeat
that never changes work, the stale rules against an independent history model, status and payment receipts signed and
verified, and an order paid twice."""
from __future__ import annotations

import pytest
from hypothesis import given, settings, strategies as st

from sharenote.snp07.v1 import snp07_pb2 as pb
from sharenotelib import secp256k1, snp07

RSK, ASK, KSK = 0x5EC7, 0xA11, 0xC11
RPK, AN, KEY = (secp256k1.xonly_public_key(k) for k in (RSK, ASK, KSK))
VERSIONS = [snp07.AnnouncedVersion(AN, "nsp1", "11" * 32, 1_700_000_000, (RPK,), ("g",))]


@settings(max_examples=400, deadline=None)
@given(st.binary(max_size=128), st.integers(0, 2**64 - 1), st.binary(min_size=32, max_size=32), st.integers(0, 2**32 - 1))
def test_heartbeat_bytes_are_the_protobuf(tid: bytes, height: int, tip: bytes, age: int) -> None:
    h = snp07.Heartbeat(tid, height, tip, age)
    m = pb.Template()
    m.heartbeat.CopyFrom(pb.Heartbeat(template_id=tid, height=height, tip=tip, tip_age=age))
    assert snp07.heartbeat_bytes(h) == m.SerializeToString(deterministic=True)


def test_apply_refuses_a_heartbeat_and_leaves_the_stream() -> None:
    s = snp07.Stream()
    hb = pb.Template()
    hb.heartbeat.CopyFrom(pb.Heartbeat(template_id=b"\x01", tip=bytes(32)))
    with pytest.raises(snp07.FirstNotFullError):
        s.read(hb)
    with pytest.raises(snp07.NotTemplateError) as e:
        s.apply(hb)
    assert not snp07.reopens(e.value)


def _model(interval: int, opened: int, ev: list[tuple[int, int, int, int]], now: int):
    """The stale rules from the whole history (SNP-07 §Heartbeat): events (at, kind 0 full / 1 heartbeat / 2 tip /
    3 delta, height, age)."""
    live = opened
    for at, k, _, _ in ev:
        if k in (0, 1):
            live = at
    if now - live >= snp07.STALE_AFTER_MS:
        return "stream-silent"

    def owed_after(n: int) -> bool:
        served = known = 0
        for _, k, h, _ in ev[:n + 1]:
            if k == 0:
                served = h
            elif k in (1, 2):
                known = max(known, h)
        return served > 0 and known >= served

    since = None
    n = len(ev) - 1
    while n >= 0 and owed_after(n):
        since = ev[n][0]
        n -= 1
    if since is not None and now - since >= snp07.STALE_AFTER_MS:
        return "stream-owed"
    last = max((n for n, e in enumerate(ev) if e[1] == 1), default=-1)
    if last >= 0 and ev[last][3] > snp07.tip_age_bound(interval):
        h = ev[last][2]
        return None if any(k == 0 and x > h + 1 for _, k, x, _ in ev[last + 1:]) else "tip-age"
    return None


_ev = st.tuples(st.integers(0, 16_000), st.integers(0, 3), st.integers(0, 3),
                st.one_of(st.integers(0, 60), st.integers(590, 2500)))


@settings(max_examples=800, deadline=None)
@given(st.sampled_from([1, 60, 150]), st.integers(0, 4), st.lists(_ev, min_size=1, max_size=30),
       st.lists(st.integers(0, 40_000), min_size=1, max_size=3))
def test_freshness_agrees_with_the_history_model(interval, base, evs, asks) -> None:
    opened = 1_800_000_000_000
    f = snp07.Freshness(interval, opened)
    hist: list[tuple[int, int, int, int]] = []
    at = opened
    for dt, k, dh, age in evs:
        at += dt
        h = 100 + base + dh
        hist.append((at, k, h, age))
        if k == 0:
            f.template(h, at)
        elif k == 1:
            f.heartbeat(h, age, at)
        elif k == 2:
            f.tip(h, at)
        for d in (0, 29_999, 30_000, *asks):
            assert snp07.err_name(f.stale(at + d)) == _model(interval, opened, hist, at + d)


def test_an_honest_quiet_stream_is_never_stale() -> None:
    at = 1_800_000_000_000
    f = snp07.Freshness(60, at)
    f.template(101, at)
    for i in range(1, 361):
        at += snp07.HEARTBEAT_EVERY_MS
        f.heartbeat(100, i % 60, at)
        assert f.stale(at + snp07.HEARTBEAT_EVERY_MS - 1) is None


@settings(max_examples=60, deadline=None)
@given(st.binary(min_size=32, max_size=32), st.integers(0, 2**40), st.integers(1, 6),
       st.sampled_from(["", "untracked", "node-rejected"]), st.integers(0, 4))
def test_status_receipts_sign_and_verify(block, height, state, reason, which) -> None:
    body = pb.StatusBody(receipt_pubkey=RPK, announcer=AN, group="g", submitter=KEY, chain="flokicoin-regtest", block=block,
                         height=height, state=state, reason=reason, recorded_at=1_800_000_000_000)
    r = snp07.sign_status(body, RSK)
    snp07.verify_status(r, VERSIONS)
    snp07.status_names(r, pb.BlockState(chain=body.chain, block=block, height=height, state=state, reason=reason),
                       snp07.StatusAsked(RPK, KEY, AN, "g", 1_800_000_000_000, 1_800_000_000_100))
    m = pb.StatusReceipt()
    m.CopyFrom(r)
    if which == 0:
        m.body.height ^= 1
    elif which == 1:
        m.body.state = m.body.state % 6 + 1
    elif which == 2:
        m.body.recorded_at += 1
    elif which == 3:
        m.body.block = bytes([m.body.block[0] ^ 1]) + m.body.block[1:]
    else:
        m.body.reason = "untracked" if m.body.reason == "" else ""
    with pytest.raises(snp07.ReceiptSigError):
        snp07.verify_status(m, VERSIONS)


def test_state_unspecified_never_signs() -> None:
    with pytest.raises(snp07.ReceiptShapeError):
        snp07.sign_status(pb.StatusBody(receipt_pubkey=RPK, announcer=AN, submitter=KEY, block=bytes(32)), RSK)


def test_an_order_paid_twice() -> None:
    book = snp07.Book((snp07.Version("v1", 1, 1, True, 50_000, 1),))
    order = snp07.new_order_id()
    assert snp07.parse_order_id(order.hex()) == order
    invoices: list[snp07.OrderInvoice] = []
    acc = snp07.Account()
    now = 1_800_000_000
    for i, want in enumerate((False, True)):
        p = snp07.Payment(bytes([i + 1]) * 32, 24 * 50_000, now, "v1", order=order)
        out = snp07.credit(acc, p, book, now, 31 * 86400)
        assert out.error is None and out.surplus is want
        acc = out.account
        invoices.append(snp07.OrderInvoice(p.hash, p.version, p.msat))
        r = snp07.sign_payment(snp07.payment_body_of(RPK, AN, KEY, "g", p, out, now * 1000 + 1), RSK)
        snp07.verify_payment(r, VERSIONS)
        snp07.payment_names(r, snp07.PaidOrder(KEY, AN, "g", order, tuple(invoices)))
        assert r.body.surplus is want and r.body.seconds == 86400
