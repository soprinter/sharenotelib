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


import dataclasses

from sharenotelib import types as _types

CHAIN = _types.default().lookup("flokicoin-regtest")


def _b32(x: int) -> bytes:
    return bytes([x]) + bytes(31)


def _model(interval: int, opened: int, ev: list[tuple[int, int, int, int, int]], now: int):
    """The stale rules from the whole history (SNP-07 §Heartbeat): events (at, kind 0 full / 1 heartbeat / 2 reopen /
    3 delta, height, hash, age)."""
    # a heartbeat, a reopen, a stream's first Full, or a Full on a new tip (a refresh is no sign of life)
    live, ls_served, ls_prev, first = opened, 0, -1, True
    for at, k, h, hsh, _ in ev:
        if k in (1, 2) or (k == 0 and (first or (h, hsh) != (ls_served, ls_prev))):
            live = at
        if k == 0:
            ls_served, ls_prev, first = h, hsh, False
        if k == 2:
            first = True
    if now - live >= snp07.STALE_AFTER_MS:
        return "stream-silent"

    def owed_after(n: int) -> bool:
        served, prev, hb = 0, -1, None
        for e in ev[:n + 1]:
            if e[1] == 0:
                if (e[2], e[3]) != (served, prev):  # a fee refresh on the same tip keeps the heartbeat
                    hb = None
                served, prev = e[2], e[3]
            elif e[1] == 1:
                hb = e
        return served > 0 and hb is not None and (hb[2] + 1 != served or hb[3] != prev)

    since = None
    n = len(ev) - 1
    while n >= 0 and owed_after(n):
        since = ev[n][0]
        n -= 1
    if since is not None and now - since >= snp07.STALE_AFTER_MS:
        return "stream-owed"
    bound = snp07.tip_age_bound(interval)
    last = max((n for n, e in enumerate(ev) if e[1] == 1), default=-1)
    opened_at = max((n for n, e in enumerate(ev) if e[1] == 2), default=-1)
    if last >= 0 and ev[last][4] > bound:
        h = ev[last][2]
        if not any(e[1] == 0 and e[2] > h + 1 for e in ev[last + 1:]):
            return "tip-age"
    del opened_at
    if not _model_unproven(interval, ev):
        return None
    clk = _unproven_clock(interval, ev)
    return "stream-unproven" if clk is not None and now - clk >= snp07.STALE_AFTER_MS else None


def _proven_in(interval: int, ev, lo: int, hi: int) -> bool:
    """Between events lo and hi (exclusive): a heartbeat within the bound or a template on another tip than the one
    served before it."""
    served, prev = 0, -1
    for n, e in enumerate(ev[:hi]):
        if e[1] == 0:
            if n > lo and served and (e[2], e[3]) != (served, prev):
                return True
            served, prev = e[2], e[3]
        if n > lo and e[1] == 1 and e[4] <= snp07.tip_age_bound(interval):
            return True
    return False


def _unproven_clock(interval: int, ev):
    """The first Full after the last reopen of a proven stream (or the open): a reopen while unproven keeps it."""
    base = frm = -1
    for n, e in enumerate(ev):
        if e[1] == 2:
            if _proven_in(interval, ev, frm, n):
                base = n
            frm = n
    return next((e[0] for e in ev[base + 1:] if e[1] == 0), None)


def _model_unproven(interval: int, ev) -> bool:
    """Since the last (re)open: no heartbeat within the bound and no template on another tip than the one served."""
    o = max((n for n, e in enumerate(ev) if e[1] == 2), default=-1)
    return not _proven_in(interval, ev, o, len(ev))


def _model_backoff(interval: int, ev) -> int:
    """Reopens since the last proof: none for 3, then 30 s doubling, at most 10 min."""
    n, served, prev = 0, 0, -1
    for _, k, h, hsh, age in ev:
        if k == 2:
            n += 1
        elif k == 1 and age <= snp07.tip_age_bound(interval):
            n = 0
        elif k == 0 and served and (h, hsh) != (served, prev):
            n = 0
        if k == 0:
            served, prev = h, hsh
    return 0 if n < 3 else min(30_000 * 2 ** (n - 3), 600_000)


def _owed_at(ev, k: int) -> bool:
    served, prev, hb = 0, -1, None
    for e in ev[:k + 1]:
        if e[1] == 0:
            if (e[2], e[3]) != (served, prev):
                hb = None
            served, prev = e[2], e[3]
        elif e[1] == 1:
            hb = e
    return served > 0 and hb is not None and (hb[2] + 1 != served or hb[3] != prev)


def _model_clean(interval: int, opened: int, ev, now: int) -> bool:
    """Failback from the whole history: not stale, proven, owing nothing, max(interval, 60 s) past the end of a debt
    that lasted 30 s."""
    if _model(interval, opened, ev, now) is not None or _model_unproven(interval, ev) or (ev and _owed_at(ev, len(ev) - 1)):
        return False
    held = None
    for k in range(1, len(ev)):
        if not _owed_at(ev, k - 1) or _owed_at(ev, k):
            continue
        start = k - 1
        while start > 0 and _owed_at(ev, start - 1):
            start -= 1
        if ev[k][0] - ev[start][0] >= snp07.STALE_AFTER_MS:
            held = ev[k][0]
    return held is None or now - held >= max(interval * 1000, 60_000)


_ev = st.tuples(st.integers(0, 16_000), st.integers(0, 3), st.integers(0, 3), st.integers(0, 1),
                st.one_of(st.integers(0, 60), st.integers(590, 2500)))
# long debts that end: two heights, one hash, mostly Fulls and heartbeats, young tips
_narrow = st.tuples(st.integers(0, 16_000), st.sampled_from([0, 1, 1, 1, 2]), st.integers(0, 1), st.just(0),
                    st.integers(0, 60))


@settings(max_examples=800, deadline=None)
@given(st.sampled_from([1, 60, 150]), st.integers(0, 4),
       st.one_of(st.lists(_ev, min_size=1, max_size=30), st.lists(_narrow, min_size=1, max_size=30)),
       st.lists(st.integers(0, 200_000), min_size=1, max_size=3))
def test_freshness_agrees_with_the_history_model(interval, base, evs, asks) -> None:
    opened = 1_800_000_000_000
    f = snp07.Freshness(dataclasses.replace(CHAIN, target_interval=interval), opened)
    hist: list[tuple[int, int, int, int, int]] = []
    at = opened
    for dt, k, dh, hsh, age in evs:
        at += dt
        h = 100 + base + dh
        hist.append((at, k, h, hsh, age))
        if k == 0:
            f.template(h, _b32(hsh), at)
        elif k == 1:
            f.heartbeat(h, _b32(hsh), age, at)
        elif k == 2:
            f.reopen(at)
        for d in (0, 29_999, 30_000, *asks):
            assert snp07.err_name(f.stale(at + d)) == _model(interval, opened, hist, at + d)
        assert (f.unproven() is not None) == _model_unproven(interval, hist)
        assert f.reopen_backoff() == _model_backoff(interval, hist)
        for d in (0, 30_000, *asks):
            assert f.clean(at + d) == _model_clean(interval, opened, hist, at + d)


def test_an_honest_quiet_stream_is_clean_from_its_first_heartbeat() -> None:
    at = 1_800_000_000_000
    f = snp07.Freshness(CHAIN, at)
    f.template(101, _b32(1), at)
    for i in range(1, 361):
        at += snp07.HEARTBEAT_EVERY_MS
        f.heartbeat(100, _b32(1), i % 60, at)
        assert f.stale(at + snp07.HEARTBEAT_EVERY_MS - 1) is None and f.clean(at)


@settings(max_examples=60, deadline=None)
@given(st.binary(min_size=32, max_size=32), st.integers(0, 2**40), st.integers(1, 6),
       st.sampled_from(["", "untracked", "node-rejected"]), st.integers(0, 4))
def test_status_receipts_sign_and_verify(block, height, state, reason, which) -> None:
    body = pb.StatusBody(receipt_pubkey=RPK, announcer=AN, group="g", submitter=KEY, chain="flokicoin-regtest", block=block,
                         height=height, state=state, reason=reason, recorded_at=1_800_000_000_000)
    r = snp07.sign_status(body, RSK)
    snp07.verify_status(r, VERSIONS)
    snp07.status_names(r, pb.BlockState(chain=body.chain, block=block, height=height, state=state, reason=reason),
                       snp07.StatusAsked(KEY, AN, "g", 1_800_000_000_000, 1_800_000_000_100))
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
