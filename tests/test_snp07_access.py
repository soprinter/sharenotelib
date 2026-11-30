"""SNP-07 access: order fit, crediting (grace ±1, cap, overflow, conservation), adjustments, canonical protobuf, the
fold, the state digest and access zaps — boundary, replay, reorder and forgery cases plus property tests."""
from __future__ import annotations

import dataclasses
import hashlib
import random

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import nostr, secp256k1, snp07
from sharenotelib.snp07 import pb

V1, V2, V3 = "1" * 64, "2" * 64, "3" * 64
NOW = 1_800_000_000
CAP = 31 * 86400
U64 = 2**64 - 1


# ------------------------------------------------------------------------------------------------ order fit


def fit(**kw):
    o = dict(now=NOW, cap_seconds=CAP, paid_until=0, expected=0, price_msat=50_000, min_hours=1, msat=50_000)
    o.update(kw)
    return snp07.order_fit(snp07.Order(**o))


def test_order_fit_cap_edge():
    paid = 10 * 86400
    room = CAP - 60 - paid
    assert fit(paid_until=NOW + paid, msat=room * 50_000 // 3600).kind == "pay"
    over = fit(paid_until=NOW + paid, msat=(room + 1) * 50_000 // 3600)
    assert over.kind == "offer" and over.hours == room // 3600
    assert fit(cap_seconds=0).kind == "cap-unknown"
    assert fit(min_hours=744).kind == "cannot-be-bought"  # 31 d − 60 s holds 743 whole hours
    assert fit(min_hours=743).kind == "pay"


def test_order_fit_renew_from_boundary():
    pu = NOW + CAP - 60 - 742 * 3600 - 1  # 743 h need one more second than is left
    f = fit(paid_until=pu, min_hours=743, msat=743 * 50_000)
    assert f.kind == "renew-from" and f.renew_from == pu + 743 * 3600 + 60 - CAP
    assert fit(now=f.renew_from, paid_until=pu, min_hours=743, msat=743 * 50_000).kind == "pay"
    assert fit(now=f.renew_from - 1, paid_until=pu, min_hours=743, msat=743 * 50_000).kind == "renew-from"


@settings(max_examples=300)
@given(st.integers(0, 400 * 86400), st.integers(0, 400 * 86400), st.integers(1, 10**9), st.integers(1, 800),
       st.integers(0, 10**15))
def test_property_order_fit_never_overpays(cap, paid, price, min_hours, msat):
    f = fit(cap_seconds=cap, paid_until=NOW + paid, price_msat=price, min_hours=min_hours, msat=msat)
    if f.kind == "pay":
        assert paid * price + msat * 3600 <= (cap - 60) * price  # exact, on integers
    if f.kind == "offer":
        assert f.hours >= min_hours and paid + f.hours * 3600 <= cap - 60


# ------------------------------------------------------------------------------------------------ crediting


def book(*vs, auto=()):
    return snp07.Book(tuple(vs), lambda a, b: (a, b) in auto)


def ver(id, created, effective, price=50_000, min_hours=1, hourly=True):
    return snp07.Version(id, created, effective, hourly, price, min_hours)


_HASHES = iter(range(1 << 20, 1 << 40))


def pay(msat, settled, version=V1, h=None):
    """A payment; each call is another payment (a fresh payment hash, P3F2-5) unless ``h`` names one."""
    if h is None:
        h = next(_HASHES).to_bytes(32, "big")
    return snp07.Payment(h, msat, settled, version, order=b"\x0f" * 16)


@pytest.mark.parametrize("dt,credited", [(20 * 60 - 1, True), (20 * 60, True), (20 * 60 + 1, False)])
def test_old_price_grace_edge(dt, credited):
    b = book(ver(V1, NOW - 100, NOW - 100), ver(V2, NOW, NOW, price=100_000))
    acc = snp07.Account(zaps=[snp07.ZapRecord(NOW - 50, 3600)])
    o = snp07.credit(acc, pay(50_000, NOW + dt), b, NOW + dt, CAP)
    assert o.credited is credited
    if not credited:
        assert o.held.reason == pb.HELD_REASON_VERSION_SUPERSEDED and o.held.superseded_by.id == V2 and o.held.whole


def test_grace_budget_shared_and_auto_acceptable():
    b = book(ver(V1, NOW - 100, NOW - 100, min_hours=2), ver(V2, NOW, NOW, price=100_000))
    acc = snp07.Account()
    total = 0
    for i in range(10):
        o = snp07.credit(acc, pay(50_000, NOW + 60 + i, h=bytes([i]) * 32), b, NOW + 60 + i, CAP)
        total += o.seconds
        acc = o.account
    assert total == 2 * 3600  # budget = max(no zap before, min_hours × 3600)
    assert acc.grace_used[V2] == 2 * 3600
    o = snp07.credit(acc, pay(50_000, NOW + 100), b, NOW + 100, CAP)
    assert not o.credited and o.held.reason == pb.HELD_REASON_VERSION_SUPERSEDED and o.held.whole
    # an auto-acceptable newer version does not supersede
    b2 = book(*b.versions, auto={(V1, V2)})
    assert snp07.credit(acc, pay(50_000, NOW + 2000), b2, NOW + 2000, CAP).credited


def test_grace_and_cap_both_bind_the_smaller_wins():
    b = book(ver(V1, NOW - 100, NOW - 100, min_hours=1), ver(V2, NOW, NOW))
    acc = snp07.Account(ent=snp07.Entitlement(V1, NOW + CAP - 1800))
    o = snp07.credit(acc, pay(50_000 * 2, NOW + 10), b, NOW + 10, CAP)  # cap leaves 1810 s, grace 3600 s
    assert o.seconds == 1810 and o.held.reason == pb.HELD_REASON_OVER_CAP and o.held.cap_seconds == CAP
    acc = snp07.Account(ent=snp07.Entitlement(V1, NOW + 10 + CAP - 3600), grace_used={V2: 0})
    o = snp07.credit(acc, pay(50_000 * 2, NOW + 10), b, NOW + 10, CAP)  # cap 3600 s left == grace 3600 s
    assert o.seconds == 3600 and o.held.reason == pb.HELD_REASON_OVER_CAP  # tie ⇒ over-cap


def test_entitlement_moves_and_holds():
    b = book(ver(V1, NOW - 300, NOW - 300), ver(V2, NOW - 200, NOW - 10_000), ver(V3, NOW - 100, NOW - 10_000),
             auto={(V1, V2), (V1, V3), (V2, V3)})
    running = snp07.Account(ent=snp07.Entitlement(V1, NOW + 3600))
    o = snp07.credit(running, pay(50_000, NOW, V2), b, NOW, CAP)
    assert o.account.ent.next == snp07.Next(V2, NOW + 3600) and o.account.ent.paid_until == NOW + 7200
    o2 = snp07.credit(o.account, pay(50_000, NOW, V3), b, NOW, CAP)
    assert o2.held.reason == pb.HELD_REASON_NEXT_PENDING and not o2.credited
    o3 = snp07.credit(o.account, pay(50_000, NOW, V1), b, NOW, CAP)
    assert o3.held.reason == pb.HELD_REASON_VERSION_SUPERSEDED and o3.held.superseded_by.id == V2
    lapsed = snp07.Account(ent=snp07.Entitlement(V1, NOW - 1))
    o4 = snp07.credit(lapsed, pay(50_000, NOW, V2), b, NOW, CAP)
    assert o4.account.ent == snp07.Entitlement(V2, NOW + 3600)
    # a passed next is folded first
    folded = snp07.credit(o.account, pay(50_000, NOW + 3600, V2), b, NOW + 3600, CAP)
    assert folded.account.ent.announcement == V2 and folded.account.ent.next is None
    assert running.ent == snp07.Entitlement(V1, NOW + 3600)  # the input is never modified


def test_unmappable():
    b = book(ver(V1, NOW, NOW), ver(V2, NOW, NOW, hourly=False))
    for v in (V2, V3):
        o = snp07.credit(snp07.Account(), pay(1, NOW, v), b, NOW, CAP)
        assert o.error is not None and o.error.name == "unmappable" and o.held.whole and not o.credited


def test_max_msat_never_overflows_into_credit():
    b = book(ver(V1, NOW, NOW, price=1))
    o = snp07.credit(snp07.Account(), pay(U64, NOW), b, NOW, CAP)
    assert o.seconds == CAP and o.held.reason == pb.HELD_REASON_OVER_CAP
    assert o.seconds * 1 + o.held.msat * 3600 + o.account.carry == U64 * 3600


@settings(max_examples=400, deadline=None)
@given(st.integers(0, U64), st.integers(1, 10**12), st.integers(0, 3599), st.integers(0, 2 * CAP),
       st.integers(31 * 86400, 400 * 86400))  # a cap outside 31-400 d is cap-range (P3F4S7-4, test_p3r4)
def test_property_conservation(msat, price, carry, paid, cap):
    """seconds × price + held × 3600 + carry after = msat × 3600 + carry before: nothing is lost or made."""
    carry %= price  # a carry is always below the price it was left by
    b = book(ver(V1, NOW, NOW, price=price))
    acc = snp07.Account(ent=snp07.Entitlement(V1, NOW + paid) if paid else None, carry=carry)
    o = snp07.credit(acc, pay(msat, NOW), b, NOW, cap)
    held = o.held.msat if o.held else 0
    assert o.seconds * price + held * 3600 + o.account.carry == msat * 3600 + carry
    if o.account.ent is not None:
        assert o.account.ent.paid_until <= max(NOW + cap, NOW + paid)
    assert o.uncredited_msat == (held if o.credited else 0)


def test_credit_plausible_and_held_listed():
    assert snp07.credit_plausible(3600, 50_000, 50_000, 0, 0)
    assert not snp07.credit_plausible(7200, 50_000, 50_000, 0, 0)
    assert not snp07.credit_plausible(1, 50_000, 10, 11, 0)
    assert snp07.held_listed(50_000, 50_000) and not snp07.held_listed(49_999, 50_000) and not snp07.held_listed(1, 0)


# ------------------------------------------------------------------------------------------------ adjustments

ANN_SK, OP_SK, EVE_SK = F.key("announcer"), F.key("operator"), F.key("eve")
ANN, OP = secp256k1.xonly_public_key(ANN_SK).hex(), secp256k1.xonly_public_key(OP_SK).hex()


def adj_body(**kw):
    b = pb.AdjustmentBody(adjust_id="adj-1", key=b"\x01" * 32, group=F.GROUP, credit_seq=65541, reason="decrease",
                          created_at=NOW, previous_paid_until=NOW + 2000, seconds=-1000)
    b.prepaid.announcement = V1
    b.prepaid.paid_until = NOW + 1000
    for k, v in kw.items():
        setattr(b, k, v)
    return b


def adj_event(body: bytes, sk=OP_SK, announcer=ANN, method="POST", extra=()):
    tags = [("u", snp07.ADJUST_URL_PREFIX + announcer), ("method", method),
            ("payload", hashlib.sha256(body).hexdigest()), *extra]
    return nostr.sign_event(sk, 27235, tags, "", NOW)


def test_adjustment_valid_by_operator_and_announcer():
    body = snp07.adjustment_bytes(adj_body())
    ev = snp07.new_adjustment_event(body, ANN, NOW, OP)
    signed = nostr.sign_event(OP_SK, ev.kind, ev.tags, ev.content, ev.created_at)
    assert snp07.verify_adjustment(signed, body, ANN, [OP]).adjust_id == "adj-1"
    assert snp07.verify_adjustment(adj_event(body, ANN_SK), body, ANN, []).credit_seq == 65541


def adj_err(f):
    try:
        f()
    except snp07.Snp07Error as e:
        return e.name
    return None


def test_adjustment_forgeries():
    body = snp07.adjustment_bytes(adj_body())
    assert adj_err(lambda: snp07.verify_adjustment(adj_event(body, EVE_SK), body, ANN, [OP])) == "adjust-signer"
    assert adj_err(lambda: snp07.verify_adjustment(adj_event(body, announcer=OP), body, ANN, [OP])) == "adjust-event"
    assert adj_err(lambda: snp07.verify_adjustment(adj_event(body, method="GET"), body, ANN, [OP])) == "adjust-event"
    two = adj_event(body, extra=[("payload", "00" * 32)])
    assert adj_err(lambda: snp07.verify_adjustment(two, body, ANN, [OP])) == "adjust-event"
    other = snp07.adjustment_bytes(adj_body(credit_seq=65542))
    assert adj_err(lambda: snp07.verify_adjustment(adj_event(body), other, ANN, [OP])) == "adjust-event"
    ev = adj_event(body)
    forged = nostr.Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content, ev.id, "00" * 64)
    assert adj_err(lambda: snp07.verify_adjustment(forged, body, ANN, [OP])) == "adjust-event"


def test_adjustment_non_canonical_bodies():
    # fields out of number order (credit_seq before the prepaid oneof), an unknown field, extra Prepaid fields
    b = adj_body()
    canon = snp07.adjustment_bytes(b)
    swapped = pb.AdjustmentBody(credit_seq=b.credit_seq).SerializeToString() + pb.AdjustmentBody(
        adjust_id=b.adjust_id, key=b.key, group=b.group, prepaid=b.prepaid, reason=b.reason,
        created_at=b.created_at, previous_paid_until=b.previous_paid_until, seconds=b.seconds).SerializeToString()
    assert pb.AdjustmentBody.FromString(swapped) == b and swapped != canon
    for raw in (swapped, canon + b"\xa0\x06\x01"):
        assert adj_err(lambda: snp07.verify_adjustment(adj_event(raw), raw, ANN, [OP])) == "adjust-body"
    extra = adj_body()
    extra.prepaid.carry = 1
    assert adj_err(lambda: snp07.adjustment_bytes(extra)) == "adjust-body"
    raw = extra.SerializeToString()
    assert adj_err(lambda: snp07.verify_adjustment(adj_event(raw), raw, ANN, [OP])) == "adjust-body"
    assert adj_err(lambda: snp07.adjustment_bytes(pb.AdjustmentBody(adjust_id="x"))) == "adjust-body"
    assert adj_err(lambda: snp07.verify_adjustment(adj_event(b"\xff"), b"\xff", ANN, [OP])) == "adjust-body"


def prepaid(ann=V1, paid=NOW + 1000, seq=65542, nxt=None):
    p = pb.Prepaid(announcement=ann, paid_until=paid, credit_seq=seq)
    if nxt:
        p.next.announcement = nxt[0]
        setattr(p.next, "from", nxt[1])
    return p


ORDER = [V1, V2, V3]


def order(a, b):
    return ORDER.index(a) - ORDER.index(b)


def test_check_adjustment():
    b = adj_body()
    assert snp07.check_adjustment(5, prepaid(), b, NOW, order) == "applies"
    assert snp07.check_adjustment(65541, prepaid(), b, NOW, order) == "ignored"  # an older one re-sent
    assert snp07.check_adjustment(5, prepaid(paid=NOW + 999), b, NOW, order) == "mismatch"
    assert snp07.check_adjustment(5, prepaid(seq=65541), b, NOW, order) == "mismatch"
    b2 = adj_body()
    b2.prepaid.announcement = V2
    assert snp07.check_adjustment(5, prepaid(), b2, NOW, order) == "mismatch"
    # the entry's next folded within 60 s counts as its announcement
    assert snp07.check_adjustment(5, prepaid(nxt=(V2, NOW + 60)), b2, NOW, order) == "applies"
    assert snp07.check_adjustment(5, prepaid(nxt=(V2, NOW + 61)), b2, NOW, order) == "mismatch"
    assert snp07.adjustment_credit_seq(5) == 5 + 65536 and snp07.adjustment_credit_seq(U64 - 65535) is None


def test_is_fold():
    held = prepaid(seq=7, nxt=(V2, NOW + 60))
    assert snp07.is_fold(held, prepaid(V2, seq=7), NOW)
    assert not snp07.is_fold(held, prepaid(V2, seq=7), NOW - 1)
    assert not snp07.is_fold(held, prepaid(V2, seq=8), NOW)
    assert not snp07.is_fold(held, prepaid(V2, paid=NOW + 1001, seq=7), NOW)
    assert not snp07.is_fold(prepaid(seq=7), prepaid(V2, seq=7), NOW)


# ------------------------------------------------------------------------------------------------ canonical, digest


def rich_prepaid(seed: int) -> pb.Prepaid:
    r = random.Random(seed)
    p = prepaid(nxt=(V2, NOW + r.randrange(10**6)) if r.random() < 0.5 else None)
    p.carry = r.randrange(3600)
    for i in range(r.randrange(4)):
        e = p.credits.add(credit_seq=i, settled_at=NOW - i, seconds=r.randrange(-5000, 5000), uncredited_msat=i)
        if i % 2:
            e.zap.payment_hash = bytes([i]) * 32
        else:
            e.manual.reason = "outage"
    for i in range(r.randrange(3)):
        p.held.add(payment_hash=bytes([i]) * 32, reason=1 + i % 3, held_at=NOW, cap_seconds=i).amount.value = str(i)
    return p


def _shuffle_fields(b: bytes, rnd: random.Random) -> bytes:
    """The same top-level fields with the field numbers in another order (repeated ones keep theirs): a valid,
    non-canonical encoding."""
    from sharenotelib.snp07._adjust import _field_end, _varint

    fs, i = [], 0
    while i < len(b):
        s = i
        tag, i = _varint(b, i)
        i = _field_end(b, i, tag >> 3, tag & 7)
        fs.append((tag >> 3, b[s:i]))
    rank = {n: rnd.random() for n, _ in fs}
    return b"".join(f for _, f in sorted(fs, key=lambda x: rank[x[0]]))


@settings(max_examples=100)
@given(st.integers(0, 10**6))
def test_property_canonical_is_order_free_and_idempotent(seed):
    p = rich_prepaid(seed)
    c = snp07.canonical(p)
    q = pb.Prepaid.FromString(_shuffle_fields(c, random.Random(seed)))
    assert q == p and snp07.canonical(q) == c
    assert snp07.canonical(pb.Prepaid.FromString(c)) == c


def test_canonical_puts_a_oneof_at_its_number():
    b = adj_body()
    c = snp07.canonical(b)
    nums, i = [], 0
    from sharenotelib.snp07._adjust import _field_end, _varint

    while i < len(c):
        tag, i = _varint(c, i)
        nums.append(tag >> 3)
        i = _field_end(c, i, tag >> 3, tag & 7)
    assert nums == sorted(nums) and 4 in nums


def test_canonical_refuses_unknown_fields_at_depth():
    p = pb.Prepaid.FromString(prepaid().SerializeToString() + b"\xa0\x06\x01")
    with pytest.raises(snp07.AdjustBodyError):
        snp07.canonical(p)
    inner = pb.NextVersion.FromString(b"\xa0\x06\x01")
    q = prepaid()
    q.next.CopyFrom(inner)
    with pytest.raises(snp07.AdjustBodyError):
        snp07.canonical(q)
    with pytest.raises(snp07.AdjustBodyError):
        snp07.entry_hash(b"\x01" * 32, F.GROUP, q)


@settings(max_examples=50)
@given(st.lists(st.integers(0, 10**6), min_size=1, max_size=8, unique=True), st.randoms())
def test_property_state_digest_order_free(seeds, rnd):
    hs = [snp07.entry_hash(bytes([i % 256]) * 32, F.GROUP, rich_prepaid(s)) for i, s in enumerate(seeds)]
    a, b = snp07.StateDigest(), snp07.StateDigest()
    for h in hs:
        a.add(h)
    order = list(hs)
    rnd.shuffle(order)
    for h in order:
        b.add(h)
    assert a == b
    for h in hs:
        a.remove(h)
    assert a.digest() == bytes(32)


def test_entry_hash_binds_key_and_group():
    p = prepaid()
    h = snp07.entry_hash(b"\x01" * 32, F.GROUP, p)
    assert h != snp07.entry_hash(b"\x02" * 32, F.GROUP, p) != snp07.entry_hash(b"\x01" * 32, "other", p)
    with pytest.raises(snp07.AdjustBodyError):
        snp07.entry_hash(b"\x01" * 31, F.GROUP, p)


# ------------------------------------------------------------------------------------------------ zaps


def test_access_zap_tags_and_target():
    own = [f"wss://r{i}" for i in range(12)]
    t = snp07.access_zap_tags("a" * 64, V1, F.GROUP, "0d" * 16, 1000, ["wss://z", "wss://r0"], own)
    assert t[2] == ["relays", "wss://z", "wss://r0"] + own[1:9]
    assert snp07.access_zap_target(t, "a" * 64) == snp07.ZapTarget(V1, F.GROUP, bytes([0x0D]) * 16)
    for bad in (t + [["p", "b" * 64]], t + [["e", V2]], [x for x in t if x[0] != "group"], t[1:],
                [x for x in t if x[0] != "order"], t + [["order", "0e" * 16]]):
        with pytest.raises(snp07.AccessZapError):
            snp07.access_zap_target(bad, "a" * 64)
    with pytest.raises(snp07.AccessZapError):
        snp07.access_zap_target(t, "b" * 64)


def test_canonical_refuses_unknown_fields_in_repeated_and_deep_messages():
    """Unknown fields two levels down (inside a repeated CreditEntry's ZapCredit, a HeldPayment's Amount) have no
    canonical form either."""
    p = rich_prepaid(1)
    p.credits.add(credit_seq=9).zap.MergeFrom(pb.ZapCredit.FromString(b"\xa0\x06\x01"))
    with pytest.raises(snp07.AdjustBodyError):
        snp07.canonical(p)
    q = prepaid()
    from sharenote.types.v1 import types_pb2

    q.held.add(payment_hash=b"\x01" * 32).amount.MergeFrom(types_pb2.Amount.FromString(b"\xa0\x06\x01"))
    with pytest.raises(snp07.AdjustBodyError):
        snp07.canonical(q)
    b = adj_body()
    b.prepaid.next.MergeFrom(pb.NextVersion.FromString(b"\xa0\x06\x01"))
    with pytest.raises(snp07.AdjustBodyError):
        snp07.adjustment_bytes(b)


@pytest.mark.parametrize("cap,kind", [(0, "cap-unknown"), (31 * 86400 - 1, "cap-unknown"), (31 * 86400, "pay"),
                                      (400 * 86400, "pay"), (400 * 86400 + 1, "cap-unknown"), (U64, "cap-unknown")])
def test_order_fit_cap_bounds(cap, kind):
    assert fit(cap_seconds=cap).kind == kind


def test_credit_overflow_refused_account_unchanged():
    b = book(ver(V1, NOW, NOW))
    acc = snp07.Account(ent=snp07.Entitlement(V1, NOW + 10), credit_seq=3, carry=7)
    for now, cap, a in ((U64 - 10, CAP, acc),  # now + cap past 2^64 − 1
                        (NOW, CAP, dataclasses.replace(acc, credit_seq=U64)),  # credit_seq + 1
                        (NOW, CAP, dataclasses.replace(acc, grace_used={})),):
        o = snp07.credit(a, pay(50_000, now), b, now, cap)
        if a.credit_seq == 3 and now == NOW:
            assert o.credited  # the control case
            continue
        assert o.error is not None and o.error.name == "overflow" and not o.credited and o.held is None
        assert o.account == a and o.account is not a
    # a grace budget already near 2^64 − 1: the budget left bounds the credit, so the sum reaches 2^64 − 1 exactly
    b2 = book(ver(V1, NOW - 100, NOW - 100), ver(V2, NOW, NOW))
    a = snp07.Account(zaps=[snp07.ZapRecord(NOW - 50, U64)], grace_used={V2: U64 - 1})
    o = snp07.credit(a, pay(50_000 * 2, NOW + 10), b2, NOW + 10, CAP)
    assert o.error is None and o.seconds == 1 and o.account.grace_used[V2] == U64
