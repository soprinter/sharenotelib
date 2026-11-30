"""SNP-07 P3 R2 rules (go-sharenote p3fix2_attack_test.go), each with its attack or bypass case: the fixed coinbase
shape and the minimal BIP34 height push (P3F2-2/3), Template.features (EXT-02), the per-element feature list, the lazy
tip timer under churn (LAT-06), template digests and false refusals (P3F2-4, P3F2S-2), receipt tags and group-bound
keys (EXT-01, ATT-10), strict report content (ATT-05), counting by (announcer, chain, block), credits by payment hash
with overpaid excess and a 0-s limit (P3F2-5/6, MON-03), adjustment reasons (AUD-07) and the replay guard (P3F2-7:
ATT-04, ATT-09, LAT-01, LAT-02)."""
from __future__ import annotations

import dataclasses
import json
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import nostr, snp07
from sharenotelib.snp07 import pb
from test_snp07_receipts import CLIENT, KEYS, SD, SUBMITTED, TD, NOT_LANDED, _report, body, later_by, signed

R = dataclasses.replace
NOW = 1_800_000_000


def name(f):
    try:
        f()
    except snp07.Snp07Error as e:
        return e.name
    return None


def check_err(t, terms):
    try:
        snp07.check(t, terms)
    except snp07.CheckError as e:
        return e.check, e.name
    return None


# ------------------------------------------------------------------------------------------------ BIP34 push, shape


@pytest.mark.parametrize("h, push", [
    (0, "00"), (1, "51"), (16, "60"), (17, "0111"), (127, "017f"), (128, "028000"), (255, "02ff00"), (256, "020001"),
    (32767, "02ff7f"), (32768, "03008000"), (2**31 - 1, "04ffffff7f"), (2**31, "050000008000"),
    (2**63 - 1, "08ffffffffffffff7f"),
])
def test_height_push_is_cscript_minimal(h, push):
    assert snp07.height_push(h).hex() == push


@pytest.mark.parametrize("h", [2**63, 2**64, -1, True])
def test_no_height_push(h):
    assert snp07.height_push(h) is None


@given(st.integers(17, 2**63 - 1))
@settings(max_examples=300, deadline=None)
def test_height_push_round_trips(h):
    p = snp07.height_push(h)
    n = p[0]
    assert len(p) == n + 1 and int.from_bytes(p[1:], "little") == h and 1 <= n <= 8
    assert p[-1] != 0 or p[-2] & 0x80  # minimal: a trailing zero byte only for the sign bit


def _with_head(fx, head):
    return R(fx.template, coinbase_head=head)


def test_parent_coinbase_shape_attacks():
    """Attack (ATT-01): a second input carrying a foreign tag, a non-null prevout, a lock time — each would let an NSP
    piggy-back bytes or make every parent block invalid."""
    fx = F.new()
    head = bytearray(fx.template.coinbase_head)
    for i, v in ((5, 0xEE), (5 + 31, 0x01), (5 + 32, 0x00)):  # prevout hash first/last byte, index
        h = bytearray(head)
        h[i] = v
        assert check_err(_with_head(fx, bytes(h)), fx.terms) == (1, "coinbase-shape")
    tail = bytearray(fx.template.coinbase_tail)
    tail[-1] = 1  # lock time
    assert check_err(R(fx.template, coinbase_tail=bytes(tail)), fx.terms) == (1, "coinbase-shape")
    assert check_err(fx.template, fx.terms) is None


def test_height_push_attacks():
    fx = F.new()
    t = fx.template
    # the template claims another height than the coinbase pushes: the subsidy floor would read a lie
    assert check_err(R(t, height=2**40), fx.terms) == (1, "height-push")
    assert check_err(R(t, height=2**63), fx.terms) == (1, "height-push")
    # a non-minimal push of the same height (03 78 00 00)
    head = bytearray(t.coinbase_head)
    i = 5 + 36 + 1  # after version, input count, prevout and the script length
    assert head[i:i + 2] == bytes([1, 120])
    non_min = bytes(head[:i]) + bytes([3, 120, 0, 0]) + bytes(head[i + 2:])
    non_min = non_min[:i - 1] + bytes([non_min[i - 1] + 2]) + non_min[i:]
    assert check_err(R(t, coinbase_head=non_min), fx.terms) == (1, "height-push")
    # the aux commit claims 301, its coinbase pushes 300
    assert check_err(R(t, aux=(R(t.aux[0], height=301),)), fx.terms) == (1, "height-push")


# ------------------------------------------------------------------------------------------------ features


def _first(fx, features=()):
    m = snp07.Encoder().full(fx.template)
    m.full.features.extend(features)
    return m


@pytest.mark.parametrize("requested, given_, ok", [
    (["snp07.x"], ["snp07.x"], True),
    (["snp07.x", "snp07.y"], ["snp07.y"], True),
    (None, ["snp07.x"], False),  # a v1 client asked for nothing
    (["snp07.x"], ["snp07.y"], False),
    (["snp07.x"], ["snp07.x", "snp07.x"], False),
    (["snp07.X"], ["snp07.X"], False),  # outside the grammar, even if "requested"
])
def test_template_features_subset_of_request(requested, given_, ok):
    s = snp07.Stream(requested)
    err = name(lambda: s.apply(_first(F.new(), given_)))
    if ok:
        assert err is None and s.features == tuple(given_)
    else:
        assert err == "features" and snp07.reopens(snp07.FeaturesError("x"))


def test_features_only_on_the_first_full():
    fx = F.new()
    s = snp07.Stream(["snp07.x"])
    s.apply(_first(fx, ["snp07.x"]))
    again = _first(fx, ["snp07.x"])
    again.id = b"tpl-again"  # a new template, never a repeat of the first (SPEC-1)
    assert name(lambda: s.apply(again)) == "features"


def test_feature_list_per_element():
    assert snp07.parse_feature_list(["snp07.a,snp07.b"]) == []  # never split
    assert snp07.parse_feature_list([" snp07.a"]) == []  # never trimmed
    assert snp07.parse_feature_list(["snp07.a", "snp07.a", "snp07.b"]) == ["snp07.a", "snp07.b"]
    window = ["bad"] * 31 + ["snp07.a", "snp07.b"]
    assert snp07.parse_feature_list(window) == ["snp07.a"]  # the first 32 elements only, a skipped one counts
    assert snp07.parse_feature_list([]) == []


def test_held_reason_overpaid_known():
    assert snp07.held_reason_reaction(pb.HELD_REASON_OVERPAID) == snp07.held_reason_reaction(pb.HELD_REASON_OVER_CAP)
    assert snp07.held_reason_reaction(6) != snp07.held_reason_reaction(pb.HELD_REASON_OVER_CAP)


# ------------------------------------------------------------------------------------------------ tips


def test_tip_churn_still_ages_into_the_check():
    """Attack (LAT-06): fabricated tips every 4 s reset nothing: the view is unconfirmed since the first."""
    tr = snp07.TipTracker(F.PARENT, F.ALGORITHM)
    t0 = 1000.0
    for i in range(5):
        ev = pb.ChainEvent(chain=F.PARENT, kind=pb.ChainEvent.KIND_CONNECTED, block=bytes([i + 1]) * 32,
                           prev_block=bytes([i]) * 32, height=10 + i, header=b"\x00" * 80)
        tr.apply(ev, t0 + 4 * i)
    assert tr._chains[F.PARENT].since == t0


# ------------------------------------------------------------------------------------------------ template digest


def test_template_digest_bound_and_malformed():
    """The receipt's template_digest is over the whole CheckedTemplate (P3F3REP-1): the parent part, the tree and every
    AuxCommit; a part of the wrong shape has none."""
    fx = F.new()
    ct = snp07.checked_template_of(fx.template)
    d = snp07.template_digest(ct)
    assert d == snp07.template_digest_of(fx.template) and len(d) == 32
    for mut in (lambda p: setattr(p, "prev_block", b"\x00" * 31), lambda p: setattr(p, "extranonce_size", 3),
                lambda p: setattr(p, "extranonce_size", 17), lambda p: p.coinbase_branch.append(b"\x00" * 31),
                lambda p: p.coinbase_branch.extend([b"\x00" * 32] * 31), lambda p: p.aux_branch.append(b"\x00"),
                lambda p: setattr(p.aux[0], "header", b"\x00" * 79), lambda p: p.aux.append(p.aux[0]),
                lambda p: setattr(p.aux[0], "chain", "not a chain")):
        q = pb.CheckedTemplate()
        q.CopyFrom(ct)
        mut(q)
        with pytest.raises(snp07.CheckedTemplateError) as e:
            snp07.template_digest(q)
        assert e.value.name == "checked-template"
    unknown = pb.CheckedTemplate()
    unknown.ParseFromString(ct.SerializeToString() + bytes([0xA0, 0x06, 0x01]))  # field 100
    with pytest.raises(snp07.CheckedTemplateError):
        snp07.template_digest(unknown)
    for edit in (lambda p: setattr(p, "time", p.time + 1), lambda p: setattr(p, "slot", p.slot + 1),
                 lambda p: setattr(p.aux[0], "coinbase", p.aux[0].coinbase + b"\x00"),
                 lambda p: setattr(p.aux[0], "slot", p.aux[0].slot + 1)):
        other = pb.CheckedTemplate()
        other.CopyFrom(ct)
        edit(other)
        assert snp07.template_digest(other) != d


def test_own_check_passes_on_a_mined_block():
    fx = F.new()
    blk = F.mine(fx)
    chains, code = snp07.own_check(fx.template, F.ALGORITHM, blk.submission)
    assert code == "" and {c.chain for c in chains} >= {F.PARENT}


@pytest.mark.parametrize("code, own, false", [
    ("coinbase-mismatch", "", True), ("block-malformed", "coinbase-mismatch", True), ("target-not-met", "", True),
    ("coinbase-mismatch", "coinbase-mismatch", False), ("template-unknown", "", False), ("rate-limited", "", False),
])
def test_false_refusal_reaction(code, own, false):
    assert snp07.false_refusal(code, own) is false
    r = snp07.submit_reaction_of(code, {}, own)
    if false:
        assert r.cls == "fault" and r.resubmit


def test_receipt_false_refusal_named_but_unanswered():
    """Attack (AUD-01): an NSP signs coinbase-mismatch for a submission the client's own check passes."""
    b = body()
    b.chains[0].reason = "coinbase-mismatch"
    r = signed(b)
    assert name(lambda: snp07.receipt_names(r, SUBMITTED)) == "false-refusal"
    own = R(SUBMITTED, refusal="coinbase-mismatch")
    assert name(lambda: snp07.receipt_names(r, own)) is None


def test_receipt_heights_and_tip_bound():
    b = body()
    b.chains[0].tip_height = 118  # below height − 1: the NSP's view lies behind what it served
    assert name(lambda: snp07.receipt_names(signed(b), SUBMITTED)) == "receipt-other"
    b = body()
    b.chains[0].height = 121
    assert name(lambda: snp07.receipt_names(signed(b), SUBMITTED)) == "receipt-other"


@pytest.mark.parametrize("tag, want", [("", None), ("snp07-receipt-v1", None), ("snp07-receipt-v2", "receipt-version"),
                                       ("SNP07-receipt-v1", "receipt-version")])
def test_receipt_tag(tag, want):
    r = signed()
    r.tag = tag
    assert name(lambda: snp07.verify_receipt(r, KEYS)) == want


def test_receipt_canonical_appends_template_and_submission_digests():
    enc = snp07.receipt_bytes(body())
    assert enc.endswith(TD + SD)
    for f in ("template_digest", "submission_digest"):
        with pytest.raises(snp07.ReceiptShapeError):
            snp07.receipt_bytes(body(**{f: b"\x01" * 31}))


# ------------------------------------------------------------------------------------------------ report content


def _content_mut(f):
    def mut(tags, content):
        return tags, f(content)
    return mut


@pytest.mark.parametrize("edit, valid", [
    (lambda d: d["receipt"]["body"].update(extra=1), False),  # an unknown key inside the signed receipt
    (lambda d: d["receipt"]["body"].update(receiptPubkey=d["receipt"]["body"]["receipt_pubkey"]), False),  # lowerCamel
    (lambda d: d["receipt"].update(futureField="x"), False),
    (lambda d: d.update(note="a reporter's note"), True),  # outside the receipt: ignored
    (lambda d: d["parent"].update(extra=[1, 2]), True),
    (lambda d: d["receipt"]["body"].update(journal_seq=42), False),  # a 64-bit number, not a decimal string
    (lambda d: d["receipt"]["body"]["chains"][0].update(state=1), False),  # an enum by number
    (lambda d: d["receipt"]["body"]["chains"][0].update(state="STATE_FUTURE"), False),  # unknown enum in the receipt
    (lambda d: d.update(note=1.5), False),  # a non-integer anywhere
])
def test_report_content_strict(edit, valid):
    def f(content):
        d = json.loads(content)
        edit(d)
        return json.dumps(d)
    ev = _report(mutate=_content_mut(f))
    if valid:
        snp07.verify_block_report(ev, KEYS)
    else:
        with pytest.raises(snp07.ReportError):
            snp07.verify_block_report(ev, KEYS)


def test_report_duplicate_key_and_unknown_tag():
    ev = _report(mutate=_content_mut(lambda c: c[:-1] + ',"parent":{}}'))
    with pytest.raises(snp07.ReportError):
        snp07.verify_block_report(ev, KEYS)

    def tagged(c):
        d = json.loads(c)
        d["receipt"]["tag"] = "snp07-receipt-v9"
        d["receipt"]["body"]["v9_field"] = "x"  # a newer encoding's field: not this reader's to judge
        return json.dumps(d)
    with pytest.raises(snp07.ReceiptVersionError):
        snp07.verify_block_report(_report(mutate=_content_mut(tagged)), KEYS)


def test_report_counter_by_block_not_receipt():
    """Attack (AUD-03, ATT-06): one block resubmitted earns many receipts; it counts once against the NSP. The receipt
    and a later one 5 s on answer pending and not delivered, and the view says not landed, so withheld counts
    (P3F4-3, P3F5-3)."""
    a = snp07.verify_block_report(_report("withheld", delivered=False, later=later_by()), KEYS)
    assert snp07.judge([a], NOT_LANDED).against(a.announcer) == 2
    b = dataclasses.replace(a, receipt_digest=b"\x09" * 32)  # another receipt (another digest) for the same blocks
    j = snp07.judge([a, b], NOT_LANDED)
    assert j.against(a.announcer) == 2 and len(j) == 2
    assert all(x.receipt_digest == min(a.receipt_digest, b.receipt_digest) for x in j)  # the lower digest is shown


def test_false_refusal_claim_needs_a_refused_chain():
    with pytest.raises(snp07.ReportClaimError):
        snp07.verify_block_report(_report("false-refusal"), KEYS)


# ------------------------------------------------------------------------------------------------ credits

V1 = "1" * 64
BOOK = snp07.Book((snp07.Version(V1, NOW - 100, NOW - 100, True, 50_000, 1),))
CAP = 31 * 86400


def _pay(h, msat=50_000, settled=NOW, received=0):
    return snp07.Payment(bytes([h]) * 32, msat, settled, V1, received, order=b"\x0f" * 16)


def test_credit_once_by_payment_hash():
    o = snp07.credit(snp07.Account(), _pay(1), BOOK, NOW, CAP)
    assert o.credited and [r.hash for r in o.account.payments] == [b"\x01" * 32]
    again = snp07.credit(o.account, _pay(1), BOOK, NOW + 5, CAP)
    assert again.error.name == "duplicate" and not again.credited and again.account == o.account
    # a held-whole hash is taken too: re-delivering it neither credits nor holds again
    held = snp07.credit(o.account, _pay(2, msat=50_000, settled=NOW - CAP), BOOK, NOW, CAP)
    assert held.error.name == "payment-horizon" and held.account == o.account


def test_credit_horizon_prunes_old_hashes():
    """Hashes are kept MAX_CAP_SECONDS (400 d) after settled_at, never only the current cap (P3F3-6)."""
    o = snp07.credit(snp07.Account(), _pay(1, settled=NOW), BOOK, NOW, CAP)
    o2 = snp07.credit(o.account, _pay(2, settled=NOW + CAP), BOOK, NOW + CAP, CAP)
    assert [r.hash[0] for r in o2.account.payments] == [1, 2]
    later = NOW + snp07.MAX_CAP_SECONDS
    o3 = snp07.credit(o2.account, _pay(3, settled=later), BOOK, later, CAP)
    assert [r.hash[0] for r in o3.account.payments] == [2, 3]


@pytest.mark.parametrize("received, err, excess", [(49_999, "received", None), (50_000, None, None),
                                                   (0, None, None), (50_001, None, 1), (150_000, None, 100_000)])
def test_credit_received_and_excess(received, err, excess):
    o = snp07.credit(snp07.Account(), _pay(1, received=received), BOOK, NOW, CAP)
    assert snp07.err_name(o.error) == err
    if excess is None:
        assert o.excess is None
    else:
        assert o.excess.reason == pb.HELD_REASON_OVERPAID and o.excess.msat == excess
        assert o.excess.listed is (excess >= 50_000) and o.seconds == 3600


def test_credit_limit_zero_holds_whole_even_below_a_second():
    acc = snp07.Account(ent=snp07.Entitlement(V1, NOW + CAP))
    o = snp07.credit(acc, _pay(1, msat=1), BOOK, NOW, CAP)
    assert not o.credited and o.held.whole and o.held.msat == 1


@pytest.mark.parametrize("price, ok", [(2**64 - 1, True), (2**64, False), (10**30, False)])
def test_credit_price_bound(price, ok):
    """MON-03: a version price above 2^64 − 1 is refused (overflow), never a carry no uint64 holds."""
    book = snp07.Book((snp07.Version(V1, NOW - 100, NOW - 100, True, price, 1),))
    o = snp07.credit(snp07.Account(), _pay(1, msat=10**19), book, NOW, CAP)
    if ok:
        assert o.error is None and o.account.carry <= 2**64 - 1
    else:
        assert o.error.name == "overflow" and o.account == snp07.Account()


# ------------------------------------------------------------------------------------------------ replay guard


def test_replay_guard_idle_keys_leave():
    """Attack (ATT-04, LAT-01): two live keys at the front, then 20 000 throwaway keys one second apart, each one id
    remembered 150 s: the keys held stay bounded by the live ones, not by every key ever seen."""
    g = snp07.ReplayGuard()
    t = 1_000_000.0
    for i in range(20_000):
        if i % 3 == 0:  # two steady sessions (inside their per-key quota)
            g.use("live-a", f"a{i}", t + 150, t)
            g.use("live-b", f"b{i}", t + 150, t)
        g.use(f"k{i}", f"x{i}", t + 150, t)
        t += 1
    assert g.keys() <= 2 + 151 + 2 and g.live() <= 151 + 2 * 51


def test_replay_guard_use_is_constant_time():
    """LAT-01/LAT-02: 100 000 fresh keys admitted in well under a second each batch; no call scans the memory."""
    g = snp07.ReplayGuard()
    t0 = time.perf_counter()
    for i in range(100_000):
        g.use(f"k{i}", f"id{i}", 1_000_150.0, 1_000_000.0)
    first = time.perf_counter() - t0
    # all of them expire in one second: the next calls each sweep at most SWEEP_BATCH, the live count is exact at once
    t1 = time.perf_counter()
    g.use("z", "z", 1_000_400.0, 1_000_200.0)
    one = time.perf_counter() - t1
    assert g.live() == 1 and one < 0.05 and first < 10
    assert g.keys() > 100_000 - snp07.SWEEP_BATCH - 10  # freed a batch at a time
    for i in range(1, 60):
        g.use("z", f"z{i}", 1_000_400.0, 1_000_200.0)
    assert g.live() == 60


def test_replay_guard_nearly_full_on_live_ids():
    """ATT-09: expired ids never count toward the reserve; a non-priority key past it gets its own refusal."""
    g = snp07.ReplayGuard(capacity=4, priority=lambda k: k == "vip", per_key=10, reserve=2)
    g.use("x", "1", 10.0, 0.0)
    g.use("y", "2", 10.0, 0.0)
    with pytest.raises(snp07.MemoryNearlyFullError):
        g.use("z", "3", 10.0, 1.0)
    g.use("vip", "3", 10.0, 1.0)
    g.use("vip", "4", 10.0, 1.0)
    with pytest.raises(snp07.ReplayCacheFullError):
        g.use("vip", "5", 10.0, 1.0)
    g.use("z", "3", 30.0, 10.0)  # every id expired at 10: room again
    with pytest.raises(snp07.ReplayedError):
        g.use("z", "3", 40.0, 11.0)


def test_replay_ids_remembered_150_s():
    assert snp07.REPLAY_MEMORY == 150
    g = snp07.ReplayGuard()
    g.use("k", "id", 100.0 + snp07.REPLAY_MEMORY, 100.0)
    with pytest.raises(snp07.ReplayedError):
        g.use("k", "id", 400.0, 249.9)
    g.use("k", "id", 400.0, 250.0)


def test_auth_nearly_full_refusal_message():
    url, ws = "https://nsp1.example.com", "/sharenote.snp07.v1.Templates/WorkStream"
    g = snp07.ReplayGuard(capacity=2, reserve=1)
    g.use("someone", "x" * 64, NOW + 100, NOW)
    a = snp07.AuthCheck(url, started=NOW - 100, replay=g, now=lambda: NOW)
    _, r = a.verify(snp07.auth_event(CLIENT, url, ws, b"", NOW), ws, b"")
    assert r.code == "rate-limited" and "nearly full" in r.message


# ------------------------------------------------------------------------------------------------ adjustments


@pytest.mark.parametrize("reason", ["correction", "", "Decrease", "refund"])
def test_adjustment_reason_closed_set(reason):
    with pytest.raises(snp07.AdjustBodyError):
        snp07.adjustment_bytes(pb.AdjustmentBody(prepaid=pb.Prepaid(announcement=V1, paid_until=NOW - 10),
                                                 previous_paid_until=NOW, seconds=-10, reason=reason))


def test_report_event_read_strictly():
    ev = _report()
    text = ev.to_json().replace('"kind"', '"Kind"', 1)
    with pytest.raises(nostr.MalformedEventError):
        nostr.read_event(text)
