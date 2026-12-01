"""SNP-07: every case of the shared vectors (go-sharenote snp07.json), then delivery, the client checks, jobs and the
NSP's block check, with the attacks each must stop (forged/reordered input, boundaries ±1, overflow, malicious NSP
and client)."""
from __future__ import annotations

import dataclasses
import json
import pathlib

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import types, snp02, snp07
from sharenotelib._snp07_vectors import SECTIONS, evaluate, template_to_json
from sharenotelib.snp01 import ZBit
from sharenotelib.snp07 import pb

VECTORS = json.loads((pathlib.Path(__file__).parent / "vectors" / "snp07.json").read_text())
R = dataclasses.replace


# ------------------------------------------------------------------------------------------------ vectors


def _cases():
    for s in SECTIONS:
        for i, c in enumerate(VECTORS[s]):
            yield pytest.param(s, c, id=f"{s}[{i}] {c['case']}")


@pytest.mark.parametrize("section,case", list(_cases()))
def test_vector(section, case):
    assert evaluate(section, case["input"]) == case["expect"]


def test_vector_sections_complete():
    assert set(SECTIONS) == {k for k, v in VECTORS.items() if isinstance(v, list)}
    assert sum(len(VECTORS[s]) for s in SECTIONS) == 959  # V1NI late, V1-XFER, H5S5FO (two submit receipts: the earliest starts the window), H5S5F1 (jcs, trailing data, block_rows no announcer / another announcer / submitter / 2^64 − 1, proven near 2^64), H5-EV-1 (can_move, proven, block_rows), SPEC1-22b (first Full life, sibling, backoff), SPEC1-22 (fee refresh no sign of life), SPEC1FO (unproven clock, failback hold), SPEC1F6 (cross-source removed), SPEC1F5, SPEC1F4, SPEC1F3, SPEC1F2, SPEC1F1, SPEC-1: heartbeat, freshness, status and payment receipts, orders, the start bound


# ------------------------------------------------------------------------------------------------ helpers


@pytest.fixture(scope="module")
def fx() -> F.Fixture:
    return F.new()


@pytest.fixture(scope="module")
def block(fx) -> F.Block:
    return F.mine(fx)


def check_err(t, terms):
    try:
        snp07.check(t, terms)
    except snp07.CheckError as e:
        return e.check, e.name
    return None


def wire(m) -> bytes:
    return m.SerializeToString()


# ------------------------------------------------------------------------------------------------ delivery


def test_stream_round_trip_full_ref_delta(fx):
    enc, s = snp07.Encoder(), snp07.Stream()
    t1 = fx.template
    assert s.apply(enc.full(t1)) == t1
    t2 = R(t1, id=b"tpl-0002", token=b"tok-2", clean=False)
    m2 = enc.full(t2)
    assert [e.WhichOneof("entry") for e in m2.full.aux] == ["ref"]  # the AuxCommit already written: a reference
    assert s.apply(m2) == t2
    aux = R(t1.aux[0], height=301)
    t3 = R(t2, id=b"tpl-0003", aux=(aux,))
    m3 = enc.delta(t3)
    assert m3.WhichOneof("body") == "aux_delta" and len(m3.aux_delta.upsert) == 1
    assert s.apply(m3) == t3
    t4 = R(t3, id=b"tpl-0004", aux=())
    m4 = enc.delta(t4)
    assert list(m4.aux_delta.removed) == [F.AUX]
    assert s.apply(m4) == t4


def test_delta_changing_the_parent_refused(fx):
    enc = snp07.Encoder()
    with pytest.raises(snp07.DeltaParentError):
        enc.delta(fx.template)  # before any Full
    enc.full(fx.template)
    with pytest.raises(snp07.DeltaParentError):
        enc.delta(R(fx.template, height=121))


def test_encoder_messages_share_nothing_with_the_template(fx):
    """go-sharenote 3163576 (Encoder clips every shared template slice): a caller writing into a message's bytes and
    lists — coinbase parts, handles, ids, branches, features, aux commits — reaches neither the template nor a later
    message (bytes are immutable here; repeated fields are the message's own)."""
    t = fx.template
    assert t.aux
    want = wire(snp07.Encoder().full(t))
    for _ in range(4):
        m = snp07.Encoder().full(t)
        m.id += b"\xee"
        m.token += b"\xee"
        for k in ("handle", "prev_block", "coinbase_head", "coinbase_middle", "coinbase_tail"):
            setattr(m.full, k, getattr(m.full, k) + b"\xee")
        if m.full.coinbase_branch:
            m.full.coinbase_branch[0] = b"\xee" * 32
        m.full.coinbase_branch.append(b"\xee" * 32)
        m.full.features.append("injected")
        c = m.full.aux[0].commit
        c.coinbase += b"\xee"
        c.handle += b"\xee"
        c.coinbase_branch.append(b"\xee" * 32)
    assert wire(snp07.Encoder().full(t)) == want
    assert "injected" not in t.features and all(b"\xee" * 32 != h for h in t.coinbase_branch)


def _full(fx, **kw):
    m = snp07.Encoder().full(fx.template)
    for k, v in kw.items():
        setattr(m.full, k, v)
    return m


@pytest.mark.parametrize("mutate,name", [
    (lambda m: setattr(m, "id", b"x" * 129), "id"),
    (lambda m: setattr(m, "token", b""), "token"),
    (lambda m: setattr(m, "token", b"x" * 65), "token"),
    (lambda m: setattr(m.full, "prev_block", b"\x00" * 31), "prev-block"),
    (lambda m: setattr(m.full, "extranonce_size", 3), "extranonce-size"),
    (lambda m: setattr(m.full, "extranonce_size", 17), "extranonce-size"),
    (lambda m: m.full.coinbase_branch.extend([b"\x00" * 32] * 29), "branch-length"),
    (lambda m: m.full.coinbase_branch.append(b"\x00" * 31), "branch-hash"),
    (lambda m: m.full.ClearField("tree"), "no-tree"),
    (lambda m: setattr(m.full, "chain", "Flokicoin"), "chain-name"),
    (lambda m: setattr(m.full, "chain", "a" * 33), "chain-name"),
    (lambda m: setattr(m.full.aux[0].commit, "header", b"\x00" * 79), "aux-header"),
    (lambda m: m.full.aux.append(m.full.aux[0]), "aux-duplicate"),
    (lambda m: m.ClearField("body"), "unknown-case"),
])
def test_shape_and_delivery_errors(fx, mutate, name):
    m = snp07.Encoder().full(fx.template)
    mutate(m)
    s = snp07.Stream()
    with pytest.raises(snp07.Snp07Error) as e:
        s.apply(m)
    assert e.value.name == name
    assert s.last is None
    assert snp07.check_of(e.value) == (0 if snp07.reopens(e.value) else 1)


def test_bounds_accepted_at_the_limit(fx):
    t = R(fx.template, id=b"i" * 128, token=b"t" * 64)
    assert snp07.Stream().apply(snp07.Encoder().full(t)).id == b"i" * 128
    m = snp07.Encoder().full(fx.template)
    m.full.extranonce_size = 16
    assert snp07.Stream().apply(m).extranonce_size == 16


def test_unknown_body_case_on_the_wire_reopens(fx):
    # a Template whose body is field 9 (a case added later): readers keep it as an unknown field
    raw = wire(pb.Template(id=b"x", token=b"t")) + bytes([0x4A, 0x00])
    m = pb.Template.FromString(raw)
    with pytest.raises(snp07.UnknownCaseError) as e:
        snp07.Stream().apply(m)
    assert snp07.reopens(e.value)


def test_unknown_aux_entry_case_reopens(fx):
    m = snp07.Encoder().full(fx.template)
    m.full.aux[0].Clear()
    with pytest.raises(snp07.UnknownCaseError):
        snp07.Stream().apply(m)


def test_ref_first_and_unknown_ref_and_base(fx):
    t = fx.template
    m = pb.Template(id=b"a", token=b"t")
    m.full.CopyFrom(snp07.Encoder().full(t).full)
    m.full.aux[0].Clear()
    m.full.aux[0].ref.chain = F.AUX
    with pytest.raises(snp07.FirstNotFullError):
        snp07.Stream().apply(m)
    s = snp07.Stream()
    s.apply(snp07.Encoder().full(R(t, aux=())))
    with pytest.raises(snp07.UnknownRefError):
        s.apply(m)
    s = snp07.Stream()
    with pytest.raises(snp07.FirstNotFullError):
        s.apply(pb.Template(id=b"b", token=b"t", aux_delta=pb.AuxDelta(base_id=b"a", tree=t.tree.proto())))
    s.apply(snp07.Encoder().full(t))
    with pytest.raises(snp07.UnknownBaseError):
        s.apply(pb.Template(id=b"b", token=b"t", aux_delta=pb.AuxDelta(base_id=b"zz", tree=t.tree.proto())))
    # after a delivery error the stream has no base: a correct delta is refused too
    with pytest.raises(snp07.UnknownBaseError):
        s.apply(pb.Template(id=b"c", token=b"t", aux_delta=pb.AuxDelta(base_id=t.id, tree=t.tree.proto())))


def test_delta_chain_errors(fx):
    t = fx.template
    for d in (pb.AuxDelta(base_id=t.id, tree=t.tree.proto(), removed=["pepecoin-regtest"]),
              pb.AuxDelta(base_id=t.id, tree=t.tree.proto(), removed=[F.AUX, F.AUX]),
              pb.AuxDelta(base_id=t.id, tree=t.tree.proto(), removed=[F.AUX], upsert=[t.aux[0].proto()])):
        s = snp07.Stream()
        s.apply(snp07.Encoder().full(t))
        with pytest.raises(snp07.DeltaChainError):
            s.apply(pb.Template(id=b"d", token=b"t", aux_delta=d))
    s = snp07.Stream()
    s.apply(snp07.Encoder().full(t))
    with pytest.raises(snp07.AuxDuplicateError):
        s.apply(pb.Template(id=b"d", token=b"t", aux_delta=pb.AuxDelta(
            base_id=t.id, tree=t.tree.proto(), upsert=[t.aux[0].proto(), t.aux[0].proto()])))


def test_delta_is_never_clean(fx):
    s = snp07.Stream()
    s.apply(snp07.Encoder().full(fx.template))
    t = s.apply(pb.Template(id=b"d", token=b"t", aux_delta=pb.AuxDelta(base_id=fx.template.id,
                                                                       tree=fx.template.tree.proto())))
    assert t.clean is False and t.aux == fx.template.aux


def test_reopen_budget():
    b = snp07.ReopenBudget()
    assert [b.reopen(t) for t in (0, 1, 2)] == [False, False, False]
    assert b.reopen(599) is True  # a 4th within 10 minutes
    b = snp07.ReopenBudget()
    for t in (0, 1, 2):
        b.reopen(t)
    assert b.reopen(600) is False  # the first left the window


@settings(max_examples=40, deadline=None)
@given(st.lists(st.tuples(st.booleans(), st.integers(0, 2**32 - 1)), min_size=1, max_size=6))
def test_property_encoder_stream_agree(steps):
    """Whatever sequence of aux changes an NSP writes (Full or AuxDelta), the client resolves exactly its templates."""
    base = F.new().template
    enc, s = snp07.Encoder(), snp07.Stream()
    assert s.apply(enc.full(base)) == base
    for i, (as_delta, height) in enumerate(steps):
        aux = () if height % 3 == 0 else (R(base.aux[0], height=height),)
        t = R(base, id=b"t%d" % i, aux=aux, clean=False)
        m = enc.delta(t) if as_delta else enc.full(t)
        assert s.apply(m) == t


# ------------------------------------------------------------------------------------------------ client checks


def test_honest_template_passes_every_check(fx):
    assert snp07.check(fx.template, fx.terms).id == F.VERSION1


def _middle_edge(fx, middle: bytes, tail_prefix: bytes = b""):
    """A template whose coinbase_middle / tail carry ``middle`` before and ``tail_prefix`` after the extra-nonce,
    pushed inside the first input's script."""
    t = fx.template
    head = bytearray(t.coinbase_head)
    head[41] += len(middle) - 1 + len(tail_prefix)  # the script length byte
    return R(t, coinbase_head=bytes(head), coinbase_middle=middle, coinbase_tail=tail_prefix + t.coinbase_tail)


@pytest.mark.parametrize("k", [1, 2, 3])
def test_marker_edge_before_the_extranonce(fx, k):
    t = _middle_edge(fx, bytes([8]) + snp02.MARKER[:k])
    assert check_err(t, fx.terms) == (2, "marker-edge")


@pytest.mark.parametrize("k", [1, 2, 3])
def test_marker_edge_after_the_extranonce(fx, k):
    t = _middle_edge(fx, bytes([8]), snp02.MARKER[4 - k:])
    assert check_err(t, fx.terms) == (2, "marker-edge")


def test_job_skips_an_extranonce_holding_the_marker(fx):
    j = snp07.new_job(fx.template, F.record())
    with pytest.raises(snp07.ExtranonceMarkerError):
        j.coinbase(snp02.MARKER + bytes(4))
    with pytest.raises(snp07.ExtranonceMarkerError):
        j.coinbase(bytes(4) + snp02.MARKER)
    assert len(j.coinbase(bytes(8))) == fx.template.coinbase_len


def test_aux_root_marker_refused():
    """A z-chain hash whose aux root writes FA BE 6D 6D into the commitment is refused: another binding is needed."""
    t = F.new(F.Options(no_aux=True)).template  # height 0: the root is the z-chain hash
    assert t.tree.tree_size == 1
    with pytest.raises(snp07.AuxRootMarkerError):
        snp07.new_job_from_hash(t, F.record(), bytes(28) + snp02.MARKER[::-1])
    assert snp07.new_job_from_hash(t, F.record(), bytes(32)).aux_root == bytes(32)


def test_wrong_tree_and_slots(fx):
    t = fx.template
    assert check_err(R(t, tree=R(t.tree, tree_size=4)), fx.terms) == (2, "tree-size")
    assert check_err(R(t, tree=R(t.tree, slot=t.tree.slot ^ 1)), fx.terms)[0] == 2
    assert check_err(R(t, aux=(R(t.aux[0], slot=t.tree.slot),)), fx.terms) == (2, "aux-slot")
    tall = R(t, tree=snp07.AuxTree(512, t.tree.merkle_nonce, snp02.slot(t.tree.merkle_nonce, 9), (bytes(32),) * 9))
    assert check_err(tall, fx.terms) == (2, "tree-size")


def test_aux_chain_unknown_or_unplaceable(fx):
    t = fx.template
    assert check_err(R(t, aux=(R(t.aux[0], chain="litecoin-regtest"),)), fx.terms) == (3, "aux-chain")
    assert check_err(R(t, aux=(R(t.aux[0], chain="nochain"),)), fx.terms) == (3, "aux-chain")


def test_version_and_auto_accept(fx):
    t = R(fx.template, announcement=F.VERSION2)
    assert check_err(t, fx.terms) == (3, "version")
    v2 = R(fx.terms.accepted, id=F.VERSION2)
    terms = R(fx.terms, auto_accept={F.VERSION2: v2}.get)
    assert snp07.check(t, terms).id == F.VERSION2
    # an auto_accept answering another version's terms is not taken
    terms = R(fx.terms, auto_accept=lambda _id: fx.terms.accepted)
    assert check_err(t, terms) == (3, "version")


def test_fee_above_a_million_ppm_unusable(fx):
    fees = dict(fx.terms.accepted.fees)
    fees[F.PARENT] = snp07.ChainFee(1_000_001, F.FEE_PARENT)
    terms = R(fx.terms, accepted=R(fx.terms.accepted, fees=fees))
    assert check_err(fx.template, terms) == (3, "fee-terms")


def test_mask_bit_outside_the_group(fx):
    t = R(fx.template, version_mask=fx.template.version_mask | (1 << 16))  # a chain-id bit a node reads
    assert check_err(t, fx.terms) == (6, "mask")


def test_aux_scheme_unknown_and_merkle(fx):
    t = fx.template
    assert check_err(R(t, aux=(R(t.aux[0], scheme=0),)), fx.terms) == (5, "aux-scheme")
    assert check_err(R(t, aux=(R(t.aux[0], scheme=7),)), fx.terms) == (5, "aux-scheme")
    t2 = F.rebranch(R(t, aux=(R(t.aux[0], coinbase_branch=(bytes(32),)),)))
    assert check_err(t2, fx.terms) == (5, "aux-merkle")


def test_tip_rule(fx):
    class Tips:
        def __init__(self, known):
            self.known = known

        def mineable(self, chain, prev):
            return prev not in self.known.get(chain, ())

    terms = R(fx.terms, tips=Tips({F.PARENT: {fx.template.prev_block}}))
    assert check_err(fx.template, terms) == (7, "stale")
    terms = R(fx.terms, tips=Tips({F.AUX: {snp07.header_prev_block(fx.template.aux[0].header)}}))
    assert check_err(fx.template, terms) == (7, "stale")


# outputs ------------------------------------------------------------------------------------------


def _outs(v, ppm, shift=False, payout=F.PAYOUT_PARENT, fee=F.FEE_PARENT):
    f = snp07.fee_of(v, ppm) - (1 if shift and snp07.fee_of(v, ppm) else 0)
    return [snp02.TxOut(v - f, payout)] + ([snp02.TxOut(f, fee)] if f else [])


@settings(max_examples=300)
@given(st.integers(0, 2**64 - 1), st.integers(0, 1_000_000), st.booleans())
def test_property_honest_outputs_pass(v, ppm, parent):
    snp07.check_outputs(_outs(v, ppm), snp07.OutputRule(F.PAYOUT_PARENT, snp07.ChainFee(ppm, F.FEE_PARENT), parent))


@settings(max_examples=300)
@given(st.integers(1, 2**64 - 1), st.integers(0, 1_000_000), st.sampled_from([-1, 1]), st.booleans())
def test_property_fee_off_by_one_refused(v, ppm, d, parent):
    """An NSP taking one unit more (or, on an aux chain, less) than its fee is refused; on the parent f − 1 is the
    allowed shift."""
    outs = _outs(v, ppm)
    f = snp07.fee_of(v, ppm)
    if f + d < 0 or f + d > v or (len(outs) == 1 and d < 0):
        return
    nf = f + d
    new = [snp02.TxOut(v - nf, F.PAYOUT_PARENT)] + ([snp02.TxOut(nf, F.FEE_PARENT)] if nf else [])
    allowed = parent and d == -1 and f > 0
    try:
        snp07.check_outputs(new, snp07.OutputRule(F.PAYOUT_PARENT, snp07.ChainFee(ppm, F.FEE_PARENT), parent))
        ok = True
    except snp07.Snp07Error:
        ok = False
    assert ok == allowed


@given(st.integers(0, 2**64 - 1), st.integers(0, 1_000_000))
def test_property_fee_of_is_the_exact_floor(v, ppm):
    from fractions import Fraction

    f = snp07.fee_of(v, ppm)
    assert f == int(Fraction(v * ppm, 10**6)) and 0 <= f <= v


def test_outputs_overflow_and_extras():
    fee = snp07.ChainFee(0, b"")
    rule = snp07.OutputRule(b"a", fee, True)
    with pytest.raises(snp07.ValueOverflowError):
        snp07.check_outputs([snp02.TxOut(2**64 - 1, b"a"), snp02.TxOut(1, b"b")], rule)
    with pytest.raises(snp07.NoOutputsError):
        snp07.check_outputs([], rule)
    with pytest.raises(snp07.PayeeError):  # a third non-zero output leaves the client short: payee first
        snp07.check_outputs([snp02.TxOut(5, b"a"), snp02.TxOut(0, b"w"), snp02.TxOut(1, b"x")], rule)
    with pytest.raises(snp07.ZeroOutputError):  # zero-value extras: none on a chain without segwit
        snp07.check_outputs([snp02.TxOut(5, b"a"), snp02.TxOut(0, b"w")], rule)
    with pytest.raises(snp07.FeeTermsError):
        snp07.check_outputs([snp02.TxOut(5, b"a")], snp07.OutputRule(b"a", snp07.ChainFee(1_000_001, b""), True))


WC = snp07.WITNESS_COMMITMENT_PREFIX + b"\x77" * 32


@pytest.mark.parametrize("extra,segwit,want", [
    ([], False, None),
    ([WC], True, None),  # the one witness commitment, on a segwit chain
    ([WC], False, "zero-output"),  # a chain without segwit has none
    ([WC, WC], True, "zero-output"),  # two
    ([WC[:-1]], True, "zero-output"),  # 37 bytes: not a commitment
    ([WC + b"\x00"], True, "zero-output"),  # 39 bytes
    ([b"\x6a\x24\xaa\x21\xa9\xee" + bytes(32)], True, "zero-output"),  # another tag
    ([b"\x6a\x04nspX"], True, "zero-output"),  # an OP_RETURN of the NSP's own
])
def test_outputs_zero_value_only_the_witness_commitment(extra, segwit, want):
    """Attack: an NSP smuggles a zero-value output (an OP_RETURN committing to something else) into the coinbase."""
    outs = [snp02.TxOut(100, b"a")] + [snp02.TxOut(0, s) for s in extra]
    rule = snp07.OutputRule(b"a", snp07.ChainFee(0, b""), False, segwit)
    assert snp07.err_name(_raises(lambda: snp07.check_outputs(outs, rule))) == want


def _raises(f):
    try:
        f()
    except snp07.Snp07Error as e:
        return e
    return None


@pytest.mark.parametrize("v,floor,want", [(99, 100, "under-claimed"), (100, 100, None), (101, 100, None),
                                          (0, 1, "under-claimed"), (0, 0, None)])
def test_outputs_subsidy_floor(v, floor, want):
    """Attack: an NSP under-claims the coinbase (V below the subsidy) to burn the client's reward, boundary ±1."""
    outs = [snp02.TxOut(v, b"a")]
    rule = snp07.OutputRule(b"a", snp07.ChainFee(0, b""), True, False, floor)
    assert snp07.err_name(_raises(lambda: snp07.check_outputs(outs, rule))) == want


def test_check_under_claimed_template_refused():
    """A template whose parent coinbase pays one unit below flokicoin-regtest's subsidy at 120 fails check 4."""
    fx = F.new(F.Options(parent_value=100_000_000_000 - 1))
    assert check_err(fx.template, fx.terms) == (4, "under-claimed")
    fx = F.new(F.Options(aux_value=12_500_000_000_000 - 1))
    assert check_err(fx.template, fx.terms) == (4, "under-claimed")


# ------------------------------------------------------------------------------------------------ jobs, Z-bits


def test_job_header_bounds(fx):
    j = snp07.new_job(fx.template, F.record())
    mr = j.merkle_root(j.coinbase(bytes(8)))
    t = fx.template
    assert snp07.header_time(j.header_at(mr, t.version, t.time + 600, 0)) == t.time + 600
    with pytest.raises(snp07.TimeRollError):
        j.header_at(mr, t.version, t.time + 601, 0)
    with pytest.raises(snp07.TimeRollError):
        j.header_at(mr, t.version, t.time - 1, 0)
    with pytest.raises(snp07.VersionMaskError):
        j.header(mr, t.version ^ 1, 0)
    assert snp07.header_version(j.header(mr, t.version ^ (t.version_mask & -t.version_mask), 0)) != t.version


def test_job_refuses_non_aux_and_wrong_extranonce(fx):
    from sharenotelib.snp01 import Record

    with pytest.raises(ValueError):
        snp07.new_job(fx.template, Record("scrypt", F.record().identity, ZBit(1)))
    j = snp07.new_job(fx.template, F.record())
    with pytest.raises(ValueError):
        j.coinbase(bytes(7))


def test_block_and_note(fx, block):
    assert block.job.mint(block.coinbase, block.header).h == block.pow
    pw, cl = snp07.cleared(fx.template, F.ALGORITHM, block.header)
    assert pw == block.pow and [c.chain for c in cl] == [F.PARENT, F.AUX]


@pytest.mark.parametrize("bits,mx", [(0x207FFFFF, "1z00"), (0x1D00FFFF, None)])
def test_max_zbit_for_bits(bits, mx):
    m = snp07.max_zbit_for_bits(bits)
    if mx:
        assert str(m) == mx
    assert m.target >= snp02.bits_to_target(bits)
    if m < ZBit(255, 99):
        nxt = ZBit(m.z, m.cc + 1) if m.cc < 99 else ZBit(m.z + 1, 0)
        assert nxt.target < snp02.bits_to_target(bits)


@pytest.mark.parametrize("bits", [0, 0x00800000, 0x23000001, 0x22010000])
def test_bits_without_a_reachable_target(bits):
    with pytest.raises(snp07.BitsTargetError):
        snp07.max_zbit_for_bits(bits)


def test_classify_header():
    o = snp07.classify_header(bytes(32), ZBit(1), 0x207FFFFF)
    assert o.share and o.block and o.submit
    o = snp07.classify_header(b"\x7f\xff\xfe" + b"\xff" * 29, ZBit(2), 0x207FFFFF)
    assert not o.share and o.block and o.submit  # a block that is no share is still submitted


# ------------------------------------------------------------------------------------------------ block check


def _sub(block, **kw):
    m = pb.BlockSubmission()
    m.CopyFrom(block.submission)
    for k, v in kw.items():
        if isinstance(v, list):
            del getattr(m, k)[:]
            getattr(m, k).extend(v)
        else:
            setattr(m, k, v)
    return m


def test_block_check_honest(fx, block):
    bc, r = snp07.check_block(fx.template, F.ALGORITHM, block.submission)
    assert r is None and [c.chain for c in bc.submit()] == [F.PARENT, F.AUX]
    assert snp07.submission_digest(block.submission) == snp07.submission_digest(_sub(block))


@pytest.mark.parametrize("kw,code,signable", [
    ({"header": b"\x00" * 79}, "block-malformed", False),
    ({"zchain_leaf": b"\x00" * 31}, "block-malformed", False),
    ({"token": b"forged"}, "template-unknown", False),
    ({"announcement": F.VERSION2}, "template-unknown", False),
    ({"template_id": b"other"}, "template-unknown", False),
])
def test_block_check_refusals_before_pow(fx, block, kw, code, signable):
    _, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, **kw))
    assert r is not None and r.code == code and r.signable is signable


def test_block_check_bits_and_target(fx, block):
    h = bytearray(block.header)
    h[72:76] = (0x1D00FFFF).to_bytes(4, "little")
    _, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, header=bytes(h)))
    assert r.code == "target-not-met" and not r.signable
    # a header no target clears (hard parent bits in the template, header bits matching)
    t = R(fx.template, bits=0x1D00FFFF, aux=(R(fx.template.aux[0], header=bytes(h[:76]) + fx.template.aux[0].header[76:]),))
    _, r = snp07.check_block(t, F.ALGORITHM, _sub(block, header=bytes(h)))
    assert r.code == "target-not-met"


def test_block_check_signable_after_pow(fx, block):
    # fee stripped: the coinbase pays the client everything (re-mined so the PoW holds)
    t = fx.template
    _, middle, tail = F.parent_parts(120, F.outputs(t_value := fx.opts.parent_value, 0, F.PAYOUT_PARENT, F.FEE_PARENT))
    forged = R(t, coinbase_tail=tail)
    b = F.mine(F.Fixture(fx.opts, forged, fx.terms))
    _, r = snp07.check_block(t, F.ALGORITHM, b.submission)
    assert r.code == "coinbase-mismatch" and r.signable
    assert t_value > 0
    # a branch of another tx set
    other = R(t, coinbase_branch=(bytes([0xB9]) + bytes(31),))
    b = F.mine(F.Fixture(fx.opts, other, fx.terms))
    _, r = snp07.check_block(t, F.ALGORITHM, b.submission)
    assert r.code == "coinbase-mismatch" and r.signable


def test_block_check_aux_tampering_rejects_that_chain_only(fx, block):
    a = block.submission.aux[0]
    tampered = pb.AuxCommit()
    tampered.CopyFrom(a)
    tampered.height = 999
    for aux in ([], [tampered]):
        bc, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, aux=aux))
        assert r is None
        assert [(c.chain, c.reason) for c in bc.chains] == [(F.PARENT, ""), (F.AUX, "aux-root-mismatch")]
        assert [c.chain for c in bc.submit()] == [F.PARENT]
    # more AuxCommits than the template has: block-malformed at step 2, before the proof of work (P3F6-5)
    bc, r = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, aux=[a, a]))
    assert r is not None and r.code == "block-malformed" and not r.signable and bc.chains == ()
    bc, _ = snp07.check_block(fx.template, F.ALGORITHM, _sub(block, zchain_leaf=b"\x01" * 32))
    assert bc.chains[1].reason == "aux-root-mismatch" and not bc.chains[0].reason


def test_submission_size():
    assert snp07.check_submission_size(64 << 10) is None
    r = snp07.check_submission_size((64 << 10) + 1)
    assert r.code == "block-malformed" and not r.signable


def test_template_json_shape_matches_the_vectors(fx):
    assert template_to_json(fx.template) == VECTORS["checks"][0]["input"]["template"]


def test_registry_group_check():
    reg = types.default()
    with pytest.raises(types.GroupRoleError):
        reg.check_group("dogecoin-regtest", [])
    with pytest.raises(types.ParentGateError):
        reg.check_group("litecoin-regtest", [])
    with pytest.raises(types.GroupNetworkError):
        reg.check_group("flokicoin-regtest", ["dogecoin"])
    g = reg.check_group("flokicoin-regtest", ["dogecoin-regtest", "pepecoin-regtest", "bellscoin-regtest"])
    assert g.aux_height <= types.MAX_AUX_HEIGHT and g.version_mask & 0xFFFF0000 == 0
    with pytest.raises(types.SlotsCollideError):
        types.height_for([1, 1 | 1 << 8], 8)
