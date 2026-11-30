"""H5-EV-1 (SNP-07 §Block states): can_move and proven against a step-by-step model (go-sharenote proven_test.go),
and the row receipt shape of verify_block_row. The shared vectors (can_move, proven, block_rows) run in
test_snp07.py."""
from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp07
from sharenotelib.snp07 import pb

FINAL = (pb.STATE_REJECTED, pb.STATE_MATURED, pb.STATE_ORPHANED)
REASONS = ["", "", "", snp07.REASON_UNTRACKED, snp07.REASON_NODE_REJECTED, "block-malformed"]
VERDICT = st.builds(snp07.Verdict, st.integers(1, 6), st.sampled_from(REASONS), st.integers(0, 19).map(lambda x: x * 1000))


@settings(max_examples=3000, deadline=None)
@given(st.lists(VERDICT, max_size=7))
def test_proven_against_model(vs):
    p = snp07.proven(vs)
    cur = None
    refused, ignored, conflicts = [], [], []
    for i, v in enumerate(vs):
        if snp07.refusal_reason(v.reason):
            refused.append(i)
        elif cur is None:
            cur = v
        elif v.at + snp07.RECEIPT_SLACK < cur.at:
            ignored.append(i)
        elif snp07.can_move(cur.state, v.state):
            assert cur.state == v.state or cur.state not in FINAL, "a final state moved"
            cur = v
        elif v.at > cur.at + snp07.RECEIPT_SLACK:
            conflicts.append(i)
        else:
            ignored.append(i)
    if cur is None and refused:
        cur, refused = vs[refused[0]], []
    assert (cur is not None) == p.signed
    if cur is not None:
        assert (cur.state, cur.reason, cur.at) == (p.state, p.reason, p.at)
    assert list(p.refused) == refused and list(p.ignored) == ignored
    assert [c.index for c in p.conflicts] == conflicts
    assert not any(snp07.can_move(c.frm, c.to) for c in p.conflicts)


def test_can_move_final():
    for f in range(-1, 8):
        for to in range(-1, 8):
            got = snp07.can_move(f, to)
            if not (1 <= f <= 6 and 1 <= to <= 6):
                assert not got, (f, to)
            if f != to and got:
                assert to != pb.STATE_PENDING and f not in FINAL, (f, to)


def _row(*receipts: snp07.RowReceipt, claim_signed: bool = False) -> snp07.BlockRow:
    return snp07.BlockRow("flokicoin-regtest", bytes(32), 1, b"\x01" * 32, "g", bytes(32), bytes(32), receipts,
                          claim_signed=claim_signed)


@pytest.mark.parametrize("r", [snp07.RowReceipt(), snp07.RowReceipt(pb.SubmitReceipt(), pb.StatusReceipt())])
def test_row_receipt_neither_or_both_kinds(r):
    with pytest.raises(snp07.RowError) as e:
        snp07.verify_block_row(_row(r), [], 0)
    assert (e.value.name, e.value.index, e.value.proven) == ("receipt-shape", 0, None)
    assert isinstance(e.value.cause, snp07.ReceiptShapeError)


def test_row_claim_without_verdict():
    assert snp07.verify_block_row(_row(), [], 0) == snp07.ProvenState()
    with pytest.raises(snp07.RowError) as e:
        snp07.verify_block_row(_row(claim_signed=True), [], 0)
    assert (e.value.name, e.value.index, e.value.proven) == ("row-claim", -1, snp07.ProvenState())
    assert isinstance(e.value.cause, snp07.RowClaimError)


# ------------------------------------------------------------------------------------------------ H5S5F1

U64 = (1 << 64) - 1


def test_proven_saturates_near_2_64():
    # go-sharenote TestH5S5R1ProvenNoWrap: accepted at 2^64 − 101, then pending 1.9 s earlier: ignored, no conflict.
    p = snp07.proven([snp07.Verdict(pb.STATE_ACCEPTED, "", U64 - 100), snp07.Verdict(pb.STATE_PENDING, "", U64 - 2000)])
    assert (p.conflicts, p.ignored) == ((), (1,))
    p = snp07.proven([snp07.Verdict(pb.STATE_MATURED, "", U64 - 1), snp07.Verdict(pb.STATE_ACCEPTED, "", U64)])
    assert (p.conflicts, p.ignored, p.state) == ((), (1,), pb.STATE_MATURED)


def _submit(at: int) -> snp07.RowReceipt:
    r = pb.SubmitReceipt()
    r.body.received_at = at
    return snp07.RowReceipt(submit=r)


def test_first_received():
    assert snp07.first_received([]) is None
    assert snp07.first_received([snp07.RowReceipt(status=pb.StatusReceipt())]) is None
    assert snp07.first_received([_submit(9), snp07.RowReceipt(status=pb.StatusReceipt()), _submit(3), _submit(5)]) == 3
    assert snp07.first_received([_submit(0)]) == 0


def test_row_no_announcer_verifies_no_receipt():
    row = snp07.BlockRow("flokicoin-regtest", bytes(32), 1, bytes(32), "g", bytes(32), bytes(32), (_submit(1),))
    with pytest.raises(snp07.RowError) as e:
        snp07.verify_block_row(row, [], U64)
    assert (e.value.name, e.value.index) == ("receipt-key", 0)
    assert isinstance(e.value.cause, snp07.ReceiptKeyError)
    assert snp07.verify_block_row(snp07.BlockRow("c", bytes(32), 1, bytes(32), "g", bytes(32), bytes(32)), [], U64) \
        == snp07.ProvenState()


@pytest.mark.parametrize("text,want", [
    ('{"b":1,"a":{"d":[],"c":{}}}', b'{"a":{"c":{},"d":[]},"b":1}'),
    ('"\\ud800x"', '"\ufffdx"'.encode()),                      # a lone surrogate reads as U+FFFD (Go)
    ('{"\\ud800":1,"\\udc00":2}', '{"\ufffd":2}'.encode()),  # names equal after that: the last wins (Go)
    (b'"\xff"', '"\ufffd"'.encode()),                           # invalid UTF-8 reads as U+FFFD (Go)
    ('-0', b"0"),
    ('"\x7f\u2029"', '"\x7f\u2029"'.encode()),                 # DEL and U+2029 stay literal
])
def test_jcs(text, want):
    assert snp07.jcs(text) == want


@pytest.mark.parametrize("text", ["1.0", "-1e0", "9007199254740993", "-9007199254740993", "1" * 5000, "[1, 2.5]"])
def test_jcs_number(text):
    with pytest.raises(snp07.JCSNumberError) as e:
        snp07.jcs(text)
    assert e.value.name == "jcs-number"


@pytest.mark.parametrize("text", ["", "NaN", "[Infinity]", "[1.5", "{} {}", "{}]", "[" * 100000, "\ufeff{}", '"\x01"'])
def test_jcs_not_json(text):
    with pytest.raises(ValueError) as e:
        snp07.jcs(text)
    assert not isinstance(e.value, snp07.Snp07Error)
