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
    return snp07.BlockRow("flokicoin-regtest", bytes(32), 1, bytes(32), "g", bytes(32), bytes(32), receipts,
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
