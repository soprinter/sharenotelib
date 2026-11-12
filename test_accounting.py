"""SNP-04 Accounting (kind 1735) conformance + unit tests.

Drives the CANONICAL ``accounting-split.json``, ``watchtower-accept-reject.json``
and ``accounting-payout.json`` vectors: the fixed-point largest-remainder split,
the deduped same-algorithm aggregate D-sum, per-amount reconciliation (A6 rejects
a cooked split that still sums to the reward), and the payout ``for`` -> slice
gross resolution with the two fee policies. Plus build / parse / validate.
"""

from __future__ import annotations

import pytest

from vector_loader import load_vector

from sharenotelib import (
    Aggregate,
    Kind,
    Payout,
    Settle,
    SharenoteError,
    Slice,
    SliceHashes,
    Split,
    accounting_type,
    aggregate_difficulty,
    allocate_split,
    build_aggregate_tags,
    build_payout_tags,
    build_split_tags,
    create_payout,
    note_weight,
    parse_accounting_tags,
    proof_hash,
    split_reconciles,
    validate_accounting_event,
)

_SPLIT = load_vector("accounting-split.json")
_WT = load_vector("watchtower-accept-reject.json")
_PAY = load_vector("accounting-payout.json")


# --------------------------------------------------------------------------- #
# accounting-split.json: fixed-point largest-remainder allocation
# --------------------------------------------------------------------------- #
def test_allocate_split_reproduces_vector() -> None:
    hashes = [[s["note_H"]] for s in _SPLIT["slices"]]
    amounts = allocate_split(_SPLIT["reward"], [SliceHashes(hashes=h) for h in hashes])
    assert amounts == [s["amount"] for s in _SPLIT["slices"]]
    assert sum(amounts) == _SPLIT["reward"]


def test_note_weight_is_fixed_point() -> None:
    H = _SPLIT["slices"][0]["note_H"]
    assert note_weight(H) == ((1 << 256) << 128) // int(H, 16)


# --------------------------------------------------------------------------- #
# watchtower-accept-reject.json: notes -> H, aggregate, accept/reject
# --------------------------------------------------------------------------- #
def test_watchtower_notes_hash_and_aggregate() -> None:
    hashes = []
    for note in _WT["notes"]:
        assert proof_hash(note["preimage_hex"], "sha256d") == note["note_H"]
        hashes.append(note["note_H"])

    agg = aggregate_difficulty(hashes)
    assert agg.n == _WT["aggregate"]["n"]
    assert agg.total == _WT["aggregate"]["total"]


def test_watchtower_split_accept_and_cooked_reject() -> None:
    hashes = [n["note_H"] for n in _WT["notes"]]
    amounts = allocate_split(_WT["reward"], [SliceHashes(hashes=[h]) for h in hashes])
    assert amounts == _WT["split_accept"]["amounts"]

    def resolve(note_id: str) -> str:
        return note_id  # note ids are the hashes themselves in this vector

    accept = Split(
        algorithm="sha256d",
        reward=_WT["reward"],
        slices=[Slice(id=str(i), amount=a, note_ids=[hashes[i]]) for i, a in enumerate(_WT["split_accept"]["amounts"])],
    )
    assert split_reconciles(accept, resolve) is True

    # A6: a cooked split that still sums to the reward MUST be rejected per-amount.
    cooked_amounts = _WT["split_reject"]["amounts"]
    assert sum(cooked_amounts) == _WT["reward"]
    cooked = Split(
        algorithm="sha256d",
        reward=_WT["reward"],
        slices=[Slice(id=str(i), amount=a, note_ids=[hashes[i]]) for i, a in enumerate(cooked_amounts)],
    )
    assert split_reconciles(cooked, resolve) is False


def test_aggregate_dedup_by_hash() -> None:
    hashes = [n["note_H"] for n in _WT["notes"]]
    with_dup = aggregate_difficulty(hashes + [hashes[0]])
    assert with_dup.n == len(hashes)  # duplicate H counted once
    assert with_dup.total == _WT["aggregate"]["total"]


# --------------------------------------------------------------------------- #
# accounting-payout.json: `for` -> slice gross; fee policies; wrong-fee reject
# --------------------------------------------------------------------------- #
def _gross_by_recipient() -> dict:
    return {s["recipient"]: s["amount"] for s in _PAY["slices"]}


def _payout_from_vector(p: dict) -> Payout:
    settle = p["settle"]  # ["settle", ref, height, blockhash]
    return create_payout(
        payee=p["y"],
        amount=p["amount"],
        fee=p.get("fee"),
        for_ref=p["for"],
        settle=Settle(ref=settle[1], height=settle[2], block_hash=settle[3]),
    )


def _policy_holds(amount: int, fee: int, gross: int, policy: str) -> bool:
    if policy == "fee_deducted":
        return amount + fee == gross
    if policy == "operator_borne":
        return amount == gross
    return False


@pytest.mark.parametrize("payout", _PAY["payouts"], ids=[p["name"] for p in _PAY["payouts"]])
def test_payout_reconciliation(payout: dict) -> None:
    gross_by_recipient = _gross_by_recipient()
    # the SDK parses payout tags into exact-int amount/fee and a 4-tuple settle.
    built = build_payout_tags(_payout_from_vector(payout))
    parsed = parse_accounting_tags(built)
    assert parsed.type == "payout"
    assert parsed.amount == payout["amount"]
    assert parsed.fee == payout.get("fee")
    assert parsed.for_ref == payout["for"]
    assert parsed.settle.height == payout["settle"][2]

    gross = gross_by_recipient[parsed.for_ref]
    assert gross == payout["gross"]  # `for` resolves to the slice by recipient id

    holds = _policy_holds(parsed.amount, parsed.fee or 0, gross, payout["policy"])
    if payout["reconciles"]:
        assert holds is True
    else:
        # a payout reconciling under NEITHER policy MUST be rejected (rule 6).
        assert not _policy_holds(parsed.amount, parsed.fee or 0, gross, "fee_deducted")
        assert not _policy_holds(parsed.amount, parsed.fee or 0, gross, "operator_borne")


def test_payout_vector_exercises_both_policies_and_a_reject() -> None:
    policies = {p["policy"] for p in _PAY["payouts"] if p["reconciles"]}
    assert policies == {"fee_deducted", "operator_borne"}
    assert any(not p["reconciles"] for p in _PAY["payouts"])


# --------------------------------------------------------------------------- #
# Build / parse / validate unit tests
# --------------------------------------------------------------------------- #
def test_kind() -> None:
    assert Aggregate.KIND == 1735 == Kind.ACCOUNTING


def test_aggregate_tags_round_trip() -> None:
    agg = Aggregate(algorithm="sha256d", chain="21", block="843000", notes=["id1", "id2"], total="11z00")
    tags = build_aggregate_tags(agg)
    assert ["acct", "aggregate"] in tags
    assert ["n", "2"] in tags
    assert ["total", "11z00"] in tags
    parsed = parse_accounting_tags(tags)
    assert parsed.type == "aggregate"
    assert parsed.notes == ["id1", "id2"]
    assert parsed.total == "11z00"


def test_split_tags_round_trip_and_bigint_amount() -> None:
    big = (1 << 60) + 1  # well above 2**53 -- must survive as an exact int
    split = Split(
        algorithm="sha256d",
        reward=big,
        slices=[Slice(id="r0", amount=big, note_ids=["n0", "n1"])],
    )
    tags = build_split_tags(split)
    assert ["reward", str(big)] in tags
    assert ["slice", "r0", str(big), "n0", "n1"] in tags
    parsed = parse_accounting_tags(tags)
    assert parsed.type == "split"
    assert parsed.reward == big
    assert parsed.slices[0].amount == big
    assert parsed.slices[0].note_ids == ["n0", "n1"]


def test_accounting_type_and_missing_acct() -> None:
    assert accounting_type([["acct", "payout"]]) == "payout"
    assert accounting_type([["x", "y"]]) is None
    with pytest.raises(SharenoteError):
        parse_accounting_tags([["v", "1"]])


def test_validate_accounting_event() -> None:
    agg = build_aggregate_tags(Aggregate(algorithm="sha256d", notes=["id1"], total="11z00"))
    validate_accounting_event("", agg)
    # content must be empty.
    with pytest.raises(SharenoteError):
        validate_accounting_event("x", agg)
    # split sum(amount) must equal reward (A6).
    bad_split = [["acct", "split"], ["g", "sha256d"], ["reward", "100"], ["slice", "r", "99", "n"]]
    with pytest.raises(SharenoteError):
        validate_accounting_event("", bad_split)
    # payout requires exactly one settle.
    with pytest.raises(SharenoteError):
        validate_accounting_event("", [["acct", "payout"], ["y", "addr"], ["amount", "10"]])
