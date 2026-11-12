"""**Accounting** -- verifiable receipts (kind ``1735``, SNP-04).

One parameterized kind carries three statement types, selected by the ``acct``
tag: an **aggregate** (a deduped, same-algorithm ``D``-sum of work), a **split**
(a deterministic reward apportionment), and a **payout** (a settlement record).
The **arithmetic** is the one normative part -- every aggregate and split is
**recomputable from the public notes it cites** (SNP-01 A6), so a watchtower
holds an accountant honest with no cooperation.

Supersedes the prior pool-bookkeeping kinds (``35500``/``35501``/``35503``/
``35504``/``35505``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from .errors import SharenoteError
from .kinds import Kind, Tags
from .snp01.label import TWO_256, label_from_difficulty

__all__ = [
    "Aggregate",
    "Slice",
    "Split",
    "Settle",
    "Payout",
    "SliceHashes",
    "AggregateResult",
    "create_aggregate",
    "create_split",
    "create_payout",
    "build_aggregate_tags",
    "build_split_tags",
    "build_payout_tags",
    "accounting_type",
    "parse_accounting_tags",
    "note_weight",
    "allocate_split",
    "aggregate_difficulty",
    "split_reconciles",
    "validate_accounting_event",
]

#: The fixed-point weight precision: ``w = floor(2**256 * 2**128 / to_int(H))``.
_WEIGHT_PREC = 128

_INT_RE = re.compile(r"^-?\d+$")


def _parse_bigint(value: str, field_name: str) -> int:
    if not _INT_RE.match(value.strip()):
        raise SharenoteError(f"{field_name} is not an integer: {value!r}")
    return int(value.strip())


@dataclass
class Aggregate:
    """An ``aggregate`` -- a deduped, same-algorithm ``D``-sum of work."""

    KIND = Kind.ACCOUNTING

    version: str = "1"
    #: The single algorithm the work is counted in (``g``).
    algorithm: str = ""
    #: The Work Offer the work answers (``o``), or empty.
    offer_id: str = ""
    #: Chain / reward-source id (``c``, decimal), or empty.
    chain: str = ""
    #: Block height (``b``, decimal), or empty.
    block: str = ""
    #: The Sharenote event ids in the set (``note``, 1+).
    notes: List[str] = field(default_factory=list)
    #: The count of **distinct** proof hashes after dedup (``n``).
    n: str = ""
    #: The deduped ``D``-sum as a display label (``total``).
    total: str = ""

    @property
    def type(self) -> str:
        return "aggregate"


@dataclass
class Slice:
    """One ``slice`` of a split: a recipient/item, its amount, and backing notes."""

    #: The recipient / item id.
    id: str = ""
    #: The amount in base units.
    amount: int = 0
    #: The ids of the Sharenotes whose weights back this slice (1+).
    note_ids: List[str] = field(default_factory=list)


@dataclass
class Split:
    """A ``split`` -- a deterministic apportionment of a reward."""

    KIND = Kind.ACCOUNTING

    version: str = "1"
    #: The single algorithm (``g``).
    algorithm: str = ""
    #: The Work Offer the reward settles (``o``), or empty.
    offer_id: str = ""
    #: ``R``, base units apportioned (``reward``).
    reward: int = 0
    #: The slices; ``sum(amount)`` MUST equal ``reward``.
    slices: List[Slice] = field(default_factory=list)
    #: Advisory maturity height (``mature``), or empty.
    mature: str = ""

    @property
    def type(self) -> str:
        return "split"


@dataclass
class Settle:
    """A ``settle`` tuple -- fixed 4 elements; confirmed iff ``height`` non-empty."""

    #: The txid or app ref.
    ref: str = ""
    #: Block height, or ``""`` while unconfirmed.
    height: str = ""
    #: Block hash, or ``""`` while unconfirmed.
    block_hash: str = ""


@dataclass
class Payout:
    """A ``payout`` -- a settlement record for one party."""

    KIND = Kind.ACCOUNTING

    version: str = "1"
    #: The settled party -- identity pubkey (hex) or settlement address (``y``).
    payee: str = ""
    #: **Net** base units settled to ``payee`` (``amount``).
    amount: int = 0
    #: Network fee attributed to this payout (``fee``), or ``None``.
    fee: Optional[int] = None
    #: The ``slice`` / owed reference being settled (``for``, **gross**), or empty.
    for_ref: str = ""
    #: The settlement record (``settle``).
    settle: Settle = field(default_factory=Settle)

    @property
    def type(self) -> str:
        return "payout"


# -- Creators ----------------------------------------------------------------


def create_aggregate(**partial) -> Aggregate:
    """Create an :class:`Aggregate`, filling defaults for omitted fields."""
    agg = Aggregate()
    for key, value in partial.items():
        setattr(agg, key, value)
    return agg


def create_split(**partial) -> Split:
    """Create a :class:`Split`, filling defaults for omitted fields."""
    split = Split()
    for key, value in partial.items():
        setattr(split, key, value)
    return split


def create_payout(**partial) -> Payout:
    """Create a :class:`Payout`, filling defaults for omitted fields."""
    payout = Payout()
    for key, value in partial.items():
        setattr(payout, key, value)
    return payout


# -- Builders ----------------------------------------------------------------


def build_aggregate_tags(agg: Aggregate) -> Tags:
    """Encode an :class:`Aggregate` as kind-1735 tags (``acct = aggregate``)."""
    if not agg.algorithm:
        raise SharenoteError("aggregate requires an algorithm (g)")
    if not agg.notes:
        raise SharenoteError("aggregate requires at least one note")
    tags: Tags = [
        ["v", agg.version or "1"],
        ["acct", "aggregate"],
        ["g", agg.algorithm.lower()],
    ]
    if agg.offer_id:
        tags.append(["o", agg.offer_id])
    if agg.chain:
        tags.append(["c", agg.chain])
    if agg.block:
        tags.append(["b", agg.block])
    for note in agg.notes:
        tags.append(["note", note])
    tags.append(["n", agg.n or str(len(agg.notes))])
    tags.append(["total", agg.total.lower()])
    return tags


def build_split_tags(split: Split) -> Tags:
    """Encode a :class:`Split` as kind-1735 tags (``acct = split``)."""
    if not split.algorithm:
        raise SharenoteError("split requires an algorithm (g)")
    if not split.slices:
        raise SharenoteError("split requires at least one slice")
    tags: Tags = [
        ["v", split.version or "1"],
        ["acct", "split"],
        ["g", split.algorithm.lower()],
    ]
    if split.offer_id:
        tags.append(["o", split.offer_id])
    tags.append(["reward", str(split.reward)])
    for slc in split.slices:
        if not slc.note_ids:
            raise SharenoteError(f"split slice {slc.id!r} must cite at least one note")
        tags.append(["slice", slc.id, str(slc.amount), *slc.note_ids])
    if split.mature:
        tags.append(["mature", split.mature])
    return tags


def build_payout_tags(payout: Payout) -> Tags:
    """Encode a :class:`Payout` as kind-1735 tags (``acct = payout``)."""
    if not payout.payee:
        raise SharenoteError("payout requires a payee (y)")
    tags: Tags = [
        ["v", payout.version or "1"],
        ["acct", "payout"],
        ["y", payout.payee],
        ["amount", str(payout.amount)],
    ]
    if payout.fee is not None:
        tags.append(["fee", str(payout.fee)])
    if payout.for_ref:
        tags.append(["for", payout.for_ref])
    # `settle` is a fixed 4-element tuple: ["settle", ref, height|'', blockhash|''].
    tags.append(["settle", payout.settle.ref, payout.settle.height, payout.settle.block_hash])
    return tags


# -- Parser ------------------------------------------------------------------


def accounting_type(tags: Tags) -> Optional[str]:
    """The ``acct`` discriminator of a kind-1735 event's tags, or ``None``."""
    for tag in tags:
        if len(tag) >= 2 and tag[0] == "acct":
            t = tag[1]
            if t in ("aggregate", "split", "payout"):
                return t
    return None


def parse_accounting_tags(tags: Tags):
    """Decode Nostr event tags into an :class:`Aggregate`, :class:`Split`, or
    :class:`Payout`, keyed on the ``acct`` tag.

    Raises a :class:`~sharenotelib.errors.SharenoteError` when the ``acct`` tag is
    missing or unknown. The returned object carries a ``.type`` discriminator.
    """
    kind = accounting_type(tags)
    if kind is None:
        raise SharenoteError("accounting event is missing a valid acct tag")

    if kind == "aggregate":
        agg = create_aggregate(version="")
        for tag in tags:
            if len(tag) < 2:
                continue
            key, value = tag[0], tag[1]
            if key == "v":
                if not agg.version:
                    agg.version = value
            elif key == "g":
                agg.algorithm = value.lower()
            elif key == "o":
                agg.offer_id = value
            elif key == "c":
                agg.chain = value
            elif key == "b":
                agg.block = value
            elif key == "note":
                agg.notes.append(value)
            elif key == "n":
                agg.n = value
            elif key == "total":
                agg.total = value.lower()
        if not agg.version:
            agg.version = "1"
        return agg

    if kind == "split":
        split = create_split(version="")
        for tag in tags:
            key = tag[0] if tag else ""
            if key == "v" and len(tag) >= 2:
                if not split.version:
                    split.version = tag[1]
            elif key == "g" and len(tag) >= 2:
                split.algorithm = tag[1].lower()
            elif key == "o" and len(tag) >= 2:
                split.offer_id = tag[1]
            elif key == "reward" and len(tag) >= 2:
                split.reward = _parse_bigint(tag[1], "reward")
            elif key == "mature" and len(tag) >= 2:
                split.mature = tag[1]
            elif key == "slice" and len(tag) >= 3:
                split.slices.append(
                    Slice(
                        id=tag[1],
                        amount=_parse_bigint(tag[2], "slice amount"),
                        note_ids=[s for s in tag[3:] if s != ""],
                    )
                )
        if not split.version:
            split.version = "1"
        return split

    # payout
    payout = create_payout(version="")
    for tag in tags:
        key = tag[0] if tag else ""
        if key == "v" and len(tag) >= 2:
            if not payout.version:
                payout.version = tag[1]
        elif key == "y" and len(tag) >= 2:
            payout.payee = tag[1]
        elif key == "amount" and len(tag) >= 2:
            payout.amount = _parse_bigint(tag[1], "amount")
        elif key == "fee" and len(tag) >= 2:
            payout.fee = _parse_bigint(tag[1], "fee")
        elif key == "for" and len(tag) >= 2:
            payout.for_ref = tag[1]
        elif key == "settle" and len(tag) >= 2:
            payout.settle = Settle(
                ref=tag[1],
                height=tag[2] if len(tag) >= 3 else "",
                block_hash=tag[3] if len(tag) >= 4 else "",
            )
    if not payout.version:
        payout.version = "1"
    return payout


# -- Arithmetic (the normative part, SNP-01 Z-Arithmetic) --------------------


def _hash_to_int(H: str) -> int:
    value = int(H.strip().lower(), 16)
    if value <= 0:
        raise SharenoteError("proof hash must be positive")
    return value


def note_weight(H: str) -> int:
    """A note's fixed-point difficulty **weight** ``w = floor(2**256 * 2**128 /
    to_int(H))`` (SNP-01 Z-Arithmetic) -- the basis of every apportionment.

    The ``2**128`` headroom is far beyond any realizable reward, so integer
    weights never lose precision at the rounding boundary.
    """
    return (TWO_256 << _WEIGHT_PREC) // _hash_to_int(H)


@dataclass(frozen=True)
class SliceHashes:
    """A slice described by its backing notes' proof hashes, for allocation."""

    #: The proof hashes ``H`` of the notes backing this slice (1+).
    hashes: List[str]


def allocate_split(reward: int, slices: List[SliceHashes]) -> List[int]:
    """Apportion ``reward`` (base units) across slices by the **fixed-point
    largest-remainder** law (SNP-01 Z-Arithmetic / SNP-04).

    Weight each slice by ``sum(floor(2**256*2**128/H))`` over its notes, floor each
    share, then hand the leftover units **one each** to the largest remainders,
    breaking ties by each slice's **smallest contributing ``H``**, ascending.
    ``sum(result) == reward`` exactly. All arithmetic is exact ``int``.

    Raises when a slice has no notes or the total weight is zero.
    """
    if not slices:
        raise SharenoteError("allocate_split requires at least one slice")
    weights: List[int] = []
    tie_keys: List[int] = []  # each slice's smallest contributing H
    for slc in slices:
        if not slc.hashes:
            raise SharenoteError("each slice must cite at least one note")
        w = 0
        min_h: Optional[int] = None
        for H in slc.hashes:
            w += note_weight(H)
            h_int = _hash_to_int(H)
            if min_h is None or h_int < min_h:
                min_h = h_int
        weights.append(w)
        tie_keys.append(min_h)
    total_w = sum(weights)
    if total_w <= 0:
        raise SharenoteError("total slice weight must be positive")

    amounts = [(reward * w) // total_w for w in weights]
    leftover = reward - sum(amounts)

    # Order by remainder descending, ties by smallest contributing H ascending.
    order = sorted(
        range(len(weights)),
        key=lambda i: (-((reward * weights[i]) % total_w), tie_keys[i]),
    )
    k = 0
    while k < len(order) and leftover > 0:
        amounts[order[k]] += 1
        leftover -= 1
        k += 1
    return amounts


@dataclass(frozen=True)
class AggregateResult:
    """The deduped, same-algorithm ``D``-sum of a set of proof hashes."""

    #: The count of **distinct** proof hashes.
    n: int
    #: The exact ``D``-sum ``sum(2**256 / to_int(H))`` over the distinct hashes.
    d_sum: int
    #: The display label of ``d_sum`` (``total``).
    total: str


def aggregate_difficulty(hashes: List[str]) -> AggregateResult:
    """Recompute an aggregate from a set of proof hashes (SNP-01 A6 / SNP-04).

    **Dedup by ``H``**, **sum in linear ``D``** as an ``int``, and derive the
    display ``total`` label. ``n`` is the distinct count.
    """
    distinct: dict = {}
    for H in hashes:
        key = H.strip().lower()
        if key not in distinct:
            distinct[key] = TWO_256 // _hash_to_int(key)
    d_sum = sum(distinct.values())
    return AggregateResult(
        n=len(distinct),
        d_sum=d_sum,
        total=label_from_difficulty(d_sum) if d_sum > 0 else "0z00",
    )


def split_reconciles(split: Split, resolve_hash: Callable[[str], str]) -> bool:
    """Whether a :class:`Split`'s on-wire ``amount``s reproduce the deterministic
    allocation (SNP-01 A6) -- the watchtower check.

    ``resolve_hash`` maps a cited note id to its recomputed proof hash ``H``.
    Returns ``False`` if **any** amount mismatches or ``sum(amount) != reward``,
    not merely on a sum mismatch.
    """
    if sum(s.amount for s in split.slices) != split.reward:
        return False
    expected = allocate_split(
        split.reward,
        [SliceHashes(hashes=[resolve_hash(n) for n in s.note_ids]) for s in split.slices],
    )
    return all(s.amount == expected[i] for i, s in enumerate(split.slices))


# -- Validation --------------------------------------------------------------


def validate_accounting_event(content: str, tags: Tags) -> None:
    """Validate a kind-1735 Accounting event's shape (SNP-04).

    ``content`` MUST be empty; exactly one ``acct``; an ``aggregate``/``split``
    carries exactly one ``g``; an ``aggregate`` cites >= 1 ``note`` and a ``split``
    >= 1 ``slice`` (each with >= 1 note id); a ``payout`` carries exactly one
    ``y``, ``amount``, and a 4-element ``settle``; and ``sum(slice.amount) ==
    reward``. The **arithmetic** reconciliation is :func:`split_reconciles` /
    :func:`aggregate_difficulty` (a watchtower job). Raises on the first violation.
    """
    if content != "":
        raise SharenoteError("accounting content must be empty")
    statement = parse_accounting_tags(tags)

    if statement.type == "aggregate":
        if not statement.algorithm:
            raise SharenoteError("aggregate requires exactly one g tag")
        if not statement.notes:
            raise SharenoteError("aggregate must cite at least one note")
        return

    if statement.type == "split":
        if not statement.algorithm:
            raise SharenoteError("split requires exactly one g tag")
        if not statement.slices:
            raise SharenoteError("split must carry at least one slice")
        total = 0
        for slc in statement.slices:
            if not slc.note_ids:
                raise SharenoteError(
                    f"split slice {slc.id!r} must cite at least one note"
                )
            total += slc.amount
        if total != statement.reward:
            raise SharenoteError("split sum(amount) must equal reward (A6)")
        return

    # payout
    if not statement.payee:
        raise SharenoteError("payout requires exactly one y tag")
    settle_count = sum(1 for tag in tags if tag and tag[0] == "settle")
    if settle_count != 1:
        raise SharenoteError("payout requires exactly one settle tag")
