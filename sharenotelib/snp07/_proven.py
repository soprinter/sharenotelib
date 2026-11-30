"""A block's signed states (SNP-07 §Verdicts, §Status receipts, H5-EV-1): the move table, the one rule that turns a
block's signed verdicts into the state a client shows as the NSP's word, and the offline check of one block row's
receipts. A client's write path and a third-party verifier run the same functions (go-sharenote ``snp07/proven.go``)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import (ReceiptKeyError, ReceiptOtherError, ReceiptShapeError, ReceiptTimeError, RowClaimError, Snp07Error,
                      StatusOtherError, StatusTimeError)
from ._falserefusal import refusal_reason
from ._receipt import RECEIPT_SLACK, AnnouncedVersion, verify_receipt
from ._signed import verify_status

__all__ = ["can_move", "Verdict", "Conflict", "ProvenState", "proven", "RowReceipt", "BlockRow", "RowError",
           "first_received", "verify_block_row"]

_U64 = (1 << 64) - 1
_FINAL = (pb.STATE_REJECTED, pb.STATE_MATURED, pb.STATE_ORPHANED)


def _sat_add(a: int, b: int) -> int:
    """a + b, at most 2^64 − 1 (go-sharenote satAdd: every SDK reads the same times the same way)."""
    return min(a + b, _U64)


def _valid_state(s: int) -> bool:
    return pb.STATE_PENDING <= s <= pb.STATE_ORPHANED


def can_move(frm: int, to: int) -> bool:
    """Whether a block's verdict may go from one state to the next a later reading gives (SNP-07 §Verdicts): a state
    may stay (a new reason, a fresh receipt of the same verdict); rejected, matured and orphaned never move; nothing
    goes back to pending; pending, accepted and stale may reach any other state — a reading may miss the states in
    between. Both must be v1 states (STATE_PENDING … STATE_ORPHANED)."""
    if not _valid_state(frm) or not _valid_state(to):
        return False
    if frm == to:
        return True
    return frm not in _FINAL and to != pb.STATE_PENDING


@dataclass(frozen=True)
class Verdict:
    """One signed verdict of a block in the order the client received it: the state and reason a submit receipt's
    chain result or a status receipt signs, and its signed time (received_at or recorded_at, unix ms on the NSP's
    clock)."""

    state: int
    reason: str
    at: int


@dataclass(frozen=True)
class Conflict:
    """A signed verdict the move table refuses, signed more than RECEIPT_SLACK after the state it would move: evidence
    against the NSP (it signed both). ``index`` is the verdict's, ``frm`` the state it would have moved."""

    index: int
    frm: int
    to: int


@dataclass(frozen=True)
class ProvenState:
    """What a block's signed verdicts give (:func:`proven`). ``signed`` is False when there is none: the state is then
    the client's own word, never the NSP's. ``state``, ``reason`` and ``at`` are the verdict that stands (``index``
    its position, -1 none); ``refused`` the refusals of a submission (:func:`refusal_reason`) set aside while another
    verdict exists; ``ignored`` the verdicts that moved nothing (a late arrival, or a refused move within
    RECEIPT_SLACK: clock skew, never a conflict); ``conflicts`` the refused moves signed later than that."""

    signed: bool = False
    state: int = 0
    reason: str = ""
    at: int = 0
    index: int = -1
    refused: tuple[int, ...] = ()
    ignored: tuple[int, ...] = ()
    conflicts: tuple[Conflict, ...] = ()


def proven(vs: Sequence[Verdict]) -> ProvenState:
    """The state a block's signed verdicts give, in the order the client received them (SNP-07 §Verdicts):

    * a refusal (a chain result whose reason is a :func:`refusal_reason`) is final for its submission, not a state of
      the block: while any other verdict exists it is set aside (``refused``); with only refusals, the first stands;
    * the first other verdict stands; each next one v, after the standing state c: older than c by more than
      RECEIPT_SLACK (v.at + RECEIPT_SLACK < c.at) moves nothing; else a move :func:`can_move` allows stands; else,
      signed more than RECEIPT_SLACK after c, it is a :class:`Conflict`, and within RECEIPT_SLACK it moves nothing.

    It is pure: a client's write path and a verifier of its export give the same state from the same list."""
    refused = [i for i, v in enumerate(vs) if refusal_reason(v.reason)]
    ignored: list[int] = []
    conflicts: list[Conflict] = []
    cur: Optional[Verdict] = None
    idx = -1
    for i, v in enumerate(vs):
        if refusal_reason(v.reason):
            continue
        if cur is None:
            cur, idx = v, i
        elif _sat_add(v.at, RECEIPT_SLACK) < cur.at:
            ignored.append(i)
        elif can_move(cur.state, v.state):
            cur, idx = v, i
        elif v.at > _sat_add(cur.at, RECEIPT_SLACK):
            conflicts.append(Conflict(i, cur.state, v.state))
        else:
            ignored.append(i)
    if cur is None and refused:
        cur, idx, refused = vs[refused[0]], refused[0], []
    if cur is None:
        return ProvenState(refused=tuple(refused))
    return ProvenState(True, cur.state, cur.reason, cur.at, idx, tuple(refused), tuple(ignored), tuple(conflicts))


@dataclass(frozen=True)
class RowReceipt:
    """One signed answer a client kept of a block, exactly one of ``submit`` (a SubmitBlock answer) or ``status`` (a
    BlockState's status receipt)."""

    submit: Optional[pb.SubmitReceipt] = None
    status: Optional[pb.StatusReceipt] = None


@dataclass(frozen=True)
class BlockRow:
    """One chain's block of a submission as a client records it: the block (raw byte order, 32 bytes) and height, the
    submission's announcer, group, submitter (the client key) and submission_digest (SHA-256 of the bytes sent), the
    signed answers kept in the order received, and the state the row claims — ``claim_signed`` True: the NSP's
    signed verdict ``claim_state`` / ``claim_reason``; False: the client's own word (no signed verdict)."""

    chain: str
    block: bytes
    height: int
    announcer: bytes
    group: str
    submitter: bytes
    submission_digest: bytes
    receipts: tuple[RowReceipt, ...] = ()
    claim_signed: bool = False
    claim_state: int = 0
    claim_reason: str = ""


def first_received(receipts: Sequence[RowReceipt]) -> Optional[int]:
    """The earliest received_at of a block row's submit receipts (None when it holds none): the start of every status
    receipt's window, recorded_at ≥ first_received − RECEIPT_SLACK (SNP-07 §Block states). A client's write path and a
    verifier of its export take this one bound (:func:`verify_block_row`)."""
    ats = [r.submit.body.received_at for r in receipts if r.submit is not None]
    return min(ats) if ats else None


class RowError(Snp07Error):
    """A problem of one receipt of a block row (``index``; -1: the row's claim, then ``proven`` is what the signed
    verdicts give, else None). ``name`` is ``cause``'s code."""

    def __init__(self, index: int, cause: Snp07Error, proven: Optional[ProvenState] = None) -> None:
        super().__init__(str(cause) if index < 0 else f"receipt {index}: {cause}")
        self.index = index
        self.cause = cause
        self.proven = proven

    @property
    def name(self) -> str:  # type: ignore[override]
        return self.cause.name


def verify_block_row(row: BlockRow, versions: Sequence[AnnouncedVersion], exported_at: int) -> ProvenState:
    """Check one block row offline (H5-EV-1) and return what its signed verdicts prove. Every receipt must hold, else
    a :class:`RowError` names the first that does not:

    * a submit receipt: :func:`verify_receipt` under ``versions``; its submitter, announcer, group and
      submission_digest are the row's, and it holds a chain result for the row's chain with the row's block and
      height (:class:`ReceiptOtherError`); received_at ≤ exported_at + RECEIPT_SLACK (:class:`ReceiptTimeError`);
    * a status receipt: :func:`verify_status` under ``versions``; it names the row's submitter, announcer, group,
      chain, block and height (:class:`StatusOtherError`); recorded_at within [:func:`first_received` −
      RECEIPT_SLACK (no lower bound without a submit receipt), exported_at + RECEIPT_SLACK] (:class:`StatusTimeError`).

    A row whose announcer is 32 zero bytes verifies no receipt (:class:`ReceiptKeyError` at the first): the caller
    binds the announcer to the NSP the row says it was sent to. Times saturate at 2^64 − 1.

    Then :func:`proven` over the verdicts in the row's order, and the claim (:class:`RowClaimError`, index -1): with
    a signed verdict the row must claim it signed, state and reason exactly; without one, it must not claim a signed
    state. ``exported_at`` is unix ms (the client's export time); ``versions`` every announcement version pinned."""
    hi = _sat_add(exported_at, RECEIPT_SLACK)
    first = first_received(row.receipts)
    lo = first - RECEIPT_SLACK if first is not None and first > RECEIPT_SLACK else 0
    vs: list[Verdict] = []
    for i, r in enumerate(row.receipts):
        if row.announcer == bytes(32):
            raise RowError(i, ReceiptKeyError("the row names no announcer"))
        try:
            vs.append(_row_verdict(row, r, versions, lo, hi))
        except Snp07Error as e:
            raise RowError(i, e) from e
    p = proven(vs)
    if p.signed and (not row.claim_signed or row.claim_state != p.state or row.claim_reason != p.reason):
        raise RowError(-1, RowClaimError(
            f"claimed {row.claim_state} {row.claim_reason!r} (signed {row.claim_signed}), the signed verdicts give "
            f"{p.state} {p.reason!r}"), p)
    if not p.signed and row.claim_signed:
        raise RowError(-1, RowClaimError("the row claims a signed state with no signed verdict"), p)
    return p


def _row_verdict(row: BlockRow, r: RowReceipt, versions: Sequence[AnnouncedVersion], lo: int, hi: int) -> Verdict:
    if (r.submit is None) == (r.status is None):
        raise ReceiptShapeError("a row receipt holds neither or both kinds")
    if r.submit is not None:
        verify_receipt(r.submit, versions)
        b = r.submit.body
        if (b.submitter != row.submitter or b.announcer != row.announcer or b.group != row.group
                or b.submission_digest != row.submission_digest):
            raise ReceiptOtherError("the receipt names another submission")
        c = next((x for x in b.chains if x.chain == row.chain), None)
        if c is None or c.block != row.block or c.height != row.height:
            raise ReceiptOtherError("the receipt holds no chain result for the row's block")
        if b.received_at > hi:
            raise ReceiptTimeError("the receipt's received_at lies after the export")
        return Verdict(c.state, c.reason, b.received_at)
    assert r.status is not None
    verify_status(r.status, versions)
    s = r.status.body
    if (s.submitter != row.submitter or s.announcer != row.announcer or s.group != row.group or s.chain != row.chain
            or s.block != row.block or s.height != row.height):
        raise StatusOtherError("the status receipt names another block, key, group or chain")
    if not lo <= s.recorded_at <= hi:
        raise StatusTimeError("the status receipt's recorded_at lies outside the row's window")
    return Verdict(s.state, s.reason, s.recorded_at)
