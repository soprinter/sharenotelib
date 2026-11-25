"""SNP-07 §Block report: the kind:1736 event a miner publishes from a receipt (a claim withheld, late or
false-refusal per accused chain), its verification, and the pure judgement readers count reports by (announcer,
chain, block): :func:`judge`."""
from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Callable, Iterator, Mapping, Optional, Sequence

from google.protobuf import json_format

from .. import _pjson, types
from ..nostr import Event, make_event, verify_event
from ..snp02 import bits_to_target, parent_hash
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._block import MAX_SUBMISSION
from ._errors import ClaimVersionError, ReceiptVersionError, ReportClaimError, ReportError, Snp07Error
from ._block import ChainBlock
from ._falserefusal import disproves, refusal_reason, rerun
from ._receipt import RECEIPT_TAG, AnnouncedVersion, receipt_digest, verify_receipt
from ._template import HEADER_SIZE, MAX_AUX_ENTRIES, display_hex, header_bits

__all__ = ["KIND_BLOCK_REPORT", "CLAIM_WITHHELD", "CLAIM_LATE", "CLAIM_FALSE_REFUSAL", "MAX_REPORT_CONTENT",
           "MAX_REPORT_CHAINS", "MAX_REPORT_BRANCH", "LATER_RECEIPT_GAP",
           "Landed", "ChainView", "Standing", "will_count",
           "TEXT_FALSE_REFUSAL", "TEXT_WITHHELD", "TEXT_LATE", "TEXT_LANDED", "TEXT_ACCEPTED", "TEXT_SAID_DELIVERED",
           "TEXT_UNCONFIRMED", "TEXT_UNVERIFIED",
           "ReportClaim", "VerifiedReport", "JudgedBlock", "Judgement", "judge", "report_content", "decode_report_content",
           "new_block_report", "new_block_report_of", "verify_block_report", "receipt_digest_of",
           "backs", "later_of", "still_held"]

KIND_BLOCK_REPORT = 1736
CLAIM_WITHHELD, CLAIM_LATE, CLAIM_FALSE_REFUSAL = "withheld", "late", "false-refusal"
_CLAIMS = (CLAIM_WITHHELD, CLAIM_LATE, CLAIM_FALSE_REFUSAL)
MAX_REPORT_CONTENT = 1 << 20
"""Bounds a block report's content, in bytes, checked before it is parsed."""
MAX_REPORT_CHAINS = 255
"""The most aux headers, and chains of the receipt, a block report's content holds (SNP-07 §Block report, P3F4-8)."""
MAX_REPORT_BRANCH = 30
"""The most hashes in any branch of a block report's template (P3F4-8): a CheckedTemplate's own bound (P3R6-COR-06)."""
_REPORT_LIMITS = {
    pb.BlockReport.DESCRIPTOR.fields_by_name["aux"].full_name: MAX_REPORT_CHAINS,
    pb.ReceiptBody.DESCRIPTOR.fields_by_name["chains"].full_name: MAX_REPORT_CHAINS,
    pb.CheckedTemplate.DESCRIPTOR.fields_by_name["aux"].full_name: MAX_AUX_ENTRIES,
    pb.CheckedTemplate.DESCRIPTOR.fields_by_name["coinbase_branch"].full_name: MAX_REPORT_BRANCH,
    pb.CheckedTemplate.DESCRIPTOR.fields_by_name["aux_branch"].full_name: MAX_REPORT_BRANCH,
    pb.AuxCommit.DESCRIPTOR.fields_by_name["coinbase_branch"].full_name: MAX_REPORT_BRANCH,
}



LATER_RECEIPT_GAP = 5000
"""How much later, in ms, a report's ``later_receipt`` must have been received than its receipt (SNP-07 §Block report,
P3F5-3): the resubmit rule's 5 s, after which the server that held the block (the same ``receipt_pubkey``, P3F7-7) has
delivered it."""


class Landed(IntEnum):
    """A reader's own main-chain view of a block (SNP-07 §Block report, Counting; P3F5-3)."""

    UNKNOWN = 0  # the reader cannot tell yet (its node lags, the height not yet two blocks deep)
    NO = 1  # another block holds its height in the reader's main chain
    YES = 2  # the block is in the reader's main chain


ChainView = Callable[[str, bytes], Landed]
"""Answers, from the reader's own nodes or headers, whether a chain's block (raw byte order) landed in its main
chain (P3F5S7-3). None answers :attr:`Landed.UNKNOWN` for every block."""


class Standing(str, Enum):
    """What a valid known claim is to a reader (SNP-07 §Block report, Counting; P3F5S7-1): only an accusation counts;
    every other standing is shown beside the report, never counted."""

    ACCUSATION = "accusation"
    # withheld or late over an accepted answer or a pending one the NSP said it delivered: the receipt shows the block
    # handed on to the node, and an honest NSP's block lost in a race reads the same (P3F5-2, P3F7-9). It says nothing
    # of whether the block landed: the reader's view may not know yet.
    HANDED_ON = "handed-on"
    UNCONFIRMED = "unconfirmed"
    UNVERIFIED = "unverified"
    LANDED = "landed"


# The display texts of the standings: SNP-07 §Block report's one standing-text table (P3F6-3), the reference English
# wording of each standing — the vectors carry them (go-sharenote Text*). The standing is what readers must agree on; a
# reader may show a faithful translation of its text (P3R7-EXT-04). Each states only what the receipt proves (P3F7-9).
TEXT_FALSE_REFUSAL = "refused a valid block"  # accusation, false-refusal
TEXT_WITHHELD = "received it and never sent it"  # accusation, withheld
TEXT_LATE = "sent it too late"  # accusation, late
TEXT_LANDED = "the block is in the main chain"  # landed
TEXT_ACCEPTED = "its node accepted the block"  # handed-on over an accepted answer
TEXT_SAID_DELIVERED = "said it delivered the block"  # handed-on over a pending answer said delivered
TEXT_UNCONFIRMED = "pending once, not confirmed by a second receipt"  # unconfirmed
TEXT_UNVERIFIED = "not yet seen out of the main chain"  # unverified

_RANK = {Standing.LANDED: 1, Standing.HANDED_ON: 2, Standing.UNCONFIRMED: 3, Standing.UNVERIFIED: 4,
         Standing.ACCUSATION: 5}


@dataclass(frozen=True)
class ReportClaim:
    """One chain a block report accuses: its block (raw byte order), the claim, the receipt's answer for that chain
    (P3F4-3) — its ``state`` (a ``pb.State`` number) and whether the NSP said it ``delivered`` the block — which a
    reader shows beside the claim, and whether the report's ``later_receipt`` — the same submission, received at least
    5 s later — answers the chain pending, not delivered, with no reason (``still_held``, P3F5-3).
    :meth:`standing` judges it."""

    chain: str
    block: bytes
    claim: str
    state: int = pb.STATE_UNSPECIFIED
    delivered: bool = False
    still_held: bool = False

    def standing(self, view: Optional[ChainView] = None) -> Standing:
        """Judge a valid known claim under the reader's main-chain view (SNP-07 §Block report, Counting; P3F5-2,
        P3F5-3, P3F5S7-1; go-sharenote ``ReportClaim.Standing``). A false-refusal is an accusation: its evidence is the
        re-run, not the chain. A withheld or late claim is, in this order: landed when the view holds the block;
        handed-on unless the receipt answered pending and not delivered; unconfirmed unless the later receipt still
        answers so; unverified while the view cannot tell; else an accusation."""
        if self.claim == CLAIM_FALSE_REFUSAL:
            return Standing.ACCUSATION
        landed = Landed.UNKNOWN if view is None else view(self.chain, bytes(self.block))
        if landed == Landed.YES:
            return Standing.LANDED
        if self.state != pb.STATE_PENDING or self.delivered:
            return Standing.HANDED_ON
        if not self.still_held:
            return Standing.UNCONFIRMED
        if landed == Landed.UNKNOWN:
            return Standing.UNVERIFIED
        return Standing.ACCUSATION

    def text(self, view: Optional[ChainView] = None) -> str:
        """The claim's one display text under ``view`` (SNP-07 §Block report, the standing-text table; P3F6-3;
        go-sharenote ``ReportClaim.Text``): by the claim for an accusation, by the answer for handed-on."""
        return _standing_text(self, self.standing(view))


def _standing_text(c: ReportClaim, st: Standing) -> str:
    if st == Standing.ACCUSATION:
        if c.claim == CLAIM_FALSE_REFUSAL:
            return TEXT_FALSE_REFUSAL
        return TEXT_LATE if c.claim == CLAIM_LATE else TEXT_WITHHELD
    if st == Standing.LANDED:
        return TEXT_LANDED
    if st == Standing.HANDED_ON:
        return TEXT_ACCEPTED if c.state == pb.STATE_ACCEPTED else TEXT_SAID_DELIVERED
    if st == Standing.UNCONFIRMED:
        return TEXT_UNCONFIRMED
    return TEXT_UNVERIFIED


def later_of(first: pb.ReceiptBody, later: pb.ReceiptBody) -> bool:
    """Whether ``later`` is the same server's receipt of the same submission as ``first``, received at least
    LATER_RECEIPT_GAP later (SNP-07 §Block report, P3F5-3, P3F7-7, P3R6-AUD-01): the same ``receipt_pubkey`` — the
    key of the endpoint called, which a client checks on every receipt (:attr:`Submitted.receipt_pubkey`), so another
    endpoint's receipt never counts — and the same announcer, group, submitter, template and submission digests.
    ``instance_id`` is opaque and the server's to write: it is not matched, so a server writing a new one per answer
    cannot escape an accusation. A cheap check, made before any key lookup."""
    return (first.receipt_pubkey == later.receipt_pubkey
            and first.announcer == later.announcer and first.group == later.group and first.submitter == later.submitter
            and first.template_digest == later.template_digest and first.submission_digest == later.submission_digest
            and later.received_at >= first.received_at and later.received_at - first.received_at >= LATER_RECEIPT_GAP)


def still_held(c: pb.ChainResult) -> bool:
    """Whether a later_receipt's answer for one chain still holds the block: pending, not delivered, no reason
    (:attr:`ReportClaim.still_held`, P3F5-3). Exported with :func:`backs` and :func:`later_of` (GO-SHARENOTE-0026) so a
    client judging its own kept receipts never mirrors them."""
    return c.state == pb.STATE_PENDING and not c.delivered and c.reason == ""



@dataclass(frozen=True)
class VerifiedReport:
    """A valid block report: its claims (sorted by chain), the claims of a newer version it carries beside them
    (``unknown``, sorted by chain, ``claim`` the value as written: shown as unknown, never counted, their backing not
    judged), the digest of its receipt (:func:`receipt_digest`), the receipt's announcer, and the event's author — the
    miner only when ``author_is_submitter``."""

    claims: tuple[ReportClaim, ...]
    receipt_digest: bytes
    announcer: bytes
    author: str
    author_is_submitter: bool
    unknown: tuple[ReportClaim, ...] = ()


def report_content(m: pb.BlockReport) -> str:
    """The protojson of a BlockReport with the proto field names, compacted: one spelling."""
    text = json_format.MessageToJson(m, preserving_proto_field_name=True, indent=None)
    return json.dumps(json.loads(text), separators=(",", ":"), ensure_ascii=False)


def decode_report_content(content: str) -> pb.BlockReport:
    """A block report's content read the one way every SDK reads it (SNP-07 §Block report; go-sharenote
    ``DecodeReportContent``): SNP-01 §Reading JSON and SNP-03 §Encoding's protojson form (:mod:`sharenotelib._pjson`).
    A key or enum value the BlockReport descriptor lacks is ignored — except inside ``receipt`` and ``later_receipt``,
    whose subtrees are signed: a receipt whose tag this reader does not know is :class:`ReceiptVersionError` (a newer
    version: its fields are not this reader's to judge); under a known tag an unknown inside either (a lowerCamel
    spelling of a receipt field included) makes the content invalid, so no unsigned value rides beside a valid
    signature. The lists are bounded as cheap checks, before any entry is read (P3F4-8): ``aux`` and the receipts'
    ``body.chains`` at most MAX_REPORT_CHAINS entries, ``template.aux`` at most MAX_AUX_ENTRIES, every branch at most MAX_REPORT_BRANCH
    hashes. Raises :class:`ReportError`."""
    rep = pb.BlockReport()
    in_receipt: list[str] = []

    def unknown(path: str) -> None:
        if not in_receipt and any(path.startswith(f + ".") or path.startswith(f + "[")
                                  for f in ("receipt", "later_receipt")):
            in_receipt.append(path)
        return None

    try:
        _pjson.decode(content, rep, unknown, _REPORT_LIMITS)
    except _pjson.ContentError as e:
        raise ReportError(f"content: {e}") from None
    for r in (rep.receipt, rep.later_receipt):
        if r.tag not in ("", RECEIPT_TAG.decode()):
            raise _ReportVersionError("receipt signed under an encoding tag this reader does not know")
    if in_receipt:
        raise ReportError(f"content: {in_receipt[0]} is not a field of the signed receipt")
    return rep


class _ReportVersionError(ReportError, ReceiptVersionError):  # type: ignore[valid-type,misc]
    """A block report whose receipt is of an encoding this reader does not know: both a report error and
    unknown-version; its code is the receipt's (``receipt-version``)."""

    name = "receipt-version"


class _ReportReceiptError(ReportError):  # type: ignore[valid-type,misc]
    """A block report whose receipt is not valid: a report error whose code is the receipt's (``receipt-*`` before
    ``report``, SNP-07 §Error codes); ``cause`` the receipt error."""

    def __init__(self, cause: Snp07Error) -> None:
        super().__init__(f"receipt: {cause}")
        self.cause = cause

    @property
    def name(self) -> str:  # type: ignore[override]
        return self.cause.name


def new_block_report(receipt: pb.SubmitReceipt, parent: pb.ChainHeader, aux: Sequence[pb.ChainHeader],
                     claims: Mapping[str, str], created_at: int, pubkey: str) -> Event:
    """The unsigned kind:1736 block report for a receipt, by ``pubkey`` (the signer — the submitter key for the
    report to name the miner): tags p = the receipt's announcer, one x per chain of the receipt (its block hash in
    display order) and one claim per accused chain (``["claim", chain, withheld|late|false-refusal]``); content the
    BlockReport with the submitted parent header and each aux chain's header and AuxPoW proof (:meth:`Job.aux_pow`).
    A false-refusal claim also needs the template the submission was checked against and the submission bytes as
    sent: :func:`new_block_report_of`."""
    return new_block_report_of(pb.BlockReport(receipt=receipt, parent=parent, aux=list(aux)), claims, created_at,
                               pubkey)


def new_block_report_of(rep: pb.BlockReport, claims: Mapping[str, str], created_at: int, pubkey: str) -> Event:
    """:func:`new_block_report` over a whole BlockReport content: with ``template`` (:func:`checked_template_of`) and
    ``submission`` (the bytes the client sent, which the receipt's ``submission_digest`` hashes) set for a
    false-refusal claim, and ``later_receipt`` — the receipt of the same submission resubmitted at least 5 s after
    receipt, from the same server (receipt_pubkey, P3F7-7) — for a withheld or late claim to count
    (P3F5-3; judge the signed report with :func:`will_count` before publishing it, P3F6-3)."""
    if not claims:
        raise ReportError("no claim")
    receipt = rep.receipt
    b = receipt.body
    tags: list[tuple[str, ...]] = [("p", b.announcer.hex())]
    chains: set[str] = set()
    for c in b.chains:
        if len(c.block) != 32:
            raise ReportError("a receipt block hash is not 32 bytes")
        tags.append(("x", c.chain, display_hex(c.block)))
        chains.add(c.chain)
    for chain in sorted(claims, key=lambda c: c.encode()):
        claim = claims[chain]
        if chain not in chains or claim not in _CLAIMS:
            raise ReportError(f"claim {claim!r} on {chain}")
        tags.append(("claim", chain, claim))
    return make_event(pubkey, KIND_BLOCK_REPORT, tags, report_content(rep), created_at)


def backs(c: pb.ChainResult, claim: str) -> bool:
    """Whether the receipt's answer for one chain backs a claim: withheld and late alike (P3F6-3, P3R6-COR-01) only on
    a chain answered pending (delivered or not) or accepted, with no reason, at the NSP's tip + 1 (P3F3-2) — a stale,
    rejected, orphaned or matured answer, a reason, or a block already behind the NSP's tip shows the block lost or
    too late on its own; false-refusal only on a refused chain, whose disproof is checked after the signatures
    (:func:`refusal_disproved`)."""
    on_tip = c.tip_height < c.height and c.height == c.tip_height + 1
    if claim in (CLAIM_WITHHELD, CLAIM_LATE):
        return c.state in (pb.STATE_PENDING, pb.STATE_ACCEPTED) and c.reason == "" and on_tip
    if claim == CLAIM_FALSE_REFUSAL:
        return refusal_reason(c.reason)
    return False


def verify_block_report(ev: Event, versions: Sequence[AnnouncedVersion],
                        registry: Optional[types.Registry] = None) -> VerifiedReport:
    """Check a block report (SNP-07 §Block report), cheapest first — tags, content, the announcer and the receipt key
    before any signature, the signatures before any proof-of-work hash:

    * a kind:1736 with content of at most 1 MiB and a submission of at most MAX_SUBMISSION bytes, exactly one p of two
      elements (the receipt's announcer), x tags of three elements listing exactly the receipt's chains (P3F5S7-7),
      and one or more claims of exactly three elements (P3F4-9), at most one per chain, each on a chain of the receipt; a claim value this reader does not
      know is of a newer version (P3F3-9): not counted, its backing not judged, listed in
      :attr:`VerifiedReport.unknown` — and a report with no known claim is :class:`ClaimVersionError`
      (unknown-version);
    * the content read by :func:`decode_report_content` (strict, its lists capped; a receipt of an unknown tag is
      :class:`ReceiptVersionError`, unknown-version), and a template's chain the parent's (P3R4-ATT-05);
    * every claim's chain a chain of the receipt before any claim's backing is judged (P3F4S7-6);
    * the receipt's answer backing each known claim (withheld and late alike only on a pending or accepted answer
      with no reason at tip_height + 1, P3F6-3; false-refusal only on a refused chain) — :class:`ReportClaimError`
      otherwise; ``later_receipt``, if set, the same server's receipt (receipt_pubkey, P3F7-7) of the same
      submission received at least LATER_RECEIPT_GAP later (same announcer, group, submitter, template and submission
      digests, P3F5S7-2, P3F6-3); the
      receipt and ``later_receipt`` valid (:func:`verify_receipt`; a bad one gives its own code, e.g.
      ``receipt-sig``);
    * the event signed;
    * each false-refusal disproved (:func:`refusal_disproved`: the submission and template the receipt binds, the
      NSP's check re-run on them once per report — hashes, so after the signatures);
    * each header hashing to its chain's block: the parent header when the parent is a chain of the receipt, its own
      work meeting its bits; and each aux chain of the receipt carrying its header and an AuxPoW proof whose parent
      header is the report's parent, linking the aux block to it, the parent's work meeting the aux header's bits.

    Readers count reports by distinct (announcer, chain, block) — :func:`judge` — never by event or receipt:
    anyone can re-sign a published report, and one block resubmitted earns many receipts. A valid claim is not an
    accusation by itself: :meth:`ReportClaim.standing` judges it under the reader's chain view (P3F5-2, P3F5-3).
    Raises :class:`ReportError`."""
    from ..snp08 import AuxPoW, AuxPoWError

    reg = registry or types.default()
    if ev.kind != KIND_BLOCK_REPORT:
        raise ReportError(f"kind {ev.kind}")
    if len(ev.content.encode("utf-8", "surrogatepass")) > MAX_REPORT_CONTENT:
        raise ReportError("content past 1 MiB")
    p: list[str] = []
    claims: dict[str, str] = {}
    unknown: dict[str, str] = {}
    xs: dict[str, str] = {}
    for t in ev.tags:
        if not t:
            continue
        if t[0] == "p":
            if len(t) != 2:  # exactly two, as claim is exactly three (P3F5S7-7)
                raise ReportError("p tag")
            p.append(t[1])
        elif t[0] == "claim":
            if len(t) != 3:  # exactly three: a new meaning comes as a new claim value, never an element (P3F4-9)
                raise ReportError("claim tag")
            if t[1] in claims or t[1] in unknown:
                raise ReportError(f"two claims on {t[1]}")
            (claims if t[2] in _CLAIMS else unknown)[t[1]] = t[2]
        elif t[0] == "x":
            if len(t) != 3:  # exactly three (P3F5S7-7)
                raise ReportError("x tag")
            if t[1] in xs:
                raise ReportError(f"x tag twice for {t[1]}")
            xs[t[1]] = t[2]
    if len(p) != 1 or not (claims or unknown):
        raise ReportError("exactly one p and at least one claim")
    if not claims:
        raise ClaimVersionError("every claim is of a newer version (unknown-version)")
    rep = decode_report_content(ev.content)
    if len(rep.submission) > MAX_SUBMISSION:
        raise ReportError(f"submission past {MAX_SUBMISSION} bytes")
    if rep.HasField("template") and rep.template.chain != rep.parent.chain:
        # The re-run's algorithm comes from the parent chain: it must be the template's, which the receipt binds.
        raise ReportError("parent.chain is not the template's chain")
    b = rep.receipt.body
    if p[0] != b.announcer.hex():
        raise ReportError("p is not the receipt's announcer")
    if len(xs) != len(b.chains):
        raise ReportError("x tags do not list exactly the receipt's chains")
    results: dict[str, pb.ChainResult] = {}
    for c in b.chains:
        if len(c.block) != 32:
            raise ReportError("receipt block hash")
        if xs.get(c.chain) != display_hex(c.block):
            raise ReportError(f"x tag of {c.chain}")
        results[c.chain] = c
    # Every claim's chain first, then each known claim's backing (SNP-07 §Error codes, P3F4S7-6): one verdict.
    for chain in (*claims, *unknown):
        if chain not in results:
            raise ReportError(f"a claim on {chain}, not a chain of the receipt")
    for chain in sorted(claims, key=lambda c: c.encode("utf-8", "surrogatepass")):
        claim = claims[chain]
        if not backs(results[chain], claim):
            raise ReportClaimError(f"the receipt does not back the claim: {claim} {chain}")
    later = rep.later_receipt if rep.HasField("later_receipt") else None
    if later is not None and not later_of(b, later.body):
        raise ReportError("later_receipt is not the same server's receipt of the submission at least 5 s later")
    # The receipts: each key listed, then each signature; then the event's.
    for r in (rep.receipt, later):
        if r is None:
            continue
        try:
            verify_receipt(r, versions)
        except Snp07Error as e:
            raise _ReportReceiptError(e) from None
    if not verify_event(ev):
        raise ReportError("event signature or id does not verify")
    # The headers and the proofs of work.
    parent_chain = rep.parent.chain
    pc = reg.lookup(parent_chain)
    if pc is None or len(rep.parent.header) != HEADER_SIZE:
        raise ReportError("parent header")
    # The false refusals: the NSP's check re-run on the bytes the receipt binds (hashes, after the signatures), once
    # per report.
    ran = False
    chains_rerun: Optional[tuple[ChainBlock, ...]] = None
    for chain in sorted(claims, key=lambda c: c.encode("utf-8", "surrogatepass")):
        if claims[chain] != CLAIM_FALSE_REFUSAL:
            continue
        if not ran:
            chains_rerun, ran = rerun(rep, pc.algorithm + "-aux", reg), True
        if chains_rerun is None or not disproves(chains_rerun, results[chain]):
            raise ReportClaimError(f"the receipt does not back the claim: {claims[chain]} {chain}")
    parent = bytes(rep.parent.header)
    aux: dict[str, pb.ChainHeader] = {}
    for a in rep.aux:
        if a.chain in aux or a.chain == parent_chain:
            raise ReportError(f"aux header twice for {a.chain}")
        aux[a.chain] = a
    work: Optional[int] = None
    for c in b.chains:
        cc = reg.lookup(c.chain)
        if cc is None:
            raise ReportError(f"chain {c.chain} not in the registry")
        header = parent
        if c.chain != parent_chain:
            got = aux.pop(c.chain, None)
            if got is None:
                raise ReportError(f"no header for {c.chain}")
            header = bytes(got.header)
            try:
                proof = AuxPoW.parse(got.auxpow)
            except AuxPoWError as e:
                raise ReportError(f"{c.chain}'s AuxPoW: {e}") from None
            if proof.parent != parent:
                raise ReportError(f"{c.chain}'s AuxPoW is over another parent header")
            try:
                proof.link(bytes(c.block), cc)
            except AuxPoWError as e:
                raise ReportError(f"{c.chain}: {e}") from None
        try:
            ok = cc.block_hash(header) == c.block
        except types.TypesError:
            ok = False
        if not ok:
            raise ReportError(f"header of {c.chain} does not hash to its block")
        if work is None:
            try:
                work = int.from_bytes(parent_hash(pc.algorithm + "-aux", parent), "big")
            except (KeyError, ValueError) as e:
                raise ReportError(str(e)) from None
        tgt = bits_to_target(header_bits(header))
        if not (tgt > 0 and work <= tgt):
            raise ReportError(f"the parent proof of work does not meet {c.chain}'s bits")
    if aux:
        raise ReportError("an aux header for a chain not in the receipt")
    held: dict[str, bool] = {}
    if later is not None:
        for c in later.body.chains:
            res = results.get(c.chain)
            if res is not None and c.block == res.block:
                held[c.chain] = still_held(c)

    def by_chain(m: dict[str, str]) -> tuple[ReportClaim, ...]:
        out = (ReportClaim(ch, bytes(results[ch].block), cl, results[ch].state, results[ch].delivered,
                           held.get(ch, False))
               for ch, cl in m.items())
        return tuple(sorted(out, key=lambda x: x.chain.encode("utf-8", "surrogatepass")))

    return VerifiedReport(claims=by_chain(claims), receipt_digest=receipt_digest(b), announcer=bytes(b.announcer),
                          author=ev.pubkey, author_is_submitter=ev.pubkey == b.submitter.hex(),
                          unknown=by_chain(unknown))


@dataclass(frozen=True)
class JudgedBlock:
    """One distinct reported block — (announcer, chain, block), what readers count by — with the strongest standing
    any valid known claim on it has under the reader's view, the claim giving it (the evidence shown: among claims of
    that standing the lowest receipt digest, then the lowest claim value) and that claim's text (go-sharenote
    ``JudgedBlock``)."""

    announcer: bytes
    claim: ReportClaim
    receipt_digest: bytes
    standing: Standing
    text: str


@dataclass(frozen=True)
class Judgement:
    """What a reader shows of a set of valid block reports under one chain view (go-sharenote ``Judgement``):
    ``blocks``, one :class:`JudgedBlock` per distinct (announcer, chain, block), sorted by announcer, chain and block.
    It iterates, indexes and has a length as that tuple does."""

    blocks: tuple[JudgedBlock, ...] = ()

    def __iter__(self) -> Iterator[JudgedBlock]:
        return iter(self.blocks)

    def __len__(self) -> int:
        return len(self.blocks)

    def __getitem__(self, i: int) -> JudgedBlock:
        return self.blocks[i]

    def against(self, announcer: bytes) -> int:
        """The number of distinct accused blocks counted against ``announcer``."""
        return self.count(announcer, Standing.ACCUSATION)

    def count(self, announcer: bytes, standing: Standing) -> int:
        """The number of distinct blocks reported against ``announcer`` whose strongest standing is ``standing``."""
        a = bytes(announcer)
        return sum(1 for b in self if b.announcer == a and b.standing == standing)


def _evidence_key(j: JudgedBlock) -> tuple[int, bytes, bytes, int, bool, bool]:
    """Orders the claims of one block; the first is the evidence shown: the stronger standing, then the lower receipt
    digest, then the lower claim value; then (one receipt answers a chain one way, only its later receipt differs)
    the lower state, not delivered, still held — total, so the judgement is one value whatever the order."""
    c = j.claim
    return (-_RANK[j.standing], j.receipt_digest, c.claim.encode("utf-8", "surrogatepass"), c.state, c.delivered,
            not c.still_held)


def judge(reports: Sequence[VerifiedReport], view: Optional[ChainView] = None) -> Judgement:
    """Judge valid block reports under the reader's main-chain view (SNP-07 §Block report, Counting; P3F6-3;
    go-sharenote ``Judge``): a pure function of the reports and the view, so the order the reports were met never
    matters, and a reader whose view changes — a block two deep, a reorg landing an accused block — calls it again
    with the new view: an accusation is taken back as the view says landed, an unverified block becomes landed or an
    accusation. Counted by distinct (announcer, chain, block), never by event or receipt (P3F2-4): the same receipt
    re-published under other keys, and the many receipts one block earns by resubmission, give one block. Only
    accusations count (:meth:`Judgement.against`); the others are tallied apart (:meth:`Judgement.count`) and shown,
    never counted (P3F4-3, P3F5-2, P3F5-3). Claims of a newer version (:attr:`VerifiedReport.unknown`) are not
    judged."""
    best: dict[tuple[bytes, bytes, bytes], JudgedBlock] = {}
    for r in reports:
        a = bytes(r.announcer)
        for cl in r.claims:
            k = (a, cl.chain.encode("utf-8", "surrogatepass"), bytes(cl.block))
            st = cl.standing(view)
            j = JudgedBlock(a, cl, bytes(r.receipt_digest), st, _standing_text(cl, st))
            was = best.get(k)
            if was is None or _evidence_key(j) < _evidence_key(was):
                best[k] = j
    return Judgement(tuple(best[k] for k in sorted(best)))


def will_count(ev: Event, versions: Sequence[AnnouncedVersion], registry: Optional[types.Registry] = None,
               view: Optional[ChainView] = None) -> Judgement:
    """:func:`judge` on the single report a client is about to publish (SNP-07 §Block report, Publish report;
    P3F6-3; go-sharenote ``WillCount``): the report verified as every reader verifies it (:func:`verify_block_report`
    — an invalid report raises its :class:`ReportError`, never "will count"), then each claim's standing and text
    under the client's own view (None: unknown). A client SHOULD tell the miner the standing and text of each claim
    that is not an accusation (unverified: one once the block is two deep out of the main chain) — it is shown, never
    counted — and SHOULD NOT offer it as an accusation. The client signs the report first (any key; the submitter's
    names the miner): judging it costs nothing to publish."""
    return judge([verify_block_report(ev, versions, registry)], view)


def receipt_digest_of(r: pb.SubmitReceipt) -> bytes:
    """The digest readers count reports by: SHA-256 of the receipt's canonical encoding."""
    return receipt_digest(r.body)
