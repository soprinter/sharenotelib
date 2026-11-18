"""SNP-07 §Block report: the kind:1736 event a miner publishes from a receipt (a claim withheld, late or
false-refusal per accused chain), its verification, and the counter readers count reports by (announcer, chain,
block)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Mapping, Optional, Sequence

from google.protobuf import json_format

from .. import _pjson, types
from ..nostr import Event, make_event, verify_event
from ..snp02 import bits_to_target, parent_hash
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import ReceiptVersionError, ReportClaimError, ReportError, Snp07Error
from ._falserefusal import TemplateParentError, parent_passes, refusal_reason, template_digest
from ._receipt import RECEIPT_TAG, AnnouncedVersion, receipt_digest, verify_receipt
from ._template import HEADER_SIZE, display_hex, header_bits

__all__ = ["KIND_BLOCK_REPORT", "CLAIM_WITHHELD", "CLAIM_LATE", "CLAIM_FALSE_REFUSAL", "MAX_REPORT_CONTENT",
           "ReportClaim", "VerifiedReport", "ReportCounter", "report_content", "decode_report_content",
           "new_block_report", "new_block_report_of", "verify_block_report", "receipt_digest_of"]

KIND_BLOCK_REPORT = 1736
CLAIM_WITHHELD, CLAIM_LATE, CLAIM_FALSE_REFUSAL = "withheld", "late", "false-refusal"
_CLAIMS = (CLAIM_WITHHELD, CLAIM_LATE, CLAIM_FALSE_REFUSAL)
MAX_REPORT_CONTENT = 1 << 20
"""Bounds a block report's content, in bytes, checked before it is parsed."""



@dataclass(frozen=True)
class ReportClaim:
    """One chain a block report accuses: its block (raw byte order) and the claim."""

    chain: str
    block: bytes
    claim: str


@dataclass(frozen=True)
class VerifiedReport:
    """A valid block report: its claims (sorted by chain), the digest of its receipt (:func:`receipt_digest`), the
    receipt's announcer, and the event's author — the miner only when ``author_is_submitter``."""

    claims: tuple[ReportClaim, ...]
    receipt_digest: bytes
    announcer: bytes
    author: str
    author_is_submitter: bool


def report_content(m: pb.BlockReport) -> str:
    """The protojson of a BlockReport with the proto field names, compacted: one spelling."""
    text = json_format.MessageToJson(m, preserving_proto_field_name=True, indent=None)
    return json.dumps(json.loads(text), separators=(",", ":"), ensure_ascii=False)


def decode_report_content(content: str) -> pb.BlockReport:
    """A block report's content read the one way every SDK reads it (SNP-07 §Block report; go-sharenote
    ``DecodeReportContent``): SNP-01 §Reading JSON and SNP-03 §Encoding's protojson form (:mod:`sharenotelib._pjson`).
    A key or enum value the BlockReport descriptor lacks is ignored — except inside ``receipt``, whose subtree is
    signed: a receipt whose tag this reader does not know is :class:`ReceiptVersionError` (a newer version: its fields
    are not this reader's to judge); under a known tag an unknown inside the receipt (a lowerCamel spelling of a
    receipt field included) makes the content invalid, so no unsigned value rides beside a valid signature. Raises
    :class:`ReportError`."""
    rep = pb.BlockReport()
    in_receipt: list[str] = []

    def unknown(path: str) -> None:
        if not in_receipt and (path.startswith("receipt.") or path.startswith("receipt[")):
            in_receipt.append(path)
        return None

    try:
        _pjson.decode(content, rep, unknown)
    except _pjson.ContentError as e:
        raise ReportError(f"content: {e}") from None
    if rep.receipt.tag not in ("", RECEIPT_TAG.decode()):
        raise _ReportVersionError("receipt signed under an encoding tag this reader does not know")
    if in_receipt:
        raise ReportError(f"content: {in_receipt[0]} is not a field of the signed receipt")
    return rep


class _ReportVersionError(ReportError, ReceiptVersionError):  # type: ignore[valid-type,misc]
    """A block report whose receipt is of an encoding this reader does not know: both a report error and
    unknown-version."""


def new_block_report(receipt: pb.SubmitReceipt, parent: pb.ChainHeader, aux: Sequence[pb.ChainHeader],
                     claims: Mapping[str, str], created_at: int, pubkey: str) -> Event:
    """The unsigned kind:1736 block report for a receipt, by ``pubkey`` (the signer — the submitter key for the
    report to name the miner): tags p = the receipt's announcer, one x per chain of the receipt (its block hash in
    display order) and one claim per accused chain (``["claim", chain, withheld|late|false-refusal]``); content the
    BlockReport with the submitted parent header and each aux chain's header and AuxPoW proof (:meth:`Job.aux_pow`).
    A false-refusal claim on a parent refusal also needs the template's parent part and the submitted coinbase:
    :func:`new_block_report_of`."""
    return new_block_report_of(pb.BlockReport(receipt=receipt, parent=parent, aux=list(aux)), claims, created_at,
                               pubkey)


def new_block_report_of(rep: pb.BlockReport, claims: Mapping[str, str], created_at: int, pubkey: str) -> Event:
    """:func:`new_block_report` over a whole BlockReport content: with ``template`` (:func:`template_parent_of`) and
    the submitted parent ``coinbase`` set for a false-refusal claim on a block-malformed or coinbase-mismatch
    refusal."""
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


def _backs(c: pb.ChainResult, claim: str) -> bool:
    """Whether the receipt's answer for one chain backs a claim (P3F2-4): withheld on any chain not answered with a
    refusal (pending, delivered or accepted alike: the reader shows the receipt's own answer); late only on a chain
    not refused whose block was at the NSP's tip + 1 when the request arrived; false-refusal only on a refused chain,
    whose disproof is checked apart (:func:`_false_refusal_backed`)."""
    refused = refusal_reason(c.reason)
    if claim == CLAIM_WITHHELD:
        return not refused
    if claim == CLAIM_LATE:
        return not refused and c.tip_height < c.height and c.height == c.tip_height + 1
    if claim == CLAIM_FALSE_REFUSAL:
        return refused
    return False


def _false_refusal_backed(rep: pb.BlockReport, c: pb.ChainResult) -> bool:
    """Whether a report disproves the refusal its receipt signed for chain ``c``: for aux-root-mismatch, the chain's
    AuxPoW links the aux block to the report's parent header (checked with the headers), so the aux root was
    committed; for a parent refusal, the report's template hashes to the receipt's template_digest and step 4's parent
    part re-run on it, the parent header and the submitted coinbase passes."""
    if c.reason == "aux-root-mismatch":
        return c.chain != rep.parent.chain
    try:
        d = template_digest(rep.template if rep.HasField("template") else None)
    except TemplateParentError:
        return False
    if d != rep.receipt.body.template_digest or len(rep.parent.header) != HEADER_SIZE:
        return False
    try:
        return parent_passes(rep.template, bytes(rep.parent.header), bytes(rep.coinbase))
    except TemplateParentError:
        return False


def verify_block_report(ev: Event, versions: Sequence[AnnouncedVersion],
                        registry: Optional[types.Registry] = None) -> VerifiedReport:
    """Check a block report (SNP-07 §Block report), cheapest first — tags, content, the announcer and the receipt key
    before any signature, the signatures before any proof-of-work hash:

    * a kind:1736 with content of at most 1 MiB, exactly one p (the receipt's announcer), x tags listing exactly the
      receipt's chains, and one or more claims, at most one per chain, each on a chain of the receipt;
    * the content read by :func:`decode_report_content` (strict; a receipt of an unknown tag is
      :class:`ReceiptVersionError`, unknown-version);
    * the receipt valid (:func:`verify_receipt`) and backing each claim (withheld and late never on a refused chain,
      late needs the block at tip_height + 1; false-refusal only on a refused chain the report disproves) —
      :class:`ReportClaimError` otherwise;
    * the event signed;
    * each header hashing to its chain's block: the parent header when the parent is a chain of the receipt, its own
      work meeting its bits; and each aux chain of the receipt carrying its header and an AuxPoW proof whose parent
      header is the report's parent, linking the aux block to it, the parent's work meeting the aux header's bits.

    Readers count reports by distinct (announcer, chain, block) — :class:`ReportCounter` — never by event or receipt:
    anyone can re-sign a published report, and one block resubmitted earns many receipts. Raises
    :class:`ReportError`."""
    from ..snp08 import AuxPoW, AuxPoWError

    reg = registry or types.default()
    if ev.kind != KIND_BLOCK_REPORT:
        raise ReportError(f"kind {ev.kind}")
    if len(ev.content.encode("utf-8", "surrogatepass")) > MAX_REPORT_CONTENT:
        raise ReportError("content past 1 MiB")
    p: list[str] = []
    claims: dict[str, str] = {}
    xs: dict[str, str] = {}
    for t in ev.tags:
        if not t:
            continue
        if t[0] == "p":
            if len(t) < 2:
                raise ReportError("p tag")
            p.append(t[1])
        elif t[0] == "claim":
            if len(t) < 3 or t[2] not in _CLAIMS:
                raise ReportError("claim tag")
            if t[1] in claims:
                raise ReportError(f"two claims on {t[1]}")
            claims[t[1]] = t[2]
        elif t[0] == "x":
            if len(t) < 3:
                raise ReportError("x tag")
            if t[1] in xs:
                raise ReportError(f"x tag twice for {t[1]}")
            xs[t[1]] = t[2]
    if len(p) != 1 or not claims:
        raise ReportError("exactly one p and at least one claim")
    rep = decode_report_content(ev.content)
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
    for chain in sorted(claims, key=lambda c: c.encode("utf-8", "surrogatepass")):
        r = results.get(chain)
        if r is None:
            raise ReportError(f"a claim on {chain}, not a chain of the receipt")
        claim = claims[chain]
        if not _backs(r, claim) or (claim == CLAIM_FALSE_REFUSAL and not _false_refusal_backed(rep, r)):
            raise ReportClaimError(f"the receipt does not back the claim: {claims[chain]} {chain}")
    # The receipt: its key listed, then its signature; then the event's.
    try:
        verify_receipt(rep.receipt, versions)
    except Snp07Error as e:
        raise ReportError(f"receipt: {e}") from None
    if not verify_event(ev):
        raise ReportError("event signature or id does not verify")
    # The headers and the proofs of work.
    parent_chain = rep.parent.chain
    pc = reg.lookup(parent_chain)
    if pc is None or len(rep.parent.header) != HEADER_SIZE:
        raise ReportError("parent header")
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
    out = tuple(ReportClaim(ch, bytes(results[ch].block), cl) for ch, cl in claims.items())
    return VerifiedReport(claims=tuple(sorted(out, key=lambda x: x.chain.encode("utf-8", "surrogatepass"))),
                          receipt_digest=receipt_digest(b), announcer=bytes(b.announcer), author=ev.pubkey,
                          author_is_submitter=ev.pubkey == b.submitter.hex())


@dataclass
class ReportCounter:
    """Counts valid block reports against NSPs by distinct (announcer, chain, block), never by event or receipt
    (SNP-07 §Block report, P3F2-4): the same receipt re-published under other keys counts once, and so do the many
    receipts one block earns by resubmission, a joined duplicate or another endpoint."""

    _seen: set[tuple[bytes, str, bytes]] = field(default_factory=set)
    _by: dict[bytes, int] = field(default_factory=dict)

    def add(self, r: VerifiedReport) -> int:
        """Count ``r``'s claims not counted before; returns how many were new."""
        n = 0
        for cl in r.claims:
            k = (r.announcer, cl.chain, cl.block)
            if k in self._seen:
                continue
            self._seen.add(k)
            self._by[r.announcer] = self._by.get(r.announcer, 0) + 1
            n += 1
        return n

    def against(self, announcer: bytes) -> int:
        """The number of distinct accused blocks counted against ``announcer``."""
        return self._by.get(bytes(announcer), 0)


def receipt_digest_of(r: pb.SubmitReceipt) -> bytes:
    """The digest readers count reports by: SHA-256 of the receipt's canonical encoding."""
    return receipt_digest(r.body)
