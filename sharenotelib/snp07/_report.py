"""SNP-07 §Block report: the kind:1736 event a miner publishes from a receipt (claim withheld or late) and its
verification."""
from __future__ import annotations

import json
from typing import Optional, Sequence

from google.protobuf import json_format

from .. import _chains
from ..nostr import Event, make_event, verify_event
from ..snp02 import bits_to_target, parent_hash
from . import snp07_pb2 as pb
from ._errors import ReportError, Snp07Error
from ._receipt import AnnouncedKey, verify_receipt
from ._template import HEADER_SIZE, display_hex, header_bits

__all__ = ["KIND_BLOCK_REPORT", "CLAIM_WITHHELD", "CLAIM_LATE", "report_content", "new_block_report", "verify_block_report"]

KIND_BLOCK_REPORT = 1736
CLAIM_WITHHELD, CLAIM_LATE = "withheld", "late"


def report_content(m: pb.BlockReport) -> str:
    """The protojson of a BlockReport with the proto field names, compacted: one spelling."""
    text = json_format.MessageToJson(m, preserving_proto_field_name=True, indent=None)
    return json.dumps(json.loads(text), separators=(",", ":"), ensure_ascii=False)


def new_block_report(receipt: pb.SubmitReceipt, parent: pb.ChainHeader, aux: Sequence[pb.ChainHeader], claim: str,
                     created_at: int, pubkey: str) -> Event:
    """The unsigned kind:1736 block report for a receipt, by ``pubkey`` (the miner's identity, which signs it): tags
    p = the receipt's announcer, one x per chain of the receipt (its block hash in display order) and the claim;
    content the BlockReport with the submitted parent header and each aux chain's header."""
    if claim not in (CLAIM_WITHHELD, CLAIM_LATE):
        raise ReportError(f"claim {claim!r}")
    rep = pb.BlockReport(receipt=receipt, parent=parent, aux=list(aux))
    b = receipt.body
    tags: list[tuple[str, ...]] = [("p", b.announcer.hex())]
    for c in b.chains:
        if len(c.block) != 32:
            raise ReportError("a receipt block hash is not 32 bytes")
        tags.append(("x", c.chain, display_hex(c.block)))
    tags.append(("claim", claim))
    return make_event(pubkey, KIND_BLOCK_REPORT, tags, report_content(rep), created_at)


def verify_block_report(ev: Event, keys: Sequence[AnnouncedKey], registry: Optional[_chains.Registry] = None) -> str:
    """Check a block report and return its claim: a signed kind:1736 with exactly one p, one claim (withheld or late)
    and x tags listing exactly the receipt's chains; its receipt valid and p its announcer; each header hashing to its
    chain's block — the parent header for the parent, one aux header per other chain — and the parent header's proof
    of work under the parent chain's merged algorithm meeting each listed header's bits. Raises
    :class:`ReportError`."""
    reg = registry or _chains.default_registry()
    if ev.kind != KIND_BLOCK_REPORT:
        raise ReportError(f"kind {ev.kind}")
    if not verify_event(ev):
        raise ReportError("event signature or id does not verify")
    p: list[str] = []
    claim: list[str] = []
    xs: dict[str, str] = {}
    for t in ev.tags:
        if not t:
            continue
        if t[0] == "p":
            if len(t) < 2:
                raise ReportError("p tag")
            p.append(t[1])
        elif t[0] == "claim":
            if len(t) < 2:
                raise ReportError("claim tag")
            claim.append(t[1])
        elif t[0] == "x":
            if len(t) < 3:
                raise ReportError("x tag")
            if t[1] in xs:
                raise ReportError(f"x tag twice for {t[1]}")
            xs[t[1]] = t[2]
    if len(p) != 1 or len(claim) != 1 or claim[0] not in (CLAIM_WITHHELD, CLAIM_LATE):
        raise ReportError("exactly one p and one claim (withheld or late)")
    rep = pb.BlockReport()
    try:
        json_format.Parse(ev.content, rep, ignore_unknown_fields=True)
    except (json_format.ParseError, ValueError, TypeError) as e:
        raise ReportError(f"content: {e}") from None
    try:
        verify_receipt(rep.receipt, keys)
    except Snp07Error as e:
        raise ReportError(f"receipt: {e}") from None
    b = rep.receipt.body
    if p[0] != b.announcer.hex():
        raise ReportError("p is not the receipt's announcer")
    if len(xs) != len(b.chains):
        raise ReportError("x tags do not list exactly the receipt's chains")
    parent_chain = rep.parent.chain
    pc = reg.lookup(parent_chain)
    if pc is None or len(rep.parent.header) != HEADER_SIZE:
        raise ReportError("parent header")
    parent = bytes(rep.parent.header)
    try:
        h = int.from_bytes(parent_hash(pc.algorithm + "-aux", parent), "big")
    except (KeyError, ValueError) as e:
        raise ReportError(str(e)) from None
    aux: dict[str, bytes] = {}
    for a in rep.aux:
        if a.chain in aux or a.chain == parent_chain:
            raise ReportError(f"aux header twice for {a.chain}")
        aux[a.chain] = bytes(a.header)
    for c in b.chains:
        if len(c.block) != 32:
            raise ReportError("receipt block hash")
        if xs.get(c.chain) != display_hex(c.block):
            raise ReportError(f"x tag of {c.chain}")
        header = parent
        if c.chain != parent_chain:
            got = aux.pop(c.chain, None)
            if got is None:
                raise ReportError(f"no header for {c.chain}")
            header = got
        cc = reg.lookup(c.chain)
        if cc is None:
            raise ReportError(f"chain {c.chain} not in the registry")
        try:
            ok = cc.block_hash(header) == c.block
        except _chains.GroupError:
            ok = False
        if not ok:
            raise ReportError(f"header of {c.chain} does not hash to its block")
        tgt = bits_to_target(header_bits(header))
        if not (tgt > 0 and h <= tgt):
            raise ReportError(f"the parent proof of work does not meet {c.chain}'s bits")
    if aux:
        raise ReportError("an aux header for a chain not in the receipt")
    return claim[0]
