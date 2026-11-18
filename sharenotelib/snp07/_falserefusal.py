"""SNP-07 false refusals (P3F2-4, P3F2S-2; go-sharenote ``snp07/falserefusal.go``): every check of steps 3–4 is a
function of the template and the submission, both of which the client holds, so a client re-runs them on its own
submission (:func:`own_check`). A refusal its own check does not reproduce is false: a fault — the resubmit rule —
never "final for that submission"; signed in a receipt, it backs a false-refusal claim in a block report. The receipt
binds both inputs of the check (P3F3-1): ``template_digest`` the template's CheckedTemplate, ``submission_digest`` the
submission bytes the NSP received, so a reader re-runs the NSP's whole check on the very bytes it refused
(:func:`refusal_disproved`) — a client that earns an honest refusal with a broken submission and then sends the right
bytes holds no evidence."""
from __future__ import annotations

import dataclasses
import hashlib
from typing import Mapping, Optional, Sequence


from .. import types
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._adjust import canonical, has_unknown
from ._block import (MAX_SUBMISSION, REASON_AUX_ROOT_MISMATCH, ChainBlock, SubmissionFormError, _parse_submission,
                     check_block, check_submission_size, submission_bytes, submission_digest_of)
from ._errors import AdjustBodyError, Snp07Error
from ._refusal import CLASS_FAULT, CODES, RefusalReaction, reaction_of
from ._template import MAX_AUX_ENTRIES, MAX_EXTRANONCE, MIN_EXTRANONCE, AuxCommit, AuxTree, Template, _branch

__all__ = [
    "TEMPLATE_TAG",
    "CheckedTemplateError",
    "refusal_reason",
    "checked_template_of",
    "template_digest",
    "template_digest_of",
    "refusal_disproved",
    "rerun",
    "disproves",
    "own_check",
    "false_refusal",
    "submit_reaction_of",
]

TEMPLATE_TAG = b"snp07-template-v1"
"""Opens a template digest's input (SNP-07 §Receipts): :func:`template_digest`."""


class CheckedTemplateError(Snp07Error):
    """A CheckedTemplate with no digest: a field of the wrong size, an AuxCommit of the wrong shape, a chain twice or
    an unknown field."""

    name = "checked-template"


def refusal_reason(r: str) -> bool:
    """Whether a ChainResult reason is a refusal of the submission itself — block-malformed, coinbase-mismatch (the
    parent part), aux-root-mismatch (one aux chain): the NSP's check found the block not submittable."""
    return r in (CODES.BLOCK_MALFORMED, CODES.COINBASE_MISMATCH, REASON_AUX_ROOT_MISMATCH)


def checked_template_of(t: Template) -> pb.CheckedTemplate:
    """The part of ``t`` the NSP's block check reads (SNP-07 §Receipts), as receipts digest it: the parent fields,
    the whole tree and every AuxCommit in full, in the template's order."""
    return pb.CheckedTemplate(
        chain=t.chain, height=t.height, version=t.version, prev_block=bytes(t.prev_block), time=t.time,
        bits=t.bits, version_mask=t.version_mask, coinbase_head=t.coinbase_head, coinbase_middle=t.coinbase_middle,
        coinbase_tail=t.coinbase_tail, extranonce_size=t.extranonce_size, coinbase_branch=list(t.coinbase_branch),
        tree_size=t.tree.tree_size, merkle_nonce=t.tree.merkle_nonce, slot=t.tree.slot,
        aux_branch=list(t.tree.aux_branch), aux=[a.proto() for a in t.aux],
    )


def _template_of_checked(ct: Optional[pb.CheckedTemplate]) -> Template:
    """The Template a re-run of the block check runs on: ``ct``'s fields; id, token and announcement are left for the
    caller (a report takes them from the submission the receipt binds)."""
    if (ct is None or has_unknown(ct) or len(ct.prev_block) != 32
            or not MIN_EXTRANONCE <= ct.extranonce_size <= MAX_EXTRANONCE or len(ct.aux) > MAX_AUX_ENTRIES):
        raise CheckedTemplateError("checked template malformed (a field of the wrong size, an AuxCommit of the wrong "
                                   "shape, a chain twice or an unknown field)")
    try:
        br = _branch(ct.coinbase_branch)
        ab = _branch(ct.aux_branch)
    except Snp07Error as e:
        raise CheckedTemplateError(f"checked template: {e}") from None
    aux: list[AuxCommit] = []
    seen: set[str] = set()
    for m in ct.aux:
        try:
            a = AuxCommit.from_proto(m)
        except Snp07Error:
            raise CheckedTemplateError(f"checked template: aux {m.chain!r}") from None
        if a.chain in seen:
            raise CheckedTemplateError(f"checked template: aux {m.chain!r} twice")
        seen.add(a.chain)
        aux.append(a)
    return Template(
        id=b"", token=b"", announcement="", chain=ct.chain, handle=b"", height=ct.height, version=ct.version,
        prev_block=bytes(ct.prev_block), time=ct.time, bits=ct.bits, version_mask=ct.version_mask, clean=False,
        coinbase_head=bytes(ct.coinbase_head), coinbase_middle=bytes(ct.coinbase_middle),
        coinbase_tail=bytes(ct.coinbase_tail), extranonce_size=ct.extranonce_size, coinbase_branch=br,
        tree=AuxTree(ct.tree_size, ct.merkle_nonce, ct.slot, ab), aux=tuple(aux),
    )


def template_digest(ct: Optional[pb.CheckedTemplate]) -> bytes:
    """SHA-256 of ``snp07-template-v1`` ‖ the canonical protobuf of ``ct`` (SNP-07 §Receipts): the receipt's
    ``template_digest``. A CheckedTemplate with a field of the wrong size (prev_block or a branch hash not 32 bytes,
    more than 30 of them, extranonce_size outside 4–16), an AuxCommit of the wrong shape, a chain twice, more than
    MAX_AUX_ENTRIES AuxCommits or an unknown field has none: :class:`CheckedTemplateError`."""
    _template_of_checked(ct)
    assert ct is not None
    try:
        c = canonical(ct)
    except AdjustBodyError as e:
        raise CheckedTemplateError(str(e)) from None
    return hashlib.sha256(TEMPLATE_TAG + c).digest()


def template_digest_of(t: Template) -> bytes:
    """:func:`template_digest` of :func:`checked_template_of` ``t``."""
    return template_digest(checked_template_of(t))


def refusal_disproved(rep: pb.BlockReport, c: pb.ChainResult, alg: str,
                      registry: Optional[types.Registry] = None) -> bool:
    """Whether a block report disproves the refusal its receipt signed for chain ``c`` (SNP-07 §Block report,
    P3F3-1): the report carries the template and the submission bytes; SHA-256 of the submission is the receipt's
    ``submission_digest`` and the template's digest its ``template_digest``; the submission is the canonical protobuf
    of the BlockSubmission it decodes to (:func:`read_submission`, P3F4-1: one parse for every reader), names the
    receipt's template_id and group, its token hashes to the receipt's token_digest and its header is the report's
    parent header; and the NSP's check (:func:`check_block`, steps 3–4) re-run on them, under the group's algorithm
    ``alg``, gives no refusal and clears ``c`` at the receipt's block hash and height with no reason. The digests are
    hashes: a reader calls this after the signatures; the submission is at most MAX_SUBMISSION bytes (a cheap check
    of :func:`verify_block_report`). A reader judging several claims of one report re-runs once (:func:`rerun`)."""
    chains = rerun(rep, alg, registry)
    return chains is not None and disproves(chains, c)


def rerun(rep: pb.BlockReport, alg: str, registry: Optional[types.Registry] = None) -> Optional[tuple[ChainBlock, ...]]:
    """The NSP's block check re-run on a report's evidence, once per report (P3R4-LAT-03; go-sharenote ``Rerun``):
    every chain the submission's header clears, each with its block hash, height and reason, when the template and
    the submission are the ones the receipt binds and the check gives no refusal; None otherwise (no evidence, other
    bytes, a non-canonical submission, a template without a digest, or a refusal the re-run reproduces)."""
    raw = bytes(rep.submission)
    b = rep.receipt.body
    if not raw or len(raw) > MAX_SUBMISSION or not rep.HasField("template"):
        return None
    if submission_digest_of(raw) != b.submission_digest:
        return None
    try:
        if template_digest(rep.template) != b.template_digest:
            return None
        t = _template_of_checked(rep.template)
    except CheckedTemplateError:
        return None
    m = _parse_submission(raw)  # the canonical bytes only (P3F4-1)
    if m is None:
        return None
    if (m.template_id != b.template_id or m.group != b.group
            or hashlib.sha256(m.token).digest() != b.token_digest or m.header != rep.parent.header):
        return None
    t = dataclasses.replace(t, id=bytes(m.template_id), token=bytes(m.token), announcement=m.announcement)
    bc, ref = check_block(t, alg, m, registry)
    if ref is not None:
        return None
    return bc.chains


def disproves(chains: Sequence[ChainBlock], c: pb.ChainResult) -> bool:
    """Whether a re-run's chains (:func:`rerun`) disprove the refusal signed for ``c``: ``c`` cleared at the receipt's
    block hash and height, with no reason."""
    for x in chains:
        if x.chain == c.chain:
            return x.reason == "" and x.block == c.block and x.height == c.height
    return False


def own_check(t: Template, alg: str, m: pb.BlockSubmission,
              registry: Optional[types.Registry] = None) -> tuple[tuple[ChainBlock, ...], str]:
    """The client's own run of the NSP's check (SNP-07 §Blocks steps 1, 3 and 4) on the submission ``m`` it sends for
    template ``t``: every chain the header clears, each with its block hash, height and aux reason, and the refusal
    code an honest NSP answers (``""`` none). With :func:`template_digest_of` and the digest of the bytes sent
    (:func:`submission_digest_of`) it fills a ``Submitted``. The size is that of its canonical protobuf
    (:func:`submission_bytes`); a message with an unknown field has none and is block-malformed (P3F4-1)."""
    try:
        raw = submission_bytes(m)
    except SubmissionFormError:
        return (), CODES.BLOCK_MALFORMED
    r = check_submission_size(len(raw))
    if r is not None:
        return (), r.code
    bc, ref = check_block(t, alg, m, registry)
    return bc.chains, ref.code if ref is not None else ""


def false_refusal(code: str, own: str) -> bool:
    """Whether a SubmitBlock refusal ``code`` is false for a submission whose own check (:func:`own_check`) gave
    ``own``: a request-class refusal of the submission itself (block-malformed, coinbase-mismatch, target-not-met)
    the client's own check does not reproduce."""
    if code in (CODES.BLOCK_MALFORMED, CODES.COINBASE_MISMATCH, CODES.TARGET_NOT_MET):
        return code != own
    return False


def submit_reaction_of(code: str, metadata: Optional[Mapping[str, str]], own: str) -> RefusalReaction:
    """:func:`reaction_of` for a SubmitBlock refusal given the client's own check of its submission: a false refusal
    (:func:`false_refusal`) is a fault — the endpoint is unhealthy and the resubmit rule applies — never "final for
    that submission" (P3F2-4)."""
    if false_refusal(code, own):
        return RefusalReaction(CLASS_FAULT, resubmit=True)
    return reaction_of("SubmitBlock", code, metadata)
