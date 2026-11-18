"""SNP-07 false refusals (P3F2-4, P3F2S-2; go-sharenote ``snp07/falserefusal.go``): every check of steps 3–4 is a
function of the template and the submission, both of which the client holds, so a client re-runs them on its own
submission (:func:`own_check`). A refusal its own check does not reproduce is false: a fault — the resubmit rule —
never "final for that submission"; signed in a receipt, it backs a false-refusal claim in a block report, which a
reader re-checks from the receipt's ``template_digest``, the template's parent part and the submitted coinbase (parent
refusals) or the AuxPoW (aux-root-mismatch)."""
from __future__ import annotations

import hashlib
from typing import Mapping, Optional

from .. import types
from ..snp02 import MAX_BRANCH
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._adjust import canonical, has_unknown
from ._block import REASON_AUX_ROOT_MISMATCH, ChainBlock, _check_parent, check_block, check_submission_size
from ._errors import AdjustBodyError, Snp07Error
from ._refusal import CLASS_FAULT, CODES, RefusalReaction, reaction_of
from ._template import HEADER_SIZE, MAX_EXTRANONCE, MIN_EXTRANONCE, AuxTree, Template, header_bits

__all__ = [
    "TEMPLATE_TAG",
    "TemplateParentError",
    "refusal_reason",
    "template_parent_of",
    "template_digest",
    "template_digest_of",
    "parent_passes",
    "own_check",
    "false_refusal",
    "submit_reaction_of",
]

TEMPLATE_TAG = b"snp07-template-v1"
"""Opens a template digest's input (SNP-07 §Receipts): :func:`template_digest`."""


class TemplateParentError(Snp07Error):
    """A TemplateParent with no digest: a field of the wrong size or an unknown field."""


def refusal_reason(r: str) -> bool:
    """Whether a ChainResult reason is a refusal of the submission itself — block-malformed, coinbase-mismatch (the
    parent part), aux-root-mismatch (one aux chain): the NSP's check found the block not submittable."""
    return r in (CODES.BLOCK_MALFORMED, CODES.COINBASE_MISMATCH, REASON_AUX_ROOT_MISMATCH)


def template_parent_of(t: Template) -> pb.TemplateParent:
    """The parent part of ``t`` that the NSP's step-4 check reads, as receipts digest it."""
    return pb.TemplateParent(
        chain=t.chain, height=t.height, version=t.version, prev_block=bytes(t.prev_block), time=t.time,
        bits=t.bits, version_mask=t.version_mask, coinbase_head=t.coinbase_head, coinbase_middle=t.coinbase_middle,
        coinbase_tail=t.coinbase_tail, extranonce_size=t.extranonce_size, coinbase_branch=list(t.coinbase_branch),
        tree_size=t.tree.tree_size, merkle_nonce=t.tree.merkle_nonce,
    )


def _template_of_parent(tp: Optional[pb.TemplateParent]) -> Template:
    """The Template a step-4 re-check runs on: ``tp``'s fields, no aux chain."""
    if (tp is None or has_unknown(tp) or len(tp.prev_block) != 32
            or not MIN_EXTRANONCE <= tp.extranonce_size <= MAX_EXTRANONCE):
        raise TemplateParentError("template parent part malformed (a field of the wrong size or an unknown field)")
    if len(tp.coinbase_branch) > MAX_BRANCH or any(len(h) != 32 for h in tp.coinbase_branch):
        raise TemplateParentError("template parent part: a branch of more than 30 hashes, or a hash not 32 bytes")
    return Template(
        id=b"", token=b"", announcement="", chain=tp.chain, handle=b"", height=tp.height, version=tp.version,
        prev_block=bytes(tp.prev_block), time=tp.time, bits=tp.bits, version_mask=tp.version_mask, clean=False,
        coinbase_head=bytes(tp.coinbase_head), coinbase_middle=bytes(tp.coinbase_middle),
        coinbase_tail=bytes(tp.coinbase_tail), extranonce_size=tp.extranonce_size,
        coinbase_branch=tuple(bytes(h) for h in tp.coinbase_branch), tree=AuxTree(tp.tree_size, tp.merkle_nonce, 0),
    )


def template_digest(tp: Optional[pb.TemplateParent]) -> bytes:
    """SHA-256 of ``snp07-template-v1`` ‖ the canonical protobuf of ``tp`` (SNP-07 §Receipts): the receipt's
    ``template_digest``. A part with a field of the wrong size (prev_block not 32 bytes, a branch hash not 32 bytes,
    more than 30 of them, extranonce_size outside 4–16) or an unknown field has none: :class:`TemplateParentError`."""
    _template_of_parent(tp)
    assert tp is not None
    try:
        c = canonical(tp)
    except AdjustBodyError as e:
        raise TemplateParentError(str(e)) from None
    return hashlib.sha256(TEMPLATE_TAG + c).digest()


def template_digest_of(t: Template) -> bytes:
    """:func:`template_digest` of :func:`template_parent_of` ``t``."""
    return template_digest(template_parent_of(t))


def parent_passes(tp: Optional[pb.TemplateParent], header: bytes, coinbase: bytes) -> bool:
    """Re-run step 4's parent part (SNP-07 §Blocks) on the template part ``tp``, the submitted parent header and
    coinbase with the template's branch: True when it passes — then no parent refusal (block-malformed,
    coinbase-mismatch) the receipt signed holds. A header whose bits are not the template's never passes (a step-3
    case). Raises :class:`TemplateParentError` for a part with no digest."""
    t = _template_of_parent(tp)
    if len(header) != HEADER_SIZE or header_bits(bytes(header)) != t.bits:
        return False
    return _check_parent(t, bytes(header), t.coinbase_branch, bytes(coinbase)) is None


def own_check(t: Template, alg: str, m: pb.BlockSubmission,
              registry: Optional[types.Registry] = None) -> tuple[tuple[ChainBlock, ...], str]:
    """The client's own run of the NSP's check (SNP-07 §Blocks steps 1, 3 and 4) on the submission ``m`` it sends for
    template ``t``: every chain the header clears, each with its block hash, height and aux reason, and the refusal
    code an honest NSP answers (``""`` none). With :func:`template_digest_of` it fills a ``Submitted``."""
    r = check_submission_size(m.ByteSize())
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
