"""**Work Offer** -- issued work / challenge (kind ``1734``, SNP-03).

One public, **immutable** event in which an issuer publishes the work it asks for
-- the algorithm (``g``), a difficulty floor (``z``), and an optional opaque
``template``. A conforming proof is an ordinary Sharenote (``1733``) whose
committed ``binding`` **derives from the offer id** (Binding Convention), which
scopes the proof to this offer and gives **proof-of-templates**. An offer proves
nothing by itself; only the Sharenote proves work.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Mapping, Optional

from .errors import SharenoteError
from .kinds import Kind, Tags
from .snp01.label import target_from_label
from .snp01.registry import AlgorithmEntry
from .snp01.sharenote import (
    SharenoteEventLike,
    SharenoteVerdict,
    decode_sharenote_preimage,
    verify_sharenote,
)

__all__ = [
    "WorkOffer",
    "OnTemplateResult",
    "create_work_offer",
    "template_marker",
    "build_work_offer_tags",
    "parse_work_offer_tags",
    "offer_binding",
    "offer_binding_for_offer",
    "validate_work_offer_event",
    "check_on_template",
]

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TEMPLATE_MARKER_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass
class WorkOffer:
    """A Work Offer (kind 1734). ``content`` is the template payload or prose."""

    KIND = Kind.WORK_OFFER

    version: str = "1"
    #: The required PoW function (``g``), a lowercase registry id.
    algorithm: str = ""
    #: The floor label ``NNzcc`` (lowercase) a conforming target MUST clear (``z``).
    floor: str = ""
    #: The ``template`` marker ``sha256:<hex>`` -- present iff ``content`` is a
    #: foldable template a conforming proof folds into its binding; empty iff
    #: ``content`` is prose and the binding is the bare offer id.
    template: str = ""
    #: Advisory expiry, decimal Unix seconds (``expires``), or empty.
    expires: str = ""
    #: The offer body: the opaque template, a human description, or empty.
    content: str = ""


def create_work_offer(**partial) -> WorkOffer:
    """Create a :class:`WorkOffer`, filling defaults for omitted fields."""
    offer = WorkOffer()
    for key, value in partial.items():
        setattr(offer, key, value)
    return offer


def template_marker(content) -> str:
    """The ``sha256:<hex>`` template marker for a template payload (its byte digest)."""
    data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def build_work_offer_tags(offer: WorkOffer) -> Tags:
    """Encode a :class:`WorkOffer` as kind-1734 tags.

    ``["v",...]``, ``["g",...]``, ``["z",...]``, an optional ``["template",
    "sha256:<hex>"]`` marker, and an optional ``["expires",...]``. The ``content``
    body is carried on the event, not in a tag. Raises when ``algorithm`` or
    ``floor`` is empty.
    """
    if not offer.algorithm:
        raise SharenoteError("work offer requires an algorithm (g)")
    if not offer.floor:
        raise SharenoteError("work offer requires a floor label (z)")
    tags: Tags = [
        ["v", offer.version or "1"],
        ["g", offer.algorithm.lower()],
        ["z", offer.floor.lower()],
    ]
    if offer.template:
        tags.append(["template", offer.template])
    if offer.expires:
        tags.append(["expires", offer.expires])
    return tags


def parse_work_offer_tags(tags: Tags, content: str = "") -> WorkOffer:
    """Decode kind-1734 tags into a :class:`WorkOffer` (``content`` set by caller).

    Reads the first ``g``/``z``/``template``/``expires``.
    """
    offer = create_work_offer(version="", content=content)
    for tag in tags:
        if len(tag) < 2:
            continue
        key, value = tag[0], tag[1]
        if key == "v":
            if not offer.version:
                offer.version = value
        elif key == "g" and not offer.algorithm:
            offer.algorithm = value.lower()
        elif key == "z" and not offer.floor:
            offer.floor = value.lower()
        elif key == "template" and not offer.template:
            offer.template = value
        elif key == "expires" and not offer.expires:
            offer.expires = value
    if not offer.version:
        offer.version = "1"
    return offer


def _u16be(n: int) -> bytes:
    return bytes([(n >> 8) & 0xFF, n & 0xFF])


def offer_binding(
    offer_id: str,
    template_bytes: Optional[bytes] = None,
    sub: Optional[bytes] = None,
) -> str:
    """Derive a conforming proof's 32-byte ``binding`` from an offer.

    (Binding Convention):

    * no template: ``binding = offer_id`` (the raw 32-byte id);
    * with a template: ``binding = SHA256(offer_id || template)``;
    * with a per-worker ``sub``: ``binding = SHA256(offer_id || template ||
      u16_be(len sub) || sub)``.

    Returns lowercase hex. ``offer_id`` MUST be a 32-byte hex id.
    """
    clean = offer_id.strip().lower()
    if not _HEX64_RE.match(clean):
        raise SharenoteError("offer id must be a 32-byte hex event id")
    id_bytes = bytes.fromhex(clean)
    if template_bytes is None:
        return id_bytes.hex()
    buf = id_bytes + template_bytes
    if sub is not None:
        buf += _u16be(len(sub)) + sub
    return hashlib.sha256(buf).hexdigest()


def offer_binding_for_offer(offer_id: str, offer: WorkOffer) -> str:
    """The binding a conforming proof commits for a given offer.

    Decides the fold by the offer's ``template`` **marker** (not by inspecting
    ``content``): with a marker the UTF-8 ``content`` bytes are folded, otherwise
    the binding is the bare offer id.
    """
    if offer.template:
        return offer_binding(offer_id, offer.content.encode("utf-8"))
    return offer_binding(offer_id)


def validate_work_offer_event(content: str, tags: Tags) -> None:
    """Validate a Work Offer (kind 1734) event (SNP-03 V1).

    **Exactly one** ``g`` and ``z``; it MUST be **immutable** (no ``d`` tag); at
    most one ``template``/``expires``; and a ``template`` marker MUST be
    ``sha256:<64-hex>``. Raises on the first violation.
    """
    v_count = g_count = z_count = template_count = expires_count = 0
    for tag in tags:
        if not tag:
            continue
        if tag[0] == "v":
            v_count += 1
        elif tag[0] == "g":
            g_count += 1
        elif tag[0] == "z":
            z_count += 1
        elif tag[0] == "d":
            raise SharenoteError("work offer MUST be immutable -- no d tag (V1)")
        elif tag[0] == "template":
            template_count += 1
            if not _TEMPLATE_MARKER_RE.match(tag[1] if len(tag) >= 2 else ""):
                raise SharenoteError(
                    "work offer template marker must be sha256:<64-hex> (V1)"
                )
        elif tag[0] == "expires":
            expires_count += 1
    if v_count != 1:
        raise SharenoteError("work offer requires exactly one v tag (V1)")
    if g_count != 1:
        raise SharenoteError("work offer requires exactly one g tag (V1)")
    if z_count != 1:
        raise SharenoteError("work offer requires exactly one z tag (V1)")
    if template_count > 1:
        raise SharenoteError("work offer allows at most one template (V1)")
    if expires_count > 1:
        raise SharenoteError("work offer allows at most one expires (V1)")


@dataclass(frozen=True)
class OnTemplateResult:
    """The proof-of-templates result for a share against a published offer."""

    #: ``V2 and V3 and V4 and V5`` -- the proof is on-template for this offer.
    on_template: bool
    #: The share's A1 verdict (attribution is reported alongside, V6).
    verdict: SharenoteVerdict
    #: V2: the committed algorithm equals the offer's ``g``.
    algorithm_match: bool
    #: V3: ``to_int(H) <= to_int(declared target)`` -- valid energy.
    work_cleared: bool
    #: V4: the declared target clears the offer's ``z`` floor.
    floor_cleared: bool
    #: V5: the committed binding reproduces ``offer_binding`` over this offer.
    binding_match: bool


def check_on_template(
    share: SharenoteEventLike,
    offer: WorkOffer,
    offer_id: str,
    registry: Optional[Mapping[str, AlgorithmEntry]] = None,
) -> OnTemplateResult:
    """Run **proof-of-templates** (SNP-03 V2-V5) for a generic Sharenote.

    Against a published offer and its 32-byte ``offer_id``: recompute ``H``; check
    the committed algorithm equals the offer's ``g``; ``to_int(H) <= declared
    target``; the declared target clears the ``z`` floor; and the committed binding
    reproduces ``offer_binding``. Attribution (V6) is carried in the returned
    ``verdict``.
    """
    verdict = verify_sharenote(share, registry)
    algorithm_match = False
    floor_cleared = False
    binding_match = False
    try:
        pre = decode_sharenote_preimage(str(_share_content(share)))
        algorithm_match = pre.algorithm == offer.algorithm.lower()
        declared_target = int(pre.target, 16)
        floor_cleared = declared_target <= target_from_label(offer.floor)
        binding_match = pre.binding == offer_binding_for_offer(offer_id, offer)
    except SharenoteError:
        # A non-generic / malformed preimage is simply not on-template here.
        pass
    work_cleared = verdict.valid_energy is True
    return OnTemplateResult(
        on_template=algorithm_match and work_cleared and floor_cleared and binding_match,
        verdict=verdict,
        algorithm_match=algorithm_match,
        work_cleared=work_cleared,
        floor_cleared=floor_cleared,
        binding_match=binding_match,
    )


def _share_content(share: SharenoteEventLike) -> str:
    if isinstance(share, Mapping):
        return share.get("content", "")
    return getattr(share, "content", "")
