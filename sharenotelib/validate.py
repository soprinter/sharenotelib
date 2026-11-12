"""The SNP-01 validation union, applied to a whole Nostr event.

:func:`validate_event` dispatches a raw ``{kind, content, tags}`` event to the
right domain validator for the redesigned "proof of energy" family: Sharenote
(``1733``), Work Offer (``1734``), Accounting (``1735``), Identity (``10500``),
and Telemetry (``20500``). A forged / malformed event raises a
:class:`~sharenotelib.errors.SharenoteError`; a valid one returns cleanly.

The **core** proof (A1) is a verdict, not a boolean -- see
:func:`sharenotelib.snp01.sharenote.verify_sharenote`; this union covers the
companion kinds' shape rules plus a Sharenote's canonical-preimage check.
"""

from __future__ import annotations

from typing import Any, Mapping

from .errors import SharenoteError
from .kinds import Kind
from .snp01.sharenote import decode_sharenote_preimage
from .snp02 import validate_identity_event
from .snp03 import validate_work_offer_event
from .snp04 import validate_accounting_event
from .snp05 import validate_telemetry_event

__all__ = ["validate_event"]


def _field(event: Any, key: str, default: Any = None) -> Any:
    if isinstance(event, Mapping):
        return event.get(key, default)
    return getattr(event, key, default)


def validate_event(event: Any, *, skip_preimage_decode: bool = False) -> None:
    """Validate a SNP-01 event against the shape MUST-set for its kind.

    Raises a :class:`~sharenotelib.errors.SharenoteError` describing the first
    violation; returns cleanly for a valid event.

    For a Sharenote (``1733``) this checks that ``content`` is a canonical SNOT
    preimage; the A1 **verdict** (work + attribution + signature) is a separate,
    richer call -- see :func:`sharenotelib.snp01.sharenote.verify_sharenote` and
    :func:`sharenotelib.snp01.verify.verify_event`.
    """
    content = _field(event, "content", "") or ""
    tags = _field(event, "tags", []) or []
    kind = _field(event, "kind")

    if kind == Kind.SHARENOTE:
        if not skip_preimage_decode:
            # A generic Sharenote's content MUST be a canonical SNOT preimage; a
            # header-class share (SNP-10) carries a raw header instead and is not
            # decoded here.
            decode_sharenote_preimage(content)
        return
    if kind == Kind.WORK_OFFER:
        validate_work_offer_event(content, tags)
        return
    if kind == Kind.ACCOUNTING:
        validate_accounting_event(content, tags)
        return
    if kind == Kind.IDENTITY:
        validate_identity_event(content, tags)
        return
    if kind == Kind.TELEMETRY:
        validate_telemetry_event(content, tags)
        return
    raise SharenoteError(f"unsupported event kind: {kind!r}")
