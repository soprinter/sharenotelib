"""SNP-01 event kinds and shared Nostr-event helpers.

The redesigned "proof of energy" family (SNP-01 Event Kinds) spans three NIP-01
ranges: **Sharenote** (``1733``), **Work Offer** (``1734``), **Accounting**
(``1735``) are regular/immutable events; **Identity** (``10500``) is replaceable;
**Telemetry** (``20500``) is ephemeral. :class:`Kind` is the single source of
truth for those kind numbers; the per-SNP modules reference it through their
``KIND`` class attribute.

These replace the prior mining-specific kinds (``10520``/``10521`` -> ``10500``;
``355xx`` -> ``1735``; ``35502`` -> ``20500``; ``35510`` -> the ``1733`` SNOT
proof; ``35515`` dropped), which have been removed.
"""

from __future__ import annotations

import re
from enum import IntEnum
from typing import Any, List, Mapping

from .errors import InvalidEvent

_HEX_RE = re.compile(r"[0-9a-fA-F]+")

__all__ = ["Kind", "Tags", "tags_for_kind", "is_hex", "is_32_byte_hex", "parse_int"]

#: A Nostr tag set: a list of string lists, as it appears on an event.
Tags = List[List[str]]


def is_hex(value: str) -> bool:
    """Report whether ``value`` is a non-empty, even-length hex string.

    Mirrors Go's ``hex.DecodeString`` acceptance (and the JS/Python SDKs): an
    empty string, an odd number of digits, or a non-hex character all fail, so
    chain IDs such as ``"15"``/``"2a"`` pass while ``"xz"`` does not (SNP-01
    A5/A16).
    """
    if not isinstance(value, str) or not value or len(value) % 2 != 0:
        return False
    # A regex (not bytes.fromhex, which silently ignores ASCII whitespace) so a
    # value like "1 5" is rejected, matching Go's hex.DecodeString exactly.
    return _HEX_RE.fullmatch(value) is not None


def is_32_byte_hex(value: str) -> bool:
    """Report whether ``value`` is exactly 64 hex characters (a 32-byte key)."""
    return isinstance(value, str) and len(value) == 64 and is_hex(value)


def parse_int(value: Any, field: str) -> int:
    """Parse a tag value into an ``int``, raising :class:`InvalidEvent` if malformed.

    Tag values arrive as strings off the wire; a non-numeric one is a structural
    event error, so this raises :class:`~sharenotelib.errors.InvalidEvent` rather
    than letting a bare :class:`ValueError` escape a ``from_tags`` parser.
    """
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise InvalidEvent(f"{field} must be an integer, got {value!r}") from exc


class Kind(IntEnum):
    """The SNP-01 Nostr event kinds.

    Members compare equal to their plain ``int`` value, so they can be used
    anywhere a kind number is expected (``event["kind"] == Kind.SHARENOTE``).
    """

    #: The core proof of energy -- a SNOT preimage (regular, immutable). SNP-01.
    SHARENOTE = 1733
    #: Issued work / challenge / template (regular, immutable). SNP-03.
    WORK_OFFER = 1734
    #: Aggregate / split / payout receipts (regular, immutable). SNP-04.
    ACCOUNTING = 1735
    #: Role-neutral identity & discovery profile (replaceable). SNP-02.
    IDENTITY = 10500
    #: Live work-rate gauge; advisory, never retained (ephemeral). SNP-05.
    TELEMETRY = 20500


def tags_for_kind(event: Mapping[str, Any], *expected: int) -> Tags:
    """Validate ``event['kind']`` and return the event's tags.

    ``expected`` is one or more acceptable kind numbers. Raises
    :class:`~sharenotelib.errors.InvalidEvent` if the event's kind is not one of
    them, or if ``tags`` is present but not a list.
    """
    kind = event.get("kind")
    if kind not in expected:
        allowed = ", ".join(str(int(k)) for k in expected)
        raise InvalidEvent(f"expected event kind in ({allowed}), got {kind!r}")
    tags = event.get("tags")
    if tags is None:
        return []
    if not isinstance(tags, list):
        raise InvalidEvent("event 'tags' must be a list of string lists")
    return tags
