"""The SDK's exception root. Every module raises a subclass, so callers can catch :class:`SharenoteError`."""
from __future__ import annotations

__all__ = ["SharenoteError"]


class SharenoteError(ValueError):
    """Base class of every error the SDK raises for invalid input."""
