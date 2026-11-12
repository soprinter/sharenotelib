"""Shared loader for the CANONICAL SNP-01 conformance vectors.

Prefers the canonical copy in the ``nips`` repo (``nips/vectors/*.json`` -- the
oracle that ``nips/vectors/check.py`` verifies) and falls back to the sibling copy
bundled under ``vectors/`` so the suite still runs when the ``nips`` repo is
absent. Same precedence pattern as ``test_parity.py``'s go-sharenote probe.
"""

from __future__ import annotations

import json
from pathlib import Path

_CANONICAL_DIR = Path("/u/flzpace/xgit/orgs/soprinter/nips/vectors")
_BUNDLED_DIR = Path(__file__).resolve().parent / "vectors"


def vector_path(name: str) -> Path:
    """Return the canonical vector path when present, else the bundled fallback."""
    canonical = _CANONICAL_DIR / name
    if canonical.is_file():
        return canonical
    return _BUNDLED_DIR / name


def load_vector(name: str) -> dict:
    """Load and parse a conformance vector JSON by file name."""
    with vector_path(name).open("r", encoding="utf-8") as handle:
        return json.load(handle)
