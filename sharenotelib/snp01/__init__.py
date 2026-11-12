"""SNP-01 -- **Sharenote: Proof of Energy** (the core).

This package is the SNP-01 home. It bundles:

* the **Z-Arithmetic** value type and exact aggregation -- re-exported from
  :mod:`sharenotelib.arithmetic`, whose :class:`~sharenotelib.arithmetic.Sharenote`
  is the generation-independent difficulty core;
* the exact integer **label <-> target** map (the S-table, :mod:`.label`);
* the **Algorithm Registry** (:mod:`.registry`);
* the **kind-1733 proof**: the SNOT preimage codec, proof hash, and A1 verdict
  (:mod:`.sharenote`);
* NIP-01 event-id recomputation + the pluggable Schnorr hook (:mod:`.verify`).
"""

from __future__ import annotations

# Z-Arithmetic difficulty core (the implementation lives in arithmetic.py).
from ..arithmetic import (
    Estimate,
    HashrateRange,
    HashrateUnit,
    HumanHashrate,
    NoteInput,
    Plan,
    PrimaryMode,
    Reliability,
    ReliabilityLevel,
    Sharenote,
    combine,
    compare,
    difference,
    ensure_note,
    estimate,
    format_label,
    note_from_components,
    note_from_hashrate,
    note_from_label,
    note_from_zbits,
    ratio,
    resolve_difficulty,
    scale,
    target_for,
    zbits_from_target,
)
from .label import (
    SCALE_TABLE,
    TWO_256,
    label_from_difficulty,
    label_from_target,
    target_for_label_components,
    target_from_label,
)
from .registry import (
    AlgorithmEntry,
    DEFAULT_REGISTRY,
    big_endian_to_int,
    get_algorithm,
    little_endian_to_int,
    register_algorithm,
    sha256d,
)
from .sharenote import (
    SNOT_MAGIC,
    VERDICTS,
    SharenotePreimage,
    SharenoteVerdict,
    achieved_label,
    build_sharenote_tags,
    decode_sharenote_preimage,
    difficulty_from_hash,
    encode_sharenote_preimage,
    proof_hash,
    target_to_hex,
    verify_sharenote,
)
from .verify import (
    SchnorrVerifier,
    compute_event_id,
    verify_event,
    verify_event_id,
)

__all__ = [
    # Z-Arithmetic core
    "Sharenote",
    "NoteInput",
    "ensure_note",
    "combine",
    "difference",
    "scale",
    "ratio",
    "compare",
    "resolve_difficulty",
    "note_from_label",
    "note_from_zbits",
    "note_from_components",
    "note_from_hashrate",
    "format_label",
    "target_for",
    "zbits_from_target",
    "estimate",
    "Estimate",
    "Plan",
    "PrimaryMode",
    "Reliability",
    "ReliabilityLevel",
    "HashrateRange",
    "HashrateUnit",
    "HumanHashrate",
    # label <-> target (S-table)
    "TWO_256",
    "SCALE_TABLE",
    "target_for_label_components",
    "target_from_label",
    "label_from_target",
    "label_from_difficulty",
    # algorithm registry
    "AlgorithmEntry",
    "DEFAULT_REGISTRY",
    "get_algorithm",
    "register_algorithm",
    "sha256d",
    "big_endian_to_int",
    "little_endian_to_int",
    # kind-1733 proof
    "SNOT_MAGIC",
    "VERDICTS",
    "SharenotePreimage",
    "SharenoteVerdict",
    "target_to_hex",
    "encode_sharenote_preimage",
    "decode_sharenote_preimage",
    "proof_hash",
    "difficulty_from_hash",
    "verify_sharenote",
    "build_sharenote_tags",
    "achieved_label",
    # NIP-01 id + pluggable Schnorr
    "SchnorrVerifier",
    "compute_event_id",
    "verify_event_id",
    "verify_event",
]
