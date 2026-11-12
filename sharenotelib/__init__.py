"""sharenotelib -- the reference Python SDK for the Sharenote protocol (SNP-01:
Proof of Energy).

The public API is organised around three domains, laid out as per-SNP modules:

* **Z-Arithmetic** (:mod:`sharenotelib.snp01`, implemented in
  :mod:`sharenotelib.arithmetic`): the exact difficulty core -- the
  :class:`Sharenote` value type, exact :class:`~fractions.Fraction` aggregation
  (:func:`combine`), targets, ``nBits``, the exact integer ``label <-> target``
  S-table map, and the hashrate / probability / planning helpers.
* **Events** -- typed builders, parsers, and validators for the redesigned
  SNP-01 kinds: the core **Sharenote** (``1733``, :mod:`~sharenotelib.snp01`)
  with its SNOT preimage codec and A1 verdict, **Work Offer** (``1734``,
  :mod:`~sharenotelib.snp03`), **Accounting** (``1735``,
  :mod:`~sharenotelib.snp04`), **Identity** (``10500``,
  :mod:`~sharenotelib.snp02`), and **Telemetry** (``20500``,
  :mod:`~sharenotelib.snp05`), plus a pluggable Schnorr :func:`verify_event`.
* **Identity & standing** (:mod:`sharenotelib.snp02`): the role-neutral
  ``10500`` profile and the computed-standing arithmetic
  (:func:`compute_standing`).

Everything below is re-exported flat from the top-level package. The SDK carries
**zero runtime dependencies**; BIP-340 Schnorr verification is a pluggable hook
(see :func:`verify_event` / :func:`verify_event_id`).
"""

from __future__ import annotations

from .__about__ import __version__
from .errors import InvalidEvent, InvalidLabel, SharenoteError
from .kinds import Kind, Tags, is_32_byte_hex, is_hex, parse_int

# Z-Arithmetic difficulty core (implemented in arithmetic.py; SNP-01 is its home).
from .arithmetic import (
    MAX_CENTS,
    MIN_CENTS,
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
    difficulty_float,
    difficulty_from_zbits,
    ensure_note,
    estimate,
    estimate_many,
    expected_hashes,
    expected_hashes_from_zbits,
    format_label,
    format_probability_display,
    format_zbits_label,
    hashrate_range,
    human_hashrate,
    max_zbits_for_hashrate,
    note_from_centibits,
    note_from_components,
    note_from_hashrate,
    note_from_label,
    note_from_nbits,
    note_from_zbits,
    note_to_nbits,
    parse_hashrate,
    plan_from_hashrate,
    probability_from_zbits,
    probability_per_hash,
    ratio,
    reliability_levels,
    required_hashrate,
    required_hashrate_mean,
    required_hashrate_quantile,
    resolve_difficulty,
    scale,
    target_for,
    zbits_from_components,
    zbits_from_difficulty,
    zbits_from_target,
)

# SNP-01 core proof (kind 1733): label <-> target S-table, algorithm registry,
# SNOT preimage codec + A1 verdict, NIP-01 id + pluggable Schnorr.
from .snp01 import (
    SCALE_TABLE,
    SNOT_MAGIC,
    TWO_256,
    VERDICTS,
    AlgorithmEntry,
    DEFAULT_REGISTRY,
    SchnorrVerifier,
    SharenotePreimage,
    SharenoteVerdict,
    achieved_label,
    big_endian_to_int,
    build_sharenote_tags,
    compute_event_id,
    decode_sharenote_preimage,
    difficulty_from_hash,
    encode_sharenote_preimage,
    get_algorithm,
    label_from_difficulty,
    label_from_target,
    little_endian_to_int,
    proof_hash,
    register_algorithm,
    sha256d,
    target_for_label_components,
    target_from_label,
    target_to_hex,
    verify_event,
    verify_event_id,
    verify_sharenote,
)

# SNP-02 Identity (kind 10500) + computed standing.
from .snp02 import (
    Identity,
    IdentityAddr,
    IdentityEndpoint,
    IdentityProfile,
    StandingResult,
    build_identity_content,
    build_identity_tags,
    compute_standing,
    create_identity,
    create_identity_profile,
    create_miner_identity,
    create_pool_identity,
    discovery_filter,
    identity_works_algorithm,
    parse_identity_content,
    parse_identity_tags,
    validate_identity_event,
)

# SNP-03 Work Offer (kind 1734).
from .snp03 import (
    OnTemplateResult,
    WorkOffer,
    build_work_offer_tags,
    check_on_template,
    create_work_offer,
    offer_binding,
    offer_binding_for_offer,
    parse_work_offer_tags,
    template_marker,
    validate_work_offer_event,
)

# SNP-04 Accounting (kind 1735): aggregate / split / payout.
from .snp04 import (
    Aggregate,
    AggregateResult,
    Payout,
    Settle,
    Slice,
    SliceHashes,
    Split,
    accounting_type,
    aggregate_difficulty,
    allocate_split,
    build_aggregate_tags,
    build_payout_tags,
    build_split_tags,
    create_aggregate,
    create_payout,
    create_split,
    note_weight,
    parse_accounting_tags,
    split_reconciles,
    validate_accounting_event,
)

# SNP-05 Telemetry (kind 20500).
from .snp05 import (
    Telemetry,
    TelemetryTotal,
    TelemetryUnit,
    build_telemetry_tags,
    create_telemetry,
    create_telemetry_unit,
    effective_total_rate,
    parse_telemetry_tags,
    validate_telemetry_event,
)

# The whole-event validation union.
from .validate import validate_event

__all__ = [
    "__version__",
    # errors
    "SharenoteError",
    "InvalidLabel",
    "InvalidEvent",
    # kinds & shared helpers
    "Kind",
    "Tags",
    "is_hex",
    "is_32_byte_hex",
    "parse_int",
    # --- SNP-01 Z-Arithmetic: value type & coercion ---
    "Sharenote",
    "NoteInput",
    "ensure_note",
    "note_from_zbits",
    "note_from_label",
    "note_from_components",
    "note_from_centibits",
    # labels & components
    "format_label",
    "format_zbits_label",
    "zbits_from_components",
    "MIN_CENTS",
    "MAX_CENTS",
    # difficulty (exact + display)
    "resolve_difficulty",
    "difficulty_float",
    "difficulty_from_zbits",
    "zbits_from_difficulty",
    # exact arithmetic
    "combine",
    "difference",
    "scale",
    "ratio",
    "compare",
    # probability
    "probability_per_hash",
    "probability_from_zbits",
    "expected_hashes",
    "expected_hashes_from_zbits",
    "format_probability_display",
    # hashrate planning
    "required_hashrate",
    "required_hashrate_mean",
    "required_hashrate_quantile",
    "max_zbits_for_hashrate",
    "note_from_hashrate",
    "hashrate_range",
    "HashrateRange",
    # reliability
    "Reliability",
    "ReliabilityLevel",
    "reliability_levels",
    # estimates & plans
    "PrimaryMode",
    "Estimate",
    "estimate",
    "estimate_many",
    "Plan",
    "plan_from_hashrate",
    # targets & interop
    "target_for",
    "zbits_from_target",
    "note_from_nbits",
    "note_to_nbits",
    # hashrate formatting
    "parse_hashrate",
    "human_hashrate",
    "HumanHashrate",
    "HashrateUnit",
    # --- SNP-01 exact label <-> target map (S-table) ---
    "TWO_256",
    "SCALE_TABLE",
    "target_for_label_components",
    "target_from_label",
    "label_from_target",
    "label_from_difficulty",
    # --- SNP-01 algorithm registry ---
    "AlgorithmEntry",
    "DEFAULT_REGISTRY",
    "get_algorithm",
    "register_algorithm",
    "sha256d",
    "big_endian_to_int",
    "little_endian_to_int",
    # --- SNP-01 core proof (kind 1733) ---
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
    # --- NIP-01 id + pluggable Schnorr ---
    "SchnorrVerifier",
    "compute_event_id",
    "verify_event_id",
    "verify_event",
    # --- SNP-02 Identity (kind 10500) + standing ---
    "Identity",
    "IdentityEndpoint",
    "IdentityAddr",
    "IdentityProfile",
    "StandingResult",
    "create_identity",
    "create_identity_profile",
    "create_miner_identity",
    "create_pool_identity",
    "build_identity_tags",
    "build_identity_content",
    "parse_identity_tags",
    "parse_identity_content",
    "validate_identity_event",
    "identity_works_algorithm",
    "discovery_filter",
    "compute_standing",
    # --- SNP-03 Work Offer (kind 1734) ---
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
    # --- SNP-04 Accounting (kind 1735) ---
    "Aggregate",
    "Slice",
    "Split",
    "Settle",
    "Payout",
    "SliceHashes",
    "AggregateResult",
    "create_aggregate",
    "create_split",
    "create_payout",
    "build_aggregate_tags",
    "build_split_tags",
    "build_payout_tags",
    "accounting_type",
    "parse_accounting_tags",
    "note_weight",
    "allocate_split",
    "aggregate_difficulty",
    "split_reconciles",
    "validate_accounting_event",
    # --- SNP-05 Telemetry (kind 20500) ---
    "Telemetry",
    "TelemetryUnit",
    "TelemetryTotal",
    "create_telemetry",
    "create_telemetry_unit",
    "build_telemetry_tags",
    "parse_telemetry_tags",
    "effective_total_rate",
    "validate_telemetry_event",
    # --- whole-event validation union ---
    "validate_event",
]
