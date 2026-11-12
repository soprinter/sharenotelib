"""SNP-01 whole-event validation union (``validate_event``).

Exercises :func:`sharenotelib.validate_event` across all five redesigned "proof of
energy" kinds -- Sharenote (1733), Work Offer (1734), Accounting (1735), Identity
(10500), Telemetry (20500) -- asserting it accepts genuinely-valid events (built
from the SDK builders / canonical vectors) and rejects forged / malformed ones.

This replaces the prior old-generation validation contract (``validation_tests.json``
over kinds 35500/10520/...), which was removed with the old protocol.
"""

from __future__ import annotations

import pytest

from vector_loader import load_vector

from sharenotelib import (
    Aggregate,
    Identity,
    SharenoteError,
    TelemetryTotal,
    WorkOffer,
    build_aggregate_tags,
    build_identity_tags,
    build_telemetry_tags,
    build_work_offer_tags,
    create_identity,
    create_telemetry,
    create_work_offer,
    validate_event,
)

_SHARENOTE = load_vector("sharenote-1733.json")
_TEL = load_vector("telemetry-20500.json")


# --------------------------------------------------------------------------- #
# Positive: a valid event of each kind passes
# --------------------------------------------------------------------------- #
def test_accepts_valid_sharenote() -> None:
    validate_event({"kind": 1733, "content": _SHARENOTE["preimage_hex"], "tags": []})


def test_accepts_valid_work_offer() -> None:
    tags = build_work_offer_tags(create_work_offer(algorithm="sha256d", floor="16z00"))
    validate_event({"kind": 1734, "content": "", "tags": tags})


def test_accepts_valid_accounting_aggregate() -> None:
    tags = build_aggregate_tags(Aggregate(algorithm="sha256d", notes=["id1"], total="11z00"))
    validate_event({"kind": 1735, "content": "", "tags": tags})


def test_accepts_valid_identity() -> None:
    tags = build_identity_tags(create_identity(algorithms=["sha256d"], roles=["minter"]))
    validate_event({"kind": 10500, "content": "", "tags": tags})


def test_accepts_valid_telemetry() -> None:
    tags = build_telemetry_tags(
        create_telemetry(algorithm="sha256d", total=TelemetryTotal(rate="100"))
    )
    validate_event({"kind": 20500, "content": "", "tags": tags})


# --------------------------------------------------------------------------- #
# Negative: forged / malformed events are rejected
# --------------------------------------------------------------------------- #
def test_rejects_sharenote_with_non_preimage_content() -> None:
    # a generic Sharenote's content MUST be a canonical SNOT preimage.
    with pytest.raises(SharenoteError):
        validate_event({"kind": 1733, "content": "deadbeef", "tags": []})
    # trailing byte after the nonce (non-canonical) is rejected.
    nc = load_vector("sharenote-cli-cases.json")["cases"]["non_canonical_trailing_byte"]
    with pytest.raises(SharenoteError):
        validate_event({"kind": 1733, "content": nc["preimage_hex"], "tags": []})


def test_rejects_mutable_work_offer() -> None:
    with pytest.raises(SharenoteError):
        validate_event(
            {"kind": 1734, "content": "", "tags": [["v", "1"], ["g", "sha256d"], ["z", "16z00"], ["d", "x"]]}
        )


def test_rejects_accounting_with_nonempty_content() -> None:
    tags = build_aggregate_tags(Aggregate(algorithm="sha256d", notes=["id1"], total="11z00"))
    with pytest.raises(SharenoteError):
        validate_event({"kind": 1735, "content": "nonempty", "tags": tags})


def test_rejects_identity_with_uppercase_g() -> None:
    with pytest.raises(SharenoteError):
        validate_event({"kind": 10500, "content": "", "tags": [["v", "1"], ["g", "SHA256D"]]})


def test_rejects_telemetry_with_content() -> None:
    with pytest.raises(SharenoteError):
        validate_event({"kind": 20500, "content": "x", "tags": _TEL["event"]["tags"]})


def test_rejects_unsupported_kind() -> None:
    with pytest.raises(SharenoteError):
        validate_event({"kind": 1, "content": "", "tags": []})


def test_skip_preimage_decode_allows_header_class_share() -> None:
    # a header-class share carries a raw header, not a SNOT preimage; shape-only
    # validation can skip the preimage decode.
    hc = load_vector("header-class-tier2.json")["attributed"]
    validate_event({"kind": 1733, "content": hc["header"], "tags": []}, skip_preimage_decode=True)


def test_kind_enum_values() -> None:
    assert (int(WorkOffer.KIND), int(Identity.KIND)) == (1734, 10500)
