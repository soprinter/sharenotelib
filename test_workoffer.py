"""SNP-03 Work Offer (kind 1734) conformance + unit tests.

Drives the CANONICAL ``work-offer.json`` vector: the binding derivation (bare
offer id and template-folded), proof-of-templates V2-V6, and the off-template
reject. Plus unit coverage of build / parse / validate.
"""

from __future__ import annotations

import pytest

from vector_loader import load_vector

from sharenotelib import (
    Kind,
    SharenoteError,
    WorkOffer,
    build_work_offer_tags,
    check_on_template,
    create_work_offer,
    offer_binding,
    offer_binding_for_offer,
    parse_work_offer_tags,
    proof_hash,
    template_marker,
    validate_work_offer_event,
)

_WO = load_vector("work-offer.json")


@pytest.mark.parametrize("case", _WO["cases"], ids=[c["name"] for c in _WO["cases"]])
def test_proof_of_templates(case: dict) -> None:
    offer = parse_work_offer_tags(case["offer"]["tags"], case["offer"]["content"])
    assert offer.algorithm == case["algorithm"]
    assert offer.floor == case["floor"]

    # binding derivation reproduces the vector.
    assert offer_binding_for_offer(case["offer_id"], offer) == case["binding_hex"]

    # proof hash recompute.
    assert proof_hash(case["share_preimage_hex"], "sha256d") == case["proof_hash_hex"]

    result = check_on_template(case["share"], offer, case["offer_id"])
    assert result.on_template is case["on_template"] is True
    assert result.algorithm_match is True  # V2
    assert result.work_cleared is True  # V3
    assert result.floor_cleared is True  # V4
    assert result.binding_match is True  # V5
    assert result.verdict.verdict == case["verdict"] == "ATTRIBUTED"  # V6


def test_binding_rules() -> None:
    folded = next(c for c in _WO["cases"] if c["name"] == "template-folded")
    bare = next(c for c in _WO["cases"] if c["name"] == "bare")

    # bare: binding == offer_id (raw 32 bytes).
    assert offer_binding(bare["offer_id"]) == bare["offer_id"]
    # template-folded: binding == sha256(offer_id || template).
    tmpl = folded["offer"]["content"].encode()
    assert offer_binding(folded["offer_id"], tmpl) == folded["binding_hex"]

    # the template marker's PRESENCE decides the fold, independent of content.
    offer_folded = parse_work_offer_tags(folded["offer"]["tags"], folded["offer"]["content"])
    offer_bare = parse_work_offer_tags(bare["offer"]["tags"], bare["offer"]["content"])
    assert offer_folded.template != ""
    assert offer_bare.template == ""

    # off-template: the folded share's binding does NOT match the wrong (bare) offer.
    assert offer_binding_for_offer(bare["offer_id"], offer_bare) != folded["binding_hex"]


def test_off_template_against_wrong_offer() -> None:
    folded = next(c for c in _WO["cases"] if c["name"] == "template-folded")
    bare = next(c for c in _WO["cases"] if c["name"] == "bare")
    bare_offer = parse_work_offer_tags(bare["offer"]["tags"], bare["offer"]["content"])
    # the template-folded share checked against the bare offer is NOT on-template
    # (binding mismatch), though the share itself remains ATTRIBUTED.
    result = check_on_template(folded["share"], bare_offer, bare["offer_id"])
    assert result.binding_match is False
    assert result.on_template is False
    assert result.verdict.verdict == "ATTRIBUTED"


def test_template_marker() -> None:
    folded = next(c for c in _WO["cases"] if c["name"] == "template-folded")
    marker = next(t[1] for t in folded["offer"]["tags"] if t[0] == "template")
    assert template_marker(folded["offer"]["content"]) == marker


# --------------------------------------------------------------------------- #
# Build / parse / validate unit tests
# --------------------------------------------------------------------------- #
def test_kind() -> None:
    assert WorkOffer.KIND == 1734 == Kind.WORK_OFFER


def test_build_offer_tags_and_errors() -> None:
    offer = create_work_offer(algorithm="SHA256D", floor="16Z00", expires="1760000000")
    tags = build_work_offer_tags(offer)
    assert ["g", "sha256d"] in tags
    assert ["z", "16z00"] in tags
    assert ["expires", "1760000000"] in tags
    with pytest.raises(SharenoteError):
        build_work_offer_tags(create_work_offer(floor="16z00"))  # no algorithm
    with pytest.raises(SharenoteError):
        build_work_offer_tags(create_work_offer(algorithm="sha256d"))  # no floor


def test_validate_work_offer_event() -> None:
    folded = next(c for c in _WO["cases"] if c["name"] == "template-folded")
    validate_work_offer_event(folded["offer"]["content"], folded["offer"]["tags"])
    # immutable: a d tag is forbidden.
    with pytest.raises(SharenoteError):
        validate_work_offer_event("", [["v", "1"], ["g", "sha256d"], ["z", "16z00"], ["d", "x"]])
    # exactly one g and z.
    with pytest.raises(SharenoteError):
        validate_work_offer_event("", [["v", "1"], ["z", "16z00"]])
    # template marker must be sha256:<64-hex>.
    with pytest.raises(SharenoteError):
        validate_work_offer_event(
            "", [["v", "1"], ["g", "sha256d"], ["z", "16z00"], ["template", "md5:abc"]]
        )


def test_offer_binding_rejects_bad_id() -> None:
    with pytest.raises(SharenoteError):
        offer_binding("deadbeef")  # not 32 bytes
