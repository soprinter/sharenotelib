"""SNP-02 Identity (kind 10500) conformance + unit tests.

Drives the CANONICAL ``snp02-identity.json`` vector: ``#g`` discovery, the
per-share A1 verdict, and COMPUTED standing (dedup-by-H, one-algorithm D-sum,
never read from the Identity event). Plus unit coverage of the role-neutral
build / parse / validate round-trip.
"""

from __future__ import annotations

import json

import pytest

from vector_loader import load_vector

from sharenotelib import (
    Identity,
    IdentityAddr,
    IdentityEndpoint,
    IdentityProfile,
    Kind,
    SharenoteError,
    build_identity_content,
    build_identity_tags,
    compute_standing,
    create_identity,
    create_miner_identity,
    create_pool_identity,
    discovery_filter,
    identity_works_algorithm,
    parse_identity_content,
    parse_identity_tags,
    validate_identity_event,
    verify_sharenote,
)

_IDV = load_vector("snp02-identity.json")


def _share_event(share: dict) -> dict:
    content = share.get("preimage_hex", share.get("content_hex", ""))
    return {"pubkey": share["signer"], "content": content, "tags": [["g", share["g"]]]}


# --------------------------------------------------------------------------- #
# Vector-driven: discovery, per-share verdict, computed standing
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("disc", _IDV["discovery"], ids=[d["filter_g"] for d in _IDV["discovery"]])
def test_discovery_by_g(disc: dict) -> None:
    got = sorted(
        e["pubkey"]
        for e in _IDV["identities"]
        if any(t[0] == "g" and t[1] == disc["filter_g"] for t in e["tags"])
    )
    assert got == sorted(disc["expect_pubkeys"])
    # discovery_filter builds the relay-native #g filter.
    f = discovery_filter([disc["filter_g"]])
    assert f == {"kinds": [10500], "#g": [disc["filter_g"]]}


@pytest.mark.parametrize("share", _IDV["shares"], ids=[s["note"] for s in _IDV["shares"]])
def test_per_share_verdict_and_hash(share: dict) -> None:
    verdict = verify_sharenote(_share_event(share))
    assert verdict.H == share["H_hex"]
    assert verdict.verdict == share["expect"]


@pytest.mark.parametrize("pubkey", list(_IDV["expected_standing"]), ids=lambda p: p[:8])
def test_computed_standing(pubkey: str) -> None:
    algorithm = _IDV["standing_algorithm"]
    shares = [_share_event(s) for s in _IDV["shares"] if s["signer"] == pubkey]
    standing = compute_standing(shares, algorithm)
    expected = _IDV["expected_standing"][pubkey][algorithm]
    assert standing.n == expected["n"]
    assert standing.d_sum == int(expected["d_sum"])
    assert standing.label == expected["label"]


def test_standing_ignores_other_algorithm_unattributed_and_rejects() -> None:
    # pubkey A has: 3 distinct ATTRIBUTED sha256d (one a dup), 1 scrypt-1024, 1
    # Tier-1 UNATTRIBUTED header, 1 wrong-identity REJECT -- only the 3 count.
    pk_a = _IDV["pubkeys"]["A"]
    shares = [_share_event(s) for s in _IDV["shares"] if s["signer"] == pk_a]
    standing = compute_standing(shares, "sha256d")
    assert standing.n == 3
    # an empty set / zero D projects to "0z00".
    assert compute_standing([], "sha256d").label == "0z00"


# --------------------------------------------------------------------------- #
# Build / parse / validate unit tests
# --------------------------------------------------------------------------- #
def test_kind() -> None:
    assert Identity.KIND == 10500 == Kind.IDENTITY


def test_build_and_parse_round_trip() -> None:
    identity = create_identity(
        algorithms=["SHA256D", "scrypt-1024"],
        roles=["minter"],
        endpoints=[IdentityEndpoint("wss://a.example", "relay")],
        addrs=[IdentityAddr("21", "fc1qa0demo0addr")],
        profile=IdentityProfile(name="Alice", about="test"),
    )
    tags = build_identity_tags(identity)
    assert ["g", "sha256d"] in tags  # lowercased
    assert ["g", "scrypt-1024"] in tags
    assert ["endpoint", "wss://a.example", "relay"] in tags
    assert ["addr", "21", "fc1qa0demo0addr"] in tags

    parsed = parse_identity_tags(tags)
    assert parsed.algorithms == ["sha256d", "scrypt-1024"]
    assert parsed.roles == ["minter"]
    assert parsed.endpoints[0].uri == "wss://a.example"
    assert parsed.addrs[0].system == "21"

    content = build_identity_content(identity)
    assert json.loads(content) == {"name": "Alice", "about": "test"}
    parse_identity_content(content, parsed)
    assert parsed.profile.name == "Alice"
    assert identity_works_algorithm(parsed, "sha256d")
    assert not identity_works_algorithm(parsed, "scrypt-2048")


def test_build_identity_content_empty_profile_is_blank() -> None:
    assert build_identity_content(create_identity()) == ""


def test_role_flavoured_creators_default_roles() -> None:
    assert create_miner_identity().roles == ["minter"]
    assert create_pool_identity().roles == ["issuer"]
    # an explicit role is respected.
    assert create_miner_identity(roles=["watchtower"]).roles == ["watchtower"]


def test_parse_matches_vector_identity_tags() -> None:
    entry = next(e for e in _IDV["identities"] if e["pubkey"] == _IDV["pubkeys"]["A"])
    parsed = parse_identity_tags(entry["tags"])
    assert parsed.version == "1"
    assert parsed.algorithms == ["sha256d", "scrypt-1024"]
    assert parsed.roles == ["minter"]
    assert parsed.addrs[0].system == "21"


def test_validate_identity_event() -> None:
    entry = next(e for e in _IDV["identities"] if e["pubkey"] == _IDV["pubkeys"]["A"])
    validate_identity_event("", entry["tags"])  # must not raise
    validate_identity_event('{"name":"x"}', entry["tags"])
    # exactly one v tag required.
    with pytest.raises(SharenoteError):
        validate_identity_event("", [["g", "sha256d"]])
    with pytest.raises(SharenoteError):
        validate_identity_event("", [["v", "1"], ["v", "2"], ["g", "sha256d"]])
    # g must be lowercase.
    with pytest.raises(SharenoteError):
        validate_identity_event("", [["v", "1"], ["g", "SHA256D"]])
    # addr system must be decimal.
    with pytest.raises(SharenoteError):
        validate_identity_event("", [["v", "1"], ["addr", "0x15", "a"]])
    # content, when present, must be valid JSON.
    with pytest.raises(SharenoteError):
        validate_identity_event("{not json", [["v", "1"]])
    # an unknown tag is ignored, never a rejection.
    validate_identity_event("", [["v", "1"], ["future", "x"]])
