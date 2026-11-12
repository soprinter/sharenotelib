"""SNP-01 core proof (kind 1733) conformance + unit tests.

Drives the CANONICAL vectors ``sharenote-1733.json``, ``sharenote-cli-cases.json``,
``header-class-tier2.json``, ``scale-table.json`` and ``label-target.json`` (the
oracle ``nips/vectors/check.py`` verifies), asserting this SDK reproduces the SNOT
preimage, the proof hash ``H``, the achieved label, the exact ``label <-> target``
S-table map, the A1 verdict (ATTRIBUTED / UNATTRIBUTED / REJECT / SKIP), and the
SNP-10 Tier-2 inclusion proof -- byte-for-byte.
"""

from __future__ import annotations

import pytest

from vector_loader import load_vector

from sharenotelib import (
    SCALE_TABLE,
    SharenoteError,
    achieved_label,
    compute_event_id,
    decode_sharenote_preimage,
    difficulty_from_hash,
    encode_sharenote_preimage,
    label_from_difficulty,
    label_from_target,
    proof_hash,
    register_algorithm,
    target_from_label,
    target_to_hex,
    verify_event,
    verify_event_id,
    verify_sharenote,
)
from sharenotelib.snp01.registry import AlgorithmEntry, get_algorithm, sha256d


# --------------------------------------------------------------------------- #
# scale-table.json + label-target.json: the exact integer S-table map
# --------------------------------------------------------------------------- #
def test_scale_table_matches_vector() -> None:
    st = load_vector("scale-table.json")
    assert list(SCALE_TABLE) == st["S"]
    assert len(SCALE_TABLE) == 100
    assert SCALE_TABLE[0] == 1 << 48


def test_label_target_bijection() -> None:
    lt = load_vector("label-target.json")
    for pair in lt["pairs"]:
        target = int(pair["target_hex"], 16)
        assert target_from_label(pair["label"]) == target, pair["label"]
        assert label_from_target(target) == pair["label"], pair["label"]


def test_label_target_full_lattice_round_trip() -> None:
    lt = load_vector("label-target.json")
    for z in range(1, lt["z_max"] + 1):
        for cc in range(100):
            target = target_from_label(f"{z}z{cc:02d}")
            assert label_from_target(target) == f"{z}z{cc:02d}"


def test_label_from_difficulty_and_target_range() -> None:
    # 2**256 / D effective-target projection (SNP-02 standing / SNP-04 total).
    assert label_from_difficulty(31013) == label_from_target((1 << 256) // 31013) == "14z92"
    assert label_from_difficulty(2) == label_from_target(1 << 255)
    with pytest.raises(SharenoteError):
        label_from_difficulty(0)
    with pytest.raises(SharenoteError):
        label_from_target(0)
    with pytest.raises(SharenoteError):
        label_from_target(1 << 256)


# --------------------------------------------------------------------------- #
# sharenote-1733.json: preimage -> H -> label, ATTRIBUTED, wrong-identity REJECT
# --------------------------------------------------------------------------- #
def test_sharenote_1733_preimage_roundtrip_and_verdict() -> None:
    ex = load_vector("sharenote-1733.json")
    pre = encode_sharenote_preimage(
        algorithm=ex["algorithm"],
        identity=ex["identity"],
        target=ex["target_hex"],
        binding=ex["binding_hex"],
        nonce=ex["nonce_hex"],
    )
    assert pre == ex["preimage_hex"]

    decoded = decode_sharenote_preimage(pre)
    assert decoded.version == 1
    assert decoded.algorithm == ex["algorithm"] == "sha256d"
    assert decoded.identity == ex["identity"]
    assert decoded.target == ex["target_hex"]

    assert proof_hash(pre, "sha256d") == ex["H_hex"]
    assert achieved_label(ex["H_hex"]) == ex["achieved_label"]

    event = {"pubkey": ex["pubkey"], "content": pre, "tags": [["g", "sha256d"]]}
    verdict = verify_sharenote(event)
    assert verdict.verdict == ex["verdict"] == "ATTRIBUTED"
    assert verdict.algorithm == "sha256d"
    assert verdict.H == ex["H_hex"]
    assert verdict.valid_energy is True
    assert verdict.target == int(ex["target_hex"], 16)
    assert verdict.difficulty == difficulty_from_hash(ex["H_hex"])

    # negative: signer != committed identity on a commits_identity algo -> REJECT.
    wrong = {"pubkey": ex["negative_wrong_pubkey"], "content": pre}
    assert verify_sharenote(wrong).verdict == "REJECT"


def test_encode_preimage_defaults_and_rejects_bad_fields() -> None:
    ex = load_vector("sharenote-1733.json")
    # identity must be 32-byte hex
    with pytest.raises(SharenoteError):
        encode_sharenote_preimage(algorithm="sha256d", identity="11", target=0, nonce="0001")
    # nonce must be >= 1 byte, even-length hex
    with pytest.raises(SharenoteError):
        encode_sharenote_preimage(algorithm="sha256d", identity=ex["identity"], target=0, nonce="")
    # target int round-trips through target_to_hex
    assert target_to_hex(int(ex["target_hex"], 16)) == ex["target_hex"]
    with pytest.raises(SharenoteError):
        target_to_hex(1 << 256)


# --------------------------------------------------------------------------- #
# sharenote-cli-cases.json: bound note, non-canonical, unknown-algorithm SKIP
# --------------------------------------------------------------------------- #
def test_cli_cases() -> None:
    cases = load_vector("sharenote-cli-cases.json")["cases"]

    bound = cases["bound_note"]
    decoded = decode_sharenote_preimage(bound["preimage_hex"])
    assert decoded.binding != ""  # non-empty binding, inside the hash
    assert proof_hash(bound["preimage_hex"], "sha256d") == bound["H_hex"]
    verdict = verify_sharenote({"pubkey": bound["pubkey"], "content": bound["preimage_hex"]})
    assert verdict.verdict == bound["verdict"] == "ATTRIBUTED"

    # non-canonical trailing byte: decode raises, verify is SKIP (cannot evaluate).
    nc = cases["non_canonical_trailing_byte"]["preimage_hex"]
    with pytest.raises(SharenoteError):
        decode_sharenote_preimage(nc)
    assert verify_sharenote({"pubkey": "11" * 32, "content": nc}).verdict == "SKIP"

    # unknown algorithm -> SKIP (MUST NOT reject-as-fraud).
    unknown = cases["unknown_algorithm_skip"]["preimage_hex"]
    sk = verify_sharenote({"pubkey": "11" * 32, "content": unknown})
    assert sk.verdict == "SKIP"
    assert sk.algorithm == "scrypt-9999"


def test_scrypt_1024_algorithm_hashes_via_registry() -> None:
    # The snp02 vector's scrypt-1024 share recomputes H over the SNOT record.
    idv = load_vector("snp02-identity.json")
    share = next(s for s in idv["shares"] if s["g"] == "scrypt-1024")
    assert proof_hash(share["preimage_hex"], "scrypt-1024") == share["H_hex"]


# --------------------------------------------------------------------------- #
# header-class-tier2.json: SNP-10 inclusion proof
# --------------------------------------------------------------------------- #
def _tier2_event(hc: dict, *, g: str, branch=None, pubkey=None) -> dict:
    at = hc["attributed"]
    return {
        "pubkey": pubkey if pubkey is not None else at["pubkey"],
        "content": at["header"],
        "tags": [
            ["g", g],
            ["target", at["target"]],
            ["coinbase", at["coinbase"]],
            ["branch", *(branch if branch is not None else at["branch"])],
        ],
    }


def test_header_class_tier2() -> None:
    hc = load_vector("header-class-tier2.json")
    at = hc["attributed"]

    # H and merkle-root field recompute.
    assert sha256d(bytes.fromhex(at["header"])).hex() == at["H"]
    assert bytes.fromhex(at["header"])[36:68].hex() == at["merkle_root"]

    # all three steps pass -> ATTRIBUTED.
    assert verify_sharenote(_tier2_event(hc, g=at["g"])).verdict == "ATTRIBUTED"

    # bad branch -> REJECT (does not fold to the merkle root).
    bb = hc["negatives"]["bad_branch"]
    assert verify_sharenote(_tier2_event(hc, g=at["g"], branch=bb["branch"])).verdict == "REJECT"

    # Tier-1 under sha256d-btcheader -> UNATTRIBUTED (no inclusion proof run).
    ev1 = {"pubkey": at["pubkey"], "content": at["header"], "tags": [["g", "sha256d-btcheader"]]}
    assert verify_sharenote(ev1).verdict == "UNATTRIBUTED"

    # tampered identity (committed pubkey != signer) -> REJECT.
    assert verify_sharenote(_tier2_event(hc, g=at["g"], pubkey="00" * 32)).verdict == "REJECT"

    # a Tier-2 share missing its coinbase/target cannot be attributed -> REJECT.
    bare = {"pubkey": at["pubkey"], "content": at["header"], "tags": [["g", at["g"]]]}
    assert verify_sharenote(bare).verdict == "REJECT"


# --------------------------------------------------------------------------- #
# NIP-01 event id + pluggable Schnorr hook
# --------------------------------------------------------------------------- #
def test_event_id_reproduces_vector_ids() -> None:
    wo = load_vector("work-offer.json")
    for case in wo["cases"]:
        assert compute_event_id(case["offer"]) == case["offer"]["id"]
        assert compute_event_id(case["share"]) == case["share"]["id"]
        assert verify_event_id(case["share"]) is True


def test_verify_event_id_detects_tamper() -> None:
    wo = load_vector("work-offer.json")
    share = dict(wo["cases"][0]["share"])
    share["id"] = "00" * 32
    assert verify_event_id(share) is False


def test_verify_event_requires_pluggable_schnorr() -> None:
    wo = load_vector("work-offer.json")
    share = wo["cases"][0]["share"]
    # No stdlib Schnorr: calling without a verifier is an explicit error.
    with pytest.raises(SharenoteError):
        verify_event(share)
    # With a pluggable verifier, the id check gates the (stubbed) signature check.
    seen = {}

    def ok(sig: bytes, msg: bytes, pubkey: bytes) -> bool:
        seen["msg"] = msg.hex()
        return True

    assert verify_event(share, ok) is True
    assert seen["msg"] == compute_event_id(share)
    assert verify_event(share, lambda *_: False) is False
    # a tampered id short-circuits to False before the signature callback.
    tampered = dict(share)
    tampered["id"] = "00" * 32
    assert verify_event(tampered, lambda *_: True) is False


# --------------------------------------------------------------------------- #
# Algorithm registry
# --------------------------------------------------------------------------- #
def test_registry_defaults_and_registration() -> None:
    assert get_algorithm("sha256d").commits_identity is True
    assert get_algorithm("sha256d-btcheader").commits_identity is False
    assert get_algorithm("sha256d-btcheader").header_class is True
    assert get_algorithm("unknown-algo") is None

    # a non-header entry MUST commit identity.
    with pytest.raises(SharenoteError):
        register_algorithm(
            AlgorithmEntry("x-custom", sha256d, lambda d: int.from_bytes(d, "big"), False, False)
        )
    # a custom entry resolves through the extended registry.
    extended = register_algorithm(
        AlgorithmEntry("x-custom", sha256d, lambda d: int.from_bytes(d, "big"), True, False)
    )
    assert get_algorithm("x-custom", extended).id == "x-custom"
    assert get_algorithm("x-custom") is None  # default registry untouched
