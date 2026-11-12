"""The core **Sharenote** -- proof of energy (kind ``1733``, SNP-01 Sharenote).

A Sharenote proves that **one identity did at least a declared amount of work, in
a stated algorithm.** The committed content is the Preimage Serialization record
(``content`` is its lowercase hex); the proof hash ``H = algorithm.hash(
content_bytes)`` is **recomputed** by every consumer and never carried in a tag.
Verification returns an A1 **verdict**, not a bare boolean: one of
``ATTRIBUTED`` / ``UNATTRIBUTED`` / ``REJECT`` / ``SKIP``.

This module is the SNOT preimage codec + the verdict function; the advisory
``v`` / ``g`` / ``z`` tags are built alongside for relay/client indexing. Only
:mod:`hashlib` backs the maths -- no crypto dependency. The NIP-01 signature
check (A4) is a separate, pluggable concern -- see :mod:`sharenotelib.snp01.verify`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Union

from ..errors import SharenoteError
from .label import TWO_256, label_from_target
from .registry import (
    AlgorithmEntry,
    DEFAULT_REGISTRY,
    get_algorithm,
    sha256d,
)

__all__ = [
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
]

#: ``MAGIC`` = constant ``SNOT`` (``53 4E 4F 54``), domain-separating the preimage.
SNOT_MAGIC = "SNOT"
_SNOT_MAGIC_BYTES = SNOT_MAGIC.encode("ascii")

#: The A1 verdict set -- the four outcomes of Sharenote verification.
VERDICTS = ("ATTRIBUTED", "UNATTRIBUTED", "REJECT", "SKIP")

#: The ``SNID`` marker (``53 4e 49 44``) a Tier-2 coinbase scriptSig carries before
#: ``pubkey||binding`` (SNP-10). The committed pubkey is the 32 bytes after it.
_SNID_MARKER_BYTES = b"SNID"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX_RE = re.compile(r"^[0-9a-f]+$")


@dataclass(frozen=True)
class SharenotePreimage:
    """The decoded Preimage Serialization record (``version = 1``)."""

    #: The schema version; ``1`` for the current layout.
    version: int
    #: The fully-specified PoW function, a lowercase registry id.
    algorithm: str
    #: The minter's x-only pubkey (32-byte lowercase hex).
    identity: str
    #: The declared 256-bit difficulty floor ``T`` (32-byte lowercase hex).
    target: str
    #: The opaque binding (lowercase hex; empty => free and reusable).
    binding: str
    #: The search field (lowercase hex; MUST be >= 1 byte).
    nonce: str


@dataclass(frozen=True)
class SharenoteVerdict:
    """The result of :func:`verify_sharenote` -- the A1 verdict and what it computed."""

    #: The A1 verdict (one of :data:`VERDICTS`).
    verdict: str
    #: The algorithm id evaluated (when known).
    algorithm: Optional[str] = None
    #: The recomputed proof hash ``H`` (lowercase hex), when evaluable.
    H: Optional[str] = None
    #: The declared target as an integer, for a generic note.
    target: Optional[int] = None
    #: The realized value ``D = 2**256 / to_int(H)``, when ``H`` was computed.
    difficulty: Optional[int] = None
    #: Whether ``to_int(H) <= to_int(target)`` -- checks 1-3 "valid energy".
    valid_energy: Optional[bool] = None


def _u16be(n: int) -> bytes:
    if n < 0 or n > 0xFFFF:
        raise SharenoteError("length-prefixed field exceeds u16 (65535 bytes)")
    return bytes([(n >> 8) & 0xFF, n & 0xFF])


def target_to_hex(target: Union[int, str]) -> str:
    """Normalize a 256-bit ``target`` (int or hex) to a 32-byte lowercase hex."""
    if isinstance(target, int) and not isinstance(target, bool):
        if target < 0 or target >= TWO_256:
            raise SharenoteError("target must be in [0, 2**256)")
        return f"{target:064x}"
    clean = str(target).strip().lower()
    if not _HEX64_RE.match(clean):
        raise SharenoteError("target hex must be 64 lowercase hex chars")
    return clean


def encode_sharenote_preimage(
    *,
    algorithm: str,
    identity: str,
    target: Union[int, str],
    nonce: str,
    binding: str = "",
    version: int = 1,
) -> str:
    """Encode a Preimage Serialization record to lowercase hex -- the ``content``.

    All multi-byte integers are big-endian; ``algorithm`` is lowercase-canonical;
    every variable-length field carries a ``u16`` big-endian length prefix (the
    anti-ambiguity property). The ``nonce`` MUST be >= 1 byte. Raises a
    :class:`~sharenotelib.errors.SharenoteError` on a malformed field.
    """
    if not isinstance(version, int) or isinstance(version, bool) or version < 0 or version > 0xFF:
        raise SharenoteError("version must be a u8")
    algorithm = algorithm.lower()
    if not algorithm:
        raise SharenoteError("algorithm is required")
    algorithm_bytes = algorithm.encode("utf-8")

    identity_clean = identity.strip().lower()
    if not _HEX64_RE.match(identity_clean):
        raise SharenoteError("identity must be a 32-byte x-only pubkey (64 hex)")

    target_hex = target_to_hex(target)

    binding_hex = binding.strip().lower()
    if len(binding_hex) % 2 != 0 or (binding_hex and not _HEX_RE.match(binding_hex)):
        raise SharenoteError("binding must be an even-length hex string")

    nonce_hex = nonce.strip().lower()
    if not _HEX_RE.match(nonce_hex) or len(nonce_hex) < 2 or len(nonce_hex) % 2 != 0:
        raise SharenoteError("nonce must be a non-empty even-length hex string")

    binding_bytes = bytes.fromhex(binding_hex)
    nonce_bytes = bytes.fromhex(nonce_hex)

    return (
        _SNOT_MAGIC_BYTES
        + bytes([version])
        + _u16be(len(algorithm_bytes))
        + algorithm_bytes
        + bytes.fromhex(identity_clean)
        + bytes.fromhex(target_hex)
        + _u16be(len(binding_bytes))
        + binding_bytes
        + _u16be(len(nonce_bytes))
        + nonce_bytes
    ).hex()


def _has_snot_magic(content_bytes: bytes) -> bool:
    return content_bytes[:4] == _SNOT_MAGIC_BYTES


def decode_sharenote_preimage(content_hex: str) -> SharenotePreimage:
    """Decode a Preimage Serialization record from its lowercase hex ``content``.

    Strict: the ``MAGIC`` MUST be ``SNOT``, every length prefix MUST be in bounds,
    the ``nonce`` MUST be >= 1 byte, and there MUST be **no trailing bytes** -- so
    one logical proof maps to exactly one serialization. Raises a
    :class:`~sharenotelib.errors.SharenoteError` on any canonical violation.
    """
    try:
        data = bytes.fromhex(content_hex.strip().lower())
    except ValueError as exc:
        raise SharenoteError("content is not valid hex") from exc
    if not _has_snot_magic(data):
        raise SharenoteError("preimage MAGIC is not SNOT")

    offset = 4
    length = len(data)

    def need(n: int) -> None:
        if offset + n > length:
            raise SharenoteError("preimage is truncated")

    need(1)
    version = data[offset]
    offset += 1

    need(2)
    algo_len = (data[offset] << 8) | data[offset + 1]
    offset += 2
    need(algo_len)
    algorithm = data[offset : offset + algo_len].decode("utf-8")
    offset += algo_len
    if algorithm != algorithm.lower():
        raise SharenoteError("committed algorithm must be lowercase-canonical")

    need(32)
    identity = data[offset : offset + 32].hex()
    offset += 32

    need(32)
    target = data[offset : offset + 32].hex()
    offset += 32

    need(2)
    bind_len = (data[offset] << 8) | data[offset + 1]
    offset += 2
    need(bind_len)
    binding = data[offset : offset + bind_len].hex()
    offset += bind_len

    need(2)
    nonce_len = (data[offset] << 8) | data[offset + 1]
    offset += 2
    if nonce_len < 1:
        raise SharenoteError("nonce must be at least one byte")
    need(nonce_len)
    nonce = data[offset : offset + nonce_len].hex()
    offset += nonce_len

    if offset != length:
        raise SharenoteError("preimage has trailing bytes (non-canonical)")

    return SharenotePreimage(
        version=version,
        algorithm=algorithm,
        identity=identity,
        target=target,
        binding=binding,
        nonce=nonce,
    )


def proof_hash(
    content_hex: str,
    algorithm: str,
    registry: Optional[Mapping[str, AlgorithmEntry]] = None,
) -> str:
    """Recompute a Sharenote's proof hash ``H`` from its ``content`` hex.

    ``H = algorithm.hash(content_bytes)`` (SNP-01 Wire Conventions), returned as
    lowercase hex in the digest's natural (big-endian) order. Raises when
    ``algorithm`` is not in the registry.
    """
    algo = get_algorithm(algorithm, registry if registry is not None else DEFAULT_REGISTRY)
    if algo is None:
        raise SharenoteError(f"unknown algorithm {algorithm!r} (SKIP)")
    return algo.hash(bytes.fromhex(content_hex.strip().lower())).hex()


def difficulty_from_hash(H: str) -> int:
    """The realized value ``D = 2**256 / to_int(H)`` of a proof hash (big-endian)."""
    value = int(H.strip().lower(), 16)
    if value <= 0:
        raise SharenoteError("proof hash must be positive")
    return TWO_256 // value


#: A signed-or-unsigned event shape :func:`verify_sharenote` inspects: a mapping
#: (or any object) carrying ``pubkey``, ``content``, and optional ``tags``.
SharenoteEventLike = Union[Mapping[str, Any], Any]


def _field(event: SharenoteEventLike, key: str, default: Any = None) -> Any:
    if isinstance(event, Mapping):
        return event.get(key, default)
    return getattr(event, key, default)


def _first_tag_value(tags: Optional[List[List[str]]], key: str) -> Optional[str]:
    if not tags:
        return None
    for tag in tags:
        if len(tag) >= 2 and tag[0] == key:
            return tag[1]
    return None


def _first_tag(tags: Optional[List[List[str]]], key: str) -> Optional[List[str]]:
    if not tags:
        return None
    for tag in tags:
        if len(tag) >= 1 and tag[0] == key:
            return tag
    return None


def _verify_tier2_inclusion_proof(
    algo: AlgorithmEntry,
    header_bytes: bytes,
    digest: bytes,
    event: SharenoteEventLike,
) -> str:
    """Run the SNP-10 **Tier-2 inclusion proof** for a header-class share that
    commits identity (``sha256d-btcheader-id``). Three fail-closed steps:

    1. **work** -- ``to_int(H) <= to_int(target)`` in the registry's orientation;
    2. **inclusion** -- fold ``sha256d(coinbase)`` up the merkle ``branch``
       (``acc <- sha256d(acc || sibling)``, coinbase at index 0) and check the
       result equals the header's merkle-root field ``header[36:68]``;
    3. **identity** -- read the ``SNID||pubkey||binding`` commitment from the
       coinbase scriptSig and check the committed pubkey equals the share signer.

    All three passing => ``ATTRIBUTED``, else => ``REJECT`` (fail-closed).
    """
    tags = _field(event, "tags")
    target_hex = _first_tag_value(tags, "target")
    coinbase_hex = _first_tag_value(tags, "coinbase")
    if not target_hex or not coinbase_hex:
        return "REJECT"
    if len(header_bytes) < 68:
        return "REJECT"

    try:
        target_bytes = bytes.fromhex(target_hex.strip().lower())
        coinbase = bytes.fromhex(coinbase_hex.strip().lower())
    except ValueError:
        return "REJECT"

    # Step 1 -- work, in the entry's orientation.
    if algo.to_int(digest) > algo.to_int(target_bytes):
        return "REJECT"

    # Step 2 -- fold the coinbase up the branch to the header merkle-root field.
    acc = sha256d(coinbase)
    branch_tag = _first_tag(tags, "branch")
    if branch_tag:
        for sib_hex in branch_tag[1:]:
            try:
                sib = bytes.fromhex(sib_hex.strip().lower())
            except ValueError:
                return "REJECT"
            acc = sha256d(acc + sib)
    if acc != header_bytes[36:68]:
        return "REJECT"

    # Step 3 -- SNID||pubkey||binding: committed pubkey equals the share signer.
    marker_idx = coinbase.find(_SNID_MARKER_BYTES)
    if marker_idx < 0 or marker_idx + 4 + 32 > len(coinbase):
        return "REJECT"
    committed = coinbase[marker_idx + 4 : marker_idx + 4 + 32].hex()
    signer = str(_field(event, "pubkey", "")).strip().lower()
    return "ATTRIBUTED" if committed == signer else "REJECT"


def verify_sharenote(
    event: SharenoteEventLike,
    registry: Optional[Mapping[str, AlgorithmEntry]] = None,
) -> SharenoteVerdict:
    """Verify a Sharenote and return its A1 **verdict** (SNP-01 Verification).

    Performs the canonical **re-hash** and **attribution** checks; the NIP-01
    **signature** check (A4) is a separate concern -- see
    :func:`sharenotelib.snp01.verify.verify_event`.

    * A **generic** note (``content`` is an ``SNOT`` preimage): an unknown
      ``version``/``algorithm`` => ``SKIP``; otherwise the committed ``identity``
      must equal ``pubkey`` => ``ATTRIBUTED``, else => ``REJECT`` (fail-closed).
    * A **header-class** note (``content`` is a raw header, algorithm from the
      ``g`` tag): Tier 1 (``sha256d-btcheader``) is bound only by the signature =>
      ``UNATTRIBUTED``. Tier 2 (``sha256d-btcheader-id``) runs the SNP-10
      inclusion proof -- all three steps pass => ``ATTRIBUTED``, else ``REJECT``.

    ``valid_energy`` reports ``to_int(H) <= to_int(target)`` for a generic note;
    the verdict reflects only attribution per the spec's verdict set.
    """
    reg = registry if registry is not None else DEFAULT_REGISTRY
    content = str(_field(event, "content", ""))
    pubkey = str(_field(event, "pubkey", ""))
    tags = _field(event, "tags")

    try:
        content_bytes = bytes.fromhex(content.strip().lower())
    except ValueError:
        return SharenoteVerdict(verdict="SKIP")

    if _has_snot_magic(content_bytes):
        try:
            pre = decode_sharenote_preimage(content)
        except SharenoteError:
            # A non-canonical generic preimage cannot be evaluated deterministically.
            return SharenoteVerdict(verdict="SKIP")
        if pre.version != 1:
            return SharenoteVerdict(verdict="SKIP", algorithm=pre.algorithm)
        algo = get_algorithm(pre.algorithm, reg)
        if algo is None:
            return SharenoteVerdict(verdict="SKIP", algorithm=pre.algorithm)
        digest = algo.hash(content_bytes)
        h_int = algo.to_int(digest)
        target_int = int(pre.target, 16)
        H = digest.hex()
        difficulty = TWO_256 // h_int if h_int > 0 else 0
        valid_energy = h_int <= target_int
        if algo.commits_identity:
            attributed = pre.identity.lower() == pubkey.strip().lower()
            return SharenoteVerdict(
                verdict="ATTRIBUTED" if attributed else "REJECT",
                algorithm=pre.algorithm,
                H=H,
                target=target_int,
                difficulty=difficulty,
                valid_energy=valid_energy,
            )
        return SharenoteVerdict(
            verdict="UNATTRIBUTED",
            algorithm=pre.algorithm,
            H=H,
            target=target_int,
            difficulty=difficulty,
            valid_energy=valid_energy,
        )

    # Header-class path: the algorithm id is advisory, read from the `g` tag.
    g_id = _first_tag_value(tags, "g")
    if not g_id:
        return SharenoteVerdict(verdict="SKIP")
    algo = get_algorithm(g_id, reg)
    if algo is None:
        return SharenoteVerdict(verdict="SKIP", algorithm=g_id)
    digest = algo.hash(content_bytes)
    h_int = algo.to_int(digest)
    H = digest.hex()
    difficulty = TWO_256 // h_int if h_int > 0 else 0
    if not algo.commits_identity:
        # Tier 1 (`sha256d-btcheader`): identity bound only by the event signature.
        return SharenoteVerdict(
            verdict="UNATTRIBUTED", algorithm=g_id, H=H, difficulty=difficulty
        )
    # Tier 2 (`sha256d-btcheader-id`): run the SNP-10 three-step verifier.
    verdict = _verify_tier2_inclusion_proof(algo, content_bytes, digest, event)
    return SharenoteVerdict(verdict=verdict, algorithm=g_id, H=H, difficulty=difficulty)


def build_sharenote_tags(
    *,
    algorithm: str,
    target: Union[int, str],
    version: int = 1,
    refs: Optional[List[List[str]]] = None,
    offer_id: str = "",
) -> List[List[str]]:
    """Build a Sharenote's **advisory** event tags.

    Emits ``["v","1"]``, ``["g",<algorithm>]``, ``["z",<label>]``, plus any
    ``["r",...]`` attachments and an optional ``["o",...]`` offer mirror. These are
    display/discovery only -- the committed preimage in ``content`` is
    authoritative and ``H`` carries no tag (SNP-01 Wire Conventions).
    """
    if isinstance(target, int) and not isinstance(target, bool):
        target_int = target
    else:
        target_int = int(target_to_hex(target), 16)
    tags: List[List[str]] = [
        ["v", str(version)],
        ["g", algorithm.lower()],
        ["z", label_from_target(target_int)],
    ]
    if offer_id:
        tags.append(["o", offer_id])
    for ref in refs or []:
        if len(ref) >= 2 and ref[1]:
            tags.append(["r", ref[0], ref[1]])
        else:
            tags.append(["r", ref[0]])
    return tags


def achieved_label(H: str) -> str:
    """The display label ``NNzcc`` a proof hash ``H`` realizes (its achieved value)."""
    return label_from_target(int(H.strip().lower(), 16))
