"""The Sharenote Algorithm Registry (SNP-01 Algorithm Registry).

A Sharenote's ``algorithm`` names a fully-specified proof-of-work function. An
entry fixes everything a verifier needs to be deterministic and self-describing:
the digest over the preimage bytes, the digest->integer orientation for the core
``to_int(H) <= to_int(target)`` compare, whether the minter's identity is
committed **inside** the hashed artifact (``commits_identity``, defaults
``True``), and whether the hashed artifact is a foreign-chain block header
(``header_class``).

``D`` is comparable and summable **only within one ``id``** (the algorithm is the
note's "currency", SNP-01 Terminology). An **unknown ``id``** => **SKIP**.

Generic entries hash the Preimage Serialization record, orient big-endian, and
are ``commits_identity = True``. Registering ``commits_identity = False`` for a
non-header-class algorithm is **forbidden** (it would reopen proof theft on the
generic path); :func:`register_algorithm` rejects it.

Only :mod:`hashlib` (stdlib) is used -- ``sha256``/``sha256d`` and ``scrypt`` --
so the proof math carries zero runtime dependencies.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Dict, Mapping, Optional

from ..errors import SharenoteError

__all__ = [
    "AlgorithmEntry",
    "big_endian_to_int",
    "little_endian_to_int",
    "sha256d",
    "DEFAULT_REGISTRY",
    "get_algorithm",
    "register_algorithm",
]


def big_endian_to_int(digest: bytes) -> int:
    """Big-endian interpretation of a digest as a 256-bit integer (the default)."""
    return int.from_bytes(digest, "big")


def little_endian_to_int(digest: bytes) -> int:
    """Little-endian interpretation of a digest as a 256-bit integer."""
    return int.from_bytes(digest, "little")


def sha256d(data: bytes) -> bytes:
    """``sha256d`` -- double SHA-256, the canonical generic digest."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _scrypt(n: int) -> Callable[[bytes], bytes]:
    def _hash(data: bytes) -> bytes:
        return hashlib.scrypt(data, salt=data, n=n, r=1, p=1, dklen=32)

    return _hash


@dataclass(frozen=True)
class AlgorithmEntry:
    """A fully-specified proof-of-work function from the Algorithm Registry."""

    #: The lowercase wire name (``sha256d``, ``scrypt-1024``, ...).
    id: str
    #: The digest over the preimage bytes, returning a 32-byte value.
    hash: Callable[[bytes], bytes]
    #: The digest->integer orientation for the core compare. Big-endian by default;
    #: a little-endian PoW family overrides it so the core needs no special case.
    to_int: Callable[[bytes], int]
    #: Whether the minter's identity is committed **inside** the hashed artifact.
    #: ``True`` for every generic entry; ``False`` only for a header-class entry.
    commits_identity: bool
    #: ``True`` iff the hashed artifact is a foreign-chain block header rather than
    #: the Preimage Serialization record (see SNP-10).
    header_class: bool


_DEFAULT_ENTRIES = (
    AlgorithmEntry("sha256d", sha256d, big_endian_to_int, True, False),
    AlgorithmEntry("scrypt-1024", _scrypt(1024), big_endian_to_int, True, False),
    AlgorithmEntry("scrypt-2048", _scrypt(2048), big_endian_to_int, True, False),
    # A header-class entry: the hashed artifact is a raw chain block header, not the
    # SNOT preimage. Identity is bound only by the event signature => an
    # otherwise-valid proof is UNATTRIBUTED (SNP-10, Tier-1). The chain's own
    # little-endian orientation makes to_int(H) the chain's proof-of-work value.
    AlgorithmEntry("sha256d-btcheader", sha256d, little_endian_to_int, False, True),
    # The attributed (Tier-2) sibling: same header hash and little-endian
    # orientation, but the coordinator commits SNID||pubkey||binding in the coinbase
    # scriptSig and the merkle root commits it into H. A verifier runs the SNP-10
    # inclusion proof; all three steps passing => ATTRIBUTED.
    AlgorithmEntry("sha256d-btcheader-id", sha256d, little_endian_to_int, True, True),
)

#: The default algorithm registry, keyed by lowercase ``id``.
DEFAULT_REGISTRY: Mapping[str, AlgorithmEntry] = {
    entry.id: entry for entry in _DEFAULT_ENTRIES
}


def get_algorithm(
    algorithm_id: str, registry: Optional[Mapping[str, AlgorithmEntry]] = None
) -> Optional[AlgorithmEntry]:
    """Resolve an algorithm ``id`` from a registry (defaulting to the built-in one).

    Returns ``None`` for an unknown id -- the caller MUST treat that as **SKIP**
    (cannot evaluate), never reject-as-fraud.
    """
    if registry is None:
        registry = DEFAULT_REGISTRY
    return registry.get(algorithm_id)


def register_algorithm(
    entry: AlgorithmEntry, base: Optional[Mapping[str, AlgorithmEntry]] = None
) -> Dict[str, AlgorithmEntry]:
    """Build a registry extended with a custom :class:`AlgorithmEntry`.

    A non-header entry with ``commits_identity = False`` is **forbidden** (SNP-01
    Algorithm Registry) and raises, as does a non-lowercase id.
    """
    if base is None:
        base = DEFAULT_REGISTRY
    if not entry.header_class and not entry.commits_identity:
        raise SharenoteError(
            f"algorithm {entry.id!r}: a non-header-class entry MUST commit identity "
            "(SNP-01 Algorithm Registry)"
        )
    if entry.id != entry.id.lower():
        raise SharenoteError(f"algorithm id {entry.id!r} must be lowercase")
    extended = dict(base)
    extended[entry.id] = entry
    return extended
