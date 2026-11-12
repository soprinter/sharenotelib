"""NIP-01 event-id recomputation and **pluggable** Schnorr signature verification.

Every Sharenote kind is an ordinary Nostr event; its authenticity rests on a
valid NIP-01 signature (SNP-01 A4). A consumer that values or displays an event
MUST **verify before trust** -- recompute the event id from
``[0, pubkey, created_at, kind, tags, content]`` and verify the BIP-340 Schnorr
signature over it.

There is **no BIP-340 Schnorr verifier in the Python standard library**, and this
SDK carries **zero runtime dependencies**. So signature verification is a
**pluggable hook**: the id recomputation (:func:`compute_event_id`,
:func:`verify_event_id`) works with stdlib only, and :func:`verify_event` takes a
``verify_signature`` callback that a caller wires to their crypto library of
choice (e.g. ``coincurve``, ``secp256k1``, ``python-bip340``). This is why the
verdict functions in :mod:`sharenotelib.snp01.sharenote` depend on
identity == signer + ``H <= target``, never on signature validity -- they
reproduce the conformance vectors whose ``sig`` fields "vary per run".
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Mapping, Optional

from ..errors import SharenoteError

__all__ = [
    "SchnorrVerifier",
    "compute_event_id",
    "verify_event_id",
    "verify_event",
]

#: A pluggable BIP-340 Schnorr verifier: ``(sig, msg, pubkey) -> bool``, each a
#: ``bytes`` (``sig`` 64 bytes, ``msg`` the 32-byte event id, ``pubkey`` 32-byte
#: x-only). Returns ``True`` iff the signature is valid.
SchnorrVerifier = Callable[[bytes, bytes, bytes], bool]


def _get(event: Any, key: str, default: Any = None) -> Any:
    if isinstance(event, Mapping):
        return event.get(key, default)
    return getattr(event, key, default)


def compute_event_id(event: Any) -> str:
    """Recompute a Nostr event's id (NIP-01).

    The lowercase-hex SHA-256 of the UTF-8, whitespace-free JSON serialization of
    ``[0, pubkey, created_at, kind, tags, content]``. ``event`` may be a mapping
    or any object exposing those attributes.
    """
    serialized = json.dumps(
        [
            0,
            _get(event, "pubkey", ""),
            _get(event, "created_at", 0),
            _get(event, "kind", 0),
            _get(event, "tags", []),
            _get(event, "content", ""),
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def verify_event_id(event: Any) -> bool:
    """Whether the event's carried ``id`` matches its recomputed NIP-01 id.

    Returns ``True`` when the event has no ``id`` (nothing to contradict) or when
    the ``id`` matches; ``False`` on a mismatch. This is the signature-free half
    of :func:`verify_event` and needs no crypto dependency.
    """
    event_id = _get(event, "id")
    if event_id is None:
        return True
    return str(event_id).lower() == compute_event_id(event)


def verify_event(event: Any, verify_signature: Optional[SchnorrVerifier] = None) -> bool:
    """Verify a signed Nostr event (SNP-01 A4).

    Recomputes the NIP-01 event id and, when the event carries an ``id``, requires
    it to match; then verifies the BIP-340 Schnorr signature over the id with the
    event's x-only ``pubkey`` using the supplied ``verify_signature`` callback.

    Returns ``True`` only when every check passes; any malformed field or a failed
    signature returns ``False`` rather than raising -- a forged event is a
    ``False``, not an exception.

    Because there is no stdlib Schnorr verifier, ``verify_signature`` is
    **required**: call this with your crypto library's BIP-340 verify, or use
    :func:`verify_event_id` for the id-only check. Raises a
    :class:`~sharenotelib.errors.SharenoteError` when no verifier is supplied.
    """
    if verify_signature is None:
        raise SharenoteError(
            "verify_event requires a Schnorr verifier (signature verification is "
            "pluggable -- there is no BIP-340 verifier in the Python stdlib). "
            "Pass verify_signature=<callback>, or use verify_event_id for the "
            "NIP-01 id check without a crypto dependency."
        )
    try:
        if not verify_event_id(event):
            return False
        event_id = compute_event_id(event)
        sig = bytes.fromhex(str(_get(event, "sig", "")).strip().lower())
        pubkey = bytes.fromhex(str(_get(event, "pubkey", "")).strip().lower())
        return bool(verify_signature(sig, bytes.fromhex(event_id), pubkey))
    except (ValueError, TypeError):
        return False
