"""SNP-01 P3 kinds: ``event_id`` (snp01-events.json): an event read from JSON text by the SDK's own reader (an unpaired
surrogate escape becomes U+FFFD), its NIP-01 serialization and id, and whether it verifies (never an exception)."""
from __future__ import annotations

from typing import Any, Mapping

from .. import nostr

Obj = dict[str, Any]


def _event_id(c: Mapping[str, Any]) -> Obj:
    ev = nostr.Event.from_json(c["event_json"])
    ser = nostr.serialize_for_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content)
    return {
        "id": nostr.event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content),
        "serialized": ser,
        "valid": nostr.verify_event(ev),
    }


KINDS = {"event_id": _event_id}
