"""SNP-01 P3 kinds (snp01-events.json), both through SNP-01 §Reading an event (:func:`nostr.read_event`):

- ``event_id``: the event read from JSON text, its NIP-01 serialization and id, and whether it verifies;
- ``event_read``: ``malformed``, ``created-at-range`` (no id computed), or the event read: its id, its content and
  whether it verifies (never an exception).
"""
from __future__ import annotations

from typing import Any, Mapping, Optional

from .. import nostr

Obj = dict[str, Any]


def _event_id(c: Mapping[str, Any]) -> Obj:
    ev = nostr.read_event(c["event_json"])
    ser = nostr.serialize_for_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content)
    return {
        "id": nostr.event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content),
        "serialized": ser,
        "valid": nostr.verify_event(ev),
    }


def _event_read(c: Mapping[str, Any]) -> Obj:
    err: Optional[nostr.EventError] = None
    try:
        ev = nostr.read_event(c["event_json"])
    except nostr.EventError as e:
        err = e
    code = nostr.read_code(err)
    if code:
        return {"read": code}
    return {"read": "ok", "id": nostr.event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content),
            "content": ev.content, "valid": nostr.verify_event(ev)}


KINDS = {"event_id": _event_id, "event_read": _event_read}
