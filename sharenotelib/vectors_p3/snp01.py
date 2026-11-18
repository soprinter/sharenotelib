"""SNP-01 P3 kinds (snp01-events.json), both through SNP-01 §Reading an event (:func:`nostr.read_event`):

- ``event_id``: the event read from JSON text, its NIP-01 serialization and id, and whether it verifies;
- ``event_read``: ``malformed``, ``created-at-range`` (no id computed), or the event read: its id, its content and
  whether it verifies (never an exception). The text is ``event_json``, or the bytes of ``event_hex`` (a text that may
  not be UTF-8, P3R3-PAR-01: read strictly, never with U+FFFD);
- ``event_verify``: an event given as an object (``event_object``, P3R3-ATT-03), through the object entry points
  :meth:`nostr.Event.from_dict` and :func:`nostr.verify_event`: ``{"valid"}``.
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
        ev = nostr.read_event(bytes.fromhex(c["event_hex"]) if c.get("event_hex") else c["event_json"])
    except nostr.EventError as e:
        err = e
    code = nostr.read_code(err)
    if code:
        return {"read": code}
    return {"read": "ok", "id": nostr.event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content),
            "content": ev.content, "valid": nostr.verify_event(ev)}


def _event_verify(c: Mapping[str, Any]) -> Obj:
    try:
        ev = nostr.Event.from_dict(c["event_object"])
    except nostr.EventError:
        return {"valid": False}
    return {"valid": nostr.verify_event(ev)}


KINDS = {"event_id": _event_id, "event_read": _event_read, "event_verify": _event_verify}
