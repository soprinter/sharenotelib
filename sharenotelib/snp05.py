"""**Telemetry** -- a live work-rate gauge (kind ``20500``, SNP-05).

A reporter streams its current rate and mean difficulty so operators and
dashboards watch contribution in real time. It is **advisory**, **ephemeral**,
and **never valued** -- a dashboard MUST verify the signature before display (T1)
and MUST NOT let any value here influence accounting (T2). ``content`` is empty;
every value rides a tag.

The ``rate`` / ``unit`` tags are **self-describing**: element ``[1]`` is a
positional head (the bare total / the unit-id), and every element after it is a
``<prefix>:<value>`` sub-field split on the **first** colon. Unknown sub-fields
and unknown top-level tags are **ignored, never rejected** (forward-compatibility),
and a duplicate prefix keeps the **first**.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .errors import SharenoteError
from .kinds import Kind, Tags

__all__ = [
    "TelemetryUnit",
    "TelemetryTotal",
    "Telemetry",
    "create_telemetry_unit",
    "create_telemetry",
    "build_telemetry_tags",
    "parse_telemetry_tags",
    "effective_total_rate",
    "validate_telemetry_event",
]

_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_DIGITS_RE = re.compile(r"^\d+$")
_KNOWN_UNIT = frozenset(("rate", "msn", "n", "rej", "last", "ua"))
_KNOWN_TOTAL = frozenset(("msn",))


@dataclass
class TelemetryUnit:
    """One unit's live stats (a ``unit`` tag)."""

    #: The unit id -- element ``[1]``, positional (MUST be non-empty).
    id: str = ""
    #: ``rate:`` -- current work-rate, a non-negative decimal integer of units/s.
    rate: str = "0"
    #: ``msn:`` -- mean-difficulty label ``NNzcc`` (lowercase), or empty.
    msn: str = ""
    #: ``n:`` -- accepted-proof count, or empty.
    n: str = ""
    #: ``rej:`` -- rejected count; **omitted when zero**, read back as ``""`` (-> 0).
    rej: str = ""
    #: ``last:`` -- Unix seconds of the last accepted proof, or empty.
    last: str = ""
    #: ``ua:`` -- the software-agent string (opaque; may itself contain ``:``).
    ua: str = ""
    #: Unknown sub-fields, captured but never interpreted (forward-compat).
    unknown: Dict[str, str] = field(default_factory=dict)


@dataclass
class TelemetryTotal:
    """The aggregate ``rate`` total (a ``rate`` tag)."""

    #: The bare total rate -- element ``[1]``, positional.
    rate: str = ""
    #: ``msn:`` -- inline mean-difficulty label, or empty.
    msn: str = ""
    #: Unknown sub-fields on the total, captured but never interpreted.
    unknown: Dict[str, str] = field(default_factory=dict)


@dataclass
class Telemetry:
    """A Telemetry gauge: one algorithm, an optional total, and zero+ units."""

    KIND = Kind.TELEMETRY

    #: The schema version (the ``v`` tag).
    version: str = "1"
    #: The algorithm the work-rate is measured in (the ``g`` tag, lowercase).
    algorithm: str = ""
    #: The aggregate total rate, or ``None`` when only units are reported.
    total: Optional[TelemetryTotal] = None
    #: Per-unit stats.
    units: List[TelemetryUnit] = field(default_factory=list)


def create_telemetry_unit(id: str, **partial) -> TelemetryUnit:
    """Create a :class:`TelemetryUnit`, filling defaults for omitted fields."""
    unit = TelemetryUnit(id=id)
    for key, value in partial.items():
        setattr(unit, key, value)
    return unit


def create_telemetry(**partial) -> Telemetry:
    """Create a :class:`Telemetry` gauge, filling defaults for omitted fields."""
    telemetry = Telemetry()
    for key, value in partial.items():
        setattr(telemetry, key, value)
    return telemetry


def _push_sub_field(tag: List[str], prefix: str, value: str) -> None:
    """Append a ``<prefix>:<value>`` sub-field to ``tag`` when ``value`` is non-empty."""
    if value != "":
        tag.append(f"{prefix}:{value}")


def build_telemetry_tags(telemetry: Telemetry) -> Tags:
    """Encode a :class:`Telemetry` gauge as Nostr event tags.

    Emits ``["v",...]``, ``["g",...]``, an optional ``["rate",<total>,...]``, and
    one ``["unit",<id>,...]`` per unit -- each sub-field as ``<prefix>:<value>``, a
    zero ``rej:`` and any empty field **omitted**. Labels (``msn:``) are lowercased
    on the wire. Raises when ``algorithm`` is empty, there is neither a total nor a
    unit, or a unit id is blank.
    """
    if not telemetry.algorithm:
        raise SharenoteError("telemetry requires an algorithm (g)")
    if not telemetry.total and not telemetry.units:
        raise SharenoteError("telemetry requires at least one of a rate total or a unit")

    tags: Tags = [
        ["v", telemetry.version or "1"],
        ["g", telemetry.algorithm.lower()],
    ]

    if telemetry.total:
        tag = ["rate", telemetry.total.rate]
        _push_sub_field(tag, "msn", telemetry.total.msn.lower())
        for k, v in telemetry.total.unknown.items():
            _push_sub_field(tag, k, v)
        tags.append(tag)

    for unit in telemetry.units:
        unit_id = unit.id.strip()
        if not unit_id:
            raise SharenoteError("telemetry unit id must be non-empty")
        tag = ["unit", unit_id]
        _push_sub_field(tag, "rate", unit.rate)
        _push_sub_field(tag, "msn", unit.msn.lower())
        _push_sub_field(tag, "n", unit.n)
        # A zero rejected count is omitted (SNP-05 T5), read back as 0.
        if unit.rej != "" and unit.rej != "0":
            _push_sub_field(tag, "rej", unit.rej)
        _push_sub_field(tag, "last", unit.last)
        _push_sub_field(tag, "ua", unit.ua)
        for k, v in unit.unknown.items():
            _push_sub_field(tag, k, v)
        tags.append(tag)

    return tags


def _parse_sub_fields(elements: List[str]) -> Dict[str, str]:
    """Parse the sub-fields of a ``rate`` / ``unit`` tag (elements after ``[1]``).

    Splits each on the **first** colon; ignores an element with no colon or an
    invalid prefix; keeps the **first** on a duplicate prefix.
    """
    out: Dict[str, str] = {}
    for element in elements:
        colon = element.find(":")
        if colon == -1:
            continue  # not a sub-field
        prefix = element[:colon]
        if not _PREFIX_RE.match(prefix):
            continue  # invalid prefix -- ignore
        if prefix in out:
            continue  # keep first
        out[prefix] = element[colon + 1 :]
    return out


def _split_unknown(fields: Dict[str, str], known: frozenset) -> Dict[str, str]:
    return {k: v for k, v in fields.items() if k not in known}


def parse_telemetry_tags(tags: Tags) -> Telemetry:
    """Decode Nostr event tags into a :class:`Telemetry` gauge.

    Reads the first ``v`` and ``g``, the ``rate`` total if present, and each
    ``unit``; unknown sub-fields and unknown top-level tags are ignored (captured
    in ``unknown``). Labels (``msn``) are normalized to lowercase.
    """
    telemetry = create_telemetry(version="", algorithm="")

    for tag in tags:
        if not tag:
            continue
        key = tag[0]

        if key == "v":
            if telemetry.version == "" and len(tag) >= 2:
                telemetry.version = tag[1]
        elif key == "g":
            if telemetry.algorithm == "" and len(tag) >= 2:
                telemetry.algorithm = tag[1].lower()
        elif key == "rate":
            if telemetry.total:
                continue  # keep the first total
            fields = _parse_sub_fields(list(tag[2:]))
            telemetry.total = TelemetryTotal(
                rate=tag[1] if len(tag) >= 2 else "",
                msn=fields.get("msn", "").lower(),
                unknown=_split_unknown(fields, _KNOWN_TOTAL),
            )
        elif key == "unit":
            unit_id = tag[1] if len(tag) >= 2 else ""
            if not unit_id:
                continue  # a unit id MUST be non-empty
            fields = _parse_sub_fields(list(tag[2:]))
            telemetry.units.append(
                TelemetryUnit(
                    id=unit_id,
                    rate=fields.get("rate", ""),
                    msn=fields.get("msn", "").lower(),
                    n=fields.get("n", ""),
                    rej=fields.get("rej", ""),
                    last=fields.get("last", ""),
                    ua=fields.get("ua", ""),
                    unknown=_split_unknown(fields, _KNOWN_UNIT),
                )
            )
        # Any other top-level tag is ignored (forward-compatibility).

    return telemetry


def effective_total_rate(telemetry: Telemetry) -> int:
    """The gauge's effective total rate as an exact ``int``.

    The declared ``rate`` total if present, else the big-integer sum of the unit
    ``rate:`` values (SNP-05 "Building each app"). A non-integer rate contributes
    ``0``.
    """
    if telemetry.total and _DIGITS_RE.match(telemetry.total.rate):
        return int(telemetry.total.rate)
    total = 0
    for unit in telemetry.units:
        if _DIGITS_RE.match(unit.rate):
            total += int(unit.rate)
    return total


def validate_telemetry_event(content: str, tags: Tags) -> None:
    """Validate a Telemetry (kind 20500) event against SNP-05's shape rules (T3, T5).

    ``content`` MUST be empty; **exactly one** ``v`` and **exactly one** ``g``; **at
    least one** of a ``rate`` total or a ``unit`` tag; and every ``unit``'s id
    (element ``[1]``) MUST be non-empty with a ``rate:`` sub-field present. Unknown
    sub-fields / tags are **never** a rejection (T4). Raises on the first violation.
    """
    if content != "":
        raise SharenoteError("telemetry content must be empty (T3)")
    v_count = g_count = 0
    has_rate = False
    units: List[List[str]] = []

    for tag in tags:
        if not tag:
            continue
        if tag[0] == "v":
            v_count += 1
        elif tag[0] == "g":
            g_count += 1
        elif tag[0] == "rate":
            has_rate = True
        elif tag[0] == "unit":
            units.append(tag)

    if v_count != 1:
        raise SharenoteError("telemetry requires exactly one v tag (T3)")
    if g_count != 1:
        raise SharenoteError("telemetry requires exactly one g tag (T3)")
    if not has_rate and not units:
        raise SharenoteError("telemetry requires at least one of a rate or a unit tag (T3)")
    for unit in units:
        if not (unit[1].strip() if len(unit) >= 2 else ""):
            raise SharenoteError("telemetry unit id (element 1) must be non-empty (T5)")
        has_rate_sub = any(
            f.find(":") > 0 and f[: f.find(":")] == "rate" for f in unit[2:]
        )
        if not has_rate_sub:
            raise SharenoteError(
                f"telemetry unit {unit[1]!r} is missing its rate: sub-field (T5)"
            )
