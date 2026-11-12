"""**Identity** -- a role-neutral discovery profile (kind ``10500``, SNP-02).

One **replaceable** event in which any pubkey declares the algorithms it works
(``g``, the discovery key), the roles it plays (``role``), where to reach it
(``endpoint``), and where to pay it (``addr``). It carries **no proof and confers
no trust** -- a counterparty discovers an Identity, then trusts only the
``ATTRIBUTED`` Sharenotes that pubkey has signed. Standing is **computed**
(:func:`compute_standing`), never read from this event.

Replaces the superseded miner (``10520``) + pool (``10521``) kinds with one
role-neutral kind.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional

from .errors import SharenoteError
from .kinds import Kind, Tags
from .snp01.label import label_from_difficulty
from .snp01.registry import AlgorithmEntry
from .snp01.sharenote import SharenoteEventLike, verify_sharenote

__all__ = [
    "IdentityEndpoint",
    "IdentityAddr",
    "IdentityProfile",
    "Identity",
    "StandingResult",
    "create_identity_profile",
    "create_identity",
    "create_miner_identity",
    "create_pool_identity",
    "build_identity_tags",
    "build_identity_content",
    "parse_identity_tags",
    "parse_identity_content",
    "validate_identity_event",
    "identity_works_algorithm",
    "discovery_filter",
    "compute_standing",
]

_DECIMAL_RE = re.compile(r"^\d+$")


@dataclass
class IdentityEndpoint:
    """A reachability hint (``["endpoint", "<uri>", "<type>"]``)."""

    uri: str = ""
    #: The endpoint type, e.g. ``relay``, ``stratum``, ``http``.
    type: str = ""


@dataclass
class IdentityAddr:
    """An advisory receiving address (``["addr", "<system>", "<address>"]``)."""

    #: A **decimal** chain/system id (never hex -- SNP-01 Wire Conventions).
    system: str = ""
    #: That system's native address.
    address: str = ""


@dataclass
class IdentityProfile:
    """A kind-0-style profile (the Identity ``content``, all fields optional)."""

    name: str = ""
    about: str = ""
    picture: str = ""
    website: str = ""


@dataclass
class Identity:
    """A pubkey's self-declared, replaceable discovery profile (kind 10500)."""

    KIND = Kind.IDENTITY

    #: The schema version (the ``v`` tag).
    version: str = "1"
    #: Algorithms this identity works -- lowercase registry ids; the ``#g`` key.
    algorithms: List[str] = field(default_factory=list)
    #: Advisory capabilities, e.g. ``minter``, ``issuer``.
    roles: List[str] = field(default_factory=list)
    #: Reachability hints.
    endpoints: List[IdentityEndpoint] = field(default_factory=list)
    #: Advisory receiving addresses.
    addrs: List[IdentityAddr] = field(default_factory=list)
    #: Optional kind-0-style metadata (empty fields => no ``content``).
    profile: IdentityProfile = field(default_factory=IdentityProfile)


def create_identity_profile(**partial: str) -> IdentityProfile:
    """Create an :class:`IdentityProfile`, filling defaults for omitted fields."""
    return IdentityProfile(
        name=partial.get("name", ""),
        about=partial.get("about", ""),
        picture=partial.get("picture", ""),
        website=partial.get("website", ""),
    )


def create_identity(
    *,
    version: str = "1",
    algorithms: Optional[List[str]] = None,
    roles: Optional[List[str]] = None,
    endpoints: Optional[List[IdentityEndpoint]] = None,
    addrs: Optional[List[IdentityAddr]] = None,
    profile: Optional[IdentityProfile] = None,
) -> Identity:
    """Create an :class:`Identity`, filling defaults for omitted fields."""
    return Identity(
        version=version,
        algorithms=list(algorithms) if algorithms else [],
        roles=list(roles) if roles else [],
        endpoints=list(endpoints) if endpoints else [],
        addrs=list(addrs) if addrs else [],
        profile=profile if profile is not None else IdentityProfile(),
    )


def create_miner_identity(**partial) -> Identity:
    """Create a minter-flavoured :class:`Identity` (defaults ``role`` to ``minter``).

    The merged replacement for the superseded miner identity (``10520``).
    """
    identity = create_identity(**partial)
    if not identity.roles:
        identity.roles = ["minter"]
    return identity


def create_pool_identity(**partial) -> Identity:
    """Create an issuer-flavoured :class:`Identity` (defaults ``role`` to ``issuer``).

    The merged replacement for the superseded pool identity (``10521``).
    """
    identity = create_identity(**partial)
    if not identity.roles:
        identity.roles = ["issuer"]
    return identity


def build_identity_tags(identity: Identity) -> Tags:
    """Encode an :class:`Identity` as Nostr event tags.

    ``["v",...]``, one ``["g",...]`` per algorithm (lowercase), one ``["role",...]``
    per role, one ``["endpoint",<uri>,<type>]`` and one ``["addr",<system>,
    <address>]`` each.
    """
    tags: Tags = [["v", identity.version or "1"]]
    for g in identity.algorithms:
        tags.append(["g", g.lower()])
    for role in identity.roles:
        tags.append(["role", role])
    for ep in identity.endpoints:
        tags.append(["endpoint", ep.uri, ep.type])
    for addr in identity.addrs:
        tags.append(["addr", addr.system, addr.address])
    return tags


def build_identity_content(identity: Identity) -> str:
    """Encode an :class:`Identity`'s profile as the event ``content`` (JSON or empty)."""
    p = identity.profile
    if not p.name and not p.about and not p.picture and not p.website:
        return ""
    out: Dict[str, str] = {}
    if p.name:
        out["name"] = p.name
    if p.about:
        out["about"] = p.about
    if p.picture:
        out["picture"] = p.picture
    if p.website:
        out["website"] = p.website
    return json.dumps(out, separators=(",", ":"), ensure_ascii=False)


def parse_identity_tags(tags: Tags) -> Identity:
    """Decode Nostr event tags into an :class:`Identity`.

    A tag this profile does not define is **ignored** (V3). ``g`` values are
    lowercased.
    """
    identity = create_identity(version="")
    for tag in tags:
        if not tag:
            continue
        key = tag[0]
        if key == "v":
            if identity.version == "" and len(tag) >= 2:
                identity.version = tag[1]
        elif key == "g" and len(tag) >= 2:
            identity.algorithms.append(tag[1].lower())
        elif key == "role" and len(tag) >= 2:
            identity.roles.append(tag[1])
        elif key == "endpoint" and len(tag) >= 2:
            identity.endpoints.append(
                IdentityEndpoint(uri=tag[1], type=tag[2] if len(tag) >= 3 else "")
            )
        elif key == "addr" and len(tag) >= 3:
            identity.addrs.append(IdentityAddr(system=tag[1], address=tag[2]))
    if identity.version == "":
        identity.version = "1"
    return identity


def parse_identity_content(content: str, identity: Identity) -> None:
    """Merge profile metadata parsed from the event ``content`` into ``identity``."""
    if not content:
        return
    parsed = json.loads(content)
    identity.profile.name = parsed.get("name") or ""
    identity.profile.about = parsed.get("about") or ""
    identity.profile.picture = parsed.get("picture") or ""
    identity.profile.website = parsed.get("website") or ""


def validate_identity_event(content: str, tags: Tags) -> None:
    """Validate an Identity (kind 10500) event against SNP-02's shape rules (V3).

    **Exactly one** ``v``; every ``g`` value lowercase; every ``addr`` ``<system>``
    a decimal integer; and, when non-empty, ``content`` valid JSON. An **unknown
    tag is ignored, never a rejection**. The Identity **proves nothing** -- it has
    no other hard checks (V4). Raises on the first violation.
    """
    if content:
        try:
            json.loads(content)
        except (ValueError, TypeError) as exc:
            raise SharenoteError("identity content must be valid JSON (V3)") from exc
    v_count = 0
    for tag in tags:
        if not tag:
            continue
        if tag[0] == "v":
            v_count += 1
        elif tag[0] == "g":
            g = tag[1] if len(tag) >= 2 else ""
            if g != g.lower():
                raise SharenoteError(f"identity g value {g!r} must be lowercase (V3)")
        elif tag[0] == "addr":
            system = tag[1] if len(tag) >= 2 else ""
            if not _DECIMAL_RE.match(system):
                raise SharenoteError(
                    f"identity addr system {system!r} must be decimal (V3)"
                )
    if v_count != 1:
        raise SharenoteError("identity requires exactly one v tag (V3)")


def identity_works_algorithm(identity: Identity, g: str) -> bool:
    """Whether an :class:`Identity` declares it works algorithm ``g`` (discovery)."""
    return g.lower() in identity.algorithms


def discovery_filter(algorithms: List[str]) -> Dict[str, object]:
    """The relay-native discovery filter for identities working the given algorithms.

    ``{"kinds":[10500],"#g":[...]}`` (tag-value OR). A relay answers it from the
    indexed ``g`` tag without parsing event bodies (SNP-02 Discovery).
    """
    return {"kinds": [10500], "#g": [g.lower() for g in algorithms]}


@dataclass(frozen=True)
class StandingResult:
    """The computed standing of a pubkey in one algorithm (SNP-02 Reputation)."""

    #: The count of distinct ``ATTRIBUTED`` proof hashes in this algorithm.
    n: int
    #: The exact ``D``-sum ``sum(2**256 / to_int(H))`` over those distinct hashes.
    d_sum: int
    #: The display label of ``d_sum`` (a projection; never a value -- A2).
    label: str


def compute_standing(
    shares: List[SharenoteEventLike],
    algorithm: str,
    registry: Optional[Mapping[str, AlgorithmEntry]] = None,
) -> StandingResult:
    """Compute a pubkey's **standing** in one algorithm from the shares it signed.

    (SNP-02 Reputation / SNP-01 A1): verify each share, keep only ``ATTRIBUTED``,
    restrict to the given ``algorithm``, **dedup by proof hash ``H``**, and **sum
    exact ``D``** as an integer. Standing is computed, never asserted -- a
    re-publish (same ``H``), another algorithm, an ``UNATTRIBUTED`` (header-class
    Tier-1), and a wrong-identity ``REJECT`` note all contribute **zero**.

    ``shares`` are assumed to be a single pubkey's notes. Each share's ``pubkey``
    is its signer. Signature verification (A4) is the caller's responsibility (see
    :func:`sharenotelib.snp01.verify.verify_event`).
    """
    target = algorithm.lower()
    seen: Dict[str, int] = {}  # distinct H -> D
    for share in shares:
        result = verify_sharenote(share, registry)
        if result.verdict != "ATTRIBUTED":
            continue
        if result.algorithm != target:
            continue
        if result.H is None or result.difficulty is None:
            continue
        if result.H not in seen:
            seen[result.H] = result.difficulty
    d_sum = sum(seen.values())
    return StandingResult(
        n=len(seen),
        d_sum=d_sum,
        label=label_from_difficulty(d_sum) if d_sum > 0 else "0z00",
    )
