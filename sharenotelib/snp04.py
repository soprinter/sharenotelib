"""SNP-04 Work Offer: the ``kind:1726`` offer, answering checks, contributions and the reward split.

* :class:`Offer` — build (``to_event``) and validate (``from_event``, raising :class:`InvalidOffer` with the
  :class:`Rule` broken).
* :func:`answer` — whether a note answers an offer, naming the first :class:`AnswerCheck` that fails.
* :class:`Contributions` / :func:`contributions` / :func:`reward_split` — each identity's weight over the notes that answer, each proof once,
  and the reward split by SNP-01 §Splitting a reward.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Mapping, Optional, Union

from . import snp01, snp02
from .errors import SharenoteError
from .nostr import Event, is_hex64, sign_event, verify_event
from .snp01 import Note, Outcome, Recipient, Registry, Tally, ZBit
from .snp03 import MAX_RELAYS, is_decimal, is_relay_url

__all__ = [
    "OFFER_KIND",
    "MAX_VIA_KIND",
    "METHODS",
    "Rule",
    "InvalidOffer",
    "Reward",
    "Offer",
    "AnswerCheck",
    "Answer",
    "answer",
    "Contribution",
    "Contributions",
    "contributions",
    "reward_split",
    "counts_for_reward",
    "Mode",
    "note_filter",
    "via_event_filter",
]

OFFER_KIND = 1726
MAX_CLOSES = 2**53 - 1  # SNP-04 closes: Unix seconds, at most 2^53 - 1
MAX_VIA_KIND = 65535
METHODS = ("lightning", "onchain")
_POSITIVE = re.compile(r"[1-9][0-9]*")


class Rule(str, Enum):
    """The validity conditions of an offer (SNP-04 §The offer)."""

    SIGNED = "a signed kind:1726 event"
    ONE_G = "exactly one g"
    ONE_Z = "exactly one z"
    RELAY = "at least one relay"
    MAX_RELAYS = "at most 8 relays"
    ONE_REWARD = "at most one reward"
    ONE_CLOSES = "at most one closes"
    ONE_TARGET = "at most one target"
    WELL_FORMED = "every listed tag well-formed"
    ONE_PER_METHOD = "one tag per method"
    ONE_PER_VIA = "one tag per via kind"
    METHOD_WITH_REWARD = "method with reward only"
    VIA_WITH_TARGET = "via with target only"


class Mode(str, Enum):
    """What an offer rewards work bound to (SNP-04 §Answering an offer)."""

    OFFER = "offer"  # neither target nor via: the offer's own id
    TARGET = "target"  # target only
    VIA = "via"  # target and via: events of a via kind referencing the target


class InvalidOffer(SharenoteError):
    def __init__(self, rule: Rule, detail: str = ""):
        super().__init__(f"{rule.value}{': ' + detail if detail else ''}")
        self.rule = rule


@dataclass(frozen=True)
class Reward:
    """``["reward", amount, unit]``: a positive integer of the smallest indivisible ``unit``."""

    amount: int
    unit: str

    def __post_init__(self) -> None:
        if not isinstance(self.amount, int) or self.amount < 1 or not isinstance(self.unit, str) or not self.unit:
            raise InvalidOffer(Rule.WELL_FORMED, "reward is a positive integer and a unit")


@dataclass(frozen=True)
class _Meta:
    pubkey: Optional[str] = None
    created_at: Optional[int] = None
    event_id: Optional[str] = None


@dataclass(frozen=True)
class Offer:
    """A work offer. ``template`` is the event ``content``. Parsed offers carry their issuer, time and id."""

    algorithm: str
    zbit: ZBit
    relays: tuple[str, ...]
    template: str = ""
    reward: Optional[Reward] = None
    methods: tuple[str, ...] = ()
    closes: Optional[int] = None
    target: Optional[str] = None
    via: tuple[int, ...] = ()
    meta: _Meta = field(default_factory=_Meta, compare=False)

    def __post_init__(self) -> None:
        for name in ("relays", "methods", "via"):
            object.__setattr__(self, name, tuple(getattr(self, name)))
        if not isinstance(self.zbit, ZBit):
            raise InvalidOffer(Rule.WELL_FORMED, "z is a Z-bit")
        if not self.relays:
            raise InvalidOffer(Rule.RELAY)
        if len(self.relays) > MAX_RELAYS:
            raise InvalidOffer(Rule.MAX_RELAYS)
        if not all(is_relay_url(r) for r in self.relays):
            raise InvalidOffer(Rule.WELL_FORMED, "relay is a wss:// URL")
        if self.closes is not None and (not isinstance(self.closes, int) or not 0 <= self.closes <= MAX_CLOSES):
            raise InvalidOffer(Rule.WELL_FORMED, "closes is a Unix time, at most 2^53 - 1")
        if self.target is not None and not is_hex64(self.target):
            raise InvalidOffer(Rule.WELL_FORMED, "target is a 64-hex event id")
        if any(m not in METHODS for m in self.methods):
            raise InvalidOffer(Rule.WELL_FORMED, "method is lightning or onchain")
        if any(not isinstance(k, int) or not 0 <= k <= MAX_VIA_KIND for k in self.via):
            raise InvalidOffer(Rule.WELL_FORMED, "via is a kind, at most 65535")
        if len(set(self.methods)) != len(self.methods):
            raise InvalidOffer(Rule.ONE_PER_METHOD)
        if len(set(self.via)) != len(self.via):
            raise InvalidOffer(Rule.ONE_PER_VIA)
        if self.methods and self.reward is None:
            raise InvalidOffer(Rule.METHOD_WITH_REWARD)
        if self.via and self.target is None:
            raise InvalidOffer(Rule.VIA_WITH_TARGET)

    # -- event
    def tags(self) -> list[list[str]]:
        t = [["g", self.algorithm], ["z", str(self.zbit)]]
        if self.reward:
            t.append(["reward", str(self.reward.amount), self.reward.unit])
        t += [["method", m] for m in self.methods]
        if self.closes is not None:
            t.append(["closes", str(self.closes)])
        if self.target is not None:
            t.append(["target", self.target])
        t += [["via", str(k)] for k in self.via]
        return t + [["relay", r] for r in self.relays]

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        return sign_event(sk, OFFER_KIND, self.tags(), self.template, created_at)

    @classmethod
    def from_event(cls, ev: Event, registry: Registry = snp02.REGISTRY) -> "Offer":
        """Validate an offer event; raises :class:`InvalidOffer` naming the first rule broken. Unlisted tags are
        ignored."""
        if ev.kind != OFFER_KIND or not verify_event(ev):
            raise InvalidOffer(Rule.SIGNED)
        for name, rule, lo, hi in (
            ("g", Rule.ONE_G, 1, 1),
            ("z", Rule.ONE_Z, 1, 1),
            ("relay", Rule.RELAY, 1, None),
            ("relay", Rule.MAX_RELAYS, 0, MAX_RELAYS),
            ("reward", Rule.ONE_REWARD, 0, 1),
            ("closes", Rule.ONE_CLOSES, 0, 1),
            ("target", Rule.ONE_TARGET, 0, 1),
        ):
            n = ev.count(name)
            if n < lo or (hi is not None and n > hi):
                raise InvalidOffer(rule)
        arity = {"g": 1, "z": 1, "reward": 2, "method": 1, "closes": 1, "target": 1, "via": 1, "relay": 1}
        for t in ev.tags:
            if t and t[0] in arity and len(t) < 1 + arity[t[0]]:
                raise InvalidOffer(Rule.WELL_FORMED, f"{t[0]} tag is missing a value")
        g = ev.all("g")[0][0]
        if g not in registry:
            raise InvalidOffer(Rule.WELL_FORMED, "g is not a registry id")
        try:
            zbit = ZBit.parse(ev.all("z")[0][0])
        except ValueError:
            raise InvalidOffer(Rule.WELL_FORMED, "z is not a canonical Z-bit") from None
        reward = None
        if ev.count("reward"):
            amount, unit = ev.all("reward")[0][:2]
            if not _POSITIVE.fullmatch(amount) or not unit:
                raise InvalidOffer(Rule.WELL_FORMED, "reward is a positive integer without leading zeros, and a unit")
            reward = Reward(int(amount), unit)
        closes = None
        if ev.count("closes"):
            c = ev.all("closes")[0][0]
            if not is_decimal(c) or int(c) > MAX_CLOSES:
                raise InvalidOffer(Rule.WELL_FORMED, "closes is base-10 without leading zeros, at most 2^53 - 1")
            closes = int(c)
        vias = []
        for (v, *_) in ev.all("via"):
            if not is_decimal(v) or int(v) > MAX_VIA_KIND:
                raise InvalidOffer(Rule.WELL_FORMED, "via is decimal without leading zeros, at most 65535")
            vias.append(int(v))
        target = ev.all("target")[0][0] if ev.count("target") else None
        return cls(
            g,
            zbit,
            tuple(r[0] for r in ev.all("relay")),
            ev.content,
            reward,
            tuple(m[0] for m in ev.all("method")),
            closes,
            target,
            tuple(vias),
            _Meta(ev.pubkey, ev.created_at, ev.id),
        )

    # -- what the offer rewards
    @property
    def id(self) -> str:
        if self.meta.event_id is None:
            raise SharenoteError("the offer has no id until it is an event (use Offer.from_event)")
        return self.meta.event_id

    @property
    def mode(self) -> "Mode":
        """What the offer rewards work bound to: the offer itself, its target, or events of a ``via`` kind."""
        if self.target is None:
            return Mode.OFFER
        return Mode.VIA if self.via else Mode.TARGET

    @property
    def rewarded_binding(self) -> Optional[str]:
        """The binding the offer rewards, hex: its id, or its target; None for a ``via`` offer (an event's id)."""
        if self.via:
            return None
        return self.target if self.target is not None else self.id


# ------------------------------------------------------------------------------------------------ answering


class AnswerCheck(str, Enum):
    """The checks a note answering an offer must pass, in the order they are made."""

    ATTRIBUTED = "verifies ATTRIBUTED"
    ALGORITHM = "algorithm equals g"
    BINDING_OFFER = "binding is the offer id"
    BINDING_TARGET = "binding is the target id"
    BINDING_EVENT = "binding is an event of a via kind"
    ZBIT = "target at most the z target"
    EVENT_SIGNED = "event id and signature verify"
    EVENT_KIND = "event kind in via"
    EVENT_TARGET = "event references the target"
    EVENT_IDENTITY = "event signed by the note's identity"


@dataclass(frozen=True)
class Answer:
    failed: Optional[AnswerCheck]
    outcome: Outcome

    @property
    def ok(self) -> bool:
        return self.failed is None

    @property
    def note(self) -> Note:
        return self.outcome.note


Verifiable = Union[bytes, Outcome]


def _outcome(note: Verifiable, registry: Registry) -> Outcome:
    return note if isinstance(note, Outcome) else snp01.verify(note, registry)


def answer(offer: Offer, note: Verifiable, event: Optional[Event] = None, registry: Registry = snp02.REGISTRY) -> Answer:
    """Does ``note`` (record bytes, or an already computed :class:`Outcome`) answer ``offer``?

    For an offer with ``via``, ``event`` is the event the note is bound to (None when there is none).
    """
    out = _outcome(note, registry)
    if not out.ok:
        return Answer(AnswerCheck.ATTRIBUTED, out)
    rec = out.record
    assert rec is not None
    if rec.algorithm != offer.algorithm:
        return Answer(AnswerCheck.ALGORITHM, out)
    b = rec.binding.hex()
    if offer.via:
        if event is None or b != event.id:
            return Answer(AnswerCheck.BINDING_EVENT, out)
    elif offer.target is not None:
        if b != offer.target:
            return Answer(AnswerCheck.BINDING_TARGET, out)
    elif b != offer.id:
        return Answer(AnswerCheck.BINDING_OFFER, out)
    if rec.target > offer.zbit.target:
        return Answer(AnswerCheck.ZBIT, out)
    if offer.via:
        assert event is not None
        if not verify_event(event):
            return Answer(AnswerCheck.EVENT_SIGNED, out)
        if event.kind not in offer.via:
            return Answer(AnswerCheck.EVENT_KIND, out)
        if not any(len(t) >= 2 and t[0] == "e" and t[1] == offer.target for t in event.tags):
            return Answer(AnswerCheck.EVENT_TARGET, out)
        if event.pubkey != rec.identity.hex():
            return Answer(AnswerCheck.EVENT_IDENTITY, out)
    return Answer(None, out)


# ------------------------------------------------------------------------------------------------ contributions


@dataclass
class Contribution:
    """One identity's notes that answer an offer, each proof once."""

    identity: str
    tally: Tally

    @property
    def weight(self) -> int:
        return self.tally.weight

    @property
    def min_h(self) -> bytes:
        m = self.tally.min_h
        assert m is not None
        return m

    @property
    def zbit(self) -> ZBit:
        return self.tally.zbit


def contributions(
    offer: Offer,
    notes: Iterable[Verifiable],
    events: Iterable[Event] = (),
    registry: Registry = snp02.REGISTRY,
) -> dict[str, Contribution]:
    """Group the notes that answer ``offer`` by identity (hex), each (``algorithm``, ``H``) once.

    These are public contributions: every answering note counts, whenever it arrived. For the reward, the issuer
    passes only the notes it first saw inside the reward window — filter them with :func:`counts_for_reward` first
    (SNP-04 §Contributions, SNP-05 cutoff).

    ``events`` — for a ``via`` offer, the events found by :func:`via_event_filter`; each note is matched to the
    event whose id is its binding.
    """
    by_id = {e.id: e for e in events}
    c = Contributions(offer, registry)
    for n in notes:
        o = _outcome(n, registry)
        c.add(o, by_id.get(o.record.binding.hex()) if (offer.via and o.record is not None) else None)
    return c.workers()


class Contributions:
    """A running count of the notes that answer one offer (SNP-04 §Contributions), grouped by identity (hex), each
    (``algorithm``, ``H``) once. It does not know when the issuer first saw a note: for the reward, add only notes for
    which :func:`counts_for_reward` holds."""

    def __init__(self, offer: Offer, registry: Registry = snp02.REGISTRY):
        self.offer, self.registry = offer, registry
        self._by: dict[str, Contribution] = {}
        self._seen: set[snp01.NoteKey] = set()

    def add(self, note: Verifiable, event: Optional[Event] = None) -> bool:
        """Check that ``note`` answers the offer (:func:`answer`; ``event`` for ``via``) and count it: whether it was
        counted now (False when it does not answer or was counted already)."""
        a = answer(self.offer, note, event, self.registry)
        return a.ok and self.add_note(a.note)

    def add_note(self, note: Note) -> bool:
        """Count a note the caller has already checked answers the offer — the ``note`` of an ``ok`` :func:`answer`
        — without verifying it again: False when it was counted already. The caller guarantees that verification;
        ``add_note`` checks only that the note is in the offer's algorithm (else :class:`snp01.MixedAlgorithms`,
        nothing counted)."""
        if note.record.algorithm != self.offer.algorithm:
            raise snp01.MixedAlgorithms(f"{note.record.algorithm} cannot be added to a {self.offer.algorithm} sum")
        if note.key in self._seen:
            return False
        ident = note.identity.hex()
        c = self._by.setdefault(ident, Contribution(ident, Tally(self.offer.algorithm)))
        c.tally.add(note)
        self._seen.add(note.key)
        return True

    def has(self, key: snp01.NoteKey) -> bool:
        """Whether the note with this (algorithm, H) is counted."""
        return key in self._seen

    def __len__(self) -> int:
        return len(self._seen)

    def workers(self) -> dict[str, Contribution]:
        """The contributions by identity (hex), in the order each identity was first counted."""
        return dict(self._by)


def reward_split(offer: Offer, counted: Mapping[str, Contribution]) -> dict[str, int]:
    """Split the offer's reward over the issuer's counted contributions (SNP-01 §Splitting a reward).

    Empty when the offer has no reward or nothing was counted.
    """
    if offer.reward is None or not counted:
        return {}
    idents = list(counted)
    shares = snp01.split(offer.reward.amount, [Recipient(counted[i].weight, int.from_bytes(counted[i].min_h, "big")) for i in idents])
    return dict(zip(idents, shares))


def counts_for_reward(offer: Offer, first_seen: int, published_at: Optional[int] = None) -> bool:
    """Whether the issuer counts a note it first saw at ``first_seen`` for the reward: seen at or after it published the
    offer (``published_at``, default the offer's ``created_at``) and strictly before ``closes``."""
    start = offer.meta.created_at if published_at is None else published_at
    if start is None:
        raise SharenoteError("published_at is needed for an offer that is not an event")
    return first_seen >= start and (offer.closes is None or first_seen < offer.closes)


def note_filter(bindings: Iterable[str]) -> dict:
    """``{"kinds":[1723], "#b":[...]}`` — notes bound to these ids."""
    return {"kinds": [snp01.KIND], "#b": list(bindings)}


def via_event_filter(offer: Offer) -> dict:
    """For a ``via`` offer: the events of its kinds that reference its target."""
    if not offer.via:
        raise SharenoteError("the offer has no via")
    return {"kinds": list(offer.via), "#e": [offer.target]}
