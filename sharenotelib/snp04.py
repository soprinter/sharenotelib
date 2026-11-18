"""SNP-04 Work Offer: the ``kind:1726`` offer, its pricing, answering checks, contributions and the reward split.

* :class:`Offer` — build (``to_event``) and validate (``from_event``, raising :class:`InvalidOffer` with the
  :class:`Rule` broken). Its :class:`Pricing` (``pot``, ``per_note``, or a case this reader does not know and so
  counts on no pay from) and its :class:`Stratum` endpoints.
* per_note: :meth:`Offer.period`, :meth:`Offer.period_of`; the cap spent in list order (:func:`spend_cap`,
  :func:`part_amounts`, in units of 1/W(z) of the method's unit); an ``ln:`` guest's pay (:func:`ln_guest_pay`).
* A guest's username (:func:`parse_username`) and options (:func:`parse_options`).
* :func:`answer` — whether a note answers an offer, naming the first :class:`AnswerCheck` that fails.
* :class:`Contributions` / :func:`contributions` / :func:`reward_split` — each identity's weight over the notes that
  answer, each proof once, and the reward split by SNP-01 §Splitting a reward.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from . import secp256k1, snp01, snp02, snp03
from .errors import SharenoteError
from .nostr import Event, created_at_in_range, is_hex64, scalar_text, sign_event, verify_event
from .snp01 import Note, Outcome, Recipient, Registry, Tally, ZBit
from .snp03 import MAX_RELAYS, is_relay_url

__all__ = [
    "OFFER_KIND",
    "MAX_VIA_KIND",
    "MAX_STRATUM",
    "MAX_NUMBER",
    "MIN_PERIOD",
    "METHOD_LIGHTNING",
    "PRICING_POT",
    "PRICING_PER_NOTE",
    "Rule",
    "InvalidOffer",
    "Reward",
    "Pricing",
    "Stratum",
    "is_stratum_url",
    "Offer",
    "Due",
    "Owed",
    "spend_cap",
    "spent",
    "part_amounts",
    "ln_guest_pay",
    "CODE_BAD_USERNAME",
    "CODE_BAD_OPTION",
    "CODE_RIG_AUTH",
    "CODE_NIP05_UNRESOLVED",
    "CODE_INTERNAL",
    "WHY_NOT_CRITICAL",
    "WHITE_SPACE",
    "WHY_WORKER",
    "WHY_LENGTH",
    "WHY_FORBIDDEN_CHAR",
    "WHY_WHITESPACE",
    "WHY_KEY",
    "WHY_NIP05_DOMAIN",
    "WHY_SCHEME",
    "WHY_NIP05_LOCAL",
    "WHY_LN_ADDRESS",
    "WHY_NIP05_ROOT",
    "WHY_POOL_USERNAME",
    "WHY_RIG_NAME",
    "OPTION_RIG",
    "STRATUM_UNAUTHORIZED",
    "MAX_RIG_NAME",
    "RigAuthError",
    "RigNotCriticalError",
    "Nip05UnresolvedError",
    "authorize_error",
    "check_rig",
    "pot_msat",
    "MAX_IDENTITY",
    "MAX_WORKER",
    "SCHEME_LIGHTNING",
    "BadUsername",
    "BadOption",
    "IdentityKind",
    "Username",
    "parse_username",
    "Option",
    "parse_options",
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
MAX_NUMBER = 2**53 - 1  # a count of seconds or items, and closes
MAX_CLOSES = MAX_NUMBER
MAX_VIA_KIND = 65535
MAX_STRATUM = 8
MIN_PERIOD = 3600  # the shortest per_note settlement period, seconds
METHOD_LIGHTNING = "lightning"  # the one method SNP-04 defines; its unit is the Lightning msat
PRICING_POT = "pot"
PRICING_PER_NOTE = "per_note"
_DECIMAL = re.compile(r"0|[1-9][0-9]*")
_POSITIVE = re.compile(r"[1-9][0-9]*")


def _is_decimal(s: object) -> bool:
    """A base-10 integer without leading zeros (ASCII digits only: ``str.isdigit`` would take ``"١"``)."""
    return isinstance(s, str) and _DECIMAL.fullmatch(s) is not None


def _is_positive(s: object) -> bool:
    return isinstance(s, str) and _POSITIVE.fullmatch(s) is not None


def _number(s: object) -> Optional[int]:
    """A decimal of at most 2^53 − 1, else None."""
    if not isinstance(s, str) or not _is_decimal(s):
        return None
    v = int(s)
    return v if v <= MAX_NUMBER else None


def _nat(v: object, name: str) -> int:
    """An exact non-negative integer: never a float, a bool or a numeric string (int/float confusion)."""
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise TypeError(f"{name} is a non-negative int, not {type(v).__name__} {v!r}")
    return v


class Rule(str, Enum):
    """The validity conditions of an offer (SNP-04 §The offer), as the vectors name them, in the order checked."""

    SIGNED = "a signed kind:1726 event"
    CREATED_AT = "created-at-range"  # created_at at most 2^53 − 1 (JS-1)
    ONE_G = "exactly one g"
    ONE_Z = "exactly one z"
    RELAY = "at least one relay"
    MAX_RELAYS = "at most 8 relays"
    ONE_PRICING = "at most one pricing"
    ONE_REWARD = "at most one reward"
    ONE_CLOSES = "at most one closes"
    ONE_TARGET = "at most one target"
    MAX_STRATUM = "at most 8 stratum"
    WELL_FORMED = "every listed tag well-formed"
    ONE_PER_METHOD = "one method tag per method"
    ONE_PER_VIA = "one via tag per kind"
    REWARD = "reward exactly once with pricing pot, never with per_note or without pricing"
    METHOD = "method with pricing only, one or more"
    PER_NOTE = "per_note with a stratum and exactly one method"
    STRATUM_MODE = "stratum only without target and via"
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
        if (not isinstance(self.amount, int) or isinstance(self.amount, bool) or self.amount < 1
                or not isinstance(self.unit, str) or not self.unit):
            raise InvalidOffer(Rule.WELL_FORMED, "reward is a positive integer and a unit")


@dataclass(frozen=True)
class Pricing:
    """An offer's ``pricing`` tag. For ``per_note``, ``rate`` and ``cap`` are in the unit the offer's one method fixes
    (lightning: Lightning msat) and ``period`` is in seconds. A case this reader does not know keeps its ``name`` and
    ``rest`` (its remaining elements); no rule of §Pricing is checked for it and it pays nothing to this reader."""

    name: str
    rate: Optional[int] = None
    cap: Optional[int] = None
    period: Optional[int] = None
    rest: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "rest", tuple(self.rest))
        if not isinstance(self.name, str) or not self.name:
            raise InvalidOffer(Rule.WELL_FORMED, "pricing names a case")
        if self.name == PRICING_PER_NOTE:
            for n in ("rate", "cap"):
                v = getattr(self, n)
                if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                    raise InvalidOffer(Rule.WELL_FORMED, f"per_note {n} is a positive integer")
            p = self.period
            if not isinstance(p, int) or isinstance(p, bool) or not MIN_PERIOD <= p <= MAX_NUMBER:
                raise InvalidOffer(Rule.WELL_FORMED, "per_note period is 3600 to 2^53 - 1 seconds")

    @property
    def case(self) -> str:
        return self.name

    @property
    def known(self) -> bool:
        """Whether the case is ``pot`` or ``per_note``."""
        return self.name in (PRICING_POT, PRICING_PER_NOTE)

    def tag(self) -> list[str]:
        if self.name == PRICING_POT:
            return ["pricing", PRICING_POT]
        if self.name == PRICING_PER_NOTE:
            return ["pricing", PRICING_PER_NOTE, str(self.rate), str(self.cap), str(self.period)]
        return ["pricing", self.name, *self.rest]

    @classmethod
    def parse(cls, t: Sequence[str]) -> "Pricing":
        """``["pricing", "pot"]``, ``["pricing", "per_note", <rate>, <cap>, <period>]`` — rate and cap positive
        decimals without leading zeros, unbounded; period a number from 3600 to 2^53 − 1 — or another case. Raises
        :class:`InvalidOffer` (``WELL_FORMED``)."""
        if len(t) < 2 or t[1] == "":
            raise InvalidOffer(Rule.WELL_FORMED, "pricing tag not in form")
        if t[1] == PRICING_POT:
            return cls(PRICING_POT)
        if t[1] == PRICING_PER_NOTE:
            if len(t) < 5 or not _is_positive(t[2]) or not _is_positive(t[3]):
                raise InvalidOffer(Rule.WELL_FORMED, "per_note rate and cap")
            period = _number(t[4])
            if period is None or period < MIN_PERIOD:
                raise InvalidOffer(Rule.WELL_FORMED, "per_note period")
            return cls(PRICING_PER_NOTE, int(t[2]), int(t[3]), period)
        return cls(t[1], rest=tuple(t[2:]))


def _is_hostname(h: str) -> bool:
    if len(h) > 253:
        return False
    for label in h.split("."):
        if not label or len(label) > 63 or label[0] == "-" or label[-1] == "-":
            return False
        if not all("a" <= c <= "z" or "A" <= c <= "Z" or "0" <= c <= "9" or c == "-" for c in label):
            return False
    return True


def _is_ip(h: str) -> bool:
    if "%" in h or not h.isascii():  # a zone is not an address; ipaddress takes "fe80::1%eth0"
        return False
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return False
    return True


def is_stratum_url(s: object) -> bool:
    """``stratum+tcp://<host>:<port>`` or ``stratum+ssl://<host>:<port>`` (the scheme in any case): a host (a DNS name
    or an IP address, IPv6 in brackets) and a port from 1 to 65535 without leading zeros, nothing else — no user, path,
    query (not even an empty ``?``) or fragment (an empty ``#`` is none)."""
    if not isinstance(s, str) or not s.isascii() or any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
        return False
    s, _, frag = s.partition("#")
    if frag or "?" in s:
        return False
    scheme, sep, rest = s.partition("://")
    if not sep or scheme.lower() not in ("stratum+tcp", "stratum+ssl"):
        return False
    if "/" in rest or "@" in rest or "%" in rest:
        return False
    if rest.startswith("["):
        close = rest.find("]")
        if close < 0 or rest[close + 1 : close + 2] != ":":
            return False
        host, port = rest[1:close], rest[close + 2 :]
        if not _is_ip(host) or ":" not in host:
            return False
    else:
        host, sep, port = rest.rpartition(":")
        if not sep or not host or ":" in host:
            return False
    if not port or not port.isdigit() or str(int(port)) != port or not 1 <= int(port) <= 65535:
        return False
    return _is_ip(host) or _is_hostname(host)


@dataclass(frozen=True)
class Stratum:
    """``["stratum", <url>, <rig key>]``: an endpoint of the issuer's mining server and the BIP-340 x-only key (64
    lowercase hex) of the rig behind it."""

    url: str
    rig_key: str

    def __post_init__(self) -> None:
        if not is_stratum_url(self.url) or not is_hex64(self.rig_key) or not secp256k1.is_valid_xonly(bytes.fromhex(self.rig_key)):
            raise InvalidOffer(Rule.WELL_FORMED, "stratum is a stratum+tcp/ssl URL and a rig key")

    def tag(self) -> list[str]:
        return ["stratum", self.url, self.rig_key]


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
    pricing: Optional[Pricing] = None
    stratum: tuple[Stratum, ...] = ()
    meta: _Meta = field(default_factory=_Meta, compare=False)

    def __post_init__(self) -> None:
        for name in ("relays", "methods", "via", "stratum"):
            object.__setattr__(self, name, tuple(getattr(self, name)))
        if not isinstance(self.zbit, ZBit):
            raise InvalidOffer(Rule.WELL_FORMED, "z is a Z-bit")
        if not self.relays:
            raise InvalidOffer(Rule.RELAY)
        if len(self.relays) > MAX_RELAYS:
            raise InvalidOffer(Rule.MAX_RELAYS)
        if len(self.stratum) > MAX_STRATUM:
            raise InvalidOffer(Rule.MAX_STRATUM)
        if not all(is_relay_url(r) for r in self.relays):
            raise InvalidOffer(Rule.WELL_FORMED, "relay is a wss:// URL")
        if self.closes is not None and (not isinstance(self.closes, int) or isinstance(self.closes, bool)
                                        or not 0 <= self.closes <= MAX_CLOSES):
            raise InvalidOffer(Rule.WELL_FORMED, "closes is a Unix time, at most 2^53 - 1")
        if self.target is not None and not is_hex64(self.target):
            raise InvalidOffer(Rule.WELL_FORMED, "target is a 64-hex event id")
        if any(not isinstance(m, str) or not m for m in self.methods):
            raise InvalidOffer(Rule.WELL_FORMED, "method names a method")
        if any(not isinstance(k, int) or isinstance(k, bool) or not 0 <= k <= MAX_VIA_KIND for k in self.via):
            raise InvalidOffer(Rule.WELL_FORMED, "via is a kind, at most 65535")
        if self.pricing is not None and not isinstance(self.pricing, Pricing):
            raise InvalidOffer(Rule.WELL_FORMED, "pricing is a Pricing")
        if any(not isinstance(st, Stratum) for st in self.stratum):
            raise InvalidOffer(Rule.WELL_FORMED, "stratum is a Stratum")
        if len(set(self.methods)) != len(self.methods):
            raise InvalidOffer(Rule.ONE_PER_METHOD)
        if len(set(self.via)) != len(self.via):
            raise InvalidOffer(Rule.ONE_PER_VIA)
        _check_modes(self)

    # -- event
    def tags(self) -> list[list[str]]:
        """g, z, pricing, reward, method…, closes, target, via…, stratum…, relay…."""
        t = [["g", self.algorithm], ["z", str(self.zbit)]]
        if self.pricing is not None:
            t.append(self.pricing.tag())
        if self.reward:
            t.append(["reward", str(self.reward.amount), self.reward.unit])
        t += [["method", m] for m in self.methods]
        if self.closes is not None:
            t.append(["closes", str(self.closes)])
        if self.target is not None:
            t.append(["target", self.target])
        t += [["via", str(k)] for k in self.via]
        t += [st.tag() for st in self.stratum]
        return t + [["relay", r] for r in self.relays]

    def to_event(self, sk: "int | bytes", created_at: int) -> Event:
        return sign_event(sk, OFFER_KIND, self.tags(), self.template, created_at)

    @classmethod
    def from_event(cls, ev: Event, registry: Registry = snp02.REGISTRY) -> "Offer":
        """Validate an offer event; raises :class:`InvalidOffer` naming the first rule broken: a signed kind:1726
        event; exactly one g (a registry id) and one z (a canonical Z-bit); 1 to 8 relays (wss); at most one
        pricing, reward, closes and target, at most 8 stratum; every listed tag well-formed, in tag order (a second
        tag of one method or one via kind is named where it stands); then via with target only, stratum only
        without target, method with pricing only, the reward exactly with pot, per_note with a stratum and exactly
        one method. Unlisted tags, and elements past those listed, are ignored."""
        if ev.kind != OFFER_KIND:
            raise InvalidOffer(Rule.SIGNED, f"kind {ev.kind}")
        if not created_at_in_range(ev):
            raise InvalidOffer(Rule.CREATED_AT, str(ev.created_at))
        if not verify_event(ev):
            raise InvalidOffer(Rule.SIGNED, "id or signature")
        for name, rule, lo, hi in (
            ("g", Rule.ONE_G, 1, 1),
            ("z", Rule.ONE_Z, 1, 1),
            ("relay", Rule.RELAY, 1, None),
            ("relay", Rule.MAX_RELAYS, 0, MAX_RELAYS),
            ("pricing", Rule.ONE_PRICING, 0, 1),
            ("reward", Rule.ONE_REWARD, 0, 1),
            ("stratum", Rule.MAX_STRATUM, 0, MAX_STRATUM),
            ("closes", Rule.ONE_CLOSES, 0, 1),
            ("target", Rule.ONE_TARGET, 0, 1),
        ):
            n = ev.count(name)
            if n < lo or (hi is not None and n > hi):
                raise InvalidOffer(rule, f"{n} {name} tags")
        g: Optional[str] = None
        zbit: Optional[ZBit] = None
        reward: Optional[Reward] = None
        pricing: Optional[Pricing] = None
        strata: list[Stratum] = []
        methods: list[str] = []
        closes: Optional[int] = None
        target: Optional[str] = None
        vias: list[int] = []
        relays: list[str] = []
        for t in ev.tags:
            if not t:
                continue

            def bad() -> InvalidOffer:
                return InvalidOffer(Rule.WELL_FORMED, repr(list(t)))

            name = t[0]
            if name == "g":
                if len(t) < 2 or t[1] not in registry:
                    raise bad()
                g = t[1]
            elif name == "z":
                try:
                    zbit = ZBit.parse(t[1]) if len(t) >= 2 else None
                except ValueError:
                    zbit = None
                if zbit is None:
                    raise bad()
            elif name == "reward":
                if len(t) < 3 or not _is_positive(t[1]) or t[2] == "":
                    raise bad()
                reward = Reward(int(t[1]), t[2])
            elif name == "pricing":
                pricing = Pricing.parse(t)
            elif name == "stratum":
                if len(t) < 3:
                    raise bad()
                try:
                    strata.append(Stratum(t[1], t[2]))
                except InvalidOffer:
                    raise bad() from None
            elif name == "method":
                if len(t) < 2 or t[1] == "":
                    raise bad()
                if t[1] in methods:
                    raise InvalidOffer(Rule.ONE_PER_METHOD, t[1])
                methods.append(t[1])
            elif name == "closes":
                closes = _number(t[1]) if len(t) >= 2 else None
                if closes is None:
                    raise bad()
            elif name == "target":
                if len(t) < 2 or not is_hex64(t[1]):
                    raise bad()
                target = t[1]
            elif name == "via":
                if len(t) < 2 or not _is_decimal(t[1]) or int(t[1]) > MAX_VIA_KIND:
                    raise bad()
                if int(t[1]) in vias:
                    raise InvalidOffer(Rule.ONE_PER_VIA, t[1])
                vias.append(int(t[1]))
            elif name == "relay":
                if len(t) < 2 or not is_relay_url(t[1]):
                    raise bad()
                relays.append(t[1])
        assert g is not None and zbit is not None
        return cls(
            g,
            zbit,
            tuple(relays),
            ev.content,
            reward,
            tuple(methods),
            closes,
            target,
            tuple(vias),
            pricing,
            tuple(strata),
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

    # -- pricing
    @property
    def pricing_case(self) -> str:
        """The pricing case; ``""`` without a pricing tag."""
        return self.pricing.name if self.pricing is not None else ""

    @property
    def pays(self) -> bool:
        """Whether the offer promises this reader pay it can count on: a pricing case it knows and a method it knows
        (lightning) — for a pot, a reward in ``sat`` or ``msat``, the units a zap pays (:func:`pot_msat`). Any other
        offer pays it nothing; its contributions still count."""
        if self.pricing is None or not self.pricing.known or METHOD_LIGHTNING not in self.methods:
            return False
        if self.pricing.name == PRICING_POT:
            return self.reward is not None and pot_msat(self.reward.unit, self.reward.amount) is not None
        return True

    @property
    def per_note(self) -> bool:
        """A per_note offer this reader can settle: per_note with its one method known (lightning msat)."""
        return self.pricing_case == PRICING_PER_NOTE and self.pays

    @property
    def w(self) -> int:
        """W(z): the weight of a note of exactly the offer's z; a per_note unit is 1/W of the method's unit."""
        return self.zbit.weight

    def _created_at(self) -> int:
        if self.meta.created_at is None:
            raise SharenoteError("periods need the offer's created_at (use Offer.from_event)")
        return self.meta.created_at

    def period(self, k: int) -> Optional[tuple[int, int]]:
        """The bounds ``(start, end)`` of period ``k`` (SNP-04 §Per note): start = created_at + k·period, end = start
        + period, the last cut at closes. None for a non-per_note offer, an offer created after 2^53 − 1, or a period
        that starts at or after closes, or starts or ends past 2^53 − 1 (PY-3b)."""
        if self.pricing_case != PRICING_PER_NOTE:
            return None
        _nat(k, "k")
        assert self.pricing is not None and self.pricing.period is not None
        p, created = self.pricing.period, self._created_at()
        if created > MAX_NUMBER or k > (MAX_NUMBER - created) // p:
            return None
        start = created + k * p
        end = start + p
        if end > MAX_NUMBER:  # no period starts or ends past 2^53 − 1
            return None
        if self.closes is not None:
            if start >= self.closes:
                return None
            end = min(end, self.closes)
        return start, end

    def period_of(self, t: int) -> Optional[int]:
        """The index of the period holding a note created at ``t``; None when no period holds it (before created_at,
        at or after closes, or not per_note)."""
        _nat(t, "t")
        if self.pricing_case != PRICING_PER_NOTE or t < self._created_at() or self._created_at() > MAX_NUMBER:
            return None
        assert self.pricing is not None and self.pricing.period is not None
        k = (t - self._created_at()) // self.pricing.period
        b = self.period(k)
        return k if b is not None and t < b[1] else None

    def is_period(self, start: int, end: int) -> Optional[int]:
        """The index of the period ``[start, end)``, or None when it is not one of the offer's."""
        k = self.period_of(start)
        if k is None:
            return None
        return k if self.period(k) == (start, end) else None


def _check_modes(o: Offer) -> None:
    """The rules across tags, in Go's order: via with target, stratum without target, method with pricing, the
    reward with pot, per_note with a stratum and one method."""
    if o.via and o.target is None:
        raise InvalidOffer(Rule.VIA_WITH_TARGET)
    if o.stratum and o.target is not None:
        raise InvalidOffer(Rule.STRATUM_MODE)
    if (o.pricing is None) != (not o.methods):
        raise InvalidOffer(Rule.METHOD)
    case = o.pricing.name if o.pricing is not None else ""
    if case == "":
        if o.reward is not None:
            raise InvalidOffer(Rule.REWARD, "a reward without pricing")
    elif case == PRICING_POT:
        if o.reward is None:
            raise InvalidOffer(Rule.REWARD, "pricing pot without a reward")
    elif case == PRICING_PER_NOTE:
        if o.reward is not None:
            raise InvalidOffer(Rule.REWARD, "a reward with pricing per_note")
        if not o.stratum or len(o.methods) != 1:
            raise InvalidOffer(Rule.PER_NOTE)


# ------------------------------------------------------------------------------------------------ per_note


@dataclass(frozen=True)
class Due:
    """One note in a period's list order for the cap: whom it credits (32 bytes) and its SNP-01 weight."""

    identity: bytes
    weight: int


@dataclass(frozen=True)
class Owed:
    """One identity's amount in a receipt part, in the method's unit."""

    identity: bytes
    amount: int


def spend_cap(rate: int, cap: int, w: int, cap_applied: int, notes: Sequence[Due]) -> tuple[list[int], int]:
    """SNP-04 §Per note over ``notes`` in list order, the period's earlier notes having spent ``cap_applied`` units:
    note k gets p_k = min(w_k·rate, max(0, cap·W − spent)), in units of 1/W of the method's unit. Returns each note's
    p_k and the units this run spent. Exact integers; a float, bool or string is a TypeError."""
    rate, cap, w, used = _nat(rate, "rate"), _nat(cap, "cap"), _nat(w, "W"), _nat(cap_applied, "cap_applied")
    budget = cap * w
    paid: list[int] = []
    total = 0
    for n in notes:
        due = _nat(n.weight, "weight") * rate
        left = max(0, budget - used)
        due = min(due, left)
        paid.append(due)
        used += due
        total += due
    return paid, total


def spent(rate: int, cap: int, w: int, cap_applied: int, weight_sum: int) -> int:
    """The units notes of total weight ``weight_sum`` spend from ``cap_applied`` on: min(rate·sum, max(0, cap·W −
    cap_applied)). It needs no list order."""
    left = max(0, _nat(cap, "cap") * _nat(w, "W") - _nat(cap_applied, "cap_applied"))
    return min(_nat(rate, "rate") * _nat(weight_sum, "sum"), left)


def part_amounts(rate: int, cap: int, w: int, cap_applied: int, notes: Sequence[Due]) -> tuple[list[Owed], int]:
    """Each identity's amount for its notes in one receipt part (SNP-04 §Per note): ⌊Σ p_k / W⌋ over its notes, in
    the method's unit, the remainder dropped, never carried — in order of each identity's first note — and the units
    the part spent."""
    paid, total = spend_cap(rate, cap, w, cap_applied, notes)
    if w == 0:
        raise ValueError("W is positive")
    sums: dict[bytes, int] = {}
    for n, p in zip(notes, paid):
        ident = bytes(n.identity)
        sums[ident] = sums.get(ident, 0) + p
    return [Owed(i, s // w) for i, s in sums.items()], total


def ln_guest_pay(rate: int, w: int, carry: int, shares: Iterable[int]) -> tuple[int, int]:
    """An ``ln:`` guest's pay for one period (SNP-04 §Lightning-address guests): ⌊(carry + Σ w_s·rate) / W⌋ over the
    weights of the targets its accepted shares were sent for; the remainder, in units of 1/W, is carried to its next
    period. It draws on no cap. Returns ``(pay, rest)``."""
    rate, w = _nat(rate, "rate"), _nat(w, "W")
    if w == 0:
        raise ValueError("W is positive")
    total = _nat(carry, "carry") + sum(_nat(s, "share weight") * rate for s in shares)
    return divmod(total, w)


def pot_msat(unit: str, amount: int) -> Optional[int]:
    """An amount of a pot's reward unit as the msat a zap pays it in (SNP-04 §Pot, SNP-05 §Settling): ×1000 for
    ``"sat"``, ×1 for ``"msat"`` (exactly those names). None for any other unit — a pot in it is not paid over
    Lightning — or a negative amount. Every payout planner and checker converts with it."""
    if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
        return None
    if unit == "sat":
        return amount * 1000
    if unit == "msat":
        return amount
    return None


# ------------------------------------------------------------------------------------------------ guests

CODE_BAD_USERNAME = "bad-username"
CODE_BAD_OPTION = "bad-option"
CODE_RIG_AUTH = "rig-auth"  # a rig name without the server's rig secret, or with another
CODE_NIP05_UNRESOLVED = "nip05-unresolved"  # a NIP-05 name that does not resolve to a key when the guest connects
#: A refusal the server cannot name: its own failure, never the guest's username (P3R2-UX-L07).
CODE_INTERNAL = "internal"
#: rig-auth's why for the rig secret written without "!" (``rig=<secret>``): the guest fixes the "!", not the secret
#: (P3R2-UX-L02).
WHY_NOT_CRITICAL = "not-critical"

# Why a username is refused: the ``why`` of bad-username (SNP-04 §Username), checked in this order.
WHY_WORKER = "worker"  # the part after "/" is not 1 to 64 of A-Z a-z 0-9 . _ -, or a second "/"
WHY_LENGTH = "length"  # <identity> empty or longer than 320 bytes
WHY_WHITESPACE = "whitespace"  # <identity> starts or ends with White_Space (a paste: a trailing newline too)
WHY_FORBIDDEN_CHAR = "forbidden-char"  # invalid UTF-8, a control or a bidirectional-formatting character
WHY_KEY = "key"  # looks like a key (npub1… in any case, or 64 hex in any case) but is not row 1
WHY_NIP05_DOMAIN = "nip05-domain"  # row 2 with a domain that is not a DNS name
WHY_SCHEME = "scheme"  # a scheme other than ln:, or a ":" outside a scheme (LN: included)
WHY_NIP05_LOCAL = "nip05-local"  # an "@" whose local part is not ASCII a-z 0-9 - _ . (lowercased)
WHY_LN_ADDRESS = "ln-address"  # ln: not followed by a Lightning address
# A username of a pool, not of Sharenote — a <user>.<worker> (row 4 with a "."), or a coin address (base58check of 25
# bytes, or bech32/bech32m with a valid checksum): the miner is pointed to its npub, NIP-05 name or ln: address
# (P3F3-8), never to a rig secret it has never heard of.
WHY_POOL_USERNAME = "pool-username"
# A row-4 identity that is a bare domain — a NIP-05 root name as Nostr clients show ``_@example.com`` (P3F4-6,
# P3R4-UX-01): the miner is told to write it ``_@example.com``. It is never taken as ``_@<domain>``, since a pool's
# ``user.worker`` is a DNS name too; checked before pool-username, except for a ``<user>`` that is a coin address.
WHY_NIP05_ROOT = "nip05-root"
WHY_RIG_NAME = "rig-name"  # row 4 not 1 to 64 of A-Z a-z 0-9 _ -

#: The option key carrying the server's rig secret, written critical (``!rig=<secret>``).
OPTION_RIG = "rig"
#: The stratum error code of a refused mining.authorize.
STRATUM_UNAUTHORIZED = 24
MAX_RIG_NAME = 64  # bytes of a rig name (row 4)
MAX_IDENTITY = 320  # bytes of <identity>
MAX_WORKER = 64  # bytes of <worker>
SCHEME_LIGHTNING = "ln"
_MAX_LIGHTNING_ADDRESS = 320
_SCHEME = re.compile(r"[a-z][a-z0-9-]{0,15}:")
_WORKER = re.compile(r"[A-Za-z0-9._-]{1,64}")
_NIP05_LOCAL = re.compile(r"[a-z0-9._-]+")
_LN_NAME = re.compile(r"[a-z0-9._+-]+")
_BIDI = frozenset({0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)})


class BadUsername(SharenoteError):
    """A username breaking a rule of SNP-04 §Username, or naming an unknown scheme: refused ``bad-username``, with
    ``why`` the first rule broken (a ``WHY_*`` value)."""

    code = CODE_BAD_USERNAME

    def __init__(self, why: str) -> None:
        super().__init__(f"{CODE_BAD_USERNAME}: {why}")
        self.why = why


class BadOption(SharenoteError):
    """A password naming a critical option the server does not know: refused ``bad-option``."""

    code = CODE_BAD_OPTION


class RigAuthError(SharenoteError):
    """A rig name connecting without the server's rig secret, or with another (:func:`check_rig`): ``rig-auth``."""

    code = CODE_RIG_AUTH


class RigNotCriticalError(RigAuthError):
    """The rig secret written without ``!`` (``rig=<secret>``): ``rig-auth: not-critical``; the value is never
    compared, so the answer tells nothing of the secret."""


class Nip05UnresolvedError(SharenoteError):
    """A NIP-05 name the server could not resolve to a key when the guest connected: ``nip05-unresolved``."""

    code = CODE_NIP05_UNRESOLVED


def authorize_error(err: Optional[BaseException]) -> Optional[list[Any]]:
    """The error a server answers a refused mining.authorize with (SNP-04 §Username): ``[24, "<code>" or
    "<code>: <why>", None]``; None for None."""
    if err is None:
        return None
    msg = CODE_INTERNAL  # an error this module does not name is the server's, never a bad username (P3R2-UX-L07)
    if isinstance(err, BadUsername):
        msg = CODE_BAD_USERNAME + ": " + err.why
    elif isinstance(err, RigNotCriticalError):
        msg = CODE_RIG_AUTH + ": " + WHY_NOT_CRITICAL
    elif isinstance(err, (BadOption, RigAuthError, Nip05UnresolvedError)):
        msg = err.code
    return [STRATUM_UNAUTHORIZED, msg, None]


def check_rig(opts: Iterable["Option"], secret: str) -> None:
    """Check a rig-name connection's options against the server's rig secret (non-empty): the first critical option
    ``rig`` equal to ``secret`` in constant time; else raise :class:`RigAuthError` — :class:`RigNotCriticalError` when
    the only rig options are written without ``!`` (whatever their value: the secret is never compared there)."""
    if not secret:
        raise RigAuthError(CODE_RIG_AUTH)
    want = secret.encode("utf-8", "surrogatepass")
    plain = False
    for o in opts:
        if o.key != OPTION_RIG:
            continue
        if not o.critical:
            plain = True
            continue
        if hmac.compare_digest(o.value.encode("utf-8", "surrogatepass"), want):
            return
        raise RigAuthError(CODE_RIG_AUTH)
    if plain:
        raise RigNotCriticalError(f"{CODE_RIG_AUTH}: {WHY_NOT_CRITICAL}")
    raise RigAuthError(CODE_RIG_AUTH)


class IdentityKind(str, Enum):
    """What a username's ``<identity>`` names, in the order SNP-04 §Username parses them."""

    KEY = "key"  # an x-only key, from npub1… or 64 lowercase hex
    NIP05 = "nip05"  # a NIP-05 name, resolved when the guest connects
    LIGHTNING = "ln"  # ln:<name>@<domain>: a Lightning address, no key
    RIG = "rig"  # a rig name of the issuer's own rigs, only with its rig secret (check_rig)


@dataclass(frozen=True)
class Username:
    """A parsed guest username ``<identity>[/<worker>]``: ``key`` (64 lowercase hex) for KEY, else ``name`` (the
    NIP-05 name with its local part lowercased, the Lightning address, or the rig name); ``worker`` ``""`` when
    absent."""

    kind: IdentityKind
    key: Optional[str] = None
    name: Optional[str] = None
    worker: str = ""


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _ascii_lower(s: str) -> str:
    """A–Z lowered, nothing else (PY-1): no Unicode case folding, so the Kelvin sign U+212A never becomes ``k`` and a
    non-ASCII local part or domain never matches the NIP-05 row (every SDK lowers the same bytes)."""
    return s.translate(_ASCII_LOWER)


def _is_domain(s: str) -> bool:
    """A DNS name (SNP-04 §Username): :func:`snp03.is_domain` — at least two labels of a-z 0-9 and inner hyphens, at
    most 253 bytes, the last label neither all digits nor ``0x`` and hex (no IP address, P3F4-6)."""
    return snp03.is_domain(s)


def _is_lightning_address(s: str) -> bool:
    if len(s.encode("utf-8", "surrogatepass")) > _MAX_LIGHTNING_ADDRESS:
        return False
    name, sep, domain = s.partition("@")
    return bool(sep) and _LN_NAME.fullmatch(name) is not None and _is_domain(domain)


_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: Iterable[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _npub(s: str) -> Optional[bytes]:
    """NIP-19 ``npub`` (bech32 or bech32m checksum, all one case, no length limit; the 5-bit padding ≤ 4 zero bits)
    to 32 bytes."""
    if len(s) < 8 or any(not 33 <= ord(c) <= 126 for c in s):
        return None
    if any(c.islower() for c in s) and any(c.isupper() for c in s):
        return None
    s = s.lower()
    one = s.rfind("1")
    if one < 1 or one + 7 > len(s):
        return None
    hrp, data = s[:one], s[one + 1 :]
    if hrp != "npub" or any(c not in _BECH32 for c in data):
        return None
    vals = [_BECH32.index(c) for c in data]
    if _bech32_polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + vals) not in (1, 0x2BC830A3):
        return None
    acc, bits, out = 0, 0, bytearray()
    for v in vals[:-6]:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits > 4 or acc & ((1 << bits) - 1):
        return None
    return bytes(out)


def _parse_key(s: str) -> Optional[str]:
    """An npub (NIP-19) or 64 lowercase hex, either a valid x-only key, as 64 lowercase hex."""
    if s.strip() != s:
        return None
    if s.startswith("npub1"):
        b = _npub(s)
    elif len(s) == 64 and _ascii_lower(s) == s:
        b = bytes.fromhex(s) if re.fullmatch(r"[0-9a-f]{64}", s) else None
    else:
        return None
    if b is None or len(b) != 32 or not secp256k1.is_valid_xonly(b):
        return None
    return b.hex()


def _forbidden(s: str) -> bool:
    """A control character (Unicode Cc) or a bidirectional-formatting one (embeddings, overrides, isolates, marks)."""
    return any(unicodedata.category(c) == "Cc" or ord(c) in _BIDI for c in s)


def _utf8_len(s: str) -> Optional[int]:
    """The UTF-8 length of ``s``, or None when it holds a lone surrogate (no valid UTF-8 encodes it)."""
    try:
        return len(s.encode("utf-8"))
    except UnicodeEncodeError:
        return None


def parse_username(s: object) -> Username:
    """Parse a guest username (SNP-04 §Username): ``<identity>[/<worker>]``, split at the first ``/``. The identity is
    matched in the spec's order: an npub or 64 lowercase hex that is a valid x-only key; anything else that looks like
    a key (npub1… or 64 hex, in any case) is refused (key); ``<local>@<domain>`` whose local part, lowercased, is of
    a-z 0-9 - _ . — always a NIP-05 name; a scheme ``^[a-z][a-z0-9-]{0,15}:`` — ``ln:<name>@<domain>`` is a Lightning
    address, ASCII-lowercased; any other scheme is refused; a bare DNS name whose ``<user>`` (the part before the first
    ``.``) is not a coin address is refused (nip05-root: written ``_@example.com``); a pool's username —
    ``<user>.<worker>``, or a coin address — is refused (pool-username); else a rig name of 1 to 64 of A-Z a-z 0-9 _ -.
    Raises
    :class:`BadUsername` naming the first rule broken (``WHY_*``; also for a value that is not a ``str``: bytes are not
    decoded)."""
    if not isinstance(s, str):
        raise BadUsername(WHY_FORBIDDEN_CHAR)
    s = scalar_text(s)  # PAR-03: a lone surrogate is read as U+FFFD, as every SDK reads text (SNP-01)
    ident, slash, worker = s.partition("/")
    if slash and ("/" in worker or _WORKER.fullmatch(worker) is None):
        raise BadUsername(WHY_WORKER)
    if not ident or len(ident.encode("utf-8", "surrogatepass")) > MAX_IDENTITY:
        raise BadUsername(WHY_LENGTH)
    # P3R2-UX-L01: leading or trailing White_Space (a pasted newline or tab included) before forbidden-char.
    if ident[0] in WHITE_SPACE or ident[-1] in WHITE_SPACE:
        raise BadUsername(WHY_WHITESPACE)
    if _utf8_len(ident) is None or _forbidden(ident):
        raise BadUsername(WHY_FORBIDDEN_CHAR)
    key = _parse_key(ident)
    if key is not None:
        return Username(IdentityKind.KEY, key=key, worker=worker)
    if _looks_like_key(ident):
        raise BadUsername(WHY_KEY)
    local, at, domain = ident.partition("@")
    if at and _NIP05_LOCAL.fullmatch(_ascii_lower(local)):
        if not _is_domain(_ascii_lower(domain)):
            raise BadUsername(WHY_NIP05_DOMAIN)
        return Username(IdentityKind.NIP05, name=_ascii_lower(local) + "@" + _ascii_lower(domain), worker=worker)
    m = _SCHEME.match(ident)
    if m:
        if m.group(0) != SCHEME_LIGHTNING + ":":
            raise BadUsername(WHY_SCHEME)
        addr = _ascii_lower(ident[m.end():])
        if not _is_lightning_address(addr):
            raise BadUsername(WHY_LN_ADDRESS)
        return Username(IdentityKind.LIGHTNING, name=addr, worker=worker)
    if ":" in ident:
        raise BadUsername(WHY_SCHEME)
    if "@" in ident:
        raise BadUsername(WHY_NIP05_LOCAL)
    if _looks_like_nip05_root(ident):
        raise BadUsername(WHY_NIP05_ROOT)
    if _looks_like_pool_username(ident):
        raise BadUsername(WHY_POOL_USERNAME)
    if _RIG_NAME.fullmatch(ident) is None:  # 1 to 64 (MAX_RIG_NAME) of A-Z a-z 0-9 _ -
        raise BadUsername(WHY_RIG_NAME)
    return Username(IdentityKind.RIG, name=ident, worker=worker)


_RIG_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _looks_like_nip05_root(s: str) -> bool:
    """A row-4 identity that, ASCII-lowercased, is a DNS name (:func:`snp03.is_domain`: no IP address) and whose part
    before the first ``.`` is not a coin address: the bare domain a Nostr client shows for ``_@<domain>`` (SNP-04
    §Username, nip05-root, P3F4-6, P3F4O-1). A ``<user>.<worker>`` whose ``<user>`` is a coin address stays
    pool-username."""
    user = s.partition(".")[0]
    return snp03.is_domain(_ascii_lower(s)) and not _is_base58_address(user) and not _is_bech32(user)


def _looks_like_pool_username(s: str) -> bool:
    """An ``<identity>`` a pool miner would type (SNP-04 §Username, pool-username): a ``<user>.<worker>`` — any ``.``
    in what would be a rig name —, or a coin address of any chain: base58check decoding to 25 bytes (a version byte,
    20 bytes and a valid 4-byte checksum), or bech32 / bech32m with a valid checksum (BIP173, BIP350; any
    human-readable part). The checksums make a rig name that matches by chance practically impossible."""
    return "." in s or _is_base58_address(s) or _is_bech32(s)


def _is_base58_address(s: str) -> bool:
    """25 to 35 base58 characters decoding to exactly 25 bytes whose last 4 are the first 4 of the SHA-256d of the
    first 21."""
    if not 25 <= len(s) <= 35:
        return False
    n = 0
    for c in s:
        d = _BASE58.find(c)
        if d < 0:
            return False
        n = n * 58 + d
    zeros = len(s) - len(s.lstrip("1"))
    b = bytes(zeros) + (n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b"")
    if len(b) != 25:
        return False
    return hashlib.sha256(hashlib.sha256(b[:21]).digest()).digest()[:4] == b[21:]


def _is_bech32(s: str) -> bool:
    """At most 90 characters, not mixed case, a human-readable part of 1 or more characters 33–126 before the last
    ``1``, at least 6 data characters of the bech32 alphabet after it, and a bech32 or bech32m checksum."""
    if len(s) > 90 or not s.isascii() or (s.lower() != s and s.upper() != s):
        return False
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or len(s) - pos - 1 < 6:
        return False
    hrp = [ord(c) for c in s[:pos]]
    if any(not 33 <= c <= 126 for c in hrp):
        return False
    values = [c >> 5 for c in hrp] + [0] + [c & 31 for c in hrp]
    for c in s[pos + 1:]:
        d = _BECH32.find(c)
        if d < 0:
            return False
        values.append(d)
    chk = _bech32_polymod(values)
    return chk == 1 or chk == 0x2BC830A3


#: Unicode White_Space (PropList.txt), explicitly: never ``str.isspace``, which also takes U+001C–U+001F.
WHITE_SPACE = frozenset("\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009"
                        "\u200a\u2028\u2029\u202f\u205f\u3000")
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def _looks_like_key(s: str) -> bool:
    """An identity a miner meant as a key: npub1… in any ASCII case, or 64 hex digits in any case."""
    return _ascii_lower(s).startswith("npub1") or _HEX64.fullmatch(s) is not None


@dataclass(frozen=True)
class Option:
    """One ``key=value`` item of a guest's password field; ``key`` without the leading ``!``."""

    key: str
    value: str
    critical: bool = False


def parse_options(password: object, known: Iterable[str] = ()) -> list[Option]:
    """Read a guest's password field (SNP-04 §Options): comma-separated ``key=value`` items, split at the first
    ``=``; an item that is not key=value with a non-empty key (such as the customary ``x``) is ignored. A key
    starting with ``!`` is critical: one naming a key not in ``known`` raises :class:`BadOption`; other unknown keys
    are ignored. Returns the items whose key is known, in order."""
    if not isinstance(password, str):
        raise BadOption(f"a password is text, not {type(password).__name__}")
    kn = set(known)
    out: list[Option] = []
    for item in password.split(","):
        k, eq, v = item.partition("=")
        if not eq:
            continue
        critical = k.startswith("!")
        if critical:
            k = k[1:]
        if not k:
            continue
        if k in kn:
            out.append(Option(k, v, critical))
        elif critical:
            raise BadOption(k)
    return out


# ------------------------------------------------------------------------------------------------ answering


class AnswerCheck(str, Enum):
    """The checks a note answering an offer must pass, in the order they are made."""

    ATTRIBUTED = "verifies ATTRIBUTED"
    ALGORITHM = "algorithm equals g"
    BINDING_OFFER = "binding is the offer id"
    BINDING_TARGET = "binding is the target id"
    BINDING_EVENT = "binding is an event of a via kind"
    ZBIT = "target at most the z target"
    EVENT_SIGNED = "event signed by the note's identity"  # id and signature valid, pubkey the note's identity
    EVENT_KIND = "event kind in via"
    EVENT_TARGET = "event references the target"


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
        # SNP-04 §Events of a via kind, in go-sharenote's order: signed by the identity, a via kind, the e tag
        if not verify_event(event) or event.pubkey != rec.identity.hex():
            return Answer(AnswerCheck.EVENT_SIGNED, out)
        if event.kind not in offer.via:
            return Answer(AnswerCheck.EVENT_KIND, out)
        if not any(len(t) >= 2 and t[0] == "e" and t[1] == offer.target for t in event.tags):
            return Answer(AnswerCheck.EVENT_TARGET, out)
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
