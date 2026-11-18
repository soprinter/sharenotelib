"""SNP-01 Proof of Energy: the SN4U record, its verdicts, Z-bit arithmetic and the ``kind:1723`` event.

Everything here is exact integer arithmetic; no float ever touches a target, weight or sum.

* :class:`ZBit` — the denomination ``NNzcc``; :func:`target`, :func:`weight`, read-back :meth:`ZBit.from_target`.
* :class:`Record` — the SN4U record; :func:`parse` (checks 1–4), :func:`verify` (checks 1–5).
* :func:`note_event` / :func:`accept_event` — the ``kind:1723`` envelope and relay acceptance (check 6).
* :class:`Tally` — adding notes (one algorithm, each proof once); :func:`split` — splitting a reward.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum, IntEnum
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, NamedTuple, Optional, Sequence, Union

from . import secp256k1
from ._dec import dec
from .errors import SharenoteError
from .nostr import Event, EventError, created_at_in_range, event_id, is_lower_hex, make_event

__all__ = [
    "TAG",
    "valid_algorithm_id",
    "MAX_READBACK_Z",
    "VERSION",
    "KIND",
    "TWO_256",
    "Verdict",
    "Check",
    "scale",
    "SCALE",
    "ZBit",
    "target",
    "weight",
    "Record",
    "RecordError",
    "WorkFailure",
    "Algorithm",
    "Registry",
    "REGISTRY",
    "SHA256D",
    "SCRYPT",
    "sha256d",
    "scrypt_hash",
    "Outcome",
    "Note",
    "NoteKey",
    "parse",
    "verify",
    "mine",
    "note_tags",
    "note_event",
    "accept_event",
    "MixedAlgorithms",
    "Tally",
    "Recipient",
    "split",
]

TAG = b"SN4U"
VERSION = 1
KIND = 1723
TWO_256 = 1 << 256
_TWO_384 = 1 << 384
_U16 = 0xFFFF


class Verdict(str, Enum):
    """The outcome of verification (SNP-01 §Verification)."""

    ATTRIBUTED = "ATTRIBUTED"
    REJECT = "REJECT"
    SKIP = "SKIP"

    def __str__(self) -> str:
        return self.value


class Check(IntEnum):
    """The verification checks, in order; the first failing one decides the verdict."""

    TAG = 1
    VERSION = 2
    ALGORITHM = 3
    CANONICAL = 4
    WORK = 5
    ENVELOPE = 6


# ------------------------------------------------------------------------------------------------ Z-arithmetic


def scale(cc: int) -> int:
    """S_cc = round(2^(48 - cc/100)) by integers only (SNP-01 §Scale table)."""
    if not 0 <= cc <= 99:
        raise ValueError("cc must be in 0..99")
    a = 1 << (4800 - cc)
    lo, hi = 0, 1 << 49
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**100 <= a:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1 if (2 * lo + 1) ** 100 <= (a << 100) else lo


SCALE: tuple[int, ...] = tuple(scale(c) for c in range(100))
assert (SCALE[0], SCALE[50], SCALE[99]) == (281474976710656, 199032864766430, 141716395000440)

_ZBIT_RE = re.compile(r"([1-9][0-9]*)z([0-9]{2})")


MAX_READBACK_Z = 247
"""The largest ``z`` a read-back gives (SNP-01 §Adding notes): the map reverses exactly up to there."""


@dataclass(frozen=True, order=True)
class ZBit:
    """A Z-bit ``NNzcc``: ``z`` whole bits (1..255, a ``u8`` ≥ 1) and ``cc`` centi-bits (0..99).

    Ordering is by ``(z, cc)``, which is the order of work: a larger Z-bit never has a larger target.
    """

    z: int
    cc: int = 0

    def __post_init__(self) -> None:
        for name, v, lo, hi in (("z", self.z, 1, 255), ("cc", self.cc, 0, 99)):
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ValueError(f"{name} must be an integer in {lo}..{hi}")

    @classmethod
    def parse(cls, s: str) -> "ZBit":
        """Parse the canonical form: ``z`` in decimal without leading zeros, ``z``, two digits of ``cc``."""
        m = _ZBIT_RE.fullmatch(s) if isinstance(s, str) and len(s) <= 6 else None  # by length first (SNP-01 §Decimals)
        z = dec(m.group(1), 3) if m else None
        if m is None or z is None or z > 255:
            raise ValueError(f"not a canonical Z-bit: {s!r}")
        return cls(z, int(m.group(2)))

    def __str__(self) -> str:
        return f"{self.z}z{self.cc:02d}"

    @property
    def target(self) -> int:
        """T(z, cc) = floor(2^(256 - z) · S_cc / 2^48)."""
        return ((1 << (256 - self.z)) * SCALE[self.cc]) >> 48

    @property
    def weight(self) -> int:
        """w = floor(2^384 / T): the value 2^256 / T scaled by 2^128."""
        return _TWO_384 // self.target

    @classmethod
    def from_target(cls, t: int) -> "ZBit":
        """Read a target back as a Z-bit: the largest Z-bit whose target is at least ``t``.

        The map reverses exactly for 1 ≤ z ≤ :data:`MAX_READBACK_Z` (247); a target that would read back above
        that, or below ``1z00`` (above 2^255), is out of range: raises ValueError.
        """
        if not isinstance(t, int) or t < 1:
            raise ValueError("target must be a positive integer")
        z = 256 - t.bit_length() + (1 if t & (t - 1) == 0 else 0)
        if not 1 <= z <= MAX_READBACK_Z:
            raise ValueError("target outside the read-back range (1z00 to 247z99)")
        cc = max(c for c in range(100) if cls(z, c).target >= t)
        return cls(z, cc)

    @classmethod
    def from_weight(cls, w: int) -> "ZBit":
        """Read a total weight back as a Z-bit: ``from_target(floor(2^384 / w))``; a sum reading back above
        ``247z99`` is out of range (ValueError)."""
        if not isinstance(w, int) or w < 1:
            raise ValueError("weight must be a positive integer")
        return cls.from_target(_TWO_384 // w)


def target(zbit: ZBit) -> int:
    """The target of a Z-bit (SNP-01 §From Z-bit to target)."""
    return zbit.target


def weight(zbit: ZBit) -> int:
    """The weight floor(2^384 / T) of a Z-bit (SNP-01 §From target to value)."""
    return zbit.weight


# ------------------------------------------------------------------------------------------------ the record


def sha256d(data: bytes) -> bytes:
    """SHA-256(SHA-256(data))."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def scrypt_hash(data: bytes) -> bytes:
    """scrypt(data, salt = data, N = 1024, r = 1, p = 1, 32 bytes)."""
    return hashlib.scrypt(data, salt=data, n=1024, r=1, p=1, dklen=32)


def _is_lower_ascii(b: bytes) -> bool:
    """Check 3's "lowercase ASCII": visible ASCII (0x21–0x7E) with no uppercase letter (the empty id passes, and is
    in no registry)."""
    return all(0x21 <= c <= 0x7E and not 0x41 <= c <= 0x5A for c in b)


def valid_algorithm_id(s: str) -> bool:
    """Whether ``s`` is lowercase ASCII as check 3 reads it: every character 0x21–0x7E, none in ``A``–``Z`` (the
    registry decides whether it is known)."""
    return isinstance(s, str) and s.isascii() and _is_lower_ascii(s.encode("ascii"))


@dataclass(frozen=True)
class Record:
    """An SN4U record, ``version = 1``. Constructing one checks it is canonical (SNP-01 check 4)."""

    algorithm: str
    identity: bytes
    zbit: ZBit
    binding: bytes = b""
    nonce: bytes = b""

    def __post_init__(self) -> None:
        a = self.algorithm.encode("ascii", "strict") if self.algorithm.isascii() else None
        if a is None or not _is_lower_ascii(a) or len(a) > _U16:
            raise ValueError("algorithm must be lowercase ASCII, at most 65535 bytes")
        if not secp256k1.is_valid_xonly(self.identity):
            raise ValueError("identity must be a valid BIP-340 x-only public key")
        if not isinstance(self.zbit, ZBit):
            raise TypeError("zbit must be a ZBit")
        for name, v in (("binding", self.binding), ("nonce", self.nonce)):
            if not isinstance(v, (bytes, bytearray)) or len(v) > _U16:
                raise ValueError(f"{name} must be at most 65535 bytes")
        object.__setattr__(self, "identity", bytes(self.identity))
        object.__setattr__(self, "binding", bytes(self.binding))
        object.__setattr__(self, "nonce", bytes(self.nonce))

    def encode(self) -> bytes:
        """The record bytes (multi-byte integers big-endian)."""
        a = self.algorithm.encode("ascii")
        return b"".join(
            (
                TAG,
                bytes([VERSION]),
                len(a).to_bytes(2, "big"),
                a,
                self.identity,
                bytes([self.zbit.z, self.zbit.cc]),
                len(self.binding).to_bytes(2, "big"),
                self.binding,
                len(self.nonce).to_bytes(2, "big"),
                self.nonce,
            )
        )

    def with_nonce(self, nonce: bytes) -> "Record":
        return Record(self.algorithm, self.identity, self.zbit, self.binding, nonce)

    @property
    def bound(self) -> bool:
        return len(self.binding) > 0

    @property
    def target(self) -> int:
        return self.zbit.target

    @property
    def weight(self) -> int:
        return self.zbit.weight


class RecordError(SharenoteError):
    """A record fails one of SNP-01 checks 1–4 (or the work check, via :func:`verify`)."""

    def __init__(self, verdict: Verdict, check: Check, reason: str, step: Optional[str] = None):
        super().__init__(f"{verdict} (check {step or int(check)}): {reason}")
        self.verdict = verdict
        self.check = check
        self.reason = reason
        self.step = step or str(int(check))


class WorkFailure(SharenoteError):
    """Raised by an algorithm's proof function when the proof cannot be evaluated (e.g. SNP-02 steps 5.1–5.3)."""

    def __init__(self, step: str, reason: str):
        super().__init__(f"check {step}: {reason}")
        self.step = step
        self.reason = reason


@dataclass(frozen=True)
class Algorithm:
    """A registry entry: an algorithm id and how to get the proof hash ``H`` of a parsed record.

    ``proof_hash(record, raw)`` returns ``H`` (32 bytes, read big-endian) or raises :class:`WorkFailure`.
    ``work_step`` names the step at which ``H > T`` fails (``"5"`` for SNP-01, ``"5.4"`` for SNP-02).
    """

    id: str
    proof_hash: Callable[[Record, bytes], bytes]
    work_step: str = "5"


Registry = Mapping[str, Algorithm]

SHA256D = Algorithm("sha256d", lambda rec, raw: sha256d(raw))
SCRYPT = Algorithm("scrypt", lambda rec, raw: scrypt_hash(raw))
REGISTRY: Registry = MappingProxyType({a.id: a for a in (SHA256D, SCRYPT)})
"""The SNP-01 registry, version 1. :data:`sharenotelib.snp02.REGISTRY` adds the ``-aux`` algorithms."""


class NoteKey(NamedTuple):
    """A note's identity: (``algorithm``, ``H``). Written ``<algorithm>:<H hex>``."""

    algorithm: str
    h: bytes

    def __str__(self) -> str:
        return f"{self.algorithm}:{self.h.hex()}"

    @classmethod
    def parse(cls, s: str) -> "NoteKey":
        """Parse ``<algorithm>:<64 lowercase hex>``. Raises ValueError."""
        alg, sep, h = s.rpartition(":")
        if not sep or not alg or not re.fullmatch(r"[0-9a-f]{64}", h):
            raise ValueError(f"not a note key: {s!r}")
        return cls(alg, bytes.fromhex(h))


@dataclass(frozen=True)
class Note:
    """A verified (``ATTRIBUTED``) note: its record, its raw bytes and its proof hash ``H``."""

    record: Record
    raw: bytes
    h: bytes

    @property
    def key(self) -> NoteKey:
        return NoteKey(self.record.algorithm, self.h)

    @property
    def h_int(self) -> int:
        return int.from_bytes(self.h, "big")

    @property
    def weight(self) -> int:
        return self.record.weight

    @property
    def identity(self) -> bytes:
        return self.record.identity


@dataclass(frozen=True)
class Outcome:
    """The result of verification: the verdict, the check that decided it (None when ``ATTRIBUTED``), the
    sub-step (``"5.3"`` for SNP-02), a reason, and what was parsed."""

    verdict: Verdict
    check: Optional[Check] = None
    step: Optional[str] = None
    reason: str = ""
    record: Optional[Record] = None
    raw: Optional[bytes] = None
    h: Optional[bytes] = None

    @property
    def ok(self) -> bool:
        return self.verdict is Verdict.ATTRIBUTED

    @property
    def note(self) -> Note:
        """The verified note. Raises :class:`RecordError` when the verdict is not ``ATTRIBUTED``."""
        if not self.ok or self.record is None or self.raw is None or self.h is None:
            raise RecordError(self.verdict, self.check or Check.WORK, self.reason or "not ATTRIBUTED", self.step)
        return Note(self.record, self.raw, self.h)


def _reject(check: Check, reason: str) -> RecordError:
    return RecordError(Verdict.REJECT, check, reason)


def parse(raw: bytes, registry: Registry = REGISTRY) -> Record:
    """Run SNP-01 record checks 1–4 and return the record, or raise :class:`RecordError` with the verdict."""
    raw = bytes(raw)
    if len(raw) < 5 or raw[:4] != TAG:  # check 1: the tag and a version byte
        raise _reject(Check.TAG, "does not start with SN4U and a version byte")
    if raw[4] != VERSION:
        raise RecordError(Verdict.SKIP, Check.VERSION, f"unknown version {raw[4]}")
    i = 5

    def take() -> bytes:
        nonlocal i
        if i + 2 > len(raw):
            raise _reject(Check.CANONICAL, "length prefix missing")
        n = int.from_bytes(raw[i : i + 2], "big")
        i += 2
        if i + n > len(raw):
            raise _reject(Check.CANONICAL, "length prefix overruns the record")
        v = raw[i : i + n]
        i += n
        return v

    alg = take()
    if not _is_lower_ascii(alg):
        raise _reject(Check.ALGORITHM, "algorithm is not lowercase ASCII")
    algorithm = alg.decode("ascii")
    if algorithm not in registry:
        raise RecordError(Verdict.SKIP, Check.ALGORITHM, f"unknown algorithm {algorithm!r}")
    if i + 34 > len(raw):
        raise _reject(Check.CANONICAL, "record too short for identity and Z-bit")
    identity, z, cc = raw[i : i + 32], raw[i + 32], raw[i + 33]
    i += 34
    binding = take()
    nonce = take()
    if i != len(raw):
        raise _reject(Check.CANONICAL, "bytes left over after the nonce")
    if not secp256k1.is_valid_xonly(identity):
        raise _reject(Check.CANONICAL, "identity is not a valid BIP-340 x-only key")
    if z < 1:
        raise _reject(Check.CANONICAL, "z is 0")
    if cc > 99:
        raise _reject(Check.CANONICAL, "cc is above 99")
    return Record(algorithm, identity, ZBit(z, cc), binding, nonce)


def verify(raw: bytes, registry: Registry = REGISTRY) -> Outcome:
    """SNP-01 record checks 1–5. Never raises for bad input; the :class:`Outcome` says what failed."""
    raw = bytes(raw)
    try:
        rec = parse(raw, registry)
    except RecordError as e:
        return Outcome(e.verdict, e.check, e.step, e.reason, raw=raw)
    alg = registry[rec.algorithm]
    try:
        h = alg.proof_hash(rec, raw)
    except WorkFailure as e:
        return Outcome(Verdict.REJECT, Check.WORK, e.step, e.reason, rec, raw)
    if int.from_bytes(h, "big") > rec.target:
        return Outcome(Verdict.REJECT, Check.WORK, alg.work_step, "H is above the target", rec, raw, h)
    return Outcome(Verdict.ATTRIBUTED, None, None, "", rec, raw, h)


def mine(record: Record, start: int = 0, nonce_len: int = 4, registry: Registry = REGISTRY, max_tries: Optional[int] = None) -> Record:
    """Search ``nonce`` (big-endian counter of ``nonce_len`` bytes from ``start``) until the record verifies.

    For SNP-01 algorithms, whose proof is the hash of the whole record. Raises RuntimeError after ``max_tries``.
    """
    alg = registry[record.algorithm]
    n, tries = start, 0
    while max_tries is None or tries < max_tries:
        cand = record.with_nonce(n.to_bytes(nonce_len, "big"))
        raw = cand.encode()
        if int.from_bytes(alg.proof_hash(cand, raw), "big") <= cand.target:
            return cand
        n += 1
        tries += 1
    raise RuntimeError("no nonce found")


# ------------------------------------------------------------------------------------------------ the event


def note_tags(record: Record) -> tuple[tuple[str, ...], ...]:
    """The ``g``, ``z`` and (when bound) ``b`` tags mirroring a record (SNP-01 §Tags)."""
    tags: list[tuple[str, ...]] = [("g", record.algorithm), ("z", str(record.zbit))]
    if record.binding:
        tags.append(("b", record.binding.hex()))
    return tuple(tags)


def note_event(record: Record, created_at: int) -> Event:
    """The unsigned ``kind:1723`` event carrying a record (parse raw bytes with :func:`parse` first)."""
    return make_event(record.identity.hex(), KIND, note_tags(record), record.encode().hex(), created_at)


def accept_event(event: Union[Event, Mapping[str, Any]], registry: Registry = REGISTRY) -> Outcome:
    """A relay's decision on a ``kind:1723`` event: record checks 1–5, then the envelope (check 6).

    Check 6 requires ``content`` to be the record in lowercase hex, ``pubkey`` to equal ``identity``, exactly the
    ``g``/``z``/``b`` tags of the record (two elements each) and no other tag, and ``id`` to be the NIP-01 id.
    A ``sig``, if present, is ignored.
    """
    def env(reason: str, rec: Optional[Record] = None) -> Outcome:
        return Outcome(Verdict.REJECT, Check.ENVELOPE, "6", reason, rec)

    if not isinstance(event, Event) and isinstance(event, Mapping) and "id" not in event:
        # A missing id is a check-6 failure like a wrong one, decided after the record checks: read it as "".
        event = {**event, "id": ""}
    try:
        ev = event if isinstance(event, Event) else Event.from_dict(event)
    except EventError as e:
        return env(str(e))
    if ev.kind != KIND:
        return env("kind is not 1723")
    if not is_lower_hex(ev.content):
        return env("content is not lowercase hex")
    out = verify(bytes.fromhex(ev.content), registry)
    if not out.ok:
        return out
    rec = out.record
    assert rec is not None
    if ev.pubkey != rec.identity.hex():
        return env("pubkey is not the record's identity", rec)
    if any(len(t) != 2 for t in ev.tags):
        return env("a tag does not have exactly two elements", rec)
    if sorted(ev.tags) != sorted(note_tags(rec)):
        return env("tags are not exactly the record's g, z and b", rec)
    if not created_at_in_range(ev):
        return env("created_at is above 2^53 - 1 (created-at-range)", rec)
    if ev.id != event_id(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content):
        return env("id is not the NIP-01 id", rec)
    return out


# ------------------------------------------------------------------------------------------------ adding, splitting


class MixedAlgorithms(SharenoteError):
    """Notes of different algorithms must not be summed."""


class Tally:
    """An exact sum of notes in one algorithm, each proof (``algorithm``, ``H``) counted at most once."""

    def __init__(self, algorithm: Optional[str] = None):
        self.algorithm = algorithm
        self.weight = 0
        self._keys: dict[NoteKey, Note] = {}

    def add(self, note: Note) -> bool:
        """Add a verified note; returns False (and adds nothing) when the same proof was counted already."""
        if self.algorithm is None:
            self.algorithm = note.record.algorithm
        elif note.record.algorithm != self.algorithm:
            raise MixedAlgorithms(f"{note.record.algorithm} cannot be added to a {self.algorithm} sum")
        if note.key in self._keys:
            return False
        self._keys[note.key] = note
        self.weight += note.weight
        return True

    def extend(self, notes: Iterable[Note]) -> "Tally":
        for n in notes:
            self.add(n)
        return self

    @property
    def count(self) -> int:
        return len(self._keys)

    @property
    def notes(self) -> list[Note]:
        return list(self._keys.values())

    @property
    def keys(self) -> list[NoteKey]:
        return list(self._keys)

    @property
    def min_h(self) -> Optional[bytes]:
        return min((n.h for n in self._keys.values()), default=None)

    @property
    def zbit(self) -> ZBit:
        """The read-back Z-bit of the sum (display only — compare amounts by :attr:`weight`)."""
        return ZBit.from_weight(self.weight)


class Recipient(NamedTuple):
    """A recipient of a split: the weight of its notes and the smallest ``H`` among them, as an integer."""

    weight: int
    min_h: int


def split(reward: int, recipients: Sequence[Recipient]) -> list[int]:
    """Split ``reward`` whole units in proportion to weight (SNP-01 §Splitting a reward).

    Floors first; the leftover units go one each to the largest remainders, ties to the smaller ``min_h``.
    Recipients tied on both keep their input order. Shares are returned in input order and sum to ``reward``.
    """
    if not isinstance(reward, int) or reward < 0:
        raise ValueError("reward must be a non-negative integer")
    if not recipients:
        raise ValueError("no recipients")
    if any(r.weight < 0 for r in recipients):
        raise ValueError("weights must be non-negative")
    total = sum(r.weight for r in recipients)
    if total <= 0:
        raise ValueError("total weight must be positive")
    shares = [reward * r.weight // total for r in recipients]
    left = reward - sum(shares)
    order = sorted(range(len(recipients)), key=lambda i: (-(reward * recipients[i].weight % total), recipients[i].min_h))
    for i in order[:left]:
        shares[i] += 1
    return shares
