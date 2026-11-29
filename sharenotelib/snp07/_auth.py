"""SNP-07 §Auth: NIP-98 on every call over the exact request bytes — the client's signed call (:class:`Client`), the
NSP's check (:class:`AuthCheck`) with its replay memory, per-key quota and priority reserve (:class:`ReplayGuard`),
and the server side that hashes exactly
the bytes it received (:class:`Verifier`)."""
from __future__ import annotations

import base64
import hashlib
import heapq
import math
import threading
import time as _time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Mapping, Optional, Sequence

from ..nostr import (HTTP_AUTH_KIND, Event, EventError, HttpAuthError, authorization_header, read_base64_event,
                     sign_event, verify_event)
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import Snp07Error
from ._refusal import CODES, Refusal, parse_feature_list, parse_features
from ._template import MAX_TEMPLATE_MESSAGE, SubmissionHead

__all__ = [
    "AUTH_SCHEME",
    "MAX_AUTH_HEADER",
    "AuthHeaderError",
    "read_auth_header",
    "METADATA_AUTH",
    "METADATA_FEATURES",
    "REPLAY_MEMORY",
    "AUTH_WINDOW",
    "start_after",
    "SERVICE",
    "METHODS",
    "WHY_CLOCK_SKEW",
    "WHY_PAYLOAD_MISMATCH",
    "WHY_BAD_SIG",
    "WHY_HEADER",
    "WHY_SHAPE",
    "WHY_URL",
    "WHY_METHOD",
    "call_url",
    "payload_hash",
    "auth_event",
    "ReplayedError",
    "ReplayCacheFullError",
    "KeyQuotaError",
    "MemoryNearlyFullError",
    "DEFAULT_REPLAY_CAPACITY",
    "SWEEP_BATCH",
    "DEFAULT_PER_KEY_IDS",
    "DEFAULT_PRIORITY_RESERVE",
    "ReplayGuard",
    "CHANNEL_OPTIONS",
    "SERVER_OPTIONS",
    "AuthCheck",
    "clock_offset",
    "CallAuth",
    "Client",
    "Verifier",
]

METADATA_AUTH = "authorization"
METADATA_FEATURES = "snp-features"
REPLAY_MEMORY = 150
"""Seconds an NSP remembers an accepted auth event id, at least."""
AUTH_WINDOW = 60
"""How far an auth event's created_at may be from the NSP's clock, either way (seconds)."""
SERVICE = "sharenote.snp07.v1.Templates"

# Full method name → (request type, response type, server streaming).
METHODS: Mapping[str, tuple[Any, Any, bool]] = {
    f"/{SERVICE}/WorkStream": (pb.WorkRequest, pb.Template, True),
    f"/{SERVICE}/SubmitBlock": (pb.BlockSubmission, pb.BlockResult, False),
    f"/{SERVICE}/BlockStatus": (pb.BlockStatusRequest, pb.BlockState, True),
    f"/{SERVICE}/ChainEvents": (pb.ChainEventsRequest, pb.ChainEvent, True),
    f"/{SERVICE}/ChainInfo": (pb.ChainInfoRequest, pb.ChainInfoResponse, False),
    f"/{SERVICE}/Account": (pb.AccountRequest, pb.AccountInfo, True),
}

WHY_CLOCK_SKEW = "clock-skew"
WHY_PAYLOAD_MISMATCH = "payload-mismatch"
WHY_BAD_SIG = "bad-sig"
#: The authorization value missing, or not ``"Nostr "`` + canonical padded base64 of an event text SNP-01 reads.
WHY_HEADER = "header"
#: A readable event that is no NIP-98 event of a call: another kind, or not exactly one ``u`` and one ``method`` tag,
#: each with a value (P3F6-6).
WHY_SHAPE = "shape"
WHY_URL = "url"
WHY_METHOD = "method"

_MAX_UNIX = (1 << 62) - 1


def call_url(endpoint_url: str, full_method: str) -> str:
    """The NIP-98 u of a call: the endpoint's url followed by the full method name."""
    return endpoint_url + full_method


def payload_hash(request: bytes) -> str:
    """The payload tag of a call over its request bytes: SHA-256, lowercase hex."""
    return hashlib.sha256(request).hexdigest()


def auth_event(sk: "int | bytes", endpoint_url: str, full_method: str, request: bytes, created_at: int) -> Event:
    """The signed NIP-98 kind:27235 event of one call: u = :func:`call_url`, method POST, payload = SHA-256 of the
    exact request bytes sent."""
    tags = [("u", call_url(endpoint_url, full_method)), ("method", "POST"), ("payload", payload_hash(request))]
    return sign_event(sk, HTTP_AUTH_KIND, tags, "", created_at)


class ReplayedError(Snp07Error):
    """An auth event id already accepted."""


class ReplayCacheFullError(Snp07Error):
    """The replay memory holds its capacity of live ids: every call is refused until ids expire."""


class KeyQuotaError(Snp07Error):
    """A key holding its quota of live auth ids: that key alone is refused (rate-limited), every other key keeps
    authenticating."""

    name = "key-quota"


class MemoryNearlyFullError(Snp07Error):
    """The live ids are within the priority reserve of the capacity and the key is not one the NSP serves: refused
    (rate-limited) until ids expire; keys with a session, an entitlement or a block in flight still get in
    (P3R2-ATT-09)."""

    name = "nearly-full"


DEFAULT_PER_KEY_IDS = 64
"""The live auth ids a key may hold."""
DEFAULT_PRIORITY_RESERVE = 1 << 16
"""Once the live ids are within this many of the capacity, only priority keys (a session, an entitlement or a block
in flight) take a new one."""
DEFAULT_REPLAY_CAPACITY = 1 << 20
"""The most live ids a :class:`ReplayGuard` holds by default."""
SWEEP_BATCH = 256
"""How many expired ids one :meth:`ReplayGuard.use` deletes from the maps: the live count is exact at every call
(whole seconds expire at once), the memory itself is freed a batch at a time, so no call stalls on a mass expiry."""


def _forget_second(t: float) -> int:
    """A forget time rounded up to a whole second, so an id is never forgotten early."""
    s = math.floor(t)
    return s + 1 if t > s else s


class ReplayGuard:
    """The NSP's memory of accepted auth event ids (SNP-07 §Auth; go-sharenote ``snp07.ReplayGuard``, P3F2-7): a set
    per key — an event id commits to its pubkey, so a replay is always found in its own key's set — with a per-key
    quota, a reserve kept for priority keys and a global capacity, all measured on **live** ids (P3R2-ATT-09). Ids
    expire by whole seconds from a time-bucketed queue (a heap of seconds): a call costs O(1) amortised — never a scan
    or a copy of the memory — and deletes at most :data:`SWEEP_BATCH` expired ids (P3R2-ATT-04, LAT-01, LAT-02). An
    idle key leaves the memory once its last id is swept. :meth:`use` is called only for an event whose every other
    check passed, so a forged event never takes a place. Thread-safe."""

    def __init__(self, capacity: int = 0, priority: Optional[Callable[[str], bool]] = None, per_key: int = 0,
                 reserve: int = 0) -> None:
        self.capacity = capacity if capacity > 0 else DEFAULT_REPLAY_CAPACITY
        self.per_key = per_key if per_key > 0 else DEFAULT_PER_KEY_IDS
        self.reserve = min(reserve if reserve > 0 else DEFAULT_PRIORITY_RESERVE, self.capacity // 2)
        self.priority = priority
        self._keys: dict[str, dict[str, int]] = {}  # key -> id -> the unix second from which it is forgotten
        self._buckets: dict[int, list[tuple[str, str, int]]] = {}  # forget second -> the ids forgotten then
        self._order: list[int] = []  # the buckets' seconds, a heap
        self._sweep: deque[list[tuple[str, str, int]]] = deque()  # expired buckets whose ids are still in _keys
        self._live = 0
        self._lock = threading.Lock()

    def use(self, key: str, id: str, forget_at: float, now: float) -> None:
        """Spend ``id`` of ``key`` until ``forget_at``: :class:`ReplayedError` for an id seen and not yet forgotten,
        :class:`KeyQuotaError` for a key past its quota, :class:`ReplayCacheFullError` at the capacity,
        :class:`MemoryNearlyFullError` for a non-priority key once the live ids reach the capacity less the
        reserve."""
        with self._lock:
            now_sec = math.floor(now)
            self._expire(now_sec)
            ids = self._keys.get(key)
            n = 0
            if ids is not None:
                for i in [i for i, sec in ids.items() if sec <= now_sec]:
                    del ids[i]  # expired: already off the live count
                n = len(ids)
                sec = ids.get(id)
                if sec is not None and sec > now_sec:
                    raise ReplayedError(id)
            if n >= self.per_key:
                raise KeyQuotaError(key)
            if self._live >= self.capacity:
                raise ReplayCacheFullError(id)
            if self._live >= self.capacity - self.reserve and (self.priority is None or not self.priority(key)):
                raise MemoryNearlyFullError(key)
            if ids is None:
                ids = self._keys[key] = {}
            sec = max(_forget_second(forget_at), now_sec + 1)
            ids[id] = sec
            b = self._buckets.get(sec)
            if b is None:
                b = self._buckets[sec] = []
                heapq.heappush(self._order, sec)
            b.append((key, id, sec))
            self._live += 1

    def _expire(self, now_sec: int) -> None:
        """Take every bucket whose second has come off the live count; delete up to SWEEP_BATCH expired ids."""
        while self._order and self._order[0] <= now_sec:
            sec = heapq.heappop(self._order)
            b = self._buckets.pop(sec)
            self._live -= len(b)
            self._sweep.append(b)  # the bucket itself: O(1) however many ids expire at once
        n = 0
        while n < SWEEP_BATCH and self._sweep:
            b = self._sweep[0]
            k = min(len(b), SWEEP_BATCH - n)
            for key, i, sec in b[:k]:
                ids = self._keys.get(key)
                if ids is not None:
                    if ids.get(i) == sec:
                        del ids[i]
                    if not ids:
                        del self._keys[key]
            n += k
            if k == len(b):
                self._sweep.popleft()
            else:
                del b[:k]

    def keys(self) -> int:
        """The number of keys with ids held (for metrics and tests)."""
        with self._lock:
            return len(self._keys)

    def live(self) -> int:
        """The number of live ids as of the last call (for metrics and tests)."""
        with self._lock:
            return self._live


def _lower_hex64(s: str) -> bool:
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s)


AUTH_SCHEME = "Nostr "
"""The scheme of an authorization value (NIP-98), case-sensitive."""
MAX_AUTH_HEADER = 16 << 10
"""The longest authorization value an SNP reader takes, scheme included (nmilat ``nip98.MaxHeader``)."""


class AuthHeaderError(HttpAuthError):
    """An authorization value no SNP reader takes (go-sharenote ``snp07.ErrAuthHeader``): the call is auth-invalid,
    why header (P3F5-8) — the encoding is at fault, not a key or a signature."""


def read_auth_header(v: str) -> Event:
    """Read a call's authorization value the one way every SDK reads it (SNP-01 §Reading JSON, P3F4-5; go-sharenote
    ``snp07.ReadAuthHeader``), in order: ``"Nostr "`` (case-sensitive); the whole at most MAX_AUTH_HEADER; the rest
    canonical padded standard base64 (no line break, no other alphabet, no non-zero padding bits); its bytes read as an
    event text by :func:`~sharenotelib.nostr.read_base64_event` (the reader SNP-09's ``Sharenote-Auth`` shares, P3F5-1)
    and :func:`~sharenotelib.nostr.read_event` (strict UTF-8, each key once and spelled exactly, the value
    budget) — never by a lenient decoder that folds key case, keeps the last of two keys or reads an invalid byte as
    U+FFFD. Anything else raises :class:`AuthHeaderError`."""
    if not isinstance(v, str) or not v.startswith(AUTH_SCHEME):
        raise AuthHeaderError("not a Nostr authorization value")
    try:
        return read_base64_event(v[len(AUTH_SCHEME):], MAX_AUTH_HEADER - len(AUTH_SCHEME))
    except EventError as e:
        raise AuthHeaderError(f"not canonical padded base64 of an event text: {e}") from None


@dataclass
class AuthCheck:
    """The NSP's view of the auth of calls to one endpoint: its url exactly as announced, its last start (an event
    created before it is auth-replayed; None: no start check; unix seconds, a fraction kept: created_at counts whole
    seconds, so an event of the start's own second, the start past its first instant, is auth-replayed — HASHUB-2004),
    the accepted ids with a quota per key (None: no replay
    check, tests only), a clock (unix seconds) and ``accepted``: called with each accepted event's created_at, after
    its id is recorded and before the call is answered, so the NSP keeps the highest across a restart and starts at
    :func:`start_after` (HASHUB-2004); a raise refuses the call rate-limited, retry_after 1."""

    endpoint_url: str
    started: Optional[float] = None
    replay: Optional[ReplayGuard] = None
    now: Callable[[], float] = _time.time
    accepted: Optional[Callable[[str, int], None]] = None  # (key, created_at): per key since SPEC1-16
    #: the highest created_at accepted from a key before the start (0: none): that key's bound is start_after(started,
    #: it), so a key that sent an event dated ahead holds back only itself (SPEC1-16)
    highest_before: Optional[Callable[[str], int]] = None

    def _refusal(self, code: str, why: str, now: float) -> Refusal:
        md = {"server_time": str(int(now * 1000))}
        if why:
            md["why"] = why
        return Refusal(code, "NIP-98 auth", md)

    def verify(self, ev: Optional[Event], full_method: str, received: bytes) -> tuple[Optional[str], Optional[Refusal]]:
        """Check one call's auth event over the exact request bytes received: the client key, or auth-invalid (why:
        header for None — no authorization value, or one :func:`read_auth_header` does not read (P3F5-8, P3F5S7-5) —
        shape for a readable event of another kind, without exactly one u and one method tag, or with more than one
        payload tag, each of exactly two elements (P3F6-6, P3R7-COR-05), then bad-sig for an id or signature that
        fails, clock-skew, url and method in their tags' order, and last payload-mismatch — no payload tag, or one not
        byte for byte the lowercase hex SHA-256 of the received bytes, a 0-byte request message included (P3R7-ATT-04,
        P3R8-COR-06, P3R8-UX-L01): the body is hashed once, here alone) or auth-replayed — each with server_time in
        unix ms."""
        now = self.now()
        if ev is None:  # no authorization value, or one read_auth_header does not read
            return None, self._refusal(CODES.AUTH_INVALID, WHY_HEADER, now)
        if not _auth_shape(ev):
            return None, self._refusal(CODES.AUTH_INVALID, WHY_SHAPE, now)
        # SNP-01's forms (P3F11-2, go-sharenote AuthCheck.Verify): an event handed in as a struct, not read by
        # read_auth_header, has its id, pubkey and sig checked as lowercase hex first, before the replay check.
        if not (isinstance(ev.id, str) and _lower_hex64(ev.id) and isinstance(ev.pubkey, str) and _lower_hex64(ev.pubkey)
                and isinstance(ev.sig, str) and len(ev.sig) == 128 and _lower_hex64(ev.sig[:64]) and _lower_hex64(ev.sig[64:])):
            return None, self._refusal(CODES.AUTH_INVALID, WHY_BAD_SIG, now)
        bound = self.started
        if bound is not None and self.highest_before is not None:
            bound = start_after(bound, self.highest_before(ev.pubkey))
        if bound is not None and ev.created_at <= 1 << 62 and ev.created_at < math.ceil(bound):
            return None, self._refusal(CODES.AUTH_REPLAYED, "", now)
        # NIP-98, in nmilat's order: kind and key spelling, signature, window, u and method (tag order), payload.
        if ev.kind != HTTP_AUTH_KIND or not _lower_hex64(ev.pubkey) or not verify_event(ev):
            return None, self._refusal(CODES.AUTH_INVALID, WHY_BAD_SIG, now)
        n = int(now)
        if ev.created_at > _MAX_UNIX or ev.created_at < n - AUTH_WINDOW or ev.created_at > n + AUTH_WINDOW:
            return None, self._refusal(CODES.AUTH_INVALID, WHY_CLOCK_SKEW, now)
        url = call_url(self.endpoint_url, full_method)
        payloads: list[str] = []
        for t in ev.tags:  # _auth_shape: exactly one u and one method, at most one payload, each of two elements
            if len(t) != 2:
                continue
            if t[0] == "u":
                if t[1] != url:
                    return None, self._refusal(CODES.AUTH_INVALID, WHY_URL, now)
            elif t[0] == "method":
                if t[1] != "POST":
                    return None, self._refusal(CODES.AUTH_INVALID, WHY_METHOD, now)
            elif t[0] == "payload":
                payloads.append(t[1])
        want = payload_hash(bytes(received))
        if payloads != [want]:  # byte for byte: an upper-case spelling of the hash is another payload
            return None, self._refusal(CODES.AUTH_INVALID, WHY_PAYLOAD_MISMATCH, now)
        if self.replay is not None:
            # Recorded only once every other check passed: a forged event never takes a place (ReplayGuard).
            try:
                self.replay.use(ev.pubkey, ev.id, now + REPLAY_MEMORY, now)
            except ReplayedError:
                return None, self._refusal(CODES.AUTH_REPLAYED, "", now)
            except ReplayCacheFullError:
                return None, Refusal(CODES.RATE_LIMITED, "auth replay cache full", {"retry_after": "1"})
            except KeyQuotaError:
                return None, Refusal(CODES.RATE_LIMITED, "this key's auth quota is used up", {"retry_after": "1"})
            except MemoryNearlyFullError:
                return None, Refusal(CODES.RATE_LIMITED, "auth replay memory nearly full: only keys this NSP serves get "
                                     "in until ids expire", {"retry_after": "1"})
        if self.accepted is not None:
            try:
                self.accepted(ev.pubkey, ev.created_at)
            except Exception:  # an accept the NSP could not keep is never answered
                return None, Refusal(CODES.RATE_LIMITED, "auth accept not kept", {"retry_after": "1"})
        return ev.pubkey, None


def start_after(start: float, highest: int) -> float:
    """The started of an NSP that starts at ``start`` (unix seconds) after accepting events up to created_at
    ``highest`` before it: the later of start and highest + 1 (SNP-07 §Auth, go-sharenote ``snp07.StartAfter``). An
    event dated ahead of the NSP's clock, inside the window, accepted before a restart is then auth-replayed after it.
    highest <= 0 is none kept."""
    if highest <= 0 or highest >= 1 << 62:
        return start
    return max(start, highest + 1)


def _auth_shape(ev: Event) -> bool:
    """Whether a readable event has the shape of a call's NIP-98 event (SNP-07 §Auth, P3F6-6, P3R7-COR-05 — the one
    NIP-98 tag rule SNP-09's caller proof states too; go-sharenote ``snp07.authShape``): kind 27235, exactly one ``u``
    and exactly one ``method`` tag and at most one ``payload`` tag, each of exactly two elements. A repeated tag is
    refused, never read first-wins, so every reader checks the one u, method and payload the signer wrote."""
    if ev.kind != HTTP_AUTH_KIND:
        return False
    n = {"u": 0, "method": 0, "payload": 0}
    for t in ev.tags:
        if not t or t[0] not in n:
            continue
        if len(t) != 2:
            return False
        n[t[0]] += 1
    return n["u"] == 1 and n["method"] == 1 and n["payload"] <= 1


def clock_offset(server_time_ms: int, local: float, rtt: float) -> float:
    """A client's per-endpoint clock offset (seconds) after a clock-skew or auth-replayed refusal: server_time −
    local time + half the round trip. It signs every later call to that endpoint at local + offset."""
    return server_time_ms / 1000 - local + rtt / 2


# ------------------------------------------------------------------------------------------------ gRPC wiring

CHANNEL_OPTIONS: tuple[tuple[str, int], ...] = (("grpc.max_receive_message_length", MAX_TEMPLATE_MESSAGE),)
"""The options of a client's channel to an NSP: a receive limit of MAX_TEMPLATE_MESSAGE, so no answer past it is
decoded (SNP-07 client check 1)."""
SERVER_OPTIONS: tuple[tuple[str, int], ...] = (("grpc.max_receive_message_length", 64 << 10),)
"""The options of an NSP's server: every Templates request is small, so the transport's receive limit is
MAX_SUBMISSION — a larger request is refused by gRPC before any byte of it is parsed."""


_SIGNED_MEMORY = 5
"""How long a :class:`Client` remembers the created_at it signed a call at (seconds): past it the clock has moved on."""


@dataclass
class Client:
    """Calls an NSP endpoint's Templates service over a ``grpc.Channel``, signing every call over the exact bytes it
    sends (deterministic encoding; a submission its canonical protobuf, :func:`submission_bytes`); features go in snp-features on every call but WorkStream (which signs them).
    A call identical to an earlier one (the same method and request bytes: the same auth event but for its
    created_at) is signed at a created_at past the earlier one's, so the NSP never answers it auth-replayed (SNP-07
    §Auth, N2SF-13; go-sharenote ``snp07.Client``)."""

    channel: Any
    sk: "int | bytes"
    endpoint_url: str
    features: Sequence[str] = ()
    clock: Callable[[], float] = _time.time
    offset: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _signed: dict[bytes, int] = field(default_factory=dict, repr=False)  # the created_at each call was last signed at
    _swept: int = field(default=0, repr=False)  # the second _signed was last swept at

    def _stamp(self, method: str, b: bytes) -> int:
        """The created_at to sign a call to ``method`` with request bytes ``b`` at: now, or one second past the
        created_at the same call was last signed at when that is not earlier (an event id covers created_at in whole
        seconds, so two identical calls in one second would be one event, the second refused auth-replayed). Entries
        older than :data:`_SIGNED_MEMORY` seconds are swept at most once a second."""
        k = hashlib.sha256(method.encode() + b"\x00" + b).digest()
        with self._lock:
            at = int(self.clock() + self.offset)
            last = self._signed.get(k)
            if last is not None and last >= at:
                at = last + 1
            if at > self._swept:
                self._swept = at
                for q in [q for q, t in self._signed.items() if t < at - _SIGNED_MEMORY]:
                    del self._signed[q]
            self._signed[k] = at
            return at

    def set_clock_offset(self, d: float) -> None:
        """Set the endpoint's clock offset (:func:`clock_offset`). The created_at signed so far were on the old clock
        and are forgotten: a client ahead of the NSP, refused clock-skew, would otherwise sign its retry of the same
        call one second past the refused one — ahead again, for ever (GO-SHARENOTE-0017). The sweep mark is on the old
        clock too and is reset: after an offset that moves the clock back it would stop every sweep until the clock
        caught up, and the memory would grow with every call (N2SF-20)."""
        with self._lock:
            self.offset = d
            self._signed.clear()
            self._swept = 0

    def _prepare(self, method: str, req: Any) -> tuple[bytes, list[tuple[str, str]]]:
        if isinstance(req, pb.BlockSubmission):
            from ._block import submission_bytes

            b = submission_bytes(req)  # the canonical protobuf an NSP takes (P3F4-1)
        else:
            b = req.SerializeToString(deterministic=True)
        ev = auth_event(self.sk, self.endpoint_url, method, b, self._stamp(method, b))
        md = [(METADATA_AUTH, authorization_header(ev))]
        if method != f"/{SERVICE}/WorkStream" and self.features:
            md.append((METADATA_FEATURES, ",".join(self.features)))
        return b, md

    def _call(self, name: str, req: Any, **kw: Any) -> Any:
        method = f"/{SERVICE}/{name}"
        _, res, streaming = METHODS[method]
        b, md = self._prepare(method, req)
        kw["metadata"] = list(kw.get("metadata") or ()) + md
        if streaming:
            return self.channel.unary_stream(method, response_deserializer=res.FromString)(b, **kw)
        return self.channel.unary_unary(method, response_deserializer=res.FromString)(b, **kw)

    def work_stream(self, req: pb.WorkRequest, **kw: Any) -> Iterator[pb.Template]:
        return self._call("WorkStream", req, **kw)  # type: ignore[no-any-return]

    def submit_block(self, req: pb.BlockSubmission, **kw: Any) -> pb.BlockResult:
        return self._call("SubmitBlock", req, **kw)  # type: ignore[no-any-return]

    def block_status(self, req: pb.BlockStatusRequest, **kw: Any) -> Iterator[pb.BlockState]:
        return self._call("BlockStatus", req, **kw)  # type: ignore[no-any-return]

    def chain_events(self, req: pb.ChainEventsRequest, **kw: Any) -> Iterator[pb.ChainEvent]:
        return self._call("ChainEvents", req, **kw)  # type: ignore[no-any-return]

    def chain_info(self, req: pb.ChainInfoRequest, **kw: Any) -> pb.ChainInfoResponse:
        return self._call("ChainInfo", req, **kw)  # type: ignore[no-any-return]

    def account(self, req: pb.AccountRequest, **kw: Any) -> Iterator[pb.AccountInfo]:
        return self._call("Account", req, **kw)  # type: ignore[no-any-return]


class CallAuth:
    """The auth of one call: the key the event names as read (before verification — an admission key only), the
    client's features, and :meth:`verify`, which checks the event once and caches its answer."""

    def __init__(self, claimed: Optional[str], features: list[str], verify: Callable[[], tuple[Optional[str], Optional[Refusal]]]):
        self.claimed = claimed
        self.features = features
        self._verify = verify
        self._lock = threading.Lock()
        self._done = False
        self._result: tuple[Optional[str], Optional[Refusal]] = (None, None)

    def verify(self) -> tuple[Optional[str], Optional[Refusal]]:
        with self._lock:
            if not self._done:
                self._result, self._done = self._verify(), True
            return self._result


@dataclass
class Verifier:
    """Authenticates every call on the NSP's side. :meth:`handler` wraps a servicer whose methods take
    ``(request, context, auth)``: the request decoded from exactly the bytes received, which the auth event is checked
    over. A method in ``deferred`` reaches its handler before its auth is verified (SubmitBlock: the block is
    submitted first) and the handler calls ``auth.verify()`` itself; any other is refused before its handler runs."""

    check: AuthCheck
    deferred: frozenset[str] = frozenset({f"/{SERVICE}/SubmitBlock"})
    #: §Blocks step 2 on a SubmitBlock request's wire fields (P3F6-5; go-sharenote ``Verifier.Admit``): called once
    #: step 1 passed (:func:`read_submission_head`) and before the message is built — the NSP's template lookup, or
    #: its token check, then :meth:`Template.admits`. A refusal (template-unknown, block-malformed) is answered
    #: unsigned before auth, and the submission is never parsed. None admits every step-1 submission to the parse
    #: (the handler then runs step 2 on the message).
    admit: Optional[Callable[[SubmissionHead], Optional[Refusal]]] = None

    def call_auth(self, metadata: Sequence[tuple[str, Any]], method: str, raw: bytes, req: Any) -> CallAuth:
        md: dict[str, list[str]] = {}
        for k, v in metadata:
            md.setdefault(k, []).append(v if isinstance(v, str) else bytes(v).decode("latin-1"))
        features: list[str] = []
        if len(md.get(METADATA_FEATURES, [])) == 1:
            features = parse_features(md[METADATA_FEATURES][0])
        if isinstance(req, pb.WorkRequest):
            features = parse_feature_list(list(req.features))  # per element, never split or trimmed (P3F2E-6)
        ev: Optional[Event] = None
        vals = md.get(METADATA_AUTH, [])
        if len(vals) == 1:
            try:
                ev = read_auth_header(vals[0])  # strict, never a lenient NIP-98 parser (P3F4-5)
            except AuthHeaderError:
                ev = None
        claimed = ev.pubkey if ev is not None else None
        return CallAuth(claimed, features, lambda: self.check.verify(ev, method, raw))

    def handler(self, servicer: Any) -> Any:
        """A ``grpc.GenericRpcHandler`` serving the Templates methods ``servicer`` implements (snake_case names:
        work_stream, submit_block, block_status, chain_events, chain_info, account)."""
        import grpc

        verifier = self

        def snake(name: str) -> str:
            return "".join("_" + c.lower() if c.isupper() else c for c in name).lstrip("_")

        def make(method: str, req_t: Any, res_t: Any, streaming: bool) -> Any:
            fn = getattr(servicer, snake(method.rsplit("/", 1)[1]))

            def prepare(raw: bytes, context: Any) -> tuple[Any, CallAuth]:
                if method == f"/{SERVICE}/SubmitBlock":
                    from ._block import read_submission

                    # Steps 1 and 2: a server run with a larger limit still refuses the submission by its size,
                    # bytes that are not the canonical BlockSubmission — no parse at all included — and a head
                    # admit refuses are refused unsigned, before auth and the proof of work (P3F4-1, P3F4S7-2,
                    # P3F6-5): never a transport error, and only an admitted submission is parsed.
                    sub, refused = read_submission(raw, verifier.admit)
                    if refused is not None:
                        refused.abort(context)
                    req = sub
                else:
                    req = req_t()
                    try:
                        req.ParseFromString(raw)
                    except Exception:
                        context.abort(grpc.StatusCode.INVALID_ARGUMENT, "request does not decode")
                auth = verifier.call_auth(context.invocation_metadata(), method, raw, req)
                if method not in verifier.deferred:
                    _, r = auth.verify()
                    if r is not None:
                        r.abort(context)
                return req, auth

            if streaming:
                def stream(raw: bytes, context: Any) -> Iterator[Any]:
                    req, auth = prepare(raw, context)
                    yield from fn(req, context, auth)

                return grpc.unary_stream_rpc_method_handler(stream, response_serializer=res_t.SerializeToString)

            def unary(raw: bytes, context: Any) -> Any:
                req, auth = prepare(raw, context)
                return fn(req, context, auth)

            return grpc.unary_unary_rpc_method_handler(unary, response_serializer=res_t.SerializeToString)

        handlers = {m.rsplit("/", 1)[1]: make(m, *spec) for m, spec in METHODS.items()
                    if hasattr(servicer, snake(m.rsplit("/", 1)[1]))}
        return grpc.method_handlers_generic_handler(SERVICE, handlers)
