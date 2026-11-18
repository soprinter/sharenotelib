"""SNP-07 §Auth: NIP-98 on every call over the exact request bytes — the client's signed call (:class:`Client`), the
NSP's check (:class:`AuthCheck`) with its replay memory and per-key quota (:class:`ReplayGuard` over :class:`SeenIDs`),
and the server side that hashes exactly
the bytes it received (:class:`Verifier`)."""
from __future__ import annotations

import hashlib
import threading
import time as _time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Mapping, Optional, Sequence

from ..nostr import HTTP_AUTH_KIND, Event, HttpAuthError, authorization_header, decode_auth_event, sign_event, verify_event
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._refusal import CODES, Refusal, parse_features
from ._template import MAX_TEMPLATE_MESSAGE

__all__ = [
    "METADATA_AUTH",
    "METADATA_FEATURES",
    "REPLAY_MEMORY",
    "AUTH_WINDOW",
    "SERVICE",
    "METHODS",
    "WHY_CLOCK_SKEW",
    "WHY_PAYLOAD_MISMATCH",
    "WHY_BAD_SIG",
    "WHY_URL",
    "WHY_METHOD",
    "call_url",
    "payload_hash",
    "auth_event",
    "SeenIDs",
    "ReplayedError",
    "ReplayCacheFullError",
    "KeyQuotaError",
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
WHY_URL = "url"
WHY_METHOD = "method"

_MAX_UNIX = (1 << 62) - 1
_DEFAULT_SEEN_MAX = 1 << 20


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


class ReplayedError(Exception):
    """An auth event id already accepted."""


class ReplayCacheFullError(Exception):
    """The replay memory is full of ids that may not be forgotten yet."""


class SeenIDs:
    """Accepted auth event ids, each kept until its forget time; at most ``max`` at once (thread-safe)."""

    def __init__(self, max: int = 0, gc_every: float = 10.0) -> None:
        self._max = max if max > 0 else _DEFAULT_SEEN_MAX
        self._ids: dict[str, float] = {}
        self._next_gc = 0.0
        self._gc_every = gc_every
        self._lock = threading.Lock()

    def use(self, id: str, forget_at: float, now: float) -> None:
        """Spend ``id`` until ``forget_at``; raises :class:`ReplayedError` when it is spent, or
        :class:`ReplayCacheFullError`."""
        with self._lock:
            until = self._ids.get(id)
            if until is not None and now < until:
                raise ReplayedError(id)
            if now >= self._next_gc or len(self._ids) >= self._max:
                self._ids = {k: v for k, v in self._ids.items() if now < v}
                self._next_gc = now + self._gc_every
            if id not in self._ids and len(self._ids) >= self._max:
                raise ReplayCacheFullError(id)
            self._ids[id] = forget_at

    def __len__(self) -> int:
        with self._lock:
            return len(self._ids)


class KeyQuotaError(Exception):
    """A key past its quota of live auth ids, or a non-priority key when the memory is nearly full: that key alone is
    refused (rate-limited), every other key keeps authenticating."""


DEFAULT_PER_KEY_IDS = 64
"""The live auth ids a key may hold."""
DEFAULT_PRIORITY_RESERVE = 1 << 16
"""Once the memory is within this many ids of its capacity, only priority keys (a session, an entitlement or a block
in flight) take a new one."""


class ReplayGuard:
    """The NSP's memory of accepted auth event ids: a :class:`SeenIDs` with a per-key quota in front of it, so no set of
    keys can fill it and lock every other client out. :meth:`use` is called only for an event whose every other check
    passed, so a forged event never takes a place. Thread-safe.

    A replay of an id a key holds is found in that key's own set first and never counts against its quota. Expired
    ids leave a key's set when the key is next seen; keys with no live id are dropped a few at a time on every use."""

    def __init__(self, capacity: int = 0, priority: Optional[Callable[[str], bool]] = None, per_key: int = 0,
                 reserve: int = 0) -> None:
        self.capacity = capacity if capacity > 0 else _DEFAULT_SEEN_MAX
        self.seen = SeenIDs(self.capacity)
        self.per_key = per_key if per_key > 0 else DEFAULT_PER_KEY_IDS
        self.reserve = min(reserve if reserve > 0 else DEFAULT_PRIORITY_RESERVE, self.capacity // 2)
        self.priority = priority
        self._keys: dict[str, dict[str, float]] = {}
        self._lock = threading.Lock()

    def use(self, key: str, id: str, forget_at: float, now: float) -> None:
        """Spend ``id`` of ``key`` until ``forget_at``: :class:`ReplayedError` for an id seen and not yet forgotten,
        :class:`KeyQuotaError` for a key past its quota (or a non-priority key in a nearly full memory),
        :class:`ReplayCacheFullError` when the global memory is full."""
        with self._lock:
            ids = self._keys.get(key)
            if ids is not None:
                for i in [i for i, until in ids.items() if not now < until]:
                    del ids[i]
                until = ids.get(id)
                if until is not None and now < until:
                    raise ReplayedError(id)
            if ids is not None and len(ids) >= self.per_key:
                raise KeyQuotaError(key)
            if len(self.seen) >= self.capacity - self.reserve and (self.priority is None or not self.priority(key)):
                raise KeyQuotaError(key)
            self.seen.use(id, forget_at, now)
            if ids is None:
                ids = self._keys[key] = {}
            ids[id] = forget_at
            self._prune(key, now)

    def _prune(self, skip: str, now: float) -> None:
        n = 0
        for k in list(self._keys):
            if n == 2:
                return
            if k == skip:
                continue
            n += 1
            if not any(now < until for until in self._keys[k].values()):
                del self._keys[k]

    def keys(self) -> int:
        """The number of keys with ids held (for metrics and tests)."""
        with self._lock:
            return len(self._keys)


def _lower_hex64(s: str) -> bool:
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s)


@dataclass
class AuthCheck:
    """The NSP's view of the auth of calls to one endpoint: its url exactly as announced, its last start (an event
    created before it is auth-replayed; None: no start check), the accepted ids with a quota per key (None: no replay
    check, tests only) and a clock (unix seconds)."""

    endpoint_url: str
    started: Optional[int] = None
    replay: Optional[ReplayGuard] = None
    now: Callable[[], float] = _time.time

    def _refusal(self, code: str, why: str, now: float) -> Refusal:
        md = {"server_time": str(int(now * 1000))}
        if why:
            md["why"] = why
        return Refusal(code, "NIP-98 auth", md)

    def verify(self, ev: Optional[Event], full_method: str, received: bytes) -> tuple[Optional[str], Optional[Refusal]]:
        """Check one call's auth event over the exact request bytes received: the client key, or auth-invalid (why:
        clock-skew, payload-mismatch, bad-sig, url, method) or auth-replayed — each with server_time in unix ms."""
        now = self.now()
        if ev is None:
            return None, self._refusal(CODES.AUTH_INVALID, WHY_BAD_SIG, now)
        if self.started is not None and ev.created_at < self.started and ev.created_at <= 1 << 62:
            return None, self._refusal(CODES.AUTH_REPLAYED, "", now)
        # NIP-98, in nmilat's order: kind and key spelling, signature, window, u and method (tag order), payload.
        if ev.kind != HTTP_AUTH_KIND or not _lower_hex64(ev.pubkey) or not verify_event(ev):
            return None, self._refusal(CODES.AUTH_INVALID, WHY_BAD_SIG, now)
        n = int(now)
        if ev.created_at > _MAX_UNIX or ev.created_at < n - AUTH_WINDOW or ev.created_at > n + AUTH_WINDOW:
            return None, self._refusal(CODES.AUTH_INVALID, WHY_CLOCK_SKEW, now)
        url = call_url(self.endpoint_url, full_method)
        has_url = has_method = False
        payloads: list[str] = []
        for t in ev.tags:
            if len(t) < 2:
                continue
            if t[0] == "u":
                has_url = True
                if t[1] != url:
                    return None, self._refusal(CODES.AUTH_INVALID, WHY_URL, now)
            elif t[0] == "method":
                has_method = True
                if t[1] != "POST":
                    return None, self._refusal(CODES.AUTH_INVALID, WHY_METHOD, now)
            elif t[0] == "payload":
                payloads.append(t[1])
        if not has_url or not has_method:
            return None, self._refusal(CODES.AUTH_INVALID, WHY_BAD_SIG, now)
        want = payload_hash(bytes(received))
        if not payloads or any(p.lower() != want for p in payloads):
            return None, self._refusal(CODES.AUTH_INVALID, WHY_PAYLOAD_MISMATCH, now)
        if self.replay is not None:
            # Recorded only once every other check passed: a forged event never takes a place, and the per-key quota
            # runs before the global memory.
            try:
                self.replay.use(ev.pubkey, ev.id, now + REPLAY_MEMORY, now)
            except ReplayedError:
                return None, self._refusal(CODES.AUTH_REPLAYED, "", now)
            except ReplayCacheFullError:
                return None, Refusal(CODES.RATE_LIMITED, "auth replay cache full", {"retry_after": "1"})
            except KeyQuotaError:
                return None, Refusal(CODES.RATE_LIMITED, "this key's auth quota is used up", {"retry_after": "1"})
        return ev.pubkey, None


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


@dataclass
class Client:
    """Calls an NSP endpoint's Templates service over a ``grpc.Channel``, signing every call over the exact bytes it
    sends (deterministic encoding); features go in snp-features on every call but WorkStream (which signs them)."""

    channel: Any
    sk: "int | bytes"
    endpoint_url: str
    features: Sequence[str] = ()
    clock: Callable[[], float] = _time.time
    offset: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def set_clock_offset(self, d: float) -> None:
        with self._lock:
            self.offset = d

    def _prepare(self, method: str, req: Any) -> tuple[bytes, list[tuple[str, str]]]:
        b = req.SerializeToString(deterministic=True)
        with self._lock:
            now = self.clock() + self.offset
        ev = auth_event(self.sk, self.endpoint_url, method, b, int(now))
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

    def call_auth(self, metadata: Sequence[tuple[str, Any]], method: str, raw: bytes, req: Any) -> CallAuth:
        md: dict[str, list[str]] = {}
        for k, v in metadata:
            md.setdefault(k, []).append(v if isinstance(v, str) else bytes(v).decode("latin-1"))
        features: list[str] = []
        if len(md.get(METADATA_FEATURES, [])) == 1:
            features = parse_features(md[METADATA_FEATURES][0])
        if isinstance(req, pb.WorkRequest):
            features = parse_features(",".join(req.features))
        ev: Optional[Event] = None
        vals = md.get(METADATA_AUTH, [])
        if len(vals) == 1:
            try:
                ev = decode_auth_event(vals[0])
            except HttpAuthError:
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
                    from ._block import check_submission_size

                    big = check_submission_size(len(raw))
                    if big is not None:  # a server run with a larger limit still refuses it by its size
                        big.abort(context)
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
