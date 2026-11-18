"""SNP-07 §Refusals: the v1 codes, their gRPC statuses and classes, the downgrade of a post-v1 code, and a refusal
carried as a ``google.rpc.Status`` with an ``ErrorInfo{domain "snp07"}`` (and, on SubmitBlock, a receipt)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

from google.protobuf import any_pb2
from google.rpc import error_details_pb2, status_pb2

from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import NotRefusalError

__all__ = [
    "DOMAIN",
    "CLASS_FAULT",
    "CLASS_INELIGIBLE",
    "CLASS_CONFIG",
    "CLASS_REQUEST",
    "RefusalReaction",
    "MAX_STREAM_RETRY_AFTER",
    "reaction_of",
    "MAX_FEATURE_NAME",
    "feature_name",
    "parse_feature_list",
    "GRPC",
    "CODES",
    "v1_codes",
    "is_v1_code",
    "class_of",
    "downgrade",
    "Refusal",
    "parse_refusal",
    "status_details_bin",
    "parse_features",
    "STATUS_DETAILS_KEY",
]

DOMAIN = "snp07"
STATUS_DETAILS_KEY = "grpc-status-details-bin"

CLASS_FAULT, CLASS_INELIGIBLE, CLASS_CONFIG = "fault", "ineligible", "config"
CLASS_REQUEST = "request"
"""Final for this request alone — no source change, no hold; the client shows it (a submission refused for itself, a
BlockStatus lookup of a block not the caller's or past retention)."""


class GRPC:
    """gRPC status code numbers (grpc/status.proto)."""

    OK, CANCELLED, UNKNOWN, INVALID_ARGUMENT = 0, 1, 2, 3
    NOT_FOUND, PERMISSION_DENIED, RESOURCE_EXHAUSTED, FAILED_PRECONDITION = 5, 7, 8, 9
    UNAVAILABLE, UNAUTHENTICATED = 14, 16


class CODES:
    """The v1 refusal codes."""

    SUBSCRIPTION_ENDED = "subscription-ended"
    VERSION_NOT_ACCEPTED = "version-not-accepted"
    KEY_BLOCKED = "key-blocked"
    GROUP_UNKNOWN = "group-unknown"
    GROUP_WITHDRAWN = "group-withdrawn"
    CHAIN_NOT_OFFERED = "chain-not-offered"
    ADDRESS_INVALID = "address-invalid"
    CAPACITY_FULL = "capacity-full"
    RATE_LIMITED = "rate-limited"
    STREAM_REPLACED = "stream-replaced"
    DEGRADED = "degraded"
    SELF_CHECK_FAILED = "self-check-failed"
    DRAINING = "draining"
    INSTANCE_UNSYNCED = "instance-unsynced"
    UNAVAILABLE_STORAGE = "unavailable-storage"
    AUTH_INVALID = "auth-invalid"
    AUTH_REPLAYED = "auth-replayed"
    TEMPLATE_UNKNOWN = "template-unknown"
    BLOCK_MALFORMED = "block-malformed"
    COINBASE_MISMATCH = "coinbase-mismatch"
    TARGET_NOT_MET = "target-not-met"
    BLOCK_UNKNOWN = "block-unknown"
    BLOCK_EXPIRED = "block-expired"
    REFUSED_FAULT = "refused-fault"
    REFUSED_INELIGIBLE = "refused-ineligible"
    REFUSED_CONFIG = "refused-config"
    REFUSED_REQUEST = "refused-request"


# The append-only v1 table: each code's gRPC status and default class.
_V1: Mapping[str, tuple[int, str]] = {
    CODES.SUBSCRIPTION_ENDED: (GRPC.PERMISSION_DENIED, CLASS_INELIGIBLE),
    CODES.VERSION_NOT_ACCEPTED: (GRPC.FAILED_PRECONDITION, CLASS_CONFIG),
    CODES.KEY_BLOCKED: (GRPC.PERMISSION_DENIED, CLASS_INELIGIBLE),
    CODES.GROUP_UNKNOWN: (GRPC.INVALID_ARGUMENT, CLASS_CONFIG),
    CODES.GROUP_WITHDRAWN: (GRPC.FAILED_PRECONDITION, CLASS_INELIGIBLE),
    CODES.CHAIN_NOT_OFFERED: (GRPC.INVALID_ARGUMENT, CLASS_CONFIG),
    CODES.ADDRESS_INVALID: (GRPC.INVALID_ARGUMENT, CLASS_CONFIG),
    CODES.CAPACITY_FULL: (GRPC.RESOURCE_EXHAUSTED, CLASS_INELIGIBLE),
    CODES.RATE_LIMITED: (GRPC.RESOURCE_EXHAUSTED, CLASS_FAULT),
    CODES.STREAM_REPLACED: (GRPC.CANCELLED, CLASS_FAULT),
    CODES.DEGRADED: (GRPC.UNAVAILABLE, CLASS_INELIGIBLE),
    CODES.SELF_CHECK_FAILED: (GRPC.UNAVAILABLE, CLASS_FAULT),
    CODES.DRAINING: (GRPC.UNAVAILABLE, CLASS_FAULT),
    CODES.INSTANCE_UNSYNCED: (GRPC.UNAVAILABLE, CLASS_FAULT),
    CODES.UNAVAILABLE_STORAGE: (GRPC.UNAVAILABLE, CLASS_FAULT),
    CODES.AUTH_INVALID: (GRPC.UNAUTHENTICATED, CLASS_CONFIG),
    CODES.AUTH_REPLAYED: (GRPC.UNAUTHENTICATED, CLASS_FAULT),
    CODES.TEMPLATE_UNKNOWN: (GRPC.NOT_FOUND, CLASS_FAULT),
    CODES.BLOCK_MALFORMED: (GRPC.INVALID_ARGUMENT, CLASS_REQUEST),
    CODES.COINBASE_MISMATCH: (GRPC.INVALID_ARGUMENT, CLASS_REQUEST),
    CODES.TARGET_NOT_MET: (GRPC.INVALID_ARGUMENT, CLASS_REQUEST),
    CODES.BLOCK_UNKNOWN: (GRPC.NOT_FOUND, CLASS_REQUEST),
    CODES.BLOCK_EXPIRED: (GRPC.NOT_FOUND, CLASS_REQUEST),
    CODES.REFUSED_FAULT: (GRPC.UNAVAILABLE, CLASS_FAULT),
    CODES.REFUSED_INELIGIBLE: (GRPC.FAILED_PRECONDITION, CLASS_INELIGIBLE),
    CODES.REFUSED_CONFIG: (GRPC.FAILED_PRECONDITION, CLASS_CONFIG),
    CODES.REFUSED_REQUEST: (GRPC.FAILED_PRECONDITION, CLASS_REQUEST),
}

# The feature table: a code added after v1 → (the feature naming it, its class). Empty in v1.
_POST_V1: Mapping[str, tuple[str, str]] = {}


def v1_codes() -> list[str]:
    """The v1 refusal codes, sorted."""
    return sorted(_V1)


def is_v1_code(code: str) -> bool:
    return code in _V1


def class_of(code: str, metadata: Optional[Mapping[str, str]] = None) -> str:
    """The class a client reacts by: an unknown code is a fault, ``metadata["class"]`` is never read, and
    group-unknown with why = served-elsewhere is a fault."""
    info = _V1.get(code)
    if info is None:
        return CLASS_FAULT
    if code == CODES.GROUP_UNKNOWN and (metadata or {}).get("why") == "served-elsewhere":
        return CLASS_FAULT
    return info[1]


@dataclass(frozen=True)
class RefusalReaction:
    """A client's whole reaction to one refusal of one method: the class; ``resubmit`` when the SubmitBlock resubmit
    rule applies (template-unknown, a fault on SubmitBlock; retry_after ignored); ``retry_after`` the seconds to wait
    before retrying this endpoint (rate-limited, draining), capped at 60 s on WorkStream; 0 when the class decides
    alone."""

    cls: str
    resubmit: bool = False
    retry_after: int = 0


MAX_STREAM_RETRY_AFTER = 60
"""Caps rate-limited's retry_after on WorkStream (and draining's everywhere), in seconds."""

_U64 = (1 << 64) - 1


def _parse_u64(s: Optional[str]) -> Optional[int]:
    if not s or not all("0" <= c <= "9" for c in s):  # strconv.ParseUint(s, 10, 64): ASCII digits only
        return None
    n = int(s)
    return n if n <= _U64 else None


def reaction_of(method: str, code: str, metadata: Optional[Mapping[str, str]] = None) -> RefusalReaction:
    """The reaction to ``code`` with ``metadata`` on ``method`` — the full gRPC method name, or the bare method
    ("SubmitBlock") — by the class table and its per-method rules. An unknown code is a fault."""
    md = metadata or {}
    method = method.rsplit("/", 1)[-1]
    c = class_of(code, md)
    if method == "SubmitBlock" and (c == CLASS_FAULT or code == CODES.TEMPLATE_UNKNOWN):
        return RefusalReaction(c, resubmit=True)
    retry = 0
    if code in (CODES.RATE_LIMITED, CODES.DRAINING):
        n = _parse_u64(md.get("retry_after"))
        retry = 1 if n is None else n
        if method == "WorkStream" or code == CODES.DRAINING:
            retry = min(retry, MAX_STREAM_RETRY_AFTER)
    return RefusalReaction(c, retry_after=retry)


def downgrade(code: str, features: Sequence[str]) -> str:
    """The code an NSP sends to a client with ``features``: the code itself when it is v1 or the client named its
    feature, else refused-<class> of the code's class."""
    if code in _V1:
        return code
    p = _POST_V1.get(code)
    if p is not None and p[0] in features:
        return code
    return "refused-" + (p[1] if p is not None else CLASS_FAULT)


@dataclass
class Refusal(Exception):
    """An SNP-07 refusal: a code, its parameters, a human message and, on a SubmitBlock refusal after the
    proof-of-work check, the receipt signed for it. ``after_pow`` is set by :func:`check_block` (:attr:`signable`)."""

    code: str
    message: str = ""
    metadata: dict[str, str] = field(default_factory=dict)
    receipt: Optional[pb.SubmitReceipt] = None
    after_pow: bool = False

    def __str__(self) -> str:
        return f"snp07: {self.code}: {self.message}"

    @property
    def signable(self) -> bool:
        """Whether a SubmitBlock refusal may carry a receipt: only coinbase-mismatch and block-malformed found after
        the proof-of-work check. Nothing at or before that check is ever signed."""
        return self.after_pow and self.code in (CODES.COINBASE_MISMATCH, CODES.BLOCK_MALFORMED)

    @property
    def grpc_code(self) -> int:
        """The gRPC status code: the table's, UNAVAILABLE for an unknown code."""
        info = _V1.get(self.code)
        return info[0] if info is not None else GRPC.UNAVAILABLE

    def error_info(self) -> error_details_pb2.ErrorInfo:
        """The ErrorInfo{domain snp07, reason code, metadata with class (for display)} — also BlockResult.auth_error."""
        md = dict(self.metadata)
        md["class"] = class_of(self.code, self.metadata)
        return error_details_pb2.ErrorInfo(domain=DOMAIN, reason=self.code, metadata=md)

    def status(self) -> status_pb2.Status:
        """The refusal as a google.rpc.Status: ErrorInfo, then the receipt as a second detail when set."""
        st = status_pb2.Status(code=self.grpc_code, message=self.message)
        a = any_pb2.Any()
        a.Pack(self.error_info())
        st.details.append(a)
        if self.receipt is not None:
            r = any_pb2.Any()
            r.Pack(self.receipt)
            st.details.append(r)
        return st

    def abort(self, context: Any) -> None:
        """Abort a grpc servicer call with this refusal: the status details in the trailer, then the code."""
        import grpc

        context.set_trailing_metadata(((STATUS_DETAILS_KEY, self.status().SerializeToString()),))
        context.abort(_grpc_status_code(grpc, self.grpc_code), self.message)


def _grpc_status_code(grpc: Any, n: int) -> Any:
    for c in grpc.StatusCode:
        if c.value[0] == n:
            return c
    return grpc.StatusCode.UNAVAILABLE


def parse_refusal(st: status_pb2.Status) -> Refusal:
    """Read an SNP-07 refusal from a status: the first snp07 ErrorInfo's reason and metadata (class dropped: a client
    reacts by :func:`class_of`), the message, and a SubmitReceipt detail when one is attached. Raises
    :class:`NotRefusalError`."""
    r: Optional[Refusal] = None
    receipt: Optional[pb.SubmitReceipt] = None
    for d in st.details:
        if d.Is(error_details_pb2.ErrorInfo.DESCRIPTOR):
            info = error_details_pb2.ErrorInfo()
            if d.Unpack(info) and info.domain == DOMAIN and r is None:
                md = dict(info.metadata)
                md.pop("class", None)
                r = Refusal(info.reason, st.message, md)
        elif d.Is(pb.SubmitReceipt.DESCRIPTOR):
            rec = pb.SubmitReceipt()
            if d.Unpack(rec):
                receipt = rec
    if r is None:
        raise NotRefusalError("not an SNP-07 refusal")
    r.receipt = receipt
    return r


def status_details_bin(trailing_metadata: Any) -> status_pb2.Status:
    """The google.rpc.Status of a call's trailing metadata (``grpc.RpcError.trailing_metadata()``). Raises
    :class:`NotRefusalError` when it carries none."""
    for k, v in trailing_metadata or ():
        if k == STATUS_DETAILS_KEY:
            st = status_pb2.Status()
            try:
                st.ParseFromString(bytes(v))
            except Exception:
                break
            return st
    raise NotRefusalError("no grpc-status-details-bin trailer")


MAX_FEATURE_NAME = 32
"""Bounds a feature's part after "snpNN."."""
_FEATURE = re.compile(r"snp[0-9]{2}\.[a-z][a-z0-9-]{0,31}")
_MAX_FEATURES = 32


def feature_name(s: str) -> bool:
    """Whether ``s`` is a feature name: "snp", two digits, ".", then a lowercase ASCII letter and at most 31 more of
    [a-z0-9-] — case-sensitive, ASCII only."""
    return _FEATURE.fullmatch(s) is not None


def parse_feature_list(items: "list[str] | tuple[str, ...]") -> list[str]:
    """A signed list of feature names (``WorkRequest.features``, SNP-07 §Negotiation, P3F2E-6): each element is one
    name, never split or trimmed; an element outside the grammar (:func:`feature_name`) is skipped, a repeat counts
    once, and only the first 32 elements are read (a skipped one counts)."""
    out: list[str] = []
    for i, f in enumerate(items):
        if i == _MAX_FEATURES:
            break
        if isinstance(f, str) and feature_name(f) and f not in out:
            out.append(f)
    return out


def parse_features(header: str) -> list[str]:
    """The snp-features metadata header: names separated by ",", each with ASCII spaces and tabs around it dropped (no
    other character is trimmed); absent ⇒ the v1 set (empty). Only the first 32 comma-separated elements are read — a
    skipped or repeated one counts among them, as in the signed list (:func:`parse_feature_list`, P3F3-9); a name
    outside the grammar (:func:`feature_name`) is skipped and a repeat counts once."""
    out: list[str] = []
    for f in header.split(",", _MAX_FEATURES)[:_MAX_FEATURES]:
        f = f.strip(" \t")
        if feature_name(f) and f not in out:
            out.append(f)
    return out
