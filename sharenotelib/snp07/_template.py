"""SNP-07 §Templates: the template a client mines, its delivery on a WorkStream (Full, AuxRef, AuxDelta) resolved by a
:class:`Stream`, and written by an :class:`Encoder` on the NSP's side."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence, Union

from .. import types
from ..snp02 import MAX_BRANCH
from sharenote.snp07.v1 import snp07_pb2 as pb
from ._errors import (
    AuxDuplicateError,
    AuxHeaderError,
    BranchHashError,
    BranchLengthError,
    ChainNameError,
    DeliveryError,
    DeltaChainError,
    DeltaParentError,
    ExtranonceSizeError,
    FeaturesError,
    FirstNotFullError,
    HeartbeatError,
    IdError,
    NotTemplateError,
    RepeatError,
    NoTreeError,
    PrevBlockError,
    TimeRollError,
    StreamChainsError,
    TokenError,
    TooManyError,
    UnknownBaseError,
    UnknownCaseError,
    UnknownRefError,
)
from ._heartbeat import Heartbeat
from ._refusal import CODES, Refusal, feature_name

__all__ = [
    "SubmissionHead",
    "MIN_EXTRANONCE",
    "MAX_EXTRANONCE",
    "MAX_TEMPLATE_ID",
    "MAX_TOKEN",
    "MAX_TIME_ROLL",
    "MAX_AUX_TREE_HEIGHT",
    "MAX_AUX_ENTRIES",
    "MAX_OMITTED",
    "MAX_FEATURES",
    "MAX_TEMPLATE_MESSAGE",
    "HEADER_SIZE",
    "COMMITMENT_SIZE",
    "OMITTED_CODES",
    "OMITTED_REASONS",
    "AuxTree",
    "AuxCommit",
    "Omitted",
    "Template",
    "Stream",
    "Encoder",
    "reopens",
    "display_hex",
    "header_version",
    "header_prev_block",
    "header_merkle_root",
    "header_time",
    "header_bits",
    "new_header",
]

MIN_EXTRANONCE, MAX_EXTRANONCE = 4, 16
MAX_TEMPLATE_ID = 128
MAX_TOKEN = 64
MAX_TIME_ROLL = 600
"""How far past the template's time a header's time may roll, in seconds."""
MAX_AUX_TREE_HEIGHT = types.MAX_AUX_HEIGHT
MAX_AUX_ENTRIES = (1 << MAX_AUX_TREE_HEIGHT) - 1
"""Bounds a Full's aux entries, a delta's upsert + removed and a stream's chains: the 2^8 slots of the largest tree
less the z-chain's."""
MAX_OMITTED = MAX_AUX_ENTRIES
MAX_FEATURES = 32
MAX_TEMPLATE_MESSAGE = 1 << 20
"""The largest Template message a client takes, in bytes: its gRPC receive limit (:class:`Client`)."""
HEADER_SIZE = 80
COMMITMENT_SIZE = 44

OMITTED_CODES = ("degraded", "chain-withdrawn")
OMITTED_REASONS = ("no-peers", "minority-fork", "tip-stale", "node-down", "self-check", "proposal-failed", "withdrawn")

_M32 = 0xFFFFFFFF


# ------------------------------------------------------------------------------------------------ headers


def header_version(h: bytes) -> int:
    """The header's version as an unsigned 32-bit integer."""
    return int.from_bytes(h[0:4], "little")


def header_prev_block(h: bytes) -> bytes:
    return bytes(h[4:36])


def header_merkle_root(h: bytes) -> bytes:
    return bytes(h[36:68])


def header_time(h: bytes) -> int:
    return int.from_bytes(h[68:72], "little")


def header_bits(h: bytes) -> int:
    return int.from_bytes(h[72:76], "little")


def new_header(version: int, prev_block: bytes, merkle_root: bytes, time: int, bits: int, nonce: int) -> bytes:
    """An 80-byte header (``version`` taken modulo 2^32, so a signed int32 works too)."""
    if len(prev_block) != 32 or len(merkle_root) != 32:
        raise ValueError("prev_block and merkle_root are 32 bytes")
    return b"".join((
        (version & _M32).to_bytes(4, "little"), bytes(prev_block), bytes(merkle_root),
        (time & _M32).to_bytes(4, "little"), (bits & _M32).to_bytes(4, "little"), (nonce & _M32).to_bytes(4, "little"),
    ))


def display_hex(raw: bytes) -> str:
    """A raw hash in display order hex (byte-reversed), as tags carry block hashes."""
    return bytes(raw)[::-1].hex()


# ------------------------------------------------------------------------------------------------ values


@dataclass(frozen=True)
class AuxTree:
    """A template's aux tree: its size, merkle nonce, the z-chain's slot and the z-chain leaf's siblings."""

    tree_size: int
    merkle_nonce: int
    slot: int
    aux_branch: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "aux_branch", tuple(bytes(b) for b in self.aux_branch))

    def proto(self) -> pb.AuxTree:
        return pb.AuxTree(tree_size=self.tree_size, merkle_nonce=self.merkle_nonce, slot=self.slot,
                          aux_branch=list(self.aux_branch))


@dataclass(frozen=True)
class AuxCommit:
    """One aux chain's block in a template: its header, its coinbase in full and the branch from that coinbase to the
    header's merkle root, at its slot in the aux tree."""

    chain: str
    scheme: int
    slot: int
    height: int
    header: bytes
    coinbase: bytes
    coinbase_branch: tuple[bytes, ...] = ()
    handle: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "header", bytes(self.header))
        object.__setattr__(self, "coinbase", bytes(self.coinbase))
        object.__setattr__(self, "coinbase_branch", tuple(bytes(b) for b in self.coinbase_branch))
        object.__setattr__(self, "handle", bytes(self.handle))

    @classmethod
    def from_proto(cls, m: pb.AuxCommit) -> "AuxCommit":
        """Decode an AuxCommit, checking its shapes."""
        c = _chain_id(m.chain)
        if len(m.header) != HEADER_SIZE:
            raise AuxHeaderError("an aux header is not 80 bytes")
        return cls(c, m.scheme, m.slot, m.height, m.header, m.coinbase, _branch(m.coinbase_branch), m.handle)

    def proto(self) -> pb.AuxCommit:
        m = pb.AuxCommit(chain=self.chain, slot=self.slot, height=self.height, header=self.header,
                         coinbase=self.coinbase, coinbase_branch=list(self.coinbase_branch), handle=self.handle)
        m.scheme = self.scheme  # type: ignore[assignment]  # an open enum: any int, unknown values kept
        return m


@dataclass(frozen=True)
class Omitted:
    """A chain the template leaves out, with why."""

    chain: str
    code: str
    reason: str
    since: int = 0


@dataclass(frozen=True)
class SubmissionHead:
    """What SNP-07 §Blocks step 2 reads of a submission, taken from the wire by the step-1 pass before any message is
    built (P3F6-5; go-sharenote ``SubmissionHead``): the template id, group, token and announcement as bytes, and how
    many AuxCommits it carries (:func:`read_submission_head`)."""

    template_id: bytes
    group: bytes
    token: bytes
    announcement: bytes
    aux: int


@dataclass(frozen=True)
class Template:
    """One template of a stream as a client mines it: a Full, or the template a delta or references produced, with
    every AuxCommit resolved (:meth:`Stream.apply`). ``version`` is unsigned 32-bit; hashes are raw byte order."""

    id: bytes
    token: bytes
    announcement: str
    chain: str
    handle: bytes
    height: int
    version: int
    prev_block: bytes
    time: int
    bits: int
    version_mask: int
    clean: bool
    coinbase_head: bytes
    coinbase_middle: bytes
    coinbase_tail: bytes
    extranonce_size: int
    coinbase_branch: tuple[bytes, ...]
    tree: AuxTree
    aux: tuple[AuxCommit, ...] = ()
    omitted: tuple[Omitted, ...] = ()
    features: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for k in ("id", "token", "handle", "prev_block", "coinbase_head", "coinbase_middle", "coinbase_tail"):
            object.__setattr__(self, k, bytes(getattr(self, k)))
        object.__setattr__(self, "version", self.version & _M32)
        object.__setattr__(self, "coinbase_branch", tuple(bytes(b) for b in self.coinbase_branch))
        object.__setattr__(self, "aux", tuple(self.aux))
        object.__setattr__(self, "omitted", tuple(self.omitted))
        object.__setattr__(self, "features", tuple(self.features))

    def aux_of(self, chain: str) -> Optional[AuxCommit]:
        """The template's AuxCommit for ``chain``."""
        for a in self.aux:
            if a.chain == chain:
                return a
        return None

    def admits(self, head: "SubmissionHead") -> Optional[Refusal]:
        """Step 2's part on a template the NSP found for a submission's head (SNP-07 §Blocks step 2, P3F6-5;
        go-sharenote ``Template.Admits``): the submission's template id, token and announcement must be this
        template's (else template-unknown), and it carries at most as many AuxCommits as this template (else
        block-malformed): an admitted parse is bounded by the template, not by the step-1 bounds. Both refusals come
        before the proof of work, so neither is ever signed. An NSP calls it from :attr:`Verifier.admit`, on the wire,
        before the message is built; :func:`check_block` runs the same check on the message."""
        return self._admitted(head.template_id, head.token, head.announcement, head.aux)

    def _admitted(self, template_id: bytes, token: bytes, announcement: bytes, aux: int) -> Optional[Refusal]:
        if bytes(template_id) != self.id or bytes(token) != self.token or bytes(announcement) != self.announcement.encode():
            return Refusal(CODES.TEMPLATE_UNKNOWN, "token, announcement or id not the template's")
        if aux > len(self.aux):
            return Refusal(CODES.BLOCK_MALFORMED, "more AuxCommits than the template's")
        return None

    def check_time(self, time: int) -> None:
        """Raise :class:`TimeRollError` for a header time outside time … time + 600 s."""
        if time < self.time or time > self.time + MAX_TIME_ROLL:
            raise TimeRollError("header time outside the template's rolling range (time to time + 600 s)")

    def coinbase(self, commitment: bytes, extranonce: bytes) -> bytes:
        """coinbase_head ‖ commitment ‖ coinbase_middle ‖ extranonce ‖ coinbase_tail; the extra-nonce must be exactly
        ``extranonce_size`` bytes."""
        if len(extranonce) != self.extranonce_size:
            raise ValueError(f"extra-nonce is {len(extranonce)} bytes, the template wants {self.extranonce_size}")
        if len(commitment) != COMMITMENT_SIZE:
            raise ValueError("a commitment is 44 bytes")
        return b"".join((self.coinbase_head, bytes(commitment), self.coinbase_middle, bytes(extranonce),
                         self.coinbase_tail))

    @property
    def coinbase_len(self) -> int:
        return (len(self.coinbase_head) + COMMITMENT_SIZE + len(self.coinbase_middle) + self.extranonce_size
                + len(self.coinbase_tail))

    @property
    def commit_at(self) -> int:
        """Where the commitment sits in the assembled coinbase."""
        return len(self.coinbase_head)

    @property
    def extra_at(self) -> int:
        """Where the extra-nonce sits in the assembled coinbase."""
        return len(self.coinbase_head) + COMMITMENT_SIZE + len(self.coinbase_middle)


# ------------------------------------------------------------------------------------------------ decoding


def _branch(hs: Sequence[bytes]) -> tuple[bytes, ...]:
    if len(hs) > MAX_BRANCH:
        raise BranchLengthError("a branch holds more than 30 hashes")
    for h in hs:
        if len(h) != 32:
            raise BranchHashError("a branch hash is not 32 bytes")
    return tuple(bytes(h) for h in hs)


def _chain_id(s: str) -> str:
    if not types.valid_chain_id(s):
        raise ChainNameError(f"a chain is not a ChainId: {s!r}")
    return s


def _tree(m: pb.AuxTree, present: bool) -> AuxTree:
    if not present:
        raise NoTreeError("the template has no aux tree")
    return AuxTree(m.tree_size, m.merkle_nonce, m.slot, _branch(m.aux_branch))


def _omitted(ms: Iterable[pb.Omitted]) -> tuple[Omitted, ...]:
    return tuple(Omitted(_chain_id(m.chain), m.code, m.reason, m.since) for m in ms)


def _check_id_token(m: pb.Template) -> None:
    if len(m.id) > MAX_TEMPLATE_ID:
        raise IdError("template id longer than 128 bytes")
    if not 1 <= len(m.token) <= MAX_TOKEN:
        raise TokenError("template token not 1 to 64 bytes")


def reopens(err: Optional[BaseException]) -> bool:
    """Whether a delivery error asks the client to discard the template and reopen the stream."""
    return isinstance(err, DeliveryError)


class Stream:
    """A client's view of one WorkStream (SNP-07 §Templates, Delivery): the template last written on it and, per
    chain, the AuxCommit last written, which an AuxRef or an AuxDelta builds on. A delivery error (:func:`reopens`)
    asks the client to reopen the stream with a new Stream; a shape error drops the template only.

    ``requested`` is the features the stream's WorkRequest listed, as :func:`parse_feature_list` reads them; None for
    a v1 client. The first Full may name only these (``Template.features``), and only on it; the client applies
    :attr:`features`."""

    def __init__(self, requested: Optional[Sequence[str]] = None) -> None:
        self.requested: tuple[str, ...] = tuple(requested or ())
        self._last: Optional[Template] = None
        self._last_id: Optional[bytes] = None  # the id of the template message last written, decoded or not
        self._aux: Optional[dict[str, AuxCommit]] = None
        self._features: tuple[str, ...] = ()

    @property
    def features(self) -> tuple[str, ...]:
        """The features in effect on the stream: those both the request and the stream's first Full name (SNP-07
        §Negotiation); empty before the first Full and for a v1 stream."""
        return self._features

    def _check_features(self, first: bool, items: Sequence[str]) -> None:
        if not items:
            return
        if not first:
            raise FeaturesError("features on a Full that is not the stream's first")
        for i, f in enumerate(items):
            if not feature_name(f) or f not in self.requested or f in items[:i]:
                raise FeaturesError(f"Template.features names {f!r}, not one requested once")

    @property
    def last(self) -> Optional[Template]:
        """The template last written on the stream; None before the first or after one that did not decode."""
        return self._last

    def apply(self, m: pb.Template) -> Template:
        """Decode the next message into the template it carries, resolving references and deltas. The result still
        has to pass :func:`check` before it is mined. Raises a :class:`~sharenotelib.snp07.Snp07Error`.

        A heartbeat is no template: :class:`NotTemplateError`, the stream unchanged (:meth:`read` reads it). A template
        with the id of the template last written is :class:`RepeatError` (every template is new work)."""
        if m.WhichOneof("body") == "heartbeat":
            raise NotTemplateError("a heartbeat is not a template")
        try:
            t = self._apply(m)
        except BaseException:
            self._last = None
            raise
        self._last = t
        return t

    def read(self, m: pb.Template) -> "Union[Template, Heartbeat]":
        """Read the next message: a template (:meth:`apply`) or a heartbeat, checked against the template last written
        (SNP-07 §Heartbeat). A heartbeat changes nothing of the stream; a delivery error asks for a reopen."""
        if m.WhichOneof("body") != "heartbeat":
            return self.apply(m)
        b = m.heartbeat
        try:
            if self._last_id is None:
                raise FirstNotFullError("a heartbeat before the stream's first Full")
            if m.id or m.token or len(b.tip) != 32 or b.template_id != self._last_id:
                raise HeartbeatError("a heartbeat that does not name the template last written")
        except BaseException:
            self._last = None
            raise
        return Heartbeat(template_id=bytes(b.template_id), height=b.height, tip=bytes(b.tip), tip_age=b.tip_age)

    def _apply(self, m: pb.Template) -> Template:
        _check_id_token(m)
        if self._last_id is not None and m.id == self._last_id:
            raise RepeatError("a template repeats the id of the template last written")
        self._last_id = bytes(m.id)
        case = m.WhichOneof("body")
        if case == "full":
            f = m.full
            if len(f.aux) > MAX_AUX_ENTRIES or len(f.omitted) > MAX_OMITTED or len(f.features) > MAX_FEATURES:
                raise TooManyError("a Full carries more aux entries, omitted chains or features than SNP-07 allows")
            return self._full(m, f)
        if case == "aux_delta":
            d = m.aux_delta
            if len(d.upsert) + len(d.removed) > MAX_AUX_ENTRIES or len(d.omitted) > MAX_OMITTED:
                raise TooManyError("an AuxDelta carries more entries or omitted chains than SNP-07 allows")
            return self._delta(m, d)
        raise UnknownCaseError("a Template.body case this reader does not know")

    def _remember(self, written: Sequence[AuxCommit]) -> None:
        """Record the AuxCommits a message wrote, the stream holding at most MAX_AUX_ENTRIES chains."""
        if self._aux is None:
            self._aux = {}
        n = len(self._aux) + len({a.chain for a in written if a.chain not in self._aux})
        if n > MAX_AUX_ENTRIES:
            raise StreamChainsError("a stream wrote AuxCommits for more than 255 chains")
        for a in written:
            self._aux[a.chain] = a

    def _full(self, m: pb.Template, f: pb.Full) -> Template:
        first = self._aux is None
        self._check_features(first, list(f.features))
        c = _chain_id(f.chain)
        if len(f.prev_block) != 32:
            raise PrevBlockError("prev_block is not 32 bytes")
        if not MIN_EXTRANONCE <= f.extranonce_size <= MAX_EXTRANONCE:
            raise ExtranonceSizeError("extranonce_size is not between 4 and 16")
        cb_branch = _branch(f.coinbase_branch)
        tree = _tree(f.tree, f.HasField("tree"))
        omitted = _omitted(f.omitted)
        written: list[AuxCommit] = []
        seen: set[str] = set()
        aux: list[AuxCommit] = []
        for e in f.aux:
            kind = e.WhichOneof("entry")
            if kind == "commit":
                a = AuxCommit.from_proto(e.commit)
                written.append(a)
            elif kind == "ref":
                if first:
                    raise FirstNotFullError("a stream's first template is not a Full with every AuxCommit in full")
                assert self._aux is not None
                got = self._aux.get(e.ref.chain)
                if got is None:
                    raise UnknownRefError(f"AuxRef names a chain with no AuxCommit written on the stream: {e.ref.chain!r}")
                a = got
            else:
                raise UnknownCaseError("an AuxEntry case this reader does not know")
            if a.chain in seen:
                raise AuxDuplicateError(f"a chain is listed twice in the template's aux entries: {a.chain}")
            seen.add(a.chain)
            aux.append(a)
        t = Template(
            id=m.id, token=m.token, announcement=f.announcement, chain=c, handle=f.handle, height=f.height,
            version=f.version, prev_block=f.prev_block, time=f.time, bits=f.bits, version_mask=f.version_mask,
            clean=f.clean, coinbase_head=f.coinbase_head, coinbase_middle=f.coinbase_middle,
            coinbase_tail=f.coinbase_tail, extranonce_size=f.extranonce_size, coinbase_branch=cb_branch, tree=tree,
            aux=tuple(aux), omitted=omitted, features=tuple(f.features),
        )
        self._remember(written)
        if first:
            self._features = tuple(t.features)
        return t

    def _delta(self, m: pb.Template, d: pb.AuxDelta) -> Template:
        if self._aux is None:
            raise FirstNotFullError("a stream's first template is not a Full with every AuxCommit in full")
        last = self._last
        if last is None or d.base_id != last.id:
            raise UnknownBaseError("AuxDelta.base_id is not the template last written on the stream")
        tree = _tree(d.tree, d.HasField("tree"))
        omitted = _omitted(d.omitted)
        base = last.aux
        in_base = {a.chain for a in base}
        removed: set[str] = set()
        for r in d.removed:
            if r not in in_base or r in removed:
                raise DeltaChainError(f"AuxDelta removes a chain the base template lacks: {r!r}")
            removed.add(r)
        upserted: dict[str, AuxCommit] = {}
        for u in d.upsert:
            a = AuxCommit.from_proto(u)
            if a.chain in removed:
                raise DeltaChainError(f"AuxDelta upserts and removes {a.chain}")
            if a.chain in upserted:
                raise AuxDuplicateError(f"a chain is listed twice in the delta's upserts: {a.chain}")
            upserted[a.chain] = a
        # The base's chains in order, each replaced by its upsert or dropped when removed, then the new chains in the
        # delta's order: linear over sets and dicts, whatever the counts.
        aux = [upserted.get(a.chain, a) for a in base if a.chain not in removed]
        aux += [a for c, a in upserted.items() if c not in in_base]
        t = dataclasses.replace(last, id=m.id, token=m.token, clean=False, tree=tree, omitted=omitted, aux=tuple(aux))
        self._remember(list(upserted.values()))
        return t


# ------------------------------------------------------------------------------------------------ encoding


def _omitted_proto(os: Iterable[Omitted]) -> list[pb.Omitted]:
    return [pb.Omitted(chain=o.chain, code=o.code, reason=o.reason, since=o.since) for o in os]


def _same_parent(a: Template, b: Template) -> bool:
    keys = ("announcement", "chain", "handle", "height", "version", "prev_block", "time", "bits", "version_mask",
            "coinbase_head", "coinbase_middle", "coinbase_tail", "extranonce_size", "coinbase_branch", "features")
    return all(getattr(a, k) == getattr(b, k) for k in keys)


@dataclass
class Encoder:
    """Writes a stream's templates on the NSP's side, as Delivery requires: the first message a Full with every
    AuxCommit in full, then an AuxCommit equal to the one last written for its chain as an AuxRef, and an aux-only
    change as an AuxDelta against the template last written."""

    _last: Optional[Template] = None
    _aux: Optional[dict[str, AuxCommit]] = field(default=None)

    def full(self, t: Template) -> pb.Template:
        """Encode ``t`` as a Full, with references for AuxCommits already written."""
        f = pb.Full(
            announcement=t.announcement, chain=t.chain, handle=t.handle, height=t.height, version=t.version,
            prev_block=t.prev_block, time=t.time, bits=t.bits, version_mask=t.version_mask, clean=t.clean,
            coinbase_head=t.coinbase_head, coinbase_middle=t.coinbase_middle, coinbase_tail=t.coinbase_tail,
            extranonce_size=t.extranonce_size, coinbase_branch=list(t.coinbase_branch), tree=t.tree.proto(),
            omitted=_omitted_proto(t.omitted), features=list(t.features),
        )
        if self._aux is None:
            self._aux = {}
            for a in t.aux:  # a stream's first Full carries every AuxCommit in full
                f.aux.append(pb.AuxEntry(commit=a.proto()))
                self._aux[a.chain] = a
        else:
            for a in t.aux:
                if self._aux.get(a.chain) == a:
                    f.aux.append(pb.AuxEntry(ref=pb.AuxRef(chain=a.chain)))
                    continue
                f.aux.append(pb.AuxEntry(commit=a.proto()))
                self._aux[a.chain] = a
        self._last = t
        return pb.Template(id=t.id, token=t.token, full=f)

    def delta(self, t: Template) -> pb.Template:
        """Encode ``t`` as an AuxDelta against the template last written; ``t`` must equal it outside aux, tree,
        omitted, id, token and clean (:class:`DeltaParentError` otherwise, and before any Full)."""
        last = self._last
        if last is None or self._aux is None or not _same_parent(last, t):
            raise DeltaParentError("a delta changes only aux commits, the tree and omitted chains")
        d = pb.AuxDelta(base_id=last.id, tree=t.tree.proto(), omitted=_omitted_proto(t.omitted))
        for a in t.aux:
            if last.aux_of(a.chain) == a:
                continue
            d.upsert.append(a.proto())
            self._aux[a.chain] = a
        for a in last.aux:
            if t.aux_of(a.chain) is None:
                d.removed.append(a.chain)
        self._last = t
        return pb.Template(id=t.id, token=t.token, aux_delta=d)
