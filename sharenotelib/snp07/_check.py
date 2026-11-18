"""SNP-07 §Client checks 1–7 and §Outputs: the checks a client runs on every template before it mines it."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Protocol, Sequence

from .. import types
from ..snp01 import sha256d
from ..snp02 import MARKER, Coinbase, CoinbaseError, Commitment, TxOut, bits_to_target, branch_root, parse_coinbase, slot
from ._errors import (
    AuxBranchError,
    AuxChainError,
    AuxMerkleError,
    AuxSchemeError,
    AuxSlotError,
    CheckError,
    CoinbaseParseError,
    CommitPlaceError,
    ExtranoncePlaceError,
    ExtraOutputError,
    FeeError,
    FeeScriptError,
    FeeTermsError,
    GroupCheckError,
    HeightError,
    MarkerEdgeError,
    MarkerError,
    MaskError,
    NoOutputsError,
    NoPayoutError,
    NoTargetError,
    ParentChainError,
    PayeeError,
    ScriptSigError,
    CoinbaseShapeError,
    HeightPushError,
    SlotError,
    Snp07Error,
    StaleError,
    TreeSizeError,
    UnderClaimedError,
    ValueOverflowError,
    VersionError,
    ZeroOutputError,
)
from ._template import COMMITMENT_SIZE, MAX_AUX_TREE_HEIGHT, AuxCommit, AuxTree, Template, header_bits, header_merkle_root, header_prev_block

__all__ = [
    "PPM",
    "ChainFee",
    "VersionTerms",
    "TipView",
    "TipHeights",
    "OutputRule",
    "MAX_COINBASE_FREE",
    "MAX_HEIGHT_LOCK",
    "height_push",
    "WITNESS_COMMITMENT_PREFIX",
    "is_witness_commitment",
    "Terms",
    "check",
    "check_of",
    "fee_of",
    "check_outputs",
    "aux_root",
]

PPM = 1_000_000
_U64 = (1 << 64) - 1


@dataclass(frozen=True)
class ChainFee:
    """A version's fee for one chain (SNP-03 ServiceTerms.fees): ``ppm`` parts per million of the coinbase's value to
    ``script``; ppm 0 is no_fee."""

    ppm: int
    script: bytes = b""


@dataclass(frozen=True)
class VersionTerms:
    """What the client checks need of one version of the NSP's terms for the group it mines: the version's event
    id, the group's parent, its usable aux chains and a fee per chain (derived by the caller from the SNP-03 terms)."""

    id: str
    parent: str
    aux: tuple[str, ...] = ()
    fees: Mapping[str, ChainFee] = field(default_factory=dict)


class TipView(Protocol):
    """The tip rule of SNP-07 §Chain events for one chain (:class:`TipTracker` implements it)."""

    def mineable(self, chain: str, prev: bytes) -> bool: ...


class TipHeights(Protocol):
    """The part of a :class:`TipView` that knows heights (:class:`TipTracker`): the height a template whose prev_block
    for ``chain`` is ``prev`` must carry — the viewed tip's height + 1 — or None when the view cannot tell. A tip view
    that has ``next_height`` makes check 7 compare the template's heights, which the subsidy floor of check 4 reads."""

    def next_height(self, chain: str, prev: bytes) -> Optional[int]: ...


MAX_COINBASE_FREE = 16
"""How many bytes the NSP may add to the parent coinbase's first input script besides the height push, the commitment
and the extra-nonce (SNP-07 client check 1): too few to commit to another chain's block."""


def height_push(height: int) -> Optional[bytes]:
    """The BIP34 height push a coinbase's first input script starts with (SNP-07 client check 1, P3F2-3), as a node
    builds it (``CScript() << height``): OP_0 for 0, OP_1…OP_16 for 1…16, else one push of the height's minimal
    little-endian script number (a 0x00 byte appended when the top bit is set), 1 to 8 bytes. A height of 2^63 or
    more (or below 0) has no push: None."""
    if not isinstance(height, int) or isinstance(height, bool) or height < 0 or height >= 1 << 63:
        return None
    if height == 0:
        return b"\x00"
    if height <= 16:
        return bytes([0x50 + height])
    num = bytearray()
    h = height
    while h > 0:
        num.append(h & 0xFF)
        h >>= 8
    if num[-1] & 0x80:
        num.append(0)
    return bytes([len(num)]) + bytes(num)


MAX_HEIGHT_LOCK = 500_000_000
"""The first lock time a node reads as a time, not a height (Bitcoin's LOCKTIME_THRESHOLD; go-sharenote
``snp07.MaxHeightLock``)."""


def _check_coinbase_shape(cb: bytes, p: Coinbase, height: int) -> bool:
    """Client check 1's fixed coinbase structure (P3F2-2, P3F8-6): exactly one input, its previous output null (32
    zero bytes, index ffffffff) and a lock time below ``height`` (the template's, or the AuxCommit's for an aux
    coinbase) and below :data:`MAX_HEIGHT_LOCK` — final in the block at that height whatever its sequence (BIP54's
    height − 1 and the usual 0 both)."""
    if len(p.inputs) != 1 or p.lock_time >= MAX_HEIGHT_LOCK or p.lock_time >= height:
        return False
    prev = p.inputs[0].prevout
    return prev[:32] == bytes(32) and prev[32:36] == b"\xff\xff\xff\xff"


def _check_height_push(script: bytes, height: int) -> Optional[int]:
    """The length of ``height``'s push when ``script`` starts with it (P3F2-3), else None."""
    push = height_push(height)
    if push is None or not bytes(script).startswith(push):
        return None
    return len(push)


@dataclass(frozen=True)
class Terms:
    """What a client checks every template of a stream against.

    ``auto_accept(id)`` returns the terms of version ``id`` when it is a newer version auto-acceptable from
    ``accepted`` for the group (SNP-03 §Auto-accept), else None; None accepts nothing but ``accepted``. ``payouts`` is
    the client's WorkRequest (a script per chain, the parent included). ``tips`` None skips check 7 (only for a caller
    that checks it apart)."""

    accepted: VersionTerms
    payouts: Mapping[str, bytes]
    auto_accept: Optional[Callable[[str], Optional[VersionTerms]]] = None
    registry: Optional[types.Registry] = None
    tips: Optional[TipView] = None


def check_of(err: Optional[BaseException]) -> int:
    """The client check an error failed: a :class:`CheckError`'s number, 1 for a shape error of decoding, 0 for None
    or a delivery error."""
    from ._template import reopens

    if err is None or reopens(err):
        return 0
    if isinstance(err, CheckError):
        return err.check
    return 1


def fee_of(v: int, ppm: int) -> int:
    """⌊v × ppm / 10⁶⌋ (SNP-07 §Outputs); v below 2^64, ppm at most 10⁶."""
    return v * ppm // PPM


@dataclass(frozen=True)
class OutputRule:
    """What one coinbase's outputs are checked against (SNP-07 §Outputs): the client's payout script, the version's
    fee for the chain, whether it is the parent (the one-unit shift allowed), whether the chain has segwit (one
    zero-value witness commitment allowed) and the floor of V — the chain's block subsidy at the template's height
    when the registry computes it there, else 0."""

    payout: bytes
    fee: ChainFee
    parent: bool = False
    segwit: bool = False
    floor: int = 0


WITNESS_COMMITMENT_PREFIX = bytes.fromhex("6a24aa21a9ed")
"""Opens a segwit coinbase's witness commitment script (BIP141): OP_RETURN, a 36-byte push, the tag aa21a9ed."""


def is_witness_commitment(script: bytes) -> bool:
    """Whether ``script`` is a witness commitment: WITNESS_COMMITMENT_PREFIX and a 32-byte hash."""
    return len(script) == 38 and script.startswith(WITNESS_COMMITMENT_PREFIX)


def check_outputs(outs: Sequence[TxOut], r: OutputRule) -> None:
    """SNP-07 §Outputs: with V the outputs' sum (at least ``r.floor``) and f = fee_of(V, ppm), the first pays
    ``r.payout`` V − f′, the second pays the fee script f′ only when f′ > 0, and after them comes at most one more
    output, worth zero: the witness commitment, on a segwit chain only; f′ = f, or on the parent f − 1 as well.
    Raises a :class:`Snp07Error`."""
    fee, payout, parent = r.fee, r.payout, r.parent
    if fee.ppm > PPM:
        raise FeeTermsError("fee above 10^6 ppm")
    if not outs:
        raise NoOutputsError("a coinbase has no output")
    v = 0
    for o in outs:
        v += o.value
        if v > _U64:
            raise ValueOverflowError("a coinbase's output values sum past 2^64 - 1")
    if v < r.floor:
        raise UnderClaimedError("a coinbase's value is below the chain's block subsidy at its height")
    f = fee_of(v, fee.ppm)
    fp, rest = 0, 1
    if len(outs) > 1 and outs[1].value > 0:
        fp, rest = outs[1].value, 2
    if fp != f and (not parent or f == 0 or fp != f - 1):
        raise FeeError("a coinbase's fee is not the version's fee for its chain")
    if fp > 0 and outs[1].script != fee.script:
        raise FeeScriptError("a coinbase's fee output does not pay the version's fee script")
    if outs[0].script != payout or outs[0].value != v - fp:
        raise PayeeError("a coinbase's first output does not pay the client's script V - f'")
    for o in outs[rest:]:
        if o.value != 0:
            raise ExtraOutputError("a coinbase has a non-zero output beyond the client's and the fee")
    extra = outs[rest:]
    if len(extra) > 1 or (len(extra) == 1 and (not r.segwit or not is_witness_commitment(extra[0].script))):
        raise ZeroOutputError("a zero-value output other than one witness commitment on a segwit chain")


def _siblings(leaves: list[bytes], idx: int) -> tuple[bytes, ...]:
    out = []
    lvl = leaves
    while len(lvl) > 1:
        out.append(lvl[idx ^ 1])
        lvl = [sha256d(lvl[2 * i] + lvl[2 * i + 1]) for i in range(len(lvl) // 2)]
        idx >>= 1
    return tuple(out)


def aux_root(registry: types.Registry, tree: AuxTree, aux: Sequence[AuxCommit], zchain_leaf: bytes) -> bytes:
    """The aux tree's root with ``zchain_leaf`` at the z-chain's slot and each AuxCommit's block hash at its slot (zero
    leaves elsewhere), as the commitment carries it. Raises :class:`TreeSizeError` / :class:`AuxChainError`."""
    h = len(tree.aux_branch)
    if h > MAX_AUX_TREE_HEIGHT or tree.slot >= 1 << h:
        raise TreeSizeError("tree_size is not 2^len(aux_branch), or above 2^8")
    leaves = [bytes(32)] * (1 << h)
    for a in aux:
        c = registry.lookup(a.chain)
        if c is None or a.slot >= len(leaves):
            raise AuxChainError(f"an AuxCommit the registry cannot place: {a.chain}")
        try:
            leaves[a.slot] = c.block_hash(a.header)
        except types.TypesError as e:
            raise AuxChainError(str(e)) from None
    leaves[tree.slot] = bytes(zchain_leaf)
    while len(leaves) > 1:
        leaves = [sha256d(leaves[2 * i] + leaves[2 * i + 1]) for i in range(len(leaves) // 2)]
    return leaves[0]


def _marker_edge(cb: bytes, start: int, end: int) -> bool:
    """Whether an extra-nonce at cb[start:end] could form a marker with the bytes beside it."""
    m = MARKER
    for k in range(1, len(m)):
        if start >= k and cb[start - k:start] == m[:k]:
            return True
        if end + k <= len(cb) and cb[end:end + k] == m[len(m) - k:]:
            return True
    return False


def _fail(n: int, err: Snp07Error) -> CheckError:
    return CheckError(n, err)


def check(t: Template, terms: Terms) -> VersionTerms:
    """The client checks 1–7 of SNP-07 §Client checks, in order. Returns the version the template is served under —
    ``terms.accepted`` or a newer version auto-acceptable from it, which the client then takes as accepted — or
    raises the first failure as a :class:`CheckError`. A pure function."""
    reg = terms.registry or types.default()

    # 1. Well-formed: the shapes held when the template decoded; here the targets and the coinbases.
    if bits_to_target(t.bits) <= 0:
        raise _fail(1, NoTargetError("bits encode no target above zero"))
    for a in t.aux:
        if bits_to_target(header_bits(a.header)) <= 0:
            raise _fail(1, NoTargetError(f"bits encode no target above zero ({a.chain})"))
    commit = Commitment(bytes(32), t.tree.tree_size & 0xFFFFFFFF, t.tree.merkle_nonce & 0xFFFFFFFF).encode()
    cb = t.coinbase(commit, bytes(t.extranonce_size))
    try:
        parsed = parse_coinbase(cb)
    except CoinbaseError as e:
        raise _fail(1, CoinbaseParseError(f"the assembled coinbase does not parse: {e}")) from None
    if not _check_coinbase_shape(cb, parsed, t.height):
        raise _fail(1, CoinbaseShapeError("the parent coinbase has not exactly one input with a null prevout and a "
                                          "lock time below its height"))
    start = parsed.inputs[0].script_offset
    end = start + len(parsed.first_script)
    commit_at, extra_at = t.commit_at, t.extra_at
    if commit_at < start or commit_at + COMMITMENT_SIZE > end:
        raise _fail(1, CommitPlaceError("the commitment is not inside the first input's script"))
    if extra_at < start or extra_at + t.extranonce_size > end:
        raise _fail(1, ExtranoncePlaceError("the extra-nonce is not inside the first input's script"))
    fs = parsed.first_script
    push_len = _check_height_push(fs, t.height)
    if push_len is None:
        raise _fail(1, HeightPushError("the parent coinbase's first input script does not start with the template "
                                       "height as a minimal BIP34 push"))
    # The commitment and the extra-nonce sit after the push, so rolling neither changes the height (P3R3-COR-04).
    if commit_at < start + push_len:
        raise _fail(1, CommitPlaceError("the commitment is not inside the first input's script, after its height push"))
    if extra_at < start + push_len:
        raise _fail(1, ExtranoncePlaceError("the extra-nonce is not inside the first input's script, after its height "
                                            "push"))
    if len(fs) - push_len - COMMITMENT_SIZE - t.extranonce_size > MAX_COINBASE_FREE:
        raise _fail(1, ScriptSigError("the parent coinbase's first input script carries more than 16 bytes besides "
                                      "the height push, the commitment and the extra-nonce"))
    aux_outs = []
    for a in t.aux:
        try:
            ap = parse_coinbase(a.coinbase)
        except CoinbaseError as e:
            raise _fail(1, CoinbaseParseError(f"the aux coinbase of {a.chain} does not parse: {e}")) from None
        if not _check_coinbase_shape(a.coinbase, ap, a.height):
            raise _fail(1, CoinbaseShapeError(f"the aux coinbase of {a.chain} has not exactly one input with a null "
                                              "prevout and a lock time below its height"))
        if _check_height_push(ap.first_script, a.height) is None:
            raise _fail(1, HeightPushError(f"the aux coinbase of {a.chain} does not start with its height as a minimal "
                                           "BIP34 push"))
        aux_outs.append(ap.outputs)

    # 2. One tree.
    h = len(t.tree.aux_branch)
    if cb.count(MARKER) != 1:
        raise _fail(2, MarkerError("FA BE 6D 6D occurs in the parent coinbase outside the commitment"))
    if _marker_edge(cb, extra_at, extra_at + t.extranonce_size):
        raise _fail(2, MarkerEdgeError("the bytes beside the extra-nonce begin or end FA BE 6D 6D"))
    if h > MAX_AUX_TREE_HEIGHT or t.tree.tree_size != 1 << h:
        raise _fail(2, TreeSizeError("tree_size is not 2^len(aux_branch), or above 2^8"))
    if t.tree.slot != slot(t.tree.merkle_nonce, h):
        raise _fail(2, SlotError("tree.slot is not the z-chain's slot for merkle_nonce"))
    leaves = [bytes(32)] * (1 << h)
    used = {t.tree.slot}
    for a in t.aux:
        c = reg.lookup(a.chain)
        if c is None or not c.has_aux_chain_id:
            raise _fail(3, AuxChainError(f"an AuxCommit the registry cannot place: {a.chain}"))
        if a.slot != slot(t.tree.merkle_nonce, h, c.aux_chain_id) or a.slot in used:
            raise _fail(2, AuxSlotError(f"an AuxCommit's slot is not its chain's slot, or two coincide: {a.chain}"))
        used.add(a.slot)
        try:
            leaves[a.slot] = c.block_hash(a.header)
        except types.TypesError as e:
            raise _fail(2, AuxChainError(str(e))) from None
    if _siblings(leaves, t.tree.slot) != t.tree.aux_branch:
        raise _fail(2, AuxBranchError("aux_branch is not the z-chain leaf's siblings in the template's tree"))

    # 3. Version.
    v = terms.accepted
    if t.announcement != v.id:
        nv = terms.auto_accept(t.announcement) if terms.auto_accept is not None else None
        if nv is None or nv.id != t.announcement:
            raise _fail(3, VersionError("the template's announcement is neither the accepted version nor one "
                                        "auto-acceptable from it"))
        v = nv
    if t.chain != v.parent:
        raise _fail(3, ParentChainError("the template's chain is not the group's parent"))
    payout = terms.payouts.get(t.chain)
    if payout is None:
        raise _fail(3, NoPayoutError("the client lists no payout for the parent"))
    parent_fee = v.fees.get(t.chain)
    if parent_fee is None or parent_fee.ppm > PPM:
        raise _fail(3, FeeTermsError(f"the version has no usable fee for {t.chain}"))
    fees = []
    for a in t.aux:
        if a.chain not in terms.payouts or a.chain not in v.aux:
            raise _fail(3, AuxChainError(f"an AuxCommit for a chain the group lacks or the client did not list: {a.chain}"))
        f = v.fees.get(a.chain)
        if f is None or f.ppm > PPM:
            raise _fail(3, FeeTermsError(f"the version has no usable fee for {a.chain}"))
        fees.append(f)

    # 4. Outputs.
    def rule(c: str, height: int, payout: bytes, fee: ChainFee, parent: bool) -> OutputRule:
        segwit, floor = False, 0
        rc = reg.lookup(c)
        if rc is not None:
            segwit = rc.addresses.segwit
            sat, ok = rc.subsidy(height)
            if ok:
                floor = sat
        return OutputRule(payout, fee, parent, segwit, floor)

    try:
        check_outputs(parsed.outputs, rule(t.chain, t.height, payout, parent_fee, True))
    except Snp07Error as e:
        raise _fail(4, e) from None
    for a, outs, f in zip(t.aux, aux_outs, fees):
        try:
            check_outputs(outs, rule(a.chain, a.height, terms.payouts[a.chain], f, False))
        except Snp07Error as e:
            raise _fail(4, e) from None

    # 5. Aux blocks.
    for a in t.aux:
        if a.scheme != types.MergeScheme.AUXPOW:
            raise _fail(5, AuxSchemeError(f"an AuxCommit's merge scheme is not known: {a.chain}"))
        if branch_root(sha256d(a.coinbase), a.coinbase_branch, 0) != header_merkle_root(a.header):
            raise _fail(5, AuxMerkleError(f"an aux coinbase and its branch do not reach the header's merkle root: {a.chain}"))

    # 6. Mask.
    try:
        g = reg.check_group(v.parent, v.aux)
    except types.TypesError as e:
        raise _fail(6, GroupCheckError(str(e), e.name)) from None
    if t.version_mask & ~g.version_mask:
        raise _fail(6, MaskError("version_mask sets a bit the registry does not allow for every chain of the group"))

    # 7. Tip, and the height on the viewed tip.
    tips = terms.tips
    if tips is not None:
        next_height = getattr(tips, "next_height", None)

        def tip_check(c: str, prev: bytes, height: int) -> None:
            assert tips is not None
            if not tips.mineable(c, prev):
                raise _fail(7, StaleError(f"a stale prev_block: {c}"))
            if next_height is not None:
                want = next_height(c, prev)
                if want is not None and want != height:
                    raise _fail(7, HeightError(f"a height is not the viewed tip's height + 1: {c}"))

        tip_check(t.chain, t.prev_block, t.height)
        for a in t.aux:
            tip_check(a.chain, header_prev_block(a.header), a.height)
    return v
