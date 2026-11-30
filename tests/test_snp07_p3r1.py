"""SNP-07 P3 review R1 rules (go-sharenote 8c7c5b2, snp07/p3fix_attack_test.go): each new rule with its attack or
bypass case — peer input bounds (aux entries, omitted, features, stream chains, tip memory), the script-sig and height
checks, segwit zero-value outputs and the subsidy floor, receipts (unknown fields, tip_height signed, the newest-version
key rule, the 2 s window, announcer and group), block reports (claims per chain backed by the receipt, AuxPoW over the
report's parent, counted by distinct block), per-method refusal reactions, the feature-name grammar, signed adjustment
deltas, next-pending order fit, whole holds at a 0 s limit and the per-key replay quota."""
from __future__ import annotations

import dataclasses
import hashlib

import pytest

import snp07fx as F
from sharenotelib import secp256k1, snp02, snp07
from sharenotelib.snp07 import pb
from test_snp07_receipts import ANNOUNCER, CLIENT, KEYS, RK, SUBMITTED, NOT_LANDED, _report, body, later_by, signed

R = dataclasses.replace
NOW = 1_800_000_000


def name(f):
    try:
        f()
    except snp07.Snp07Error as e:
        return e.name
    return None


def check_err(t, terms):
    try:
        snp07.check(t, terms)
    except snp07.CheckError as e:
        return e.check, e.name
    return None


# ------------------------------------------------------------------------------------------------ template bounds


def _full(fx, n_aux=0, n_omitted=0, n_features=0) -> pb.Template:
    m = snp07.Encoder().full(fx.template)
    for i in range(n_aux):
        m.full.aux.append(pb.AuxEntry(ref=pb.AuxRef(chain=f"c{i}")))
    for i in range(n_omitted):
        m.full.omitted.append(pb.Omitted(chain=f"o{i}", code="degraded", reason="no-peers"))
    for i in range(n_features):
        m.full.features.append(f"snp07.f{i}")
    return m


@pytest.mark.parametrize("aux,omitted,features,want", [
    (snp07.MAX_AUX_ENTRIES - 1, 0, 0, "unknown-ref"),  # 255 entries pass the bound (the refs then do not resolve)
    (snp07.MAX_AUX_ENTRIES, 0, 0, "too-many"),  # 1 + 255 = 256
    (0, snp07.MAX_OMITTED, 0, None),
    (0, snp07.MAX_OMITTED + 1, 0, "too-many"),
    (0, 0, snp07.MAX_FEATURES, "features"),  # the bound passes; features on a later Full reopen (EXT-02)
    (0, 0, snp07.MAX_FEATURES + 1, "too-many"),
])
def test_full_bounds_before_decoding(aux, omitted, features, want):
    """Attack: a malicious NSP floods a Full with entries so the client does unbounded work; the counts are refused
    before any entry is decoded (too-many is a shape error: the template is dropped, the stream kept)."""
    fx = F.new()
    s = snp07.Stream()
    s.apply(snp07.Encoder().full(fx.template))  # a first Full, so refs are allowed
    m = _full(fx, aux, omitted, features)
    m.id = b"tpl-bounds"  # a new template, never a repeat of the first (SPEC-1)
    got = name(lambda: s.apply(m))
    assert got == want
    if want == "too-many":
        assert not snp07.reopens(snp07.TooManyError("x"))


def test_delta_bounds():
    fx = F.new()
    enc = snp07.Encoder()
    s = snp07.Stream()
    s.apply(enc.full(fx.template))
    d = pb.Template(id=b"t2", token=b"x", aux_delta=pb.AuxDelta(base_id=fx.template.id, tree=fx.template.tree.proto()))
    d.aux_delta.removed.extend(f"c{i}" for i in range(snp07.MAX_AUX_ENTRIES + 1))
    assert name(lambda: s.apply(d)) == "too-many"
    d = pb.Template(id=b"t2", token=b"x", aux_delta=pb.AuxDelta(base_id=fx.template.id, tree=fx.template.tree.proto()))
    d.aux_delta.omitted.extend(pb.Omitted(chain=f"o{i}") for i in range(snp07.MAX_OMITTED + 1))
    s.apply(enc.full(fx.template))
    assert name(lambda: s.apply(d)) == "too-many"


def _commit(fx, chain: str) -> pb.AuxCommit:
    c = fx.template.aux[0].proto()
    c.chain = chain
    return c


def test_stream_chains_bound_reopens():
    """Attack: an NSP writes AuxCommits for ever more chains, one delta at a time, to grow the client's per-stream
    memory without bound: past 255 distinct chains the stream is reopened (stream-chains, a delivery error)."""
    fx = F.new()
    s = snp07.Stream()
    first = snp07.Encoder().full(fx.template)
    s.apply(first)
    base = first.id
    n = 1  # dogecoin-regtest
    k = 0
    while n < snp07.MAX_AUX_ENTRIES:
        add = min(100, snp07.MAX_AUX_ENTRIES - n)
        d = pb.Template(id=b"d%d" % k, token=b"x",
                        aux_delta=pb.AuxDelta(base_id=base, tree=fx.template.tree.proto()))
        d.aux_delta.upsert.extend(_commit(fx, f"x{k}-{i}") for i in range(add))
        s.apply(d)
        base, n, k = d.id, n + add, k + 1
    assert n == snp07.MAX_AUX_ENTRIES
    d = pb.Template(id=b"over", token=b"x", aux_delta=pb.AuxDelta(base_id=base, tree=fx.template.tree.proto()))
    d.aux_delta.upsert.append(_commit(fx, "one-more"))
    with pytest.raises(snp07.StreamChainsError) as e:
        s.apply(d)
    assert snp07.reopens(e.value)


def test_delta_keeps_base_order_then_new_chains():
    fx = F.new()
    s = snp07.Stream()
    first = snp07.Encoder().full(fx.template)
    s.apply(first)
    d = pb.Template(id=b"d", token=b"x", aux_delta=pb.AuxDelta(base_id=first.id, tree=fx.template.tree.proto()))
    d.aux_delta.upsert.extend([_commit(fx, "zz-new"), _commit(fx, "aa-new"), fx.template.aux[0].proto()])
    t = s.apply(d)
    assert [a.chain for a in t.aux] == [F.AUX, "zz-new", "aa-new"]


# ------------------------------------------------------------------------------------------------ check 1: script-sig


def _padded(fx, n: int) -> snp07.Template:
    """The template with n bytes appended to the parent coinbase's first input script (after the extra-nonce)."""
    t = fx.template
    head = bytearray(t.coinbase_head)
    head[41] += n  # the script length byte: version 4, input count 1, outpoint 36
    return R(t, coinbase_head=bytes(head), coinbase_tail=bytes(n) + t.coinbase_tail)


def test_script_sig_free_bytes_bound():
    """Attack: an NSP hides a commitment to another chain's block in the parent coinbase's script: at most 16 bytes
    besides the height push, the commitment and the extra-nonce (the fixture spends 2 on push opcodes)."""
    fx = F.new()
    ok = _padded(fx, snp07.MAX_COINBASE_FREE - 2)
    assert check_err(ok, fx.terms) is None
    assert check_err(_padded(fx, snp07.MAX_COINBASE_FREE - 1), fx.terms) == (1, "script-sig")
    assert check_err(_padded(fx, 32), fx.terms) == (1, "script-sig")


# ------------------------------------------------------------------------------------------------ check 7: heights


def _tracker(fx, parent_height: int, aux_height: int) -> snp07.TipTracker:
    k = snp07.TipTracker(F.PARENT, F.ALGORITHM)
    k.apply(pb.ChainEvent(chain=F.PARENT, kind=pb.ChainEvent.KIND_CONNECTED, height=parent_height,
                          block=fx.template.prev_block, prev_block=b"\x99" * 32), NOW)
    a = fx.template.aux[0]
    k.apply(pb.ChainEvent(chain=F.AUX, kind=pb.ChainEvent.KIND_CONNECTED, height=aux_height,
                          block=snp07.header_prev_block(a.header), prev_block=b"\x98" * 32), NOW)
    return k


@pytest.mark.parametrize("ph,ah,want", [
    (119, 299, None),  # both on tip + 1
    (118, 299, (7, "height")),  # the parent claims a height one past tip + 1 (a larger subsidy)
    (120, 299, (7, "height")),
    (119, 298, (7, "height")),
    (119, 300, (7, "height")),
])
def test_height_is_tip_plus_one(ph, ah, want):
    """Attack: an NSP lies about a template's height to move the subsidy floor of check 4; the client compares it with
    its viewed tip's height + 1."""
    fx = F.new()
    assert check_err(fx.template, R(fx.terms, tips=_tracker(fx, ph, ah))) == want


def test_height_unknown_tip_passes():
    fx = F.new()
    k = snp07.TipTracker(F.PARENT, F.ALGORITHM)
    assert k.next_height(F.PARENT, fx.template.prev_block) is None
    assert check_err(fx.template, R(fx.terms, tips=k)) is None


def test_tip_memory_bounded():
    """Attack: a flood of chain events never grows the tracker past KNOWN_BLOCKS per chain: the oldest is forgotten
    (and counts as a block the client does not know)."""
    k = snp07.TipTracker(F.PARENT, F.ALGORITHM)
    blocks = [i.to_bytes(32, "big") for i in range(1, snp07.KNOWN_BLOCKS + 3)]
    for i, b in enumerate(blocks[1:], start=1):
        k.apply(pb.ChainEvent(chain=F.AUX, kind=pb.ChainEvent.KIND_CONNECTED, height=i, block=b,
                              prev_block=blocks[i - 1]), NOW)
    tip = k._chains[F.AUX]
    assert len(tip.known) == snp07.KNOWN_BLOCKS
    assert k.mineable(F.AUX, blocks[0]) and not k.mineable(F.AUX, blocks[-2])
    assert k.next_height(F.AUX, blocks[-1]) == len(blocks)


def test_tip_header_checked_lazily_once():
    """A flood of events costs no proof-of-work hash: a tip's header is checked when needs_reopen first asks."""
    fx = F.new()
    hdr = fx.template.aux[0].header
    from sharenotelib.snp01 import sha256d

    k = snp07.TipTracker(F.PARENT, F.ALGORITHM)
    k.apply(pb.ChainEvent(chain=F.AUX, kind=pb.ChainEvent.KIND_CONNECTED, height=300, block=sha256d(hdr),
                          prev_block=snp07.header_prev_block(hdr), header=hdr), NOW)
    t = k._chains[F.AUX]
    assert not t.checked
    assert not k.needs_reopen(NOW + 5) and not t.checked  # too young to matter
    assert not k.needs_reopen(NOW + 10) and t.checked and t.confirmed and t.header == b""


# ------------------------------------------------------------------------------------------------ check 4 in check()


def test_segwit_chain_allows_its_witness_commitment():
    """Aux coinbases on a segwit chain may carry the witness commitment; a non-segwit one may not."""
    fx = F.new()
    a = fx.template.aux[0]
    wc = snp07.WITNESS_COMMITMENT_PREFIX + b"\x55" * 32
    outs = F.outputs(fx.opts.aux_value, 0, F.PAYOUT_AUX, F.FEE_AUX)
    outs = snp02.compact_size(2) + outs[1:] + F.tx_out(0, wc)
    cb = F.aux_coinbase(300, outs)
    hdr = snp07.new_header(0x00620104, snp07.header_prev_block(a.header), snp02.sha256d(cb) if hasattr(snp02, "sha256d")
                           else hashlib.sha256(hashlib.sha256(cb).digest()).digest(), 1_800_000_000, F.BITS, 0)
    t = F.rebranch(R(fx.template, aux=(R(a, coinbase=cb, header=hdr),)))
    from sharenotelib import types

    segwit = types.default().lookup(F.AUX).addresses.segwit
    assert check_err(t, fx.terms) == (None if segwit else (4, "zero-output"))


# ------------------------------------------------------------------------------------------------ receipts


def _raw_with_unknown(m, extra: bytes):
    out = type(m)()
    out.ParseFromString(m.SerializeToString() + extra)
    return out


UNKNOWN = b"\xfa\x01\x00"  # field 31, length-delimited, empty


def test_receipt_unknown_field_refused_at_any_depth():
    """Attack: an NSP adds a field the canonical encoding does not cover, so two receipts differing in it share one
    signature: a body or chain result with an unknown field has no v1 encoding."""
    b = _raw_with_unknown(body(), UNKNOWN)
    assert name(lambda: snp07.receipt_bytes(b)) == "receipt-shape"
    b = body()
    c = _raw_with_unknown(b.chains[0], UNKNOWN)
    del b.chains[0]
    b.chains.append(c)
    assert name(lambda: snp07.receipt_bytes(b)) == "receipt-shape"
    r = signed()
    r2 = pb.SubmitReceipt(sig=r.sig)
    r2.body.CopyFrom(_raw_with_unknown(r.body, UNKNOWN))
    assert name(lambda: snp07.verify_receipt(r2, KEYS)) == "receipt-shape"


def test_receipt_tip_height_signed():
    r = signed()
    r.body.chains[0].tip_height = 7
    assert name(lambda: snp07.verify_receipt(r, KEYS)) == "receipt-sig"


def test_receipt_key_newest_version_per_service():
    """Attack: a receipt key the NSP dropped (e.g. leaked) keeps signing receipts: only the newest version of each
    service at received_at counts; an older version listing it does not."""
    rk = secp256k1.xonly_public_key(RK)
    other = secp256k1.xonly_public_key(F.key("rotated key"))
    def V(*a):
        return snp07.AnnouncedVersion(*a, groups=(F.GROUP,))
    r = signed()  # received_at 1_800_000_000_500
    old = V(ANNOUNCER, "svc", "bb" * 32, NOW - 100, (rk,))
    dropped = V(ANNOUNCER, "svc", "cc" * 32, NOW - 50, (other,))
    assert name(lambda: snp07.verify_receipt(r, [old])) is None
    assert name(lambda: snp07.verify_receipt(r, [old, dropped])) == "receipt-key"
    later = V(ANNOUNCER, "svc", "cc" * 32, NOW + 1, (other,))  # dropped only after received_at
    assert name(lambda: snp07.verify_receipt(r, [old, later])) is None
    # another service of the announcer still lists it: counts
    assert name(lambda: snp07.verify_receipt(r, [old, dropped, V(ANNOUNCER, "svc2", "dd" * 32, NOW - 10, (rk,))])) is None
    # ATT-10: a service whose newest version does not hold the receipt's group never lists a key for it
    elsewhere = snp07.AnnouncedVersion(ANNOUNCER, "svc2", "dd" * 32, NOW - 10, (rk,), ("another-group",))
    assert name(lambda: snp07.verify_receipt(r, [old, dropped, elsewhere])) == "receipt-key"
    # a tie on created_at: the lower event id is the newer
    tie_lo = V(ANNOUNCER, "svc", "01" * 32, NOW - 50, (other,))
    tie_hi = V(ANNOUNCER, "svc", "ff" * 32, NOW - 50, (rk,))
    assert name(lambda: snp07.verify_receipt(r, [tie_hi, tie_lo])) == "receipt-key"
    assert name(lambda: snp07.verify_receipt(r, [V(ANNOUNCER, "svc", "01" * 32, NOW - 50, (rk,)), tie_hi])) is None


def test_receipt_key_checked_before_the_signature():
    r = signed()
    bad = pb.SubmitReceipt(body=r.body, sig=bytes(64))
    assert name(lambda: snp07.verify_receipt(bad, [])) == "receipt-key"
    assert name(lambda: snp07.verify_receipt(bad, KEYS)) == "receipt-sig"


@pytest.mark.parametrize("sent,answered,want", [
    (1_800_000_000_400, 1_800_000_000_600, None),
    (1_800_000_002_500, 1_800_000_003_000, None),  # received_at = sent − 2000
    (1_800_000_002_501, 1_800_000_003_000, "receipt-time"),
    (1_799_999_998_000, 1_799_999_998_500, None),  # received_at = answered + 2000
    (1_799_999_998_000, 1_799_999_998_499, "receipt-time"),
    (0, 2**64 - 1, None),  # no wrap past 2^64 − 1
])
def test_receipt_time_window(sent, answered, want):
    """Attack: a receipt for another (older or replayed) submission dated outside the client's send-to-answer window
    counts as missing; 2 s slack either way, boundary ±1 ms."""
    s = R(SUBMITTED, sent_at=sent, answered_at=answered)
    assert name(lambda: snp07.receipt_names(signed(), s)) == want


def test_receipt_announcer_and_group_must_match():
    for s in (R(SUBMITTED, announcer=bytes(32)), R(SUBMITTED, group="other-group")):
        assert name(lambda: snp07.receipt_names(signed(), s)) == "receipt-other"


def test_receipt_chain_twice_never_names():
    b = body()
    b.chains.append(pb.ChainResult(chain=F.PARENT, block=b"\x01" * 32))
    r = pb.SubmitReceipt(body=b)
    s = R(SUBMITTED, blocks=SUBMITTED.blocks + (snp07.ChainBlock(F.PARENT, b"\x01" * 32, 120),))
    assert name(lambda: snp07.receipt_names(r, s)) == "receipt-other"


def test_receipt_signer_matches_sign_receipt():
    s = snp07.ReceiptSigner(RK)
    assert s.pubkey == secp256k1.xonly_public_key(RK)
    assert s.sign(body(), aux=bytes(32)) == signed()
    with pytest.raises(snp07.ReceiptShapeError):
        s.sign(body(receipt_pubkey=ANNOUNCER))


# ------------------------------------------------------------------------------------------------ block reports


def _verify(ev):
    return snp07.verify_block_report(ev, KEYS)


def test_report_claims_per_chain_and_author():
    r = _verify(_report("withheld"))
    assert [c.chain for c in r.claims] == sorted([F.AUX, F.PARENT])
    assert not r.author_is_submitter and r.author == secp256k1.xonly_public_key(F.MINER).hex()
    r = _verify(_report("late", signer=CLIENT))
    assert r.author_is_submitter and {c.claim for c in r.claims} == {"late"}
    r = _verify(_report(claims={F.AUX: "withheld"}))  # one chain accused of two
    assert [(c.chain, c.claim) for c in r.claims] == [(F.AUX, "withheld")]


def _receipt_for_report(mutate) -> pb.SubmitReceipt:
    fx = F.new()
    blk = F.mine(fx)
    _, cl = snp07.cleared(fx.template, F.ALGORITHM, blk.header)
    b = body()
    del b.chains[:]
    for c in cl:
        cr = pb.ChainResult(chain=c.chain, block=c.block, height=c.height, state=pb.STATE_PENDING, delivered=True,
                            tip_height=c.height - 1)
        mutate(cr)
        b.chains.append(cr)
    return signed(b)


@pytest.mark.parametrize("claim,mutate,backed", [
    ("withheld", lambda c: setattr(c, "delivered", False), True),  # any answer but a refusal backs it (AUD-02)
    ("withheld", lambda c: (setattr(c, "delivered", False), setattr(c, "state", pb.STATE_ACCEPTED)), True),
    ("withheld", lambda c: setattr(c, "reason", "coinbase-mismatch"), False),  # a refused chain backs nothing
    ("late", lambda c: setattr(c, "reason", "aux-root-mismatch"), False),
    ("late", lambda c: setattr(c, "reason", "block-malformed"), False),
    ("late", lambda c: setattr(c, "tip_height", c.height), False),  # not at tip + 1: a lost race, not late
    ("late", lambda c: setattr(c, "tip_height", c.height - 2), False),
    ("late", lambda c: setattr(c, "reason", "node-rejected"), False),  # P3F6-3: late is backed exactly like withheld
])
def test_report_claim_backed_by_the_receipt(claim, mutate, backed):
    """Attack: a miner accuses an NSP of withholding or lateness the NSP's own signed receipt contradicts."""
    ev = _report(claim, receipt=_receipt_for_report(mutate))
    if backed:
        _verify(ev)
    else:
        with pytest.raises(snp07.ReportClaimError):
            _verify(ev)


def test_report_auxpow_required_and_over_the_parent():
    """Attack: an aux block's header shown without proof that the report's parent header is its work."""
    fx = F.new()
    blk = F.mine(fx)
    good = blk.job.aux_pow(F.AUX, blk.coinbase, blk.header)
    aux_hdr = fx.template.aux[0].header
    with pytest.raises(snp07.ReportError):  # no AuxPoW
        _verify(_report(aux=[pb.ChainHeader(chain=F.AUX, header=aux_hdr)]))
    other = F.mine(fx, start=0, extra=bytes(range(1, 9)))
    over_other = other.job.aux_pow(F.AUX, other.coinbase, other.header)
    with pytest.raises(snp07.ReportError):  # an AuxPoW over another parent header
        _verify(_report(aux=[pb.ChainHeader(chain=F.AUX, header=aux_hdr, auxpow=over_other)]))
    bad = bytearray(good)
    bad[-81] ^= 1  # inside the aux branch / index: no longer links
    with pytest.raises(snp07.ReportError):
        _verify(_report(aux=[pb.ChainHeader(chain=F.AUX, header=aux_hdr, auxpow=bytes(bad))]))
    _verify(_report(aux=[pb.ChainHeader(chain=F.AUX, header=aux_hdr, auxpow=good)]))


def test_report_content_bound():
    ev = _report()
    from sharenotelib import nostr

    big = nostr.sign_event(F.MINER, snp07.KIND_BLOCK_REPORT, ev.tags, ev.content + " " * snp07.MAX_REPORT_CONTENT,
                           ev.created_at)
    with pytest.raises(snp07.ReportError, match="1 MiB"):
        _verify(big)


def test_report_counter_counts_distinct_blocks():
    """Attack: one receipt re-published under many keys to inflate the count against an NSP (withheld over a pending,
    not-delivered answer: a counting claim, P3F4-3)."""
    a = _verify(_report("withheld", signer=F.MINER, delivered=False, later=later_by()))
    b = _verify(_report("withheld", signer=CLIENT, delivered=False, later=later_by()))
    d = _verify(_report("late", signer=F.key("third")))
    j = snp07.judge([a, b, d], NOT_LANDED)
    assert [snp07.judge(rs, NOT_LANDED).against(ANNOUNCER) for rs in ([a], [a, b], [a, b, d])] == [2, 2, 2]
    assert j.against(ANNOUNCER) == 2 and j.against(bytes(32)) == 0


# ------------------------------------------------------------------------------------------------ refusals, features


@pytest.mark.parametrize("method,code,md,want", [
    ("SubmitBlock", "degraded", {}, ("ineligible", False, 0)),
    ("SubmitBlock", "draining", {"retry_after": "5"}, ("fault", True, 0)),  # a fault on SubmitBlock: resubmit
    ("/sharenote.snp07.v1.Templates/SubmitBlock", "template-unknown", {}, ("fault", True, 0)),
    ("SubmitBlock", "block-malformed", {}, ("request", False, 0)),
    ("SubmitBlock", "some-future-code", {}, ("fault", True, 0)),
    ("WorkStream", "rate-limited", {"retry_after": "600"}, ("fault", False, 60)),  # capped on WorkStream
    ("ChainInfo", "rate-limited", {"retry_after": "600"}, ("fault", False, 600)),
    ("ChainInfo", "rate-limited", {"retry_after": "+5"}, ("fault", False, 1)),  # not a decimal: 1 s
    ("ChainInfo", "rate-limited", {"retry_after": "18446744073709551616"}, ("fault", False, 1)),
    ("ChainInfo", "rate-limited", {}, ("fault", False, 1)),
    ("ChainInfo", "draining", {"retry_after": "3600"}, ("fault", False, 60)),
    ("BlockStatus", "block-unknown", {}, ("request", False, 0)),
    ("Account", "refused-request", {}, ("request", False, 0)),
])
def test_reaction_of(method, code, md, want):
    r = snp07.reaction_of(method, code, md)
    assert (r.cls, r.resubmit, r.retry_after) == want


@pytest.mark.parametrize("s,ok", [
    ("snp07.a", True), ("snp07.a-b-9", True), ("snp07." + "a" * 32, True), ("snp07." + "a" * 33, False),
    ("SNP07.a", False), ("snp07.A", False), ("snp7.a", False), ("snp07.9a", False), ("snp07.-a", False),
    ("snp07.", False), ("snp07.a_b", False), ("snp٠٧.a", False), ("snp07.é", False),
    ("snp07.a.b", False), ("snp07.a ", False),
])
def test_feature_name_grammar(s, ok):
    assert snp07.feature_name(s) is ok


def test_parse_features_bounds_and_trim():
    """Attack: an oversized snp-features header: at most 32 distinct names kept, only ASCII space and tab trimmed."""
    many = ",".join(f"snp07.f{i}" for i in range(40))
    assert snp07.parse_features(many) == [f"snp07.f{i}" for i in range(32)]
    assert snp07.parse_features("\tsnp07.a \t, snp07.b,snp07.a,\nsnp07.c") == ["snp07.a"]


# ------------------------------------------------------------------------------------------------ negotiation rows


def test_money_bearing_unknowns():
    info = pb.AccountInfo()
    assert snp07.entitlement_reaction(info) == "needs-newer-client"
    info.prepaid.SetInParent()
    assert snp07.entitlement_reaction(info) == "accept"
    unknown = pb.AccountInfo.FromString(b"\x32\x00")  # field 6: a future entitlement case
    assert snp07.entitlement_reaction(unknown) == "needs-newer-client"
    assert snp07.credit_source_reaction(pb.CreditEntry.FromString(b"\x2a\x00")) == "show-unknown-not-paid"
    assert snp07.held_reason_reaction(pb.HELD_REASON_UNMAPPABLE) == "show-unknown-not-paid"
    assert snp07.held_reason_reaction(99) == "show-unknown-not-paid"
    assert snp07.credit_reason_reaction("transfer", True) == "accept"
    assert snp07.credit_reason_reaction("transfer", False) == "display-only"
    assert snp07.block_reason_reaction("node said: bad-txns") == "show-unknown"
    assert snp07.block_reason_reaction("") == "accept" and snp07.block_reason_reaction("not-delivered") == "accept"


# ------------------------------------------------------------------------------------------------ adjustments


def _adj(paid_until, prev, seconds, reason):
    b = pb.AdjustmentBody(adjust_id="a", key=b"\x01" * 32, group=F.GROUP, credit_seq=1, reason=reason, created_at=NOW,
                          previous_paid_until=prev, seconds=seconds,
                          counterpart=b"\x02" * 32 if reason == "transfer" else b"")  # V1-XFER: a transfer names the other key
    b.prepaid.announcement = "1" * 64
    b.prepaid.paid_until = paid_until
    return b


@pytest.mark.parametrize("until,prev,seconds,reason,ok", [
    (NOW, NOW + 10, -10, "decrease", True),
    (NOW, NOW + 10, -9, "decrease", False),  # the signed change is not the actual one
    (NOW + 10, NOW, 10, "decrease", False),  # a "decrease" that adds time
    (NOW, NOW, 0, "decrease", False),
    (NOW + 10, NOW, 10, "transfer", True),
    (NOW, NOW + 10, -10, "transfer", True),
    (NOW, NOW, 0, "transfer", False),
    (NOW, NOW, 0, "correction", False),  # outside decrease | transfer: no canonical form (AUD-07)
    (2**63, 0, 0, "x", False),  # past int64: no wrap
    (0, 2**63, -(2**63), "decrease", True),
    (2**63 - 1, 0, 2**63 - 1, "x", False),
    (2**63 - 1, 0, 2**63 - 1, "transfer", True),
])
def test_adjustment_delta_signed(until, prev, seconds, reason, ok):
    """Attack: an operator signs where the time ended but hides by how much it moved."""
    got = name(lambda: snp07.adjustment_bytes(_adj(until, prev, seconds, reason)))
    assert got == (None if ok else "adjust-body")


# ------------------------------------------------------------------------------------------------ access


def test_order_fit_next_pending():
    o = dict(now=NOW, cap_seconds=31 * 86400, paid_until=NOW + 3600, expected=0, price_msat=50_000, min_hours=1,
             msat=50_000)
    f = snp07.order_fit(snp07.Order(**o, version="2" * 64, next="3" * 64, next_from=NOW + 3600))
    assert (f.kind, f.renew_from) == ("next-pending", NOW + 3600)
    assert snp07.order_fit(snp07.Order(**o, version="3" * 64, next="3" * 64, next_from=NOW + 3600)).kind == "pay"
    assert snp07.order_fit(snp07.Order(**o, version="2" * 64, next="3" * 64, next_from=NOW)).kind == "pay"  # passed
    assert snp07.order_fit(snp07.Order(**dict(o, cap_seconds=0), version="2" * 64, next="3" * 64,
                                       next_from=NOW + 1)).kind == "cap-unknown"


def test_credit_zero_limit_holds_whole_carry_untouched():
    cap = 31 * 86400
    book = snp07.Book((snp07.Version("1" * 64, NOW, NOW, True, 50_000, 1),))
    acc = snp07.Account(ent=snp07.Entitlement("1" * 64, NOW + cap), carry=1234)
    o = snp07.credit(acc, snp07.Payment(b"\x01" * 32, 100_000, NOW, "1" * 64, order=b"\x0f" * 16), book, NOW, cap)
    assert not o.credited and o.held.whole and o.held.msat == 100_000 and o.held.listed
    assert o.held.reason == pb.HELD_REASON_OVER_CAP and o.held.cap_seconds == cap
    assert o.account.carry == 1234
    # P3F2-6: at a 0 s limit even a payment worth 0 s by its price alone is held whole, the carry untouched
    o = snp07.credit(acc, snp07.Payment(b"\x02" * 32, 1, NOW, "1" * 64, order=b"\x0f" * 16), book, NOW, cap)
    assert not o.credited and o.held.whole and o.held.msat == 1 and o.account.carry == 1234


# ------------------------------------------------------------------------------------------------ replay guard


def test_replay_guard_per_key_quota():
    """Attack: one key (or a set of keys) fills the NSP's auth memory to lock every other client out."""
    g = snp07.ReplayGuard(capacity=1000, per_key=3, reserve=1)
    for i in range(3):
        g.use("a", f"id{i}", NOW + 150, NOW)
    with pytest.raises(snp07.ReplayedError):  # a replay is found in the key's own set, never a quota hit
        g.use("a", "id0", NOW + 150, NOW)
    with pytest.raises(snp07.KeyQuotaError):
        g.use("a", "id3", NOW + 150, NOW)
    g.use("b", "id3", NOW + 150, NOW)  # another key keeps authenticating
    g.use("a", "id4", NOW + 200, NOW + 150)  # a's ids expired: room again
    assert g.keys() >= 1


def test_replay_guard_priority_reserve():
    g = snp07.ReplayGuard(capacity=4, priority=lambda k: k == "vip", per_key=10, reserve=2)
    g.use("x", "1", NOW + 150, NOW)
    g.use("y", "2", NOW + 150, NOW)
    with pytest.raises(snp07.MemoryNearlyFullError):  # memory within the reserve: non-priority keys wait
        g.use("z", "3", NOW + 150, NOW)
    g.use("vip", "3", NOW + 150, NOW)


def test_auth_quota_refusal_is_rate_limited():
    req = b""
    url, ws = "https://nsp1.example.com", "/sharenote.snp07.v1.Templates/WorkStream"
    g = snp07.ReplayGuard(per_key=1)
    a = snp07.AuthCheck(url, started=NOW - 100, replay=g, now=lambda: NOW)
    assert a.verify(snp07.auth_event(CLIENT, url, ws, req, NOW), ws, req)[1] is None
    _, r = a.verify(snp07.auth_event(CLIENT, url, ws, req, NOW - 1), ws, req)
    assert r.code == "rate-limited" and r.metadata == {"retry_after": "1"}
    # a forged event never takes a place
    forged = snp07.auth_event(F.key("someone"), url, ws, req, NOW)
    from sharenotelib import nostr

    forged = nostr.Event(forged.pubkey, forged.created_at, forged.kind, forged.tags, forged.content, forged.id,
                         "00" * 64)
    assert a.verify(forged, ws, req)[1].code == "auth-invalid" and g.keys() == 1
