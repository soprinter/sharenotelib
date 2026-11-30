"""SNP-07 receipts, block reports, refusals, negotiation, the tip tracker and NIP-98 call auth (with an in-process
gRPC server): forged, tampered, replayed, reordered and downgraded inputs."""
from __future__ import annotations

import hashlib
import json
from concurrent import futures

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import nostr, secp256k1, snp07
from sharenotelib.snp07 import pb

RK = F.key("receipt key")
ANNOUNCER_SK = F.key("announcer")
ANNOUNCER = secp256k1.xonly_public_key(ANNOUNCER_SK)
CLIENT = F.key("client")
AUX = bytes(32)
TD = hashlib.sha256(b"a template digest").digest()  # the receipt's template_digest (P3F2S-2)
SD = hashlib.sha256(b"a submission").digest()  # the receipt's submission_digest (P3F3-1)


def body(**kw) -> pb.ReceiptBody:
    b = pb.ReceiptBody(instance_id="nspd-1", receipt_pubkey=secp256k1.xonly_public_key(RK), announcer=ANNOUNCER,
                       group=F.GROUP, submitter=secp256k1.xonly_public_key(CLIENT), template_id=b"tpl-0001",
                       token_digest=hashlib.sha256(b"token-0001-mac").digest(), received_at=1_800_000_000_500,
                       journal_seq=42, template_digest=TD, submission_digest=SD)
    b.chains.append(pb.ChainResult(chain=F.PARENT, block=b"\x01" * 32, height=120, state=pb.STATE_PENDING, delivered=True,
                                   tip_height=119))
    b.chains.append(pb.ChainResult(chain=F.AUX, block=b"\x02" * 32, height=300, state=pb.STATE_REJECTED,
                                   reason="aux-root-mismatch", tip_height=299))
    for k, v in kw.items():
        setattr(b, k, v)
    return b


KEYS = [snp07.AnnouncedVersion(ANNOUNCER, F.GROUP, "aa" * 32, 1_800_000_000, (secp256k1.xonly_public_key(RK),),
                               (F.GROUP,))]
# the client's own check reproduces the aux refusal: not a false refusal
SUBMITTED = snp07.Submitted(secp256k1.xonly_public_key(RK), secp256k1.xonly_public_key(CLIENT), ANNOUNCER, F.GROUP, b"tpl-0001", TD, SD,
                            b"token-0001-mac",
                            (snp07.ChainBlock(F.PARENT, b"\x01" * 32, 120),
                             snp07.ChainBlock(F.AUX, b"\x02" * 32, 300, "aux-root-mismatch")), "",
                            1_800_000_000_400, 1_800_000_000_600)


def signed(b=None) -> pb.SubmitReceipt:
    return snp07.sign_receipt(b or body(), RK, aux=bytes(32))


def err(f):
    try:
        f()
    except snp07.Snp07Error as e:
        return e.name
    return None


# ------------------------------------------------------------------------------------------------ receipts


def test_receipt_valid_and_names_the_submission():
    r = signed()
    snp07.verify_receipt(r, KEYS)
    snp07.receipt_names(r, SUBMITTED)
    snp07.answer_counts(r, KEYS, SUBMITTED)


def test_receipt_chains_reordered_still_verify():
    r = signed()
    b = pb.ReceiptBody()
    b.CopyFrom(r.body)
    chains = list(b.chains)[::-1]
    del b.chains[:]
    b.chains.extend(chains)
    snp07.verify_receipt(pb.SubmitReceipt(body=b, sig=r.sig), KEYS)


@pytest.mark.parametrize("field,value", [
    ("instance_id", "nspd-2"), ("received_at", 1_800_000_000_501), ("journal_seq", 43),
    ("template_id", b"tpl-0002"), ("template_digest", b"\x09" * 32),
])
def test_receipt_field_altered_fails_the_signature(field, value):
    r = signed()
    setattr(r.body, field, value)
    assert err(lambda: snp07.verify_receipt(r, KEYS)) == "receipt-sig"


def test_receipt_group_altered_is_unlisted():
    # ATT-10: the key counts only through a version holding the receipt's group; another group finds none
    r = signed()
    r.body.group = "other"
    assert err(lambda: snp07.verify_receipt(r, KEYS)) == "receipt-key"


def test_receipt_chain_result_altered_fails_the_signature():
    for mutate in (lambda c: setattr(c, "state", pb.STATE_ACCEPTED), lambda c: setattr(c, "delivered", False),
                   lambda c: setattr(c, "reason", "untracked"), lambda c: setattr(c, "height", 121)):
        r = signed()
        mutate(r.body.chains[0])
        assert err(lambda: snp07.verify_receipt(r, KEYS)) == "receipt-sig"


def test_receipt_malformed():
    r = signed()
    assert err(lambda: snp07.verify_receipt(pb.SubmitReceipt(body=r.body, sig=r.sig[:63]), KEYS)) == "receipt-sig"
    b = body()
    b.chains.append(pb.ChainResult(chain=F.PARENT, block=b"\x03" * 32))
    assert err(lambda: snp07.receipt_bytes(b)) == "receipt-shape"
    assert err(lambda: snp07.receipt_bytes(body(instance_id="x" * 65))) == "receipt-shape"
    assert err(lambda: snp07.receipt_bytes(body(announcer=b"\x00" * 31))) == "receipt-shape"
    assert err(lambda: snp07.receipt_bytes(None)) == "receipt-shape"
    assert err(lambda: snp07.verify_receipt(pb.SubmitReceipt(), KEYS)) == "receipt-shape"
    with pytest.raises(snp07.ReceiptShapeError):
        snp07.sign_receipt(body(receipt_pubkey=ANNOUNCER), RK)


def test_receipt_key_listing_boundaries():
    r = signed()
    rp = secp256k1.xonly_public_key(RK)
    at = 1_800_000_000  # received_at 1_800_000_000_500 ms: a version created that second is valid
    def V(*a):
        return snp07.AnnouncedVersion(*a, groups=(F.GROUP,))
    assert err(lambda: snp07.verify_receipt(r, [V(ANNOUNCER, F.GROUP, "aa" * 32, at, (rp,))])) is None
    assert err(lambda: snp07.verify_receipt(r, [V(ANNOUNCER, F.GROUP, "aa" * 32, at + 1, (rp,))])) == "receipt-key"
    other = secp256k1.xonly_public_key(F.key("other announcer"))
    assert err(lambda: snp07.verify_receipt(r, [V(other, F.GROUP, "aa" * 32, at, (rp,))])) == "receipt-key"
    assert err(lambda: snp07.verify_receipt(r, [])) == "receipt-key"


def test_receipt_for_another_submission_counts_as_missing():
    import dataclasses

    for s in (dataclasses.replace(SUBMITTED, submitter=bytes(32)),
              dataclasses.replace(SUBMITTED, token=b"other"),
              dataclasses.replace(SUBMITTED, template_id=b"tpl-x"),
              dataclasses.replace(SUBMITTED, blocks=SUBMITTED.blocks[:1]),
              dataclasses.replace(SUBMITTED, template_digest=b"\x09" * 32),
              dataclasses.replace(SUBMITTED, blocks=(SUBMITTED.blocks[0],
                                                     snp07.ChainBlock(F.AUX, b"\x09" * 32, 300, "aux-root-mismatch"))),
              dataclasses.replace(SUBMITTED, blocks=(snp07.ChainBlock(F.PARENT, b"\x01" * 32, 121),
                                                     SUBMITTED.blocks[1]))):
        assert err(lambda: snp07.receipt_names(signed(), s)) == "receipt-other"
    assert err(lambda: snp07.answer_counts(None, KEYS, SUBMITTED)) == "receipt-other"


@settings(max_examples=50, deadline=None)
@given(st.permutations(["flokicoin-regtest", "dogecoin-regtest", "pepecoin-regtest", "bellscoin-regtest"]))
def test_property_canonical_encoding_is_order_free(order):
    b = pb.ReceiptBody()
    b.CopyFrom(body())
    del b.chains[:]
    for i, c in enumerate(order):
        b.chains.append(pb.ChainResult(chain=c, block=bytes([i]) * 32, height=sorted(order).index(c)))
    ref = pb.ReceiptBody()
    ref.CopyFrom(b)
    del ref.chains[:]
    ref.chains.extend(sorted(b.chains, key=lambda c: c.chain))
    assert snp07.receipt_bytes(b) == snp07.receipt_bytes(ref)


# ------------------------------------------------------------------------------------------------ block report


def later_by(ms=5000, **fields):
    """A ``later`` for :func:`_report`: the same body received ``ms`` later, its chains still pending and not
    delivered (P3F5-3), ``fields`` set on the body."""
    def f(b):
        b.received_at += ms
        for c in b.chains:
            c.state, c.delivered, c.reason = pb.STATE_PENDING, False, ""
        for k, v in fields.items():
            setattr(b, k, v)
        return b
    return f


def NOT_LANDED(chain, block):  # noqa: N802  a reader's chain view: every block out of its main chain
    return snp07.Landed.NO


def _report(claim="withheld", receipt=None, parent=None, aux=None, mutate=None, signer=F.MINER, claims=None,
            delivered=True, later=None):
    """A block report over a receipt naming a real mined block (parent + aux), the aux header with its AuxPoW; its
    chains answered pending, ``delivered`` as given (a withheld claim counts only when not delivered, P3F4-3).
    ``later`` (P3F5-3): a function of the receipt's body giving the later receipt's body (signed by the same key), or
    a ready SubmitReceipt."""
    fx = F.new()
    blk = F.mine(fx)
    _, cl = snp07.cleared(fx.template, F.ALGORITHM, blk.header)
    b = body()
    del b.chains[:]
    for c in cl:
        b.chains.append(pb.ChainResult(chain=c.chain, block=c.block, height=c.height, state=pb.STATE_PENDING,
                                       delivered=delivered, tip_height=c.height - 1))
    r = receipt or signed(b)
    parent = parent or pb.ChainHeader(chain=F.PARENT, header=blk.header)
    if aux is None:
        auxpow = blk.job.aux_pow(F.AUX, blk.coinbase, blk.header)
        aux = [pb.ChainHeader(chain=F.AUX, header=fx.template.aux[0].header, auxpow=auxpow)]
    pub = secp256k1.xonly_public_key(signer).hex()
    if claims is None:
        claims = {c.chain: claim for c in r.body.chains}
    rep = pb.BlockReport(receipt=r, parent=parent, aux=list(aux))
    if later is not None:
        if isinstance(later, pb.SubmitReceipt):
            rep.later_receipt.CopyFrom(later)
        else:
            lb = pb.ReceiptBody()
            lb.CopyFrom(r.body)
            rep.later_receipt.CopyFrom(signed(later(lb)))
    ev = snp07.new_block_report_of(rep, claims, 1_800_000_100, pub)
    tags, content = [list(t) for t in ev.tags], ev.content
    if mutate:
        tags, content = mutate(tags, content)
    return nostr.sign_event(signer, snp07.KIND_BLOCK_REPORT, tags, content, ev.created_at, aux=bytes(32))


def report_err(ev):
    try:
        r = snp07.verify_block_report(ev, KEYS)
    except snp07.ReportError:
        return None
    claims = {c.claim for c in r.claims}
    assert len(claims) == 1
    return claims.pop()


def test_block_report_valid_claims():
    assert report_err(_report("withheld")) == "withheld"
    assert report_err(_report("late")) == "late"
    with pytest.raises(snp07.ReportError):
        _report("lost")


def test_block_report_content_is_compact_protojson():
    ev = _report()
    assert json.dumps(json.loads(ev.content), separators=(",", ":"), ensure_ascii=False) == ev.content
    assert '"receipt_pubkey"' in ev.content  # proto field names


@pytest.mark.parametrize("mutate", [
    lambda t, c: (t + [["claim", F.AUX, "late"]], c),  # two claims on one chain
    lambda t, c: (t + [["claim", "pepecoin-regtest", "late"]], c),  # a claim on a chain not in the receipt
    lambda t, c: ([["claim", x[1]] if x[0] == "claim" else x for x in t], c),  # a v0 claim tag, no chain
    lambda t, c: ([x for x in t if x[0] != "claim"], c),  # no claim
    lambda t, c: ([x for x in t if x[0] != "x" or x[1] != F.AUX], c),  # an x tag missing
    lambda t, c: ([["p", "00" * 32] if x[0] == "p" else x for x in t], c),  # p not the announcer
    lambda t, c: (t + [["x", F.AUX, "00" * 32]], c),  # an x tag twice
    lambda t, c: ([["x", x[1], "00" * 32] if x[0] == "x" else x for x in t], c),  # x not the block
    lambda t, c: (t, c.replace('"journal_seq":"42"', '"journal_seq":"43"')),  # content altered
    lambda t, c: (t, "not json"),
    lambda t, c: (t, c[:-1] + ',"receipt":{}}'),  # a duplicate key
])
def test_block_report_variants_rejected(mutate):
    assert report_err(_report(mutate=mutate)) is None


def test_block_report_headers():
    fx = F.new()
    bad_aux = bytearray(fx.template.aux[0].header)
    bad_aux[0] ^= 1
    assert report_err(_report(aux=[pb.ChainHeader(chain=F.AUX, header=bytes(bad_aux))])) is None
    assert report_err(_report(aux=[pb.ChainHeader(chain=F.AUX, header=fx.template.aux[0].header)])) is None  # no AuxPoW
    assert report_err(_report(aux=[])) is None
    two = [pb.ChainHeader(chain=F.AUX, header=fx.template.aux[0].header)] * 2
    assert report_err(_report(aux=two)) is None
    extra = [pb.ChainHeader(chain=F.AUX, header=fx.template.aux[0].header),
             pb.ChainHeader(chain="pepecoin-regtest", header=fx.template.aux[0].header)]
    assert report_err(_report(aux=extra)) is None


def test_block_report_unsigned_or_wrong_kind():
    ev = _report()
    forged = nostr.Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content, ev.id, "00" * 64)
    assert report_err(forged) is None
    other = nostr.sign_event(F.MINER, 1, ev.tags, ev.content, ev.created_at)
    assert report_err(other) is None


# ------------------------------------------------------------------------------------------------ refusals


def test_refusal_round_trip_with_receipt():
    r = snp07.Refusal("coinbase-mismatch", "coinbase differs", {"chain": F.PARENT}, receipt=signed())
    st = r.status()
    assert st.code == snp07.GRPC.INVALID_ARGUMENT
    back = snp07.parse_refusal(st)
    assert back.code == r.code and back.metadata == {"chain": F.PARENT} and back.receipt == r.receipt
    snp07.verify_receipt(back.receipt, KEYS)


def test_refusal_class_never_read_from_metadata():
    assert snp07.class_of("capacity-full", {"class": "fault"}) == "ineligible"
    assert snp07.class_of("group-unknown", {"why": "served-elsewhere"}) == "fault"
    assert snp07.class_of("group-unknown", {}) == "config"
    assert snp07.class_of("some-new-code", {"class": "config"}) == "fault"
    r = snp07.Refusal("some-new-code", "x")
    assert r.grpc_code == snp07.GRPC.UNAVAILABLE and r.error_info().metadata["class"] == "fault"


def test_downgrade_and_code_reaction():
    for c in snp07.v1_codes():
        assert snp07.downgrade(c, []) == c and snp07.code_reaction(c) == "accept"
    assert snp07.downgrade("snp07-future", ["snp07.future"]) == "refused-fault"
    assert snp07.code_reaction("snp07-future") == "fault"
    assert len(snp07.v1_codes()) == 27  # refused-request is v1


def test_parse_refusal_needs_an_snp07_error_info():
    from google.protobuf import any_pb2
    from google.rpc import error_details_pb2, status_pb2

    with pytest.raises(snp07.NotRefusalError):
        snp07.parse_refusal(status_pb2.Status(code=14, message="x"))
    a = any_pb2.Any()
    a.Pack(error_details_pb2.ErrorInfo(domain="other", reason="degraded"))
    with pytest.raises(snp07.NotRefusalError):
        snp07.parse_refusal(status_pb2.Status(code=14, details=[a]))
    with pytest.raises(snp07.NotRefusalError):
        snp07.status_details_bin([("other", b"")])
    st = snp07.Refusal("degraded", "d").status()
    assert snp07.parse_refusal(snp07.status_details_bin([("grpc-status-details-bin", st.SerializeToString())])).code == "degraded"


def test_parse_features():
    assert snp07.parse_features("") == []
    assert snp07.parse_features(" snp07.a , snp07.a,bad, .x, y., snp07.b") == ["snp07.a", "snp07.b"]


def test_negotiation_reactions():
    assert snp07.omitted_reaction(snp07.Omitted("x", "degraded", "no-peers")) == "accept"
    assert snp07.omitted_reaction(snp07.Omitted("x", "future", "no-peers")) == "mine-on"
    assert snp07.state_name(pb.STATE_MATURED) == "matured" and snp07.state_name(99) == "unknown"
    assert snp07.state_name(0) == "unknown"
    assert snp07.event_kind_reaction(3) == "ignore"


# ------------------------------------------------------------------------------------------------ tips


def _event(kind, block, prev, header=b""):
    return pb.ChainEvent(chain=F.AUX, kind=kind, height=1, block=block, prev_block=prev, header=header)


def test_tip_tracker():
    k = snp07.TipTracker(F.PARENT, F.ALGORITHM)
    a, b, c = b"\x0a" * 32, b"\x0b" * 32, b"\x0c" * 32
    k.apply(_event(pb.ChainEvent.KIND_CONNECTED, b, a), 100)
    assert k.mineable(F.AUX, b) and not k.mineable(F.AUX, a) and k.mineable(F.AUX, c)
    assert k.needs_reopen(109.9) is False and k.needs_reopen(110) is True  # no header: unconfirmed
    k.apply(_event(pb.ChainEvent.KIND_DISCONNECTED, b, a), 111)
    assert k.mineable(F.AUX, a) and not k.mineable(F.AUX, b) and not k.needs_reopen(500)
    k.apply(_event(7, c, b), 112)  # an unknown kind: ignored
    k.apply(pb.ChainEvent(chain="nochain", kind=1, block=b"x", prev_block=b"y"), 112)  # unknown chain: ignored
    with pytest.raises(snp07.EventShapeError):
        k.apply(_event(pb.ChainEvent.KIND_CONNECTED, b"\x00" * 31, a), 113)
    k.reset()
    assert k.mineable(F.AUX, b)


def test_tip_confirmed_by_its_header():
    fx = F.new()
    hdr = fx.template.aux[0].header
    k = snp07.TipTracker(F.PARENT, F.ALGORITHM)
    from sharenotelib.snp01 import sha256d

    k.apply(_event(pb.ChainEvent.KIND_CONNECTED, sha256d(hdr), snp07.header_prev_block(hdr), hdr), 0)
    assert not k.needs_reopen(1000)
    k.apply(_event(pb.ChainEvent.KIND_CONNECTED, b"\x01" * 32, snp07.header_prev_block(hdr), hdr), 0)  # wrong hash
    assert k.needs_reopen(10)


# ------------------------------------------------------------------------------------------------ auth

URL = "https://nsp1.example.com"
WS = "/sharenote.snp07.v1.Templates/WorkStream"
NOW = 1_800_000_000


def check(now=NOW, started=NOW - 3600, replay=None):
    return snp07.AuthCheck(URL, started=started, replay=replay, now=lambda: now)


def test_auth_exact_bytes_and_replay():
    req = pb.WorkRequest(group=F.GROUP).SerializeToString()
    ev = snp07.auth_event(CLIENT, URL, WS, req, NOW)
    a = check(replay=snp07.ReplayGuard())
    key, r = a.verify(ev, WS, req)
    assert r is None and key == secp256k1.xonly_public_key(CLIENT).hex()
    _, r = a.verify(ev, WS, req)
    assert r.code == "auth-replayed" and "server_time" in r.metadata
    _, r = check().verify(ev, WS, req + b"\x20\x00")  # re-encoded bytes
    assert (r.code, r.metadata["why"]) == ("auth-invalid", "payload-mismatch")


@pytest.mark.parametrize("dt,why", [(-61, "clock-skew"), (-60, None), (60, None), (61, "clock-skew")])
def test_auth_window(dt, why):
    req = b"\x0a\x01x"
    ev = snp07.auth_event(CLIENT, URL, WS, req, NOW + dt)
    _, r = check(started=None).verify(ev, WS, req)
    assert (r.metadata.get("why") if r else None) == why


def test_auth_started_and_cache_full():
    req = b""
    ev = snp07.auth_event(CLIENT, URL, WS, req, NOW - 10)
    _, r = check(started=NOW - 9).verify(ev, WS, req)
    assert r.code == "auth-replayed"
    guard = snp07.ReplayGuard(capacity=2, priority=lambda k: True)
    guard.use("k1", "x" * 64, NOW + 100, NOW)
    guard.use("k2", "y" * 64, NOW + 100, NOW)
    _, r = check(replay=guard).verify(ev, WS, req)
    assert r.code == "rate-limited" and r.metadata == {"retry_after": "1"}


def test_auth_tag_tricks():
    req = b"abc"
    good = [("u", URL + WS), ("method", "POST"), ("payload", hashlib.sha256(req).hexdigest())]

    def mk(tags, kind=27235):
        return nostr.sign_event(CLIENT, kind, tags, "", NOW)

    cases = [
        (mk(good + [("u", URL + "/other")]), "shape"),  # u twice: never read first-wins (P3F6-6)
        (mk(good + [("method", "POST")]), "shape"),  # method twice
        (mk(good + [("u",)]), "shape"),  # a u without a value counts
        (mk([("u",), *good[1:]]), "shape"),
        (mk(good + [("payload", "00" * 32)]), "shape"),  # payload twice (P3R7-COR-05)
        (mk(good + [good[2]]), "shape"),  # payload twice, the same value
        (mk(good + [("payload",)]), "shape"),  # a payload without a value
        (mk([*good[:2], (*good[2], "x")]), "shape"),  # a payload of three elements
        (mk([(*good[0], "x"), *good[1:]]), "shape"),  # a u of three elements
        (mk([good[0], (*good[1], "x"), good[2]]), "shape"),  # a method of three elements
        (mk(good[:2]), "payload-mismatch"),
        (mk(good[1:]), "shape"),  # no u
        (mk([good[0], good[2]]), "shape"),  # no method
        (mk(good, kind=1), "shape"),  # another kind, before the signature
        (mk(good, kind=27234), "shape"),
        (mk([("u", URL + "/other"), *good[1:]]), "url"),
        (mk([good[0], ("method", "GET"), good[2]]), "method"),
    ]
    for ev, why in cases:
        _, r = check().verify(ev, WS, req)
        assert r.metadata["why"] == why
    upper = mk([good[0], good[1], ("payload", hashlib.sha256(req).hexdigest().upper())])
    assert check().verify(upper, WS, req)[1].metadata["why"] == "payload-mismatch"  # byte for byte (P3R7-ATT-04)
    ev = mk(good)
    shouting = nostr.Event(ev.pubkey.upper(), ev.created_at, ev.kind, ev.tags, ev.content, ev.id, ev.sig)
    assert check().verify(shouting, WS, req)[1].metadata["why"] == "bad-sig"
    assert check().verify(None, WS, req)[1].metadata["why"] == "header"  # no value at all (P3F5S7-5)


def test_clock_offset():
    assert snp07.clock_offset(1_800_000_010_000, 1_800_000_000.0, 0.2) == pytest.approx(10.1)


class _Servicer:
    def __init__(self):
        self.calls = []

    def chain_info(self, req, context, auth):
        self.calls.append(("info", auth.verify()[0], auth.features))
        return pb.ChainInfoResponse(credit_cap_seconds=31 * 86400)

    def work_stream(self, req, context, auth):
        self.calls.append(("work", auth.verify()[0], auth.features))
        yield pb.Template(id=b"t", token=b"x")

    def submit_block(self, req, context, auth):
        key, r = auth.verify()
        res = pb.BlockResult()
        if r is not None:
            res.auth_error.CopyFrom(r.error_info())
        return res


@pytest.fixture
def server():
    grpc = pytest.importorskip("grpc")
    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    svc = _Servicer()
    clock = {"now": float(NOW)}
    v = snp07.Verifier(snp07.AuthCheck(URL, started=NOW - 10, replay=snp07.ReplayGuard(), now=lambda: clock["now"]))
    srv.add_generic_rpc_handlers((v.handler(svc),))
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    ch = grpc.insecure_channel(f"127.0.0.1:{port}")
    yield grpc, ch, svc, clock
    ch.close()
    srv.stop(None)


def test_grpc_signed_calls(server):
    grpc, ch, svc, clock = server
    c = snp07.Client(ch, CLIENT, URL, features=["snp07.x"], clock=lambda: clock["now"])
    assert c.chain_info(pb.ChainInfoRequest()).credit_cap_seconds == 31 * 86400
    assert [t.id for t in c.work_stream(pb.WorkRequest(group=F.GROUP, features=["snp07.y"]))] == [b"t"]
    me = secp256k1.xonly_public_key(CLIENT).hex()
    assert svc.calls == [("info", me, ["snp07.x"]), ("work", me, ["snp07.y"])]


def test_grpc_refusal_with_server_time_and_offset(server):
    grpc, ch, svc, clock = server
    c = snp07.Client(ch, CLIENT, URL, clock=lambda: clock["now"] + 120)  # a client clock 2 min ahead
    with pytest.raises(grpc.RpcError) as e:
        c.chain_info(pb.ChainInfoRequest())
    assert e.value.code() == grpc.StatusCode.UNAUTHENTICATED
    r = snp07.parse_refusal(snp07.status_details_bin(e.value.trailing_metadata()))
    assert r.code == "auth-invalid" and r.metadata["why"] == "clock-skew"
    c.set_clock_offset(snp07.clock_offset(int(r.metadata["server_time"]), clock["now"] + 120, 0))
    assert c.chain_info(pb.ChainInfoRequest()).credit_cap_seconds == 31 * 86400


def test_grpc_submit_block_answers_with_auth_error(server):
    grpc, ch, svc, clock = server
    other = snp07.Client(ch, CLIENT, "https://nsp2.example.com", clock=lambda: clock["now"])  # signed for another u
    res = other.submit_block(pb.BlockSubmission(group=F.GROUP))
    assert res.auth_error.reason == "auth-invalid" and res.auth_error.metadata["why"] == "url"
    # a raw call without auth is refused before a non-deferred handler runs
    with pytest.raises(grpc.RpcError) as e:
        ch.unary_unary("/sharenote.snp07.v1.Templates/ChainInfo")(b"")
    assert e.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert svc.calls == []


def test_auth_start_second_is_replayed():
    """HASHUB-2004: created_at counts whole seconds, so an event of the second the NSP started in, the start past
    that second's first instant, may predate the start: auth-replayed (before, a start floored to whole seconds
    accepted it a second time)."""
    req = b""
    ev = snp07.auth_event(CLIENT, URL, WS, req, NOW)
    for started, replayed in ((NOW + 0.4, True), (NOW + 0.999, True), (NOW, False), (NOW - 0.6, False)):
        _, r = check(started=started).verify(ev, WS, req)
        assert (r is not None and r.code == "auth-replayed") == replayed, (started, r)
    later = snp07.auth_event(CLIENT, URL, WS, req, NOW + 1)
    _, r = check(now=NOW + 1.5, started=NOW + 0.4).verify(later, WS, req)
    assert r is None
