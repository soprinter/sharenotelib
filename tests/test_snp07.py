"""SNP-07: templates, client checks, job assembly, notes and blocks, call auth, gRPC stubs."""
import dataclasses
import pathlib

import pytest

from sharenotelib import nostr, snp02, snp07
from sharenotelib.snp01 import ZBit
from sharenotelib.snp03 import Nsp
from sharenotelib.snp07 import ChainEvent, ChainEventType, Template, TemplateCheck, TemplateRejected

from conftest import ALICE, NOW, pk, vector

V = vector("snp07.json")
H = bytes.fromhex
GEN = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"


def template(d):
    d = dict(d)
    for k in ("prev_block", "coinbase_head", "coinbase_middle", "coinbase_tail"):
        d[k] = H(d[k])
    for k in ("coinbase_branch", "aux_branch"):
        d[k] = tuple(H(x) for x in d[k])
    return Template(**d)


T = template(V["template"])
ACCEPTED, FEE = V["accepted_announcement"], V["announcement_fee_ppm"]
PAYOUT = H(V["payout_script"])
TIP = H(V["tip"])


def check(t, accepted=ACCEPTED, fee=FEE, payout=PAYOUT, tip=TIP):
    try:
        snp07.check_template(t, accepted, fee, payout, tip)
    except TemplateRejected as e:
        return e.check
    return None


# ------------------------------------------------------------------------------------------------ vectors


def test_template_passes():
    assert check(T) is None


@pytest.mark.parametrize("c", V["dropped"], ids=lambda c: c["case"])
def test_dropped_templates(c):
    assert check(template(c["template"])) == c["check"]


@pytest.mark.parametrize("c", V["versions"], ids=lambda c: c["case"])
def test_r4_c_10_accepted_version(c):
    """R4-C-10: client check 3 is against the version the client accepted for the stream: a template naming any other
    version is dropped whatever it pays, and the accepted one's fee bounds the NSP output."""
    t = template(c["template"])
    assert check(t, accepted=c["accepted"], fee=c["fee_ppm"]) == c["check"]
    if c["check"] == 3 and t.announcement != c["accepted"]:
        with pytest.raises(TemplateRejected, match="not accepted"):
            snp07.check_template(t, c["accepted"], c["fee_ppm"], PAYOUT, TIP)


def test_r4_a_08_bits_with_no_target():
    """R4-A-08: bits that encode no target fail check 1, so no such template reaches share_target or classify_header."""
    cases = [c for c in V["dropped"] if c["check"] == 1]
    assert len(cases) == 5
    for c in cases:
        t = template(c["template"])
        with pytest.raises(TemplateRejected, match="bits encode no target"):
            snp07.check_template(t, ACCEPTED, FEE, PAYOUT, TIP)
        with pytest.raises(snp07.BitsTargetError):
            snp07.share_target(ZBit.parse("8z00"), t.bits)


def test_job_vector():
    j = V["job"]
    job = snp07.build_job(T, H(j["identity"]), ZBit.parse(j["zbit"]), H(j["binding"]), j["algorithm"], H(j["extranonce"]))
    assert job.zchain_hash.hex() == j["zchain_hash"] and job.aux_root.hex() == j["aux_root"]
    assert job.commitment.hex() == j["commitment"] and job.coinbase.hex() == j["coinbase"] and job.merkle_root.hex() == j["merkle_root"]
    hdr = H(j["header"])
    assert job.header(int.from_bytes(hdr[76:], "little")) == hdr
    note = job.note(hdr)
    n = V["note"]
    assert note.encode().hex() == n["record"]
    out = snp02.verify(note.encode())
    assert out.verdict.value == n["verdict"] and out.h.hex() == n["H"]
    assert job.is_block(hdr) is n["is_block"]
    sub = job.submission(hdr)
    assert sub.template_id == "t1" and sub.note == note.encode()


# ------------------------------------------------------------------------------------------------ client checks


def replace(**kw):
    return dataclasses.replace(T, **kw)


@pytest.mark.parametrize(
    "kw, chk",
    [
        (dict(extranonce_size=3), TemplateCheck.PARSES),
        (dict(extranonce_size=17), TemplateCheck.PARSES),
        (dict(prev_block=b"\x11" * 31), TemplateCheck.PARSES),
        (dict(coinbase_branch=(b"\0" * 32,) * 31), TemplateCheck.PARSES),
        (dict(aux_branch=(b"\0" * 31,)), TemplateCheck.PARSES),
        (dict(coinbase_tail=T.coinbase_tail[:-1]), TemplateCheck.PARSES),
        (dict(coinbase_tail=T.coinbase_tail + b"\0"), TemplateCheck.PARSES),
        (dict(merkle_nonce=4), TemplateCheck.COMMITMENT),
    ],
)
def test_client_check_units(kw, chk):
    assert check(replace(**kw)) == chk


def test_marker_outside_script_is_dropped():
    # an output script holding the marker: FA BE 6D 6D occurs outside the commitment
    tail = T.coinbase_tail
    i = tail.index(H("1600145555"))
    bad_tail = tail[:i] + H("16") + snp02.MARKER + tail[i + 5 :]
    assert check(replace(coinbase_tail=bad_tail)) == TemplateCheck.COMMITMENT


def test_commitment_outside_first_script():
    # a coinbase that parses, with the commitment in a zero-value output's script instead of the first input's
    import struct

    head = (struct.pack("<i", 1) + b"\x01" + b"\0" * 32 + b"\xff" * 4 + b"\x04\x03\x2a\x00\x00" + b"\xff" * 4
            + b"\x02" + struct.pack("<q", 0) + bytes([44 + 1 + 8]))
    tail = struct.pack("<q", 5000000000) + bytes([len(PAYOUT)]) + PAYOUT + b"\0" * 4
    t = replace(coinbase_head=head, coinbase_middle=b"\x08", coinbase_tail=tail)
    assert check(t) == TemplateCheck.PARSES  # check 1: the commitment must lie inside the first input's script


def test_outputs_and_tip():
    assert check(T, accepted="ff" * 32) == TemplateCheck.OUTPUTS  # another version than the accepted one
    no_fee = Nsp("main", (GEN,), ("sha256d-aux",), "https://nsp.example")
    assert check(T, fee=no_fee.fee) == TemplateCheck.OUTPUTS  # absent fee: no NSP output allowed
    assert check(T, payout=b"\x51") == TemplateCheck.OUTPUTS  # two outputs not to the payout script
    assert check(T, tip=b"\x22" * 32) == TemplateCheck.TIP


def test_tip_is_display_order():
    # the vector's tip is asymmetric: prev_block raw order, the tip display order (as ChainEvents gives ids)
    assert TIP != T.prev_block and TIP == T.prev_block[::-1]
    assert check(T) is None
    assert check(T, tip=T.prev_block) == TemplateCheck.TIP  # raw order given as the tip: stale
    tracker = snp07.TipTracker()
    tracker.apply(ChainEvent(ChainEventType.CONNECTED, 42, V["tip"], "00" * 32))
    assert tracker.tip is not None and check(T, tip=bytes.fromhex(tracker.tip)) is None


def test_nsp_fee_against_the_sum_of_outputs():
    from sharenotelib import snp02

    cb = snp02.parse_coinbase(snp07.assemble_coinbase(T, bytes(44), bytes(T.extranonce_size)))
    nsp = [o for o in cb.outputs if o.value and o.script != PAYOUT]
    assert len(nsp) == 1  # the NSP output is found without its script
    total, value = cb.total_value, nsp[0].value
    exact = -(-value * 1_000_000 // total)  # the least fee (ppm) that allows this output
    assert check(T, fee=exact) is None and check(T, fee=exact - 1) == TemplateCheck.OUTPUTS


# ------------------------------------------------------------------------------------------------ jobs


def test_job_rules():
    j = V["job"]
    args = (H(j["identity"]), ZBit(1), H(j["binding"]))
    with pytest.raises(ValueError):
        snp07.build_job(T, *args, "sha256d", H(j["extranonce"]))
    with pytest.raises(ValueError):
        snp07.build_job(T, *args, "sha256d-aux", b"\0" * 7)
    with pytest.raises(ValueError):
        snp07.build_job(T, *args, "sha256d-aux", snp02.MARKER * 2)
    job = snp07.build_job(T, *args, "sha256d-aux", H(j["extranonce"]))
    assert job.header(0, version=T.version | 0x2000)[:4] != job.header(0)[:4]
    with pytest.raises(ValueError):
        job.header(0, version=T.version | 1)


def test_note_and_block_rules():
    j = V["job"]
    job = snp07.build_job(T, pk(ALICE), ZBit(30), H(j["binding"]), "scrypt-aux", H(j["extranonce"]))
    hdr = next(job.header(n) for n in range(1000) if not job.is_block(job.header(n)))
    with pytest.raises(ValueError):
        job.note(hdr)  # not a share at 30z00
    with pytest.raises(ValueError):
        job.submission(hdr)  # nor a block
    # a new identity, Z-bit or binding needs no new template
    j2 = snp07.build_job(T, pk(ALICE), ZBit(1), b"", "scrypt-aux", H(j["extranonce"]))
    n = next(i for i in range(1000) if j2.is_share(j2.header(i)))
    assert snp02.verify(j2.note(j2.header(n)).encode()).ok


# ------------------------------------------------------------------------------------------------ auth, tip, proto


def test_call_metadata():
    key, value = snp07.call_metadata(ALICE, "https://nsp.example", "WorkStream", NOW, b"\x0a\x02ab")
    ev = nostr.decode_auth_event(value)
    assert key == "authorization"
    nostr.check_http_auth(ev, "https://nsp.example/snp07.v1.Templates/WorkStream", "POST", NOW, payload=b"\x0a\x02ab")


def test_tip_tracker():
    t = snp07.TipTracker()
    assert t.tip_raw is None
    t.apply(ChainEvent(ChainEventType.CONNECTED, 42, "aa" * 31 + "bb", "11" * 32))
    assert t.tip == "aa" * 31 + "bb" and t.tip_raw == H("bb" + "aa" * 31) and t.height == 42
    t.apply(ChainEvent(ChainEventType.DISCONNECTED, 41, "cc" * 32, "11" * 32))  # not the tip: ignored
    assert t.height == 42
    t.apply(ChainEvent(ChainEventType.DISCONNECTED, 42, "aa" * 31 + "bb", "11" * 32))
    assert t.tip == "11" * 32 and t.height == 41


def test_proto_is_the_spec_copy():
    import os

    snps = pathlib.Path(os.environ.get("SNPS_DIR", pathlib.Path(__file__).parent.parent.parent / "snps"))
    ours = pathlib.Path(snp07.__file__).parent / "snp07.proto"
    assert ours.read_bytes() == (snps / "proto" / "snp07.proto").read_bytes()


def test_generated_stubs_roundtrip():
    from sharenotelib.snp07 import snp07_pb2, snp07_pb2_grpc

    m = T.to_proto(snp07_pb2)
    back = snp07_pb2.Template.FromString(m.SerializeToString())
    assert Template.from_proto(back) == T
    assert hasattr(snp07_pb2_grpc, "TemplatesStub") and hasattr(snp07_pb2_grpc, "TemplatesServicer")
    assert snp07_pb2.DESCRIPTOR.package == "snp07.v1"
    assert [m.name for m in snp07_pb2.DESCRIPTOR.services_by_name["Templates"].methods] == ["WorkStream", "SubmitBlock", "ChainEvents"]


def test_grpc_end_to_end():
    """A local in-process server: a WorkStream template passes the client checks and SubmitBlock answers."""
    from concurrent import futures

    import grpc

    from sharenotelib.snp07 import snp07_pb2 as pb, snp07_pb2_grpc as rpc

    class Servicer(rpc.TemplatesServicer):
        def WorkStream(self, request, context):
            md = dict(context.invocation_metadata())
            ev = nostr.decode_auth_event(md["authorization"])
            nostr.check_http_auth(ev, "https://nsp.example/snp07.v1.Templates/WorkStream", "POST", ev.created_at,
                                  payload=request.SerializeToString())
            yield T.to_proto(pb)

        def SubmitBlock(self, request, context):
            ok = snp02.verify(request.note).ok
            return pb.BlockResult(block="00" * 32, accepted=ok)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    rpc.add_TemplatesServicer_to_server(Servicer(), server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            stub = rpc.TemplatesStub(ch)
            req = pb.WorkRequest(chain=GEN, algorithm="sha256d-aux", payout_script=PAYOUT)
            md = [snp07.call_metadata(ALICE, "https://nsp.example", "WorkStream", NOW, req.SerializeToString())]
            got = [Template.from_proto(t) for t in stub.WorkStream(req, metadata=md)]
            assert got == [T] and check(got[0]) is None
            res = stub.SubmitBlock(pb.BlockSubmission(template_id="t1", note=H(V["note"]["record"])))
            assert res.accepted
    finally:
        server.stop(None)


# ------------------------------------------------------------------------------------------------ batch 4: Z-bit, time, markers


@pytest.mark.parametrize(
    "bits,want",
    [
        (0x207FFFFF, "1z00"),  # regtest
        (0x1D00FFFF, "32z00"),  # difficulty 1
        (0x17034219, "78z29"),  # mainnet-like
        (0x1903A30C, "62z13"),
        (0x20008000, "9z00"),  # a power of two: T(9z00) = 2^247 exactly
        (0x21008000, "1z00"),  # 2^255 = T(1z00)
        (0x01010000, "255z99"),  # target 1: every Z-bit reaches it
    ],
)
def test_max_zbit_for_bits(bits, want):
    got = snp07.max_zbit_for_bits(bits)
    assert str(got) == want
    target = snp02.bits_to_target(bits)
    assert got.target >= target
    if got != ZBit(255, 99):
        nxt = ZBit(got.z + 1, 0) if got.cc == 99 else ZBit(got.z, got.cc + 1)
        assert nxt.target < target


@pytest.mark.parametrize("bits", [0, 0x1D80FFFF, 0x2100FFFF, 0x21010000, 0xFF7FFFFF])
def test_max_zbit_unreachable(bits):
    with pytest.raises(snp07.BitsTargetError):
        snp07.max_zbit_for_bits(bits)
    with pytest.raises(snp07.BitsTargetError):
        snp07.clamp_zbit(ZBit(1), bits)


def test_clamp_zbit():
    assert str(snp07.clamp_zbit(ZBit(20), 0x207FFFFF)) == "1z00"
    assert str(snp07.clamp_zbit(ZBit(1), 0x207FFFFF)) == "1z00"
    assert snp07.clamp_zbit(ZBit(20), 0x17034219) == ZBit(20)
    assert str(snp07.clamp_zbit(ZBit(33), 0x1D00FFFF)) == "32z00"
    assert snp07.clamp_zbit(ZBit(31, 50), 0x1D00FFFF) == ZBit(31, 50)


@pytest.mark.parametrize("d,ok", [(-1, False), (0, True), (1, True), (599, True), (600, True), (601, False)])
def test_time_rolling(d, ok):
    t = dataclasses.replace(T, bits=0x207FFFFF)  # every share is a block
    time = t.time + d
    job = snp07.build_job(t, pk(ALICE), ZBit(1), b"", "sha256d-aux", bytes(t.extranonce_size))
    if ok:
        snp07.check_time(t, time)
        hdr = job.header(7, time=time)
        assert int.from_bytes(hdr[68:72], "little") == time
    else:
        with pytest.raises(snp07.TimeRollError):
            snp07.check_time(t, time)
        with pytest.raises(snp07.TimeRollError):
            job.header(7, time=time)
    # the NSP accepts a block at every time in the range and refuses one outside it
    base = job.header(0)
    hdr = next(h for h in (base[:68] + time.to_bytes(4, "little") + base[72:76] + n.to_bytes(4, "little") for n in range(10_000)) if job.is_share(h))
    note = snp02.merged_note(job.record, job.proof(hdr)).encode()
    if ok:
        assert snp07.check_submission(t, note).raw == note
    else:
        with pytest.raises(snp07.SubmissionRejected):
            snp07.check_submission(t, note)


def test_time_rolling_edges():
    assert snp07.MAX_TIME_ROLL == 600
    end = dataclasses.replace(T, time=0xFFFFFF00)
    snp07.check_time(end, 0xFFFFFFFF)
    with pytest.raises(snp07.TimeRollError):
        snp07.check_time(end, 0xFFFFFEFF)
    job = snp07.build_job(T, pk(ALICE), ZBit(1), b"", "sha256d-aux", bytes(T.extranonce_size))
    assert job.header(0)[68:72] == T.time.to_bytes(4, "little")  # the template's time by default


def test_check_submission_refusals():
    with pytest.raises(snp07.SubmissionRejected):
        snp07.check_submission(T, b"junk")
    # a merged note whose header does not clear bits
    hard = dataclasses.replace(T, bits=0x1D00FFFF)
    job = snp07.build_job(hard, pk(ALICE), ZBit(1), b"", "sha256d-aux", bytes(T.extranonce_size))
    hdr = next(job.header(n) for n in range(10_000) if job.is_share(job.header(n)))
    with pytest.raises(snp07.SubmissionRejected):
        snp07.check_submission(hard, job.note(hdr).encode())
    # a plain (not merged) note
    from sharenotelib import snp01
    from sharenotelib.snp01 import Record

    plain = snp01.mine(Record("sha256d", pk(ALICE), ZBit(1))).encode()
    with pytest.raises(snp07.SubmissionRejected):
        snp07.check_submission(dataclasses.replace(T, bits=0x207FFFFF), plain)
    # the vector note is a block on its template
    assert snp07.check_submission(T, H(V["note"]["record"])).h.hex() == V["note"]["H"]


def test_extranonce_markers():
    n = T.extranonce_size
    args = (pk(ALICE), ZBit(1), b"", "sha256d-aux")
    for x in (snp02.MARKER + bytes(n - 4), bytes(n - 4) + snp02.MARKER, bytes(2) + snp02.MARKER + bytes(n - 6)):
        with pytest.raises(snp07.ExtranonceMarkerError):
            snp07.build_job(T, *args, x)
    snp07.build_job(T, *args, bytes(n - 3) + H("fabe6d"))  # three marker bytes are no marker
    edge = dataclasses.replace(T, coinbase_tail=H("6d6d") + T.coinbase_tail)
    with pytest.raises(snp07.ExtranonceMarkerError):
        snp07.build_job(edge, *args, bytes(n - 2) + H("fabe"))
    edge = dataclasses.replace(T, coinbase_middle=T.coinbase_middle + H("fabe"))
    with pytest.raises(snp07.ExtranonceMarkerError):
        snp07.build_job(edge, *args, H("6d6d") + bytes(n - 2))
    assert issubclass(snp07.ExtranonceMarkerError, snp07.MarkerError) and issubclass(snp07.MarkerError, ValueError)


@pytest.mark.parametrize("at,piece,refused,tree", [
    (0, snp02.MARKER, True, 1), (10, snp02.MARKER, True, 1), (28, snp02.MARKER, True, 1),
    (29, H("fabe6d"), False, 1), (29, H("fabe6d"), True, 0x6D),
])
def test_aux_root_markers(monkeypatch, at, piece, refused, tree):
    flat = dataclasses.replace(T, aux_branch=(), tree_size=tree, slot=0)  # the root is the z-chain hash
    committed = bytearray(32)
    committed[at : at + len(piece)] = piece
    root = bytes(committed)
    if snp02.Commitment(root, 1, 0).encode()[4:36] != root:  # the commitment carries the root byte-reversed
        root = root[::-1]
    monkeypatch.setattr(snp07.snp02, "zchain_hash", lambda rec: root)
    args = (flat, pk(ALICE), ZBit(1), b"", "sha256d-aux", bytes(T.extranonce_size))
    if refused:
        with pytest.raises(snp07.AuxRootMarkerError):
            snp07.build_job(*args)
    else:
        snp07.build_job(*args)


def test_vector_nsp_submissions():
    """R2-A-01, -02, -03: every header clearing bits is a block, share or not; ids unique across streams; a block
    sent again answers its earlier result, whatever its template."""
    n = V["nsp"]
    ids = [i for st in n["streams"] for i in st["templates"]]
    assert len(ids) == len(set(ids))
    submitted: set[bytes] = set()
    no_share = False
    for c in n["submissions"]:
        rec = H(c["record"])
        got = {"answer": "INVALID_ARGUMENT", "block": None, "share": None}
        try:
            b = snp07.parse_block(rec)
            if b.id in submitted:
                got = {"answer": "earlier", "block": b.display_id, "share": b.share}
            elif c["template_id"] not in c["served"] or c["template_id"] not in n["templates"]:
                got["answer"] = "NOT_FOUND"
            else:
                b = snp07.check_submission(template(n["templates"][c["template_id"]]), rec)
                submitted.add(b.id)
                got = {"answer": "submit", "block": b.display_id, "share": b.share}
                no_share = no_share or not b.share
                assert (b.note() is None) == (not b.share)
        except snp07.SubmissionRejected:
            pass
        assert got == {"answer": c["expect"], "block": c["block"], "share": c["share"]}, c["case"]
    assert no_share


def test_overflowing_bits_clear_nothing():
    assert snp02.bits_to_target(0x2200FFFF) == 0
    with pytest.raises(snp07.SubmissionRejected):
        snp07.check_submission(dataclasses.replace(T, bits=0x2200FFFF), H(V["note"]["record"]))


def test_r3_a_16_share_targets_and_headers():
    """R3-A-16: a job's share target is the easier of T(z) and the parent target of bits; a client submits every
    header that clears bits, a block that is no share included (SNP-07 §Blocks, :92)."""
    assert V["share_targets"] and V["headers"]
    for c in V["share_targets"]:
        assert format(snp07.share_target(ZBit.parse(c["zbit"]), c["bits"]), "064x") == c["share_target"], c["case"]
        assert format(snp02.bits_to_target(c["bits"]), "064x") == c["block_target"], c["case"]
    for c in V["headers"]:
        o = snp07.classify_header(H(c["H"]), ZBit.parse(c["zbit"]), c["bits"])
        assert (o.share, o.block, o.submit) == (c["share"], c["block"], c["submit"]), c["case"]
    j = V["job"]
    job = snp07.build_job(T, H(j["identity"]), ZBit.parse(j["zbit"]), H(j["binding"]), j["algorithm"], H(j["extranonce"]))
    assert format(job.share_target, "064x") == j["share_target"]
    with pytest.raises(snp07.BitsTargetError):
        snp07.share_target(ZBit(8), 0)
    # a regtest job at 30z00: a header that clears bits but not T(z) is a block that is no share, and is submitted
    job30 = snp07.build_job(T, pk(ALICE), ZBit(30), H(j["binding"]), "scrypt-aux", H(j["extranonce"]))
    hdr = next(job30.header(n) for n in range(1000) if job30.is_block(job30.header(n)))
    assert not job30.is_share(hdr)
    sub = job30.submission(hdr)
    b = snp07.check_submission(T, sub.note)
    assert not b.share and b.note() is None


def test_r5_d_12_output_sum_and_fee_bound():
    """R5-D-12: check 3 drops a template whose outputs sum past 2^64 - 1, and every template under a fee above
    10^6 ppm, as go-sharenote and sharenotejs do; a fee that is no non-negative integer is a caller error."""
    c = next(d for d in V["dropped"] if d["case"] == "outputs summing past 2^64 - 1, all to the client")
    with pytest.raises(TemplateRejected, match="2\\^64"):
        snp07.check_template(template(c["template"]), ACCEPTED, FEE, PAYOUT, TIP)
    over = [v for v in V["versions"] if v["fee_ppm"] > 1_000_000]
    assert len(over) == 2
    for v in over:
        with pytest.raises(TemplateRejected, match="1000000") as e:
            snp07.check_template(template(v["template"]), v["accepted"], v["fee_ppm"], PAYOUT, TIP)
        assert e.value.check == 3
    for bad in (-1, 0.5, True):
        with pytest.raises(ValueError):
            snp07.check_template(T, ACCEPTED, bad, PAYOUT, TIP)
