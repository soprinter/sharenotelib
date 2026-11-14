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
ANN = {V["template"]["announcement"]: Nsp("main", (GEN,), ("sha256d-aux",), "https://nsp.example", V["announcement_fee_ppm"])}
PAYOUT = H(V["payout_script"])
TIP = H(V["tip"])


def check(t, anns=ANN, payout=PAYOUT, tip=TIP):
    try:
        snp07.check_template(t, anns, payout, tip)
    except TemplateRejected as e:
        return e.check
    return None


# ------------------------------------------------------------------------------------------------ vectors


def test_template_passes():
    assert check(T) is None


@pytest.mark.parametrize("c", V["dropped"], ids=lambda c: c["case"])
def test_dropped_templates(c):
    assert check(template(c["template"])) == c["check"]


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
    assert check(T, anns={}) == TemplateCheck.OUTPUTS  # unknown announcement version
    no_fee = {T.announcement: Nsp("main", (GEN,), ("sha256d-aux",), "https://nsp.example")}
    assert check(T, anns=no_fee) == TemplateCheck.OUTPUTS  # absent fee: no NSP output allowed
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
    at = {T.announcement: Nsp("main", (GEN,), ("sha256d-aux",), "https://nsp.example", exact)}
    below = {T.announcement: Nsp("main", (GEN,), ("sha256d-aux",), "https://nsp.example", exact - 1)}
    assert check(T, anns=at) is None and check(T, anns=below) == TemplateCheck.OUTPUTS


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
    hdr = job.header(0)
    with pytest.raises(ValueError):
        job.note(hdr)  # not a share at 30z00
    with pytest.raises(ValueError):
        job.submission(hdr)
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
