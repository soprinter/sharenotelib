"""SNP-01: the SN4U record, verdicts, Z-arithmetic and the kind:1723 event — vectors, units, properties."""
import hashlib
import re

import pytest
from hypothesis import given, settings, strategies as st

from sharenotelib import snp01
from sharenotelib.nostr import make_event
from sharenotelib.snp01 import Check, NoteKey, Record, Recipient, Tally, Verdict, ZBit

from conftest import ALICE, BOB, NOW, pk, vector

V = vector("snp01.json")
G = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


# ------------------------------------------------------------------------------------------------ vectors


def test_scale_table_vector():
    s = V["scale"]
    assert (snp01.SCALE[0], snp01.SCALE[50], snp01.SCALE[99]) == (s["S0"], s["S50"], s["S99"])
    assert hashlib.sha256(",".join(map(str, snp01.SCALE)).encode()).hexdigest() == s["sha256_of_table"]


def test_scale_float_trap():
    # the spec warns floating point gets 22 of the 100 values wrong; the integer method must not be a float
    wrong = sum(1 for c in range(100) if round(2 ** (48 - c / 100)) != snp01.SCALE[c])
    assert wrong == 22


@pytest.mark.parametrize("c", V["zbits"], ids=lambda c: c["zbit"])
def test_zbit_target_weight(c):
    zb = ZBit.parse(c["zbit"])
    assert format(zb.target, "064x") == c["target"] == format(snp01.target(zb), "064x")
    assert str(zb.weight) == c["weight"] == str(snp01.weight(zb))


@pytest.mark.parametrize("c", V["readback"], ids=lambda c: c["zbit"])
def test_readback(c):
    assert str(ZBit.from_target(int(c["target"], 16))) == c["zbit"]


@pytest.mark.parametrize("c", V["adding"], ids=lambda c: "+".join(c["notes"]))
def test_adding(c):
    w = sum(ZBit.parse(z).weight for z in c["notes"])
    assert str(w) == c["weight"]
    assert str(ZBit.from_weight(w)) == c["zbit"]


@pytest.mark.parametrize("c", V["records"], ids=lambda c: c["case"])
def test_record_verdicts(c):
    out = snp01.verify(bytes.fromhex(c["record"]))
    assert out.verdict.value == c["verdict"]
    m = re.search(r"check (\d)", c["section"])
    if m:
        assert out.check == int(m.group(1))
    else:
        assert out.check is None and out.ok


def test_worked_example():
    w = V["worked_example"]
    out = snp01.verify(bytes.fromhex(w["record"]))
    assert out.verdict is Verdict.ATTRIBUTED and out.h.hex() == w["H"]
    assert format(out.record.target, "064x") == w["target"]
    assert out.record == Record("sha256d", G, ZBit(20, 0), b"", bytes.fromhex("001644e1"))
    assert out.record.encode().hex() == w["record"]
    assert out.note.key == NoteKey("sha256d", out.h)


@pytest.mark.parametrize("c", V["events"], ids=lambda c: c["case"])
def test_event_acceptance(c):
    out = snp01.accept_event(c["event"])
    assert out.verdict.value == c["verdict"]
    if not out.ok:
        assert out.check is Check.ENVELOPE


def test_note_event_rebuilds_vector():
    ev = V["events"][0]["event"]
    rec = snp01.parse(bytes.fromhex(ev["content"]))
    assert snp01.note_event(rec, ev["created_at"]).to_dict() == ev


def test_split_vector():
    for c in V["split"]:
        rs = [Recipient(ZBit.parse(z).weight, i) for i, z in enumerate(c["notes"])]
        assert snp01.split(c["reward"], rs) == c["shares"]


# ------------------------------------------------------------------------------------------------ Z-bits


def test_zbit_examples_from_spec():
    assert ZBit(20).target == 1 << 236 and ZBit(1).target == 1 << 255
    assert ZBit.from_weight(2 * ZBit(20).weight) == ZBit(21)
    assert ZBit.from_weight(2 * ZBit(2, 1).weight) == ZBit(3, 0)
    assert ZBit.from_weight(ZBit(1).weight + ZBit(2).weight) == ZBit(2, 58)


@pytest.mark.parametrize("s", ["0z00", "01z00", "20z0", "20z000", "20Z00", "256z00", "z00", " 20z00", "20z00 ", 2000])
def test_zbit_parse_rejects(s):
    with pytest.raises(ValueError):
        ZBit.parse(s)


@pytest.mark.parametrize("z,cc", [(0, 0), (256, 0), (1, 100), (1, -1), (True, 0), ("1", 0)])
def test_zbit_range(z, cc):
    with pytest.raises(ValueError):
        ZBit(z, cc)


def test_zbit_readback_bounds():
    for bad in (0, -5, (1 << 255) + 1, 1 << 256, 1.0):
        with pytest.raises(ValueError):
            ZBit.from_target(bad)
    assert ZBit.from_target(1 << 255) == ZBit(1, 0)
    with pytest.raises(ValueError):
        ZBit.from_target(1)  # reads as z = 256
    # exact up to 247z: a value reading back above that is out of range (SNP-01 §Adding notes)
    assert snp01.MAX_READBACK_Z == 247
    assert ZBit.from_target(ZBit(247, 99).target) == ZBit(247, 99)
    for zb in (ZBit(248), ZBit(255, 99)):
        with pytest.raises(ValueError):
            ZBit.from_target(zb.target)
        with pytest.raises(ValueError):
            ZBit.from_weight(zb.weight)
    with pytest.raises(ValueError):
        ZBit.from_weight(0)


def test_zbit_order_is_work_order():
    assert ZBit(8, 99) < ZBit(9, 0) and ZBit(9, 0).target < ZBit(8, 99).target


@given(st.integers(1, 255), st.integers(0, 99), st.integers(1, 255), st.integers(0, 99))
def test_target_monotonic(z1, c1, z2, c2):
    a, b = ZBit(z1, c1), ZBit(z2, c2)
    if a <= b:
        assert a.target >= b.target and a.weight <= b.weight


@given(st.integers(1, 247), st.integers(0, 99))
def test_readback_inverts_target(z, cc):
    zb = ZBit(z, cc)
    assert ZBit.from_target(zb.target) == zb
    assert str(ZBit.parse(str(zb))) == str(zb)


@given(st.integers(1, (1 << 255)))
def test_readback_is_largest_covering_zbit(t):
    try:
        zb = ZBit.from_target(t)
    except ValueError:
        assert 256 - t.bit_length() + (t & (t - 1) == 0) > snp01.MAX_READBACK_Z
        return
    assert zb.target >= t
    nxt = ZBit(zb.z, zb.cc + 1) if zb.cc < 99 else (ZBit(zb.z + 1, 0) if zb.z < 255 else None)
    if nxt is not None:
        assert nxt.target < t


def _prev(zb):
    return ZBit(zb.z, zb.cc - 1) if zb.cc else ZBit(zb.z - 1, 99)


@given(st.integers(2, 247), st.integers(0, 99))
def test_weight_reads_back_at_most_one_centibit_low(z, cc):
    # targets are rounded down, so a weight reads back as its Z-bit or one centi-bit lower (SNP-01 §Adding notes)
    zb = ZBit(z, cc)
    assert ZBit.from_weight(zb.weight) in (zb, _prev(zb))


@given(st.lists(st.tuples(st.integers(1, 200), st.integers(0, 99)), min_size=1, max_size=30))
def test_sum_reads_back_at_least_the_largest(zs):
    total = sum(ZBit(z, c).weight for z, c in zs)
    big = max(ZBit(z, c) for z, c in zs)
    assert ZBit.from_weight(total) >= ZBit.from_weight(big.weight)


# ------------------------------------------------------------------------------------------------ records


def rec(**kw):
    args = dict(algorithm="sha256d", identity=pk(ALICE), zbit=ZBit(1), binding=b"", nonce=b"")
    args.update(kw)
    return Record(**args)


def raw_record(alg=b"sha256d", ident=None, z=1, cc=0, binding=b"", nonce=b"", version=1, tag=b"SN4U"):
    ident = pk(ALICE) if ident is None else ident
    return (tag + bytes([version]) + len(alg).to_bytes(2, "big") + alg + ident + bytes([z, cc])
            + len(binding).to_bytes(2, "big") + binding + len(nonce).to_bytes(2, "big") + nonce)


def test_encode_layout():
    r = rec(binding=b"\xab" * 3, nonce=b"\x01\x02")
    assert r.encode() == raw_record(binding=b"\xab" * 3, nonce=b"\x01\x02")
    assert snp01.parse(r.encode()) == r and r.bound and not rec().bound


@pytest.mark.parametrize(
    "raw, verdict, check",
    [
        (b"", Verdict.REJECT, Check.TAG),
        (b"SN4", Verdict.REJECT, Check.TAG),
        (b"SN4U", Verdict.REJECT, Check.TAG),  # check 1 wants a version byte after the tag
        (raw_record(tag=b"SNOT"), Verdict.REJECT, Check.TAG),
        (raw_record(version=0), Verdict.SKIP, Check.VERSION),
        (raw_record(version=2), Verdict.SKIP, Check.VERSION),
        (raw_record(version=2)[:5], Verdict.SKIP, Check.VERSION),
        (raw_record(alg=b"Sha256d"), Verdict.REJECT, Check.ALGORITHM),
        (raw_record(alg=b"sha256\xe4"), Verdict.REJECT, Check.ALGORITHM),
        (raw_record(alg=b"sha 256d"), Verdict.REJECT, Check.ALGORITHM),
        (raw_record(alg=b"sha256d\x00"), Verdict.REJECT, Check.ALGORITHM),
        (raw_record(alg=b"sha256d\x7f"), Verdict.REJECT, Check.ALGORITHM),  # DEL
        (raw_record(alg=b"sha256d\t"), Verdict.REJECT, Check.ALGORITHM),
        (raw_record(alg=b"sha256d~"), Verdict.SKIP, Check.ALGORITHM),  # 0x7E: lowercase ASCII, unknown
        (raw_record(alg=b"!sha256d"), Verdict.SKIP, Check.ALGORITHM),  # 0x21
        (raw_record(alg=b"blake3"), Verdict.SKIP, Check.ALGORITHM),
        (raw_record(alg=b""), Verdict.SKIP, Check.ALGORITHM),
        (raw_record(alg=b"sha256d-aux"), Verdict.SKIP, Check.ALGORITHM),
        (b"SN4U\x01\x00", Verdict.REJECT, Check.CANONICAL),
        (b"SN4U\x01\x00\x09sha256d", Verdict.REJECT, Check.CANONICAL),
        (raw_record()[:-1], Verdict.REJECT, Check.CANONICAL),
        (raw_record()[:20], Verdict.REJECT, Check.CANONICAL),
        (raw_record() + b"\0", Verdict.REJECT, Check.CANONICAL),
        (raw_record(ident=b"\0" * 32), Verdict.REJECT, Check.CANONICAL),
        (raw_record(ident=b"\xff" * 32), Verdict.REJECT, Check.CANONICAL),
        (raw_record(z=0), Verdict.REJECT, Check.CANONICAL),
        (raw_record(cc=100), Verdict.REJECT, Check.CANONICAL),
        (raw_record(cc=255), Verdict.REJECT, Check.CANONICAL),
        (raw_record(z=255, cc=99), Verdict.REJECT, Check.WORK),
    ],
)
def test_checks(raw, verdict, check):
    out = snp01.verify(raw)
    assert (out.verdict, out.check) == (verdict, check)
    assert out.step == str(int(check))
    if check is not Check.WORK:
        with pytest.raises(snp01.RecordError) as e:
            snp01.parse(raw)
        assert (e.value.verdict, e.value.check) == (verdict, check)
    with pytest.raises(snp01.RecordError):
        out.note


def test_unknown_algorithm_skips_before_canonical():
    # SKIP at check 3 is decided before the rest is parsed
    assert snp01.verify(raw_record(alg=b"blake3") + b"garbage").verdict is Verdict.SKIP


def test_work_check_and_mine():
    r = snp01.mine(rec(zbit=ZBit(8), binding=b"\x01"))
    out = snp01.verify(r.encode())
    assert out.ok and int.from_bytes(out.h, "big") <= ZBit(8).target and out.note.weight == ZBit(8).weight
    lifted = Record(r.algorithm, r.identity, ZBit(30), r.binding, r.nonce)
    bad = snp01.verify(lifted.encode())
    assert bad.verdict is Verdict.REJECT and bad.check is Check.WORK and bad.h is not None
    with pytest.raises(RuntimeError):
        snp01.mine(rec(zbit=ZBit(200)), max_tries=3)


def test_scrypt_algorithm():
    r = snp01.mine(rec(algorithm="scrypt", zbit=ZBit(2)))
    out = snp01.verify(r.encode())
    assert out.ok and out.h == snp01.scrypt_hash(r.encode())


def test_custom_registry():
    reg = {"sha256d": snp01.SHA256D}
    r = snp01.mine(rec(algorithm="scrypt", zbit=ZBit(1)))
    assert snp01.verify(r.encode(), reg).verdict is Verdict.SKIP


@pytest.mark.parametrize(
    "kw",
    [
        dict(algorithm="SHA256D"),
        dict(algorithm="ä"),
        dict(algorithm="a b"),
        dict(algorithm="a" * 65536),
        dict(identity=b"\0" * 32),
        dict(identity=b"\x01" * 31),
        dict(binding=b"\0" * 65536),
        dict(nonce=b"\0" * 65536),
        dict(nonce="00"),
    ],
)
def test_record_construction_validates(kw):
    with pytest.raises(ValueError):
        rec(**kw)
    with pytest.raises(TypeError):
        rec(zbit="1z00")


@settings(max_examples=300)
@given(st.binary(max_size=120))
def test_parse_fuzz_never_crashes(data):
    out = snp01.verify(data)
    assert out.verdict in Verdict
    if out.ok:
        assert out.record.encode() == data


@settings(max_examples=200)
@given(st.binary(max_size=60))
def test_fuzz_with_valid_prefix(tail):
    out = snp01.verify(raw_record()[:47] + tail)
    assert out.verdict in (Verdict.REJECT, Verdict.ATTRIBUTED)


@settings(max_examples=100)
@given(st.binary(max_size=40), st.binary(max_size=40), st.integers(1, 255), st.integers(0, 99), st.sampled_from(["sha256d", "scrypt"]))
def test_roundtrip(binding, nonce, z, cc, alg):
    r = Record(alg, pk(ALICE), ZBit(z, cc), binding, nonce)
    assert snp01.parse(r.encode()) == r


# ------------------------------------------------------------------------------------------------ events


@pytest.fixture(scope="module")
def bound_note():
    return snp01.mine(rec(zbit=ZBit(4), binding=b"\xab" * 32))


def ev_with(rec_, **kw):
    base = snp01.note_event(rec_, NOW).to_dict()
    base.update(kw)
    base.pop("id")
    e = make_event(base["pubkey"], base["kind"], base["tags"], base["content"], base["created_at"])
    return e.to_dict()


def test_event_ok(bound_note):
    ev = snp01.note_event(bound_note, NOW)
    assert ev.sig is None and ev.tags == (("g", "sha256d"), ("z", "4z00"), ("b", "ab" * 32))
    assert snp01.accept_event(ev).ok
    shuffled = ev_with(bound_note, tags=[["b", "ab" * 32], ["z", "4z00"], ["g", "sha256d"]])
    assert snp01.accept_event(shuffled).ok  # tag order is free
    assert snp01.accept_event({**ev.to_dict(), "sig": "00" * 64}).ok  # a sig is ignored


def test_unbound_event_has_no_b():
    r = snp01.mine(rec(zbit=ZBit(2)))
    ev = snp01.note_event(r, NOW)
    assert [t[0] for t in ev.tags] == ["g", "z"] and snp01.accept_event(ev).ok
    with_b = ev_with(r, tags=[["g", "sha256d"], ["z", "2z00"], ["b", ""]])
    assert snp01.accept_event(with_b).verdict is Verdict.REJECT


@pytest.mark.parametrize(
    "change",
    [
        dict(kind=1),
        dict(content="ZZ"),
        dict(pubkey=pk(BOB).hex()),
        dict(tags=[["g", "sha256d"], ["z", "4z00"]]),
        dict(tags=[["g", "sha256d"], ["z", "4z00"], ["b", "ab" * 32], ["b", "ab" * 32]]),
        dict(tags=[["g", "scrypt"], ["z", "4z00"], ["b", "ab" * 32]]),
        dict(tags=[["g", "sha256d"], ["z", "04z00"], ["b", "ab" * 32]]),
        dict(tags=[["g", "sha256d"], ["z", "4z00"], ["b", "AB" * 32]]),
        dict(tags=[["g", "sha256d", "x"], ["z", "4z00"], ["b", "ab" * 32]]),
        dict(tags=[["g", "sha256d"], ["z", "4z00"], ["b", "ab" * 32], ["expiration", "1"]]),
    ],
)
def test_envelope_rejects(bound_note, change):
    out = snp01.accept_event(ev_with(bound_note, **change))
    assert out.verdict is Verdict.REJECT and out.check is Check.ENVELOPE


def test_envelope_rejects_bad_id_and_shape(bound_note):
    d = snp01.note_event(bound_note, NOW).to_dict()
    assert snp01.accept_event({**d, "id": "00" * 32}).check is Check.ENVELOPE
    assert snp01.accept_event({**d, "content": d["content"][:-1]}).check is Check.ENVELOPE
    assert snp01.accept_event({"kind": 1723}).check is Check.ENVELOPE
    no_id = {k: v for k, v in d.items() if k != "id"}
    assert (snp01.accept_event(no_id).verdict, snp01.accept_event(no_id).check) == (Verdict.REJECT, Check.ENVELOPE)


def test_missing_id_is_decided_after_the_record_checks(bound_note):
    lifted = Record(bound_note.algorithm, bound_note.identity, ZBit(40), bound_note.binding, bound_note.nonce)
    d = snp01.note_event(lifted, NOW).to_dict()
    del d["id"]
    assert snp01.accept_event(d).check is Check.WORK


def test_envelope_record_failure_comes_first(bound_note):
    lifted = Record(bound_note.algorithm, bound_note.identity, ZBit(40), bound_note.binding, bound_note.nonce)
    out = snp01.accept_event(snp01.note_event(lifted, NOW))
    assert out.check is Check.WORK


# ------------------------------------------------------------------------------------------------ tally, split


def notes_of(*zs, ident=ALICE, alg="sha256d"):
    return [snp01.verify(snp01.mine(rec(identity=pk(ident), algorithm=alg, zbit=ZBit(z), binding=bytes([i]))).encode()).note
            for i, z in enumerate(zs)]


def test_tally_counts_each_proof_once():
    a, b = notes_of(3, 4)
    t = Tally()
    assert t.add(a) and t.add(b) and not t.add(a)
    assert t.count == 2 and t.weight == a.weight + b.weight and t.algorithm == "sha256d"
    assert t.keys == [a.key, b.key] and t.notes == [a, b] and t.min_h == min(a.h, b.h)
    assert t.zbit == ZBit.from_weight(t.weight)
    assert Tally().min_h is None


def test_tally_one_algorithm():
    (s,) = notes_of(1, alg="scrypt")
    t = Tally("sha256d")
    with pytest.raises(snp01.MixedAlgorithms):
        t.add(s)
    t2 = Tally().extend(notes_of(2))
    with pytest.raises(snp01.MixedAlgorithms):
        t2.add(s)


def test_note_key_text():
    k = NoteKey("sha256d-aux", b"\x01" * 32)
    assert str(k) == "sha256d-aux:" + "01" * 32 and NoteKey.parse(str(k)) == k
    for bad in ("sha256d", ":" + "00" * 32, "a:" + "AB" * 32, "a:00"):
        with pytest.raises(ValueError):
            NoteKey.parse(bad)


def test_split_examples():
    assert snp01.split(10, [Recipient(2, 5), Recipient(4, 9)]) == [3, 7]
    # tie on remainders: smaller min H wins
    assert snp01.split(1, [Recipient(1, 9), Recipient(1, 3)]) == [0, 1]
    assert snp01.split(1, [Recipient(1, 3), Recipient(1, 9)]) == [1, 0]
    # full tie keeps input order
    assert snp01.split(1, [Recipient(1, 3), Recipient(1, 3)]) == [1, 0]
    assert snp01.split(0, [Recipient(1, 1)]) == [0]
    assert snp01.split(5, [Recipient(0, 1), Recipient(3, 2)]) == [0, 5]


@pytest.mark.parametrize("reward, rs", [(-1, [Recipient(1, 1)]), (1.5, [Recipient(1, 1)]), (1, []), (1, [Recipient(0, 1)]), (1, [Recipient(-1, 1), Recipient(2, 1)])])
def test_split_rejects(reward, rs):
    with pytest.raises(ValueError):
        snp01.split(reward, rs)


@given(st.integers(0, 10**12), st.lists(st.tuples(st.integers(1, 1 << 200), st.integers(0, 1 << 256)), min_size=1, max_size=20))
def test_split_conserves_and_is_proportional(reward, rs):
    recips = [Recipient(w, h) for w, h in rs]
    shares = snp01.split(reward, recips)
    W = sum(w for w, _ in rs)
    assert sum(shares) == reward
    for s, (w, _) in zip(shares, rs):
        floor = reward * w // W
        assert floor <= s <= floor + 1


@given(st.integers(1, 10**6), st.lists(st.tuples(st.integers(1, 10**6), st.integers(0, 10**6)), min_size=1, max_size=8, unique_by=lambda x: x[1]))
def test_split_independent_of_input_order(reward, rs):
    recips = [Recipient(w, h) for w, h in rs]
    a = dict(zip([r.min_h for r in recips], snp01.split(reward, recips)))
    rev = list(reversed(recips))
    b = dict(zip([r.min_h for r in rev], snp01.split(reward, rev)))
    assert a == b


def test_r3_a_14_one_algorithm():
    """R3-A-14: notes summed in a Tally of the first note's algorithm; a note in another algorithm raises
    MixedAlgorithms, never left out, and each proof counts once (SNP-01 §Adding notes)."""
    assert V["one_algorithm"]
    for c in V["one_algorithm"]:
        notes = [snp01.verify(bytes.fromhex(n)).note for n in c["notes"]]
        t = Tally()
        try:
            t.extend(notes)
            got = (str(t.weight), None)
        except snp01.MixedAlgorithms:
            got = (None, "mixed-algorithms")
        assert t.algorithm == c["algorithm"] and got == (c["weight"], c["error"]), c["case"]
