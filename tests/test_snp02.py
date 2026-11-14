"""SNP-02: z-chain hash, slot, commitment, proof, coinbase, merged-note verification and building."""
import struct
from fractions import Fraction

import pytest
from hypothesis import given, settings, strategies as st

from sharenotelib import snp01, snp02
from sharenotelib.snp01 import Check, Record, Verdict, ZBit, sha256d
from sharenotelib.snp02 import AuxTree, Commitment, Proof

from conftest import ALICE, BOB, pk, vector

V = vector("snp02-merged.json")


# ------------------------------------------------------------------------------------------------ vectors


@pytest.mark.parametrize("v", V["vectors"], ids=lambda v: v["algorithm"])
def test_valid_merged_note(v):
    raw = bytes.fromhex(v["record"])
    out = snp02.verify(raw)
    assert out.verdict.value == v["verdict"] == "ATTRIBUTED"
    assert out.h.hex() == v["H"] and len(raw) == v["size"]
    rec = out.record
    assert snp02.zchain_hash(rec).hex() == v["zchain_hash"]
    proof = Proof.unpack(rec.nonce)
    assert proof.pack() == rec.nonce
    assert proof.aux_mask == v["slot"] == snp02.slot(1, len(proof.aux_branch))
    cb = snp02.parse_coinbase(proof.coinbase)
    c = snp02.find_commitment(cb.first_script)
    assert c.root.hex() == v["aux_root"] and c.tree_size == 4 and c.merkle_nonce == 1
    assert snp02.branch_root(snp02.zchain_hash(rec), proof.aux_branch, proof.aux_mask) == c.root
    assert snp02.parent_hash(v["algorithm"], proof.header).hex() == v["H"]
    # size formula of §Merkle branches: 165 + |g| + coinbase + 32 · branch hashes (32-byte binding)
    nb = len(proof.coinbase_branch) + len(proof.aux_branch)
    assert len(raw) == 165 + len(v["algorithm"]) + len(proof.coinbase) + 32 * nb
    # plain SNP-01 does not know -aux ids
    assert snp01.verify(raw).verdict is Verdict.SKIP


@pytest.mark.parametrize(
    "v, r", [(v, r) for v in V["vectors"] for r in v["rejects"]], ids=lambda x: x.get("case", x.get("algorithm"))
)
def test_rejects(v, r):
    out = snp02.verify(bytes.fromhex(r["record"]))
    assert out.verdict.value == r["verdict"] == "REJECT"
    assert out.check is Check.WORK and out.step == r["check"], out.reason


def test_unknown_aux_skips():
    out = snp02.verify(bytes.fromhex(V["skip"]["record"]))
    assert out.verdict.value == V["skip"]["verdict"] == "SKIP" and out.check is Check.ALGORITHM


def test_spec_example_scrypt():
    v = next(x for x in V["vectors"] if x["algorithm"] == "scrypt-aux")
    proof = Proof.unpack(snp02.verify(bytes.fromhex(v["record"])).record.nonce)
    assert v["H"] == "0ac77cf95931e11f2c628dff19e6928cd1ff355fe7fcd67cb1260bc2c84126ad"
    bits = int.from_bytes(proof.header[72:76], "little")
    assert bits == 0x1E0FFFFF
    assert format(snp02.bits_to_target(bits), "064x") == "00000fffff" + "0" * 54
    h = int(v["H"], 16)
    assert h <= ZBit(4).target and h > snp02.bits_to_target(bits)  # a share, not a block
    assert len(proof.coinbase) == 115 and len(bytes.fromhex(v["record"])) == 386


# ------------------------------------------------------------------------------------------------ slot, merkle


def test_slot_example():
    # n = 1, h = 2: r goes 1103527590, 1103548916, 3965185309 -> slot 1
    r = (1 * 1103515245 + 12345) & 0xFFFFFFFF
    assert r == 1103527590 and (r + 0x534E) == 1103548916
    assert ((r + 0x534E) * 1103515245 + 12345) & 0xFFFFFFFF == 3965185309
    assert snp02.slot(1, 2) == 1 and snp02.slot(1, 0) == 0
    with pytest.raises(ValueError):
        snp02.slot(1, 33)


def test_chain_id_low_bits():
    assert bin(snp02.CHAIN_ID).endswith("1001110")


@given(st.integers(0, 2**32 - 1), st.integers(0, 2**32 - 1), st.integers(0, 2**16 - 1), st.integers(1, 12))
def test_same_slot_iff_low_bits_agree(n1, n2, other, h):
    # two chains collide exactly when their ids agree in their lowest h bits, whatever the merkle nonce
    same = (other ^ snp02.CHAIN_ID) % (1 << h) == 0
    assert (snp02.slot(n1, h, other) == snp02.slot(n1, h)) is same
    assert (snp02.slot(n2, h, other) == snp02.slot(n2, h)) is same


def test_tree_height():
    assert snp02.tree_height([]) == 0
    assert snp02.tree_height([0x534F]) == 1
    assert snp02.tree_height([0x534E + 4]) == 3
    with pytest.raises(ValueError):
        snp02.tree_height([0x534E + (1 << 31)], max_height=30)


def test_branch_figure():
    # §Merkle branches: slot 1 of a height-2 tree; branch [#3, #2], mask 0b01
    leaves = [sha256d(bytes([i])) for i in range(4)]
    n1, n2 = sha256d(leaves[0] + leaves[1]), sha256d(leaves[2] + leaves[3])
    root = sha256d(n1 + n2)
    assert snp02.merkle_branch(leaves, 1) == [leaves[0], n2]
    assert snp02.branch_root(leaves[1], [leaves[0], n2], 0b01) == root == snp02.merkle_root(leaves)
    assert snp02.branch_root(leaves[1], [leaves[0], n2], 0b00) != root  # order matters


@settings(max_examples=60)
@given(st.lists(st.binary(min_size=32, max_size=32), min_size=1, max_size=17), st.data())
def test_merkle_branch_property(leaves, data):
    i = data.draw(st.integers(0, len(leaves) - 1))
    assert snp02.branch_root(leaves[i], snp02.merkle_branch(leaves, i), i) == snp02.merkle_root(leaves)


def test_merkle_errors():
    with pytest.raises(ValueError):
        snp02.merkle_root([])
    with pytest.raises(ValueError):
        snp02.merkle_branch([b"\0" * 32], 1)


def test_aux_tree_build():
    z = sha256d(b"z")
    t = AuxTree.build(z)
    assert t.height == 0 and t.root == z and t.branch == () and t.tree_size == 1 and t.slot == 0
    other = sha256d(b"other")
    t = AuxTree.build(z, merkle_nonce=3, others={0x534F: other})
    assert t.height == 1 and t.slot == snp02.slot(3, 1)
    assert snp02.branch_root(z, t.branch, t.slot) == t.root
    assert t.commitment == Commitment(t.root, 2, 3)
    with pytest.raises(ValueError):
        AuxTree.build(z, others={0x534E + 2: other}, height=1)


# ------------------------------------------------------------------------------------------------ coinbase, commitment


def coinbase(script, outs=((5000000000, b"\x51"),), nin=1):
    return (struct.pack("<i", 1) + snp02.compact_size(nin) + (b"\0" * 32 + b"\xff" * 4 + snp02.compact_size(len(script)) + script + b"\xff" * 4) * nin
            + snp02.compact_size(len(outs)) + b"".join(struct.pack("<q", v) + snp02.compact_size(len(s)) + s for v, s in outs) + b"\0" * 4)


def test_parse_coinbase():
    cb = coinbase(b"\x03\x01\x00\x00", outs=((7, b"\x51"), (0, b"\x6a")))
    p = snp02.parse_coinbase(cb)
    assert p.first_script == b"\x03\x01\x00\x00" and p.outputs[0].value == 7 and p.total_value == 7
    assert p.inputs[0].script_offset == 4 + 1 + 36 + 1 and p.txid == sha256d(cb) and p.lock_time == 0
    assert len(snp02.parse_coinbase(coinbase(b"ab", nin=2)).inputs) == 2


@pytest.mark.parametrize(
    "bad",
    [
        coinbase(b"ab")[:-1],
        coinbase(b"ab") + b"\0",
        coinbase(b"ab")[:4] + b"\x00" + coinbase(b"ab")[5:],
        coinbase(b"ab")[:41] + b"\xfd\x02\x00" + coinbase(b"ab")[42:],
        b"\x01\x00",
        coinbase(b"ab")[:30],
    ],
)
def test_parse_coinbase_rejects(bad):
    with pytest.raises(snp02.CoinbaseError):
        snp02.parse_coinbase(bad)


def test_compact_size():
    for n, enc in [(0, "00"), (0xFC, "fc"), (0xFD, "fdfd00"), (0xFFFF, "fdffff"), (0x10000, "fe00000100"), (1 << 32, "ff0000000001000000")]:
        assert snp02.compact_size(n).hex() == enc
        assert snp02.read_compact_size(bytes.fromhex(enc), 0) == (n, len(enc) // 2)
    for bad in ("fd", "fdfc00", "fe0000", "feffff0000", "ff0000000000000000", ""):
        with pytest.raises(snp02.CoinbaseError):
            snp02.read_compact_size(bytes.fromhex(bad), 0)


def test_commitment_codec():
    c = Commitment(bytes(range(32)), 4, 1)
    enc = c.encode()
    assert enc[:4] == snp02.MARKER and enc[4:36] == bytes(range(32))[::-1] and enc[36:] == bytes.fromhex("0400000001000000")
    assert Commitment.decode(enc) == c and snp02.find_commitment(b"\x01" + enc + b"\x02") == c
    for bad in (b"", snp02.MARKER, enc + snp02.MARKER, enc[:43]):
        with pytest.raises(snp02.CommitmentError):
            snp02.find_commitment(bad)
    with pytest.raises(ValueError):
        Commitment(b"\0", 1, 0).encode()


def test_bits_to_target():
    assert snp02.bits_to_target(0x1D00FFFF) == 0xFFFF << 208
    assert snp02.bits_to_target(0x207FFFFF) == 0x7FFFFF << 232
    assert snp02.bits_to_target(0x03123456) == 0x123456 and snp02.bits_to_target(0x02123456) == 0x1234
    assert snp02.bits_to_target(0x04923456) == 0  # sign bit


# ------------------------------------------------------------------------------------------------ proof


def proof(**kw):
    args = dict(header=b"\x11" * 80, coinbase=b"cb", coinbase_branch=(b"\x01" * 32,), aux_branch=(), aux_mask=0)
    args.update(kw)
    return Proof(**args)


def test_proof_roundtrip():
    p = proof(aux_branch=[b"\x02" * 32] * 2, aux_mask=1)
    packed = p.pack()
    assert packed[:80] == b"\x11" * 80 and packed[80:82] == b"\x00\x02" and packed[-4:] == b"\0\0\0\x01"
    assert Proof.unpack(packed) == p


@pytest.mark.parametrize(
    "kw",
    [dict(header=b"\0" * 79), dict(coinbase_branch=[b"\0" * 32] * 31), dict(aux_branch=[b"\0" * 31]), dict(coinbase=b"\0" * 65536),
     dict(coinbase=b"\0" * 65000, aux_branch=[b"\0" * 32] * 30)],
)
def test_proof_pack_rejects(kw):
    with pytest.raises(snp02.ProofError):
        proof(**kw).pack()


@pytest.mark.parametrize("cut", [b"", b"\0" * 79, proof().pack()[:-1], proof().pack() + b"\0"])
def test_proof_unpack_rejects(cut):
    with pytest.raises(snp02.ProofError):
        Proof.unpack(cut)


def test_proof_unpack_rejects_31_hashes():
    raw = b"\x11" * 80 + b"\0\0" + bytes([31]) + b"\0" * (32 * 31) + b"\0" + b"\0" * 4
    with pytest.raises(snp02.ProofError, match="at most 30"):
        Proof.unpack(raw)


@settings(max_examples=200)
@given(st.binary(max_size=300))
def test_unpack_and_coinbase_fuzz(b):
    for fn, err in ((Proof.unpack, snp02.ProofError), (snp02.parse_coinbase, snp02.CoinbaseError)):
        try:
            fn(b)
        except err:
            pass


# ------------------------------------------------------------------------------------------------ building end to end


def build_note(alg="sha256d-aux", z=4, others=None, tx=(b"tx1", b"tx2"), ident=ALICE, binding=b"\xcd" * 32, nonce_start=0, mn=7):
    template = Record(alg, pk(ident), ZBit(z), binding)
    tree = AuxTree.build(snp02.zchain_hash(template), merkle_nonce=mn, others=others or {})
    script = b"\x03\x2a\x00\x00" + bytes([44]) + tree.commitment.encode() + b"\x04" + b"\0" * 4
    cb = coinbase(script)
    txids = [sha256d(cb)] + [sha256d(t) for t in tx]
    root, branch = snp02.merkle_root(txids), snp02.merkle_branch(txids, 0)
    for n in range(nonce_start, nonce_start + 1 << 20):
        hdr = struct.pack("<i", 0x20000000) + b"\x22" * 32 + root + struct.pack("<III", 1731000000, 0x207FFFFF, n)
        if snp02.is_share(alg, hdr, template.zbit):
            return snp02.merged_note(template, Proof(hdr, cb, branch, tree.branch, tree.slot)), tree
    raise AssertionError("no share")


@pytest.mark.parametrize("alg", ["sha256d-aux", "scrypt-aux"])
def test_build_and_verify(alg):
    note, tree = build_note(alg, z=2, others={0x534F: sha256d(b"x"), 0x1234: sha256d(b"y")})
    out = snp02.verify(note.encode())
    assert out.ok, out.reason
    assert out.h == snp02.parent_hash(alg, Proof.unpack(note.nonce).header)


def test_build_odd_tx_count_and_alone():
    note, tree = build_note(tx=(b"a", b"b", b"c", b"d"))
    assert tree.height == 0 and snp02.verify(note.encode()).ok


def test_merged_note_requires_aux():
    with pytest.raises(ValueError):
        snp02.merged_note(Record("sha256d", pk(ALICE), ZBit(1)), proof())


def test_relabel_fails_5_3():
    note, _ = build_note()
    for change in (dict(identity=pk(BOB)), dict(zbit=ZBit(3)), dict(binding=b"")):
        fields = dict(algorithm=note.algorithm, identity=note.identity, zbit=note.zbit, binding=note.binding, nonce=note.nonce)
        fields.update(change)
        out = snp02.verify(Record(**fields).encode())
        assert out.step == "5.3"


def test_hashrate_estimate():
    a, _ = build_note(z=2, nonce_start=0)
    b, _ = build_note(z=3, nonce_start=1 << 10)
    na, nb = (snp02.verify(x.encode()).note for x in (a, b))
    rate = snp02.estimate_hashrate([na, nb, na], "sha256d-aux", 10)
    assert rate == (Fraction(2**256, ZBit(2).target) + Fraction(2**256, ZBit(3).target)) / 10
    assert snp02.estimate_hashrate([na], "scrypt-aux", 10) == 0
    prev = Proof.unpack(na.record.nonce).header[4:36]
    assert snp02.estimate_hashrate([na], "sha256d-aux", 1, window={prev}) == Fraction(2**256, ZBit(2).target)
    assert snp02.estimate_hashrate([na], "sha256d-aux", 1, window={b"\0" * 32}) == 0
    with pytest.raises(ValueError):
        snp02.estimate_hashrate([], "sha256d-aux", 0)


def test_registry_contents():
    assert set(snp02.REGISTRY) == {"sha256d", "scrypt", "sha256d-aux", "scrypt-aux"}
    assert snp02.REGISTRY["scrypt-aux"].work_step == "5.4"
    with pytest.raises(ValueError):
        snp02.parent_pow("sha256d-aux", b"\0" * 79)
