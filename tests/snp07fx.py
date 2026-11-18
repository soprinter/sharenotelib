"""SNP-07 test fixtures, a port of go-sharenote ``snp07/snp07test/fixture.go``: a regtest group (flokicoin-regtest
parent, dogecoin-regtest aux, scrypt-aux), the template an honest NSP serves for it, the terms a client checks it
against, a job and a block mined on it with its submission. Every value is fixed."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass

from sharenotelib import types, secp256k1, snp02, snp07
from sharenotelib.snp01 import Record, ZBit, sha256d

PARENT, AUX, GROUP, ALGORITHM, BITS = "flokicoin-regtest", "dogecoin-regtest", "scrypt-regtest", "scrypt-aux", 0x207FFFFF
VERSION1, VERSION2 = "1" * 64, "2" * 64


def p2pkh(b: int) -> bytes:
    return b"\x76\xa9\x14" + bytes([b]) * 20 + b"\x88\xac"


PAYOUT_PARENT, PAYOUT_AUX, FEE_PARENT, FEE_AUX = p2pkh(0x11), p2pkh(0x22), p2pkh(0x33), p2pkh(0x44)


def key(label: str) -> bytes:
    """A fixed secret key: SHA-256d of label."""
    return sha256d(label.encode())


MINER = key("snp07test miner")


def tx_out(v: int, script: bytes) -> bytes:
    return v.to_bytes(8, "little") + snp02.compact_size(len(script)) + script


def outputs(v: int, ppm: int, payout: bytes, fee: bytes, shift: bool = False) -> bytes:
    f = snp07.fee_of(v, ppm)
    if shift and f > 0:
        f -= 1
    outs = [tx_out(v - f, payout)] + ([tx_out(f, fee)] if f > 0 else [])
    return snp02.compact_size(len(outs)) + b"".join(outs)


def aux_coinbase(height: int, outs: bytes) -> bytes:
    script = snp07.height_push(height)  # the minimal BIP34 push (P3F2-3), as go-sharenote's fixture
    assert script is not None
    return (bytes([1, 0, 0, 0, 1]) + bytes(32) + b"\xff" * 4 + snp02.compact_size(len(script)) + script + b"\xff" * 4
            + outs + bytes(4))


def parent_parts(height: int, outs: bytes) -> tuple[bytes, bytes, bytes]:
    push = snp07.height_push(height)
    assert push is not None
    script_len = len(push) + 1 + snp07.COMMITMENT_SIZE + 1 + 8
    head = bytes([1, 0, 0, 0, 1]) + bytes(32) + b"\xff" * 4 + bytes([script_len]) + push + b"\x2c"
    return head, b"\x08", b"\xff" * 4 + outs + bytes(4)


@dataclass(frozen=True)
class Options:
    ppm_parent: int = 10_000
    ppm_aux: int = 0
    parent_value: int = 100_000_000_000  # flokicoin-regtest at 120: 1000 coins, the subsidy floor of check 4
    aux_value: int = 12_500_000_000_000  # dogecoin-regtest at 300: 125 000 coins
    no_aux: bool = False
    parent_shift: bool = False
    merkle_nonce: int = 7


def rebranch(t: snp07.Template) -> snp07.Template:
    """The template with its aux_branch recomputed from its AuxCommits."""
    reg = types.default()
    h = t.tree.tree_size.bit_length() - 1
    leaves = [bytes(32)] * (1 << h)
    for a in t.aux:
        c = reg.lookup(a.chain)
        assert c is not None
        leaves[a.slot] = c.block_hash(a.header)
    br, idx = [], t.tree.slot
    while len(leaves) > 1:
        br.append(leaves[idx ^ 1])
        leaves = [sha256d(leaves[2 * i] + leaves[2 * i + 1]) for i in range(len(leaves) // 2)]
        idx >>= 1
    return dataclasses.replace(t, tree=dataclasses.replace(t.tree, aux_branch=tuple(br)))


@dataclass(frozen=True)
class Fixture:
    opts: Options
    template: snp07.Template
    terms: snp07.Terms


def new(opts: Options = Options()) -> Fixture:
    reg = types.default()
    pc, ac = reg.lookup(PARENT), reg.lookup(AUX)
    assert pc is not None and ac is not None and ac.has_aux_chain_id
    g = reg.check_group(PARENT, [] if opts.no_aux else [AUX])
    head, middle, tail = parent_parts(120, outputs(opts.parent_value, opts.ppm_parent, PAYOUT_PARENT, FEE_PARENT,
                                                   opts.parent_shift))
    ids = [snp02.CHAIN_ID] + ([] if opts.no_aux else [ac.aux_chain_id])
    h = types.height_for(ids, types.MAX_AUX_HEIGHT)
    aux: tuple[snp07.AuxCommit, ...] = ()
    if not opts.no_aux:
        cb = aux_coinbase(300, outputs(opts.aux_value, opts.ppm_aux, PAYOUT_AUX, FEE_AUX))
        prev = bytes(0xA0 + i for i in range(32))
        hdr = snp07.new_header(0x00620104, prev, sha256d(cb), 1_800_000_000, BITS, 0)
        aux = (snp07.AuxCommit(AUX, types.MergeScheme.AUXPOW, snp02.slot(opts.merkle_nonce, h, ac.aux_chain_id),
                               300, hdr, cb, (), b"drv2:h1"),)
    t = snp07.Template(
        id=b"tpl-0001", token=b"token-0001-mac", announcement=VERSION1, chain=PARENT, handle=b"drv1:h1", height=120,
        version=0x20000000 | pc.version_field() | pc.auxpow_flag, prev_block=bytes(range(1, 33)), time=1_800_000_000,
        bits=BITS, version_mask=g.version_mask, clean=True, coinbase_head=head, coinbase_middle=middle,
        coinbase_tail=tail, extranonce_size=8, coinbase_branch=(bytes([0xB1]) + bytes(31), bytes([0xB2]) + bytes(31)),
        tree=snp07.AuxTree(1 << h, opts.merkle_nonce, snp02.slot(opts.merkle_nonce, h)), aux=aux,
    )
    t = rebranch(t)
    fees = {PARENT: snp07.ChainFee(opts.ppm_parent, FEE_PARENT)}
    payouts = {PARENT: PAYOUT_PARENT}
    if not opts.no_aux:
        fees[AUX] = snp07.ChainFee(opts.ppm_aux, FEE_AUX)
        payouts[AUX] = PAYOUT_AUX
    accepted = snp07.VersionTerms(VERSION1, PARENT, () if opts.no_aux else (AUX,), fees)
    return Fixture(opts, t, snp07.Terms(accepted=accepted, payouts=payouts))


def record() -> Record:
    return Record(ALGORITHM, secp256k1.xonly_public_key(MINER), ZBit(1), b"\xcd" * 32)


@dataclass(frozen=True)
class Block:
    job: snp07.Job
    coinbase: bytes
    header: bytes
    pow: bytes
    submission: snp07.pb.BlockSubmission


def mine(f: Fixture, extra: bytes = bytes(range(8)), start: int = 0) -> Block:
    """The first nonce from ``start`` whose header clears the parent's bits."""
    j = snp07.new_job(f.template, record())
    cb = j.coinbase(extra)
    mr = j.merkle_root(cb)
    target = snp02.bits_to_target(f.template.bits)
    n = start
    while True:
        hdr = j.header(mr, f.template.version, n)
        h = snp02.parent_hash(ALGORITHM, hdr)
        if int.from_bytes(h, "big") <= target:
            return Block(j, cb, hdr, h, snp07.submission(j, GROUP, cb, hdr))
        n += 1
