"""sharenotelib.types — the port of go-sharenote ``types`` (plan-nspd P3.5): every case of the cross-SDK vectors
(tests/vectors-p3/types.json, a copy of go-sharenote types/testdata/vectors/types.json), the Go package's attack
cases, Python-specific attacks (bool/int/float/bytes/str confusion, unicode tricks, huge and negative numbers) and
property tests."""
from __future__ import annotations

import dataclasses
import itertools
import json
import pathlib
import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp02
from sharenotelib import types as T
from sharenotelib.types._codec import (BECH32M_CONST, base58check_decode, base58check_encode, segwit_decode,
                                       segwit_encode)

VEC = json.loads((pathlib.Path(__file__).parent / "vectors-p3" / "types.json").read_text(encoding="utf-8"))
REG = T.default()
MAIN_SIX = [T.FLOKICOIN, T.DOGECOIN, T.PEPECOIN, T.BELLSCOIN, T.TRUMPOW, T.LITECOIN]
HASH = b"\x42" * 20


def chain(id: str) -> T.Chain:
    c = REG.lookup(id)
    assert c is not None, id
    return c


def err_name(f) -> str:
    try:
        f()
    except T.TypesError as e:
        return e.name
    return ""


# ---- vectors ---------------------------------------------------------------------------------------------------


def test_vectors_counts():
    assert {k: len(v) for k, v in VEC.items() if isinstance(v, list)} == {
        "chain_ids": 21, "addresses": 56, "payout_scripts": 12, "amounts": 19, "amount_ops": 15, "groups": 17}


@pytest.mark.parametrize("c", VEC["chain_ids"], ids=lambda c: repr(c["id"]))
def test_vector_chain_id(c):
    assert T.valid_chain_id(c["id"]) is c["valid"]
    assert err_name(lambda: T.parse_chain_id(c["id"])) == ("" if c["valid"] else "chain_id")


@pytest.mark.parametrize("c", VEC["addresses"], ids=lambda c: f"{c['chain']}:{c.get('note', '')}:{c['address']}")
def test_vector_address(c):
    ch = chain(c["chain"])
    got: list = []
    e = err_name(lambda: got.append(ch.parse_address(c["address"])))
    assert e == c.get("error", "")
    if not e:
        assert got[0].hex() == c["script"]
        assert ch.address(got[0]).lower() == c["address"].lower()  # round trip (upper-case P2WPKH reads back lower)
    else:
        assert "script" not in c


@pytest.mark.parametrize("c", VEC["payout_scripts"], ids=lambda c: f"{c['chain']}:{c.get('note', '')}")
def test_vector_payout_script(c):
    ch = chain(c["chain"])
    s = bytes.fromhex(c["script"])
    e = err_name(lambda: ch.check_payout_script(s))
    assert e == c.get("error", "")
    if not e:
        assert ch.address(s) == c["address"]
        assert ch.parse_address(c["address"]) == s


def _amt(v: dict) -> T.Amount:
    return T.parse_amount(v["unit"], v["chain"], v["value"])


@pytest.mark.parametrize("c", VEC["amounts"], ids=lambda c: repr(c["amount"]))
def test_vector_amount(c):
    a = c["amount"]
    got: list = []
    assert err_name(lambda: got.append(T.parse_amount(a["unit"], a["chain"], a["value"]))) == c.get("error", "")
    if got:
        assert got[0].proto() == a


@pytest.mark.parametrize("c", VEC["amount_ops"], ids=lambda c: f"{c['op']}:{c['a']}")
def test_vector_amount_op(c):
    a = _amt(c["a"])
    out: dict = {}

    def run():
        if c["op"] == "add":
            out["result"] = a.add(_amt(c["b"]))
        elif c["op"] == "sub":
            out["result"] = a.sub(_amt(c["b"]))
        elif c["op"] == "cmp":
            out["cmp"] = a.cmp(_amt(c["b"]))
        elif c["op"] == "to_chain_msat":
            out["result"] = a.to_chain_msat()
        elif c["op"] == "floor_sat":
            out["result"], out["remainder"] = a.floor_sat()
        else:
            raise AssertionError(c["op"])

    assert err_name(run) == c.get("error", "")
    for k in ("result", "remainder"):
        assert (out[k].proto() if k in out else None) == c.get(k)
        if k in c:
            _amt(c[k])  # re-parses
    assert out.get("cmp") == c.get("cmp")


@pytest.mark.parametrize("c", VEC["groups"], ids=lambda c: f"{c['parent']}:{c['aux']}:{c['gates']}")
def test_vector_group(c):
    got: list = []
    assert err_name(lambda: got.append(REG.check_group(c["parent"], c["aux"], *c["gates"]))) == c.get("error", "")
    if got:
        assert (got[0].aux_height, got[0].version_mask) == (c["aux_height"], c["version_mask"])
        assert [x.id for x in got[0].aux] == c["aux"]
        assert got[0].algorithm == "scrypt-aux"
    else:
        assert "aux_height" not in c and "version_mask" not in c


# ---- registry --------------------------------------------------------------------------------------------------


def test_registry_builtin():
    ids = [c.id for c in REG.chains()]
    assert ids[0] == T.ZCHAIN and len(ids) == 13 and len(set(ids)) == 13
    z = chain(T.ZCHAIN)
    assert z.aux_chain_id == snp02.CHAIN_ID == 0x534E and z.roles == (T.Role.AUX,)
    assert chain(T.FLOKICOIN).aux_chain_id == 0x21 and chain(T.DOGECOIN).aux_chain_id == 0x62
    assert chain(T.PEPECOIN).aux_chain_id == 0x3F and chain(T.TRUMPOW).aux_chain_id == 0xA8
    assert chain(T.BELLSCOIN).aux_chain_id == 0x10 and chain(T.BELLSCOIN).chain_id_mask == T.BELLS_MASK
    lc = chain(T.LITECOIN)
    assert lc.roles == (T.Role.PARENT,) and lc.parent_gate == "mweb-parent" and lc.required_capabilities == ("mweb",)
    for c in REG.chains():
        assert REG.by_genesis(c.genesis) == (c if c.id != T.ZCHAIN else None)
    assert REG.by_genesis(chain(T.DOGECOIN).genesis, T.BlockRef(1, "00" * 32)) is None
    assert REG.lookup("nope") is None


def test_registry_immutable():
    c = chain(T.FLOKICOIN)
    with pytest.raises(dataclasses.FrozenInstanceError):
        c.name = "x"  # type: ignore[misc]
    assert isinstance(c.roles, tuple) and isinstance(c.subsidy_eras, tuple)
    REG.chains().clear()
    assert len(REG.chains()) == 13


def _crafted(n: int, id: str, aux_id: int, mask: int, network: int = T.Network.MAIN) -> T.Chain:
    return dataclasses.replace(chain(T.DOGECOIN), id=id, name="Crafted " + id, aux_chain_id=aux_id,
                               chain_id_mask=mask, network=network, genesis=f"{0xc0de00 + n:064x}",
                               addresses=T.AddressFormats(100 + n, "", (22,)))


@pytest.mark.parametrize("mut,why", [
    (dict(id="Dogecoin"), "chain id"),
    (dict(name=""), "no name"),
    (dict(block_hash_func=0), "block-hash"),
    (dict(genesis="AB" * 32), "genesis"),
    (dict(fork_block=T.BlockRef(1, "zz")), "fork block"),
    (dict(decimals=6), "decimals"),
    (dict(target_interval=0), "target interval"),
    (dict(roles=()), "no role"),
    (dict(aux_chain_id=0x534E), "z-chain's"),
    (dict(aux_chain_id=0x10000), "does not fit"),
    (dict(chain_id_mask=0), "does not fit"),
    (dict(parent_gate="x"), "parent gate"),
    (dict(id="crafted-regtest"), "does not end"),
    (dict(network=T.Network.REGTEST), "ends with"),
    (dict(network=7), "unknown network"),
    (dict(algorithm="scrypt-aux"), "algorithm"),
    (dict(algorithm="nope"), "algorithm"),
    (dict(roles=(T.Role.AUX, T.Role.AUX)), "role"),
    (dict(roles=(5,)), "role"),
    (dict(roles=(True,)), "role"),  # bool is not a role
    (dict(merge_scheme=0), "AuxPoW merge"),
    (dict(addresses=T.AddressFormats(100, "Bel", ())), "segwit prefix"),
    (dict(addresses=T.AddressFormats(22, "", (22,))), "also a P2SH"),
    (dict(addresses=T.AddressFormats(256, "", ())), "bytes"),
    (dict(subsidy_eras=()), "height 0"),
    (dict(subsidy_eras=(T.SubsidyEra(1, T.EraKind.FIXED, sat=1),)), "height 0"),
    (dict(subsidy_eras=(T.SubsidyEra(0, T.EraKind.FIXED), T.SubsidyEra(0, T.EraKind.FIXED))), "out of order"),
    (dict(subsidy_eras=(T.SubsidyEra(0, T.EraKind.HALVING),)), "interval"),
    (dict(subsidy_eras=(T.SubsidyEra(0, 9),)), "era kind"),
    (dict(aux_chain_id=97.0), "integer"),  # float
    (dict(decimals=True), "integer"),
])
def test_new_registry_refusals(mut, why):
    c = dataclasses.replace(_crafted(1, "crafted", 0x99, T.DOGE_FAMILY_MASK), **mut)
    with pytest.raises(T.RegistryError, match=why):
        T.new_registry(*T.builtin(), c)


def test_new_registry_cross_entry_refusals():
    b = T.builtin()
    with pytest.raises(T.RegistryError, match="twice"):
        T.new_registry(*b, b[1])
    with pytest.raises(T.RegistryError, match="genesis"):
        T.new_registry(*b, dataclasses.replace(_crafted(1, "x", 0x99, T.DOGE_FAMILY_MASK), genesis=b[1].genesis))
    with pytest.raises(T.RegistryError, match="aux chain id"):  # flokicoin's id on another main-net chain
        T.new_registry(*b, _crafted(3, "wide-floki", 0x21, T.FLOKI_MASK))
    with pytest.raises(T.RegistryError, match="P2PKH version"):
        T.new_registry(*b, dataclasses.replace(_crafted(1, "x", 0x99, T.DOGE_FAMILY_MASK),
                                               addresses=T.AddressFormats(30, "", ())))
    with pytest.raises(T.RegistryError, match="segwit prefix"):
        T.new_registry(*b, dataclasses.replace(_crafted(1, "x", 0x99, T.DOGE_FAMILY_MASK),
                                               addresses=T.AddressFormats(101, "ltc", ())))
    with pytest.raises(T.RegistryError, match="not a Chain"):
        T.new_registry(*b, {"id": "x"})  # type: ignore[arg-type]
    # Regtest chains share P2PKH 0x6f and that is allowed; a test-net reuse of dogecoin's aux id registers.
    T.new_registry(*b, _crafted(4, "dogecoin2-testnet", 0x62, T.DOGE_FAMILY_MASK, T.Network.TEST))


def test_subsidy():
    f = chain(T.FLOKICOIN)
    assert f.subsidy(0) == (1000 * T.COIN, True)
    assert f.subsidy(210_000) == (500 * T.COIN, True)
    assert f.subsidy(210_000 * 10) == (21 * T.COIN, True)  # the floor
    assert f.subsidy(210_000 * 64) == (21 * T.COIN, True)
    d = chain(T.DOGECOIN)
    assert d.subsidy(144_999) == (0, False)
    assert d.subsidy(145_000) == (250_000 * T.COIN, True)
    assert d.subsidy(600_000) == (10_000 * T.COIN, True)
    b = chain(T.BELLSCOIN)
    assert b.subsidy(100) == (2 * T.COIN, True) and b.subsidy(101) == (0, False)
    assert b.subsidy(144_000) == (2 * T.COIN, True) and b.subsidy(145_000) == (0, False)
    assert b.subsidy(518_400) == (2 * T.COIN, True)
    assert chain(T.LITECOIN).subsidy(840_000 * 64)[0] == 0


def test_version_fields_and_block_hash():
    f = chain(T.FLOKICOIN)
    assert f.version_field() == 0x21 << 16 and f.read_chain_id(0x21 << 16 | 0x104) == 0x21
    assert f.safe_version_mask() == T.BIP320_VERSION_MASK & ~T.FLOKI_MASK & ~T.AUXPOW_FLAG
    assert len(f.block_hash(bytes(80))) == 32
    with pytest.raises(T.HeaderSizeError):
        f.block_hash(bytes(79))
    with pytest.raises(T.HeaderSizeError):
        f.block_hash("00" * 80)  # type: ignore[arg-type]
    with pytest.raises(T.BlockHashFuncError):
        dataclasses.replace(f, block_hash_func=0).block_hash(bytes(80))


def test_proto():
    m = chain(T.FLOKICOIN).proto()
    assert m["network"] == "NETWORK_MAIN" and m["roles"] == ["ROLE_PARENT", "ROLE_AUX"]
    assert m["aux_chain_id"] == 0x21 and m["addresses"] == {"p2pkh_version": 0x23, "segwit_hrp": "fc"}
    assert m["subsidy"] == [{"halving": {"base_sat": str(1000 * T.COIN), "interval": "210000",
                                         "floor_sat": str(21 * T.COIN)}}]
    z = chain(T.ZCHAIN).proto()
    assert "addresses" not in z and z["aux_chain_id"] == 0x534E and "network" not in z


# ---- attacks (go-sharenote types/attack_test.go) -----------------------------------------------------------------


def test_cross_chain_paste_undetectable():
    addr = base58check_encode(bytes([30]) + HASH)
    assert addr.startswith("D")
    with pytest.raises(T.AddressTypeError, match="P2SH"):
        chain(T.BELLSCOIN).parse_address(addr)
    assert chain(T.DOGECOIN).parse_address(addr) == T.p2pkh_script(HASH)
    main = [chain(i) for i in MAIN_SIX]
    coll = [f"{a.id} P2SH = {b.id} P2PKH ({b.addresses.p2pkh})" for a in main for b in main
            if a.id != b.id and b.addresses.p2pkh in a.addresses.p2sh_versions]
    assert coll == ["bellscoin P2SH = dogecoin P2PKH (30)"]


def test_cross_chain_paste_refused():
    h, p32 = b"\x24" * 20, b"\x24" * 32
    all_ = []
    for id in MAIN_SIX:
        c = chain(id)
        all_.append((id, "p2pkh", base58check_encode(bytes([c.addresses.p2pkh]) + h)))
        all_ += [(id, "p2sh", base58check_encode(bytes([v]) + h)) for v in c.addresses.p2sh_versions]
        if c.addresses.segwit:
            all_ += [(id, k, segwit_encode(c.addresses.segwit_hrp, v, p))
                     for k, v, p in (("p2wpkh", 0, h), ("p2wsh", 0, p32), ("taproot", 1, p32))]
    foreign = [base58check_encode(b"\x00" + h), base58check_encode(b"\x05" + h), segwit_encode("bc", 0, h),
               segwit_encode("tb", 0, h), base58check_encode(b"\x6f" + h)]
    for id in MAIN_SIX:
        c = chain(id)
        for frm, kind, s in all_:
            undetectable = frm == T.BELLSCOIN and kind == "p2sh" and id == T.DOGECOIN
            want = (frm == id and kind in ("p2pkh", "p2wpkh")) or undetectable
            e = err_name(lambda: c.parse_address(s))
            assert (e == "") == want, (id, frm, kind, e)
            assert e in ("", "address", "address_type")
        for s in foreign:
            assert err_name(lambda: c.parse_address(s)) != ""


def test_regtest_paste_undetectable():
    a = base58check_encode(b"\x6f" + HASH)
    for id in (T.FLOKICOIN_REGTEST, T.DOGECOIN_REGTEST, T.PEPECOIN_REGTEST, T.TRUMPOW_REGTEST, T.BELLSCOIN_REGTEST,
               T.LITECOIN_REGTEST):
        assert chain(id).parse_address(a) == T.p2pkh_script(HASH)
    assert chain(T.BELLSCOIN_REGTEST).addresses.segwit_hrp == "bcrt"


def test_script_hash_addresses_refused():
    for id in MAIN_SIX + [T.FLOKICOIN_REGTEST]:
        c = chain(id)
        hrp = c.addresses.segwit_hrp or "fc"
        for v in c.addresses.p2sh_versions:
            assert err_name(lambda: c.parse_address(base58check_encode(bytes([v]) + HASH))) == "address_type"
        if c.addresses.segwit:
            for ver, prog in ((0, b"\x42" * 32), *((v, b"\x42" * 32) for v in range(1, 17))):
                assert err_name(lambda: c.parse_address(segwit_encode(hrp, ver, prog))) == "address_type", (id, ver)
        else:
            assert err_name(lambda: c.parse_address(segwit_encode(hrp, 0, HASH))) == "address_type"
        for s in (b"\xa9\x14" + HASH + b"\x87", b"\x00\x20" + b"\x01" * 32, b"\x51\x20" + b"\x01" * 32,
                  b"\x51\x14" + HASH):
            assert err_name(lambda: c.check_payout_script(s)) == "payout_script"


def test_address_encoding_abuse():
    f = chain(T.FLOKICOIN)
    good = segwit_encode("fc", 0, HASH)
    p2pkh = base58check_encode(bytes([0x23]) + HASH)
    bad = [
        segwit_encode("fc", 0, HASH, BECH32M_CONST),  # bech32m on v0
        segwit_encode("fc", 1, b"\x42" * 32, 1),  # bech32 on v1
        good + "q", good[:-1], " " + good, good + " ", good + "\n", good + "\x00",
        p2pkh.replace(p2pkh[3], "0", 1),
        good.replace("1", "١", 1),  # ARABIC-INDIC DIGIT ONE as separator
        "ｆｃ" + good[2:],  # full-width prefix
        "FC1" + good[3:],  # mixed case
        p2pkh[:-1], p2pkh + "1", "1" + p2pkh, p2pkh.replace(p2pkh[5], "​" + p2pkh[5], 1),
        "‮" + p2pkh, p2pkh.upper() if p2pkh.upper() != p2pkh else p2pkh + "x",
    ]
    for s in bad:
        assert err_name(lambda: f.parse_address(s)) in ("address", "address_type"), repr(s)


def test_marker_in_payout():
    f = chain(T.FLOKICOIN)
    for off in range(0, 17):
        h = bytearray(b"\x01" * 20)
        h[off:off + 4] = snp02.MARKER
        for script in (T.p2pkh_script(bytes(h)), b"\x00\x14" + bytes(h)):
            assert err_name(lambda: f.check_payout_script(script)) == "marker_payload"
            assert err_name(lambda: f.address(script)) == "marker_payload"
        assert err_name(lambda: f.parse_address(base58check_encode(b"\x23" + bytes(h)))) == "marker_payload"
        assert err_name(lambda: f.parse_address(segwit_encode("fc", 0, bytes(h)))) == "marker_payload"
    # Three marker bytes at the end of the hash: the script's fixed bytes follow, no marker in the script.
    h3 = b"\x01" * 17 + snp02.MARKER[:3]
    f.check_payout_script(T.p2pkh_script(h3))
    for s in (b"\x21" + b"\x02" * 33 + b"\xac", bytes.fromhex("6a04fabe6d6d"), T.p2pkh_script(b"\x01" * 20) + b"\x00",
              T.p2pkh_script(b"\x01" * 20)[:24], b"\x76\xa9\x14" + b"\x01" * 20 + b"\x87\xac",
              b"\x00\x15" + b"\x01" * 20):
        assert err_name(lambda: f.check_payout_script(s)) == "payout_script"


def test_amount_attacks():
    for v in ["", "01", "-1", "+1", "1.5", "1e3", " 1", "1 ", "１", "١", "1_000", "0x10", "9" * 41,
              "١", "²"]:
        assert err_name(lambda: T.parse_amount(1, "dogecoin", v)) == "amount", repr(v)
    for unit, ch in [(1, "dogecоin"), (1, ""), (1, "Dogecoin"), (3, "dogecoin"), (0, "dogecoin"),
                     (77, "dogecoin"), (-1, "dogecoin"), (2, "ｄoge")]:
        assert err_name(lambda: T.parse_amount(unit, ch, "1")) == "amount"
    T.parse_amount(1, "notachain", "1")  # grammar-valid ids parse: the caller checks the registry
    top = T.parse_amount(2, "dogecoin", "9" * 40)
    assert err_name(lambda: top.add(T.chain_msat("dogecoin", 1))) == "amount_range"
    big_sat = T.parse_amount(1, "dogecoin", "1" + "0" * 37)
    assert err_name(lambda: big_sat.to_chain_msat()) == "amount_range"
    assert err_name(lambda: T.sat("dogecoin", 1).sub(T.sat("dogecoin", 2))) == "amount_range"
    tags = [T.sat("dogecoin", 1), T.chain_msat("dogecoin", 1), T.sat("dogecoin-regtest", 1), T.lightning_msat(1),
            T.sat("pepecoin", 1)]
    for a, b in itertools.permutations(tags, 2):
        for op in (a.add, a.sub, a.cmp):
            assert err_name(lambda: op(b)) == "amount_mixed"
    assert err_name(lambda: T.lightning_msat(1).floor_sat()) == "amount_mixed"
    assert err_name(lambda: T.lightning_msat(1).to_chain_msat()) == "amount_mixed"


# ---- Python-specific attacks -------------------------------------------------------------------------------------


@pytest.mark.parametrize("v", [True, False, 1.0, 1, b"1", bytearray(b"1"), None, ["1"], 10**40])
def test_amount_value_must_be_str(v):
    assert err_name(lambda: T.parse_amount(1, "dogecoin", v)) == "amount"


@pytest.mark.parametrize("u", [True, False, 1.0, "1", "UNIT_CHAIN_SAT", None, b"\x01"])
def test_amount_unit_must_be_int(u):
    assert err_name(lambda: T.parse_amount(u, "dogecoin", "1")) == "amount"


@pytest.mark.parametrize("ch", [b"dogecoin", None, 1, True, ["dogecoin"]])
def test_amount_chain_must_be_str(ch):
    assert err_name(lambda: T.parse_amount(1, ch, "1")) == "amount"
    assert err_name(lambda: T.parse_amount(3, ch, "1")) == "amount"


def test_amount_constructor_types():
    for v in (True, 1.0, -1.5, "1"):
        with pytest.raises(T.AmountError):
            T.Amount(1, "dogecoin", v)
    for v in (-1, 10**40, 2**200):
        assert err_name(lambda: T.Amount(1, "dogecoin", v)) == "amount_range"
    a = T.Amount(T.Unit.CHAIN_SAT, "dogecoin", 10**40 - 1)
    with pytest.raises(AttributeError):
        a._value = 5  # type: ignore[misc]
    with pytest.raises(T.AmountError):
        a.add(5)  # type: ignore[arg-type]
    with pytest.raises(T.AmountError):
        a.cmp(10**40 - 1)  # type: ignore[arg-type]
    assert a == T.parse_amount(1, "dogecoin", "9" * 40) and hash(a) == hash(T.parse_amount(1, "dogecoin", "9" * 40))
    assert a != T.parse_amount(2, "dogecoin", "9" * 40)
    assert str(T.lightning_msat(42)) == "42 Lightning msat"


@pytest.mark.parametrize("s", [b"flokicoin", bytearray(b"flokicoin"), None, 1, True, ["flokicoin"],
                               "flokicoin\u0000", "flokıcoin", "ᴀ", "ﬂokicoin", "FLOKICOIN".lower().upper()])
def test_chain_id_python_types(s):
    assert not T.valid_chain_id(s)
    with pytest.raises(T.ChainIDError):
        T.parse_chain_id(s)
    assert REG.lookup(s) is None


def test_chain_id_unicode_normalization_not_applied():
    import unicodedata

    for s in ("ｆｌｏｋｉｃｏｉｎ", "ﬂokicoin", "flokicoiń"):
        assert unicodedata.normalize("NFKC", s) != s
        assert not T.valid_chain_id(s)
        with pytest.raises(T.UnknownChainError):
            REG.check_group(s, [])


def test_chain_id_str_subclass():
    class S(str):
        pass

    assert T.parse_chain_id(S("dogecoin")) == "dogecoin" and type(T.parse_chain_id(S("dogecoin"))) is str


def test_address_bytes_vs_str():
    f = chain(T.FLOKICOIN)
    a = f.address(T.p2pkh_script(HASH))
    with pytest.raises(T.AddressError):
        f.parse_address(a.encode())  # type: ignore[arg-type]
    with pytest.raises(T.PayoutScriptError):
        f.check_payout_script(T.p2pkh_script(HASH).hex())  # type: ignore[arg-type]
    with pytest.raises(T.PayoutScriptError):
        f.check_payout_script(list(T.p2pkh_script(HASH)))  # type: ignore[arg-type]
    f.check_payout_script(bytearray(T.p2pkh_script(HASH)))
    f.check_payout_script(memoryview(T.p2pkh_script(HASH)))
    # 90 bytes is the bound, counted in UTF-8 bytes: 45 two-byte characters are 90 bytes, 46 are not.
    assert "characters" not in str(_raises(lambda: f.parse_address("é" * 45)))
    assert "92 characters" in str(_raises(lambda: f.parse_address("é" * 46)))


def _raises(fn) -> Exception:
    try:
        fn()
    except T.TypesError as e:
        return e
    raise AssertionError("no error")


def test_group_python_types():
    with pytest.raises(T.UnknownChainError):
        REG.check_group(b"flokicoin", [])  # type: ignore[arg-type]
    with pytest.raises(T.UnknownChainError):
        REG.check_group("flokicoin", [b"dogecoin"])  # type: ignore[list-item]
    with pytest.raises(T.ParentGateError):
        REG.check_group("litecoin", ["dogecoin"], b"mweb-parent")  # type: ignore[arg-type]
    # aux as a str would be iterated per character: refused as unknown chains, never accepted
    with pytest.raises(T.UnknownChainError):
        REG.check_group("flokicoin", "dogecoin")
    assert REG.check_group("flokicoin", iter(["dogecoin"])).aux[0].id == "dogecoin"


def test_parent_gate_bypass():
    for gates in ([], [""], ["mweb"], ["MWEB-PARENT"], [" mweb-parent"], ["mweb-parent "], ["mweb-parent\x00"],
                  ["mweb_parent"], ["mweb‐parent"]):
        for p in (T.LITECOIN, T.LITECOIN_REGTEST):
            assert err_name(lambda: REG.check_group(p, [], *gates)) == "parent_gate"
    REG.check_group(T.LITECOIN_REGTEST, [T.DOGECOIN_REGTEST], "x", "mweb-parent")
    assert err_name(lambda: REG.check_group(T.DOGECOIN, [], "mweb-parent")) == "group_role"


def test_crafted_aliasing():
    reg = T.new_registry(*T.builtin(), _crafted(1, "alias-floki", 0x61, T.DOGE_FAMILY_MASK),
                         _crafted(2, "alias-bells", 0x0F30, T.DOGE_FAMILY_MASK))
    for parent, aux, reader in [
        (T.FLOKICOIN, ["alias-floki"], "Flokicoin"),
        (T.FLOKICOIN, [T.DOGECOIN, "alias-floki"], "Flokicoin"),
        (T.LITECOIN, ["alias-floki", T.FLOKICOIN], "Flokicoin"),
        (T.FLOKICOIN, ["alias-bells", T.BELLSCOIN], "Bellscoin"),
        (T.FLOKICOIN, [T.BELLSCOIN, T.TRUMPOW, "alias-bells"], "Bellscoin"),
    ]:
        e = _raises(lambda: reg.check_group(parent, aux, "mweb-parent"))
        assert isinstance(e, T.ChainIDAliasError) and f"under {reader}'s" in str(e)


def test_crafted_separation():
    reg = T.new_registry(*T.builtin(), _crafted(1, "h8", 0xE2, T.DOGE_FAMILY_MASK),
                         _crafted(2, "h9", 0x162, T.DOGE_FAMILY_MASK),
                         _crafted(3, "zlow", 0x144E, T.DOGE_FAMILY_MASK),
                         _crafted(4, "dogecoin2-testnet", 0x62, T.DOGE_FAMILY_MASK, T.Network.TEST))
    assert reg.check_group(T.FLOKICOIN, [T.DOGECOIN, "h8"]).aux_height == T.MAX_AUX_HEIGHT == 8
    for aux, names in [([T.DOGECOIN, "h9"], "Crafted h9 collides with Dogecoin"),
                       (["h9", T.DOGECOIN], "Dogecoin collides with Crafted h9"),
                       ([T.PEPECOIN, "zlow"], "Crafted zlow collides with z-chain")]:
        e = _raises(lambda: reg.check_group(T.FLOKICOIN, aux))
        assert isinstance(e, T.AuxSeparationError) and isinstance(e.__cause__, T.SlotsCollideError)
        assert names in str(e)
    assert err_name(lambda: reg.check_group(T.FLOKICOIN, ["dogecoin2-testnet"])) == "group_network"


def test_height_for():
    assert T.height_for([0x534E], 8) == 0
    assert T.height_for([0x534E, 0x62, 0x3F, 0x10, 0xA8], 8) == 4
    with pytest.raises(T.SlotsCollideError) as ei:
        T.height_for([5, 5], 8)
    assert (ei.value.a, ei.value.b) == (5, 5)
    with pytest.raises(T.SlotsCollideError) as ei:
        T.height_for([0x162, 0x62, 0x534E], 8)
    assert (ei.value.a, ei.value.b) == (0x62, 0x162)
    for bad in (-1, 31):
        with pytest.raises(T.TypesError):
            T.height_for([1], bad)
    with pytest.raises(T.TypesError):
        T.height_for([], 8)


def test_group_property():
    auxes = [T.FLOKICOIN, T.DOGECOIN, T.PEPECOIN, T.BELLSCOIN, T.TRUMPOW]
    r = random.Random(1314)
    for parent in (T.FLOKICOIN, T.LITECOIN):
        for bits in range(1 << len(auxes)):
            aux = [a for i, a in enumerate(auxes) if bits >> i & 1 and a != parent]
            g = REG.check_group(parent, aux, "mweb-parent")
            for _ in range(3):
                r.shuffle(aux)
                g2 = REG.check_group(parent, aux, "mweb-parent")
                assert (g2.aux_height, g2.version_mask) == (g.aux_height, g.version_mask)
            assert g.version_mask & ~T.BIP320_VERSION_MASK == 0
            members = (g.parent,) + g.aux
            for m in members:
                assert g.version_mask & (m.chain_id_mask | m.auxpow_flag) == 0
            for _ in range(50):
                roll = r.getrandbits(32) & g.version_mask
                for m in members:
                    if m.has_aux_chain_id:
                        assert m.read_chain_id(m.version_field() | roll) == m.aux_chain_id


# ---- property tests ----------------------------------------------------------------------------------------------

_CHAINS = [c for c in REG.chains() if c.id != T.ZCHAIN]


@settings(max_examples=300, deadline=None)
@given(st.sampled_from(_CHAINS), st.binary(min_size=20, max_size=20), st.booleans())
def test_prop_address_round_trip(c, h, segwit):
    script = b"\x00\x14" + h if segwit else T.p2pkh_script(h)
    try:
        c.check_payout_script(script)
    except T.MarkerPayloadError:
        assert snp02.MARKER in script
        return
    except T.PayoutScriptError:
        assert segwit and not c.addresses.segwit
        return
    a = c.address(script)
    assert c.parse_address(a) == script
    if segwit:
        assert c.parse_address(a.upper()) == script


@settings(max_examples=500, deadline=None)
@given(st.binary(max_size=40))
def test_prop_check_payout_script(s):
    """Any bytes: refused, or exactly P2PKH / P2WPKH without the marker, round-tripping."""
    for c in (chain(T.FLOKICOIN), chain(T.DOGECOIN)):
        try:
            c.check_payout_script(s)
        except T.TypesError as e:
            assert e.name in ("payout_script", "marker_payload")
            continue
        assert len(s) in (25, 22) and snp02.MARKER not in s
        assert c.parse_address(c.address(s)) == s


@settings(max_examples=500, deadline=None)
@given(st.text(max_size=100))
def test_prop_parse_address_never_crashes(s):
    for c in (chain(T.FLOKICOIN), chain(T.DOGECOIN)):
        try:
            script = c.parse_address(s)
        except T.TypesError as e:
            assert e.name in ("address", "address_type", "marker_payload", "payout_script")
        else:
            c.check_payout_script(script)


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=40))
def test_prop_chain_id_grammar(s):
    import re

    want = bool(re.fullmatch(r"[a-z][a-z0-9]*(-[a-z0-9]+)*", s)) and len(s.encode()) <= 32 and s.isascii()
    assert T.valid_chain_id(s) is want


_vals = st.integers(min_value=0, max_value=T.MAX_AMOUNT)


@settings(max_examples=500, deadline=None)
@given(_vals, _vals)
def test_prop_amount_laws(x, y):
    a, b = T.sat("dogecoin", x), T.sat("dogecoin", y)
    assert a.cmp(b) == (x > y) - (x < y)
    if x + y <= T.MAX_AMOUNT:
        s = a.add(b)
        assert s == b.add(a) and s.value == x + y and s.sub(b) == a and s.sub(a) == b
    else:
        assert err_name(lambda: a.add(b)) == "amount_range"
    if x >= y:
        assert a.sub(b).add(b) == a
    else:
        assert err_name(lambda: a.sub(b)) == "amount_range"
    assert T.parse_amount(1, "dogecoin", str(x)) == a


@settings(max_examples=300, deadline=None)
@given(st.integers(min_value=0, max_value=T.MAX_AMOUNT))
def test_prop_floor_sat(v):
    m = T.chain_msat("flokicoin", v)
    s, r = m.floor_sat()
    assert s.value * 1000 + r.value == v and r.value < 1000 and s.unit == T.Unit.CHAIN_SAT
    if s.value * 1000 <= T.MAX_AMOUNT:
        assert s.to_chain_msat().add(r) == m


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=45))
def test_prop_parse_amount_value(s):
    try:
        a = T.parse_amount(1, "dogecoin", s)
    except T.AmountError:
        assert not (s.isascii() and s.isdigit() and (s == "0" or s[0] != "0") and len(s) <= 40)
    else:
        assert str(a.value) == s


@settings(max_examples=300, deadline=None)
@given(st.lists(st.integers(min_value=0, max_value=0xFFFF), min_size=1, max_size=8, unique=True))
def test_prop_height_for(ids):
    try:
        h = T.height_for(ids, 8)
    except T.SlotsCollideError as e:
        assert e.a & 0xFF == e.b & 0xFF and e.a < e.b
        return
    m = (1 << h) - 1
    assert len({x & m for x in ids}) == len(ids)
    if h:
        m2 = (1 << (h - 1)) - 1
        assert len({x & m2 for x in ids}) < len(ids)


def test_codec_vectors_bip173_350():
    # BIP173/BIP350 reference addresses.
    assert segwit_decode("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4") == (
        "bc", 0, bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"))
    assert segwit_decode("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y")[1] == 1
    for bad in ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",  # bech32m on v0
                "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  # bech32 on v1+
                "bc1gmk9yu"):
        with pytest.raises(ValueError):
            segwit_decode(bad)
    assert base58check_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")[0] == 0
    with pytest.raises(ValueError):
        base58check_decode("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")
