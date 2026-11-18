"""SNP-03 P3 R1 rules (go-sharenote 56c55a2): unknown top-level NspTerms keys ignored and kept, stable reason codes
(usable groups, auto-accept, group-id-taken), an hourly price above 2^64 - 1 unusable, the capability grammar and the
32-name bound, Pay.due of 0, types.error_code — unit and attack tests (the cross-SDK cases are in
tests/vectors/snp03-nsp.json and snp03.json)."""
from __future__ import annotations

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp03, types
from sharenotelib import snp03_terms as T
from sharenotelib.snp03 import AnnouncementError, Destination, Nsp, Pay
from sharenotelib.types.errors import ERROR_CODES, error_code

from conftest import NOW
from test_snp03_nsp import build, content_with, groups, raw

R = snp03.default_reader().registry


def reader(*caps: str) -> snp03.Reader:
    return snp03.Reader(R, caps)


# ------------------------------------------------------------------------------------------------ top-level unknowns


def test_top_level_unknowns_ignored_sorted_and_kept():
    n = Nsp.from_event(raw(content_with(lambda d: d.update(zz={"b": 1, "a": [2]}, aa="x", sla=None))))
    assert n.usable_groups() == ["scrypt-main", "other"]
    assert [u.path for u in n.unknowns] == ["aa", "sla", "zz"]
    assert [u.value for u in n.unknowns] == ['"x"', "null", '{"a":[2],"b":1}']
    assert build().unknowns == ()


def test_lower_camel_top_key_is_an_unknown_never_the_field():
    # requiredCapabilities is not required_capabilities: ignored, so it never makes a group unusable.
    n = Nsp.from_event(raw(content_with(lambda d: d.update(requiredCapabilities=["snp03.x"]))))
    assert n.usable_groups() == ["scrypt-main", "other"] and n.required_capabilities == ()
    assert [u.path for u in n.unknowns] == ["requiredCapabilities"]


@pytest.mark.parametrize("content", ['{"groups":5}', '{"payment":{}}', '{"required_capabilities":"x"}', '{"info":5}'])
def test_known_top_key_of_wrong_type_still_invalid(content):
    with pytest.raises(AnnouncementError):
        Nsp.from_event(raw(content, [["d", "main"]]))


def test_top_level_unknown_never_compared_by_auto_accept():
    old = build()
    new = Nsp.from_event(raw(content_with(lambda d: d.update(sla={"uptime": 99})), at=NOW + 100))
    snp03.auto_accept(old, new, "scrypt-main")


def test_top_unknowns_only_never_a_group():
    with pytest.raises(AnnouncementError, match="one or more groups"):
        Nsp.from_event(raw('{"extra":1}', [["d", "main"]]))


# ------------------------------------------------------------------------------------------------ reason codes


def test_unusable_codes_are_stable_kebab_with_text():
    codes = [snp03.WHY_ABSENT, snp03.WHY_ID_REPEATED, snp03.WHY_MALFORMED, snp03.WHY_ID, snp03.WHY_CAPABILITY,
             snp03.WHY_MODEL, snp03.WHY_PRICING, snp03.WHY_PARENT, snp03.WHY_ALGORITHM, snp03.WHY_AUX,
             snp03.WHY_FEE_ENTRIES, snp03.WHY_PARENT_FEE, snp03.WHY_PPM, snp03.WHY_FEE_SCRIPT, snp03.WHY_PRICE,
             snp03.WHY_PAYMENT, snp03.WHY_NO_ENDPOINT, snp03.WHY_GROUP_ID_TAKEN, snp03.WHY_RECEIPT_KEY_SHARED]
    assert codes == ["absent", "id-repeated", "malformed", "id", "capability", "model", "pricing", "parent",
                     "algorithm", "aux", "fee-entries", "parent-fee", "ppm", "fee-script", "price", "payment",
                     "no-endpoint", "group-id-taken", "receipt-key-shared"]
    assert all(snp03.unusable_text(c) for c in codes) and snp03.unusable_text("nope") == ""


def test_ask_codes_are_stable_kebab_with_text():
    codes = [snp03.ASK_OLD_UNUSABLE, snp03.ASK_REMOVED, snp03.ASK_UNKNOWN, snp03.ASK_UNUSABLE, snp03.ASK_HIGHER_FEE,
             snp03.ASK_PRICING, snp03.ASK_PRICE_UNIT, snp03.ASK_HIGHER_PRICE, snp03.ASK_CHANGED, snp03.ASK_SCRIPT,
             snp03.ASK_ENDPOINTS, snp03.ASK_CAPABILITIES, snp03.ASK_PAYMENT]
    assert codes == ["old-unusable", "removed", "unknown", "unusable", "higher-fee", "pricing", "price-unit",
                     "higher-price", "changed", "script", "endpoints", "capabilities", "payment"]
    assert all(snp03.ask_text(c) for c in codes) and snp03.ask_text("") == ""


def test_unusable_error_carries_code_and_detail():
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[0].update(required_capabilities=["snp03.future"]))))
    with pytest.raises(snp03.UnusableError) as e:
        n.usable("scrypt-main")
    assert (e.value.code, e.value.reason, e.value.detail) == ("capability", "capability", "snp03.future")
    assert "a required capability is unknown" in str(e.value)


def test_fee_script_detail_is_the_types_error_code():
    p2sh = "qRQREREREREREREREREREREREREREYc="
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[0]["service"]["fees"][0]["ppm_fee"].update(script=p2sh))))
    with pytest.raises(snp03.UnusableError) as e:
        n.usable("scrypt-main")
    assert e.value.code == snp03.WHY_FEE_SCRIPT and e.value.detail in ERROR_CODES


def test_group_id_taken_is_an_unusable_error_with_its_code():
    a = build(at=NOW)
    second = build(d="second", at=NOW + 10)
    with pytest.raises(snp03.UnusableError) as e:
        snp03.check_group_id(second, [a], "other")
    assert isinstance(e.value, snp03.GroupIdTakenError)
    assert e.value.code == snp03.WHY_GROUP_ID_TAKEN and e.value.group == "other" and a.address in e.value.detail


def test_ask_error_carries_code():
    old = build()
    new = Nsp.from_event(raw(content_with(lambda d: groups(d).pop(0)), at=NOW + 100))
    with pytest.raises(snp03.AskError) as e:
        snp03.auto_accept(old, new, "scrypt-main")
    assert e.value.code == e.value.reason == snp03.ASK_REMOVED and "group removed" in str(e.value)


# ------------------------------------------------------------------------------------------------ hourly price bound


@pytest.mark.parametrize("value, usable", [("18446744073709551615", True), ("18446744073709551616", False),
                                           ("99999999999999999999999999999999999999", False), ("1", True)])
def test_hourly_price_at_most_2_64_minus_1(value, usable):
    n = Nsp.from_event(raw(content_with(lambda d: groups(d)[0]["service"]["hourly"]["price"].update(value=value))))
    assert n.is_usable("scrypt-main") is usable
    if not usable:
        with pytest.raises(snp03.UnusableError) as e:
            n.usable("scrypt-main")
        assert e.value.code == snp03.WHY_PRICE
    else:
        assert n.usable("scrypt-main").price.value == int(value)


def test_price_raised_past_the_bound_asks_unusable():
    old = build()
    new = Nsp.from_event(raw(content_with(
        lambda d: groups(d)[0]["service"]["hourly"]["price"].update(value=str(2**64))), at=NOW + 100))
    with pytest.raises(snp03.AskError) as e:
        snp03.auto_accept(old, new, "scrypt-main")
    assert e.value.code == snp03.ASK_UNUSABLE


# ------------------------------------------------------------------------------------------------ capabilities


@pytest.mark.parametrize("name", ["snp03.a", "snp07.receipts-v2", "snp99.z" + "9" * 31, "snp00.a-", "snp01.a1-b"])
def test_capability_grammar_ok(name):
    assert snp03.is_capability(name)


@pytest.mark.parametrize("name", [
    "", "snp03.", "snp3.a", "snp003.a", "SNP03.a", "snp03.A", "snp03.1a", "snp03.-a", "snp03.a_b", "snp03.a.b",
    "snp03.a" + "b" * 32, "snp03.a\n", " snp03.a", "snp03.a ", "snp03.а", "snp०३.a", "snp03:a", "x", "v2", 5, None,
    b"snp03.a",
])
def test_capability_grammar_refused(name):
    assert not snp03.is_capability(name)


def test_feature_of_32_chars_is_the_longest():
    assert snp03.is_capability("snp03.a" + "b" * 31) and not snp03.is_capability("snp03.a" + "b" * 32)


def test_reader_never_knows_an_ill_formed_name_even_if_it_lists_it():
    # A reader configured with a bad name (or a peer echoing one) still treats it as unknown.
    for bad in ("v2", "SNP03.x", "snp03.x "):
        n = Nsp.from_event(raw(content_with(lambda d, b=bad: d.update(required_capabilities=[b]))))
        assert n.usable_groups(reader(bad)) == []


def test_required_list_of_32_known_names_ok_33_never():
    names = [f"snp03.c{i}" for i in range(33)]
    ok = Nsp.from_event(raw(content_with(lambda d: d.update(required_capabilities=names[:32]))))
    assert ok.usable_groups(reader(*names)) == ["scrypt-main", "other"]
    over = Nsp.from_event(raw(content_with(lambda d: d.update(required_capabilities=names))))
    assert over.usable_groups(reader(*names)) == []
    with pytest.raises(snp03.UnusableError) as e:
        over.usable("other", reader(*names))
    assert e.value.code == snp03.WHY_CAPABILITY and "33 names" in e.value.detail


def test_group_list_over_32_unusable_and_endpoint_list_over_32_skipped():
    names = [f"snp03.c{i}" for i in range(33)]
    r = reader(*names)
    g = Nsp.from_event(raw(content_with(lambda d: groups(d)[1].update(required_capabilities=names))))
    assert g.usable_groups(r) == ["scrypt-main"]
    e = Nsp.from_event(raw(content_with(
        lambda d: [ep.update(required_capabilities=names) for ep in groups(d)[1]["endpoints"]])))
    with pytest.raises(snp03.UnusableError) as err:
        e.usable("other", r)
    assert err.value.code == snp03.WHY_NO_ENDPOINT


def test_repeated_known_name_counts_toward_the_bound():
    n = Nsp.from_event(raw(content_with(lambda d: d.update(required_capabilities=["snp03.a"] * 33))))
    assert n.usable_groups(reader("snp03.a")) == []


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=48))
def test_property_capability_matches_regex(s):
    import re
    assert snp03.is_capability(s) == (re.fullmatch(r"snp[0-9]{2}\.[a-z][a-z0-9-]{0,31}", s, re.ASCII) is not None)


# ------------------------------------------------------------------------------------------------ number tokens


@settings(max_examples=300, deadline=None)
@given(st.integers(0, 2**32 - 1), st.sampled_from([",", "]", "}", "/", ":", " ", "\t", "\x00", "x", " 1", ",0", "\n"]))
def test_property_a_number_then_junk_never_read(n, junk):
    with pytest.raises(T.TermsError):
        T.strict_decode(T.parse_json(json.dumps({"ppm": f"{n}{junk}"})), T.PpmFee)
    m, _ = T.strict_decode(T.parse_json(json.dumps({"ppm": str(n)})), T.PpmFee)
    assert m.ppm == n


def test_junk_in_min_hours_and_endpoint_numbers_malformed():
    for mut in (lambda d: groups(d)[0]["service"]["hourly"].update(min_hours="24]"),
                lambda d: groups(d)[0]["endpoints"][0].update(priority="0,"),
                lambda d: groups(d)[0]["endpoints"][0].update(weight="1 ")):
        n = Nsp.from_event(raw(content_with(mut)))
        with pytest.raises(snp03.UnusableError) as e:
            n.usable("scrypt-main")
        assert e.value.code == snp03.WHY_MALFORMED


# ------------------------------------------------------------------------------------------------ pay due


@pytest.mark.parametrize("min_, amount, unit", [(None, 0, "msat"), ((1, "msat"), 0, "msat"), ((0, "sat"), 0, "msat"),
                                               ((0, "sat"), 0, "sat"), (None, -1, "sat"), ((5, "USD"), 0, "USD")])
def test_due_of_zero_or_less_is_none(min_, amount, unit):
    p = Pay("lightning", [Destination("lightning", "a@b.example")], min_)
    assert p.due(amount, unit) is snp03.Due.NONE


def test_due_of_one_still_compared():
    p = Pay("lightning", [Destination("lightning", "a@b.example")], (1, "sat"))
    assert p.due(1, "msat") is snp03.Due.CARRY and p.due(1000, "msat") is snp03.Due.PAY
    assert Pay("lightning", [Destination("lightning", "a@b.example")]).due(1, "msat") is snp03.Due.PAY


# ------------------------------------------------------------------------------------------------ types.error_code


def test_error_code_of_every_types_error():
    assert error_code(None) == "" and error_code(ValueError("x")) == ""
    assert error_code(types.HeaderSizeError("x")) == ""  # no stable code
    for cls in (types.MarkerPayloadError, types.AddressTypeError, types.AddressError, types.PayoutScriptError,
                types.AmountMixedError, types.AmountRangeError, types.AmountError, types.ChainIDError,
                types.UnknownChainError, types.GroupRoleError, types.ParentGateError, types.GroupDuplicateError,
                types.GroupNetworkError, types.GroupAlgorithmError, types.ChainIDAliasError,
                types.AuxSeparationError):
        assert error_code(cls("x")) == cls.name and cls.name in ERROR_CODES
    assert len(ERROR_CODES) == 16 == len(set(ERROR_CODES))


def test_error_code_of_a_real_failure():
    fl = R.lookup("flokicoin")
    with pytest.raises(types.TypesError) as e:
        fl.check_payout_script(bytes.fromhex("a914" + "11" * 20 + "87"))  # P2SH
    assert error_code(e.value) in ("payout_script", "address_type")
