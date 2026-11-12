"""SNP-05 Telemetry (kind 20500) conformance + unit tests.

Drives the CANONICAL ``telemetry-20500.json`` vector: the self-describing
``rate``/``unit`` sub-field codec, the omit-``rej``-when-zero rule, the
unit-rate-sum == total identity, a colon-safe ``ua:`` value, and the
ignore-unknown (sub-field + top-level tag) forward-compat rule. Plus build /
validate.
"""

from __future__ import annotations

import pytest

from vector_loader import load_vector

from sharenotelib import (
    Kind,
    SharenoteError,
    Telemetry,
    TelemetryTotal,
    TelemetryUnit,
    build_telemetry_tags,
    create_telemetry,
    create_telemetry_unit,
    effective_total_rate,
    parse_telemetry_tags,
    validate_telemetry_event,
)

_TEL = load_vector("telemetry-20500.json")


# --------------------------------------------------------------------------- #
# Vector-driven codec
# --------------------------------------------------------------------------- #
def test_parse_matches_expect() -> None:
    event = _TEL["event"]
    expect = _TEL["expect"]
    assert event["kind"] == 20500 == Kind.TELEMETRY
    assert event["content"] == ""

    tel = parse_telemetry_tags(event["tags"])
    assert tel.version == expect["v"]
    assert tel.algorithm == expect["g"]
    assert tel.total is not None
    assert tel.total.rate == expect["total_rate"]
    assert tel.total.msn == expect["total_msn"]

    assert len(tel.units) == len(expect["units"])
    for got, want in zip(tel.units, expect["units"]):
        for field in ("id", "rate", "msn", "n", "rej", "last", "ua"):
            assert getattr(got, field) == want[field], f"{want['id']}.{field}"


def test_rej_omitted_is_zero() -> None:
    tel = parse_telemetry_tags(_TEL["event"]["tags"])
    unit_02 = next(u for u in tel.units if u.id == "unit-02")
    assert unit_02.rej == ""  # omitted on the wire -> read back as ""
    assert _TEL["expect"]["rej_omitted_is_zero"] is True


def test_unit_rate_sum_equals_total() -> None:
    tel = parse_telemetry_tags(_TEL["event"]["tags"])
    unit_sum = sum(int(u.rate) for u in tel.units if u.rate)
    assert str(unit_sum) == _TEL["expect"]["unit_rate_sum"] == _TEL["expect"]["total_rate"]
    assert effective_total_rate(tel) == int(_TEL["expect"]["effective_total_rate"])


def test_tolerance_ignore_unknown_and_colon_safe_ua() -> None:
    tol = _TEL["tolerance"]
    tel = parse_telemetry_tags(tol["tags"])  # includes a "futuretag" top-level tag
    assert len(tel.units) == 1
    want = tol["expect_units"][0]
    unit = tel.units[0]
    assert unit.id == want["id"]
    assert unit.rate == want["rate"]
    assert unit.ua == want["ua"]  # ua value itself contains a colon
    assert unit.unknown == want["unknown"]  # unknown sub-fields captured, not interpreted


# --------------------------------------------------------------------------- #
# Build round-trip + omit rules
# --------------------------------------------------------------------------- #
def test_build_round_trip() -> None:
    tel = create_telemetry(
        algorithm="sha256d",
        total=TelemetryTotal(rate="480000000000", msn="34z10"),
        units=[
            create_telemetry_unit(
                "unit-01", rate="240000000000", msn="34Z12", n="1842", rej="3",
                last="1743638400", ua="prover/2.0.0",
            ),
            create_telemetry_unit(
                "unit-02", rate="240000000000", msn="34z08", n="1790", rej="0",
                last="1743638399", ua="prover/2.0.0",
            ),
        ],
    )
    tags = build_telemetry_tags(tel)
    # rate total with inline msn.
    assert ["rate", "480000000000", "msn:34z10"] in tags
    # unit-01 carries rej:3; unit-02's zero rej is omitted; msn lowercased on wire.
    unit1 = next(t for t in tags if t[0] == "unit" and t[1] == "unit-01")
    assert "rej:3" in unit1 and "msn:34z12" in unit1
    unit2 = next(t for t in tags if t[0] == "unit" and t[1] == "unit-02")
    assert not any(e.startswith("rej:") for e in unit2)

    reparsed = parse_telemetry_tags(tags)
    assert reparsed.total.rate == "480000000000"
    assert reparsed.units[0].rej == "3"
    assert reparsed.units[1].rej == ""


def test_build_errors() -> None:
    with pytest.raises(SharenoteError):
        build_telemetry_tags(create_telemetry(algorithm=""))  # no algorithm
    with pytest.raises(SharenoteError):
        build_telemetry_tags(create_telemetry(algorithm="sha256d"))  # neither total nor unit
    with pytest.raises(SharenoteError):
        build_telemetry_tags(
            create_telemetry(algorithm="sha256d", units=[TelemetryUnit(id="  ")])
        )


# --------------------------------------------------------------------------- #
# Validation (T3, T5)
# --------------------------------------------------------------------------- #
def test_validate_telemetry_event() -> None:
    validate_telemetry_event(_TEL["event"]["content"], _TEL["event"]["tags"])  # must not raise
    # content must be empty.
    with pytest.raises(SharenoteError):
        validate_telemetry_event("x", _TEL["event"]["tags"])
    # exactly one v and g.
    with pytest.raises(SharenoteError):
        validate_telemetry_event("", [["g", "sha256d"], ["rate", "1"]])
    with pytest.raises(SharenoteError):
        validate_telemetry_event("", [["v", "1"], ["rate", "1"]])
    # at least one of a rate total or a unit.
    with pytest.raises(SharenoteError):
        validate_telemetry_event("", [["v", "1"], ["g", "sha256d"]])
    # a unit MUST carry a non-empty id and a rate: sub-field.
    with pytest.raises(SharenoteError):
        validate_telemetry_event("", [["v", "1"], ["g", "sha256d"], ["unit", "u1"]])
    with pytest.raises(SharenoteError):
        validate_telemetry_event("", [["v", "1"], ["g", "sha256d"], ["unit", "", "rate:1"]])


def test_kind() -> None:
    assert Telemetry.KIND == 20500 == Kind.TELEMETRY
