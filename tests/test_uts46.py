import importlib.util
import pathlib

import pytest

from sharenotelib import _uts46_table
from sharenotelib._uts46 import (
    DISALLOWED,
    EXCLUDED,
    IGNORED,
    MAPPED,
    UNICODE_VERSION,
    VALID,
    HostError,
    idna2008_excluded,
    lookup,
    to_ascii,
)

L63 = "a" * 63
AT253 = ".".join([L63, L63, L63, "a" * 61])


@pytest.mark.parametrize(
    "host,want",
    [
        ("api.example", "api.example"),
        ("API.Example", "api.example"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("BÜCHER.example", "xn--bcher-kva.example"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("XN--BCHER-KVA.example", "xn--bcher-kva.example"),
        ("faß.de", "xn--fa-hia.de"),  # non-transitional: ß is kept
        ("a．example", "a.example"),  # a full stop that maps to "."
        ("אב.example", "xn--4dbc.example"),
        ("a·b.example", "xn--ab-0ea.example"),  # CONTEXTO rules are not part of the processing
        ("例え.テスト", "xn--r8jz45g.xn--zckzah"),
        ("aẞb.example", "assb.example"),  # Unicode 15.0 maps U+1E9E to "ss" (15.1 and later: to ß)
        (L63 + ".example", L63 + ".example"),
        (AT253, AT253),
    ],
)
def test_accepted(host, want):
    assert to_ascii(host) == want


@pytest.mark.parametrize(
    "host,why",
    [
        ("under_score.example", "UseSTD3ASCIIRules"),
        ("-lead.example", "CheckHyphens: leading hyphen"),
        ("trail-.example", "CheckHyphens: trailing hyphen"),
        ("ab--cd.example", "CheckHyphens: hyphens in positions 3 and 4"),
        ("☃.example", "IDNA2008: U+2603 is NV8"),
        ("xn--n3h.example", "IDNA2008: the A-label of U+2603"),
        ("᧚.example", "IDNA2008: U+19DA is XV8"),
        ("a..b", "VerifyDnsLength: empty label"),
        (".example", "VerifyDnsLength: empty first label"),
        ("api.example.", "VerifyDnsLength: the root label is empty"),
        ("a.example..", "VerifyDnsLength: empty labels at the end"),
        ("", "VerifyDnsLength: empty name"),
        (L63 + "a.example", "VerifyDnsLength: a 64-octet label"),
        (AT253 + "a", "VerifyDnsLength: 254 octets"),
        ("xn--zz.example", "invalid Punycode"),
        ("xn--.example", "empty Punycode"),
        ("xn--abc-.example", "Punycode decoding to ASCII only"),
        ("xn--ü.example", "an xn-- label with non-ASCII"),
        ("xn--wca.example", "an xn-- label of a mapped code point (U+00DC)"),
        ("xn--jm6c.example", "an xn-- label of a mapped code point (U+FB01)"),
        ("a‍b.example", "CheckJoiners"),
        ("0a.א", "CheckBidi: an LTR label starting with a digit in a Bidi domain name"),
        ("́a.example", "a leading combining mark"),
        ("a b.example", "UseSTD3ASCIIRules: space"),
        ("\U0002EBF0.example", "U+2EBF0 is assigned in Unicode 15.1, after the pinned 15.0"),
        ("xn--8g0n.example", "the A-label of U+2EBF0 (15.1)"),
        ("\U000105C0.example", "U+105C0 is assigned in Unicode 16.0"),
        ("xn--4u8c.example", "the A-label of U+105C0 (16.0)"),
        ("xn--ab-54s.example", "an xn-- label of a mapped code point (U+1E9E)"),
        ("a\uFFFDb.example", "U+FFFD is disallowed"),
    ],
)
def test_refused(host, why):
    with pytest.raises(HostError):
        to_ascii(host)


def test_table():
    assert UNICODE_VERSION == "15.0.0"
    want = {
        0x61: VALID, 0x30: VALID, 0x2D: VALID, 0xB7: VALID, 0xFC: VALID, 0x5D0: VALID,
        0xDF: VALID, 0x3C2: VALID, 0x200C: VALID, 0x200D: VALID,  # deviations, kept (non-transitional)
        0x2603: EXCLUDED, 0x19DA: EXCLUDED, 0x2600: EXCLUDED, 0x2613: EXCLUDED,
        0x41: MAPPED, 0x1E9E: MAPPED, 0xFB01: MAPPED, 0xFF0E: MAPPED,
        0xAD: IGNORED, 0xFE0F: IGNORED,
        0x5F: DISALLOWED, 0x20: DISALLOWED, 0x2F: DISALLOWED, 0xA0: DISALLOWED, 0x2474: DISALLOWED,
        0xFFFD: DISALLOWED, 0x2EBF0: DISALLOWED, 0x105C0: DISALLOWED, 0x10FFFF: DISALLOWED,
    }
    for cp, st in want.items():
        assert lookup(cp)[0] == st, hex(cp)
    assert lookup(0x1E9E) == (MAPPED, "ss")
    assert idna2008_excluded(0x2603) and not idna2008_excluded(0x61) and not idna2008_excluded(0x5F)
    t = _uts46_table
    assert len(t.STARTS) == len(t.ENDS) == len(t.STATUS) == len(t.MAPPING)
    assert all(s <= e for s, e in zip(t.STARTS, t.ENDS))
    assert all(t.STARTS[i] > t.ENDS[i - 1] for i in range(1, len(t.STARTS)))


def test_generator():
    path = pathlib.Path(__file__).parent.parent / "scripts" / "gen_uts46_table.py"
    spec = importlib.util.spec_from_file_location("gen_uts46_table", path)
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    out = gen.generate(
        "\n".join(
            [
                "# Version: 99.0.0",
                "0000..002C    ; disallowed_STD3_valid                  # controls..comma",
                "002D..002E    ; valid                                  # hyphen..full stop",
                "0030..0039    ; valid                                  # digits",
                "0041          ; mapped                 ; 0061          # A",
                "00A0          ; disallowed_STD3_mapped ; 0020          # no-break space",
                "00AD          ; ignored                                # soft hyphen",
                "00DF          ; deviation              ; 0073 0073     # sharp s",
                "00E0          ; valid                                  # a with grave",
                "19DA          ; valid                  ;      ; XV8    # new tai lue tham digit one",
                "2600..2613    ; valid                  ;      ; NV8    # suns",
                "2614..2615    ; valid                  ;      ; NV8    # umbrellas",
                "1F100         ; disallowed                             # digit zero full stop",
                "1F101         ; mapped                 ; 0030 002C     # digit zero comma",
                "1F102         ; mapped                 ; 00E9          # (non-ASCII mapping)",
            ]
        )
    )
    ns: dict = {}
    exec(out, ns)
    assert ns["UNICODE_VERSION"] == "99.0.0"
    assert ns["STARTS"] == (0x2D, 0x30, 0x41, 0xAD, 0xDF, 0x19DA, 0x2600, 0x1F101, 0x1F102)
    assert ns["ENDS"] == (0x2E, 0x39, 0x41, 0xAD, 0xE0, 0x19DA, 0x2615, 0x1F101, 0x1F102)
    assert ns["STATUS"] == (1, 1, 3, 4, 1, 2, 2, 3, 3)
    assert ns["MAPPING"] == ("", "", "a", "", "", "", "", "0,", "é")
    for bad in ("not a table\n", "# Version: 1\n0041 ; mapped\n", "# Version: 1\n0041 ; odd\n",
                "# Version: 1\n0042 ; valid\n0041 ; valid\n"):
        with pytest.raises(ValueError):
            gen.generate(bad)
