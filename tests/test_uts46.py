import importlib.util
import pathlib

import pytest

from sharenotelib import _idna2008
from sharenotelib._uts46 import UNICODE_VERSION, HostError, idna2008_excluded, to_ascii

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
    ],
)
def test_refused(host, why):
    with pytest.raises(HostError):
        to_ascii(host)


def test_idna2008_table():
    assert UNICODE_VERSION == "18.0.0"
    assert all(idna2008_excluded(cp) for cp in (0x2603, 0x19DA, 0x5F, 0x20, 0x2600, 0x2613, 0x00))
    assert not any(idna2008_excluded(cp) for cp in (0x61, 0x7A, 0x30, 0x2D, 0xB7, 0xFC, 0x5D0, 0x10FFFF))
    starts, ends = _idna2008.STARTS, _idna2008.ENDS
    assert len(starts) == len(ends)
    assert all(s <= e for s, e in zip(starts, ends))
    assert all(starts[i] > ends[i - 1] + 1 for i in range(1, len(starts)))  # sorted and merged


def test_generator():
    path = pathlib.Path(__file__).parent.parent / "scripts" / "gen_idna2008.py"
    spec = importlib.util.spec_from_file_location("gen_idna2008", path)
    assert spec is not None and spec.loader is not None
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    out = gen.generate(
        "\n".join(
            [
                "# Version: 99.0.0",
                "0000..002C    ; valid      ;      ; NV8    # controls..comma",
                "002D..002E    ; valid                      # hyphen..full stop",
                "002F          ; valid      ;      ; NV8    # solidus",
                "0041          ; mapped     ; 0061          # A",
                "19DA          ; valid      ;      ; XV8    # new tai lue tham digit one",
                "2600..2613    ; valid      ;      ; NV8    # suns",
                "2614..2615    ; valid      ;      ; NV8    # umbrellas",
            ]
        )
    )
    ns: dict = {}
    exec(out, ns)
    assert ns["UNICODE_VERSION"] == "99.0.0"
    assert ns["STARTS"] == (0x0, 0x2F, 0x19DA, 0x2600) and ns["ENDS"] == (0x2C, 0x2F, 0x19DA, 0x2615)
    with pytest.raises(ValueError):
        gen.generate("not a table\n")
