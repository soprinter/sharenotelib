"""P3 R2 SNP-03 (P3F2E-3, P3F2M-10): the endpoint-url grammar on go-sharenote's ``internal/urlprobes`` spellings
(the cases general URL parsers disagree on, ATT-08), and the one form of every protojson value (ATT-05) as attacks:
a value another SDK would read differently refuses the group or the whole content here."""
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp03
from sharenotelib import snp03_terms as T

# go-sharenote internal/urlprobes.Endpoint(), copied exactly.
PROBES = [
    ("https://nsp1.example.com", True),
    ("https://nsp1.example.com:8443", True),
    ("https://nsp1.example.com:1", True),
    ("https://nsp1.example.com:65535", True),
    ("https://xn--hxajbheg2az3al.example", True),
    ("https://192.0.2.1", True),
    ("https://[2001:db8::1]", True),
    ("https://[2001:db8::1]:8443", True),
    ("https://[::1]", True),
    ("https://nsp1.exаmple.com", False),
    ("https://hé.com", False),
    ("https://[fe80::1%25eth0]", False),
    ("https://[fe80::1%eth0]", False),
    ("https://[2001:DB8::1]", False),
    ("https://[2001:db8:0:0:0:0:0:1]", False),
    ("https://[::ffff:1.2.3.4]", False),
    ("https://[::ffff:102:304]", False),
    ("https://[1.2.3.4]", False),
    ("https://[v1.x]", False),
    ("https://h.com ", False),
    ("https://h.com ", False),
    ("https://nsp1.example.com\u0000", False),
    ("https://h:abc", False),
    ("https://h:-1", False),
    ("https://h:+1", False),
    ("https://h.com:1:2", False),
    ("https://h.com:0", False),
    ("https://h.com:08443", False),
    ("https://h.com:65536", False),
    ("https://h.com:", False),
    ("https://h%41.com", False),
    ("https://h%zz.com", False),
    ("https://h\\x.com", False),
    ("https://h.com\\", False),
    ("https://h.com\u007f", False),
    ("https://h.com%", False),
    ("https://%00", False),
    ("https://h.com:０", False),
    ("https://NSP1.example.com", False),
    ("https://nsp1.example.com.", False),
    ("https://nsp1..example.com", False),
    ("https://-nsp.example.com", False),
    ("https://nsp-.example.com", False),
    ("https://nsp_1.example.com", False),
    ("https://nsp1.example.com/", False),
    ("https://nsp1.example.com/v1", False),
    ("https://nsp1.example.com?x=1", False),
    ("https://nsp1.example.com#a", False),
    ("https://user@nsp1.example.com", False),
    ("http://nsp1.example.com", False),
    ("HTTPS://nsp1.example.com", False),
    ("https://", False),
    ("https://:443", False),
    ("", False),
    # P3R3-PAR-03: a host ending in a number is IPv4 and must be a dotted quad.
    ("https://0.0.0.0", True),
    ("https://255.255.255.255", True),
    ("https://10.0.0.1:8443", True),
    ("https://0x7f.0.0.1", False),
    ("https://2130706433", False),
    ("https://1.2.3", False),
    ("https://01.2.3.4", False),
    ("https://1.2.3.04", False),
    ("https://123", False),
    ("https://example.123", False),
    ("https://999.1.1.1", False),
    ("https://1.2.3.256", False),
    ("https://1.2.3.4.5", False),
    ("https://0x7f000001", False),
    ("https://a.0x", False),
    ("https://a.0xab", False),
    ("https://0xab.example.com", True),
    ("https://123.example.com", True),
    ("https://example.com1", True),
    ("https://example.0xg", True),
    # P3R3-ATT-04: an xn-- label is checked as LDH only; its punycode is not decoded.
    ("https://xn--a.com", True),
    ("https://xn--h-zz.com", True),
    ("https://xn--.com", False),
]


@pytest.mark.parametrize("url, ok", PROBES)
def test_endpoint_url_probes(url, ok):
    assert snp03.is_endpoint_url(url) is ok


def test_probe_count_matches_go():
    assert len(PROBES) == 77


@pytest.mark.parametrize("url, ok", [
    ("https://" + "a" * 63 + ".com", True), ("https://" + "a" * 64 + ".com", False),
    ("https://" + ".".join(["a" * 63] * 3) + "." + "a" * 61, True),  # 253 in all
    ("https://" + ".".join(["a" * 63] * 3) + "." + "a" * 62, False),  # 254
    ("https://[::]", True), ("https://[1::]", True), ("https://[1:0:0:2::3]", True), ("https://[1::2:0:0:3]", True), ("https://[1::2:0:0:0:3]", False),
    ("https://[2001:db8:0:1:1:1:1:1]", True), ("https://[2001:db8::1:1:1:1:1]", False),  # a single 0 group: not ::
    ("https://[2001:db8::1]:0", False), ("https://[2001:db8::1]x", False), ("https://[2001:db8::1", False),
    ("https://[::1]:65535", True), ("https://h.com:99999", False), ("https://1.2.3.4:443", True),
])
def test_endpoint_url_edges(url, ok):
    assert snp03.is_endpoint_url(url) is ok


@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-.:[]/%@?#\\ ABCDEF", max_size=40))
@settings(max_examples=400, deadline=None)
def test_endpoint_url_never_raises_and_accepts_only_the_grammar(rest):
    u = "https://" + rest
    if snp03.is_endpoint_url(u):
        assert not any(c in rest for c in "/%@?#\\ ABCDEF") and rest == rest.strip()


@pytest.mark.parametrize("value", ['"+5000"', '"05000"', '"-0"', '"0x1388"', "-1", '"5000 "', '"5e3"', '"١٢"'])
def test_uint32_other_forms_make_the_group_malformed(value):
    v = T.parse_json('{"ppm":' + value + '}')
    with pytest.raises(T.TermsError):
        T.strict_decode(v, T.PpmFee)


@pytest.mark.parametrize("value", ["5000.0", "5e3", "-0", "1E0", "0.5"])
def test_non_integer_number_anywhere_refuses_the_content(value):
    for text in ('{"ppm":' + value + '}', '{"unknown_key":' + value + '}', '{"a":{"b":[' + value + ']}}'):
        with pytest.raises(T.TermsError, match="integer literal"):
            T.parse_json(text)


@pytest.mark.parametrize("b64", ["AQI", "AQ", "-_8=", "AQID\n", "AQ ==", "AR=="])
def test_bytes_other_forms_malformed(b64):
    with pytest.raises(T.TermsError):
        T.strict_decode(T.parse_json(json.dumps({"script": b64})), T.PpmFee)


def test_enum_number_malformed_string_number_unknown():
    with pytest.raises(T.TermsError):
        T.strict_decode(T.parse_json('{"unit":2}'), T.Amount)
    m, unk = T.strict_decode(T.parse_json('{"unit":"2"}'), T.Amount)
    assert m.unit == 0 and [u.path for u in unk] == ["unit"]
