"""SNP-04 P3 R1 rules (go-sharenote 5d94be0): username refusals name their ``why`` (in the spec's order), ASCII rig
names of 1 to 64, key-looking text refused, ``ln:`` ASCII-lowercased, the rig secret ``!rig=<secret>``
(check_rig, authorize_error), and a pot pays only in sat or msat (pot_msat) — unit and attack tests. The cross-SDK
cases are in tests/vectors/snp04.json."""
from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from sharenotelib import snp04
from sharenotelib.snp01 import ZBit
from sharenotelib.snp04 import BadUsername, Offer

from conftest import ISSUER, NOW
from test_snp04 import BASE, LN, POT_T, RW, ST, offer_ev

NPUB = "npub15exmg83fdryyns49v9d6p4hgzee55mf7d6nwe4hn4jmat8d2jypq0utlvu"
KEYHEX = "a64db41e2968c849c2a5615ba0d6e816734a6d3e6ea6ecd6f3acb7d59daa9102"


def why(s: object) -> str:
    with pytest.raises(BadUsername) as e:
        snp04.parse_username(s)
    assert e.value.code == snp04.CODE_BAD_USERNAME and str(e.value) == "bad-username: " + e.value.why
    return e.value.why


# ------------------------------------------------------------------------------------------------ why codes


@pytest.mark.parametrize("s, want", [
    ("alice@example.com/a/b", "worker"), ("rig/", "worker"), ("rig/" + "w" * 65, "worker"), ("rig/w x", "worker"),
    ("rig/é", "worker"), ("", "length"), ("/w", "length"), ("a" * 321, "length"), ("é" * 161, "length"),
    ("rig\x00", "forbidden-char"), ("rig‮7", "forbidden-char"), ("rig\ud800", "rig-name"),
    ("rig\x85", "whitespace"), ("\trig", "whitespace"), ("rig⁦", "forbidden-char"),
    (" rig", "whitespace"), ("rig ", "whitespace"), ("rig ", "whitespace"), ("　rig", "whitespace"),
    ("rig ", "whitespace"), ("rig ", "whitespace"),
    ("npub1", "key"), ("NPUB1abc", "key"), ("nPuB1x@example.com", "key"), (KEYHEX.upper(), "key"), ("0" * 64, "key"),
    (NPUB[:-1] + "q", "key"),
    ("alice@localhost", "nip05-domain"), ("alice@example.co\u212a", "nip05-domain"), ("a@b@c.com", "nip05-domain"),
    ("alice@", "nip05-domain"),
    ("btc:x", "scheme"), ("LN:alice@example.com", "scheme"), ("rig:7", "scheme"), ("x:" + KEYHEX, "scheme"),
    ("İ:x", "scheme"),
    ("\u212aelvin@example.com", "nip05-local"), ("Émile@example.com", "nip05-local"), ("@example.com", "nip05-local"),
    ("a b@example.com", "nip05-local"),
    ("ln:alice", "ln-address"), ("ln:", "ln-address"), ("ln:alice@localhost", "ln-address"), ("ln:" + NPUB, "ln-address"),
    ("\u212aelvin", "rig-name"), ("ﬁ", "rig-name"), ("my rig 1", "rig-name"), ("rig​7", "rig-name"),
    ("r" * 65, "rig-name"), ("ΑΣ", "rig-name"), ("é" * 160, "rig-name"), ("rig+1", "rig-name"),
])
def test_username_why(s, want):
    assert why(s) == want


def test_the_why_codes():
    assert [snp04.WHY_WORKER, snp04.WHY_LENGTH, snp04.WHY_FORBIDDEN_CHAR, snp04.WHY_WHITESPACE, snp04.WHY_KEY,
            snp04.WHY_NIP05_DOMAIN, snp04.WHY_SCHEME, snp04.WHY_NIP05_LOCAL, snp04.WHY_LN_ADDRESS,
            snp04.WHY_RIG_NAME] == ["worker", "length", "forbidden-char", "whitespace", "key", "nip05-domain",
                                     "scheme", "nip05-local", "ln-address", "rig-name"]


def test_the_first_rule_broken_wins():
    assert why(" npub1x/a/b") == "worker"  # the worker before anything in the identity
    assert why("a" * 321 + "\x00") == "length"  # the length before a forbidden character
    assert why(" rig\x00") == "whitespace"  # white space before a forbidden character (P3R2-UX-L01)
    assert why(" " + KEYHEX) == "whitespace"  # a pasted key: white space, never a rig named " a64d…"


def test_non_text_refused():
    for v in (KEYHEX.encode(), bytearray(b"rig"), None, 7, ["rig"]):
        with pytest.raises(BadUsername):
            snp04.parse_username(v)


# ------------------------------------------------------------------------------------------------ accepted


@pytest.mark.parametrize("s, kind, name", [
    ("Rig_7b", "rig", "Rig_7b"), ("r" * 64, "rig", "r" * 64), ("0" * 63, "rig", "0" * 63), ("-", "rig", "-"),
    ("ln:Alice+Tips@Example.COM", "ln", "alice+tips@example.com"), ("K@EXAMPLE.COM", "nip05", "k@example.com"),
    ("npub", "rig", "npub"), (KEYHEX[:-1] + "G", "rig", KEYHEX[:-1] + "G"),  # 64, not all hex
    ("Kelvin", "rig", "Kelvin"),
])
def test_username_accepted(s, kind, name):
    u = snp04.parse_username(s)
    assert u.kind.value == kind and u.name == name


def test_a_valid_key_is_still_a_key():
    assert snp04.parse_username(NPUB + "/w").key == KEYHEX
    assert snp04.parse_username(KEYHEX).key == KEYHEX


def test_ln_lowered_ascii_only():
    # The Kelvin sign is never lowered to "k": not a Lightning address name.
    assert why("ln:Kelvin@example.com") == "ln-address"
    assert snp04.parse_username("ln:ALICE@EXAMPLE.COM").name == "alice@example.com"


@settings(max_examples=300, deadline=None)
@given(st.text(alphabet="ABCXYZabcxyz019_-", min_size=1, max_size=64))
def test_property_ascii_rig_names_accepted_as_written(s):
    if s.lower().startswith("npub1") or (len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)):
        return
    u = snp04.parse_username(s)
    assert u.kind is snp04.IdentityKind.RIG and u.name == s


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=80))
def test_property_never_raises_anything_but_bad_username(s):
    try:
        u = snp04.parse_username(s)
    except BadUsername as e:
        assert e.why in ("worker", "length", "forbidden-char", "whitespace", "key", "nip05-domain", "scheme",
                         "nip05-local", "ln-address", "nip05-root", "pool-username", "rig-name")
        return
    if u.kind is snp04.IdentityKind.RIG:
        assert u.name is not None and u.name.isascii() and 1 <= len(u.name) <= 64


# ------------------------------------------------------------------------------------------------ rig secret


def test_rig_option_parsed_only_when_known():
    assert snp04.parse_options("x,!rig=s3cret", [snp04.OPTION_RIG]) == [snp04.Option("rig", "s3cret", True)]
    with pytest.raises(snp04.BadOption):
        snp04.parse_options("!rig=s3cret")  # a server that takes no rig names


@pytest.mark.parametrize("pw, secret, ok", [
    ("!rig=s3cret", "s3cret", True), ("x,!rig=s3cret", "s3cret", True), ("rig=s3cret", "s3cret", False),
    ("!rig=s3cre", "s3cret", False), ("!rig=s3cret ", "s3cret", False), ("!rig=S3CRET", "s3cret", False),
    ("!rig=", "", False), ("x", "s3cret", False), ("!rig=s3cret", "", False), ("!rig=a,!rig=s3cret", "s3cret", False),
    ("!rig=s3cret\x00", "s3cret", False), ("!rig=é", "é", False),
])
def test_check_rig(pw, secret, ok):
    opts = snp04.parse_options(pw, [snp04.OPTION_RIG])
    if ok:
        snp04.check_rig(opts, secret)
    else:
        with pytest.raises(snp04.RigAuthError):
            snp04.check_rig(opts, secret)


def test_authorize_error():
    assert snp04.authorize_error(None) is None
    assert snp04.authorize_error(BadUsername("key")) == [24, "bad-username: key", None]
    assert snp04.authorize_error(snp04.BadOption("x")) == [24, "bad-option", None]
    assert snp04.authorize_error(snp04.RigAuthError("x")) == [24, "rig-auth", None]
    assert snp04.authorize_error(snp04.Nip05UnresolvedError("x")) == [24, "nip05-unresolved", None]
    assert snp04.authorize_error(ValueError("x")) == [24, "internal", None]


# ------------------------------------------------------------------------------------------------ pot units


@pytest.mark.parametrize("unit, amount, want", [
    ("sat", 1, 1000), ("msat", 1, 1), ("sat", 0, 0), ("msat", 10**40, 10**40), ("SAT", 1, None), ("Sat", 1, None),
    ("msats", 1, None), ("usd", 1, None), ("", 1, None), ("sat", -1, None), ("sat", True, None), ("sat", 1.0, None),
    ("sat ", 1, None), ("ｓat", 1, None),
])
def test_pot_msat(unit, amount, want):
    assert snp04.pot_msat(unit, amount) == want


@pytest.mark.parametrize("reward, pays", [
    (["reward", "1000", "sat"], True), (["reward", "1000", "msat"], True), (["reward", "1000", "SAT"], False),
    (["reward", "5", "USD"], False), (["reward", "5", "btc"], False),
])
def test_pot_pays_only_in_sat_or_msat(reward, pays):
    o = Offer.from_event(offer_ev(BASE + [POT_T, reward, LN, ST]))
    assert o.pays is pays and not o.per_note
    assert Offer.from_event(o.to_event(ISSUER, NOW)) == o


def test_pot_in_sat_without_lightning_pays_nothing():
    assert not Offer.from_event(offer_ev(BASE + [POT_T, RW, ["method", "bolt12"], ST])).pays
    assert Offer("sha256d", ZBit(8), ("wss://relay.example",)).pays is False
