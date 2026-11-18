"""P3 R2 SNP-04 (P3F2M-11/12/13, PAR-03): the rig secret without "!", unnamed errors answer ``internal``, leading or
trailing Unicode White_Space refused before forbidden-char (never ``str.isspace``), lone surrogates read as U+FFFD,
and the via-event checks in Go's order. Attack angle: a guest probing the rig secret through the non-critical
spelling learns nothing; a server bug never blames a valid username."""
import pytest

from sharenotelib import snp04
from sharenotelib.snp04 import (CODE_INTERNAL, WHITE_SPACE, BadUsername, RigAuthError, RigNotCriticalError,
                                authorize_error, check_rig, parse_options, parse_username)


def opts(pw):
    return parse_options(pw, (snp04.OPTION_RIG,))


@pytest.mark.parametrize("pw, err", [
    ("!rig=s3cret", None),
    ("rig=s3cret", "rig-auth: not-critical"),  # the right secret, plain: still refused, and says why
    ("rig=wrong", "rig-auth: not-critical"),  # the same answer: the value is never compared
    ("!rig=wrong", "rig-auth"),
    ("!rig=wrong,rig=s3cret", "rig-auth"),
    ("rig=x,!rig=s3cret", None),
    ("", "rig-auth"),
    ("!rig=S3CRET", "rig-auth"),
])
def test_rig_auth(pw, err):
    try:
        check_rig(opts(pw), "s3cret")
        got = None
    except RigAuthError as e:
        got = authorize_error(e)[1]
    assert got == err


def test_not_critical_is_a_rig_auth_error_and_timing_independent_of_value():
    with pytest.raises(RigAuthError):
        check_rig(opts("rig=s3cret"), "s3cret")
    calls = []

    class Spy(str):
        def encode(self, *a, **k):
            calls.append(1)
            return str.encode(self, *a, **k)
    o = opts("rig=s3cret")
    with pytest.raises(RigNotCriticalError):
        check_rig([type(o[0])(o[0].key, Spy(o[0].value), False)], "s3cret")
    assert calls == []  # the plain value is never compared


def test_empty_secret_refuses_everything():
    with pytest.raises(RigAuthError) as e:
        check_rig(opts("!rig="), "")
    assert not isinstance(e.value, RigNotCriticalError)


@pytest.mark.parametrize("err, msg", [
    (BadUsername("length"), "bad-username: length"), (snp04.BadOption("x"), "bad-option"),
    (snp04.Nip05UnresolvedError("x"), "nip05-unresolved"), (TimeoutError("resolver"), CODE_INTERNAL),
    (ValueError("bug"), "internal"), (RigAuthError("x"), "rig-auth"), (RigNotCriticalError("x"), "rig-auth: not-critical"),
])
def test_authorize_error_names(err, msg):
    assert authorize_error(err) == [24, msg, None]
    assert authorize_error(None) is None


@pytest.mark.parametrize("u", ["alice@example.com\n", "\talice@example.com", "rig7 ", "　rig7", "rig7 ",
                               "rig7\x85", "\x0brig7", "rig7\r"])
def test_whitespace_before_forbidden_char(u):
    with pytest.raises(BadUsername) as e:
        parse_username(u)
    assert e.value.why == "whitespace"


@pytest.mark.parametrize("c", ["\x1c", "\x1d", "\x1e", "\x1f"])
def test_isspace_separators_are_not_white_space(c):
    # str.isspace takes U+001C-U+001F; Unicode White_Space does not: they are controls, forbidden-char.
    assert c.isspace() and c not in WHITE_SPACE
    with pytest.raises(BadUsername) as e:
        parse_username("rig7" + c)
    assert e.value.why == "forbidden-char"


def test_white_space_is_the_unicode_property():
    import unicodedata
    for cp in range(0x3001):
        ch = chr(cp)
        # Python has no White_Space property accessor; the set is PropList.txt's 25 code points.
        if ch in WHITE_SPACE:
            assert unicodedata.category(ch) in ("Cc", "Zs", "Zl", "Zp")
    assert len(WHITE_SPACE) == 25


def test_lone_surrogate_reads_as_fffd():
    with pytest.raises(BadUsername) as e:
        parse_username("\ud800")
    assert e.value.why == "rig-name"  # U+FFFD: not ASCII, as go and js read it
    with pytest.raises(BadUsername) as e:
        parse_username("rig\udc00x/w")
    assert e.value.why == "rig-name"


def test_via_check_names_one_check_for_signature_and_identity():
    assert snp04.AnswerCheck.EVENT_SIGNED.value == "event signed by the note's identity"
    assert not hasattr(snp04.AnswerCheck, "EVENT_IDENTITY")
