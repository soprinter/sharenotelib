"""P3 R3 rules, Python side (P3F3-1…9): receipts that bind the submission, block reports that re-run the NSP's check,
withheld backed only on the NSP's tip, claims of a newer version, the error codes, credits (the 400-day hash memory,
the excess of an unmappable payment, MON-06's u64 inputs), strict reading (UTF-8, the value budget, object entry
points), numeric endpoint hosts, status tags without a value and pool usernames — each with its attack cases."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import snp07fx as F
from sharenotelib import _strictjson as sj
from sharenotelib import nostr, secp256k1, snp03, snp04, snp07, snp08
from sharenotelib.errors import SharenoteError
from sharenotelib.nostr import Event, EventError
from sharenotelib.snp07 import pb
from test_snp07_receipts import KEYS, _report, body, signed

from conftest import ALICE, NOW

# ------------------------------------------------------------------------------------------------ false refusals


def _false_refusal(edit_report=None, reason="coinbase-mismatch", sub_edit=None, tpl_edit=None):
    """A false-refusal report over a real mined block whose parent the receipt refused with ``reason``; the receipt
    binds the template (template_digest) and the submission bytes (submission_digest)."""
    fx = F.new()
    blk = F.mine(fx)
    m = pb.BlockSubmission()
    m.CopyFrom(blk.submission)
    raw = m.SerializeToString(deterministic=True)
    _, cl = snp07.cleared(fx.template, F.ALGORITHM, blk.header)
    b = body(template_id=m.template_id, token_digest=hashlib.sha256(m.token).digest(), group=m.group,
             template_digest=snp07.template_digest_of(fx.template), submission_digest=hashlib.sha256(raw).digest())
    del b.chains[:]
    for c in cl:
        refused = c.chain == F.PARENT
        b.chains.append(pb.ChainResult(chain=c.chain, block=c.block, height=c.height,
                                       state=pb.STATE_REJECTED if refused else pb.STATE_PENDING,
                                       reason=reason if refused else "", tip_height=c.height - 1))
    r = signed(b)
    ct = snp07.checked_template_of(fx.template)
    if tpl_edit:
        tpl_edit(ct)
    if sub_edit:
        sub = pb.BlockSubmission()
        sub.CopyFrom(m)
        sub_edit(sub)
        raw = sub.SerializeToString(deterministic=True)
    auxpow = blk.job.aux_pow(F.AUX, blk.coinbase, blk.header)
    rep = pb.BlockReport(receipt=r, parent=pb.ChainHeader(chain=F.PARENT, header=blk.header),
                         aux=[pb.ChainHeader(chain=F.AUX, header=fx.template.aux[0].header, auxpow=auxpow)],
                         template=ct, submission=raw)
    if edit_report:
        edit_report(rep)
    pub = secp256k1.xonly_public_key(F.MINER).hex()
    ev = snp07.new_block_report_of(rep, {F.PARENT: "false-refusal"}, 1_800_000_100, pub)
    return nostr.sign_event(F.MINER, snp07.KIND_BLOCK_REPORT, ev.tags, ev.content, ev.created_at, aux=bytes(32))


def _why(ev):
    try:
        snp07.verify_block_report(ev, KEYS)
    except snp07.Snp07Error as e:
        return e.name
    return None


def test_false_refusal_disproved_by_the_bound_bytes():
    """A refusal the NSP's own check, re-run on the very bytes the receipt binds, does not reproduce: backed."""
    for reason in ("coinbase-mismatch", "block-malformed"):
        r = snp07.verify_block_report(_false_refusal(reason=reason), KEYS)
        assert [(c.chain, c.claim) for c in r.claims] == [(F.PARENT, "false-refusal")]


@pytest.mark.parametrize("label, kw", [
    # Attack (P3F3-1): other bytes than the NSP received — a digest that does not match.
    ("submission swapped", dict(sub_edit=lambda s: setattr(s, "zchain_leaf", b"\x01" * 32))),
    ("no submission", dict(edit_report=lambda r: r.ClearField("submission"))),
    ("no template", dict(edit_report=lambda r: r.ClearField("template"))),
    # Attack (P3F3REP-1): a template other than the one the receipt's template_digest names (aux part included).
    ("template time", dict(tpl_edit=lambda t: setattr(t, "time", t.time + 1))),
    ("template aux coinbase", dict(tpl_edit=lambda t: setattr(t.aux[0], "coinbase", t.aux[0].coinbase + b"\x00"))),
    ("template aux dropped", dict(tpl_edit=lambda t: t.ClearField("aux"))),
    # A report parent header other than the submission's.
    ("parent header", dict(edit_report=lambda r: setattr(r.parent, "header", bytes(80)))),
    # A v1 reason that is not a refusal of the submission (untracked is not disprovable); a refusal code that is no
    # reason (template-unknown) has no v1 receipt at all (P3F5-9: test_v1_receipt_values).
    ("not a refusal reason", dict(reason="untracked")),
])
def test_false_refusal_not_backed(label, kw):
    assert _why(_false_refusal(**kw)) in ("report-claim", "report"), label


def test_false_refusal_honest_refusal_of_a_broken_submission():
    """Attack (P3F3-1): the client earns an honest coinbase-mismatch with a broken submission whose digest the receipt
    signs; the re-run reproduces the refusal, so the claim is not backed — and sending the right bytes later holds no
    evidence (their digest is not the receipt's)."""
    def broken(s):
        s.coinbase = s.coinbase[:-1] + bytes([s.coinbase[-1] ^ 1])

    fx = F.new()
    blk = F.mine(fx)
    bad = pb.BlockSubmission()
    bad.CopyFrom(blk.submission)
    broken(bad)
    raw_bad = bad.SerializeToString(deterministic=True)
    ev = _false_refusal(edit_report=lambda r: (
        setattr(r, "submission", raw_bad),
        setattr(r.receipt.body, "submission_digest", hashlib.sha256(raw_bad).digest()),
        setattr(r.receipt, "sig", snp07.sign_receipt(r.receipt.body, F.key("receipt key"), aux=bytes(32)).sig)))
    assert _why(ev) == "report-claim"


def test_refusal_disproved_unit():
    fx = F.new()
    blk = F.mine(fx)
    raw = blk.submission.SerializeToString(deterministic=True)
    _, cl = snp07.cleared(fx.template, F.ALGORITHM, blk.header)
    c = next(x for x in cl if x.chain == F.PARENT)
    b = pb.ReceiptBody(template_id=blk.submission.template_id, group=blk.submission.group,
                       token_digest=hashlib.sha256(blk.submission.token).digest(),
                       template_digest=snp07.template_digest_of(fx.template),
                       submission_digest=hashlib.sha256(raw).digest())
    cr = pb.ChainResult(chain=F.PARENT, block=c.block, height=c.height, reason="coinbase-mismatch")
    rep = pb.BlockReport(receipt=pb.SubmitReceipt(body=b), parent=pb.ChainHeader(chain=F.PARENT, header=blk.header),
                         template=snp07.checked_template_of(fx.template), submission=raw)
    assert snp07.refusal_disproved(rep, cr, F.ALGORITHM)
    # the receipt's block or height not the re-run's: not disproved
    for edit in (lambda x: setattr(x, "block", bytes(32)), lambda x: setattr(x, "height", x.height + 1)):
        other = pb.ChainResult()
        other.CopyFrom(cr)
        edit(other)
        assert not snp07.refusal_disproved(rep, other, F.ALGORITHM)
    # a submission past 64 KiB, or bytes that do not parse
    for sub in (raw + bytes(snp07.MAX_SUBMISSION), b"\xff\xff\xff"):
        r2 = pb.BlockReport()
        r2.CopyFrom(rep)
        r2.submission = sub
        r2.receipt.body.submission_digest = hashlib.sha256(sub).digest()
        assert not snp07.refusal_disproved(r2, cr, F.ALGORITHM)
    # the token, group or template id the receipt signed not the submission's
    for field, val in (("token_digest", bytes(32)), ("group", "other"), ("template_id", b"x")):
        r3 = pb.BlockReport()
        r3.CopyFrom(rep)
        setattr(r3.receipt.body, field, val)
        assert not snp07.refusal_disproved(r3, cr, F.ALGORITHM)


def test_report_submission_bound_is_a_cheap_check():
    """LAT-03: a submission past 64 KiB is refused before any signature or hash — even on an unsigned event."""
    ev = _false_refusal(edit_report=lambda r: setattr(r, "submission", bytes(snp07.MAX_SUBMISSION + 1)))
    forged = Event(ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content, ev.id, "00" * 64)
    with pytest.raises(snp07.ReportError, match="submission past"):
        snp07.verify_block_report(forged, KEYS)


# ------------------------------------------------------------------------------------------------ withheld


def _withheld(edit):
    fx = F.new()
    blk = F.mine(fx)
    _, cl = snp07.cleared(fx.template, F.ALGORITHM, blk.header)
    b = body()
    del b.chains[:]
    for c in cl:
        cr = pb.ChainResult(chain=c.chain, block=c.block, height=c.height, state=pb.STATE_PENDING, delivered=True,
                            tip_height=c.height - 1)
        edit(cr)
        b.chains.append(cr)
    return _report("withheld", receipt=signed(b))


@pytest.mark.parametrize("label, edit, why", [
    ("pending", lambda c: None, None),
    ("pending, not delivered", lambda c: setattr(c, "delivered", False), None),
    ("accepted", lambda c: setattr(c, "state", pb.STATE_ACCEPTED), None),
    # Attack (P3F3-2, P3F3REP-2): an answer that shows the block lost or late never backs withheld.
    ("stale", lambda c: setattr(c, "state", pb.STATE_STALE), "report-claim"),
    ("rejected", lambda c: setattr(c, "state", pb.STATE_REJECTED), "report-claim"),
    ("orphaned", lambda c: setattr(c, "state", pb.STATE_ORPHANED), "report-claim"),
    ("matured", lambda c: setattr(c, "state", pb.STATE_MATURED), "report-claim"),
    ("accepted, untracked", lambda c: (setattr(c, "state", pb.STATE_ACCEPTED), setattr(c, "reason", "untracked")),
     "report-claim"),
    ("tip at the height", lambda c: setattr(c, "tip_height", c.height), "report-claim"),
    ("tip two behind", lambda c: setattr(c, "tip_height", c.height - 2), "report-claim"),
])
def test_withheld_backed_only_on_the_tip(label, edit, why):
    assert _why(_withheld(edit)) == why, label


# ------------------------------------------------------------------------------------------------ claims


def _claims_report(claims, delivered=True):
    def mutate(tags, content):
        return [t for t in tags if t[0] != "claim"] + [["claim", *c] for c in claims], content
    return _report(mutate=mutate, delivered=delivered)


def test_unknown_claims_listed_never_counted():
    """P3F3-9: a claim value of a newer version is shown, never counted; the report stays valid on a known one."""
    r = snp07.verify_block_report(_claims_report([(F.PARENT, "withheld"), (F.AUX, "censored")], delivered=False), KEYS)
    assert [(c.chain, c.claim) for c in r.claims] == [(F.PARENT, "withheld")]
    assert [(c.chain, c.claim) for c in r.unknown] == [(F.AUX, "censored")]
    # the withheld claim stays unconfirmed (no later receipt), the unknown one is never judged
    j = snp07.judge([r], lambda ch, blk: snp07.Landed.NO)
    assert j.against(r.announcer) == 0 and len(j) == 1
    assert j.count(r.announcer, snp07.Standing.UNCONFIRMED) == 1


@pytest.mark.parametrize("claims, why", [
    # every claim unknown: unknown-version (claim-version), not a broken report
    ([(F.PARENT, "censored")], "claim-version"),
    ([(F.PARENT, "censored"), (F.AUX, "x")], "claim-version"),
    # Attack: an unknown claim still names a chain of the receipt, once, with three elements
    ([(F.PARENT, "withheld"), ("bitcoin", "censored")], "report"),
    ([(F.PARENT, "withheld"), (F.PARENT, "censored")], "report"),
    ([(F.PARENT, "censored"), (F.PARENT, "withheld")], "report"),
    ([(F.PARENT,)], "report"),
])
def test_claim_shapes(claims, why):
    ev = _claims_report(claims)
    with pytest.raises(snp07.ReportError) as e:
        snp07.verify_block_report(ev, KEYS)
    assert e.value.name == why
    assert isinstance(e.value, snp07.ClaimVersionError) is (why == "claim-version")


def test_report_code_precedence():
    """SNP-07 §Error codes: a report error naming a receipt problem has the receipt's code (receipt-* first)."""
    with pytest.raises(snp07.ReportError) as e:
        snp07.verify_block_report(_report("withheld"), [])  # no announced key: receipt-key
    assert e.value.name == "receipt-key"
    tagged = _report("withheld", mutate=lambda tags, c: (tags, c.replace('"receipt":{', '"receipt":{"tag":"snp07-receipt-v9",', 1)))
    with pytest.raises(snp07.ReportError) as e:
        snp07.verify_block_report(tagged, KEYS)
    assert e.value.name == "receipt-version" and isinstance(e.value, snp07.ReceiptVersionError)


# ------------------------------------------------------------------------------------------------ error codes


SNP07_CODES = {
    "transfer-request", "transfer-time",  # V1-XFER
    "repeat", "heartbeat", "stream-silent", "stream-owed", "tip-age", "status-other", "status-time", "payment-other",  # SPEC-1
    "stream-unproven", "template-late",  # SPEC1F1, SPEC1F2
    "row-claim",  # H5-EV-1
    "jcs-number",  # H5S5F1
    "id", "token", "prev-block", "branch-hash", "branch-length", "extranonce-size", "aux-header", "no-tree",
    "chain-name", "aux-duplicate", "too-many", "no-target", "coinbase", "coinbase-shape",
    "height-push", "commit-place", "extranonce-place", "script-sig", "unknown-case", "unknown-base", "unknown-ref",
    "first-not-full", "delta-chain", "stream-chains", "features", "marker", "marker-edge", "tree-size", "slot",
    "aux-slot", "aux-branch", "version", "parent-chain", "aux-chain", "fee-terms", "no-payout", "group", "value",
    "no-outputs", "payee", "fee", "fee-script", "extra-output", "zero-output", "under-claimed", "aux-scheme",
    "aux-merkle", "mask", "stale", "height", "event-shape", "version-mask", "aux-root-marker", "extranonce-marker",
    "bits-target", "receipt-shape", "receipt-sig", "receipt-key", "receipt-version", "receipt-other", "receipt-time",
    "false-refusal", "checked-template", "claim-version", "report-claim", "report", "key-quota", "nearly-full",
    "unmappable", "overflow", "duplicate", "payment-horizon", "received", "adjust-body", "adjust-event",
    "adjust-signer", "access-zap", "time-roll", "delta-parent", "cap-range",  # P3F4S7-5
}


def _error_classes(base):
    out = set()
    for c in base.__subclasses__():
        out.add(c)
        out |= _error_classes(c)
    return out


def test_every_snp07_error_has_a_stable_code():
    """P3F3-8: every error the package raises names a code of SNP-07 §Error codes ("other" only for the few Go
    returns no code for either)."""
    other = {"ReplayedError", "SubmissionFormError", "ReplayCacheFullError", "NotRefusalError",
             "CheckError", "GroupCheckError", "Snp07Error", "DeliveryError", "_ReportReceiptError",
             "NotTemplateError", "StaleStreamError", "RowError"}
    for cls in _error_classes(snp07.Snp07Error):
        if cls.__name__ in other:
            continue
        assert cls.name in SNP07_CODES, cls.__name__
    assert snp07.KeyQuotaError("k").name == "key-quota" and snp07.MemoryNearlyFullError("k").name == "nearly-full"
    assert snp07.VersionMaskError("x").name == "version-mask" and snp07.EventShapeError("x").name == "event-shape"
    assert snp07.CheckedTemplateError("x").name == "checked-template"


# ------------------------------------------------------------------------------------------------ features


@pytest.mark.parametrize("header, want", [
    ("x," * 32 + "snp07.a", []),
    ("snp07.a," * 31 + "snp07.b", ["snp07.a", "snp07.b"]),
    ("," * 31 + "snp07.a,snp07.b", ["snp07.a"]),
    (",".join(f"snp07.f{i}" for i in range(40)), [f"snp07.f{i}" for i in range(32)]),
])
def test_features_header_reads_32_raw_elements(header, want):
    """Attack (P3F3-9): padding the header with junk or repeats never pushes a name past what the signed list reads."""
    assert snp07.parse_features(header) == want


def test_features_header_bounded_work():
    """A huge header costs one bounded split, not a walk of every element."""
    big = "x," * 1_000_000
    t = time.perf_counter()
    assert snp07.parse_features(big) == []
    assert time.perf_counter() - t < 0.5


# ------------------------------------------------------------------------------------------------ credits


V1 = "1" * 64


def _book(price=50_000):
    return snp07.Book((snp07.Version(V1, NOW - 100, NOW - 100, True, price, 1),))


BOOK = _book()
CAP = 31 * 86400


def _pay(h, msat=50_000, settled=NOW, version=V1, received=None):
    return snp07.Payment(bytes([h]) * 32, msat, settled, version, received if received is not None else msat, order=b"\x0f" * 16)


@pytest.mark.parametrize("price", [-1, -50_000, 1 << 64, (1 << 64) + 50_000])
def test_credit_price_outside_u64_is_overflow(price):
    """Attack (P3R3-MON-06): a price no uint64 holds — a negative one included — never credits negative seconds."""
    book = _book(price)
    acc = snp07.Account()
    o = snp07.credit(acc, _pay(1), book, NOW, CAP)
    assert snp07.err_name(o.error) == "overflow" and o.account == acc and o.seconds == 0


@pytest.mark.parametrize("field, value", [("carry", -1), ("carry", 1 << 64), ("credit_seq", -1),
                                          ("credit_seq", 1 << 64)])
def test_credit_account_inputs_outside_u64_are_overflow(field, value):
    acc = snp07.Account(**{field: value})
    o = snp07.credit(acc, _pay(1), BOOK, NOW, CAP)
    assert snp07.err_name(o.error) == "overflow" and getattr(o.account, field) == value and o.account.payments == []


def test_credit_unmappable_keeps_its_excess_and_its_hash():
    """P3F3-6: an unmappable payment's overpayment is held overpaid (unlisted: no price), and the returned account,
    holding the hash, must be stored — the same payment again is a duplicate."""
    o = snp07.credit(snp07.Account(), _pay(1, version="nope", received=150_000), BOOK, NOW, CAP)
    assert snp07.err_name(o.error) == "unmappable" and o.held is not None and o.held.whole
    assert o.excess is not None and (o.excess.reason, o.excess.msat, o.excess.listed) == (
        pb.HELD_REASON_OVERPAID, 100_000, False)
    again = snp07.credit(o.account, _pay(1, version="nope", received=150_000), BOOK, NOW + 1, CAP)
    assert snp07.err_name(again.error) == "duplicate"


def test_credit_hash_memory_outlives_a_raised_cap():
    """Attack (P3F3-6, P3F3M-4): a payment credited under a 31-day cap and re-delivered 36 days later under a 60-day
    cap is refused duplicate — the memory is 400 days, never the cap of the day."""
    o = snp07.credit(snp07.Account(), _pay(1), BOOK, NOW, CAP)
    assert o.error is None
    later = NOW + 36 * 86400
    o2 = snp07.credit(o.account, _pay(2, settled=later), BOOK, later, CAP)  # prunes under the fixed horizon
    again = snp07.credit(o2.account, _pay(1), BOOK, later, 60 * 86400)
    assert snp07.err_name(again.error) == "duplicate"


# ------------------------------------------------------------------------------------------------ strict reading


def test_value_budget_exact():
    """P3F3-7: 65 536 values read, the 65 537th refused; keys are not values."""
    ok = "[" + ",".join(["0"] * (sj.MAX_VALUES - 1)) + "]"
    assert len(sj.parse(ok)) == sj.MAX_VALUES - 1
    with pytest.raises(sj.StrictJSONError, match="values"):
        sj.parse("[" + ",".join(["0"] * sj.MAX_VALUES) + "]")
    keys = "{" + ",".join(f'"k{i}":0' for i in range(sj.MAX_VALUES - 1)) + "}"
    assert len(sj.parse(keys).keys) == sj.MAX_VALUES - 1  # 1 object + 65 535 values


def test_value_budget_bounds_an_event():
    """Attack (LAT-01): an event of 65 537 empty tags is malformed, read in bounded time."""
    pub = secp256k1.xonly_public_key(ALICE).hex()
    text = json.dumps({"pubkey": pub, "created_at": NOW, "kind": 1, "tags": [[]] * 65_529, "content": "",
                       "id": "00" * 32, "sig": "00" * 64})
    t = time.perf_counter()
    with pytest.raises(nostr.MalformedEventError):
        nostr.read_event(text)
    assert time.perf_counter() - t < 2


@pytest.mark.parametrize("raw", [b"\xe2\x82", b"\x80", b"\xf0\x9f\x98", b"\xed\xa0\x80", b"\xc0\xaf", b"\xff"])
def test_event_text_with_invalid_utf8_is_malformed(raw):
    """Attack (P3F3-4): two byte strings that differ only in invalid UTF-8 never read as one event (no U+FFFD)."""
    ev = nostr.sign_event(ALICE, 1, [["d", "ask"]], "x", NOW)
    text = ev.to_json().encode().replace(b'"ask"', b'"ask' + raw + b'"')
    with pytest.raises(nostr.MalformedEventError):
        nostr.read_event(text)
    with pytest.raises(EventError):
        Event.from_json(text)


@pytest.mark.parametrize("text", [
    '{"id":"%(id)s","pubkey":"%(pk)s","created_at":1,"kind":1,"tags":[],"content":"a","content":"b"}',
    '{"id":"%(id)s","pubkey":"%(pk)s","created_at":1,"kind":1,"tags":[],"content":"a","Content":"b"}',
    '{"id":"%(id)s","pubkey":"%(pk)s","created_at":1,"kind":1.0,"tags":[],"content":"a"}',
    '{"id":"%(id)s","pubkey":"%(pk)s","created_at":1,"kind":70000,"tags":[],"content":"a"}',
])
def test_from_json_is_the_strict_reader(text):
    """P3R3-ATT-03: Event.from_json reads as read_event does: duplicate or case-variant keys, a non-integer or
    out-of-range kind are malformed, never a lenient "last key wins"."""
    with pytest.raises(nostr.MalformedEventError):
        Event.from_json(text % {"id": "ab" * 32, "pk": "cd" * 32})


@pytest.mark.parametrize("edit", [
    lambda d: d.update(relay="wss://r"), lambda d: d.update(ID=d["id"]), lambda d: d.update(kind=65536),
    lambda d: d.update(kind=1 << 31), lambda d: d.update(content=1), lambda d: d.update(tags=[[1]]),
    lambda d: d.pop("tags"), lambda d: d.update(content="a\ud800"), lambda d: d.update(tags=[["t", "\udfff"]]),
    lambda d: d.update(kind=True),
])
def test_from_dict_refuses_what_no_strict_text_gives(edit):
    """P3F3-4: the object entry point refuses a key outside the seven, kind > 65535, a wrong type and a string that is
    not UTF-8."""
    d = nostr.sign_event(ALICE, 1, [["t", "x"]], "fee", NOW).to_dict()
    edit(d)
    with pytest.raises(EventError):
        Event.from_dict(d)


def test_verify_event_refuses_kind_and_non_utf8():
    ok = nostr.sign_event(ALICE, 65535, [], "", NOW)
    assert nostr.verify_event(ok)
    for kind in (65536, 70000, -1):
        ev = nostr.sign_event(ALICE, kind, [], "", NOW) if kind >= 0 else Event(ok.pubkey, NOW, -1, (), "", ok.id,
                                                                                ok.sig)
        assert not nostr.verify_event(ev)
    no_sig = Event(ok.pubkey, ok.created_at, ok.kind, ok.tags, ok.content, ok.id, None)
    assert not nostr.verify_event(no_sig)


# ------------------------------------------------------------------------------------------------ endpoint hosts


@settings(max_examples=500, deadline=None)
@given(st.lists(st.one_of(st.integers(0, 999).map(str), st.sampled_from(["0x7f", "0x", "0xab", "01", "00", "a", "ex"])),
                min_size=1, max_size=6))
def test_numeric_hosts_only_as_dotted_quads(labels):
    """Attack (P3F3-5): a host every parser reads as IPv4 is accepted only in the one spelling all of them read as
    the same address; the address it names is the one ipaddress reads."""
    host = ".".join(labels)
    ok = snp03.is_endpoint_url("https://" + host)
    last = labels[-1]
    numeric = last.isdigit() or (last.startswith("0x") and all(c in "0123456789abcdef" for c in last[2:]))
    if ok and numeric:
        assert str(ipaddress.IPv4Address(host)) == host
    if numeric and len(labels) != 4:
        assert not ok


# ------------------------------------------------------------------------------------------------ status tags


def _status(tags):
    from sharenotelib import giftwrap

    return giftwrap.rumor(secp256k1.xonly_public_key(ALICE).hex(), snp08.STATUS_KIND, tags, "", NOW)


E = "ee" * 32


@pytest.mark.parametrize("tags, valid", [
    ([["d", "a"], ["e", E], ["state", "done"]], True),
    ([["d", ""], ["e", E], ["state", "done"]], True),  # an empty d stays valid
    ([["d"], ["e", E], ["state", "done"]], False),
    ([["d", "a"], ["e"], ["state", "done"]], False),
    ([["d", "a"], ["e", E], ["state"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["rate"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["reason"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["queue"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["g"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["z"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["progress", "1"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["progress"]], False),
    ([["d", "a"], ["e", E], ["state", "done"], ["progress", "1", "12z00"]], True),
])
def test_status_tag_without_a_value(tags, valid):
    """Attack (P3R3-PAR-04): a tag without its value is malformed, never read as the tag left out."""
    try:
        snp08.Status.from_rumor(_status(tags))
        got = True
    except SharenoteError:
        got = False
    assert got is valid


# ------------------------------------------------------------------------------------------------ pool usernames


@pytest.mark.parametrize("s", [
    ".", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",  # bob.rig1, a.b: nip05-root since P3F4-6 (test_p3r4)
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ",
    "DDNqbMaT94iJQrzok63y8a5wQ5Qh3KfJKP",
])
def test_pool_usernames_refused(s):
    with pytest.raises(snp04.BadUsername) as e:
        snp04.parse_username(s)
    assert e.value.why == "pool-username"


@pytest.mark.parametrize("s", [
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",  # one character off: the checksum fails, a rig name
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr",
    "Bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",  # mixed case: not bech32
    "rig_7-b",
])
def test_near_addresses_are_rig_names(s):
    assert snp04.parse_username(s).kind is snp04.IdentityKind.RIG


@settings(max_examples=300, deadline=None)
@given(st.text(alphabet="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", min_size=25, max_size=35))
def test_random_base58_rarely_an_address(s):
    """A random base58 string passes the 4-byte checksum with probability 2^-32: never a false hit in practice."""
    u = snp04.parse_username(s)
    assert u.kind is snp04.IdentityKind.RIG
