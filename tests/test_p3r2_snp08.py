"""P3 R2 SNP-08 (P3F2-8, P3F2M-9, UX-01/02/03): a found tag's optional 5th element is the SNP-07 reason — kept when it
is a reason code (known or not), dropped when it is not, so a reason never hides a block state; the period-open flag
is known; the writer refuses a reason that is not a code."""
import pytest

from sharenotelib import snp08
from sharenotelib.snp08 import BlockState, Flag, FoundBlock, Report, RigState, Scope

from conftest import NOW
from test_snp08_p3 import E

CHAIN = "flokicoin"
H = "ab" * 32


def _report_with(found_tag):
    base = Report(Scope.OWNER, E, RigState.MINING, NOW, snp08.Work.ASK)
    [r] = base.rumors("cd" * 32, NOW)
    tags = [list(t) for t in r.tags] + [found_tag]
    from sharenotelib.giftwrap import rumor
    return Report.from_rumor(rumor(r.pubkey, r.kind, tags, r.content, r.created_at), Scope.OWNER)


@pytest.mark.parametrize("extra, want", [
    ([], ""), (["not-delivered"], "not-delivered"), (["coinbase-mismatch"], "coinbase-mismatch"),
    (["some-future-reason"], "some-future-reason"),  # unknown code: kept, shown as unknown
    (["Not-Delivered"], ""), (["not delivered"], ""), ([""], ""), (["xé"], ""), (["a_b"], ""),  # not codes: dropped
])
def test_found_reason(extra, want):
    rp = _report_with(["found", CHAIN, H, "stale", *extra])
    [f] = rp.found
    assert f.state is BlockState.STALE and f.reason == want


def test_found_tag_writes_reason_and_check_refuses_bad_reason():
    assert FoundBlock(CHAIN, H, BlockState.STALE, "not-delivered").tag() == ["found", CHAIN, H, "stale", "not-delivered"]
    assert FoundBlock(CHAIN, H, BlockState.ACCEPTED).tag() == ["found", CHAIN, H, "accepted"]
    bad = Report(Scope.OWNER, E, RigState.MINING, NOW, snp08.Work.ASK, found=(FoundBlock(CHAIN, H, BlockState.STALE, "Bad!"),))
    with pytest.raises(snp08.InvalidReport):
        bad.check()
    assert snp08.REASON_NOT_DELIVERED in snp08.FOUND_REASONS and len(snp08.FOUND_REASONS) == 6


def test_period_open_flag_is_known():
    assert Flag("period-open") is Flag.PERIOD_OPEN
