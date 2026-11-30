"""HASHUB-2004 M1 (sdk/0026-2004 R1): an event dated ahead of the NSP's clock, inside the window, accepted just
before a restart, is auth-replayed after it: the NSP keeps the highest accepted created_at (AuthCheck.accepted) and
starts at start_after(start, highest)."""

from __future__ import annotations

from sharenotelib import snp07
from test_snp07_receipts import CLIENT

NOW = 1_800_000_000
URL = "https://nsp1.example.com"
M = "/sharenote.snp07.v1.Templates/ChainInfo"
REQ = b"\x0a\x01g"


def test_future_dated_replay_across_restart():
    ev = snp07.auth_event(CLIENT, URL, M, REQ, NOW + 30)  # a client clock 30 s ahead: honest, in the window
    seen: list[int] = []
    run1 = snp07.AuthCheck(URL, started=NOW - 3600, replay=snp07.ReplayGuard(), now=lambda: NOW, accepted=lambda _k, c: seen.append(c))
    assert run1.verify(ev, M, REQ)[1] is None and seen == [NOW + 30]
    restart = NOW + 2.4
    run2 = snp07.AuthCheck(URL, started=snp07.start_after(restart, max(seen)), replay=snp07.ReplayGuard(),
                           now=lambda: restart + 1)
    assert run2.verify(ev, M, REQ)[1].code == "auth-replayed"
    assert run2.verify(snp07.auth_event(CLIENT, URL, M, REQ, NOW + 31), M, REQ)[1] is None


def test_start_after():
    s = NOW + 0.4
    assert [snp07.start_after(s, h) for h in (0, -5, NOW - 1, NOW, NOW + 30, 1 << 62)] == [s, s, s, NOW + 1, NOW + 31, s]


def test_accepted_raise_refuses():
    def fail(_k, _c):
        raise OSError("disk")

    a = snp07.AuthCheck(URL, started=NOW - 1, replay=snp07.ReplayGuard(), now=lambda: NOW, accepted=fail)
    _, r = a.verify(snp07.auth_event(CLIENT, URL, M, REQ, NOW), M, REQ)
    assert r.code == "rate-limited" and r.metadata == {"retry_after": "1"}
