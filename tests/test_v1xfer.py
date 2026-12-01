"""V1-XFER: the transfer request and the transfer body's counterpart (SNP-07 §Crediting)."""
from __future__ import annotations

import pytest

from sharenotelib import snp07
from sharenotelib.nostr import Event, sign_event
from sharenotelib import secp256k1
from sharenote.snp07.v1 import snp07_pb2 as pb

ANN = "50db6ced48946673cea8802d704fe3bf1e84e8e20ff9789e4af24d7a8298b47d"
T0 = 1_800_000_000


def _req(old: int, to: str, created: int = T0, tags=None) -> Event:
    ev = snp07.new_transfer_request_event(to, ANN, created, secp256k1.xonly_public_key(old).hex())
    return sign_event(old, ev.kind, tags if tags is not None else ev.tags, ev.content, ev.created_at)


def test_round_trip_and_window() -> None:
    old, new = 0x51, 0x52
    to = secp256k1.xonly_public_key(new).hex()
    ev = _req(old, to)
    r = snp07.verify_transfer_request(ev, ANN, T0)
    assert (r.from_key, r.to_key, r.id) == (secp256k1.xonly_public_key(old).hex(), to, ev.id)
    with pytest.raises(snp07.TransferTimeError):
        snp07.verify_transfer_request(ev, ANN, T0 + snp07.TRANSFER_MAX_AGE + 1)
    swapped = [(t[0], secp256k1.xonly_public_key(0x53).hex()) if t[0] == "p" else t for t in ev.tags]
    with pytest.raises(snp07.TransferRequestError):
        snp07.verify_transfer_request(_req(old, to, tags=swapped), ANN, T0)


@pytest.mark.parametrize("reason,cp,ok", [("transfer", b"\x02" * 32, True), ("transfer", b"", False),
                                          ("transfer", b"\x01" * 32, False), ("decrease", b"\x02" * 32, False),
                                          ("decrease", b"", True)])
def test_counterpart(reason: str, cp: bytes, ok: bool) -> None:
    b = pb.AdjustmentBody(adjust_id="a", key=b"\x01" * 32, group="g", prepaid=pb.Prepaid(announcement="x", paid_until=5),
                          credit_seq=9, reason=reason, previous_paid_until=10, seconds=-5, counterpart=cp)
    if ok:
        snp07.adjustment_bytes(b)
    else:
        with pytest.raises(snp07.AdjustBodyError):
            snp07.adjustment_bytes(b)
