# sharenotelib

The Python SDK for the **Sharenote Proposals** (SNP-01 … SNP-09): proof-of-energy notes on Nostr. Built from the
spec text alone; every module passes the shared conformance vectors of the
[snps](https://github.com/soprinter/snps) repository.

Python ≥ 3.10, fully typed (`py.typed`). Runtime dependencies: [`idna`](https://pypi.org/project/idna/) (SNP-09
origins map hosts to A-labels by UTS #46, which the standard library's IDNA 2003 codec does not do), and `protobuf` with
`googleapis-common-protos` (SNP-07 v1 messages, receipts, refusals and canonical encodings are protobuf). The SNP-07
gRPC stubs, `snp07.Client` and `snp07.Verifier` need the optional `grpc` extra.

```bash
pip install sharenotelib            # core
pip install "sharenotelib[grpc]"    # + SNP-07 gRPC client/server wiring (grpcio)
```

## Modules

One module per SNP, named after it:

| Module | SNP | Contents |
|---|---|---|
| `snp01` | Proof of Energy | SN4U record, verdicts (checks 1–6), `ZBit`, target/weight/read-back, `Tally`, `split`, `kind:1723` |
| `snp02` | Z-Chain | `sha256d-aux`/`scrypt-aux`, z-chain hash, slot, commitment, coinbase, proof, merged-note build/verify |
| `snp03` | Announcement | `Provider` (31724, no `url`), `Nsp` (31725), `Pay` (31726); expiration; `Withdrawal` (kind 5), `is_live` |
| `snp04` | Work Offer | `Offer` (1726), `answer`, `contributions`, `reward_split` |
| `snp05` | Payout Receipts | `Receipt` (1727) with `n` tags, `audit`, `equivocates`, destination requests, BOLT11 amounts |
| `snp06` | Mining Providers | `Order`/`Quote`/`Status` rumors (1724/1725/1731), `decide`, `Provider` order book, `check_quote`, `Customer`, `Delivery` checks |
| `snp07` | Node Service Providers | `Stream`/`Encoder` (Full, AuxRef, AuxDelta), `check` (client checks 1–7), `new_job`, `check_block`, receipts (`receipt_bytes`, `verify_receipt`), kind:1736 reports, refusals, access (`order_fit`, `credit`, adjustments, `canonical`, `StateDigest`), NIP-98 `Client`/`Verifier`; messages `snp07_pb2` |
| `snp08` | Ask | `Ask`/`Status`/`Report` rumors, the `Rig` state machine |
| `snp09` | Access Paid in Work | `PriceHeader`, `binding`, caller proof, `Service` (checks 1–10), `Epochs`, MCP |

Support modules: `secp256k1` (BIP-340, pure Python), `nostr` (NIP-01 events, NIP-98), `giftwrap` (NIP-44 v2,
NIP-59, NIP-17).

## Quick start

```python
from sharenotelib import snp01, snp02
from sharenotelib.snp01 import Record, ZBit

# mine and verify a note
rec = snp01.mine(Record("sha256d", identity_xonly_bytes, ZBit(12), binding=b"..."))
out = snp01.verify(rec.encode())
assert out.ok and out.verdict is snp01.Verdict.ATTRIBUTED

# a rejected record names the check that decided it
bad = snp01.verify(b"SNOT...")
print(bad.verdict, bad.check, bad.reason)          # REJECT Check.TAG …

# merged notes: pass the SNP-02 registry
snp02.verify(merged_record_bytes)                   # steps 5.1–5.4; out.step names the failing step

# exact sums and splits
t = snp01.Tally().extend([out.note])
shares = snp01.split(1000, [snp01.Recipient(w, min_h) for w, min_h in recipients])
print(t.weight, t.zbit)                             # compare amounts by weight, never by read-back Z-bit
```

Downstream modules take a `registry` (default `snp02.REGISTRY`: `sha256d`, `scrypt`, `sha256d-aux`,
`scrypt-aux`); an algorithm missing from it verifies `SKIP`.

## Development

```bash
hatch run test        # pytest: vectors, units, hypothesis properties, upstream BIP-340/NIP-44 vectors
hatch run protos      # regenerate sharenotelib/typesv1 and sharenotelib/snp07 from their .proto copies
```

`tests/vectors` must equal `snps/vectors` byte for byte (the SNP-07 v1 vectors, go-sharenote's `snp07.json`, sit in
`tests/vectors-p3` until snps carries them; `sharenotelib/snp07/snp07.proto` and `sharenotelib/typesv1/types.proto`
are go-sharenote's protos, only the types import path changed): the tests look for an snps checkout at `$SNPS_DIR` or `../snps`; CI checks it out.

### Cross-SDK parity

`python -m sharenotelib.vectors_cli <file>` runs this SDK over one vector file (or the parity harness's
`extra.json`) and prints the canonical JSON of its outcomes. go-sharenote's
[`scripts/parity/run.sh`](https://github.com/soprinter/go-sharenote/tree/main/scripts/parity) runs the Go, JS and
Python CLIs over the same files and fails on any byte difference; its README defines each file's output. With the
three repositories side by side:

```bash
python -m venv .venv && .venv/bin/pip install -e .     # in sharenotelib
(cd ../sharenotejs && npm ci && npm run build)
(cd ../go-sharenote && JS_DIR=../sharenotejs PY_DIR=../sharenotelib scripts/parity/run.sh)
```

CI's `parity` job checks out soprinter/go-sharenote and soprinter/sharenotejs next to this repository and runs the
same script.

## License

CC0 1.0 Universal — see [LICENSE](./LICENSE).
