# sharenotelib

The reference Python SDK for **Sharenote** — proof-of-energy bearer notes on
Nostr, as specified by **SNP-01** (Proof of Energy) and its layered SNPs.

Sharenotelib is laid out as **per-SNP modules**:

1. **Exact Z-arithmetic** (`sharenotelib.snp01`, implemented in
   `sharenotelib.arithmetic`) — density, difficulty, targets, probability,
   planning, and the exact integer `label ↔ target` S-table. Accounting paths use
   `fractions.Fraction` (and `int`) exactly and never a `float` accumulator;
   `float` appears only in clearly named display helpers (SNP-01 Z-Arithmetic,
   A1/A2).
2. **The core proof — Sharenote (kind 1733)** — the SNOT preimage codec, the
   recomputed proof hash `H`, the Algorithm Registry, and the A1 **verdict**
   (`ATTRIBUTED` / `UNATTRIBUTED` / `REJECT` / `SKIP`).
3. **Companion event kinds** — Work Offer (1734, `snp03`), Accounting (1735,
   `snp04`), Identity (10500, `snp02`), Telemetry (20500, `snp05`) — typed
   dataclasses that build, parse, and validate Nostr events.

Python 3.9+, fully type-hinted (ships `py.typed`), **zero runtime dependencies**.
BIP-340 Schnorr signature verification is a **pluggable hook** (there is no
Schnorr verifier in the stdlib) — the proof/verdict maths run on `hashlib` alone
and reproduce the canonical conformance vectors.

```bash
pip install sharenotelib
```

---

## Quick start

```python
import sharenotelib as sn

# A denominated note from continuous Z-bits; the label truncates for display.
note = sn.note_from_zbits(33.537812)
print(note.label, note.zbits)          # "33Z53" 33.537812

# Exact, accounting-safe arithmetic (Fraction under the hood).
total = sn.combine("33Z53", "20Z10")   # linear difficulty sum
print(total.label)                     # "33Z53"
print(sn.difference("33Z53", "20Z10").label)   # "33Z52"
print(sn.scale("20Z10", 1.5).label)           # "20Z68"
print(round(sn.ratio("33Z53", "20Z10"), 4))   # 11036.5375

# The exact difficulty is a Fraction; the float form is a display helper.
print(type(sn.resolve_difficulty(total)).__name__)   # "Fraction"
print(sn.difficulty_float("10Z00"))                  # 1024.0

# Probability & planning.
print(sn.probability_per_hash(note))                       # 8.06e-11
print(sn.required_hashrate_quantile(note, 5, 0.95))        # ~7.43e9 (H/s)
print(sn.note_from_hashrate("2 GH/s", 5).label)            # "33Z21"

# Bitcoin compact-difficulty interop.
print(sn.note_from_nbits("19752b59").label)                # "57Z12"

# Report-ready figures.
est = sn.estimate(note, seconds=5, reliability=0.95)
print(est.probability_display)                 # "1 / 2^33.53000000"
print(est.required_hashrate_human.display)     # "7.43 GH/s"
```

Every arithmetic helper accepts a label string, a `(z, cents)` tuple, a numeric
Z-bit value, a `{"z": ..., "cents": ...}` mapping, or a `Sharenote`. Invalid
input raises a `SharenoteError` (a `ValueError` subclass) — never a silent
`None`.

---

## Z-unit arithmetic (`sharenotelib.arithmetic`)

| Area | Names |
|------|-------|
| Value type & coercion | `Sharenote`, `ensure_note`, `note_from_zbits`, `note_from_label`, `note_from_components`, `note_from_centibits` |
| Labels & components | `format_label`, `format_zbits_label`, `zbits_from_components`, `MIN_CENTS`, `MAX_CENTS` |
| Difficulty (exact) | `resolve_difficulty` → `Fraction` |
| Difficulty (display) | `difficulty_float`, `difficulty_from_zbits`, `zbits_from_difficulty` |
| Exact arithmetic | `combine`, `difference`, `scale`, `ratio`, `compare` |
| Probability | `probability_per_hash`, `probability_from_zbits`, `expected_hashes`, `expected_hashes_from_zbits`, `format_probability_display` |
| Hashrate planning | `required_hashrate`, `required_hashrate_mean`, `required_hashrate_quantile`, `max_zbits_for_hashrate`, `note_from_hashrate`, `hashrate_range` |
| Reliability | `Reliability`, `ReliabilityLevel`, `reliability_levels` |
| Estimates & plans | `estimate`, `estimate_many`, `Estimate`, `plan_from_hashrate`, `Plan`, `PrimaryMode` |
| Targets & interop | `target_for`, `zbits_from_target`, `note_from_nbits`, `note_to_nbits` |
| Hashrate formatting | `parse_hashrate`, `human_hashrate`, `HumanHashrate`, `HashrateUnit` |

`Sharenote` also carries fluent methods: `note.combine(...)`,
`note.difference(...)`, `note.scale(...)`, `note.ratio(...)`,
`note.difficulty()` (exact `Fraction`), `note.probability_per_hash()`,
`note.expected_hashes()`, `note.required_hashrate(...)`, `note.target()`, and
`note.to_nbits()`.

> **Exactness.** `combine`/`difference`/`scale` accumulate in linear difficulty
> space as `Fraction`s, so summing millions of micro-shares loses nothing and
> the result is order-independent. Reserve `resolve_difficulty` for accounting;
> use `difficulty_float` only for display. A discrete label (`33Z53`) is a
> pricing-bucket floor and must never be used to verify a target (SNP-01 A2).
>
> **No sub-unit clamp.** `scale(note, 0)` yields `0Z00`, but a positive factor
> that drives difficulty below one hash produces negative Z-bits and is
> rejected — matching the Go/JS SDKs and the shared conformance vectors.

---

## The core proof — Sharenote (kind 1733)

A Sharenote's `content` is a **SNOT preimage** record; the proof hash
`H = algorithm.hash(content_bytes)` is **recomputed** by every consumer and never
carried in a tag. Verification returns an A1 **verdict**, not a bare boolean.

```python
import sharenotelib as sn

identity = "11" * 32
pre = sn.encode_sharenote_preimage(
    algorithm="sha256d", identity=identity,
    target=sn.target_from_label("20z00"), nonce="000d3981",
)
assert sn.proof_hash(pre, "sha256d").startswith("00000a0a")
assert sn.achieved_label(sn.proof_hash(pre, "sha256d")) == "20z67"

# The verdict is COMPUTED: identity == signer + H <= target, never read.
verdict = sn.verify_sharenote({"pubkey": identity, "content": pre, "tags": []})
assert verdict.verdict == "ATTRIBUTED"        # a wrong signer -> "REJECT"
assert verdict.valid_energy is True
```

The exact integer `label ↔ target` map (the normative S-table) is
`target_from_label` / `label_from_target` / `label_from_difficulty` /
`target_for_label_components`. The Algorithm Registry (`DEFAULT_REGISTRY`,
`get_algorithm`, `register_algorithm`) fixes, per `id`, the digest, the
digest→integer orientation, and whether identity is committed in the hashed
artifact. An **unknown algorithm is `SKIP`**, never reject-as-fraud.

### Signature verification is pluggable

`verify_event_id(event)` recomputes the NIP-01 event id with the stdlib alone.
`verify_event(event, verify_signature)` takes a BIP-340 Schnorr callback
`(sig, msg, pubkey) -> bool` — wire it to your crypto library of choice. Calling
`verify_event` without a verifier raises, so the "no stdlib Schnorr" boundary is
explicit.

## Companion event kinds

Each kind has typed `build_*` / `parse_*` / `validate_*` functions (plus
dataclasses). Kind numbers live on `Kind` and each class's `KIND` attribute. The
whole-event shape union is `validate_event(event)`.

| Kind | What | Module |
|------|------|--------|
| 1733 Sharenote | core proof: SNOT preimage codec + A1 verdict | `sharenotelib.snp01` |
| 1734 Work Offer | issued work / challenge; binding derivation, proof-of-templates | `sharenotelib.snp03` |
| 1735 Accounting | aggregate / split / payout; fixed-point largest-remainder split | `sharenotelib.snp04` |
| 10500 Identity | role-neutral discovery profile (`#g`) + **computed standing** | `sharenotelib.snp02` |
| 20500 Telemetry | ephemeral work-rate gauge; self-describing sub-field codec | `sharenotelib.snp05` |

```python
import sharenotelib as sn

# Standing is COMPUTED from a pubkey's ATTRIBUTED, same-algorithm shares
# (dedup-by-H, exact D-sum) — never read from the Identity event.
standing = sn.compute_standing(shares, "sha256d")
print(standing.n, standing.d_sum, standing.label)

# An Accounting split reproduces exactly, and a watchtower rejects a cooked one.
amounts = sn.allocate_split(1_000_000, [sn.SliceHashes(hashes=[h]) for h in hashes])
```

---

## Migration from 2.x (the old mining kinds)

3.0 ports the SDK from the superseded mining-specific kinds to the modern
"proof of energy" protocol. The **Z-arithmetic core is unchanged** (`combine`,
`difference`, `scale`, `ratio`, `compare`, `estimate`, labels, targets, `nBits`
— all still re-exported from the top level). The event layer is new.

| 2.x (removed) | 3.0 |
|---------------|-----|
| `MinerIdentity` (10520) / `PoolIdentity` (10521) | `Identity` (10500, `snp02`) — one role-neutral kind; `create_miner_identity` / `create_pool_identity` default the `role` |
| `Invoice`/`Share`/`Transaction` (35500/35501/35503/35504/35505) | `Aggregate` / `Split` / `Payout` (1735, `snp04`), selected by the `acct` tag |
| `Telemetry`/`Worker` (35502) | `Telemetry`/`TelemetryUnit` (20500, `snp05`) — self-describing `rate`/`unit` sub-fields |
| `RawSharenote`/`AuxBlock` (35510 AuxPoW) | **dropped** — folded into the generic 1733 SNOT proof |
| `OperatorMessage` (35515) | **dropped** |
| `height_hash` / `pending_share_id` / `finalized_share_id` | removed (no block-anchored share ids in the modern accounting model) |
| `Kind.INVOICE`, `Kind.HASHRATE`, `Kind.MINER_IDENTITY`, … | `Kind.SHARENOTE` (1733), `Kind.WORK_OFFER`, `Kind.ACCOUNTING`, `Kind.IDENTITY`, `Kind.TELEMETRY` |
| — | **new:** the core proof `encode/decode_sharenote_preimage`, `proof_hash`, `verify_sharenote`; the Algorithm Registry; `WorkOffer` + proof-of-templates; the exact `label ↔ target` S-table; `verify_event` / `verify_event_id` |

---

## Testing & development

```bash
hatch run test        # pytest, via the configured hatch env
# or, in any environment with pytest installed:
python3 -m pytest
```

The event modules are validated against the **CANONICAL SNP-01 conformance
vectors** (`nips/vectors/*.json`, the oracle `nips/vectors/check.py` verifies).
The suite prefers that canonical copy and falls back to the sibling copy bundled
under `vectors/`:

- `sharenote-1733.json`, `sharenote-cli-cases.json`, `scale-table.json`,
  `label-target.json`, `header-class-tier2.json` — the core proof: SNOT preimage
  → `H` → verdict, the exact `label ↔ target` S-table, and the SNP-10 Tier-2
  inclusion proof (`test_sharenote.py`).
- `snp02-identity.json` — `#g` discovery + computed standing (`test_identity.py`).
- `work-offer.json` — binding derivation + proof-of-templates (`test_workoffer.py`).
- `accounting-split.json`, `accounting-payout.json`,
  `watchtower-accept-reject.json` — the split, aggregate, and payout arithmetic
  (`test_accounting.py`).
- `telemetry-20500.json` — the self-describing tag codec (`test_telemetry.py`).

The Z-arithmetic core keeps its cross-SDK parity vectors (`snip00_tests.json`,
`test_parity.py`) and the D1–D4 edge vectors (`sdk_edge_tests.json`,
`test_sdk_edge.py`), held byte-identical to the master copy in
`go-sharenote/testdata`.

---

## License

Creative Commons CC0 1.0 Universal.
