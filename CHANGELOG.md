# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0rc2] - 2026-12-02

Pre-release (PEP 440 `2.0.0rc2`; git tag `v2.0.0rc2`). The first release since 1.0.0 (2026-04-07, the old SNIP
protocol): the SNP-01…09 SDK. It contains everything listed below — the entries that follow here, and the internal
rounds 2.0.0 … 6.6.0 further down, which were never published. The proto copies follow snps (go_package
`github.com/soprinter/go-sharenote/v2`).

Aligned releases: go-sharenote v2.0.0-rc.2, sharenotejs 2.0.0-rc.2. (2.0.0rc1 was never published.)


P3 parity with go-sharenote (plan-nspd P3.7): `sharenote.types.v1`, SNP-03…06 (go-sharenote p3/snp03-05 46165e9),
SNP-07 v1 Template Service (p3/snp07 88d1375) and SNP-08 guest reports and found events (p3/snp08 c8acd30).
**Breaking** (R-0: the v0 forms are replaced, not kept; nothing released depends on them). `protobuf` and
`googleapis-common-protos` are runtime dependencies.

### Added — sdk/noidle (2026-12-01, V1-NOIDLE: snps spec/v1-noidle SNP-07 §Late)

- `Lateness` (a source that named a parent tip and has served no template on it, from its own ChainEvents and Fulls
  alone; kept across reopens and resyncs), the late grace (1 s doubling per flap, at most 30 s) and the stale code
  `template-late`. Vectors: section `late` (22 cases).

### sdk/h5s5 H5S5F1 (go-sharenote sdk/h5s5 8da60e9 + ebe7b47, 2026-11-30, H5 S5 R1)

- `snp07.proven` / `snp07.verify_block_row` times saturate at 2^64 − 1 as Go's (ATT-02); `snp07.first_received`
  — the one start of a status receipt's window for a write path and a verifier (ATT-06); a row naming no announcer
  (32 zero bytes) verifies no receipt, `receipt-key` at the first (SEC-01: the caller binds the announcer to the
  row's NSP); `snp07.jcs` (RFC 8785, integers within ±2^53, `JCSNumberError` = `jcs-number`; ATT-08). Vectors:
  proven `at` / block_rows `exported_at` are decimal strings; new block_rows cases; section `jcs` (915; go-sharenote ebe7b47: trailing data refused).

### sdk/h5s5 (go-sharenote sdk/h5s5 36002e6, 2026-11-29, H5-EV-1: snps sdk/h5s5 §Block states)

- `snp07.can_move` (the SNP-07 move table), `snp07.proven` (a block's signed verdicts → the state a client shows as
  the NSP's word: refusals set aside, late arrivals ignored, conflicts listed; `Verdict`, `Conflict`, `ProvenState`),
  `snp07.verify_block_row` (one exported block row checked offline: every submit/status receipt valid and naming the
  row, the time bounds, the claim; `BlockRow`, `RowReceipt`, `RowError`, `RowClaimError` = `row-claim`), as
  go-sharenote's `CanMove` / `Proven` / `VerifyBlockRow`; vectors `can_move`, `proven`, `block_rows` (894).

### Added — sdk/xfer (2026-11-30, V1-XFER)

- `snp07`: `new_transfer_request_event`, `verify_transfer_request` (`TransferRequest`), `TransferRequestError`,
  `TransferTimeError`; `AdjustmentBody.counterpart` and `counterpart_fits`; vectors synced (transfer_request).

### sdk/spec1 (go-sharenote sdk/spec1, 2026-11-29, SPEC-1)

- `snp07`: `Stream.read`, `heartbeat_bytes`, `Freshness`, `tip_age_bound`; `sign_status` / `verify_status` /
  `status_names` / `state_signed`; `sign_payment` / `verify_payment` / `payment_names` / `payment_body_of`; orders
  (`Payment.order`, `Account.orders`, `CreditOutcome.surplus`, `new_order_id`, `parse_order_id`); protos regenerated.
- **Breaking:** `access_zap_tags(…, order, …)`; `access_zap_target` returns `ZapTarget`; `Stream.apply` raises
  `NotTemplateError` on a heartbeat and `RepeatError` on a repeated id.

### sdk/0026-2004 (go-sharenote sdk/0026-2004, 2026-11-25, GO-SHARENOTE-0026, HASHUB-2004)

- `snp07.backs`, `snp07.later_of` and the new `snp07.still_held` (SNP-07 block report pair rules) are exported, as
  go-sharenote's `Backs` / `LaterOf` / `StillHeld`.
- `AuthCheck.started` takes unix seconds with a fraction and is compared rounded up: an event of the start's own
  second, the start past its first instant, is `auth-replayed` (HASHUB-2004).
- `AuthCheck.accepted` (called with each accepted `created_at` before the answer; a raise refuses `rate-limited`)
  and `snp07.start_after(start, highest)`, as go-sharenote's `Accepted` / `StartAfter` (HASHUB-2004 M1).

### N2 SDK fix 6 (go-sharenote n2/sdk-fix6 96833ae, snps n2/sdk-fix6 ea94efe)

- Vectors: `tests/vectors` = snps `vectors/` ea94efe byte for byte (`snp05.json`: 604 cases).
- (SNPS-0074, N2SF-44) `plan_settles` / `plan_ln_periods` check the ledger payee / guest form before the books: the
  error order is `SentError`, `SettlesError` (payee form), `BooksBehindError`, `SettlesError` (due list). A ledger
  payee `ln:alice@…` with its own good `ln:` payout is no longer reported books-behind. Internally `_split_sent`
  returns the unreadable own payments instead of raising; `split_sent` is unchanged.
- (SNPS-0071, SNPS-0073) `Sent` / `split_sent` / planner docs: a payout payment is one the payout path recorded
  before its pay call, never recognised from tags; `split_sent` is called once per round and each planner gets its
  payee's bucket (the planners' own split only guards).
- (SNPS-0072) `SentState.FAILED` doc: a payment hash the wallet does not know, once its invoice has expired, is failed.
- Attack tests `tests/test_n2_fix6.py` (error order in both planners, one split per round).

### N2 SDK fix 5 (go-sharenote n2/sdk-fix4 a14d61d, snps n2/sdk-fix4 c2aeba2)

- Vectors: `tests/vectors` = snps `vectors/` c2aeba2 byte for byte (`snp05.json`: 600 cases).
- **Breaking** (SNPS-0067, SNPS-0070; N2SF-36, N2SF-39) `parse_payee` and `_read_payee` deleted; the one payee reader
  is public `read_payee(tags) -> str` (raises `PayeeError`): 64 lowercase hex, or `ln:` and a Lightning address as
  SNP-04 row 3 writes it (`snp03.is_lightning_address`, at most `snp04.MAX_IDENTITY` bytes in all), never `.lower()`
  — `ln:Ɤ@…`, the Kelvin sign, `ln:é@…`, `ln:alice`, an IP or one-label domain are refused. `payout_read`, both
  judges, both planners and `ln_guest_zap` read through it: a guest it does not read is `SettlesError` in
  `plan_ln_periods` and `PayeeError` in `ln_guest_zap`; a ledger payee not 64 lowercase hex is `SettlesError` in
  `plan_settles` and `PayeeError` in `judge_payouts`.
- (SNPS-0068, N2SF-37) New `split_sent(sent, issuer) -> dict[str, list[Sent]]`: the whole wallet read once per round
  into per-payee buckets; an own non-failed payment whose payee it cannot read is `BooksBehindError` naming only those
  payments and refuses every payee's plan. Both planners read `sent` through it (`_issuers_own` deleted).
- (SNPS-0069, N2SF-38) A `Sent` signer, or the ledger's issuer key, not 64 lowercase hex is `SentError`.
- Attack tests `tests/test_n2_fix5.py` (ASCII reader table, `read_payee` ≡ SNP-04 `parse_username` property, signer
  and issuer forms, `split_sent`, one reader for guests and ledger payees).

### N2 SDK fix 4 (go-sharenote n2/sdk-fix4 cea7d5e, snps n2/sdk-fix4 f0ae1d6)

- Vectors: `tests/vectors` = snps `vectors/` f0ae1d6 byte for byte (`snp05.json` changed: unreadable own payee, no
  signer).
- (SNPS-0065, N2SF-34) `plan_settles` / `plan_ln_periods`: an issuer-signed, non-failed payment whose payee tag the
  books cannot read (none, two, renamed `payee2`, empty, mis-cased) goes to `BooksBehindError.payments`, never
  "another payee's" — the payee stops on every offer. A `Sent` whose zap request has no `signer` is `SentError`.
  One payee reader `_read_payee` (64 lowercase hex, or `ln:` and a lower-case address) for `payout_read` and the
  books: `check_payout_request` now holds `ln:Alice@…` (`payout-unreadable`).
- (SNPS-0066, N2SF-35) `BooksBehindError` doc: how each list clears, the stop covers every offer of the payee, and the
  operator MUST NOT mark a payment failed or drop it unless the wallet shows it failed.
- Attack tests `tests/test_n2_fix4.py` (unreadable key and ln: payees, every offer stops, no signer, `_read_payee`,
  FuzzNamed's payee forms); `test_p3r12` zap level gains a mis-cased `ln:` payee.

### N2 SDK fix 3 (go-sharenote n2/sdk-fix3 4fe34ab, snps n2/sdk-fix3 a83713c)

- Vectors: `tests/vectors` = snps `vectors/` a83713c byte for byte (`snp05.json` changed: `books-behind` cases).
- **Breaking** (SNPS-0062, SNPS-0063, N2SF-32, deletion) `plan_settles` and `plan_ln_periods` refuse books they
  cannot read with `BooksBehindError` (a sibling of `SentError` / `SettlesError`, never one), naming the receipt ids
  the ledger lacks (`receipts`) and the payment hashes whose tags in form do not add up to their zap's amount
  (`payments`), each ascending, each once, collected over every non-failed payment. Order of the refusals:
  `SentError`, then `BooksBehindError`, then `SettlesError`. Deleted: the whole-offer block (`_whole_offer`,
  `_MAX_U64`, the `e`-tag offers), which missed a zap with no `e` tag (double pay) and stopped a payee silently for
  ever. A failed payment still names and reads nothing.
- (F3-2) `_read_settles` / `_read_ln_period`: one per-tag form shared by `parse_settles` / `parse_ln_periods` and the
  books; the books' `period` tag now needs its positive `<msat>`, as readers do.
- CLI: `{"error": "books-behind", "receipts": [...], "payments": [...]}`.
- Attack tests: `tests/test_n2_fix3.py` (no `e` tag, a range end not 64-hex, lists across payments, refusal order,
  ln: tags not in form, one form for parsers and books); `tests/test_n2_fix2.py` ledger-behind, newer-form (settles2,
  period2, bonus) and `test_property_named` rewritten; `test_disjoint_whole_offer` → `test_disjoint_at_the_bounds`.

### N2 SDK fix 2 (go-sharenote n2/sdk-fix2 37e6164, snps n2/sdk-fix2 c36710e)

- Vectors: `tests/vectors` = snps `vectors/` c36710e byte for byte (`snp05.json` changed; `sent[]` carries no
  `settled_at`).
- (SNPS-0057, N2SF-29, N2FX2-1, deletion) The issuer's settles books never judge its own payments: `plan_settles`
  leaves out every pot and period named by a settled **or** pending zap request the issuer signed for the payee (one
  rule for both). The wallet-order judging and the gift plumbing are deleted (`_wallet_order`, `_judge_in_order`,
  `_Judged.gifts`; a range refused already-paid returns no spans). A tag naming a receipt the ledger does not hold
  keeps the whole of each offer the zap names (each `e` tag's, each held receipt's) out until the ledger holds it.
- (SNPS-0058, N2SF-29, N2FX2-3) Each tag is read on its own whatever the zap level: `_named` keeps only the signer
  and payee checks (no `parse_settles`, no `e`/offer check; a range with both ends held periods of one offer names
  `min..max`, else each held end alone); `plan_ln_periods` reads each `period` tag alone (`_ln_named`, no
  `parse_ln_periods`).
- (SNPS-0061, N2SF-29) `plan_settles` refuses a due list holding the pot beside other receipts (`SettlesError`); the
  fold's pot test is deleted.
- **Breaking** (N2FX2-2, deletion): `Sent.settled_at` is deleted, with its "settle time past 2^53 − 1" `SentError`;
  the CLI no longer reads `sent[].settled_at`.
- (SNPS-0059) `LnLedger.owed` doc: a share's acceptance time is the time the ledger records it; a period has ended
  once no share accepted inside it can still be recorded.
- Tests: `tests/test_n2_fix2.py` (a ledger behind its own receipts, an own range never re-judged, a newer-form own zap
  blocks, the pot planned alone, the whole-offer span merge, property tests for `_named` and the books); the reopen /
  gift / wallet-order tests re-expected (`test_own_payments_never_judged`, `test_own_range_over_a_paid_period_never_repaid`,
  `test_issuer_books_without_e`, `test_list_order_never_matters`).

### N2 SDK follow-up R4 fixes (go-sharenote n2/sdk-followup f192991, snps n2/sdk-followup 0165dbe)

- Vectors: `tests/vectors` = snps `vectors/` 0165dbe byte for byte (`snp05.json` changed). Parity: 23 files,
  go = js = py; `fuzz-receipts.sh` go = js = py.
- (SNPS-0053, N2SF-24, deletion) The issuer's `ln:` books never re-judge their own payments: `plan_ln_periods` leaves
  out every period named, in form, by a settled or pending zap request the issuer signed for the guest, whatever a
  judge would answer for it now. The `ln:` gift plumbing is deleted (`_judge_ln_payout` returns no gifts).
  `LnLedger.owed` doc: an ended period's pay is fixed.
- **Breaking** (SNPS-0054, N2SF-25, deletion): `LnDue` is `(offer, start)`; new `LnLedger.period_end(offer, start)`
  gives the end of the ended period starting there. Due starts of one offer strictly ascending, else `SettlesError`.
- (SNPS-0056, N2SF-27) `plan_settles` / `plan_ln_periods` fold across a gap between two due periods that the ledger
  answers as final (ended), owing nothing and unpaid — one ledger call per pair of neighbours; the N2SF-19 caller
  rule ("list every 0-owing period") is deleted from the docs.
- (SNPS-0055, N2SF-26) SNP-08 `BELOW_MIN` doc: a lower minSendable pays it sooner.
- CLI: `ln_due` entries `[offer, start]`; the vector ledger's `period_end` is the end of the listed period.
- Tests: `tests/test_n2_r4.py` (a settled `ln:` range never re-judged after a late share or a ledger behind the clock,
  one-period due, the planners fold across gaps with a bounded number of ledger calls, an isolated oldest period
  folding across a final zero gap); the R3 `ln:` gift test re-expected; test ledgers gain `period_end`, and a gap
  period with no final part never folds.

### N2 SDK follow-up R3 fixes (go-sharenote n2/sdk-followup 56cbc57, snps n2/sdk-followup 1f1c5de)

- Vectors: `tests/vectors` = snps `vectors/` 1f1c5de byte for byte (`snp05.json` changed). Parity: 23 files,
  go = js = py; `fuzz-receipts.sh` go = js = py.
- **Breaking** (SNPS-0048, N2SF-17, N2SF-22): `LnLedger.owed(offer, start, end) -> int | None` answers a span of
  ended periods in one step (grid arithmetic, never one call per period); None past the last ended period. The
  per-period walk `_ln_owed` is deleted. `LnDue` is `(offer, start, end)`; `plan_ln_periods` refuses a due entry that
  is empty, not the ledger's ended span, or overlapping the previous one (`SettlesError`).
- (SNPS-0049, N2SF-18) `ln:` gift rule: a tag refused `already-paid` whose msat is the ledger's pay over its span keeps
  those periods paid in the issuer's books; short or over names nothing paid.
- (SNPS-0050, N2SF-19) Planner docs: due is every final (ended) unpaid period, those owing nothing included.
- (SNPS-0052, N2SF-21, deletion) `_plan_bounded` holds only periods over the most (all at a server taking no zap);
  every other unsent period owing something is `carried`. Deleted: the `total` sum, "all carried when total < lo",
  "periods before k held", "nothing sent → everything held". SNP-08 `BELOW_MIN` / `NO_PAY_ADDRESS` docs follow.
- (SNPS-0051, N2SF-20) `snp07.Client.set_clock_offset` resets the sweep mark with the memory.
- CLI: `ln_due` entries `[offer, start, end]`; the vector ledger answers `owed(offer, start, end)` over the listed
  consecutive periods.
- Tests: `tests/test_n2_r3.py` (a 2^40-period `ln:` range on a grid ledger in one step, due bounds refused, the `ln:`
  gift at 300 / 299 / 301, alternate periods fold, the held flag stable, the identical-call memory bounded after a
  negative offset); the R1/R2 tests re-expected (carried, not held).

### N2 SDK follow-up R2 fixes (go-sharenote n2/sdk-followup b5a79f1, snps n2/sdk-followup 35118ae)

- Vectors: `tests/vectors` = snps `vectors/` 35118ae byte for byte (`snp05.json` changed). Parity: 23 files,
  go = js = py; `fuzz-receipts.sh` go = js = py.
- **Breaking** (SNPS-0043/0044/0046, N2SF-10, N2SF-14, deletion of the restart): `plan_settles` and
  `plan_ln_periods` return a 4-tuple `(tags|periods, rest, held, carried)`. One linear pass, at most two plans: all
  owed within the bound below `min_sendable` → `carried` (SNP-08 `below-min`); else the oldest-first plan is sent when
  it reaches the least; else it is planned once more without a range from the oldest period owing the least alone,
  the periods before it `held`; with none, everything held (`no-pay-address`). A period owing 0 is in no list.
- **Breaking** (SNPS-0045, N2SF-11): an `ln:` `period` tag may name a range of consecutive periods.
  `plan_ln_periods` folds a run past 24 periods like `plan_settles` (a period owing 0 joins a run, the range first);
  `parse_ln_periods` refuses two tags sharing a second (replaces "a start twice"); `judge_ln_payouts` sums a range
  from `LnLedger.owed`, period by period, and keeps paid time as spans. `LnLedger` is unchanged.
- (SNPS-0042, N2SF-13) `snp07.Client` signs a call identical to an earlier one (one method, one request bytes) one
  second past the earlier one's `created_at`; other calls keep the clock's second. `set_clock_offset` forgets those
  seconds (GO-SHARENOTE-0017: a client ahead of the NSP would otherwise sign its retry ahead again, for ever).
- CLI: `plan_settles` / `plan_ln_periods` output `carried`. SNP-08 `Flag.NO_PAY_ADDRESS` / `BELOW_MIN` docs: the
  planners' `held` / `carried` lists.
- Tests: `tests/test_n2_r2.py` (a range pushing out a period that pays alone, min = max cases, the 10 000-period
  tight-bounds attack on both planners, a property test of the four lists, `ln:` range judging and refusals,
  overlapping period tags, ranges in the issuer's books, an `ln:` plan property test judged clean, identical SNP-07
  calls on a frozen clock, distinct calls on the clock's second, the stamp sweep, an identical-call flood bounded by
  clock-skew, a client ahead retrying after its offset); the R1 tests re-expected for the linear frame.

### N2 SDK follow-up R1 fixes (go-sharenote n2/sdk-followup 4e33475, snps n2/sdk-followup d603d89)

- Vectors: `tests/vectors` = snps `vectors/` d603d89 byte for byte (`snp03.json`, `snp05.json`, `snp06.json`
  changed). Parity: 23 files, go = js = py; `fuzz-receipts.sh` go = js = py.
- **Breaking** (SNPS-0038, N2SF-1, deletion): a Pay announcement has no `min`: `Pay.min`, `Pay.due`, `snp03.Due` and
  the min rule are deleted; a `min` tag is ignored. `plan_settles(due, sent, ledger, min_sendable, max_sendable)` and
  `plan_ln_periods(…, min_sendable, max_sendable)` take both server bounds: a plan whose sum is below `min_sendable`
  restarts after its oldest period owing something; when none reaches it nothing is planned and every open period is
  in `rest` (SNP-08 `below-min`).
- **Breaking** (SNPS-0040, SNPS-0041, N2SF-3, N2SF-4): both planners return a third list, `held`: the periods owing
  more than the bound on their own, left out before folding (a gap the run splits at). A missing, non-int or
  non-positive `max_sendable`, or a `min_sendable` above it, holds every open period — no error (`SettlesError` is
  only a due list that is not the ledger's).
- **Breaking** (SNPS-0039, N2SF-2): `snp06.Provider.receive` refuses a price past `snp05.MAX_ZAP_MSAT`
  (`AskRefused`: nothing sent, the order not held); `Quote.rumor()` raises `InvalidQuote` for an amount that is not a
  positive int or is past `MAX_ZAP_MSAT`.
- CLI: plans read `min_sendable` (optional) and write `held`; `payment_script` writes `{"refused": "ask", "kept"}`
  for a refused price; `min_due` and the `min_payments` output deleted; the Pay output has no `min`.
- SNP-08 `Flag.NO_PAY_ADDRESS` / `BELOW_MIN` docs: the planners' `held` list; `below-min` is a plan reaching no
  `minSendable`.
- Tests: `tests/test_n2_r1.py` (restart below minSendable, held gap and list, a server with no maxSendable, bounds
  retry-progress attack, a property test over both bounds, ln: bounds, provider price past MAX_ZAP_MSAT, the Quote
  builder bound); the N2 tests rewritten for `held` and the deleted `min`.

### N2 SDK follow-up (go-sharenote n2/sdk-followup 8278fac, snps n2/sdk-followup cb3abbb)

- Vectors: `tests/vectors` = snps `vectors/` cb3abbb byte for byte (`snp03.json`, `snp05.json`, `snp06.json`
  changed). The parity CLI is byte-identical to the Go CLI on all 23 files and `extra.json`; `fuzz-receipts.sh`
  go = js = py.
- **Breaking** (P3R14-MON-01, SNPS-0001/0022): `snp05.plan_settles(due, sent, ledger, max_sendable)` and
  `plan_ln_periods(due, sent, guest, ledger, max_sendable)` take the payee server's maxSendable; one zap carries at
  most `min(max_sendable, MAX_ZAP_MSAT)`: the range is cut, the other periods join while the sum fits (a later smaller
  one too), and a period past the bound on its own waits. A `max_sendable` that is not a positive int is
  `SettlesError`.
- **Breaking** (P3R10-MON-02, deletion): `plan_ln_periods` takes `snp05.LnDue(offer, start)`; end and msat are the
  ledger's, a period owing 0 is dropped, the "due period with another pay" refusal is gone.
- P3R14-AUD-01: `payout_zap` / `ln_guest_zap` refuse a sum above `MAX_ZAP_MSAT` (`ZapError.AMOUNT`).
- P3R14-COR-01: a quote `amount` above `MAX_ZAP_MSAT` is not valid (`check_quote` reason `invalid`).
- **Breaking** (P3R14-EXT-01, deletion): a Pay `min` is in `msat` or `sat` only, byte for byte (builder and reader);
  `Pay.due(msat)` takes a payment in msat; the cross-unit branch is deleted. CLI: `min_payments` / `min_due` read
  `payment_msat`.
- P3R14-LAT-01/02: `Report.rumors` packs a split report linearly (`snp08.tag_size`: sizes add), builds and reads back
  each rumor once; a worker name or a found block `(chain, hash)` twice across the whole report is `InvalidReport`,
  split or not, and a value no reader reads is refused before `report-item-size`.
- CLI: `where_to_pay` reads a Pay that is not valid as none; plan cases read `max_sendable`, `ln_due` is
  `[offer, start]`.
- Docs: the no-flag sentence and the held payout remedy (P3R14-COR-03, UX-L03); a Pay Lightning address is lower case
  as written.

### P3 R13 fixes (go-sharenote p3/integration 88a4229, snps e916080)

- Vectors: `tests/vectors` = snps `vectors/` e916080 byte for byte (snp03-nsp 371, snp05 500, snp06 193, snp07 662,
  snp08 196 cases). The parity CLI is byte-identical to the Go CLI on all 23 files and `extra.json`;
  `fuzz-receipts.sh` go = js = py.
- **Breaking** (P3F13-3, deletion): a Pay announcement's `d` is `lightning`, byte for byte; any other (a genesis id,
  `Lightning`, empty) is not valid. Deleted: `snp03.is_genesis_id`, the `Pay.d` field (so `Pay(destinations, …)`; its
  `tags()` write `["d", "lightning"]`) and `Pay.is_lightning`, the `chain` argument of `pay_filter(identity)` (always
  `#d: ["lightning"]`) and of `choose_destination(events, identity, supported)`, and the `d` comparison in
  `snp05.payout_destination` and `snp06.where_to_pay`. The CLI's Pay output loses `d`, its snp03 output
  `pay_lightning`.
- **Breaking** (P3F13-1): `parse_zap_request` refuses an `amount` above `MAX_ZAP_MSAT` (922337203685477580), compared
  as an exact int; `ZapError.AMOUNT` reads "not exactly one amount, a positive number of msat at most
  922337203685477580". So `ZapRequest.sign` never signs one and `check_payout_invoice` never pays one.
- **Breaking** (P3R13-AUD-02, deletion): `RECEIPT_PAYMENT_HASH` and its judge rule are gone; the judges trust the
  `PaidZap` fields `read_zap_receipt` reads (documented on `PaidZap`).
- **Breaking** (P3R13-UX-L03, COR-02, LAT-01): `Report.check` writes the whole report as one rumor and reads it back
  with `Report.from_rumor` (nothing skipped), keeping only what a rumor cannot show (count ≥ workers, a guest's
  work/d/queue, an owner's balances, a negative worker since, a found reason that is no code, a scope that is a
  `Scope`); `Report.rumors` reads back every rumor it writes, `created_at` included. A queue or since past 2^53 − 1, an
  unknown state, work, unit or flag, or a value no tag holds (an int past CPython's `str()` limit, a wrong type) is
  `InvalidReport`. Deleted: `_digits_at_most` and the bound list of the old `check`. `Report.from_rumor` refuses a
  scope that is not a `Scope` (a str equal to one included).
- Docs (P3F13-2, MON-03): `Flag.NO_PAY_ADDRESS`, `check_payout_invoice` and `payout_destination` say every hold at the
  payee's destination (server, callback, invoice) is `no-pay-address`; only `payout-unreadable` carries no flag.
- Vector loader (P3R13-PAR-L01, ATT-01): `vectors_p3.load` keeps a `zap_receipt` case's `receipt` text before any
  harness number is read, so a 4400-digit (or `-0`, `1e3`, 2^64) receipt `created_at` is that case's
  `receipt-invalid`, never a whole-file failure.
- Tests: `tests/test_p3r13.py` (Pay `d` variants byte for byte, the deleted names, a chain Pay never standing in; the
  amount bound from text and as a builder, under the 640-digit int limit, a payout at a 2^63 − 1 server and a float
  `maxSendable`; no payment-hash reason; 34 report builds the reader refuses or skips and 7 it reads; the loader's
  text kinds).

### P3 R12 fixes (go-sharenote p3/integration b545d18, snps eaeb1e0)

- Vectors: `tests/vectors` = snps `vectors/` eaeb1e0 byte for byte (snp03-nsp 370, snp05 486, snp06 193, snp07 662,
  snp08 193 cases). The parity CLI is byte-identical to the Go CLI on all 23 files and `extra.json`;
  `fuzz-receipts.sh` go = js = py (its receipts now carry `created_at` at and past 2^53 − 1).
- **Breaking** (P3F12-1, deletion): a zap receipt whose `created_at` is above 2^53 − 1 is `receipt-invalid`, as every
  SNP-01 event — `read_zap_receipt` checks it with `verify_event`. Deleted: `RECEIPT_CREATED_AT`, the private
  `_receipt_signed` (its uint64 exemption) and `_receipt_in_range`, and `judge_payouts` / `judge_ln_payouts`'
  "past 2^53 − 1, last by receipt id" order: verdicts come back in the payment order alone.
- **New** `payout_read(z)` (P3F12-3, go-sharenote `snp05.PayoutRead`): the zap level of a payout judgement that needs
  no ledger — exactly one `payee`, 64 lowercase hex (`PayeeError`) or `ln:<address>`; for a key payee `parse_settles`,
  no single `settles` of 0 msat and exactly one `e`; for an `ln:` guest `parse_ln_periods`. Raises `SettlesError`.
- **Breaking** `check_payout_request(zr)` returns the `ZapRequest` and runs `parse_zap_request` first (its reason kept),
  then `payout-unreadable` for `lnurl` / `nonce`, a failing `payout_read` (an upper-case, missing, doubled or non-key
  payee; no settles; a `021000` or 21-digit msat; settles not adding up; a single of 0 msat; an `ln:` payout with a
  settles tag or another offer's `e`), two `P` or a `P` not 64 hex. `check_payout_invoice` uses it.
- **Breaking** (P3F12-2, P3R12-UX-01): `Report.check` (so `Report.rumors`) refuses a report or worker rate of more
  than 20 digits and a balance amount of more than 40 digits; `Status.rumor` runs `Status.from_rumor` on what it wrote
  and raises its `SharenoteError` (a rate past 20 digits among the rest). No builder writes what every reader refuses;
  a number past CPython's `str()` limit is refused, never a `ValueError`.
- Vector CLI (P3R12-ATT-03, MON-01): a `zap_receipt` case's `receipt` is read from its JSON text with the strict
  `read_event` (`vectors_p3.load` keeps it as `RawJSON`); a `payout_destination` announcement that is not a valid
  SNP-03 Pay gives `null` (held), never an abort.
- Docs: `payout_destination` takes the payee's current valid Pay version (P3R12-COR-03).
- Tests: `tests/test_p3r12.py` (the bound at 2^53 − 1 ± and 10^16 / 2^63 / 2^64 − 1, struct and text; the deleted
  names; a receipt at the bound judged last in either order; text-read refusals json.loads would accept — duplicate or
  unknown keys, `e0` / `.0` / 4400-digit / negative `created_at`; the receipt's own `P` not read; an empty request
  tag; each `payout_read` refusal and its order; `payout_read` = the judges' zap level; builders' digit bounds incl.
  5001-digit ints; a re-cased block report `sig`, P3R12-AUD-02).

### P3 R11 fixes (go-sharenote p3/integration b980652, snps 60c4bb2)

- Vectors: `tests/vectors` = snps `vectors/` 60c4bb2 byte for byte (all zap receipts re-signed with the request's `e`;
  snp05: new kind `payout_destination` 5, `check_invoice` 27 with `"payout": true`, `zap_receipt` 73, `bolt11` 42,
  `part` 16, `receipt` 40, `judge_payouts` 109, `judge_ln_payouts` 29; 21/40/41/161/4400-digit cases in every kind
  the bound touches); `tests/legacy/snp04.json` = go-sharenote `internal/vectors/legacy` (its 30-digit reward is now
  20). The parity CLI is byte-identical to the Go CLI on all 23 files and `extra.json`; `fuzz-receipts.sh` go = js = py.
- **New** `sharenotelib._dec` (P3F11-1, SNP-01 §Decimals): `is_dec` / `dec` / `pos` / `number` / `u64` /
  `json_int`, `MAX_DIGITS` 20, `MAX_AMOUNT_DIGITS` 40, `MAX_WEIGHT_DIGITS` 160 — the one bounded-decimal reader; every
  `int()` on untrusted text is routed through it (offer `per_note` rate/cap/period, `reward`, `closes`, `via`; zap
  request `amount`; `settles` and `period` msat and start; receipt reward, pay amount and weight, `cap_applied`, `closed`;
  quote amount; report and status rates, `progress`, `queue`, `priority`, balance amounts; SNP-03 `max`, `horizon`,
  `price`, `min`, `expiration`; SNP-09 terms and port; SNP-07 `retry_after`; `types.parse_amount`; protojson integer
  literals; the strict event reader's `created_at` (more than 16 digits: `created-at-range` by length, saturating to
  2^64 − 1) and `kind`). `_json.loads` reads integers with `json_int`. Python-specific: a 4400-digit value no longer
  raises `ValueError` out of any reader (P3R11-ATT-01, PAR-01, LAT-01).
- **Breaking** bounds: `snp03.is_decimal` and every SNP decimal at most 20 digits (amounts were unbounded); an SNP-08
  `balance` amount past 40 digits makes the report invalid; a bolt11 amount is 1–19 digits without leading zeros
  (**`001n` and `01n` no longer read**, reversing P3F10R-2(c)): `snp05.MAX_BOLT11_DIGITS` = 19. `retry_after` with a
  leading zero is unreadable (the default).
- **Breaking** `read_zap_receipt` (P3F11-3): the request has exactly one `e` of 2 or more elements and the receipt's
  `e` tags of 2 or more elements are exactly one, byte-equal to it (a relay hint allowed, a 1-element `e` skipped);
  else `receipt-invalid`.
- **New** `check_payout_request(zr)`, `check_payout_invoice(zr, server, inv, network, tried)`,
  `ZapError.PAYOUT_UNREADABLE` = `payout-unreadable` (P3F11-4): `parse_zap_request`'s reason, then held for an `lnurl`
  or `nonce` tag, no / two / upper-case / 1-element `e`, two `P` or a `P` not 64 hex, then every `check_invoice`
  check. `parse_zap_request` and `check_invoice` are unchanged (order and access payments).
- **Breaking** `payout_destination(payee, pay)` (P3F11-5, deletion): the `zappable` parameter is removed; the first
  `lightning` destination only, else None (held).
- `payout_zap` raises `PayeeError` for a payee that is not 64 lowercase hex (UX-L01), `PayoutOfferError` for the offer.
- `snp07.AuthCheck.verify` checks a struct event's id, pubkey and sig as lowercase hex (`bad-sig`) before the replay
  check (P3F11-2, go-sharenote order). Every other signature entry point already used `verify_event` (lowercase).
- P3F11-6: no reader depends on a bolt11 decoder — sharenotelib has none (a test asserts no module imports one); the
  receipt's signature check has no `created_at` bound and `judge_payouts` places it `created-at-range`.
- Tests: `tests/test_p3r11.py` (attack tests for each rule, Python-specific ones marked: every vector file under a
  640-digit `int()` limit, the `int(` AST guard, 4400 digits to every reader, the `e` copy, `payout-unreadable` and its
  order, the first destination only, struct forms before replay, a re-cased found `sig`).

### P3 R10 fixes (go-sharenote p3/integration 04c2cb3, snps 2d2d7f9)

- Vectors: `tests/vectors` = snps `vectors/` 2d2d7f9 byte for byte (snp05: new kind `bolt11` 38, `zap_receipt` 62,
  `judge_payouts` 107 with hex offers and the `e` tag, `judge_ln_payouts` 27, `plan_settles` 38; snp01-events
  `event_verify` 19). The parity CLI reads the `bolt11` kind and is byte-identical to the Go CLI on all 23 files and
  `extra.json`; `scripts/parity/fuzz-receipts.sh` gives go = js = py.
- **New** SNP-05 `read_bolt11(s) -> Bolt11 | None`, `Bolt11(amount_msat, payment_hash)`, `MAX_BOLT11`, `MAX_ZAP_MSAT`
  (P3F10-2, P3F10R-2): the minimal reader of SNP-05's grammar — lowercase bech32 (never bech32m), at most 7089
  characters, hrp `ln` + `[a-z]+` + an optional amount (leading zeros allowed, multiplier m/u/n/p, p digits ending
  in 0, at most ⌊(2^63 − 1) / 10⌋ msat), tagged fields ending exactly at the 104-character signature, exactly one `p`
  of 52 characters with its last 4 bits 0. Nothing else (signature, `h`, `x`, feature bits) is read.
- **Removed** (deletion, P3F10-1/2): the private BOLT 11 decoder `sharenotelib._bolt11` (ECDSA, recovery, per-field
  rules) and the Go-URL emulation of the `lnurl` tag (`_nip57_lnurl`, `_go_request_uri`, `_go_onion_host`,
  `_go_valid_escapes`, `_GO_SPACE`).
- **Breaking** `read_zap_receipt`: the bolt11 read by `read_bolt11` (it must carry an amount, the request's); the
  invoice's `h` is no longer compared (P3F10-2); a zap request with any `lnurl` tag is `receipt-invalid` (P3F10-1);
  the receipt's `sig` is 128 lowercase hex and the description is read by the strict `read_event`, so a re-cased
  request `sig` does not read either (P3F10-3).
- **Breaking** `p` is the payee (P3F10-4): `ZapError.SERVER_KEY` and the payer's `p` check in `check_invoice` are
  removed; `receipt-signer` judges the signer against `Ledger.server_key` only, never the request's `p`.
- **Breaking** the `e` tag (P3F10-5, P3F10R-3): a payout (`settles` and `ln:`) needs exactly one
  `["e", <64 lowercase hex>]` naming the offer (elements after the value ignored), else `PayoutOfferError` (a
  `SettlesError`) and it settles nothing; a held receipt or `ln:` period of another offer refuses the zap; the issuer's
  books (`plan_settles`, `plan_ln_periods`) treat a pending or settled zap without it as naming nothing.
  `ln_guest_zap` writes the `e`; **new** `payout_zap(payee, offer, settles, relays, created_at)` (twin of Go
  `snp05.PayoutZap`: `p` = payee, `payee`, `e`, then the settles tags).
- `Ledger.server_key` / `LnLedger.server_key` document that a reader keeps every key it ever learned (P3F10-7).
- `judge_payouts`' settled set is a chunked sorted list (`_SpanSet`, blocks of 512, P3F10-6); a newest-first
  doubling test (40k → 80k, best of 3, at most ×3.2).
- Tests: `tests/test_p3r10.py` (grammar table + property + mutation tests, Python-specific non-ASCII digit and
  non-`str` cases, lnurl, sig case, strict description, `e` rule, builders, the span set against a plain list);
  `tests/bolt11fx.py` shrunk to an unsigned writer (bech32 or bech32m); the R9 tests of the deleted decoder and URL
  rules removed.

### P3 R9 fixes (go-sharenote p3/integration 5e0cbc9, snps 49f2d38)

- Vectors: `tests/vectors` = snps `vectors/` 49f2d38 byte for byte (snp05 new `zap_receipt` 20, `check_invoice` 12,
  `plan_settles` 36, `judge_payouts` 99, `judge_ln_payouts` 24, `plan_ln_periods` 9; snp03-nsp `nsp` 81). The parity
  CLI is byte-identical to the Go CLI on all 23 files and `extra.json`.
- **New** SNP-05 `read_zap_receipt(ev) -> PaidZap` (P3F9-1, P3F9P-2…5, P3F9P-11): the full NIP-57 read of a
  kind:9735, ported from go-sharenote `ReadZapReceipt` and the nmilat readers it is built on (`nip57.ValidateZapReceipt`
  / `ParseZapReceipt`, `nip57/bolt11.DecodeWith` with every feature bit accepted; private `sharenotelib._bolt11`):
  valid id and signature (created_at any uint64), exactly one `p` / `bolt11` / `description`, no `nonce` on the
  receipt or its request, the description the request's canonical serialization byte for byte, NIP-57's strict
  request reading (lnurl, `e`, `P`, an int64 amount), the BOLT 11 invoice read in full (checksum, ≤ 7089 characters,
  node signature verified against `n` in low S or recovered, one `p` and `s`, `d` xor `h`, minimal `x`/`c`/`9`), its
  description hash the description's SHA-256, its amount the request's, the receipt's `p` the request's. Every
  failure is `ReceiptError(RECEIPT_INVALID)`. `ZAP_RECEIPT_KIND`.
- **Breaking** SNP-05 receipt rule (P3F9-1, P3F9P-1, P3F9P-6): `Ledger` and `LnLedger` gain `server_key(key) -> bool`
  (a set: the payee's LNURL-pay server keys, an address change keeps the old ones). `receipt-signer` now also refuses a
  signer the ledger does not name; a zap request the issuer did not sign is refused (`PayoutSignerError`, verdict
  `receipt` null) **before** `receipt-duplicate`, so a stranger's request never takes a payout's payment hash
  (P3R9-PAR-01).
- **Breaking** SNP-05 payer (P3F9-2, P3F9P-7): `check_invoice(zr, server, inv, network, tried)` — `tried` a predicate
  over payment hashes (None: none); `Invoice.payment_hash` (required). New reasons `ZapError.SERVER_KEY` (the request's
  `p` is not the server's nostrPubkey; right after allowsNostr) and `ZapError.INVOICE_PAYMENT_HASH` (missing, not 64
  lowercase hex, or already paid or tried; last).
- **Breaking** SNP-05 planner (P3F9-4, P3F9-5, P3F9P-8…10, P3R9-COR-03; PREFER DELETION): `Due.msat` is deleted —
  every amount comes from `Ledger.owed`; nothing owed returns `([], [])` (the "nothing owed" error is gone, also in
  `plan_ln_periods`); `plan_settles` refuses due periods not ascending, a ledger amount that is not a non-negative int
  and a pot owing 0 msat (`SettlesError`); a tag refused `already-paid` is a gift only at the msat its periods owe,
  else they reopen. `SentError` is now a sibling of `SettlesError` (P3R9-UX-L03), not a subclass. `SentState` docs:
  a pay error or timeout stays `PENDING`; `FAILED` is final only when the wallet reports the hash failed with nothing
  in flight (P3F9-3); a `settled_at` of 0 is a real time.
- **Breaking** SNP-03 (P3R9-AUD-04, P3F9-8): `receipt-key-shared` also refuses one url with two 32-byte receipt keys
  (the url → key map), over the groups that decode only.
- Tests: `tests/test_p3r9.py` (99 cases: every receipt refusal incl. Python-specific created_at / bool / dict input /
  int64 amount, BOLT 11 refusals and bounds, a 2 500-receipt Go-vs-Py fuzz found one host-escape gap, fixed; the
  stranger hash-steal in both orders, server keys, the payer, the planner, a 20 000-payment `plan_settles` scale test,
  one url one key); `tests/bolt11fx.py` (a BOLT 11 writer for them).

### P3 R8 fixes (go-sharenote p3/integration 2c5f3ce, snps b069b70)

- Vectors: `tests/vectors` = snps `vectors/` b069b70 byte for byte (snp03-nsp `nsp` 79 / `nsp_group` 120 /
  `auto_accept` 34, snp05 `plan_settles` 27 / new `plan_ln_periods` 9 / `judge_payouts` 87 / `judge_ln_payouts` 22,
  snp07 `checks` 72 / `auth` 36); the snp07 proto copy is snps' (the `later_receipt` comment). The parity CLI is
  byte-identical to the Go CLI on all 23 files.
- **Breaking** SNP-05 issuer books (P3F8-1, P3F8P-1…4): `plan_settles(due, sent, ledger)` plans from the issuer's own
  wallet — `Sent(zap, payment_hash, state, settled_at)` with `SentState.PENDING` / `SETTLED` / `FAILED` — never from
  zap receipts: settled payments judged in wallet order (`settled_at`, then the payment hash) with the readers' two
  levels; good spans, spans of tags refused `already-paid` and every span a pending zap names stay out; an order-free
  refusal (`unknown`, `not-final`, `range-end`, `amount`) or a zap refused whole reopens; a failed payment names
  nothing. `plan_ln_periods(due, sent, guest, ledger)` for `ln:` guests (the 24 oldest open periods, the rest).
  `SentError` (a `SettlesError`) refuses books that are not a wallet's. The owed-only planner is private
  (`_plan_owed`) and the doc's "refused tags' periods owed again" sentence is gone.
- **Breaking** SNP-05 receipts (P3F8-2, P3F8-3, P3F8P-5…7): `PaidZap(zap, payment_hash, receipt_id, receipt_pubkey,
  receipt_created_at)`; a receipt counts only with `created_at` ≤ 2^53 − 1 (an int, never a bool or float), a 64-hex
  payment hash, signed by the zap request's `p`, and first of its hash in (created_at, id) — else the verdict's `err` is
  a `ReceiptError` (`RECEIPT_CREATED_AT` / `RECEIPT_PAYMENT_HASH` / `RECEIPT_SIGNER` / `RECEIPT_DUPLICATE`), the
  payment not judged; out-of-range ones listed last by receipt id. A request paid again after its retry is judged
  afresh (`already-paid`). Verdict `err` is typed `SharenoteError`.
- **Breaking** SNP-03 payer dial guard (P3F8-4, P3R8-ATT-02, COR-08, PAR-02): `payer_fetch(url, timeout,
  max_bytes=MAX_PAYER_ANSWER, headers=None) -> PayerAnswer` replaces `payer_opener` (deleted with its urllib redirect
  handler): `timeout` bounds the whole fetch — redirects and every byte of every body, a slow drip cut at the deadline
  as Go's `Client.Timeout` — and at most 64 KiB is read; only 301/302/303/307/308 are followed, to https, at most
  `MAX_PAYER_REDIRECTS` (the 5th followed, the 6th refused, every hop of a loop counted; `payer_check_redirect`).
  `PayerDialError` (`reason` `scheme` / `not-public` / `redirect` / `too-large` / `timeout`); `PayerRedirectError` is
  one.
- SNP-03 (P3F8-5): `WHY_RECEIPT_KEY_SHARED` ("receipt-key-shared"): a version listing one 32-byte `receipt_pubkey` at
  two endpoint urls (any groups, skipped endpoints included) has no usable group; checked after `no-endpoint`.
- SNP-07 (P3F8-6, P3R8-UX-L01): client check 1 takes a coinbase lock time below its height (the template's, or the
  AuxCommit's) and below `MAX_HEIGHT_LOCK` (500 000 000) instead of lock time 0 (BIP54); `AuthCheck.verify` documents
  its real why order and the always-required payload, hashed once.

### P3 R7 fixes (go-sharenote p3/integration a848388, snps e426245)

- Vectors: `tests/vectors` = snps `vectors/` e426245 byte for byte (snp03-nsp `pay` 72 + `public_addr` 36, snp05
  `judge_payouts` 73 / `judge_ln_payouts` 22 / new `lnurl_callback` 25, snp07 `auth` 34 / `receipts` 60 / `reports`
  163, snp09 `price_edges` 17 / `keyed.calls` 46). The parity CLI is byte-identical to the Go CLI on all 23 files.
- **Breaking** SNP-05 payouts in payment order (P3F7-4, P3F7-8, P3F7O-1…4): `judge_payouts(paid, ledger)` and
  `judge_ln_payouts(paid, guest, ledger)` take `PaidZap(zap, receipt_id, receipt_created_at)` — the zap request with
  its zap receipt — and judge in `paid_before` order (receipt created_at, then receipt id). `zap_before` and the
  zap-request order are deleted; verdicts carry `paid` (the `PaidZap`) instead of `zap`. `TAG_PAID` ("paid") is
  renamed `TAG_ALREADY_PAID` ("already-paid"). Settled spans are kept sorted and bisected (no linear scan per tag).
  `plan_settles` documents that a refused tag's period is owed again once its zap is judged.
- SNP-05 callback (P3F7-2, P3F7O-7/8): `check_callback(callback)` — an exact grammar (lower-case `https://`, a host of
  `[A-Za-z0-9.-]` or a bracketed IPv6, an optional 1–5 digit port, visible ASCII, no `\` or `#`), never a URL parser;
  `ZapError.CALLBACK`.
- SNP-03 dial guard (P3F7-2): `payer_opener(timeout)` — an `OpenerDirector` that speaks https only, dials only the
  resolved addresses `public_addr` allows (checked on the address connected to: no DNS rebinding), never through a
  proxy (`HTTPS_PROXY` ignored), and follows at most `MAX_PAYER_REDIRECTS` (5) redirects, each to https;
  `NotPublicError`, `PayerRedirectError`.
- **Breaking** SNP-03 Pay (P3F7-1, P3F7O-5/6, P3R7-EXT-01): every element of a pay tag after its method is at most
  `MAX_PAY_DESTINATION` (2048) bytes, checked first, and carries no secret; `%HH` escapes are decoded once and an
  escape left after that pass counts as a secret (the repeated decoding is deleted). A tag of another method is
  skipped whatever its shape; "no pay tag" counts tags, so `Pay.destinations` may be empty (`to_event` still needs
  one). `public_addr` refuses text that is not an IP address instead of raising (P3R7-PAR-04).
- **Breaking** SNP-09 (P3F7-3, P3F7-11, P3R7-PAR-06): `keyed` together with `session` is no usable price (`Terms`,
  so the header reader, the MCP reader and a `Service`'s configuration); a 0-byte body is no body on the send and
  the read side; the `sharenote` tag has exactly two elements.
- **Breaking** SNP-07 (P3F7-7, P3F7-9, P3R7-COR-05/06): `Submitted.receipt_pubkey` (the called endpoint's key) is
  checked first in `receipt_names` (`receipt-other` otherwise); `later_receipt` matches on `receipt_pubkey` and the
  submission fields, never `instance_id`. `Standing.NOT_LANDED` is `Standing.HANDED_ON` ("handed-on"), texts "its
  node accepted the block" / "said it delivered the block"; the judged-set key `handed_on`. NIP-98: `u`, `method`
  and `payload` of exactly two elements, at most one `payload` (else why `shape`), the payload compared byte for byte
  (else `payload-mismatch`). `check_block` runs step 2 (`admits`) before step 3's sizes.

### P3 R6 fixes (go-sharenote p3/integration 296dad4, snps 6b96b3b)

- Vectors: `tests/vectors` = snps `vectors/` 6b96b3b byte for byte (snp03-nsp `pay` 61 + `public_addr` 35, snp05
  `judge_payouts` 61 / `judge_ln_payouts` 22 / `zap_request` 11, snp06 `order_decision` 55, snp07 `auth` 27 /
  `block_checks` 42 / `decode` 41 / `reports` 162, snp09 `keyed.calls` 42). Protos copied from snps (comments only;
  the generated modules are unchanged). The parity CLI is byte-identical to the Go CLI on all 23 files.
- **Breaking** SNP-05 payouts judged by one pure function (P3F6-4, P3F6O-1/2/3): `judge_payouts(zaps, ledger)` and
  `judge_ln_payouts(zaps, guest, ledger)` replace `check_payout`, `check_ln_guest_payout`, `paid_msat`, `ln_paid_msat`,
  `Payout`, `LnPayout` and the ledgers' `paid` (deleted). Every zap is judged in the (created_at, id) order
  (`zap_before`), whatever order it was met in; one `PayoutVerdict` / `LnPayoutVerdict` (`err`, `spans` / `periods`,
  `refused`, `paid_msat`) per zap, in that order. `ZapRequest.id` is set by `parse_zap_request`. A single through a
  non-final part is refused `not-final` and never "named twice" nor cut out of a range; a range end also named by a
  single makes the zap not in form; `not-final` (an end or a period inside) comes before `range-end`.
  `plan_settles` documents that the issuer leaves out every period a sent, not failed zap names (MON-01).
- **Breaking** SNP-03 Pay (P3F6-2, P3F6O-5/6/7): an LNURL host is a DNS name (`is_domain`), never an IP literal or
  `localhost`; `secret=` is also found behind repeated `%HH` escapes; `decode_lnurl` refuses non-ASCII data.
  `snp03.public_addr(ip)`: the addresses a payer may dial after DNS resolution.
- **Breaking** SNP-09 caller proof (P3F6-1): exactly one `u` and `method`, at most one `payload` (exactly one with a
  body, the empty body's hash without one), each of two elements, compared byte for byte, before the NIP-98 checks.
- **Breaking** SNP-07 block reports (P3F6-3): `ReportCounter` deleted; `judge(reports, view) -> Judgement` (one
  `JudgedBlock` per (announcer, chain, block): strongest standing, the evidence with the lowest receipt digest then
  claim value, its text; `against`, `count`), re-run whenever the chain view changes. `will_count(ev, versions,
  registry, view)` is `verify_block_report` + `judge`. `late` is backed exactly like `withheld`; `later_receipt` must
  carry the same `instance_id` and `receipt_pubkey`. `ReportClaim.text` and the `TEXT_*` constants (the `unconfirmed`
  text reworded). `MAX_REPORT_BRANCH` is 30.
- SNP-07 auth (P3F6-6): `WHY_SHAPE` — another kind, or not exactly one `u` and one `method` tag each with a value, is
  `auth-invalid` why `shape`, checked before the replay window and the signature.
- SNP-07 step 2 on the wire (P3F6-5): `read_submission_head` / `SubmissionHead`, `Template.admits`, `Verifier.admit`
  and `read_submission(raw, admit)` — a submission step 2 refuses is never parsed; **breaking** `check_block`: more
  AuxCommits than the template's is `block-malformed`, unsigned.
- **Breaking** SNP-07 receipt reasons (P3F6-7): `REASON_CODES` replaced by `reason_codes()` (a copy of the display
  list); a v1 receipt is checked against a separate frozen list and the literal States 0–6.
- Tests: `tests/test_p3r6.py` — attacks for every rule above (caller-tag tricks, SSRF ranges and LNURL hosts, payout
  histories in any order, auth shape before signature, admit before parse, frozen reasons, judge order-free/reorg).

### P3 R5 fixes (go-sharenote p3/integration e191a1c, snps 1056399)

- Vectors: `tests/vectors` = snps `vectors/` 1056399 byte for byte (descriptors `BlockReport.later_receipt`,
  snp03-nsp 289, snp04 201, snp05 160 with `refused`, snp07 report standings / `chain_view` / auth `header` / step-1
  bounds / v1 receipt values / credit order, snp09 `keyed.calls` 31). Protos copied from snps and regenerated
  (`BlockReport.later_receipt = 6`, FROZEN comments). The parity CLI is byte-identical to the Go CLI on all 23 files
  (`extra.json` included); `auth` reads an input with neither `header` nor `event` as no value at all.
- Strict JSON (P3R5-LAT-01): the string pattern of the value-budget pre-count is linear — every opening quote matches,
  an unterminated string runs to the end — so ~1 MiB of 70 000 commas and escaped quotes is refused in ~50 ms (was
  O(n²): 390 kB took 279 s). `parse` no longer pauses the collector: `gc.disable()` is process-wide and not safe under
  threads (it stops every thread's collection and races an application's own setting); `Obj` keeps one dict, `keys`
  is a property, so a large text still parses within the budget.
- Hosts (P3F4-11, P3F5-10, P3F5O-1/4/5): `_hostrule` (go `internal/hostrule`): one host rule for endpoints, relay URLs
  (`snp03.is_relay_url`: `wss://` + host rule + optional path, no query, fragment or user info — every SNP's relays),
  stratum URLs (`snp04.is_stratum_url`: lowercase scheme, host rule, port required) and LNURLs.
  `snp03.decode_lnurl` (LUD-01 bech32, hrp `lnurl`, ≤ 2048 chars, no 90-char cap) and `snp03.is_lightning_destination`:
  a Pay `lightning` destination outside it makes the whole announcement not valid.
- SNP-09 (P3F5-1, P3F5O-6): `snp09.read_auth` (`AuthReadError`, `MAX_AUTH` 16 KiB): `Sharenote-Auth` read by
  `nostr.read_base64_event` — canonical padded base64, then `read_event` — the reader SNP-07's `read_auth_header` now
  shares; `check_caller` uses it (an unreadable value fails check 9).
- SNP-08 sender side (P3R5-PAR-02): `giftwrap.seal_with` / `wrap_with` refuse a rumor holding U+FFFD or a lone
  surrogate (`RumorTextError`); a seal holding U+FFFD is dropped on both unwrap paths (test).
- SNP-05 payouts (P3F5-4, P3F5-5, P3F5O-2/3), **breaking**: `check_payout` returns `Payout(spans, refused)` and
  `check_ln_guest_payout` `LnPayout(periods, refused)` (`TagRefusal(index, reason)`, `TAG_UNKNOWN`, `TAG_NOT_FINAL`,
  `TAG_RANGE_END`, `TAG_PAID`, `TAG_AMOUNT`): zap-level faults still raise; a bad tag settles nothing and blocks
  nothing; `paid_msat` / `ln_paid_msat` sum the good tags; an `ln:` payout's period tags name one offer.
- SNP-04 (P3R5-UX-L02): `HELP_POOL_USERNAME`, `HELP_NIP05_ROOT` — SNP-04's SHOULD texts word for word (test).
- SNP-07 auth (P3F5-8, P3F5S7-5): `WHY_HEADER` — no authorization value, or one `read_auth_header` does not read, is
  auth-invalid why `header`; a forged signature stays `bad-sig`.
- SNP-07 step 1 (P3F5-6, LAT-02): `canonical_submission_wire` — one linear pass over the received bytes before any
  message is built, with the list bounds `MAX_SUBMISSION_AUX` 255 and `MAX_SUBMISSION_BRANCH` 30 (submission and each
  AuxCommit); `read_submission` uses it (a 64 KiB empty-AuxCommit flood stops at entry 256); `check_block` indexes the
  submission's aux by chain once.
- SNP-07 receipts (P3F5-9): under `snp07-receipt-v1` a chain state outside 0–6 or a reason neither empty nor a v1 code
  has no encoding (`receipt-shape`).
- SNP-07 reports (P3F5-2/3/8, P3F5S7-1/2/3/7), **breaking**: `BlockReport.later_receipt` read as signed (unknown key
  not valid, unknown tag unknown-version), same announcer / group / submitter / template / submission received
  ≥ `LATER_RECEIPT_GAP` (5 000 ms) later, verified after the receipt (its own code, e.g. `receipt-sig`);
  `ReportClaim.still_held`, `ReportClaim.standing(view)` (`Standing`: accusation, landed, not-landed, unconfirmed,
  unverified; `Landed`, `ChainView`) and `text(view)` (SNP-07's table); `ReportCounter.add(report, view)` keeps each
  block's strongest standing, `count(announcer, standing)` replaces `not_landed`, `ReportClaim.counts` removed;
  `will_count` for the publishing side; `x` tags exactly 3 elements, `p` exactly 2.
- SNP-07 credits (P3F5-7, P3F5S7-4, MON-02): refusal order `cap-range` (2^64 and negative caps too) → `overflow` →
  `duplicate` → `payment-horizon` → `unmappable` → `received`; an unmappable payment received short is held whole at
  what arrived.
- Tests: `tests/test_p3r5.py` (145 attack and property tests: the 1 MiB unterminated string on `parse`, `read_event`
  and `decode_report_content`, the collector under threads, relay/stratum/LNURL host attacks, 13 `Sharenote-Auth`
  spellings, why header, wire bounds and a wire = re-encoding oracle property, v1 receipt values, the credit order,
  later-receipt mismatches, x/p arity, standings and texts, sender-side U+FFFD, help texts).

### P3 R4 fixes (go-sharenote p3/integration d8fb722, snps 7dd5cda)

- Vectors: `tests/vectors` = snps `vectors/` 7dd5cda byte for byte (snp01-events `plaintext_read`, snp04 `nip05-root`,
  snp05 `paid_msat`, snp07 auth `header`, non-canonical block checks, claim answers and `not_landed`, `cap-range`).
  The parity CLI is byte-identical to the Go CLI on all 23 files (`extra.json` included); the `event_verify` harness
  reads an object's unpaired surrogates as U+FFFD, as the reference does (P3R4-PAR-03).
- SNP-01 (P3F4-10): `nostr.read_plaintext` (and `has_replacement`): a seal or rumor plaintext holding U+FFFD in its
  content or a tag — raw, `\ufffd` in either case, or an unpaired surrogate escape — is malformed, before the
  created_at bound. `giftwrap.unwrap_with` reads both layers with it, so a remote signer's replaced bytes drop the
  wrap like the local key's invalid UTF-8 (PAR-02 attack tests on both paths).
- Strict JSON (P3R4-LAT-01): the 65 536-value budget is counted on the text before `json.loads` builds anything
  (exact for a valid text); nesting is checked on the brackets, not by a walk; objects of a text without `\u`
  escapes are built without a constructor call and with the collector paused. A 1 MiB flood is refused in ~6 ms
  (was ~350 ms).
- SNP-03/04 (P3F4-6, P3F4O-1/2): `snp03.is_domain` refuses a numeric last label (all digits, or `0x` + hex) — NIP-05,
  `ln:` and every Lightning address; snp04's DNS name is that one. New why `nip05-root` (`WHY_NIP05_ROOT`): a bare
  DNS name whose part before the first `.` is not a coin address, checked before `pool-username`.
- SNP-05 (P3F4-7): `paid_msat(ledger, spans)` / `ln_paid_msat(periods)` — what an accepted payout adds to `<paid>`,
  a range's msat once.
- SNP-07 auth (P3F4-5): `read_auth_header` (`AuthHeaderError`): `Nostr ` (case-sensitive), ≤ 16 KiB, canonical padded
  base64, then `read_event`; `Verifier` uses it, never the lenient `decode_auth_event`.
- SNP-07 blocks (P3F4-1, P3F4S7-2, ATT-04): `submission_bytes` (canonical protobuf; `SubmissionFormError` for an
  unknown field), `read_submission` (step 1: size, then the canonical bytes — anything else `block-malformed`,
  unsigned), `is_canonical_submission`; `submission_digest`, `own_check` and `Client` use the canonical bytes; the
  server path refuses non-canonical or unparseable submissions `block-malformed`, never INVALID_ARGUMENT;
  `refusal_disproved` re-runs only on canonical bytes, once per report (`rerun`, `disproves`).
- SNP-07 reports (P3F4-3, P3F4-8, P3F4-9, P3F4S7-1/6, ATT-05): `ReportClaim.state` / `delivered` / `counts` (only
  withheld over a pending, not-delivered answer counts); `ReportCounter.not_landed`, an accusation upgrading a
  did-not-land block whatever the order; a claim tag has exactly 3 elements; `template.chain` must be `parent.chain`;
  every claim's chain is checked before any backing; list caps (`MAX_REPORT_CHAINS` 255 for `aux` and receipt
  chains, `MAX_AUX_ENTRIES` for `template.aux`, `MAX_REPORT_BRANCH` 32 per branch) before any entry is read
  (`_pjson.decode(limits=…)`).
- SNP-07 credits (P3F4-4, P3F4S7-4, MON-03): refusals in the order `cap-range` (new `CapRangeError`, a cap outside
  31–400 d) → `received` → `duplicate` → `payment-horizon`; the hash memory is a fixed 400 d; stored state
  (grace_used, zaps, payment records, paid_until, next.from) outside u64 is `overflow`.
- SNP-07 error codes (P3F4S7-5): `TimeRollError` is `time-roll`, `DeltaParentError` `delta-parent`, `cap-range` added;
  a test pins the codes to SNP-07 §Error codes (read from `$SNPS_DIR`).
- README: the generated-protos rule for other Python packages (EXT-05) and how bound protobuf bytes are read (ATT-04).

### P3 R3 fixes (go-sharenote p3/integration 77fae94, snps 04a8d98)

- protos: `ReceiptBody.submission_digest` (12); `TemplateParent` → `CheckedTemplate` (+ `slot`, `aux_branch`,
  `aux`); `BlockReport.coinbase` → `submission` (5). Regenerated; `tests/vectors` = snps `vectors/` byte for byte.
- Strict reading (P3F3-4, P3F3-7): `_strictjson` refuses invalid UTF-8 (never U+FFFD; an unpaired surrogate escape
  still reads as U+FFFD) and texts of more than 65 536 values (`MAX_VALUES`). `Event.from_json` is `read_event`;
  `Event.from_dict` and `verify_event` refuse a key outside the seven, kind > 65535, a wrong type and a lone surrogate
  (Python's non-UTF-8); `Event()` no longer rewrites strings to U+FFFD (the id serialization still never fails).
- snp03: a host whose last label is numeric (digits, or `0x` + hex) must be a dotted quad (P3F3-5); `xn--` labels
  LDH only.
- snp04: `pool-username` (a `.` in row 4, or a base58check / bech32(m) coin address), checked before `rig-name`;
  rig names lose `.` (P3F3-8).
- snp06: `PaymentOutcome.NO_ORDER` (no `e`, an empty one or two: held whole, order ""), the hash looked up first;
  `Provider.paid` is private (`_paid`, reached only through `payment`); payments indexed by order (`held_for`,
  `forget`, LAT-02); `Customer.set_limit(0)` keeps 0 (every quote `over-own-limit`), None clears, negative raises
  `NegativeLimit` (P3F3-3).
- snp07: receipts bind the submission (`submission_digest` in the encoding and in `receipt_names`); `CheckedTemplate`
  digests (`checked_template_of`, `CheckedTemplateError` = `checked-template`); `refusal_disproved` re-runs
  `check_block` on the bound template and submission bytes after the signatures (the AuxPoW-only disproof and
  `parent_passes` are gone); `withheld` backed only by pending/accepted with no reason at tip + 1; unknown claim
  values listed in `VerifiedReport.unknown`, all unknown `ClaimVersionError` (`claim-version`); submission ≤ 64 KiB
  as a cheap check; report codes `receipt-*` › `claim-version` › `report-claim` › `report`; every error a stable code
  (`version-mask`, `aux-root-marker`, `extranonce-marker`, `bits-target`, `event-shape`, `key-quota`,
  `nearly-full`, …); `parse_features` reads the first 32 raw elements; commitment and extra-nonce after the BIP34
  push (`commit-place` / `extranonce-place`); credits keep hashes 400 d (`MAX_CAP_SECONDS`), hold an unmappable
  payment's excess (unlisted), and refuse a price, carry or credit_seq outside 0 … 2^64 − 1 as `overflow` (MON-06).
- snp08: `Status.from_rumor` refuses a valued tag without its value and a `progress` without both; `ask_status`.
- vectors_cli: `event_hex`, `event_verify`, `ask_status`, report `why` / `unknown_claims`, the provider script's
  `paid` step through `payment` (`script_payment`); byte-identical to go's CLI on all 23 parity files.

### P3 R2 fixes (go-sharenote p3/integration 0e1d8b8, snps fe5de96)

- protos (EXT-03): the shared protos are generated under their canonical names into the `sharenote` namespace
  package (`sharenote.types.v1.types_pb2`, `sharenote.snp07.v1.snp07_pb2` / `_grpc`), byte-identical to snps;
  `sharenotelib.typesv1` and `sharenotelib.snp07.snp07_pb2` are gone (`snp07.pb` stays).
- Strict reading (P3F2-1): `_strictjson` (one value, exact keys once, nesting ≤ 64, literal numbers, U+FFFD per bad
  byte); `nostr.read_event` / `read_code` (SNP-01 §Reading an event; `created-at-range` saturated, no id);
  `giftwrap.unwrap_with` reads seal and rumor with it; `_pjson` for protojson content.
- snp03: every number an integer literal, uint32 a number or exact decimal string, enums by name only, canonical
  padded base64 (ATT-05); `is_endpoint_url` is the byte grammar of SNP-03 (LDH host or RFC 5952 IPv6, ATT-08).
- snp04: `rig=<secret>` without `!` is `rig-auth: not-critical`; unnamed errors answer `internal`; White_Space
  before forbidden-char (explicit set); lone surrogates read as U+FFFD; one via check `event signed by the note's
  identity`.
- snp05: payout zaps signed by the issuer (`ZapRequest.signer`, `PayoutSignerError`); `plan_settles` folds the
  run with the most owed periods; 0-msat periods only inside a range; `LnLedger` with exact `ln:` periods;
  `Settled.received_msat` required, `received()` returns `(request, excess)`.
- snp06: provider-wide `PaymentRecord`s by hash (`HASH_KEEP`, `refunded(hash, now)`, `held()`, `held_for()`,
  `payment_of()`, `NotHeld`, store payment methods); unknown orders and excesses held; `max_msat` 0 refuses,
  `over-own-limit`.
- snp07: `coinbase-shape`, `height-push` (`height_push`); `Template.features` rules (`features`) and
  `parse_feature_list`; `HELD_REASON_OVERPAID`; tip timer under churn; `template_digest` and false refusals
  (`own_check`, `false_refusal`, `submit_reaction_of`, `false-refusal`, `receipt-version`); receipt keys per group;
  strict report content, `false-refusal` claims, counting by (announcer, chain, block); credits by payment hash
  (`duplicate`, `payment-horizon`, `received`, overpaid excess, a 0-s limit holds whole, price ≤ 2^64 − 1);
  adjustment reasons decrease | transfer only; `ReplayGuard` ported from go (live-id quota and reserve,
  `MemoryNearlyFullError`, time buckets, 256-id sweeps).
- snp08: a created-at-range refusal names no rumor (no `e`); `found` reasons, `period-open`, issuer-wide balances.
- vectors_cli: `event_read`, `rig_auth`, payout signer/issuer/`ln_owed`, payment script ops, found reasons, snp07
  R2 inputs; byte-identical to go's CLI on all 23 parity files.

### P3 R1 fixes (go-sharenote p3/integration 7b6e673, snps 39c3718)

- nostr (PAR-01/02): NIP-01 ids write controls without a short escape as `\u00XX`; an unpaired surrogate is U+FFFD
  in every Event (`scalar_text`); `verify_event` never raises.
- types: `Network.ANY` for the z-chain (UNSPECIFIED is unknown), `HeaderFormat.BITCOIN80`, P2SH versions in the
  record, shared address prefixes allowed; `error_code` / `ERROR_CODES`.
- The CLI defines outcomes for `types.json` (its own registry), `descriptors.json` (`_descriptors`: the generated
  protos and snp03_terms' hand schema) and `snp01-events.json`; U+2028/U+2029 written escaped as Go does.
- snp03 (ATT-01): a quoted number is exactly one JSON number token; top-level unknowns ignored (`Nsp.unknowns`);
  stable reason codes; hourly price ≤ 2^64 − 1; capability grammar, ≤ 32; due 0 is nothing to pay.
- snp04: username `why` codes, ASCII rig names 1–64, key-looking text refused, `ln:` lowercased, `!rig=<secret>`,
  pot pays only in sat/msat (`pot_msat`).
- snp05/snp06: payments by payment hash, the payout `payee` tag, contiguous final ranges, `plan_settles` rest,
  `ln:` guest period zaps; quote `max_msat` (`unpriced`, `over-limit`); replay-idempotent payments; PAR-06 harness.
- snp07: stream bounds, script-sig and height checks, segwit outputs and subsidy floor, receipts with versions and
  `tip_height`, report claims and AuxPoW, refusal reactions and class `request`, feature-name grammar, ReplayGuard.
- snp08: balance tags name their offer; flags `no-pay-address`, `cap-reached`, `below-min`; an ask created after
  2^53 − 1 is refused `created-at-range`.

### Added

- `sharenotelib.types`: `sharenote.types.v1` — the ChainId grammar and registry (`default()`, `Registry`,
  `check_group`), chains with address formats (`parse_address`, `address`, `check_payout_script`; base58check and
  bech32 local), subsidy eras, block hash, and `Amount` (unit, chain, big-integer value; `parse_amount`).
- `snp03`: NSP announcements whose content is `NspTerms` protojson (`snp03_terms`: messages, a strict decoder that
  reads numbers, bytes and enums as Go's protojson does, unknowns kept by path per scope, duplicate keys refused);
  `Nsp.usable` / `usable_groups` (`Reader`, `UnusableError`, unset = unknown), `endpoint_usable`, `newer`,
  `group_newest`, `group_holder`, `check_group_id` (group-id-taken), `auto_accept` / `auto_acceptable`
  (`AskError`); `build_nsp`, `nsp_tags`; provider `payment` tags (`ProviderPayment`, `Provider.zap`);
  `Pay.lightning`; `is_lightning_address`, `is_domain`, `is_group_id`, `is_endpoint_url`.
- `snp04`: pricing (pot, per_note: rate, cap, period), stratum tags, periods, `spend_cap`, `part_amounts`,
  `ln_guest_pay`, usernames and options.
- `snp05`: per_note parts and `audit_period`, the canonical zap request, `check_invoice`, `received`, `Settled`,
  `plan_settles`, `check_payout`.
- `snp06`: quotes in msat (`Quote.amount_msat`), `where_to_pay`, `order_zap`, `Provider.payment` (taken, or held for
  refund: `Entry.held`, `HeldPayment`, `refunded`), `PriceError`, `AskRefused`.
- `vectors_p3` and the CLI read the P3-layout vector files (any file in that layout, by content).
- PY-1/2/3b (go-sharenote 715dee5): usernames lower A–Z only (a non-ASCII NIP-05 local part or domain is
  `bad-username`); NspTerms content nested deeper than 64 is refused (`snp03_terms.MAX_DEPTH`); no per_note period
  starts or ends past 2^53 − 1, nor exists for an offer created after it.
- JS-1 (go-sharenote 46165e9): every parser in snp01, snp03, snp04, snp05, snp06 and snp08 refuses an event or rumor
  whose `created_at` is above 2^53 − 1 (`created-at-range`: an offer's rule, a zap request's reason; a note event
  check 6; `nostr.verify_event` too, so such an announcement is never a version); `nostr.MAX_CREATED_AT`,
  `created_at_in_range`, `CREATED_AT_RANGE`.
- `snp07` v1 (vectors `snp07.json`):
  - the `sharenote.snp07.v1` proto (`snp07_pb2`, `snp07_pb2_grpc`) and `sharenotelib.typesv1` (the
    `sharenote.types.v1` proto); `scripts/gen_protos.py`.
  - Delivery: `Stream` (Full, AuxRef, AuxDelta resolved; delivery errors `reopens`), `Encoder`, `ReopenBudget`.
  - Client checks 1–7 (`check`, `CheckError`, `check_of`) with the marker-edge check, `check_outputs`, `fee_of`,
    `aux_root`; `TipTracker` (tip rule, reopen after 10 s unconfirmed).
  - Jobs: `new_job`, `Job.coinbase/merkle_root/header_at/note/mint`, `max_zbit_for_bits`, `clamp_zbit`,
    `share_target`, `classify_header`.
  - Blocks: `cleared`, `submission`, `check_submission_size`, `check_block` (B-5; signable refusals,
    `aux-root-mismatch` per chain), `submission_digest`.
  - Receipts: `receipt_bytes`, `sign_receipt`, `verify_receipt`, `receipt_names`, `answer_counts`; kind:1736
    `new_block_report` / `verify_block_report`.
  - Refusals: the v1 code table, `class_of`, `downgrade`, `Refusal` (as `google.rpc.Status`, `abort`),
    `parse_refusal`, `parse_features`; negotiation reactions.
  - Access: `order_fit` (caps outside 31…400 d unknown), `credit` (20-minute grace and budget, cap, carry, held
    reasons; a credit whose times or amounts would pass 2^64 − 1 refused `overflow`, account unchanged),
    `access_zap_tags/target`,
    `canonical` (fields in number order at every depth; unknown fields refused), `adjustment_bytes`,
    `verify_adjustment`, `check_adjustment`, `is_fold`, `entry_hash`, `StateDigest`.
  - NIP-98 call auth over the exact request bytes: `AuthCheck`, `SeenIDs`, `auth_event`, `clock_offset`, and the gRPC
    `Client` / `Verifier` (generic handler; SubmitBlock's auth deferred).
- `snp08` (vectors `snp08-reports.json`):
  - Reports read in a scope (owner or guest): per-worker `since`, `shares`, `reject`, `diff`; guests' `balance` in
    sharenote.types.v1 units (`lightning-msat`, `chain-sat`, `chain-msat`) with `held` / `cap-reached`; `found` by
    ChainId; the extension rule (unknown tags and values skipped, kept in `Report.skipped`); at most 256 workers for a
    guest. `Report.rumors` writes and splits them (`rumor_size` measures as Go does; an item that fits no part alone,
    in any position, raises `ReportItemSize` — `report-item-size`; no part exceeds the limit); `Report.check`.
  - Rig side: `authorize` (guests request, never ask), `interval` (a guest's at most 300 s, never shorter than asked),
    `Subscriptions` (replacement, replay ignored, a guest's ends 10 minutes after its last connection),
    `RigView.report`.
  - `ReportRequest.from_rumor(r, now)` raises `RequestExpired`; `ReportRequest` carries `pubkey`, `id`, `created_at`
    and `replaces`.
  - The `kind:1732` found event: `Found`, `verify_found` (signature, header → block, PoW vs bits, AuxPoW linking:
    `AuxPoW.parse` / `encode` / `link`, at most 65 535 bytes — `auxpow-size`), `found_filter`; `snp02.split_coinbase`.
  - Every SNP-08 rumor with `created_at` above 2^53 − 1 is refused (JS-1).
  - `vectors_cli` reads `snp08-reports.json` (any file in the P3 layout) — byte-identical to go-sharenote.
  - `vectors_cli` reads `snp08-asks.json` (INT-2: the ask side — rig scripts, queue and expiration bounds, ask
    edges, report requests): P3 kinds `ask` and `rig`, all 39 cases byte-identical to go-sharenote `p3/integration`
    2ef62a8, and read through the package API in `tests/test_snp08_asks.py` (rig scripts also restarted from their
    store). The rig runner and ask check move from `vectors_cli` to `vectors_p3.snp08`.
  - `Balance.amounts()`: earned, paid and unpaid as `sharenotelib.types` amounts.

### Changed / removed

- Vector fixtures (INT-2): `tests/vectors` is exactly snps' 12-file `vectors/` set — `snp04`–`snp06` and `snp08` are
  the P3 files (were `tests/vectors-p3/snp04-pricing`, `snp05-zaps`, `snp06-zap`, `snp08-reports`), plus `snp03-nsp`,
  `snp08-asks`, `types` and snps' P3 `snp03`; `tests/vectors-p3` is gone. The sync test checks the 12 names. The
  bound and rumor-id tests replay `snp08-asks.json`'s rig scripts; the pre-P3 rig, ask-edge, report-request and
  report replays and the CLI's legacy-layout tests of snp04/05/06/08 are retired (their cases are the P3 files',
  which the CLI tests now check case by case); the NSP announcement of `snp03.json` is valid. snps' pre-P3
  SNP-04/05/06 files stay frozen in `tests/legacy` (as go-sharenote's `internal/vectors/legacy`): `migrate_legacy.py`
  and `test_snp06.py` read them.
- `snp03.Nsp` is the NspTerms version (the tag form with `url`/`fee` is gone); `is_chain_id` is `is_genesis_id`;
  pay destinations of any method are kept (payers skip what they do not know), a secret is refused under any method;
  `PAY_METHODS` and `is_lightning_destination` removed.
- `snp05`: destination requests and BOLT11 parsing removed; `equivocates` takes parsed receipts.
- `snp06`: no invoice anywhere — `check_quote` and `Customer` lose `network`, `Provider.receive` takes a pricer
  returning msat; `invoice_within` and `InvoiceError` removed.
- `snp07`: the v0 API (`check_template`, `build_job`, `parse_block`, `check_submission`, `call_metadata`, the
  `snp07.v1` proto) is replaced by the v1 port above.
- `snp08`: the report's `mining` tag is gone — `state` (mining or standby, with since) and `work` (ask or usual,
  owners only) replace it; `Report.from_rumor(r, scope)` takes the reader's `Scope`; `Mining`, `Report.split`,
  `Rig(usual=…)`, `Rig.mining`, `Rig.report_request` and `Rig.reports_due` are removed (`Rig.work`,
  `Subscriptions` and `RigView` replace them).

## [6.6.0] - 2026-11-16

Follows snps R5, the spec track (`r5-spec`: SNP-07 client check 3 bounds the outputs' sum to 64 bits and the
accepted fee to 1000000; vectors for the SNP-06 replacement rule and the split). **Breaking**: `snp07.check_template`
with a `fee_ppm` above 1000000 raises `TemplateRejected` (check 3), not `ValueError`; `snp06.Status.rumors` raises
`StatusTooLarge` (a `SharenoteError`, as before) when one note alone does not fit.

### Added

- `snp04.Contributions`: a running count of the notes that answer one offer — `add(note, event=None)` (checks
  `answer`), `add_note(note)` for a note the caller already checked (no second verification; it checks only the
  note's algorithm, else `snp01.MixedAlgorithms`), `has`, `len`, `workers()`. `contributions()` is built on it, as
  go-sharenote's `Contributions.AddNote` and sharenotejs's `Contributions.addNote` (R5-D-13).
- `snp06.StatusTooLarge`, raised by `Status.rumors` for a note that fits no part.
- `vectors_cli`: `snp06.json` `status_merge` (`Status.merge`) and `status_split` (`Status.rumors`, each part's
  `from`) outcomes (R5-D-11).

### Changed

- `snp07.check_template` check 3 drops a template whose outputs sum past 2^64 − 1, and every template under a
  `fee_ppm` above 1000000 (before: mined, and a `ValueError`); a `fee_ppm` that is not a non-negative integer still
  raises `ValueError`. go-sharenote already dropped both (R5-D-12).
- Vectors synced from snps `r5-spec` (`snp06.json` `status_merge`, `status_split`; `snp07.json` the two check-3
  bounds).

## [6.5.0] - 2026-11-15

Follows snps R4, the spec track (`r4-spec`: SNP-06 statuses may list only the later notes, `from`; SNP-07 client
check 3 against the accepted announcement version, check 1 refuses `bits` with no target; SNP-08 an expiration bound
of 0 is none). **Breaking**: `snp07.check_template(t, accepted, fee_ppm, payout_script, tip)` takes the event id and
fee of the version the client accepted for the stream instead of a mapping of every version; `snp06.CustomerStore`
gains `held` and `set_held`; `snp06.Provider.mined` returns a status listing only the new note (`from_` its index)
before the order is done; `snp08.Rig(max_ahead=0)` is no bound.

### Added

- `snp06.Status.from_` (the `from` tag: the index of the first note listed; 0 is every note) and `Status.end`;
  `Status.rumors` gives each part the `from` of its own first note (R4-B-04).
- `snp06.Status.merge(later)` and `StatusMergeError`: the status that replaces one not yet sent by a later one of the
  same order and state, listing every note either lists (R4-B-04).
- `snp06.StatusResult.resend`: a status past the notes the customer holds (a gap) applies nothing; resend the order.
  `snp06.Customer.held`; `CustomerStore.held`/`set_held` (and on `MemoryCustomerStore`) keep the notes held by index
  (R4-B-04).

### Changed

- `snp06.Status.from_rumor` reads `from` (at most one, a number); a final status, unsplit or as its first part, with
  `from` other than 0 is not valid (R4-B-04).
- `snp06.Provider.mined`: a status that is not final lists only the note mined, `from_` its index; `done` and every
  answer to a resend still list every note (R4-B-04).
- `snp06.Customer.status` holds notes by index: a status whose `from` is past them sets `resend` and applies neither
  its state nor its notes; one that is not grows the notes held to its end (R4-B-04).
- `snp07.check_template`: check 1 refuses `bits` that encode no target (R4-A-08); check 3 refuses a template naming
  another version than `accepted`, before the outputs (R4-C-10).
- `snp08.Rig(max_ahead=...)`: None, 0 or less is no bound, as SNP-08 §Expiration now says and as go-sharenote and
  sharenotejs do; before, 0 refused every ask with a future expiration (R4-A-07).
- The vectors CLI covers the `snp06` status `from` and the customer's `resend`, `snp07` `versions` (against
  `accepted_announcement`) and `snp08` `ahead_bounds`.

## [6.4.0] - 2026-11-15

Follows snps R3, the spec track (`r3-spec`: SNP-03 Pay and SNP-04 offer relay lists at most 8; SNP-08 no queue
bound set is unbounded; new vector sections `snp01` `one_algorithm`, `snp07` `share_targets` and `headers`,
`snp08` `queue_bounds`; `snp06` quotes each with its order). **Breaking**: `snp06.Customer` and `check_quote` raise
`TermsVersionError` for terms without the order's version and address (use `Terms.of`); `snp08.Rig(max_queue=0)`
is no bound (it refused every ask); Pay announcements and offers with more than 8 relays are not valid.

### Added

- `snp03.MAX_RELAYS` (8) and `snp03.check_relays(relays)`: the relay bound of a Pay announcement, an offer and an
  order — at most 8, each `wss://`; raises `AnnouncementError`. A list past it is refused, never truncated
  (R3-A-03).
- `snp04.Rule.MAX_RELAYS` ("at most 8 relays"), checked after `Rule.RELAY` (R3-A-03).
- `snp06.Terms.version` and `address`, set by `Terms.of`; `Terms.for_order(order)` and `TermsVersionError`
  (R3-A-09).
- `snp07.share_target(z, bits)`, `Job.share_target` and `snp07.classify_header(h, z, bits)` (`HeaderOutcome`:
  `share`, `block`, `submit`): a job's share target is the easier of T(z) and the parent target, and every header
  that clears `bits` is submitted, share or not (R3-A-16).
- `snp07.Job.merged(header)`: the merged record for any header of the job.

### Changed

- `snp03.Pay` refuses more than 8 relays; `snp04.Offer` more than 8 relays (`Rule.MAX_RELAYS`); `snp06.MAX_RELAYS`
  is `snp03.MAX_RELAYS` (R3-A-03).
- `snp06.Customer` and `snp06.check_quote` raise `TermsVersionError` for terms that are not those of the
  announcement version the order names (its `e` and `a`), before any other check (R3-A-09).
- `snp08.Rig`: `max_queue` None, 0 or less is no bound, as SNP-08 §Queue now says and as go-sharenote and
  sharenotejs do (R3-A-15).

### Fixed

- `snp07.Job.submission(header)` submits every header that clears `bits`, a block that is no share included
  (SNP-07 §Blocks: the client MUST submit it); it raised for a header that clears `bits` but not T(z), so a job at
  an ask's or order's `z` above the parent's lost its blocks (R3-A-16). `Job.is_block`'s doc no longer calls a
  block a share.
- `vectors_cli` covers `snp01` `one_algorithm`, `snp07` `share_targets`, `headers` and `job.share_target`, `snp08`
  `queue_bounds`, and takes each `snp06` quote's own `order`.

## [6.3.0] - 2026-11-15

Follows snps R2 part A (`r2-spec`: SNP-07 blocks whatever the Z-bit, template ids unique per NSP, a block sent
again answers its earlier result; SNP-08 `want` lowered below the progress; SNP-03 newest version and `min` units)
and R2-B-02 (SNP-06: a payment settled by the quote's expiration counts whenever it is matched). **Breaking**:
`snp03.choose_destination` takes events, not parsed `Pay`s; `snp07.check_submission` returns a `Block`, not a
`Note`; `snp06.Provider.paid` takes the settle time, `expire` is gone and `InvoiceError` has no `messages`.

### Added

- `snp03.newest_version(events, address)`, `current_announcement(events, address)`, `is_version(ev, address)`,
  `parse_announcement(ev)` and `Announcement`: the versions of an address are its author's events of its kind with
  its first `d` whose id and signature check; the newest (`created_at`, then lowest id) is the announcement, and an
  invalid newest leaves the address without one (`current_announcement` raises `AnnouncementError`) — never an
  older version (R2-A-06).
- `snp03.Pay.due(amount, unit)` and `Due` (`PAY`, `CARRY`, `NONE`): `min` compared only in the payment's unit, or
  between `sat` and `msat`; a `min` it cannot compare is `NONE`, and the payer does not pay by it (R2-A-08).
- `snp07.Block` (`share`, `display_id`, `note()`) and `snp07.parse_block(note)`: a submitted merged record checked
  without its template, with its block id, so an NSP finds a block it already submitted before the template lookup
  and answers its earlier result (R2-A-03).
- `snp06.Provider.expired(now)` and `unpaid(order_id, now)`: `expired` lists the orders whose quote has expired
  unpaid, in arrival order, and ends none; the caller looks each payment up, then calls `paid` with its settle time
  or `unpaid`, which ends the order `failed` `unpaid` (R2-B-02).

### Changed

- `snp07.check_submission` accepts a block that is no share — a header that clears `bits` but not T(z) — and
  returns a `Block`; before, it refused it as a note that does not verify, so an ask's or order's z above the
  parent's lost its blocks (R2-A-01).
- `snp08.Rig` ends an ask `done` at once when a version lowers `want` to or below its progress, running or queued;
  before, it stayed live until its next note and, queued, ended `expired` at its expiration (R2-A-05).
- `snp03.choose_destination(events, identity, supported, chain)` picks each address's `current_announcement`; before,
  it took parsed announcements, so an invalid newest version was dropped before the pick and the older, overwritten
  destination was paid (R2-A-06). `latest` says it cannot see versions that did not parse.
- `snp06.Provider.paid(order_id, settled_at, now)` takes the payment's settle time and queues the order when it
  settled at or before the quote's expiration, even when `now` is past it; a payment settled later changes nothing.
  Before, `paid(order_id, now)` expired quotes first, so a payment made in time but matched after the expiration — a
  restart, a lookup in flight — ended the order `failed` `unpaid` and the customer paid for nothing (R2-B-02).
- `snp06.Provider.expire` is removed, and no input expires quotes first any more: an order ends `unpaid` only by
  `unpaid`, after its lookup. An expired quote not yet looked up stays quoted, counts toward `max_open` and is the
  answer to a resend; `unpaid` stays final. `InvoiceError(cause)` loses `messages` (it only ever held orders ended
  `unpaid` on the way in): nothing is sent when an issuer fails (R2-B-02).
- `snp02.bits_to_target` gives 0 for an overflowing encoding (above 256 bits), as go-sharenote and sharenotejs: no
  hash clears it (found by parity).
- `snp07.max_zbit_for_bits` and `clamp_zbit` are for a Z-bit the client chooses itself.
- `snp07.snp07.proto` and `snp07_pb2_grpc.py` carry the snps comments (template ids, the submitted record).
- `vectors_cli`: `snp03` `versions` and `min_payments`, `snp07` `nsp`, and the `versions`, `min_due` and
  `submissions` extra kinds; `snp06` `provider_script` steps `paid` (with `settled_at`), `expired` (the ids) and
  `unpaid`, `tick` gone.

## [6.2.0] - 2026-11-15

Follows snps R1 part A (`9c75ec2`): one number rule across the SNPs, the provider `horizon` and `over-limit`, the
invoice expiry of a quote, equivocation over the cutoff, and caller-supplied stores for every stateful type.
Stricter: some announcements, offers, asks, reports and caller proofs this SDK accepted before are now refused, as
in go-sharenote and sharenotejs.

### Added

- `snp03.Provider.horizon` (`["horizon", <seconds>]`, 1 to $2^{53}-1$; `None` absent) and
  `Provider.effective_horizon` (86400 when absent); `snp03.MAX_NUMBER`, `snp03.DEFAULT_HORIZON`.
- `snp05.latest_cutoff(offer, receipts)`; `snp05.audit(..., cutoff_at=None)` audits against a given cutoff — the
  latest of every receipt held; `snp05.equivocates(a, b, offer=None)` with the offer also compares the cutoffs
  (R1-A-05); `snp05.invoice_expiry(invoice)`: a BOLT11 invoice's timestamp plus its first `x` (3600 without), or
  `None` when not in form.
- `snp06`: `Reason.OVER_LIMIT` (check 9; `busy` is check 10), `Terms.horizon`, `MAX_RELAYS` (8), `KEEP_REFUSED`
  (600 s), `invoice_within(invoice, expiration)`, `Decision.quote_expiration` (set on the decision handed to the
  invoice issuer), `Entry.forgettable(now)`.
- Stores, each a `Protocol` with an in-process default; a new instance over the same store resumes exactly
  (R1-A-12, R1-A-14, hashub M13.2/M13.3):
  - `snp06.ProviderStore` (`load`, `save`, `delete`), `MemoryProviderStore`; `Provider(..., store=None)`.
  - `snp06.CheckedStore` (`checked`, `add_checked`), `snp06.CustomerStore` (adds `phase`, `set_phase`),
    `MemoryCustomerStore`, `CheckedNote`; `Delivery(..., store=None)`, `Customer(..., store=None)`. The received
    keys stay the caller's `MutableSet`.
  - `snp08.RigStore` (`load`, `save`, `delete`), `MemoryRigStore`, `RigEntry` (the rig's record of an ask, arrival
    included); `Rig(..., store=None)` restores the running ask and the arrival order. Report requests are not kept.
  - `snp09.SessionStore` (`seconds`, `issue`, `valid`): `Sessions` is its in-process implementation;
    `Service(..., sessions=None)` takes any.
- `snp08.parse_number`, `snp08.MAX_NUMBER`, `snp08.MAX_BINDING` (65535).
- `vectors_cli`: `tag_edges` (snp03), `offer_edges` (snp04), `equivocation_pairs` (snp05), `provider_invoices`
  (snp06), `ask_edges`, `report_requests`, `reports` (snp08), `keyed`, `sessions` (snp09); `extra.json` kinds
  `offer`, `ask`, `receipt`, `caller_proof`, `report`.

### Changed

- `snp03.Provider`: `max` at most $2^{53}-1$ (R1-A-01); two `g` tags for one algorithm make the announcement invalid,
  and `largest` no longer picks the larger (R1-A-02).
- `snp04.Offer`: `closes` at most $2^{53}-1$ (R1-A-03).
- `snp05.invoice_hrp`, `invoice_amount_msat` and `invoice_expiry` no longer accept a `lightning:` prefix: a URI is
  not a BOLT11 invoice, and go and js already refused it (found by parity; a destination reply or a quote carrying
  one is not paid).
- `snp06`: an order with more than 8 `relay` tags is refused `invalid-relays` (R1-A-10); one expiring more than the
  service's horizon after it arrives is refused `over-limit` (R1-A-06); a refused order is forgotten at its
  expiration or 10 minutes after its refusal, whichever first. `Provider` needs `quote_ttl` of at least 1, and
  raises `InvoiceError` (no quote, the order not held) for an invoice not in BOLT11 form or expiring after the
  quote; `check_quote` refuses such an invoice with `invoice` (R1-A-11).
- `snp08`: `priority` is a number, 0 to $2^{53}-1$ — no longer negative (R1-A-04); `b` at most 65535 bytes (R1-A-21);
  a report request's `every` a number of at least 60, and an `e` tag makes it not a request; `Report.from_rumor`
  checks every tag (one `e` of 64 hex, rates per algorithm, `workers`, `queue`, last shares and `part` as numbers,
  `mining`, at most one `d`, `workers` equal to the worker tags or at least them in a part) (R1-A-16); a status
  `queue` and `progress` notes follow the number rule.
- `snp09.check_caller`: exactly one `sharenote` tag (R1-A-08).
- `snp04.contributions` documents that the reward counts only the notes `counts_for_reward` keeps (R1-A-27).
- Vectors: `tests/vectors` are snps `9c75ec2`'s.

## [6.1.0] - 2026-11-14

Follows snps SNP-05's receipt `closed` and late notes (M10.6; `vectors/snp05.json` gains `relay_shown_at`, `cutoffs`
and `malformed`): a receipt of an offer without `closes` may say when the issuer stopped counting, and a note left
out is an omission only when shown on the offer's relays before the receipt's cutoff. Byte-identical outcomes with
go-sharenote 3.1.0 and sharenotejs 5.1.0 on every vector file and go-sharenote's `scripts/parity/extra.json`.

### Added

- `snp05.Receipt.closed` (`closed`, Unix seconds) and `snp05.MAX_CLOSED` ($2^{53}-1$); `build_receipt(offer,
  counted, closed=None)` writes it as the last tag and raises for an offer with `closes` or a value out of range.
  `Receipt.from_event` reads it and raises `MalformedReceipt` for a `closed` repeated, without a value, not a decimal
  without leading zeros of at most `MAX_CLOSED`, or on an offer with `closes`.
- `snp05.cutoff(offer, receipt, created_at=None)`: the offer's `closes`, else the receipt's `closed`, never later
  than its `created_at`.
- `snp05.Found(note, shown)`: `audit` takes it beside bare records and outcomes — `shown` the earliest time the
  auditor knows the note was on one of the offer's relays; a note found several times counts by its earliest.
- `Finding.LATE` (`"late"`) and `Audit.late`.
- `vectors_cli`: the `cutoffs` and `malformed` outcomes of `snp05.json`; `receipts` audited with `relay_shown_at`.

### Changed

- `snp05.audit`: an unlisted note that answers the offer is an `OMISSION` only when its `shown` is before the
  receipt's `cutoff`; otherwise — at or after it, or unknown (a bare record or outcome) — it is `LATE`. Before, every
  such note was an omission; callers that passed bare records now get `LATE`.

## [6.0.0] - 2026-11-14

Follows snps SNP-06 Mining Providers over relays only and SNP-03 §Provider without `url` (M13.1;
`vectors/snp06.json` rewritten, `vectors/snp03.json` gains `provider_url`): an order is a `kind:1724` rumor from the
ordering key to the provider, answered with a `kind:1725` quote (a BOLT11 invoice) and `kind:1731` statuses, all
NIP-59 gift wraps to the recipient's `kind:10050` inbox relays. The HTTP transport is gone. Byte-identical outcomes
with go-sharenote on every vector file and the parity harness's cases.

### Removed (breaking)

- The SNP-06 HTTP transport: `order_request`, `parse_response`, `Accepted`, `Refused`, `PaymentDue`, `should_pay`,
  the 402 `Quote` and `QuoteBook`, `OrderView`, the JSON `Order` body (`to_json`, `from_json`, `body`, `terms`),
  `is_order_id`, `Code`, `check_order`, `order_cost` and the old `Status` enum. The NIP-98 helpers stay in `nostr`
  (SNP-07 and SNP-09 use them).
- `snp03.Provider.url`: a provider has no `url` (it is reached at its author's inbox relays); `Provider.from_event`
  refuses an announcement with a `url` tag and `tags()` writes none. `Provider(d, algorithms, max_notes, ...)`.

### Added

- `snp06.ORDER_KIND`, `QUOTE_KIND`, `STATUS_KIND` (1724, 1725, 1731), `MAX_BINDING`, `MAX_NUMBER` (2^53 − 1),
  `KEEP` (30 days), `parse_number`, `expiration`, `Reason` (the 12 failed reasons, `REFUSALS` the 9 refusals in
  check order), `State` / `FINAL`.
- `snp06.Order` — the order rumor: `rumor()`, `from_rumor()` (check 1: `OrderDropped` for another kind or no valid
  `expiration`, `OrderRefused` `invalid-tag`), `validate(provider, services)` (checks 2–8), `check_terms`, `id` (the
  rumor id), `provider`, `identity_key`, `binding_bytes`; `binding` None is unbound, an empty `b` is
  `invalid-binding` at check 7.
- `snp06.Terms` (`of(announcement)`, `cap(order)`) and `snp06.cost(amount, count, z, price_z)`.
- `snp06.Quote` (`rumor`, `from_rumor`), `check_quote(rumor, order, terms, now, margin, network, paid_before)` —
  the customer's checks before paying, raising `QuoteRejected` with a `QuoteReason` (`not-for-order`, `invalid`,
  `paid-before`, `expiring`, `invoice`, `unit`, `over-cap`) — and `cap_msat`.
- `snp06.Status` (`rumor`, `rumors(max_bytes)` splitting into `part`s, `from_rumor`, `records`).
- `snp06.decide(...)` — pure: what a provider does with one received rumor (`Action` drop, repeat, refuse, quote,
  take, in a `Decision`) — and `snp06.Provider`, the order book: `receive` (an `issue` callback makes the invoice;
  `InvoiceError` when it fails), `paid`, `start`, `mined`, `stop`, `expire`, `forget`, `get`, `open_orders`.
- `snp06.Customer` — one order seen by its customer: `quote`, `paid`, `status` (a `StatusResult`), `phase`
  (`Phase`), `reason`, `passed`.
- `snp06.send` / `send_with` — gift-wrap a rumor carrying its `expiration` on the wrap.
- `vectors_cli`: the new `snp06.json` outcomes, `provider_url` of `snp03.json`, and the `order_decision`,
  `order_quote` and `order_status` case kinds; `delivery` takes order rumors.

### Changed

- `snp06.Delivery(order, received)` checks one note at a time with `check(raw)`: None when counted, the failing
  `DeliveryCheck`, or `FILLED`; a record listed again keeps its first result.
- `snp03.is_relay_url` and `is_https_url` require the scheme written in lowercase (`WSS://` is not a relay URL) and
  no user info, as go-sharenote does.

## [5.1.0] - 2026-11-14

Follows snps SNP-03 §Withdrawal (M5.3a; `vectors/snp03.json` gains `withdrawal` and `expiration_edges`): an author
withdraws an announcement with a NIP-09 deletion (`kind:5`) naming its address in an `a` tag, every version whose
`created_at` is at most the deletion's; an announcement may carry one NIP-40 `expiration`. Byte-identical outcomes
with go-sharenote and sharenotejs on every vector file and the parity harness's cases.

### Added

- `snp03.Withdrawal` (`tags`, `to_event`, `from_event`, `withdraws`), `snp03.DELETION_KIND` and
  `snp03.is_announcement_kind`: the deletion that withdraws announcements of its own key; `a` tags naming another
  key's address, another kind or a malformed address withdraw nothing.
- `snp03.is_withdrawn(ev, deletions)` and `snp03.is_live(ev, deletions, now)`: whether a client still lists an
  announcement — neither withdrawn by a validly signed deletion it holds nor expired.
- `snp03.expiration(ev)`, `snp03.MAX_EXPIRATION` (2^53 − 1); an `expiration` field (keyword, after `meta`) and
  `is_expired(now)` on `Provider`, `Nsp` and `Pay`, written by `tags()` as the last tag.
- `vectors_cli`: the `withdrawal` and `expiration_edges` outcomes of `snp03.json`; the `withdrawal` and `deletion`
  case kinds.

### Changed

- `Provider.from_event`, `Nsp.from_event` and `Pay.from_event` refuse an announcement with more than one
  `expiration` tag or one that is not a decimal without leading zeros of at most 2^53 − 1; such a tag was ignored
  before.

## [5.0.0] - 2026-11-14

Follows snps SNP-09 §MCP and SNP-06 numbers as written (M0.20; `vectors/snp09.json` gains `mcp_errors`,
`vectors/snp06.json` gains `order_bodies`): the MCP error's numbers, `code` included, count only as JSON integers in
digits — `7`, never `7.0`, `7e0` or `-0` — and a `code` written otherwise is neither `402` nor `503`. On a parsed
dict this SDK took a `402.0` code as payment required (`402.0 == 402`) and an `epoch` of `-0` as `0`, where
go-sharenote did not. Byte-identical outcomes with go-sharenote and sharenotejs on every vector file and the parity
harness's cases.

### Changed (breaking)

- `snp09.parse_mcp_payment_required(text)` takes the JSON-RPC error as JSON text, `str` or `bytes` (was: a parsed
  mapping), and reads each number as written: a code counts only written `402` or `503`, a `data.prices` number goes
  through the header's number rule as written. A `data.error` of `null` is refused (was: read as absent); `NaN` and
  `Infinity` are not JSON.

### Fixed

- `snp09.PriceHeader.parse` requires `g` to be an algorithm id — non-empty lowercase visible ASCII, without `,`, `;`
  or `=` — as go-sharenote and sharenotejs (was: any value, `g=SHA256D` and `g=` included); the MCP reader shares
  the rule.
- `nostr.Event.from_json` (and so the NIP-98 and gift-wrap readers) refuses `NaN` and `Infinity`, which are not
  JSON, in any field (was: accepted outside `kind` and `created_at`).
- `vectors_cli`: the `mcp_errors` outcome of `snp09.json`, `order_bodies` of `snp06.json`, and the `mcp_error` case
  kind as JSON text (`json`) with `no_price`, `price_header`, `error`.

## [4.7.0] - 2026-11-14

Follows snps SNP-09 answer past the last epoch (M0.19; `vectors/snp09.json` gains `no_price`): a service with no
epoch to advertise answers each charged call that no session covers `503 Service Unavailable`, without
`Sharenote-Price`; over MCP `{"code": 503, "message": "Service Unavailable"}`. Byte-identical outcomes with
go-sharenote and sharenotejs on every vector file and the parity harness's cases.

### Added

- `snp09.NO_PRICE_STATUS` (503) and `snp09.mcp_no_price()`: the answer of a service with no price, over HTTP (no
  headers) and MCP (no `data`).
- `snp09.NoPriceError` (a `PriceError`): `parse_mcp_payment_required` raises it for a JSON-RPC error whose code is
  503, so a client tells "no price" from a malformed 402; code catching `PriceError` still catches it.
- `vectors_cli`: the `no_price` outcome of `snp09.json` and the `mcp_error` case kind.

### Changed

- `Service.handle` answers `Result(503)` once no epoch can be advertised, paid or not, spending nothing, and still
  serves a call a valid session token covers (was: raised `EpochRangeError` out of the handler). It reads the epoch
  window once per call. `Service.price_header` still raises `EpochRangeError`: there is no price to send.

## [4.6.0] - 2026-11-14

Follows snps SNP-09 epoch schedule (M0.18; `vectors/snp09.json` gains `schedule_edges`). Byte-identical outcomes
with go-sharenote and sharenotejs on every vector file and the parity harness's cases.

### Added

- `snp09.valid_schedule(e0, period)`: integers, `e0` at least 0, `period` at least 1, and `e0 + period` (the end of
  epoch 0) at most 2^53 - 1.
- `snp09.EpochScheduleError` and `snp09.EpochRangeError` (both `SharenoteError`): an invalid schedule, and an epoch
  that cannot be advertised — numbered 2^32 or more, or ending after 2^53 - 1. A service that reaches one must stop
  accepting payments.
- `vectors_cli`: the `schedule_edges` outcome of `snp09.json` and the `epochs` case kind.

### Changed

- `Epochs` validates in `__post_init__`: the schedule (`EpochScheduleError`; was: only a period below 1, raising
  `ValueError`, so a negative `e0` was accepted), `highest` an epoch below 2^32, and `recovering_from` as
  `lost_entries` does (`EpochRangeError`).
- `Epochs.until(epoch)` raises `EpochRangeError` for an epoch of 2^32 or more or an end above 2^53 - 1 (was:
  unchecked, left to `Terms` to refuse with `PriceError` later).
- `Epochs.current`, `advertised` and `refusing` raise `EpochRangeError` when the epoch is 2^32 or more or the `until`
  to advertise is above 2^53 - 1, changing nothing (was: `highest` raised first); `lost_entries(h)` raises it when
  `h + 2` cannot be advertised, recording nothing. `Service.price_header` and `Service.handle` raise it when the
  service has no epoch left, and so no price.

## [4.5.0] - 2026-11-14

Follows snps SNP-09 number bounds (M0.16; `vectors/snp09.json` gains `price_edges`). Byte-identical outcomes with
go-sharenote and sharenotejs on every vector file and the parity harness's cases.

### Added

- `snp09.MAX_NUMBER` (2^53 - 1) and `snp09.MAX_SESSION` (2^32 - 1).
- `vectors_cli`: the `price_edges` outcome of `snp09.json`.

### Changed

- A `session` above 2^32 - 1 and any other price number above 2^53 - 1 is out of range (SNP-09 §Price):
  `PriceHeader.parse`, `Terms`, `parse_mcp_payment_required`, `Service` and `Sessions` raise `PriceError`. They
  were unbounded, and a decimal of more than 4300 digits raised `ValueError` from `int`; a number of more than 16
  digits is now refused before conversion.

## [4.4.0] - 2026-11-14

Follows snps SNP-08 expiration bound and forgetting (M6.4; `vectors/snp08.json` updated), and gift wraps over a key
that keeps its secret (M6.5). Byte-identical outcomes with go-sharenote and sharenotejs on every vector file and the
parity harness's cases.

### Added

- `giftwrap.Sealer` (a `Protocol`: `public_key`, `sign`, `encrypt`, `decrypt`) and `giftwrap.SecretKey`;
  `giftwrap.seal_with` / `wrap_with` / `unwrap_with`, and `snp08.send_with` / `open_wrap_with`. The secret-key
  functions are thin wrappers over them. A sealer's own error (such as a locked key) propagates.
- `snp08.MAX_EXPIRATION` (2^53 - 1) and `snp08.parse_expiration`.
- `vectors_cli`: the `forget` rig step and the `report_request` case kind.

### Changed

- An `expiration` above 2^53 - 1 is not valid (SNP-08 §Expiration): `Ask`, `Ask.from_rumor`, `ReportRequest` and
  `ReportRequest.from_rumor` reject it and `Rig.receive` drops an ask carrying it; it was unbounded (and a decimal
  of more than 4300 digits raised `ValueError` from `int`).
- `giftwrap.unwrap` requires the wrap's `p` tag to name the recipient, and `giftwrap.wrap` refuses a recipient that
  is not an x-only key.

## [4.3.0] - 2026-11-14

Follows snps SNP-08 progress and expiration (M6.3, from hashub's asks engine; `vectors/snp08.json` updated).
Byte-identical outcomes with go-sharenote and sharenotejs on every vector file and the parity harness's cases.

### Changed

- `snp08.Rig`: once an ask has notes every status it returns carries `progress` — queued after preemption, refused
  later version, done, expired, failed, and a final status answered again — not only `Rig.progress()`.
- `snp08.Rig.receive`: an ask without a valid `expiration` (a decimal) is dropped without a status, like one without
  a valid `d`, whatever the ask's state; it was refused `invalid-tag`.
- `snp08.Rig.mined`: `notes` notes weigh at least `notes` x 1z00's weight (SNP-01: z >= 1); less, or `notes` < 1, is
  no notes and adds nothing (`Rig.progress()` raised `ValueError` on a total below 1z00).

### Fixed

- A refused first version was forgotten by `Rig.prune` at once (it had no expiration); it is kept, final, until its
  expiration.

## [4.2.0] - 2026-11-14

Follows the snps clarifications "batch 4" and SNP-07 time rolling (snps `main` 9d22a4e, 3b50fac). Byte-identical
outcomes with go-sharenote and sharenotejs on every vector file and the parity harness's cases.

### Added

- `snp07.max_zbit_for_bits`, `snp07.clamp_zbit`, `snp07.BitsTargetError`: the largest Z-bit whose target is at least
  the parent target (SNP-07 §Blocks: every block is a share; `1z00` on regtest).
- `snp07.MAX_TIME_ROLL`, `snp07.check_time`, `snp07.TimeRollError`: the header time rolls from the template's `time`
  up to `time` + 600 s; `snp07.check_submission` / `SubmissionRejected`, the NSP's check of a `BlockSubmission`
  note, which accepts that range.
- `snp07.MarkerError`, `AuxRootMarkerError`, `ExtranonceMarkerError` (still `ValueError`s) from `build_job`.
- `sharenotelib._uts46.lookup` and the status constants; `vectors_cli` kinds `block_zbit` and `time_roll`.

### Changed

- `snp09.serialize_origin` takes only payable URLs, parsed by RFC 3986: `https` with a domain-name host. `http`
  URLs, IP literals (bracketed, or a host ending in a number: `127.1`, `0x7f.1`, `2130706433`), user information,
  percent-encoding in the host, whitespace, controls, backslashes and ports above 65535 now raise.
- UTS #46 runs on the Unicode 15.0 tables: `sharenotelib._uts46_table`, generated from IdnaMappingTable.txt 15.0.0
  by `scripts/gen_uts46_table.py` (replaces `scripts/gen_idna2008.py` and its 18.0.0 NV8/XV8 ranges), maps instead
  of `idna.uts46_remap` and checks every code point of every label. U+1E9E maps to `ss`; code points assigned after
  15.0 are refused. `idna` still supplies the joiner and Bidi rules.
- `snp07.Job.header` refuses a `time` outside the rolling range (`TimeRollError`).

## [4.1.1] - 2026-11-14

Follows the snps clarifications "batch 3" (snps `main` bea5d83); vectors synced (`snp08.json`: two asks expiring
together, a rumor without `d`). Byte-identical outcomes with go-sharenote and sharenotejs on every vector file and
the parity harness's cases.

### Changed

- `snp09.serialize_origin`: the host goes through UTS #46 non-transitional processing with CheckHyphens, CheckBidi,
  CheckJoiners, UseSTD3ASCIIRules and VerifyDnsLength, and IDNA2008 validity (NV8/XV8 code points refused, ranges
  generated from IdnaMappingTable.txt 18.0.0 by `scripts/gen_idna2008.py`), in `sharenotelib._uts46` on top of the
  `idna` package's mapping. `idna.encode` applied CONTEXTO rules (refusing `a·b`), the Bidi rule per label only
  (accepting `0a.<hebrew>`), and let a trailing root dot pass.
- `snp08.Rig`: an ask without a valid `d` (missing, not 64 lowercase hex) is dropped without any status (was refused
  `invalid-tag` with an empty `d`).
- `snp09.Service.handle`: while recovering from lost spent entries, a payment is refused at check 4 (`binding`),
  after checks 1–3 (was refused before check 1).
- `vectors_cli`: extra price cases report the re-serialized header.

## [4.1.0] - 2026-11-14

Follows the snps clarifications "from the SDK redesign" and "batch 2" (snps `main`); vectors synced (the SNP-07 tip
is now asymmetric). Byte-identical outcomes with go-sharenote on every vector file and the parity harness's cases.

### Added

- `vectors_cli` — `python -m sharenotelib.vectors_cli <file>`, the cross-SDK parity CLI; a CI `parity` job runs
  go-sharenote's `scripts/parity/run.sh` against go-sharenote and sharenotejs.
- `snp01.valid_algorithm_id`, `snp01.MAX_READBACK_Z`; `snp04.Mode` and `Offer.mode`; `snp08.Reason.valid_for`.
- Dependency `idna` (UTS #46).

### Changed

- SNP-01: check 1 wants `SN4U` followed by a version byte (a bare `SN4U` is REJECT at check 1, not 4); a note event
  without an `id` fails check 6 after the record checks; `ZBit.from_target`/`from_weight` raise above `247z99`.
- SNP-03: a provider's `max` is at least 1 and a `price` names an algorithm listed in a `g` tag.
- SNP-06: `Delivery.receive` records a note as received once it passes check 1, whether or not it then counts.
- SNP-07: `check_template`'s `tip` is the `ChainEvents` id in display order (prev_block compared byte-reversed);
  the NSP fee is checked as `value · 10^6 ≤ total · fee`.
- SNP-08: `Rig` statuses carry `g`/`z` only while queued or running, `queue` only while queued, and no `progress` on
  a state change (`progress()` adds it once the ask has notes); a final ask answers any later rumor, even an older
  version, with its final status and reason; `tick`, `mined`, `stop` and `fail` end expired asks first, all of them
  before rescheduling; a refused first version's status names the refused rumor. `Status.from_rumor` enforces the
  status shape; `Report.from_rumor` wants `1 ≤ part i ≤ n`.
- SNP-09: origins map hosts by UTS #46 (non-transitional); `Terms` holds resolved defaults (`size` 256, `session`
  None = one call, at least 1 when set); prices are compared after defaults; the header and MCP `data.prices` carry
  `size` exactly when it is not 256; unknown keys are ignored even when repeated; `Service.check` answers a call
  without notes as unpaid (402, the price, no `Sharenote-Error`).

## [4.0.0] - 2026-11-14

A redesign from the Sharenote Proposals SNP-01 … SNP-09 (snps `main`) alone, on the series' new numbering.
Nothing of 3.x is kept; the API is new. Every module passes the shared conformance vectors
(`tests/vectors`, byte copies of `snps/vectors`).

### Added

- `snp01` — SN4U record encode/parse, verdicts `ATTRIBUTED`/`REJECT`/`SKIP` with the deciding check (1–6),
  `ZBit`, the integer scale table, target, weight, read-back, `Tally` (one algorithm, each proof once), the reward
  split with the min-`H` tie-break, mining, the unsigned `kind:1723` event and relay acceptance, a pluggable
  algorithm registry (`sha256d`, `scrypt`).
- `snp02` — `sha256d-aux` / `scrypt-aux` merged notes: z-chain header and hash, the `0x534E` slot, branches,
  commitment, coinbase parsing, proof pack/unpack, verification steps 5.1–5.4, building (`AuxTree`,
  `merged_note`), the hashrate estimate.
- `snp03` — provider (`31724`), NSP (`31725`) and pay (`31726`, incl. `d = "lightning"`) announcements;
  addresses, newest-version selection, the payer's destination choice.
- `snp04` — work offers with every validity rule, answering checks (target and `via` events), contributions,
  the reward split.
- `snp05` — receipts with `n` tags, the full audit, equivocation, destination-request DMs and the BOLT11
  exact-amount rule.
- `snp06` — orders, the cost cap, `402` quotes (`QuoteBook`), order views and delivery checks.
- `snp07` — templates, client checks 1–4, job assembly, block detection, NIP-98 call metadata; gRPC stubs
  generated from `proto/snp07.proto` (optional `grpc` extra).
- `snp08` — ask/status/report rumors and the rig state machine (versions, queue, expiration, refusals, reports).
- `snp09` — `Sharenote-Price`, the origin binding, the keyed caller proof, service checks 1–10 against an atomic
  spent-set, epochs with recovery, sessions, MCP.
- Support modules: `secp256k1` (pure-Python BIP-340), `nostr` (NIP-01 events, NIP-98), `giftwrap` (NIP-44 v2,
  NIP-59, NIP-17), all stdlib-only.
- Tests: vectors for every SNP, unit tests for each check and refusal, hypothesis property tests for arithmetic and
  parsers, upstream BIP-340 and NIP-44 vectors.

### Removed

- The 3.x modules (`arithmetic`, `validate`, `kinds`, the old `snp01` package, old `snp02` identity, `snp03`
  offer, `snp04` accounting, `snp05` telemetry), the legacy `snip00` and `sdk_edge` suites, and the old vectors.

### Changed

- Python ≥ 3.10.

## [3.0.0] - 2026-11-12

Ported the SDK from the superseded mining-specific kinds to the modern
**"proof of energy"** protocol (SNP-01 and its layered SNPs), and laid the
package out as **per-SNP modules**. The exact Z-arithmetic core
(`sharenotelib.arithmetic`) is unchanged and still re-exported from the top
level; the entire event layer is new. Breaking change from 2.x. The new event
modules reproduce the CANONICAL conformance vectors (`nips/vectors/*.json`, the
oracle `nips/vectors/check.py` verifies) byte-for-byte.

### Changed

- **Package layout** is now per-SNP: a `sharenotelib.snp01` package (the
  Z-arithmetic core re-exported from `arithmetic.py`, plus the kind-1733 proof,
  the Algorithm Registry, the exact `label ↔ target` S-table, and NIP-01 id +
  pluggable Schnorr), and sibling modules `snp02` (Identity), `snp03` (Work
  Offer), `snp04` (Accounting), `snp05` (Telemetry). `errors.py` / `kinds.py`
  remain shared leaves.
- **`Kind`** now enumerates the modern kinds: `SHARENOTE` (1733), `WORK_OFFER`
  (1734), `ACCOUNTING` (1735), `IDENTITY` (10500), `TELEMETRY` (20500). The old
  values (10520/10521, 355xx, 35510, 35515) are removed.
- **Identity** collapses the former miner (10520) + pool (10521) kinds into one
  role-neutral replaceable kind (10500) with `#g` discovery and **computed
  standing** (dedup-by-H, exact same-algorithm `D`-sum — never read from the
  event). `create_miner_identity` / `create_pool_identity` default the `role`.
- **Accounting** collapses the former 355xx invoice/share/payment kinds into one
  parameterized kind (1735) carrying `aggregate` / `split` / `payout`, selected
  by the `acct` tag. The reward split is the fixed-point largest-remainder law
  `w_i = ⌊2²⁵⁶·2¹²⁸/H_i⌋`; `split_reconciles` / `aggregate_difficulty` are the
  watchtower checks (A6 rejects a cooked split per-amount, not merely on a sum).
- **Telemetry** moves to the ephemeral kind 20500 with the self-describing
  `rate` / `unit` sub-field codec (omit-`rej`-when-zero, ignore-unknown).
- Docstring spec references updated `NIP-SN` → `SNP-01`.

### Added

- **The core Sharenote proof (kind 1733)**: the SNOT preimage codec
  (`encode_sharenote_preimage` / `decode_sharenote_preimage`), the recomputed
  proof hash (`proof_hash`, `difficulty_from_hash`, `achieved_label`), and the
  A1 **verdict** `verify_sharenote` returning `ATTRIBUTED` / `UNATTRIBUTED` /
  `REJECT` / `SKIP` (including the SNP-10 header-class Tier-2 inclusion proof).
- **The Algorithm Registry** (`AlgorithmEntry`, `DEFAULT_REGISTRY`,
  `get_algorithm`, `register_algorithm`, `sha256d`, `big_endian_to_int`,
  `little_endian_to_int`) — `sha256d`, `scrypt-1024/2048`, and the header-class
  `sha256d-btcheader{,-id}` entries, all on `hashlib`.
- **The exact integer `label ↔ target` S-table** (`target_from_label`,
  `label_from_target`, `label_from_difficulty`, `target_for_label_components`,
  `SCALE_TABLE`, `TWO_256`) — the wire label map (lowercase `z`).
- **Work Offer (kind 1734)**: binding derivation (`offer_binding`,
  `offer_binding_for_offer`, `template_marker`) and proof-of-templates
  (`check_on_template`).
- **Pluggable Schnorr**: `compute_event_id` / `verify_event_id` (stdlib-only
  NIP-01 id) and `verify_event(event, verify_signature)` taking a BIP-340
  callback — there is no Schnorr verifier in the Python stdlib, so the proof and
  verdict maths never depend on signature validity.
- **`validate_event`** — the whole-event shape union across all five kinds.

### Removed

- The old mining modules and their kinds: `sharenotelib.identity`
  (`MinerIdentity`/`PoolIdentity`, 10520/10521), `sharenotelib.accounting`
  (`Invoice`/`Share`/`Transaction`, 355xx, with `height_hash` /
  `pending_share_id` / `finalized_share_id`), `sharenotelib.telemetry` (old
  `Telemetry`/`Worker`, 35502), `sharenotelib.minting` (`RawSharenote`/`AuxBlock`
  AuxPoW, 35510), and `sharenotelib.messaging` (`OperatorMessage`, 35515).
- The old-generation validation contract (`validation_tests.json`, pinned over
  kinds 35500/10520/…) and its `test_validation.py`/`test_minting.py`/
  `test_messaging.py` suites. `test_validation.py` is rewritten to exercise
  `validate_event` on the modern kinds.

## [2.0.0] - 2026-11-02

A ground-up redesign of the public API around the NIP-SN protocol domains
(replacing the former SNIP-00..05 numbering). This is the baseline release of
the redesigned SDK; it is a breaking change from 1.x. See the migration table in
`README.md`.

### Added

- `sharenotelib.arithmetic` — the exact Z-unit domain: the `Sharenote` value
  type, construction/coercion helpers, exact `combine` / `difference` / `scale`
  / `ratio`, `compare`, probability and hashrate planning (`estimate`,
  `estimate_many`, `plan_from_hashrate`), target/`nBits` interop, and hashrate
  formatting. Accounting is computed in exact `fractions.Fraction` space;
  `float` is exposed only through display helpers (`difficulty_float`,
  `difficulty_from_zbits`, `probability_*`, `human_hashrate`).
- NIP-SN event builders and parsers as typed, immutable dataclasses, each with
  `to_tags()` / `from_tags()` and `to_event()` / `from_event()` (the latter
  validating the event kind): `Telemetry` (35502, `sharenotelib.telemetry`),
  `Invoice` and `Share` (35500/35501/35503/35504/35505,
  `sharenotelib.accounting`), `RawSharenote` (35510, `sharenotelib.minting`),
  `MinerIdentity` and `PoolIdentity` (10520/10521, `sharenotelib.identity`).
- `OperatorMessage` (kind 35515) in `sharenotelib.messaging`, covering the
  optional operator↔miner direct-message kind (ciphertext carried verbatim).
- `Kind`, an `IntEnum` of every NIP-SN event kind, as the single source of truth
  for kind numbers.
- A precise exception hierarchy — `SharenoteError` (a `ValueError`) with
  `InvalidLabel` and `InvalidEvent` subclasses — raised across all modules
  instead of bare `ValueError` or silent `None`.
- A curated, flat public API re-exported from the top-level `sharenotelib`
  package with an explicit `__all__`, and a `py.typed` marker (PEP 561) so type
  checkers consume the shipped annotations.
- The full NIP-SN validation MUST-set (union) across every `validate()`: block
  anchors and 32-byte-hex block hashes (A7/A9), coordinate equality (A7/A10),
  required `chain` + confirmed full-form settlement on Share Payment (A13/D5),
  `MinerIdentity.validate()`/`PoolIdentity.validate()` (hex chain IDs, no
  duplicates, `pplns` `n:` — A5/A6/A16), `Telemetry.validate()` (exactly one of
  `all`/`h` — A15), and `validate_raw_event()` enforcing both clauses of A14
  (header hash match **and** the `z` leading-zero bound) plus the `w`/`z`/`dd`
  structure. Telemetry worker tags are sorted by name on build (D6). The shared
  `sdk_edge_tests.json` (D1–D4) and `validation_tests.json` fixtures are wired
  into the pytest suite, byte-identical to the canonical go-sharenote copies.

### Changed

- Reorganised the package from spec-numbered modules (`snip00`–`snip05`) into
  domain modules; names moved to idiomatic Python (`combine`, `difference`,
  `scale`, `ratio`, `resolve_difficulty`, `zbits_from_target`,
  `note_from_nbits`, `estimate`, `plan_from_hashrate`, `Reliability`,
  `MinerIdentity.to_tags()`, …). On-the-wire tag output and the Z-arithmetic
  results are unchanged and remain conformant with the shared cross-SDK vectors.
- Hashrate inputs now accept a plain number (H/s) or a human string such as
  `"5 GH/s"` via `parse_hashrate`; hashrate and expected-hash results are plain
  `float`s.
- Scaling keeps the no-sub-unit-clamp behaviour: `scale(note, 0)` yields `0Z00`,
  while a positive factor that drives difficulty below one hash is rejected,
  matching the Go/JS SDKs and the conformance vectors.

### Removed

- The `snip00`–`snip05` modules and their generic `marshal_tags` /
  `unmarshal_tags` functions.
- The Go-style functional options (`with_multiplier`, `with_confidence`,
  `with_estimate_*`, `with_plan_*`) — use keyword arguments instead.
- Redundant aliases and wrappers: `estimate_note`/`estimate_notes`,
  `must_note_from_*`, the `*_measurement` helpers, `HashrateMeasurement`,
  `HashesMeasurement`, `HashrateDescriptor`, `normalize_hashrate_value`, and the
  single-chain `Identity` compatibility shims.
