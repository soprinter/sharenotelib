"""SNP-07 errors. Every one is a :class:`Snp07Error` whose ``name`` is its stable code (SNP-07 §Error codes, P3F3-8;
go-sharenote ``snp07.ErrorCode``): the vectors' error, valid and names values, the key a UI translates by. The codes
are append-only; ``"other"`` only for an error outside the list."""
from __future__ import annotations

from typing import Optional, TypeVar, overload

from ..errors import SharenoteError

__all__ = [
    "Snp07Error",
    "CheckError",
    "err_name",
    # shape (client check 1, decoding)
    "IdError", "TokenError", "PrevBlockError", "BranchHashError", "BranchLengthError", "ExtranonceSizeError",
    "AuxHeaderError", "NoTreeError", "ChainNameError", "AuxDuplicateError", "TooManyError",
    # delivery
    "DeliveryError", "UnknownCaseError", "UnknownBaseError", "UnknownRefError", "FirstNotFullError", "DeltaChainError",
    "DeltaParentError", "StreamChainsError", "FeaturesError", "RepeatError", "HeartbeatError", "NotTemplateError",
    # stale streams
    "StaleStreamError", "StreamSilentError", "StreamOwedError", "TipAgeError", "StreamUnprovenError", "TemplateLateError",
    # status and payment receipts
    "StatusOtherError", "StatusTimeError", "PaymentOtherError",
    # block rows
    "RowClaimError",
    # JCS (signed exports)
    "JCSNumberError",
    # client checks
    "NoTargetError", "CoinbaseParseError", "CommitPlaceError", "ExtranoncePlaceError", "MarkerError", "MarkerEdgeError",
    "TreeSizeError", "SlotError", "AuxSlotError", "AuxBranchError", "VersionError", "ParentChainError", "AuxChainError",
    "FeeTermsError", "NoPayoutError", "ValueOverflowError", "NoOutputsError", "PayeeError", "FeeError",
    "FeeScriptError", "ExtraOutputError", "AuxSchemeError", "AuxMerkleError", "MaskError", "StaleError", "GroupCheckError",
    "HeightError", "UnderClaimedError", "ZeroOutputError", "ScriptSigError", "CoinbaseShapeError", "HeightPushError",
    # job
    "VersionMaskError", "TimeRollError", "AuxRootMarkerError", "ExtranonceMarkerError", "BitsTargetError",
    "EventShapeError",
    # receipts, reports
    "ReceiptShapeError", "ReceiptSigError", "ReceiptKeyError", "ReceiptOtherError", "ReceiptTimeError", "ReceiptVersionError",
    "FalseRefusalError", "ReportError",
    "ReportClaimError", "ClaimVersionError",
    # access
    "AdjustBodyError", "AdjustEventError", "AdjustSignerError", "AdjustDeltaError", "AdjustCounterpartError", "TransferRequestError", "TransferTimeError", "AccessZapError", "UnmappableError", "CreditOverflowError",
    "DuplicateError", "PaymentHorizonError", "ReceivedError", "CapRangeError",
    "NotRefusalError",
]


class Snp07Error(SharenoteError):
    """An SNP-07 error; ``name`` is its stable vector name."""

    name = "other"


_E = TypeVar("_E", bound=Snp07Error)


@overload
def _e(cls_name: str, name: str, doc: str) -> type[Snp07Error]: ...
@overload
def _e(cls_name: str, name: str, doc: str, base: type[_E]) -> type[_E]: ...
def _e(cls_name: str, name: str, doc: str, base: type[Snp07Error] = Snp07Error) -> type[Snp07Error]:
    """A Snp07Error subclass of base (typed as base, so a StaleStreamError's kind is a StaleStreamError)."""
    return type(cls_name, (base,), {"name": name, "__doc__": doc, "__module__": __name__})


# Shape errors: a message that fails one does not decode (client check 1).
IdError = _e("IdError", "id", "template id longer than 128 bytes")
TokenError = _e("TokenError", "token", "template token not 1 to 64 bytes")
PrevBlockError = _e("PrevBlockError", "prev-block", "prev_block is not 32 bytes")
BranchHashError = _e("BranchHashError", "branch-hash", "a branch hash is not 32 bytes")
BranchLengthError = _e("BranchLengthError", "branch-length", "a branch holds more than 30 hashes")
ExtranonceSizeError = _e("ExtranonceSizeError", "extranonce-size", "extranonce_size is not between 4 and 16")
AuxHeaderError = _e("AuxHeaderError", "aux-header", "an aux header is not 80 bytes")
NoTreeError = _e("NoTreeError", "no-tree", "the template has no aux tree")
ChainNameError = _e("ChainNameError", "chain-name", "a chain is not a ChainId")
AuxDuplicateError = _e("AuxDuplicateError", "aux-duplicate", "a chain is listed twice in the template's aux entries")
TooManyError = _e("TooManyError", "too-many",
                  "a template carries more aux entries, omitted chains or features than SNP-07 allows")


class DeliveryError(Snp07Error):
    """A delivery error (SNP-07 §Negotiation): the client discards the template and reopens the stream; more than 3
    such reopens in 10 minutes make the endpoint a fault (:class:`ReopenBudget`)."""


UnknownCaseError = _e("UnknownCaseError", "unknown-case", "a Template.body or AuxEntry case this reader does not know",
                      DeliveryError)
UnknownBaseError = _e("UnknownBaseError", "unknown-base",
                      "AuxDelta.base_id is not the template last written on the stream", DeliveryError)
UnknownRefError = _e("UnknownRefError", "unknown-ref", "AuxRef names a chain with no AuxCommit written on the stream",
                     DeliveryError)
FirstNotFullError = _e("FirstNotFullError", "first-not-full",
                       "a stream's first template is not a Full with every AuxCommit in full", DeliveryError)
DeltaChainError = _e("DeltaChainError", "delta-chain",
                     "AuxDelta removes a chain the base template lacks, or upserts and removes one chain", DeliveryError)
StreamChainsError = _e("StreamChainsError", "stream-chains", "a stream wrote AuxCommits for more than 255 chains",
                       DeliveryError)
FeaturesError = _e("FeaturesError", "features",
                    "Template.features not a subset of the requested features on the stream's first Full", DeliveryError)
DeltaParentError = _e("DeltaParentError", "delta-parent", "a delta changes only aux commits, the tree and omitted chains")

# Client check failures.
NoTargetError = _e("NoTargetError", "no-target", "bits encode no target above zero")
CoinbaseParseError = _e("CoinbaseParseError", "coinbase", "the assembled coinbase does not parse")
CommitPlaceError = _e("CommitPlaceError", "commit-place",
                      "the commitment is not inside the first input's script, after its height push")
ExtranoncePlaceError = _e("ExtranoncePlaceError", "extranonce-place",
                          "the extra-nonce is not inside the first input's script, after its height push")
MarkerError = _e("MarkerError", "marker", "FA BE 6D 6D occurs in the parent coinbase outside the commitment")
MarkerEdgeError = _e("MarkerEdgeError", "marker-edge",
                     "the bytes beside the extra-nonce begin or end FA BE 6D 6D, so some extra-nonces form a second marker")
TreeSizeError = _e("TreeSizeError", "tree-size", "tree_size is not 2^len(aux_branch), or above 2^8")
SlotError = _e("SlotError", "slot", "tree.slot is not the z-chain's slot for merkle_nonce")
AuxSlotError = _e("AuxSlotError", "aux-slot", "an AuxCommit's slot is not its chain's slot, or two slots coincide")
AuxBranchError = _e("AuxBranchError", "aux-branch", "aux_branch is not the z-chain leaf's siblings in the template's tree")
VersionError = _e("VersionError", "version",
                  "the template's announcement is neither the accepted version nor one auto-acceptable from it")
ParentChainError = _e("ParentChainError", "parent-chain", "the template's chain is not the group's parent")
AuxChainError = _e("AuxChainError", "aux-chain",
                   "an AuxCommit is for a chain the group lacks, the client did not list, or the registry cannot place")
FeeTermsError = _e("FeeTermsError", "fee-terms", "the version has no usable fee for a chain of the template")
NoPayoutError = _e("NoPayoutError", "no-payout", "the client lists no payout for the parent")
ValueOverflowError = _e("ValueOverflowError", "value", "a coinbase's output values sum past 2^64 - 1")
NoOutputsError = _e("NoOutputsError", "no-outputs", "a coinbase has no output")
PayeeError = _e("PayeeError", "payee", "a coinbase's first output does not pay the client's script V - f'")
FeeError = _e("FeeError", "fee", "a coinbase's fee is not the version's fee for its chain")
FeeScriptError = _e("FeeScriptError", "fee-script", "a coinbase's fee output does not pay the version's fee script")
ExtraOutputError = _e("ExtraOutputError", "extra-output",
                      "a coinbase has a non-zero output beyond the client's and the fee")
AuxSchemeError = _e("AuxSchemeError", "aux-scheme", "an AuxCommit's merge scheme is not known")
AuxMerkleError = _e("AuxMerkleError", "aux-merkle",
                    "an aux coinbase and its branch do not reach the aux header's merkle root")
MaskError = _e("MaskError", "mask", "version_mask sets a bit the registry does not allow for every chain of the group")
StaleError = _e("StaleError", "stale",
                "a prev_block is a block the client knows to be older than, or a sibling of, its viewed tip")
HeightError = _e("HeightError", "height", "a height is not the viewed tip's height + 1")
UnderClaimedError = _e("UnderClaimedError", "under-claimed",
                       "a coinbase's value is below the chain's block subsidy at its height")
ZeroOutputError = _e("ZeroOutputError", "zero-output",
                     "a zero-value output other than one witness commitment on a segwit chain")
ScriptSigError = _e("ScriptSigError", "script-sig",
                    "the parent coinbase's first input script carries more than 16 bytes besides the height push, the "
                    "commitment and the extra-nonce")
CoinbaseShapeError = _e("CoinbaseShapeError", "coinbase-shape",
                        "a coinbase has not exactly one input with a null prevout (32 zero bytes, index ffffffff) and "
                        "a lock time below its height")
HeightPushError = _e("HeightPushError", "height-push",
                     "a coinbase's first input script does not start with its template height as a minimal BIP34 push")


class GroupCheckError(Snp07Error):
    """The version's group fails the registry's group check (check 6); ``reason`` is the registry's error class
    (:attr:`sharenotelib.types.TypesError.name`, e.g. ``group_algorithm``)."""

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason

    @property
    def name(self) -> str:  # type: ignore[override]
        return "group" if self.reason == "group_algorithm" else "other"


# Job.
VersionMaskError = _e("VersionMaskError", "version-mask", "version differs from the template's outside version_mask")
TimeRollError = _e("TimeRollError", "time-roll", "header time outside the template's rolling range (time to time + 600 s)")
AuxRootMarkerError = _e("AuxRootMarkerError", "aux-root-marker", "the aux root puts a second FA BE 6D 6D in the coinbase")
ExtranonceMarkerError = _e("ExtranonceMarkerError", "extranonce-marker", "the extra-nonce puts a second FA BE 6D 6D in the coinbase")
BitsTargetError = _e("BitsTargetError", "bits-target", "bits encode no target a Z-bit's target can reach")
EventShapeError = _e("EventShapeError", "event-shape", "a ChainEvent's block or prev_block is not 32 bytes")

# Receipts and reports.
ReceiptShapeError = _e("ReceiptShapeError", "receipt-shape",
                       "receipt body has no canonical encoding (a field of the wrong size, a chain twice, or an unknown "
                       "field)")
ReceiptSigError = _e("ReceiptSigError", "receipt-sig", "receipt signature does not verify under receipt_pubkey")
ReceiptKeyError = _e("ReceiptKeyError", "receipt-key",
                     "no newest version at received_at of an announcer's service holding the receipt's group lists "
                     "receipt_pubkey")
ReceiptOtherError = _e("ReceiptOtherError", "receipt-other", "the receipt names another submission")
ReceiptVersionError = _e("ReceiptVersionError", "receipt-version",
                        "receipt signed under an encoding tag this reader does not know (unknown-version)")
FalseRefusalError = _e("FalseRefusalError", "false-refusal",
                       "the receipt signs a refusal the client's own check of its submission does not reproduce")
ReceiptTimeError = _e("ReceiptTimeError", "receipt-time",
                      "the receipt's received_at lies outside the client's send-to-answer window")
ReportError = _e("ReportError", "report", "block report not valid")
ReportClaimError = _e("ReportClaimError", "report-claim", "the receipt does not back the claim", ReportError)
ClaimVersionError = _e("ClaimVersionError", "claim-version",
                       "every claim of the block report is of a newer version (unknown-version)", ReportError)

# Access.
AdjustBodyError = _e("AdjustBodyError", "adjust-body",
                     "adjustment body not canonical (unknown fields, or a Prepaid with more than announcement, "
                     "paid_until and next)")
AdjustEventError = _e("AdjustEventError", "adjust-event", "adjustment event not a valid kind:27235 over the body")
AdjustSignerError = _e("AdjustSignerError", "adjust-signer",
                       "adjustment signed by a key that is neither an operator key nor the announcer")
AdjustDeltaError = _e("AdjustDeltaError", "adjust-body",
                      "adjustment body's seconds is not paid_until - previous_paid_until, or its sign does not fit its "
                      "reason", AdjustBodyError)
AdjustCounterpartError = _e("AdjustCounterpartError", "adjust-body",
                            "adjustment body's counterpart does not fit its reason (a transfer names the other key, a "
                            "decrease none)", AdjustBodyError)
TransferRequestError = _e("TransferRequestError", "transfer-request",
                          "transfer request not a valid kind:27235 (u snp07-transfer:<announcer>, method POST, one p = "
                          "the new key, payload = SHA-256 of it)")
TransferTimeError = _e("TransferTimeError", "transfer-time", "transfer request created_at outside [now - 7 d, now + 10 min]")
AccessZapError = _e("AccessZapError", "access-zap",
                    "an access zap request has exactly one p (the announcer), e, group and order")
CreditOverflowError = _e("CreditOverflowError", "overflow", "a time or amount of the credit passes 2^64 - 1")
DuplicateError = _e("DuplicateError", "duplicate", "a payment of this hash was already credited or held")
PaymentHorizonError = _e("PaymentHorizonError", "payment-horizon",
                         "the payment settled before the account's payment-hash horizon")
ReceivedError = _e("ReceivedError", "received", "the wallet received less than the zap request's amount")
CapRangeError = _e("CapRangeError", "cap-range",
                    "the credit cap is outside 31 to 400 days (MIN_CAP_SECONDS to MAX_CAP_SECONDS)")
UnmappableError = _e("UnmappableError", "unmappable", "the payment names no hourly version of the group")
NotRefusalError = _e("NotRefusalError", "other", "not an SNP-07 refusal")

# SPEC-1: SNP-07 §Templates (every template is new work), §Heartbeat, §Status receipts, §Payment receipts.
RepeatError = _e("RepeatError", "repeat", "a template repeats the id of the template last written on the stream",
                 DeliveryError)
HeartbeatError = _e("HeartbeatError", "heartbeat",
                    "a heartbeat with an id or token, a tip not of 32 bytes, or another template_id than the last written",
                    DeliveryError)
NotTemplateError = _e("NotTemplateError", "other", "a heartbeat is not a template (Stream.read reads it)")


class StaleStreamError(Snp07Error):
    """A stale verdict (SNP-07 §Heartbeat, Stale): the client moves the group to its next fresh source."""


StreamSilentError = _e("StreamSilentError", "stream-silent", "no Heartbeat, first Full nor Full on a new tip on the stream for 30 s", StaleStreamError)
StreamOwedError = _e("StreamOwedError", "stream-owed", "the stream has owed a template on a newer parent tip for 30 s",
                     StaleStreamError)
TipAgeError = _e("TipAgeError", "tip-age", "the NSP's parent tip is older than the chain's normal bound", StaleStreamError)
StreamUnprovenError = _e("StreamUnprovenError", "stream-unproven",
                         "no heartbeat within the tip-age bound nor a template on a new tip since the stream opened",
                         StaleStreamError)
TemplateLateError = _e("TemplateLateError", "template-late",
                       "the source named a parent tip and has served no template on it for 30 s", StaleStreamError)
StatusOtherError = _e("StatusOtherError", "status-other",
                      "the status receipt names another block, state, key, group or endpoint")
StatusTimeError = _e("StatusTimeError", "status-time", "the status receipt's recorded_at lies outside the client's window")
PaymentOtherError = _e("PaymentOtherError", "payment-other",
                       "the payment receipt names another order, key, invoice or amount")

# H5-EV-1: SNP-07 §Block states.
RowClaimError = _e("RowClaimError", "row-claim",
                   "the row claims a state its signed verdicts do not give: a signed claim that is not the proven "
                   "state, a signed claim with no signed verdict, or the client's own word while a signed verdict exists")

# H5S5F1 (ATT-08): JCS of a signed export.
JCSNumberError = _e("JCSNumberError", "jcs-number", "a number JCS does not write here: a fraction, an exponent or an "
                    "integer past ±2^53")


class CheckError(Snp07Error):
    """A failed client check (SNP-07 §Client checks, 1–7): ``check`` its number, ``cause`` the failure."""

    def __init__(self, check: int, cause: Snp07Error) -> None:
        super().__init__(f"client check {check}: {cause}")
        self.check = check
        self.cause = cause

    @property
    def name(self) -> str:  # type: ignore[override]
        return self.cause.name


def err_name(err: Optional[BaseException]) -> Optional[str]:
    """``err``'s vector name: None for None, ``"other"`` for an error outside the table."""
    if err is None:
        return None
    return err.name if isinstance(err, Snp07Error) else "other"
