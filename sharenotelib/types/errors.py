"""The errors of :mod:`sharenotelib.types`. Each class has a ``name``: the error class of the cross-SDK vectors
(go-sharenote's ``Err…`` value without ``Err``, in snake case), never its text."""
from __future__ import annotations

from ..errors import SharenoteError

__all__ = [
    "TypesError",
    "ChainIDError",
    "RegistryError",
    "AddressError",
    "AddressTypeError",
    "PayoutScriptError",
    "MarkerPayloadError",
    "AmountError",
    "AmountMixedError",
    "AmountRangeError",
    "UnknownChainError",
    "GroupRoleError",
    "ParentGateError",
    "GroupDuplicateError",
    "GroupNetworkError",
    "GroupAlgorithmError",
    "ChainIDAliasError",
    "AuxSeparationError",
    "HeaderSizeError",
    "BlockHashFuncError",
    "SlotsCollideError",
    "ERROR_CODES",
    "error_code",
]


class TypesError(SharenoteError):
    """Base of every error of :mod:`sharenotelib.types`."""

    name = "types"


class ChainIDError(TypesError):
    """A string outside the ChainID grammar."""

    name = "chain_id"


class RegistryError(TypesError):
    """A registry entry with inconsistent attributes (:func:`new_registry`)."""

    name = "registry"


class AddressError(TypesError):
    """Not an address of this chain."""

    name = "address"


class AddressTypeError(TypesError):
    """An address type not accepted for payouts (P2PKH, or P2WPKH where the chain has segwit)."""

    name = "address_type"


class PayoutScriptError(TypesError):
    """A payout script that is not P2PKH, or P2WPKH on a chain with segwit."""

    name = "payout_script"


class MarkerPayloadError(TypesError):
    """A payout script containing FA BE 6D 6D."""

    name = "marker_payload"


class AmountError(TypesError):
    """An invalid amount."""

    name = "amount"


class AmountMixedError(TypesError):
    """Amounts of different (unit, chain) are never added or compared."""

    name = "amount_mixed"


class AmountRangeError(TypesError):
    """An amount out of range (negative, or more than 40 digits)."""

    name = "amount_range"


class UnknownChainError(TypesError):
    name = "unknown_chain"


class GroupRoleError(TypesError):
    name = "group_role"


class ParentGateError(TypesError):
    name = "parent_gate"


class GroupDuplicateError(TypesError):
    name = "group_duplicate"


class GroupNetworkError(TypesError):
    name = "group_network"


class GroupAlgorithmError(TypesError):
    name = "group_algorithm"


class ChainIDAliasError(TypesError):
    name = "chain_id_alias"


class AuxSeparationError(TypesError):
    name = "aux_separation"


class HeaderSizeError(TypesError):
    name = "header_size"


class BlockHashFuncError(TypesError):
    name = "block_hash_func"


class SlotsCollideError(TypesError):
    """Two chain ids no aux tree of height up to ``max`` separates (``a == b``: an id listed twice)."""

    name = "slots_collide"

    def __init__(self, a: int, b: int, max_height: int) -> None:
        self.a, self.b, self.max = a, b, max_height
        if a == b:
            msg = f"snp02: chain id 0x{a:X} is listed twice"
        else:
            msg = (f"snp02: chain ids 0x{a:X} and 0x{b:X} share their lowest {max_height} bits: no aux tree up to "
                   f"height {max_height} gives them separate slots")
        super().__init__(msg)


#: The stable error codes of sharenote.types.v1 (SNP-03 §Shared types, Error codes): what :func:`error_code` returns,
#: the names types.json gives, and the ``why`` an ``address-invalid`` refusal carries (SNP-07 §Refusals).
ERROR_CODES = (
    "marker_payload", "address_type", "address", "payout_script", "amount_mixed", "amount_range", "amount", "chain_id",
    "unknown_chain", "group_role", "parent_gate", "group_duplicate", "group_network", "group_algorithm",
    "chain_id_alias", "aux_separation",
)


def error_code(err: "BaseException | None") -> str:
    """The stable code of an error this package raised (``""`` for None or an error it did not raise, or one without a
    stable code): a UI keys its message by it."""
    if isinstance(err, TypesError) and err.name in ERROR_CODES:
        return err.name
    return ""
