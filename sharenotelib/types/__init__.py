"""sharenote.types.v1 (plan-nspd P3.5, D-a rule 7): chain ids and the chain registry, group validation, payout
addresses and scripts, chain-tagged amounts — the Python port of go-sharenote ``types``.

Errors are :class:`TypesError` subclasses; each has a ``name``, the error class of the cross-SDK vectors.
"""
from __future__ import annotations

from .amount import (MAX_AMOUNT, MAX_AMOUNT_DIGITS, MSAT_PER_SAT, Amount, AmountTag, chain_msat, lightning_msat,
                     parse_amount, sat)
from .chain import (BIP320_VERSION_MASK, DECIMALS, HEADER_SIZE, MAX_ADDRESS_LEN, P2PKH_SCRIPT_SIZE,
                    P2WPKH_SCRIPT_SIZE, AddressFormats, BlockHashFunc, BlockRef, Chain, EraKind, HeaderFormat,
                    MergeScheme, Network, Role, SubsidyEra, Unit, p2pkh_script)
from .chainid import (BELLSCOIN, BELLSCOIN_REGTEST, DOGECOIN, DOGECOIN_REGTEST, FLOKICOIN, FLOKICOIN_REGTEST,
                      LITECOIN, LITECOIN_REGTEST, MAX_CHAIN_ID_LEN, PEPECOIN, PEPECOIN_REGTEST, TRUMPOW,
                      TRUMPOW_REGTEST, ZCHAIN, ChainID, parse_chain_id, valid_chain_id)
from .errors import (AddressError, AddressTypeError, AmountError, AmountMixedError, AmountRangeError,
                     AuxSeparationError, BlockHashFuncError, ChainIDAliasError, ChainIDError, GroupAlgorithmError,
                     GroupDuplicateError, GroupNetworkError, GroupRoleError, HeaderSizeError, MarkerPayloadError,
                     ParentGateError, PayoutScriptError, RegistryError, SlotsCollideError, TypesError,
                     UnknownChainError)
from .errors import ERROR_CODES, error_code
from .group import MAX_AUX_HEIGHT, Group, aliases, check_group, height_for
from .registry import (AUXPOW_FLAG, BELLS_MASK, COIN, DOGE_FAMILY_MASK, FLOKI_MASK, Registry, builtin, default,
                       new_registry)

__all__ = [
    "Amount", "AmountTag", "parse_amount", "sat", "chain_msat", "lightning_msat", "MAX_AMOUNT", "MAX_AMOUNT_DIGITS",
    "MSAT_PER_SAT",
    "Chain", "BlockRef", "AddressFormats", "SubsidyEra", "EraKind", "Unit", "MergeScheme", "BlockHashFunc", "Network",
    "HeaderFormat", "Role", "p2pkh_script", "BIP320_VERSION_MASK", "DECIMALS", "HEADER_SIZE", "MAX_ADDRESS_LEN",
    "P2PKH_SCRIPT_SIZE", "P2WPKH_SCRIPT_SIZE",
    "ChainID", "parse_chain_id", "valid_chain_id", "MAX_CHAIN_ID_LEN", "ZCHAIN", "FLOKICOIN", "DOGECOIN", "LITECOIN",
    "PEPECOIN", "BELLSCOIN", "TRUMPOW", "FLOKICOIN_REGTEST", "DOGECOIN_REGTEST", "LITECOIN_REGTEST",
    "PEPECOIN_REGTEST", "BELLSCOIN_REGTEST", "TRUMPOW_REGTEST",
    "TypesError", "ChainIDError", "RegistryError", "AddressError", "AddressTypeError", "PayoutScriptError",
    "MarkerPayloadError", "AmountError", "AmountMixedError", "AmountRangeError", "UnknownChainError",
    "GroupRoleError", "ParentGateError", "GroupDuplicateError", "GroupNetworkError", "GroupAlgorithmError",
    "ChainIDAliasError", "AuxSeparationError", "HeaderSizeError", "BlockHashFuncError", "SlotsCollideError",
    "ERROR_CODES", "error_code",
    "Group", "check_group", "aliases", "height_for", "MAX_AUX_HEIGHT",
    "Registry", "new_registry", "default", "builtin", "COIN", "DOGE_FAMILY_MASK", "BELLS_MASK", "FLOKI_MASK",
    "AUXPOW_FLAG",
]
