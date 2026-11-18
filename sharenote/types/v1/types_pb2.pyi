from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class Unit(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    UNIT_UNSPECIFIED: _ClassVar[Unit]
    UNIT_CHAIN_SAT: _ClassVar[Unit]
    UNIT_CHAIN_MSAT: _ClassVar[Unit]
    UNIT_LIGHTNING_MSAT: _ClassVar[Unit]

class MergeScheme(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MERGE_SCHEME_UNSPECIFIED: _ClassVar[MergeScheme]
    MERGE_SCHEME_AUXPOW: _ClassVar[MergeScheme]

class BlockHash(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    BLOCK_HASH_UNSPECIFIED: _ClassVar[BlockHash]
    BLOCK_HASH_SHA256D: _ClassVar[BlockHash]

class HeaderFormat(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    HEADER_FORMAT_UNSPECIFIED: _ClassVar[HeaderFormat]
    HEADER_FORMAT_BITCOIN80: _ClassVar[HeaderFormat]

class Network(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    NETWORK_UNSPECIFIED: _ClassVar[Network]
    NETWORK_MAIN: _ClassVar[Network]
    NETWORK_TEST: _ClassVar[Network]
    NETWORK_REGTEST: _ClassVar[Network]
    NETWORK_ANY: _ClassVar[Network]

class Role(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    ROLE_UNSPECIFIED: _ClassVar[Role]
    ROLE_PARENT: _ClassVar[Role]
    ROLE_AUX: _ClassVar[Role]
UNIT_UNSPECIFIED: Unit
UNIT_CHAIN_SAT: Unit
UNIT_CHAIN_MSAT: Unit
UNIT_LIGHTNING_MSAT: Unit
MERGE_SCHEME_UNSPECIFIED: MergeScheme
MERGE_SCHEME_AUXPOW: MergeScheme
BLOCK_HASH_UNSPECIFIED: BlockHash
BLOCK_HASH_SHA256D: BlockHash
HEADER_FORMAT_UNSPECIFIED: HeaderFormat
HEADER_FORMAT_BITCOIN80: HeaderFormat
NETWORK_UNSPECIFIED: Network
NETWORK_MAIN: Network
NETWORK_TEST: Network
NETWORK_REGTEST: Network
NETWORK_ANY: Network
ROLE_UNSPECIFIED: Role
ROLE_PARENT: Role
ROLE_AUX: Role

class Amount(_message.Message):
    __slots__ = ("unit", "chain", "value")
    UNIT_FIELD_NUMBER: _ClassVar[int]
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    VALUE_FIELD_NUMBER: _ClassVar[int]
    unit: Unit
    chain: str
    value: str
    def __init__(self, unit: _Optional[_Union[Unit, str]] = ..., chain: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...

class BlockRef(_message.Message):
    __slots__ = ("height", "hash")
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    HASH_FIELD_NUMBER: _ClassVar[int]
    height: int
    hash: str
    def __init__(self, height: _Optional[int] = ..., hash: _Optional[str] = ...) -> None: ...

class AddressFormats(_message.Message):
    __slots__ = ("p2pkh_version", "segwit_hrp", "p2sh_versions")
    P2PKH_VERSION_FIELD_NUMBER: _ClassVar[int]
    SEGWIT_HRP_FIELD_NUMBER: _ClassVar[int]
    P2SH_VERSIONS_FIELD_NUMBER: _ClassVar[int]
    p2pkh_version: int
    segwit_hrp: str
    p2sh_versions: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, p2pkh_version: _Optional[int] = ..., segwit_hrp: _Optional[str] = ..., p2sh_versions: _Optional[_Iterable[int]] = ...) -> None: ...

class SubsidyEra(_message.Message):
    __slots__ = ("from_height", "fixed_sat", "halving", "unmodelled")
    FROM_HEIGHT_FIELD_NUMBER: _ClassVar[int]
    FIXED_SAT_FIELD_NUMBER: _ClassVar[int]
    HALVING_FIELD_NUMBER: _ClassVar[int]
    UNMODELLED_FIELD_NUMBER: _ClassVar[int]
    from_height: int
    fixed_sat: int
    halving: Halving
    unmodelled: Unmodelled
    def __init__(self, from_height: _Optional[int] = ..., fixed_sat: _Optional[int] = ..., halving: _Optional[_Union[Halving, _Mapping]] = ..., unmodelled: _Optional[_Union[Unmodelled, _Mapping]] = ...) -> None: ...

class Halving(_message.Message):
    __slots__ = ("base_sat", "interval", "floor_sat")
    BASE_SAT_FIELD_NUMBER: _ClassVar[int]
    INTERVAL_FIELD_NUMBER: _ClassVar[int]
    FLOOR_SAT_FIELD_NUMBER: _ClassVar[int]
    base_sat: int
    interval: int
    floor_sat: int
    def __init__(self, base_sat: _Optional[int] = ..., interval: _Optional[int] = ..., floor_sat: _Optional[int] = ...) -> None: ...

class Unmodelled(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class Chain(_message.Message):
    __slots__ = ("id", "name", "network", "genesis", "fork_block", "algorithm", "roles", "aux_chain_id", "chain_id_mask", "auxpow_flag", "merge_scheme", "parent_gate", "required_capabilities", "addresses", "decimals", "target_interval_seconds", "block_hash", "subsidy", "header_format")
    ID_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    GENESIS_FIELD_NUMBER: _ClassVar[int]
    FORK_BLOCK_FIELD_NUMBER: _ClassVar[int]
    ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    ROLES_FIELD_NUMBER: _ClassVar[int]
    AUX_CHAIN_ID_FIELD_NUMBER: _ClassVar[int]
    CHAIN_ID_MASK_FIELD_NUMBER: _ClassVar[int]
    AUXPOW_FLAG_FIELD_NUMBER: _ClassVar[int]
    MERGE_SCHEME_FIELD_NUMBER: _ClassVar[int]
    PARENT_GATE_FIELD_NUMBER: _ClassVar[int]
    REQUIRED_CAPABILITIES_FIELD_NUMBER: _ClassVar[int]
    ADDRESSES_FIELD_NUMBER: _ClassVar[int]
    DECIMALS_FIELD_NUMBER: _ClassVar[int]
    TARGET_INTERVAL_SECONDS_FIELD_NUMBER: _ClassVar[int]
    BLOCK_HASH_FIELD_NUMBER: _ClassVar[int]
    SUBSIDY_FIELD_NUMBER: _ClassVar[int]
    HEADER_FORMAT_FIELD_NUMBER: _ClassVar[int]
    id: str
    name: str
    network: Network
    genesis: str
    fork_block: BlockRef
    algorithm: str
    roles: _containers.RepeatedScalarFieldContainer[Role]
    aux_chain_id: int
    chain_id_mask: int
    auxpow_flag: int
    merge_scheme: MergeScheme
    parent_gate: str
    required_capabilities: _containers.RepeatedScalarFieldContainer[str]
    addresses: AddressFormats
    decimals: int
    target_interval_seconds: int
    block_hash: BlockHash
    subsidy: _containers.RepeatedCompositeFieldContainer[SubsidyEra]
    header_format: HeaderFormat
    def __init__(self, id: _Optional[str] = ..., name: _Optional[str] = ..., network: _Optional[_Union[Network, str]] = ..., genesis: _Optional[str] = ..., fork_block: _Optional[_Union[BlockRef, _Mapping]] = ..., algorithm: _Optional[str] = ..., roles: _Optional[_Iterable[_Union[Role, str]]] = ..., aux_chain_id: _Optional[int] = ..., chain_id_mask: _Optional[int] = ..., auxpow_flag: _Optional[int] = ..., merge_scheme: _Optional[_Union[MergeScheme, str]] = ..., parent_gate: _Optional[str] = ..., required_capabilities: _Optional[_Iterable[str]] = ..., addresses: _Optional[_Union[AddressFormats, _Mapping]] = ..., decimals: _Optional[int] = ..., target_interval_seconds: _Optional[int] = ..., block_hash: _Optional[_Union[BlockHash, str]] = ..., subsidy: _Optional[_Iterable[_Union[SubsidyEra, _Mapping]]] = ..., header_format: _Optional[_Union[HeaderFormat, str]] = ...) -> None: ...
