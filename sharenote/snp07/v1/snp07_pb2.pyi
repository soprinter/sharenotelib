from google.rpc import error_details_pb2 as _error_details_pb2
from sharenote.types.v1 import types_pb2 as _types_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class State(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    STATE_UNSPECIFIED: _ClassVar[State]
    STATE_PENDING: _ClassVar[State]
    STATE_ACCEPTED: _ClassVar[State]
    STATE_STALE: _ClassVar[State]
    STATE_REJECTED: _ClassVar[State]
    STATE_MATURED: _ClassVar[State]
    STATE_ORPHANED: _ClassVar[State]

class HeldReason(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    HELD_REASON_UNSPECIFIED: _ClassVar[HeldReason]
    HELD_REASON_VERSION_SUPERSEDED: _ClassVar[HeldReason]
    HELD_REASON_OVER_CAP: _ClassVar[HeldReason]
    HELD_REASON_NEXT_PENDING: _ClassVar[HeldReason]
    HELD_REASON_UNMAPPABLE: _ClassVar[HeldReason]
    HELD_REASON_OVERPAID: _ClassVar[HeldReason]
STATE_UNSPECIFIED: State
STATE_PENDING: State
STATE_ACCEPTED: State
STATE_STALE: State
STATE_REJECTED: State
STATE_MATURED: State
STATE_ORPHANED: State
HELD_REASON_UNSPECIFIED: HeldReason
HELD_REASON_VERSION_SUPERSEDED: HeldReason
HELD_REASON_OVER_CAP: HeldReason
HELD_REASON_NEXT_PENDING: HeldReason
HELD_REASON_UNMAPPABLE: HeldReason
HELD_REASON_OVERPAID: HeldReason

class WorkRequest(_message.Message):
    __slots__ = ("group", "announcement", "payouts", "features")
    GROUP_FIELD_NUMBER: _ClassVar[int]
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    PAYOUTS_FIELD_NUMBER: _ClassVar[int]
    FEATURES_FIELD_NUMBER: _ClassVar[int]
    group: str
    announcement: str
    payouts: _containers.RepeatedCompositeFieldContainer[ChainPayout]
    features: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, group: _Optional[str] = ..., announcement: _Optional[str] = ..., payouts: _Optional[_Iterable[_Union[ChainPayout, _Mapping]]] = ..., features: _Optional[_Iterable[str]] = ...) -> None: ...

class ChainPayout(_message.Message):
    __slots__ = ("chain", "script")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    SCRIPT_FIELD_NUMBER: _ClassVar[int]
    chain: str
    script: bytes
    def __init__(self, chain: _Optional[str] = ..., script: _Optional[bytes] = ...) -> None: ...

class Template(_message.Message):
    __slots__ = ("id", "token", "full", "aux_delta", "heartbeat")
    ID_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    FULL_FIELD_NUMBER: _ClassVar[int]
    AUX_DELTA_FIELD_NUMBER: _ClassVar[int]
    HEARTBEAT_FIELD_NUMBER: _ClassVar[int]
    id: bytes
    token: bytes
    full: Full
    aux_delta: AuxDelta
    heartbeat: Heartbeat
    def __init__(self, id: _Optional[bytes] = ..., token: _Optional[bytes] = ..., full: _Optional[_Union[Full, _Mapping]] = ..., aux_delta: _Optional[_Union[AuxDelta, _Mapping]] = ..., heartbeat: _Optional[_Union[Heartbeat, _Mapping]] = ...) -> None: ...

class Full(_message.Message):
    __slots__ = ("announcement", "chain", "handle", "height", "version", "prev_block", "time", "bits", "version_mask", "clean", "coinbase_head", "coinbase_middle", "coinbase_tail", "extranonce_size", "coinbase_branch", "tree", "aux", "omitted", "features")
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    HANDLE_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    PREV_BLOCK_FIELD_NUMBER: _ClassVar[int]
    TIME_FIELD_NUMBER: _ClassVar[int]
    BITS_FIELD_NUMBER: _ClassVar[int]
    VERSION_MASK_FIELD_NUMBER: _ClassVar[int]
    CLEAN_FIELD_NUMBER: _ClassVar[int]
    COINBASE_HEAD_FIELD_NUMBER: _ClassVar[int]
    COINBASE_MIDDLE_FIELD_NUMBER: _ClassVar[int]
    COINBASE_TAIL_FIELD_NUMBER: _ClassVar[int]
    EXTRANONCE_SIZE_FIELD_NUMBER: _ClassVar[int]
    COINBASE_BRANCH_FIELD_NUMBER: _ClassVar[int]
    TREE_FIELD_NUMBER: _ClassVar[int]
    AUX_FIELD_NUMBER: _ClassVar[int]
    OMITTED_FIELD_NUMBER: _ClassVar[int]
    FEATURES_FIELD_NUMBER: _ClassVar[int]
    announcement: str
    chain: str
    handle: bytes
    height: int
    version: int
    prev_block: bytes
    time: int
    bits: int
    version_mask: int
    clean: bool
    coinbase_head: bytes
    coinbase_middle: bytes
    coinbase_tail: bytes
    extranonce_size: int
    coinbase_branch: _containers.RepeatedScalarFieldContainer[bytes]
    tree: AuxTree
    aux: _containers.RepeatedCompositeFieldContainer[AuxEntry]
    omitted: _containers.RepeatedCompositeFieldContainer[Omitted]
    features: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, announcement: _Optional[str] = ..., chain: _Optional[str] = ..., handle: _Optional[bytes] = ..., height: _Optional[int] = ..., version: _Optional[int] = ..., prev_block: _Optional[bytes] = ..., time: _Optional[int] = ..., bits: _Optional[int] = ..., version_mask: _Optional[int] = ..., clean: _Optional[bool] = ..., coinbase_head: _Optional[bytes] = ..., coinbase_middle: _Optional[bytes] = ..., coinbase_tail: _Optional[bytes] = ..., extranonce_size: _Optional[int] = ..., coinbase_branch: _Optional[_Iterable[bytes]] = ..., tree: _Optional[_Union[AuxTree, _Mapping]] = ..., aux: _Optional[_Iterable[_Union[AuxEntry, _Mapping]]] = ..., omitted: _Optional[_Iterable[_Union[Omitted, _Mapping]]] = ..., features: _Optional[_Iterable[str]] = ...) -> None: ...

class AuxTree(_message.Message):
    __slots__ = ("tree_size", "merkle_nonce", "slot", "aux_branch")
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    MERKLE_NONCE_FIELD_NUMBER: _ClassVar[int]
    SLOT_FIELD_NUMBER: _ClassVar[int]
    AUX_BRANCH_FIELD_NUMBER: _ClassVar[int]
    tree_size: int
    merkle_nonce: int
    slot: int
    aux_branch: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, tree_size: _Optional[int] = ..., merkle_nonce: _Optional[int] = ..., slot: _Optional[int] = ..., aux_branch: _Optional[_Iterable[bytes]] = ...) -> None: ...

class AuxEntry(_message.Message):
    __slots__ = ("commit", "ref")
    COMMIT_FIELD_NUMBER: _ClassVar[int]
    REF_FIELD_NUMBER: _ClassVar[int]
    commit: AuxCommit
    ref: AuxRef
    def __init__(self, commit: _Optional[_Union[AuxCommit, _Mapping]] = ..., ref: _Optional[_Union[AuxRef, _Mapping]] = ...) -> None: ...

class AuxCommit(_message.Message):
    __slots__ = ("chain", "scheme", "slot", "height", "header", "coinbase", "coinbase_branch", "handle")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    SCHEME_FIELD_NUMBER: _ClassVar[int]
    SLOT_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    HEADER_FIELD_NUMBER: _ClassVar[int]
    COINBASE_FIELD_NUMBER: _ClassVar[int]
    COINBASE_BRANCH_FIELD_NUMBER: _ClassVar[int]
    HANDLE_FIELD_NUMBER: _ClassVar[int]
    chain: str
    scheme: _types_pb2.MergeScheme
    slot: int
    height: int
    header: bytes
    coinbase: bytes
    coinbase_branch: _containers.RepeatedScalarFieldContainer[bytes]
    handle: bytes
    def __init__(self, chain: _Optional[str] = ..., scheme: _Optional[_Union[_types_pb2.MergeScheme, str]] = ..., slot: _Optional[int] = ..., height: _Optional[int] = ..., header: _Optional[bytes] = ..., coinbase: _Optional[bytes] = ..., coinbase_branch: _Optional[_Iterable[bytes]] = ..., handle: _Optional[bytes] = ...) -> None: ...

class AuxRef(_message.Message):
    __slots__ = ("chain",)
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    chain: str
    def __init__(self, chain: _Optional[str] = ...) -> None: ...

class AuxDelta(_message.Message):
    __slots__ = ("base_id", "upsert", "removed", "tree", "omitted")
    BASE_ID_FIELD_NUMBER: _ClassVar[int]
    UPSERT_FIELD_NUMBER: _ClassVar[int]
    REMOVED_FIELD_NUMBER: _ClassVar[int]
    TREE_FIELD_NUMBER: _ClassVar[int]
    OMITTED_FIELD_NUMBER: _ClassVar[int]
    base_id: bytes
    upsert: _containers.RepeatedCompositeFieldContainer[AuxCommit]
    removed: _containers.RepeatedScalarFieldContainer[str]
    tree: AuxTree
    omitted: _containers.RepeatedCompositeFieldContainer[Omitted]
    def __init__(self, base_id: _Optional[bytes] = ..., upsert: _Optional[_Iterable[_Union[AuxCommit, _Mapping]]] = ..., removed: _Optional[_Iterable[str]] = ..., tree: _Optional[_Union[AuxTree, _Mapping]] = ..., omitted: _Optional[_Iterable[_Union[Omitted, _Mapping]]] = ...) -> None: ...

class Omitted(_message.Message):
    __slots__ = ("chain", "code", "reason", "since")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    SINCE_FIELD_NUMBER: _ClassVar[int]
    chain: str
    code: str
    reason: str
    since: int
    def __init__(self, chain: _Optional[str] = ..., code: _Optional[str] = ..., reason: _Optional[str] = ..., since: _Optional[int] = ...) -> None: ...

class Heartbeat(_message.Message):
    __slots__ = ("template_id", "height", "tip", "tip_age")
    TEMPLATE_ID_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    TIP_FIELD_NUMBER: _ClassVar[int]
    TIP_AGE_FIELD_NUMBER: _ClassVar[int]
    template_id: bytes
    height: int
    tip: bytes
    tip_age: int
    def __init__(self, template_id: _Optional[bytes] = ..., height: _Optional[int] = ..., tip: _Optional[bytes] = ..., tip_age: _Optional[int] = ...) -> None: ...

class ChainEventsRequest(_message.Message):
    __slots__ = ("group", "chains")
    GROUP_FIELD_NUMBER: _ClassVar[int]
    CHAINS_FIELD_NUMBER: _ClassVar[int]
    group: str
    chains: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, group: _Optional[str] = ..., chains: _Optional[_Iterable[str]] = ...) -> None: ...

class ChainEvent(_message.Message):
    __slots__ = ("chain", "kind", "height", "block", "prev_block", "header")
    class Kind(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
        __slots__ = ()
        KIND_UNSPECIFIED: _ClassVar[ChainEvent.Kind]
        KIND_CONNECTED: _ClassVar[ChainEvent.Kind]
        KIND_DISCONNECTED: _ClassVar[ChainEvent.Kind]
    KIND_UNSPECIFIED: ChainEvent.Kind
    KIND_CONNECTED: ChainEvent.Kind
    KIND_DISCONNECTED: ChainEvent.Kind
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    BLOCK_FIELD_NUMBER: _ClassVar[int]
    PREV_BLOCK_FIELD_NUMBER: _ClassVar[int]
    HEADER_FIELD_NUMBER: _ClassVar[int]
    chain: str
    kind: ChainEvent.Kind
    height: int
    block: bytes
    prev_block: bytes
    header: bytes
    def __init__(self, chain: _Optional[str] = ..., kind: _Optional[_Union[ChainEvent.Kind, str]] = ..., height: _Optional[int] = ..., block: _Optional[bytes] = ..., prev_block: _Optional[bytes] = ..., header: _Optional[bytes] = ...) -> None: ...

class BlockSubmission(_message.Message):
    __slots__ = ("template_id", "group", "token", "announcement", "header", "coinbase", "coinbase_branch", "handle", "zchain_leaf", "aux")
    TEMPLATE_ID_FIELD_NUMBER: _ClassVar[int]
    GROUP_FIELD_NUMBER: _ClassVar[int]
    TOKEN_FIELD_NUMBER: _ClassVar[int]
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    HEADER_FIELD_NUMBER: _ClassVar[int]
    COINBASE_FIELD_NUMBER: _ClassVar[int]
    COINBASE_BRANCH_FIELD_NUMBER: _ClassVar[int]
    HANDLE_FIELD_NUMBER: _ClassVar[int]
    ZCHAIN_LEAF_FIELD_NUMBER: _ClassVar[int]
    AUX_FIELD_NUMBER: _ClassVar[int]
    template_id: bytes
    group: str
    token: bytes
    announcement: str
    header: bytes
    coinbase: bytes
    coinbase_branch: _containers.RepeatedScalarFieldContainer[bytes]
    handle: bytes
    zchain_leaf: bytes
    aux: _containers.RepeatedCompositeFieldContainer[AuxCommit]
    def __init__(self, template_id: _Optional[bytes] = ..., group: _Optional[str] = ..., token: _Optional[bytes] = ..., announcement: _Optional[str] = ..., header: _Optional[bytes] = ..., coinbase: _Optional[bytes] = ..., coinbase_branch: _Optional[_Iterable[bytes]] = ..., handle: _Optional[bytes] = ..., zchain_leaf: _Optional[bytes] = ..., aux: _Optional[_Iterable[_Union[AuxCommit, _Mapping]]] = ...) -> None: ...

class BlockResult(_message.Message):
    __slots__ = ("chains", "auth_error", "receipt")
    CHAINS_FIELD_NUMBER: _ClassVar[int]
    AUTH_ERROR_FIELD_NUMBER: _ClassVar[int]
    RECEIPT_FIELD_NUMBER: _ClassVar[int]
    chains: _containers.RepeatedCompositeFieldContainer[ChainResult]
    auth_error: _error_details_pb2.ErrorInfo
    receipt: SubmitReceipt
    def __init__(self, chains: _Optional[_Iterable[_Union[ChainResult, _Mapping]]] = ..., auth_error: _Optional[_Union[_error_details_pb2.ErrorInfo, _Mapping]] = ..., receipt: _Optional[_Union[SubmitReceipt, _Mapping]] = ...) -> None: ...

class ChainResult(_message.Message):
    __slots__ = ("chain", "block", "height", "state", "reason", "delivered", "tip_height")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    BLOCK_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    DELIVERED_FIELD_NUMBER: _ClassVar[int]
    TIP_HEIGHT_FIELD_NUMBER: _ClassVar[int]
    chain: str
    block: bytes
    height: int
    state: State
    reason: str
    delivered: bool
    tip_height: int
    def __init__(self, chain: _Optional[str] = ..., block: _Optional[bytes] = ..., height: _Optional[int] = ..., state: _Optional[_Union[State, str]] = ..., reason: _Optional[str] = ..., delivered: _Optional[bool] = ..., tip_height: _Optional[int] = ...) -> None: ...

class BlockStatusRequest(_message.Message):
    __slots__ = ("blocks", "follow")
    BLOCKS_FIELD_NUMBER: _ClassVar[int]
    FOLLOW_FIELD_NUMBER: _ClassVar[int]
    blocks: _containers.RepeatedCompositeFieldContainer[BlockRef]
    follow: bool
    def __init__(self, blocks: _Optional[_Iterable[_Union[BlockRef, _Mapping]]] = ..., follow: _Optional[bool] = ...) -> None: ...

class BlockRef(_message.Message):
    __slots__ = ("chain", "block")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    BLOCK_FIELD_NUMBER: _ClassVar[int]
    chain: str
    block: bytes
    def __init__(self, chain: _Optional[str] = ..., block: _Optional[bytes] = ...) -> None: ...

class BlockState(_message.Message):
    __slots__ = ("chain", "block", "height", "state", "confirmations", "maturity", "reason", "node_text", "updated_at", "receipt")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    BLOCK_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    CONFIRMATIONS_FIELD_NUMBER: _ClassVar[int]
    MATURITY_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    NODE_TEXT_FIELD_NUMBER: _ClassVar[int]
    UPDATED_AT_FIELD_NUMBER: _ClassVar[int]
    RECEIPT_FIELD_NUMBER: _ClassVar[int]
    chain: str
    block: bytes
    height: int
    state: State
    confirmations: int
    maturity: int
    reason: str
    node_text: str
    updated_at: int
    receipt: StatusReceipt
    def __init__(self, chain: _Optional[str] = ..., block: _Optional[bytes] = ..., height: _Optional[int] = ..., state: _Optional[_Union[State, str]] = ..., confirmations: _Optional[int] = ..., maturity: _Optional[int] = ..., reason: _Optional[str] = ..., node_text: _Optional[str] = ..., updated_at: _Optional[int] = ..., receipt: _Optional[_Union[StatusReceipt, _Mapping]] = ...) -> None: ...

class SubmitReceipt(_message.Message):
    __slots__ = ("body", "sig", "tag")
    BODY_FIELD_NUMBER: _ClassVar[int]
    SIG_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    body: ReceiptBody
    sig: bytes
    tag: str
    def __init__(self, body: _Optional[_Union[ReceiptBody, _Mapping]] = ..., sig: _Optional[bytes] = ..., tag: _Optional[str] = ...) -> None: ...

class ReceiptBody(_message.Message):
    __slots__ = ("instance_id", "receipt_pubkey", "announcer", "group", "submitter", "template_id", "token_digest", "received_at", "chains", "journal_seq", "template_digest", "submission_digest")
    INSTANCE_ID_FIELD_NUMBER: _ClassVar[int]
    RECEIPT_PUBKEY_FIELD_NUMBER: _ClassVar[int]
    ANNOUNCER_FIELD_NUMBER: _ClassVar[int]
    GROUP_FIELD_NUMBER: _ClassVar[int]
    SUBMITTER_FIELD_NUMBER: _ClassVar[int]
    TEMPLATE_ID_FIELD_NUMBER: _ClassVar[int]
    TOKEN_DIGEST_FIELD_NUMBER: _ClassVar[int]
    RECEIVED_AT_FIELD_NUMBER: _ClassVar[int]
    CHAINS_FIELD_NUMBER: _ClassVar[int]
    JOURNAL_SEQ_FIELD_NUMBER: _ClassVar[int]
    TEMPLATE_DIGEST_FIELD_NUMBER: _ClassVar[int]
    SUBMISSION_DIGEST_FIELD_NUMBER: _ClassVar[int]
    instance_id: str
    receipt_pubkey: bytes
    announcer: bytes
    group: str
    submitter: bytes
    template_id: bytes
    token_digest: bytes
    received_at: int
    chains: _containers.RepeatedCompositeFieldContainer[ChainResult]
    journal_seq: int
    template_digest: bytes
    submission_digest: bytes
    def __init__(self, instance_id: _Optional[str] = ..., receipt_pubkey: _Optional[bytes] = ..., announcer: _Optional[bytes] = ..., group: _Optional[str] = ..., submitter: _Optional[bytes] = ..., template_id: _Optional[bytes] = ..., token_digest: _Optional[bytes] = ..., received_at: _Optional[int] = ..., chains: _Optional[_Iterable[_Union[ChainResult, _Mapping]]] = ..., journal_seq: _Optional[int] = ..., template_digest: _Optional[bytes] = ..., submission_digest: _Optional[bytes] = ...) -> None: ...

class BlockReport(_message.Message):
    __slots__ = ("receipt", "parent", "aux", "template", "submission", "later_receipt")
    RECEIPT_FIELD_NUMBER: _ClassVar[int]
    PARENT_FIELD_NUMBER: _ClassVar[int]
    AUX_FIELD_NUMBER: _ClassVar[int]
    TEMPLATE_FIELD_NUMBER: _ClassVar[int]
    SUBMISSION_FIELD_NUMBER: _ClassVar[int]
    LATER_RECEIPT_FIELD_NUMBER: _ClassVar[int]
    receipt: SubmitReceipt
    parent: ChainHeader
    aux: _containers.RepeatedCompositeFieldContainer[ChainHeader]
    template: CheckedTemplate
    submission: bytes
    later_receipt: SubmitReceipt
    def __init__(self, receipt: _Optional[_Union[SubmitReceipt, _Mapping]] = ..., parent: _Optional[_Union[ChainHeader, _Mapping]] = ..., aux: _Optional[_Iterable[_Union[ChainHeader, _Mapping]]] = ..., template: _Optional[_Union[CheckedTemplate, _Mapping]] = ..., submission: _Optional[bytes] = ..., later_receipt: _Optional[_Union[SubmitReceipt, _Mapping]] = ...) -> None: ...

class CheckedTemplate(_message.Message):
    __slots__ = ("chain", "height", "version", "prev_block", "time", "bits", "version_mask", "coinbase_head", "coinbase_middle", "coinbase_tail", "extranonce_size", "coinbase_branch", "tree_size", "merkle_nonce", "slot", "aux_branch", "aux")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    PREV_BLOCK_FIELD_NUMBER: _ClassVar[int]
    TIME_FIELD_NUMBER: _ClassVar[int]
    BITS_FIELD_NUMBER: _ClassVar[int]
    VERSION_MASK_FIELD_NUMBER: _ClassVar[int]
    COINBASE_HEAD_FIELD_NUMBER: _ClassVar[int]
    COINBASE_MIDDLE_FIELD_NUMBER: _ClassVar[int]
    COINBASE_TAIL_FIELD_NUMBER: _ClassVar[int]
    EXTRANONCE_SIZE_FIELD_NUMBER: _ClassVar[int]
    COINBASE_BRANCH_FIELD_NUMBER: _ClassVar[int]
    TREE_SIZE_FIELD_NUMBER: _ClassVar[int]
    MERKLE_NONCE_FIELD_NUMBER: _ClassVar[int]
    SLOT_FIELD_NUMBER: _ClassVar[int]
    AUX_BRANCH_FIELD_NUMBER: _ClassVar[int]
    AUX_FIELD_NUMBER: _ClassVar[int]
    chain: str
    height: int
    version: int
    prev_block: bytes
    time: int
    bits: int
    version_mask: int
    coinbase_head: bytes
    coinbase_middle: bytes
    coinbase_tail: bytes
    extranonce_size: int
    coinbase_branch: _containers.RepeatedScalarFieldContainer[bytes]
    tree_size: int
    merkle_nonce: int
    slot: int
    aux_branch: _containers.RepeatedScalarFieldContainer[bytes]
    aux: _containers.RepeatedCompositeFieldContainer[AuxCommit]
    def __init__(self, chain: _Optional[str] = ..., height: _Optional[int] = ..., version: _Optional[int] = ..., prev_block: _Optional[bytes] = ..., time: _Optional[int] = ..., bits: _Optional[int] = ..., version_mask: _Optional[int] = ..., coinbase_head: _Optional[bytes] = ..., coinbase_middle: _Optional[bytes] = ..., coinbase_tail: _Optional[bytes] = ..., extranonce_size: _Optional[int] = ..., coinbase_branch: _Optional[_Iterable[bytes]] = ..., tree_size: _Optional[int] = ..., merkle_nonce: _Optional[int] = ..., slot: _Optional[int] = ..., aux_branch: _Optional[_Iterable[bytes]] = ..., aux: _Optional[_Iterable[_Union[AuxCommit, _Mapping]]] = ...) -> None: ...

class ChainHeader(_message.Message):
    __slots__ = ("chain", "header", "auxpow")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    HEADER_FIELD_NUMBER: _ClassVar[int]
    AUXPOW_FIELD_NUMBER: _ClassVar[int]
    chain: str
    header: bytes
    auxpow: bytes
    def __init__(self, chain: _Optional[str] = ..., header: _Optional[bytes] = ..., auxpow: _Optional[bytes] = ...) -> None: ...

class StatusReceipt(_message.Message):
    __slots__ = ("body", "sig", "tag")
    BODY_FIELD_NUMBER: _ClassVar[int]
    SIG_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    body: StatusBody
    sig: bytes
    tag: str
    def __init__(self, body: _Optional[_Union[StatusBody, _Mapping]] = ..., sig: _Optional[bytes] = ..., tag: _Optional[str] = ...) -> None: ...

class StatusBody(_message.Message):
    __slots__ = ("receipt_pubkey", "announcer", "group", "submitter", "chain", "block", "height", "state", "reason", "recorded_at")
    RECEIPT_PUBKEY_FIELD_NUMBER: _ClassVar[int]
    ANNOUNCER_FIELD_NUMBER: _ClassVar[int]
    GROUP_FIELD_NUMBER: _ClassVar[int]
    SUBMITTER_FIELD_NUMBER: _ClassVar[int]
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    BLOCK_FIELD_NUMBER: _ClassVar[int]
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    RECORDED_AT_FIELD_NUMBER: _ClassVar[int]
    receipt_pubkey: bytes
    announcer: bytes
    group: str
    submitter: bytes
    chain: str
    block: bytes
    height: int
    state: State
    reason: str
    recorded_at: int
    def __init__(self, receipt_pubkey: _Optional[bytes] = ..., announcer: _Optional[bytes] = ..., group: _Optional[str] = ..., submitter: _Optional[bytes] = ..., chain: _Optional[str] = ..., block: _Optional[bytes] = ..., height: _Optional[int] = ..., state: _Optional[_Union[State, str]] = ..., reason: _Optional[str] = ..., recorded_at: _Optional[int] = ...) -> None: ...

class ChainInfoRequest(_message.Message):
    __slots__ = ("chains", "heights", "with_events")
    CHAINS_FIELD_NUMBER: _ClassVar[int]
    HEIGHTS_FIELD_NUMBER: _ClassVar[int]
    WITH_EVENTS_FIELD_NUMBER: _ClassVar[int]
    chains: _containers.RepeatedScalarFieldContainer[str]
    heights: _containers.RepeatedScalarFieldContainer[int]
    with_events: bool
    def __init__(self, chains: _Optional[_Iterable[str]] = ..., heights: _Optional[_Iterable[int]] = ..., with_events: _Optional[bool] = ...) -> None: ...

class ChainInfoResponse(_message.Message):
    __slots__ = ("announcers", "versions", "credit_cap_seconds", "accepting_sessions", "chains", "truncated")
    ANNOUNCERS_FIELD_NUMBER: _ClassVar[int]
    VERSIONS_FIELD_NUMBER: _ClassVar[int]
    CREDIT_CAP_SECONDS_FIELD_NUMBER: _ClassVar[int]
    ACCEPTING_SESSIONS_FIELD_NUMBER: _ClassVar[int]
    CHAINS_FIELD_NUMBER: _ClassVar[int]
    TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    announcers: _containers.RepeatedScalarFieldContainer[bytes]
    versions: _containers.RepeatedCompositeFieldContainer[VersionInfo]
    credit_cap_seconds: int
    accepting_sessions: bool
    chains: _containers.RepeatedCompositeFieldContainer[ChainView]
    truncated: bool
    def __init__(self, announcers: _Optional[_Iterable[bytes]] = ..., versions: _Optional[_Iterable[_Union[VersionInfo, _Mapping]]] = ..., credit_cap_seconds: _Optional[int] = ..., accepting_sessions: _Optional[bool] = ..., chains: _Optional[_Iterable[_Union[ChainView, _Mapping]]] = ..., truncated: _Optional[bool] = ...) -> None: ...

class VersionInfo(_message.Message):
    __slots__ = ("announcement", "groups", "event")
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    GROUPS_FIELD_NUMBER: _ClassVar[int]
    EVENT_FIELD_NUMBER: _ClassVar[int]
    announcement: str
    groups: _containers.RepeatedCompositeFieldContainer[VersionGroup]
    event: str
    def __init__(self, announcement: _Optional[str] = ..., groups: _Optional[_Iterable[_Union[VersionGroup, _Mapping]]] = ..., event: _Optional[str] = ...) -> None: ...

class VersionGroup(_message.Message):
    __slots__ = ("id", "newest", "payable")
    ID_FIELD_NUMBER: _ClassVar[int]
    NEWEST_FIELD_NUMBER: _ClassVar[int]
    PAYABLE_FIELD_NUMBER: _ClassVar[int]
    id: str
    newest: bool
    payable: bool
    def __init__(self, id: _Optional[str] = ..., newest: _Optional[bool] = ..., payable: _Optional[bool] = ...) -> None: ...

class ChainView(_message.Message):
    __slots__ = ("chain", "algorithm", "tip_height", "tip_header", "tip_auxpow", "blocks")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    ALGORITHM_FIELD_NUMBER: _ClassVar[int]
    TIP_HEIGHT_FIELD_NUMBER: _ClassVar[int]
    TIP_HEADER_FIELD_NUMBER: _ClassVar[int]
    TIP_AUXPOW_FIELD_NUMBER: _ClassVar[int]
    BLOCKS_FIELD_NUMBER: _ClassVar[int]
    chain: str
    algorithm: str
    tip_height: int
    tip_header: bytes
    tip_auxpow: bytes
    blocks: _containers.RepeatedCompositeFieldContainer[HeaderAt]
    def __init__(self, chain: _Optional[str] = ..., algorithm: _Optional[str] = ..., tip_height: _Optional[int] = ..., tip_header: _Optional[bytes] = ..., tip_auxpow: _Optional[bytes] = ..., blocks: _Optional[_Iterable[_Union[HeaderAt, _Mapping]]] = ...) -> None: ...

class HeaderAt(_message.Message):
    __slots__ = ("height", "header", "auxpow")
    HEIGHT_FIELD_NUMBER: _ClassVar[int]
    HEADER_FIELD_NUMBER: _ClassVar[int]
    AUXPOW_FIELD_NUMBER: _ClassVar[int]
    height: int
    header: bytes
    auxpow: bytes
    def __init__(self, height: _Optional[int] = ..., header: _Optional[bytes] = ..., auxpow: _Optional[bytes] = ...) -> None: ...

class AccountRequest(_message.Message):
    __slots__ = ("groups", "follow")
    GROUPS_FIELD_NUMBER: _ClassVar[int]
    FOLLOW_FIELD_NUMBER: _ClassVar[int]
    groups: _containers.RepeatedScalarFieldContainer[str]
    follow: bool
    def __init__(self, groups: _Optional[_Iterable[str]] = ..., follow: _Optional[bool] = ...) -> None: ...

class AccountInfo(_message.Message):
    __slots__ = ("group", "server_time", "session_version", "prepaid", "fee_only", "receipts")
    GROUP_FIELD_NUMBER: _ClassVar[int]
    SERVER_TIME_FIELD_NUMBER: _ClassVar[int]
    SESSION_VERSION_FIELD_NUMBER: _ClassVar[int]
    PREPAID_FIELD_NUMBER: _ClassVar[int]
    FEE_ONLY_FIELD_NUMBER: _ClassVar[int]
    RECEIPTS_FIELD_NUMBER: _ClassVar[int]
    group: str
    server_time: int
    session_version: SessionVersion
    prepaid: Prepaid
    fee_only: FeeOnlyAccess
    receipts: _containers.RepeatedCompositeFieldContainer[PaymentReceipt]
    def __init__(self, group: _Optional[str] = ..., server_time: _Optional[int] = ..., session_version: _Optional[_Union[SessionVersion, _Mapping]] = ..., prepaid: _Optional[_Union[Prepaid, _Mapping]] = ..., fee_only: _Optional[_Union[FeeOnlyAccess, _Mapping]] = ..., receipts: _Optional[_Iterable[_Union[PaymentReceipt, _Mapping]]] = ...) -> None: ...

class SessionVersion(_message.Message):
    __slots__ = ("announcement", "servable_until")
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    SERVABLE_UNTIL_FIELD_NUMBER: _ClassVar[int]
    announcement: str
    servable_until: int
    def __init__(self, announcement: _Optional[str] = ..., servable_until: _Optional[int] = ...) -> None: ...

class FeeOnlyAccess(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class Prepaid(_message.Message):
    __slots__ = ("announcement", "paid_until", "next", "grace_until", "credit_seq", "credits", "held", "carry")
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    PAID_UNTIL_FIELD_NUMBER: _ClassVar[int]
    NEXT_FIELD_NUMBER: _ClassVar[int]
    GRACE_UNTIL_FIELD_NUMBER: _ClassVar[int]
    CREDIT_SEQ_FIELD_NUMBER: _ClassVar[int]
    CREDITS_FIELD_NUMBER: _ClassVar[int]
    HELD_FIELD_NUMBER: _ClassVar[int]
    CARRY_FIELD_NUMBER: _ClassVar[int]
    announcement: str
    paid_until: int
    next: NextVersion
    grace_until: int
    credit_seq: int
    credits: _containers.RepeatedCompositeFieldContainer[CreditEntry]
    held: _containers.RepeatedCompositeFieldContainer[HeldPayment]
    carry: int
    def __init__(self, announcement: _Optional[str] = ..., paid_until: _Optional[int] = ..., next: _Optional[_Union[NextVersion, _Mapping]] = ..., grace_until: _Optional[int] = ..., credit_seq: _Optional[int] = ..., credits: _Optional[_Iterable[_Union[CreditEntry, _Mapping]]] = ..., held: _Optional[_Iterable[_Union[HeldPayment, _Mapping]]] = ..., carry: _Optional[int] = ...) -> None: ...

class NextVersion(_message.Message):
    __slots__ = ("announcement",)
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    FROM_FIELD_NUMBER: _ClassVar[int]
    announcement: str
    def __init__(self, announcement: _Optional[str] = ..., **kwargs) -> None: ...

class CreditEntry(_message.Message):
    __slots__ = ("credit_seq", "zap", "manual", "adjustment", "settled_at", "seconds", "uncredited_msat")
    CREDIT_SEQ_FIELD_NUMBER: _ClassVar[int]
    ZAP_FIELD_NUMBER: _ClassVar[int]
    MANUAL_FIELD_NUMBER: _ClassVar[int]
    ADJUSTMENT_FIELD_NUMBER: _ClassVar[int]
    SETTLED_AT_FIELD_NUMBER: _ClassVar[int]
    SECONDS_FIELD_NUMBER: _ClassVar[int]
    UNCREDITED_MSAT_FIELD_NUMBER: _ClassVar[int]
    credit_seq: int
    zap: ZapCredit
    manual: ManualCredit
    adjustment: AdjustmentCredit
    settled_at: int
    seconds: int
    uncredited_msat: int
    def __init__(self, credit_seq: _Optional[int] = ..., zap: _Optional[_Union[ZapCredit, _Mapping]] = ..., manual: _Optional[_Union[ManualCredit, _Mapping]] = ..., adjustment: _Optional[_Union[AdjustmentCredit, _Mapping]] = ..., settled_at: _Optional[int] = ..., seconds: _Optional[int] = ..., uncredited_msat: _Optional[int] = ...) -> None: ...

class ZapCredit(_message.Message):
    __slots__ = ("payment_hash",)
    PAYMENT_HASH_FIELD_NUMBER: _ClassVar[int]
    payment_hash: bytes
    def __init__(self, payment_hash: _Optional[bytes] = ...) -> None: ...

class ManualCredit(_message.Message):
    __slots__ = ("reason", "payment_hash")
    REASON_FIELD_NUMBER: _ClassVar[int]
    PAYMENT_HASH_FIELD_NUMBER: _ClassVar[int]
    reason: str
    payment_hash: bytes
    def __init__(self, reason: _Optional[str] = ..., payment_hash: _Optional[bytes] = ...) -> None: ...

class AdjustmentCredit(_message.Message):
    __slots__ = ("adjust_id", "reason", "event", "body")
    ADJUST_ID_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    EVENT_FIELD_NUMBER: _ClassVar[int]
    BODY_FIELD_NUMBER: _ClassVar[int]
    adjust_id: str
    reason: str
    event: str
    body: bytes
    def __init__(self, adjust_id: _Optional[str] = ..., reason: _Optional[str] = ..., event: _Optional[str] = ..., body: _Optional[bytes] = ...) -> None: ...

class AdjustmentBody(_message.Message):
    __slots__ = ("adjust_id", "key", "group", "prepaid", "credit_seq", "reason", "created_at", "previous_paid_until", "seconds", "counterpart")
    ADJUST_ID_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    GROUP_FIELD_NUMBER: _ClassVar[int]
    PREPAID_FIELD_NUMBER: _ClassVar[int]
    CREDIT_SEQ_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    PREVIOUS_PAID_UNTIL_FIELD_NUMBER: _ClassVar[int]
    SECONDS_FIELD_NUMBER: _ClassVar[int]
    COUNTERPART_FIELD_NUMBER: _ClassVar[int]
    adjust_id: str
    key: bytes
    group: str
    prepaid: Prepaid
    credit_seq: int
    reason: str
    created_at: int
    previous_paid_until: int
    seconds: int
    counterpart: bytes
    def __init__(self, adjust_id: _Optional[str] = ..., key: _Optional[bytes] = ..., group: _Optional[str] = ..., prepaid: _Optional[_Union[Prepaid, _Mapping]] = ..., credit_seq: _Optional[int] = ..., reason: _Optional[str] = ..., created_at: _Optional[int] = ..., previous_paid_until: _Optional[int] = ..., seconds: _Optional[int] = ..., counterpart: _Optional[bytes] = ...) -> None: ...

class HeldPayment(_message.Message):
    __slots__ = ("payment_hash", "amount", "reason", "held_at", "settled_at", "superseded_by", "superseded_effective_at", "cap_seconds")
    PAYMENT_HASH_FIELD_NUMBER: _ClassVar[int]
    AMOUNT_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    HELD_AT_FIELD_NUMBER: _ClassVar[int]
    SETTLED_AT_FIELD_NUMBER: _ClassVar[int]
    SUPERSEDED_BY_FIELD_NUMBER: _ClassVar[int]
    SUPERSEDED_EFFECTIVE_AT_FIELD_NUMBER: _ClassVar[int]
    CAP_SECONDS_FIELD_NUMBER: _ClassVar[int]
    payment_hash: bytes
    amount: _types_pb2.Amount
    reason: HeldReason
    held_at: int
    settled_at: int
    superseded_by: str
    superseded_effective_at: int
    cap_seconds: int
    def __init__(self, payment_hash: _Optional[bytes] = ..., amount: _Optional[_Union[_types_pb2.Amount, _Mapping]] = ..., reason: _Optional[_Union[HeldReason, str]] = ..., held_at: _Optional[int] = ..., settled_at: _Optional[int] = ..., superseded_by: _Optional[str] = ..., superseded_effective_at: _Optional[int] = ..., cap_seconds: _Optional[int] = ...) -> None: ...

class PaymentReceipt(_message.Message):
    __slots__ = ("body", "sig", "tag")
    BODY_FIELD_NUMBER: _ClassVar[int]
    SIG_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    body: PaymentBody
    sig: bytes
    tag: str
    def __init__(self, body: _Optional[_Union[PaymentBody, _Mapping]] = ..., sig: _Optional[bytes] = ..., tag: _Optional[str] = ...) -> None: ...

class PaymentBody(_message.Message):
    __slots__ = ("receipt_pubkey", "announcer", "group", "key", "order_id", "payment_hash", "announcement", "msat", "received_msat", "settled_at", "seconds", "held_msat", "held_reason", "overpaid_msat", "surplus", "paid_until", "booked_at")
    RECEIPT_PUBKEY_FIELD_NUMBER: _ClassVar[int]
    ANNOUNCER_FIELD_NUMBER: _ClassVar[int]
    GROUP_FIELD_NUMBER: _ClassVar[int]
    KEY_FIELD_NUMBER: _ClassVar[int]
    ORDER_ID_FIELD_NUMBER: _ClassVar[int]
    PAYMENT_HASH_FIELD_NUMBER: _ClassVar[int]
    ANNOUNCEMENT_FIELD_NUMBER: _ClassVar[int]
    MSAT_FIELD_NUMBER: _ClassVar[int]
    RECEIVED_MSAT_FIELD_NUMBER: _ClassVar[int]
    SETTLED_AT_FIELD_NUMBER: _ClassVar[int]
    SECONDS_FIELD_NUMBER: _ClassVar[int]
    HELD_MSAT_FIELD_NUMBER: _ClassVar[int]
    HELD_REASON_FIELD_NUMBER: _ClassVar[int]
    OVERPAID_MSAT_FIELD_NUMBER: _ClassVar[int]
    SURPLUS_FIELD_NUMBER: _ClassVar[int]
    PAID_UNTIL_FIELD_NUMBER: _ClassVar[int]
    BOOKED_AT_FIELD_NUMBER: _ClassVar[int]
    receipt_pubkey: bytes
    announcer: bytes
    group: str
    key: bytes
    order_id: bytes
    payment_hash: bytes
    announcement: str
    msat: int
    received_msat: int
    settled_at: int
    seconds: int
    held_msat: int
    held_reason: HeldReason
    overpaid_msat: int
    surplus: bool
    paid_until: int
    booked_at: int
    def __init__(self, receipt_pubkey: _Optional[bytes] = ..., announcer: _Optional[bytes] = ..., group: _Optional[str] = ..., key: _Optional[bytes] = ..., order_id: _Optional[bytes] = ..., payment_hash: _Optional[bytes] = ..., announcement: _Optional[str] = ..., msat: _Optional[int] = ..., received_msat: _Optional[int] = ..., settled_at: _Optional[int] = ..., seconds: _Optional[int] = ..., held_msat: _Optional[int] = ..., held_reason: _Optional[_Union[HeldReason, str]] = ..., overpaid_msat: _Optional[int] = ..., surplus: _Optional[bool] = ..., paid_until: _Optional[int] = ..., booked_at: _Optional[int] = ...) -> None: ...
