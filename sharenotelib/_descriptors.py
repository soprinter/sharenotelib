"""This SDK's own descriptors of the shared protos (``descriptors.json``, P3 R1 EXT-04): ``sharenote.types.v1`` and
``sharenote.snp07.v1`` as the generated modules compile them, ``sharenote.snp03.v1`` as the hand-written protojson
reader (:mod:`sharenotelib.snp03_terms`) knows it. A table that drifts from the protos differs from the reference
SDK's file here (go-sharenote ``internal/descriptors``; layout in its ``scripts/parity/README.md``).

Per file: ``path`` (the proto's path in the shared layout), ``package``, ``messages`` (depth first, each with its
nested messages after it) with ``fields`` (``name``, ``number``, ``label`` ``singular``/``optional``/``repeated``,
``type`` a scalar's proto name or a full name, ``oneof`` or ``None``), ``enums`` (top level first, then nested in
message order) with ``values`` ``[name, number]``, and ``services`` with ``methods``.
"""
from __future__ import annotations

from typing import Any, Optional

from google.protobuf import descriptor_pb2

from . import snp03_terms as _t

__all__ = ["files"]

Obj = dict[str, Any]

# The paths of this package's proto copies (compiled under sharenotelib/…) in the shared layout every SDK names.
_PATHS = {
    "sharenotelib/typesv1/types.proto": "sharenote/types/v1/types.proto",
    "sharenotelib/snp07/snp07.proto": "sharenote/snp07/v1/snp07.proto",
}

_SCALARS = {getattr(descriptor_pb2.FieldDescriptorProto, n): n[len("TYPE_"):].lower()
            for n in descriptor_pb2.FieldDescriptorProto.Type.keys()}


def _field(f: descriptor_pb2.FieldDescriptorProto, oneofs: list[str]) -> Obj:
    if f.label == descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED:
        label = "repeated"
    elif f.proto3_optional:
        label = "optional"
    else:
        label = "singular"
    if f.type in (descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE, descriptor_pb2.FieldDescriptorProto.TYPE_ENUM,
                  descriptor_pb2.FieldDescriptorProto.TYPE_GROUP):
        typ = f.type_name.lstrip(".")
    else:
        typ = _SCALARS[f.type]
    oneof: Optional[str] = None
    if f.HasField("oneof_index") and not f.proto3_optional:
        oneof = oneofs[f.oneof_index]
    return {"name": f.name, "number": f.number, "label": label, "type": typ, "oneof": oneof}


def _compiled(fd: Any) -> Obj:
    p = descriptor_pb2.FileDescriptorProto()
    fd.CopyToProto(p)
    msgs: list[Obj] = []
    enums: list[Obj] = []

    def walk(prefix: str, ms: Any, es: Any) -> None:
        for e in es:
            enums.append({"name": f"{prefix}.{e.name}", "values": [[v.name, v.number] for v in e.value]})
        for m in ms:
            name = f"{prefix}.{m.name}"
            oneofs = [o.name for o in m.oneof_decl]
            msgs.append({"name": name, "fields": [_field(f, oneofs) for f in m.field]})
            walk(name, m.nested_type, m.enum_type)

    walk(p.package, p.message_type, p.enum_type)
    svcs = [{"name": f"{p.package}.{s.name}",
             "methods": [{"name": m.name, "input": m.input_type.lstrip("."), "output": m.output_type.lstrip("."),
                          "client_streaming": m.client_streaming, "server_streaming": m.server_streaming}
                         for m in s.method]} for s in p.service]
    return {"path": _PATHS.get(p.name, p.name), "package": p.package, "messages": msgs, "enums": enums,
            "services": svcs}


# sharenote.snp03.v1: snp03_terms reads it as protojson (names only), so the field numbers live here, with the
# messages in the proto's declaration order; names, kinds, labels and oneofs come from snp03_terms' own schema.
_SNP03_MESSAGES: list[tuple[type, dict[str, int]]] = [
    (_t.NspTerms, {"groups": 1, "payment": 2, "info": 3, "required_capabilities": 4, "capabilities": 5}),
    (_t.Info, {"label": 1, "contact": 2}),
    (_t.PaymentMethod, {"zap": 1}),
    (_t.Zap, {"lightning_address": 1, "relays": 2}),
    (_t.Group, {"id": 1, "label": 2, "algorithm": 3, "parent": 4, "aux": 5, "endpoints": 6, "service": 7,
                "required_capabilities": 8, "capabilities": 9}),
    (_t.Endpoint, {"url": 1, "priority": 2, "weight": 3, "required_capabilities": 4, "capabilities": 5,
                   "receipt_pubkey": 6}),
    (_t.ServiceTerms, {"fees": 1, "fee_only": 2, "hourly": 3}),
    (_t.ChainFee, {"chain": 1, "ppm_fee": 2, "no_fee": 3}),
    (_t.PpmFee, {"ppm": 1, "script": 2}),
    (_t.NoFee, {}),
    (_t.FeeOnly, {}),
    (_t.Hourly, {"price": 1, "min_hours": 2}),
]
# Messages of other packages snp03_terms carries a copy of.
_FOREIGN = {_t.Amount: "sharenote.types.v1.Amount"}


def _snp03() -> Obj:
    schema = _t._SCHEMA
    msgs = []
    for cls, numbers in _SNP03_MESSAGES:
        fields: list[Obj] = []
        for name, (kind, repeated, oneof, sub) in schema[cls].items():
            if kind == "message":
                typ = _FOREIGN.get(sub) or f"sharenote.snp03.v1.{sub.__name__}"
            elif kind == "enum":
                typ = "sharenote.types.v1.Unit" if sub is _t.UNIT_NAMES else "?"
            else:
                typ = kind
            fields.append({"name": name, "number": numbers[name], "label": "repeated" if repeated else "singular",
                           "type": typ, "oneof": oneof})
        fields.sort(key=lambda f: int(f["number"]))
        msgs.append({"name": f"sharenote.snp03.v1.{cls.__name__}", "fields": fields})
    return {"path": "sharenote/snp03/v1/snp03.proto", "package": "sharenote.snp03.v1", "messages": msgs, "enums": [],
            "services": []}


def files() -> list[Obj]:
    """The descriptors of sharenote.types.v1, sharenote.snp03.v1 and sharenote.snp07.v1, in that order."""
    from .snp07 import snp07_pb2
    from .typesv1 import types_pb2

    return [_compiled(types_pb2.DESCRIPTOR), _snp03(), _compiled(snp07_pb2.DESCRIPTOR)]
