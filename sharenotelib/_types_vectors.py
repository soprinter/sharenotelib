"""The parity outcomes of ``types.json`` and ``descriptors.json`` (go-sharenote ``scripts/parity/README.md``), computed
by this SDK against its built-in registry and its own descriptors; nothing is read back from the file's
expectations."""
from __future__ import annotations

from typing import Any, Callable, Mapping, Optional

from . import types as T
from ._descriptors import files as _descriptor_files
from .errors import SharenoteError

__all__ = ["types_file", "descriptors_file"]

Obj = dict[str, Any]

# The error classes types.json names (go-sharenote cmd/sharenote-vectors typesErrClasses); any other error fails.
_CLASSES = frozenset({
    "marker_payload", "address_type", "address", "payout_script", "amount_mixed", "amount_range", "amount", "chain_id",
    "unknown_chain", "group_role", "parent_gate", "group_duplicate", "group_network", "group_algorithm",
    "chain_id_alias", "aux_separation",
})


def _err_class(f: Callable[[], Any]) -> tuple[Any, Optional[str]]:
    """``f()``'s value and None, or None and the error class (one of the shared list; any other error fails)."""
    try:
        return f(), None
    except T.TypesError as e:
        if e.name not in _CLASSES:
            raise SharenoteError(f"unclassified error {e}") from None
        return None, e.name


def _lookup(id: str) -> T.Chain:
    c = T.default().lookup(id)
    if c is None:
        raise SharenoteError(f"chain {id!r} not in the registry")
    return c


def _amount(a: Mapping[str, Any]) -> T.Amount:
    return T.parse_amount(a["unit"], a["chain"], a["value"])


def _amount_out(a: Optional[T.Amount]) -> Optional[Obj]:
    return None if a is None else a.proto()


def _op(c: Mapping[str, Any]) -> Obj:
    a = _amount(c["a"])
    op = c["op"]
    o: Obj = {"op": op, "result": None, "remainder": None, "cmp": None, "error": None}
    if op in ("add", "sub", "cmp"):
        if c.get("b") is None:
            raise SharenoteError(f"amount_ops {op}: no b")
        b = _amount(c["b"])
        if op == "cmp":
            o["cmp"], o["error"] = _err_class(lambda: a.cmp(b))
        else:
            r, o["error"] = _err_class(lambda: a.add(b) if op == "add" else a.sub(b))
            o["result"] = _amount_out(r)
    elif op == "to_chain_msat":
        r, o["error"] = _err_class(a.to_chain_msat)
        o["result"] = _amount_out(r)
    elif op == "floor_sat":
        r, o["error"] = _err_class(a.floor_sat)
        if r is not None:
            o["result"], o["remainder"] = _amount_out(r[0]), _amount_out(r[1])
    else:
        raise SharenoteError(f"amount_ops: unknown op {op!r}")
    return o


def types_file(v: Mapping[str, Any]) -> Obj:
    reg = T.default()
    out: Obj = {"chain_ids": [{"id": c["id"], "valid": T.valid_chain_id(c["id"])} for c in v["chain_ids"]]}
    addrs = []
    for c in v["addresses"]:
        s, e = _err_class(lambda: _lookup(c["chain"]).parse_address(c["address"]))
        addrs.append({"chain": c["chain"], "address": c["address"], "script": None if s is None else s.hex(),
                      "error": e})
    out["addresses"] = addrs
    scripts = []
    for c in v["payout_scripts"]:
        ch = _lookup(c["chain"])
        raw = bytes.fromhex(c["script"])
        _, e = _err_class(lambda: ch.check_payout_script(raw))
        scripts.append({"chain": c["chain"], "script": c["script"], "address": None if e else ch.address(raw),
                        "error": e})
    out["payout_scripts"] = scripts
    out["amounts"] = [{"error": _err_class(lambda: _amount(c["amount"]))[1]} for c in v["amounts"]]
    out["amount_ops"] = [_op(c) for c in v["amount_ops"]]
    groups = []
    for c in v["groups"]:
        g, e = _err_class(lambda: reg.check_group(c["parent"], c["aux"], *c["gates"]))
        groups.append({"aux_height": None if g is None else g.aux_height,
                       "version_mask": None if g is None else g.version_mask, "error": e})
    out["groups"] = groups
    out["registry"] = [c.proto() for c in reg.chains()]
    return out


def descriptors_file(v: Mapping[str, Any]) -> Obj:
    return {"files": _descriptor_files()}
