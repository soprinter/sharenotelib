"""P3 vector kinds of SNP-03 (see the package docstring): nsp, auto_accept, group_newest, group_id,
provider_payment, pay, public_addr. A v1 reader: the built-in registry, no capability."""
from __future__ import annotations

from typing import Any, Callable, Mapping

from .. import snp03
from ..nostr import Event


def _nsp(d: Mapping[str, Any]) -> snp03.Nsp:
    return snp03.Nsp.from_event(Event.from_dict(d))


def nsp(c: Mapping[str, Any]) -> dict[str, Any]:
    try:
        n = _nsp(c["event"])
    except snp03.AnnouncementError:
        return {"valid": False, "usable": None, "unknowns": None}
    return {"valid": True, "usable": n.usable_groups(snp03.default_reader()), "unknowns": [u.path for u in n.unknowns]}


def auto_accept(c: Mapping[str, Any]) -> dict[str, Any]:
    try:
        snp03.auto_accept(_nsp(c["old"]), _nsp(c["new"]), c["group"], snp03.default_reader())
    except snp03.AskError as e:
        return {"auto_acceptable": False, "reason": e.code}
    return {"auto_acceptable": True, "reason": None}


def group_id(c: Mapping[str, Any]) -> dict[str, Any]:
    vs = [_nsp(e) for e in c["versions"]]
    try:
        snp03.check_group_id(vs[c["index"]], vs, c["group"])
    except snp03.GroupIdTakenError:
        return {"taken": True}
    return {"taken": False}


def group_newest(c: Mapping[str, Any]) -> dict[str, Any]:
    v = snp03.group_newest([_nsp(e) for e in c["versions"]], c["group"])
    return {"newest": None if v is None else v.id}


def nsp_group(c: Mapping[str, Any]) -> dict[str, Any]:
    n = _nsp(c["event"])
    try:
        u = n.usable(c["group"], snp03.default_reader())
    except snp03.UnusableError as e:
        return {"usable": False, "reason": e.code, "aux": None, "endpoints": None}
    return {"usable": True, "reason": None, "aux": [a.id for a in u.aux], "endpoints": [e.url for e in u.endpoints]}


def provider_payment(c: Mapping[str, Any]) -> dict[str, Any]:
    try:
        p = snp03.Provider.from_event(Event.from_dict(c["event"]))
    except snp03.AnnouncementError:
        return {"valid": False, "zap": None}
    z = p.zap()
    return {"valid": True, "zap": None if z is None else z.address}


def pay(c: Mapping[str, Any]) -> dict[str, Any]:
    try:
        p = snp03.Pay.from_event(Event.from_dict(c["event"]))
    except snp03.AnnouncementError:
        return {"valid": False, "lightning": None}
    d = p.lightning()
    return {"valid": True, "lightning": None if d is None else d.destination}


def public_addr(c: Mapping[str, Any]) -> dict[str, Any]:
    return {"public": snp03.public_addr(c["ip"])}


KINDS: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    "nsp": nsp,
    "auto_accept": auto_accept,
    "nsp_group": nsp_group,
    "group_id": group_id,
    "group_newest": group_newest,
    "provider_payment": provider_payment,
    "pay": pay,
    "public_addr": public_addr,
}
