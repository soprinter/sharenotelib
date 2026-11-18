"""The frozen pre-P3 snps files tests/legacy/snp04.json and snp05.json predate the ``pricing`` tag (SNP-04 §Test vectors): under the
current rules a reward needs ``["pricing", "pot"]``. The tests read them migrated, as go-sharenote's
``snp04/migrate_test.go`` and ``snp05/migrate_test.go`` do: each offer with a reward gains the pricing tag (and a
lightning method when it has none) and is re-signed by the issuer; each note bound to the old offer id is re-mined to
the new id; each receipt is re-signed by its signer with the new offer id and the re-mined notes' keys (n tags, and
min H in pay). Every outcome the files state is kept, except the two rules SNP-04 changed (``LEGACY_RULES``)."""
from __future__ import annotations

import copy
import dataclasses
from functools import lru_cache

from sharenotelib import snp01
from sharenotelib.nostr import Event, sign_event, verify_event

from conftest import ISSUER, MALLORY, legacy, pk

LEGACY_RULES = {
    "method not lightning or onchain": "",  # any method name is now valid (it pays a reader that knows it)
    "method without reward": "method with pricing only, one or more",
}


class _Migration:
    def __init__(self) -> None:
        self.ids: dict[str, str] = {}  # old offer id -> new
        self.hs: dict[str, str] = {}  # old note H -> new
        self.who: dict[str, str] = {}  # new note H -> identity hex

    def offer(self, d: dict) -> dict:
        tags = [list(t) for t in d["tags"]]
        if any(t and t[0] == "pricing" for t in tags) or not any(t and t[0] == "reward" for t in tags):
            return d
        bad_sig = bool(d.get("pubkey")) and not verify_event(Event.from_dict(d))
        tags = [["pricing", "pot"]] + tags
        if not any(t and t[0] == "method" for t in tags):
            tags.append(["method", "lightning"])
        ev = sign_event(ISSUER, d["kind"], tags, d["content"], d["created_at"]).to_dict()
        if bad_sig:
            ev["sig"] = "00" + ev["sig"][2:]
        self.ids[d["id"]] = ev["id"]
        return ev

    def note(self, raw_hex: str, only: dict[str, str]) -> str:
        try:
            rec = snp01.parse(bytes.fromhex(raw_hex))
        except snp01.RecordError:
            return raw_hex
        fresh = only.get(rec.binding.hex())
        if fresh is None:
            return raw_hex
        old = snp01.verify(bytes.fromhex(raw_hex))
        new = snp01.mine(dataclasses.replace(rec, binding=bytes.fromhex(fresh)))
        out = snp01.verify(new.encode())
        assert out.ok and out.h is not None
        if old.h is not None:
            self.hs[old.h.hex()] = out.h.hex()
        self.who[out.h.hex()] = new.identity.hex()
        return new.encode().hex()

    def receipt(self, d: dict) -> dict:
        keys = {pk(ISSUER).hex(): ISSUER, pk(MALLORY).hex(): MALLORY}
        sk = keys.get(d["pubkey"])
        if sk is None:
            return d
        bad_sig = not verify_event(Event.from_dict(d))
        tags = []
        for t in d["tags"]:
            t = list(t)
            if len(t) >= 2 and t[0] == "e" and t[1] in self.ids:
                t[1] = self.ids[t[1]]
            elif len(t) >= 2 and t[0] == "n" and ":" in t[1]:
                alg, _, h = t[1].partition(":")
                if h in self.hs:
                    t[1] = alg + ":" + self.hs[h]
            tags.append(t)
        listed: dict[str, str] = {}
        for t in tags:
            if len(t) >= 2 and t[0] == "n" and ":" in t[1]:
                h = t[1].partition(":")[2]
                ident = self.who.get(h)
                if ident is not None and (ident not in listed or h < listed[ident]):
                    listed[ident] = h
        for t in tags:
            if len(t) >= 5 and t[0] == "pay" and t[4] in self.hs:
                owner = self.who[self.hs[t[4]]]
                if owner in listed:
                    t[4] = listed[owner]
        ev = sign_event(sk, d["kind"], tags, d["content"], d["created_at"]).to_dict()
        if bad_sig:
            ev["sig"] = "00" + ev["sig"][2:]
        return ev


@lru_cache(maxsize=None)
def snp04_migrated() -> dict:
    v = copy.deepcopy(legacy("snp04.json"))
    m = _Migration()
    v["offer"] = m.offer(v["offer"])
    for c in v["invalid_offers"]:
        c["offer"] = m.offer(c["offer"])
        if c["case"] in LEGACY_RULES:
            c["rule"] = LEGACY_RULES[c["case"]]
    for c in v["offer_edges"]:
        c["offer"] = m.offer(c["offer"])
    v["on_target"]["offer"] = m.offer(v["on_target"]["offer"])
    v["via_events"]["offer"] = m.offer(v["via_events"]["offer"])
    only = {old: new for old, new in m.ids.items() if new == v["offer"]["id"]}
    for n in v["notes"]:
        n["record"] = m.note(n["record"], only)
        out = snp01.verify(bytes.fromhex(n["record"]))
        assert out.h is not None
        n["H"] = out.h.hex()
    v["duplicate"]["record"] = v["notes"][0]["record"]
    for c in v["not_answering"]:
        if c["fails_check"] == "target at most the z target":  # fails after the binding check: bound to the new id
            c["record"] = m.note(c["record"], only)
    return v


@lru_cache(maxsize=None)
def snp05_migrated() -> dict:
    v = copy.deepcopy(legacy("snp05.json"))
    m = _Migration()
    v["offer"] = m.offer(v["offer"])
    for c in v["malformed"]:
        if c.get("offer"):
            c["offer"] = m.offer(c["offer"])
    v["relay_notes"] = [m.note(h, m.ids) for h in v["relay_notes"]]
    for c in v["receipts"]:
        c["receipt"] = m.receipt(c["receipt"])
        for i, k in enumerate(c.get("omitted", [])):
            alg, _, h = k.partition(":")
            if h in m.hs:
                c["omitted"][i] = alg + ":" + m.hs[h]
    for c in v["cutoffs"]:
        c["receipt"] = m.receipt(c["receipt"])
    for c in v["malformed"]:
        c["receipt"] = m.receipt(c["receipt"])
    v["equivocation"]["receipts"] = [m.receipt(r) for r in v["equivocation"]["receipts"]]
    for c in v.get("equivocation_pairs", []):
        c["receipts"] = [m.receipt(r) for r in c["receipts"]]
    return v
