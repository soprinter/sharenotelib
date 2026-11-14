"""Host names as SNP-09 pins them: UTS #46 non-transitional processing with CheckHyphens, CheckBidi, CheckJoiners,
UseSTD3ASCIIRules and VerifyDnsLength, and IDNA2008 validity — code points UTS #46 marks NV8 or XV8 are refused.

The ``idna`` package maps (``uts46_remap``: the mapping table, non-transitional, STD3 rules, NFC) and supplies the
joiner and Bidi rules; the label validation of UTS #46 §4.1 is done here, because ``idna.encode`` validates labels
by IDNA2008 registration rules instead: it also applies the CONTEXTO rules (which UTS #46 does not), applies the
Bidi rule per label rather than to every label of a Bidi domain name, and lets a trailing root dot pass
VerifyDnsLength. The NV8/XV8 ranges (``_idna2008``) are generated from the Unicode IdnaMappingTable.txt by
``scripts/gen_idna2008.py``.
"""

from __future__ import annotations

import bisect
import unicodedata

import idna
from idna.core import check_bidi, valid_contextj

from ._idna2008 import ENDS, STARTS, UNICODE_VERSION

__all__ = ["HostError", "UNICODE_VERSION", "idna2008_excluded", "to_ascii"]

_RTL = ("R", "AL", "AN")
_JOINERS = ("‌", "‍")


class HostError(ValueError):
    """A host the processing refuses."""


def idna2008_excluded(cp: int) -> bool:
    """Whether UTS #46 marks the code point NV8 or XV8: valid under UTS #46, not under IDNA2008."""
    i = bisect.bisect_right(STARTS, cp) - 1
    return i >= 0 and cp <= ENDS[i]


def _decode(label: str) -> str:
    """A label as Unicode: an ``xn--`` label decoded from Punycode (UTS #46 §4 step 4)."""
    if not label.startswith("xn--"):
        return label
    if not label.isascii():
        raise HostError("an xn-- label with non-ASCII characters")
    try:
        u = label[4:].encode("ascii").decode("punycode")
    except UnicodeError:
        raise HostError("an xn-- label that is not Punycode") from None
    if not u or u.isascii():
        raise HostError("an xn-- label that decodes to nothing or to ASCII only")
    try:
        if idna.uts46_remap(u, std3_rules=True) != u:  # every code point valid (or deviation): mapping changes none
            raise HostError("an xn-- label with code points that are not valid")
    except idna.IDNAError:
        raise HostError("an xn-- label with code points that are not valid") from None
    return u


def _validate(u: str, bidi_domain: bool) -> None:
    """UTS #46 §4.1 validity criteria, non-transitional, with the pinned flags, and IDNA2008 validity."""
    if not u:
        raise HostError("an empty label")
    if not unicodedata.is_normalized("NFC", u):
        raise HostError("a label not in NFC")
    if u[2:4] == "--" or u.startswith("-") or u.endswith("-"):
        raise HostError("a hyphen at the start or end of a label, or in its 3rd and 4th positions")  # CheckHyphens
    if unicodedata.category(u[0]).startswith("M"):
        raise HostError("a label beginning with a combining mark")
    for pos, ch in enumerate(u):
        if idna2008_excluded(ord(ch)):
            raise HostError(f"U+{ord(ch):04X} is not valid under IDNA2008 (NV8/XV8)")
        if ch in _JOINERS:
            try:
                ok = valid_contextj(u, pos)
            except ValueError:
                ok = False
            if not ok:
                raise HostError("a joiner out of its context")  # CheckJoiners
    if bidi_domain:
        try:
            check_bidi(u, check_ltr=True)  # CheckBidi: every label of a Bidi domain name
        except idna.IDNAError:
            raise HostError("a label breaking the Bidi rule") from None


def to_ascii(host: str) -> str:
    """The host as lowercase A-labels. Raises :class:`HostError` when the processing refuses it."""
    try:
        mapped = idna.uts46_remap(host, std3_rules=True)
    except idna.IDNAError as e:
        raise HostError(str(e)) from None
    labels = mapped.split(".")
    ulabels = [_decode(label) for label in labels]
    bidi_domain = any(unicodedata.bidirectional(ch) in _RTL for u in ulabels for ch in u)
    out = []
    for label, u in zip(labels, ulabels):
        _validate(u, bidi_domain)
        out.append(label if label.isascii() else "xn--" + u.encode("punycode").decode("ascii"))
    ascii_host = ".".join(out)
    if len(ascii_host) > 253 or any(len(a) > 63 for a in out):  # VerifyDnsLength (empty labels refused above)
        raise HostError("a label longer than 63 octets or a name longer than 253")
    return ascii_host
