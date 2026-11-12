"""Exact integer ``label <-> target`` arithmetic (SNP-01 Z-Arithmetic).

A denomination label ``NNzcc`` (lowercase ``z``, e.g. ``34z10``) is a *display
floor* derived from the exact 256-bit ``target``/``H`` by a **canonical integer
map**, so every implementation resolves a label to the identical target with no
floating-point divergence. These functions are the exact spec maps -- ``int``
throughout, no ``exp2``, no epsilon -- used by the event layer for a Sharenote's
achieved label, computed standing, and accounting totals, where byte-exact
reproduction of the conformance vectors is required.

The scale table ``S[cc] = round_half_away(2^(48 - cc/100))`` is authored once and
published as the normative ``vectors/scale-table.json``; it is embedded here
verbatim (runtime ``math.pow`` rounds some entries off by one, so the published
integers are the source of truth).

This mirrors the TypeScript SDK's ``snp01/label.ts`` and the reference oracle
``nips/vectors/check.py`` byte-for-byte. It is the *wire* label map (lowercase
``z``); the ``Sharenote`` value type in :mod:`sharenotelib.arithmetic` carries a
separate ``float``-valued display path with uppercase ``Z`` labels.
"""

from __future__ import annotations

import re

from ..errors import InvalidLabel, SharenoteError

__all__ = [
    "TWO_256",
    "SCALE_TABLE",
    "target_for_label_components",
    "target_from_label",
    "label_from_target",
    "label_from_difficulty",
]

#: ``2**256``, the numerator of every difficulty ``D = 2**256 / to_int(H)``.
TWO_256: int = 1 << 256

#: The number of fractional scale bits in the scale table (``S`` is ``2**48``-scaled).
_SCALE_BITS: int = 48

#: The normative scale table: ``S[cc] = round_half_away(2^(48 - cc/100))`` for
#: ``cc in [0, 99]`` (so ``S[0] = 2**48 = 281474976710656`` and
#: ``S[99] = 141716395000440``). Embedded verbatim from ``vectors/scale-table.json``.
SCALE_TABLE = (
    281474976710656, 279530687024667, 277599827528556, 275682305453224, 273778028670377,
    271886905688097, 270008845646447, 268143758313103, 266291554079025, 264452143954145,
    262625439563097, 260811353140964, 259009797529070, 257220686170786, 255443933107372,
    253679452973851, 251927160994904, 250186972980797, 248458805323338, 246742574991859,
    245038199529225, 243345597047876, 241664686225891, 239995386303078, 238337617077099,
    236691298899613, 235056352672450, 233432699843812, 231820262404496, 230218962884149,
    228628724347546, 227049470390891, 225481125138147, 223923613237393, 222376859857200,
    220840790683039, 219315331913707, 217800410257785, 216295952930114, 214801887648299,
    213318142629235, 211844646585660, 210381328722730, 208928118734616, 207484946801125,
    206051743584350, 204628440225334, 203214968340765, 201811260019689, 200417247820245,
    199032864766430, 197658044344876, 196292720501658, 194936827639116, 193590300612709,
    192253074727881, 190925085736954, 189606269836042, 188296563661983, 186995904289297,
    185704229227163, 184421476416415, 183147584226560, 181882491452819, 180626137313186,
    179378461445504, 178139403904572, 176908905159257, 175686906089641, 174473347984174,
    173268172536857, 172071321844442, 170882738403647, 169702365108392, 168530145247060,
    167366022499769, 166209940935666, 165061845010243, 163921679562664, 162789389813116,
    161664921360180, 160548220178213, 159439232614756, 158337905387954, 157244185583997,
    156158020654576, 155079358414361, 154008147038492, 152944335060090, 151887871367783,
    150838705203251, 149796786158788, 148762064174879, 147734489537795, 146714012877205,
    145700585163805, 144694157706960, 143694682152365, 142702110479724, 141716395000440,
)

_LABEL_RE = re.compile(r"^(\d+)z(\d{1,2})$")


def target_for_label_components(z: int, cc: int) -> int:
    """Return the canonical integer target for a label ``(z, cc)``.

    ``target(z, cc) = (2^(256 - z) * S[cc]) >> 48``. Requires ``z >= 1`` and
    ``cc in [0, 99]``; ``z = 0`` is not representable (it would overflow 32 bytes).
    """
    if not isinstance(z, int) or isinstance(z, bool) or z < 1:
        raise InvalidLabel("label z must be an integer >= 1")
    if not isinstance(cc, int) or isinstance(cc, bool) or cc < 0 or cc > 99:
        raise InvalidLabel("label cc must be an integer in [0, 99]")
    return (SCALE_TABLE[cc] << (256 - z)) >> _SCALE_BITS


def target_from_label(label: str) -> int:
    """Resolve a label ``NNzcc`` to its canonical 256-bit ``target`` (exact).

    Accepts **any case** on the separator (SNP-01 Wire Conventions); ``cc`` may be
    one or two digits. Raises :class:`~sharenotelib.errors.InvalidLabel` on a
    malformed label or ``z < 1``.
    """
    match = _LABEL_RE.match(label.strip().lower())
    if not match:
        raise InvalidLabel(f"invalid denomination label: {label!r} (expected NNzcc)")
    z = int(match.group(1))
    cc = int(match.group(2).ljust(2, "0")[:2])
    return target_for_label_components(z, cc)


def label_from_target(target: int) -> str:
    """Project a 256-bit ``target`` (or proof hash ``H``) onto its label ``NNzcc``.

    The exact integer ``target -> label`` map with **no epsilon**::

        z  = floor(log2(2**256 / T))        (computed with integers)
        cc = max{ c in [0,99] : target(z, c) >= T }

    Raises :class:`~sharenotelib.errors.SharenoteError` when ``target`` is not in
    ``(0, 2**256)``.
    """
    if target <= 0:
        raise SharenoteError("target must be positive")
    if target >= TWO_256:
        raise SharenoteError("target must be < 2**256")
    # z0 = 256 - bitlength(T); the +1 handles exact powers of two (a bare
    # 256 - bitlength is off by one there -- e.g. 20z00's target 2**236).
    z0 = 256 - target.bit_length()
    z = z0 + 1 if (target << (z0 + 1)) <= TWO_256 else z0
    # cc is the greatest denomination whose canonical target still admits T, so a
    # label never over-claims.
    cc = 0
    for c in range(100):
        if target_for_label_components(z, c) >= target:
            cc = c
    return f"{z}z{cc:02d}"


def label_from_difficulty(difficulty: int) -> str:
    """Return the display label of an exact integer difficulty ``D``.

    Derives the effective target ``T_eff = floor(2**256 / D)`` and resolves its
    label. This is the projection computed standing (SNP-02) and an aggregate
    ``total`` (SNP-04) use -- the exact ``D``-sum is authoritative, the label is
    for humans. Raises when ``difficulty`` is not positive.
    """
    if difficulty <= 0:
        raise SharenoteError("difficulty must be positive")
    return label_from_target(TWO_256 // difficulty)
