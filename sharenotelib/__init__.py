"""sharenotelib — the Python SDK for the Sharenote Proposals (SNP-01 … SNP-09).

One module per SNP, named after it:

=========  ==============================  ===============================================================
module     SNP                             contents
=========  ==============================  ===============================================================
snp01      Proof of Energy                 SN4U record, verdicts, Z-bit arithmetic, ``kind:1723``, split
snp02      Z-Chain                         ``-aux`` algorithms, z-chain hash, slot, proof, merged notes
snp03      Announcement                    provider, NSP and pay announcements
snp04      Work Offer                      offers, pricing, guests, answering checks, contributions
snp05      Payout Receipts                 pot receipts and per_note parts, audits, zaps, settles
snp06      Mining Providers                order/quote/status rumors, order book, customer, delivery checks
snp07      Node Service Providers          v1 Template Service: delivery, checks, blocks, receipts, access
snp08      Ask                             ask/status/report rumors, the rig state machine
snp09      Access Paid in Work             price header, binding, caller proof, service checks, epochs
=========  ==============================  ===============================================================

Support modules: :mod:`.secp256k1` (BIP-340), :mod:`.nostr` (NIP-01 events, NIP-98),
:mod:`.giftwrap` (NIP-44 v2, NIP-59, NIP-17 messages).
"""
from . import giftwrap, nostr, secp256k1, snp01, snp02, snp03, snp04, snp05, snp06, snp07, snp08, snp09
from .__about__ import __version__
from .errors import SharenoteError

__all__ = [
    "__version__",
    "SharenoteError",
    "secp256k1",
    "nostr",
    "giftwrap",
    "snp01",
    "snp02",
    "snp03",
    "snp04",
    "snp05",
    "snp06",
    "snp07",
    "snp08",
    "snp09",
]
