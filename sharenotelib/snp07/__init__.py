"""SNP-07 Node Service Providers: both sides of the ``sharenote.snp07.v1`` Templates service.

* delivery — a stream's Full, AuxRef and AuxDelta messages resolved into templates (:class:`Stream`) and written
  (:class:`Encoder`);
* the client checks 1–7 (:func:`check`) with the tip rule (:class:`TipTracker`), the job a client builds from a
  template (:func:`new_job`), the chains a header clears (:func:`cleared`) and the submission it sends
  (:func:`submission`);
* the NSP's block check, separate from the note check (:func:`check_block`, B-5);
* submission receipts — canonical encoding, BIP-340 signing and validity (:func:`receipt_bytes`,
  :class:`ReceiptSigner`, :func:`verify_receipt` with the newest-version key rule, :func:`receipt_names` with the
  client's window) — and the kind:1736 block report with its claims per chain and AuxPoW proofs
  (:func:`new_block_report`, :meth:`Job.aux_pow`, :func:`verify_block_report`, the pure :func:`judge` readers re-run whenever their chain view changes);
* access as pure functions: the order-fit rule (:func:`order_fit`), crediting (:func:`credit`), the fold of next,
  adjustments (:func:`adjustment_bytes`, :func:`verify_adjustment`, :func:`check_adjustment`) and the incremental
  billing state digest (:class:`StateDigest`), on the canonical protobuf (:func:`canonical`);
* refusal codes, classes and per-method reactions (:class:`Refusal`, :func:`class_of`, :func:`reaction_of`,
  :func:`downgrade`), the negotiation reactions, and NIP-98 call authentication over the exact request bytes with a
  per-key replay quota (:class:`Client`, :class:`Verifier`, :class:`AuthCheck`, :class:`ReplayGuard`).

Every input from a peer is bounded before it is decoded or hashed: templates (MAX_TEMPLATE_MESSAGE via
CHANNEL_OPTIONS, MAX_AUX_ENTRIES, MAX_OMITTED, MAX_FEATURES, 255 chains per stream), the tip memory (KNOWN_BLOCKS),
submissions (MAX_SUBMISSION, SERVER_OPTIONS), the replay memory per key and block reports (MAX_REPORT_CONTENT).

The messages are ``sharenote.snp07.v1.snp07_pb2`` (also ``snp07.pb``), generated under the canonical proto name
``sharenote/snp07/v1/snp07.proto`` (a byte-identical copy of snps'); the gRPC stubs
``sharenote.snp07.v1.snp07_pb2_grpc`` need the ``grpc`` extra. Regenerate with ``python scripts/gen_protos.py``.
"""
from __future__ import annotations

from sharenote.snp07.v1 import snp07_pb2 as pb
from ._access import *  # noqa: F401,F403
from ._access import __all__ as _a_access
from ._adjust import *  # noqa: F401,F403
from ._adjust import __all__ as _a_adjust
from ._auth import *  # noqa: F401,F403
from ._auth import __all__ as _a_auth
from ._block import *  # noqa: F401,F403
from ._block import __all__ as _a_block
from ._check import *  # noqa: F401,F403
from ._check import __all__ as _a_check
from ._errors import *  # noqa: F401,F403
from ._errors import __all__ as _a_errors
from ._falserefusal import *  # noqa: F401,F403
from ._falserefusal import __all__ as _a_falserefusal
from ._job import *  # noqa: F401,F403
from ._job import __all__ as _a_job
from ._negotiation import *  # noqa: F401,F403
from ._negotiation import __all__ as _a_negotiation
from ._receipt import *  # noqa: F401,F403
from ._receipt import __all__ as _a_receipt
from ._refusal import *  # noqa: F401,F403
from ._refusal import __all__ as _a_refusal
from ._report import *  # noqa: F401,F403
from ._report import __all__ as _a_report
from ._template import *  # noqa: F401,F403
from ._template import __all__ as _a_template
from ._tip import *  # noqa: F401,F403
from ._tip import __all__ as _a_tip
from ._heartbeat import *  # noqa: F401,F403
from ._heartbeat import __all__ as _a_heartbeat
from ._late import *  # noqa: F401,F403
from ._late import __all__ as _a_late
from ._signed import *  # noqa: F401,F403
from ._signed import __all__ as _a_signed
from ._proven import *  # noqa: F401,F403
from ._proven import __all__ as _a_proven
from ._jcs import *  # noqa: F401,F403
from ._jcs import __all__ as _a_jcs

__all__ = ["pb", *_a_template, *_a_check, *_a_job, *_a_tip, *_a_block, *_a_falserefusal, *_a_receipt, *_a_report, *_a_refusal,
           *_a_negotiation, *_a_access, *_a_adjust, *_a_auth, *_a_errors, *_a_heartbeat, *_a_late, *_a_signed,
           *_a_proven, *_a_jcs]
