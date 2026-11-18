"""SNP-07 Node Service Providers: both sides of the ``sharenote.snp07.v1`` Templates service.

* delivery — a stream's Full, AuxRef and AuxDelta messages resolved into templates (:class:`Stream`) and written
  (:class:`Encoder`);
* the client checks 1–7 (:func:`check`) with the tip rule (:class:`TipTracker`), the job a client builds from a
  template (:func:`new_job`), the chains a header clears (:func:`cleared`) and the submission it sends
  (:func:`submission`);
* the NSP's block check, separate from the note check (:func:`check_block`, B-5);
* submission receipts — canonical encoding, BIP-340 signing and validity (:func:`receipt_bytes`,
  :func:`sign_receipt`, :func:`verify_receipt`, :func:`receipt_names`) — and the kind:1736 block report
  (:func:`new_block_report`, :func:`verify_block_report`);
* access as pure functions: the order-fit rule (:func:`order_fit`), crediting (:func:`credit`), the fold of next,
  adjustments (:func:`adjustment_bytes`, :func:`verify_adjustment`, :func:`check_adjustment`) and the incremental
  billing state digest (:class:`StateDigest`), on the canonical protobuf (:func:`canonical`);
* refusal codes and classes (:class:`Refusal`, :func:`class_of`, :func:`downgrade`), the negotiation reactions,
  and NIP-98 call authentication over the exact request bytes (:class:`Client`, :class:`Verifier`,
  :class:`AuthCheck`).

The messages are ``sharenotelib.snp07.snp07_pb2`` (generated from ``snp07.proto``, a copy of go-sharenote's);
the gRPC stubs ``snp07_pb2_grpc`` need the ``grpc`` extra. Regenerate with ``python scripts/gen_protos.py``.
"""
from __future__ import annotations

from . import snp07_pb2 as pb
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

__all__ = ["pb", *_a_template, *_a_check, *_a_job, *_a_tip, *_a_block, *_a_receipt, *_a_report, *_a_refusal,
           *_a_negotiation, *_a_access, *_a_adjust, *_a_auth, *_a_errors]
