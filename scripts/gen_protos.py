"""Regenerates the Python protobuf and gRPC modules from the repository's .proto copies:

    python scripts/gen_protos.py

- sharenotelib/typesv1/types.proto  -> sharenotelib/typesv1/types_pb2.py      (sharenote.types.v1)
- sharenotelib/snp07/snp07.proto    -> sharenotelib/snp07/snp07_pb2.py, snp07_pb2_grpc.py (sharenote.snp07.v1)

Imports resolve against the repository root (sharenotelib/...), grpc_tools' bundled well-known types and
googleapis-common-protos (google/rpc/error_details.proto). Needs grpcio-tools and googleapis-common-protos.
"""
from __future__ import annotations

import os
import pathlib
import sys

import google.rpc
from grpc_tools import _protoc_compiler, protoc  # type: ignore[import-untyped]

ROOT = pathlib.Path(__file__).resolve().parent.parent
GOOGLEAPIS = pathlib.Path(list(google.rpc.__path__)[0]).parent.parent
WELL_KNOWN = pathlib.Path(protoc.__file__).parent / "_proto"

JOBS = [
    (["sharenotelib/typesv1/types.proto"], False),
    (["sharenotelib/snp07/snp07.proto"], True),
]


def main() -> int:
    os.chdir(ROOT)
    for files, grpc in JOBS:
        args = ["protoc", f"-I{ROOT}", f"-I{GOOGLEAPIS}", f"-I{WELL_KNOWN}", f"--python_out={ROOT}", f"--pyi_out={ROOT}"]
        if grpc:
            args.append(f"--grpc_python_out={ROOT}")
        rc = _protoc_compiler.run_main([a.encode() for a in args + files])
        if rc != 0:
            print(f"protoc failed on {files}", file=sys.stderr)
            return rc
    return 0


if __name__ == "__main__":
    sys.exit(main())
