"""The shared protos are snps' files byte for byte and are generated under their canonical names (P3 R2 EXT-03): a
module another package generates from the same .proto registers the same file in the default descriptor pool, so
importing it beside sharenotelib never raises a duplicate-symbol error."""
import os
import pathlib
import subprocess
import sys

import pytest

from google.protobuf import descriptor_pool

HERE = pathlib.Path(__file__).parent
ROOT = HERE.parent
SNPS = pathlib.Path(os.environ.get("SNPS_DIR", ROOT.parent / "snps"))
PROTOS = ["sharenote/types/v1/types.proto", "sharenote/snp07/v1/snp07.proto"]


@pytest.mark.parametrize("name", PROTOS)
def test_proto_copies_are_snps_bytes(name):
    assert (ROOT / name).read_bytes() == (SNPS / "proto" / name).read_bytes(), name


def test_registered_under_canonical_names():
    from sharenote.snp07.v1 import snp07_pb2
    from sharenote.types.v1 import types_pb2

    assert types_pb2.DESCRIPTOR.name == "sharenote/types/v1/types.proto"
    assert snp07_pb2.DESCRIPTOR.name == "sharenote/snp07/v1/snp07.proto"
    assert [d.name for d in snp07_pb2.DESCRIPTOR.dependencies] == [
        "google/rpc/error_details.proto", "sharenote/types/v1/types.proto"]
    import sharenotelib.snp07 as snp07
    assert snp07.pb is snp07_pb2


def test_no_private_proto_modules():
    # The R1 private copies (sharenotelib/typesv1, sharenotelib/snp07/snp07_pb2) are gone: one registration only.
    assert not (ROOT / "sharenotelib" / "typesv1").exists()
    assert not list((ROOT / "sharenotelib" / "snp07").glob("*_pb2*"))
    assert not list((ROOT / "sharenotelib" / "snp07").glob("*.proto"))
    pool = descriptor_pool.Default()
    with pytest.raises(KeyError):
        pool.FindFileByName("sharenotelib/typesv1/types.proto")


@pytest.mark.parametrize("ours_first", [False, True])
def test_canonical_generation_side_by_side(tmp_path, ours_first):
    """protoc's python output of snps' own files, loaded as another package's modules in a fresh interpreter before
    or after sharenotelib, registers the same files: no duplicate-symbol error, one descriptor per name."""
    pytest.importorskip("grpc_tools")
    import google.rpc
    from grpc_tools import protoc

    googleapis = pathlib.Path(list(google.rpc.__path__)[0]).parent.parent
    well_known = pathlib.Path(protoc.__file__).parent / "_proto"
    gen = tmp_path / "gen"
    gen.mkdir()
    rc = protoc.main(["protoc", f"-I{SNPS / 'proto'}", f"-I{googleapis}", f"-I{well_known}",
                      f"--python_out={gen}", *PROTOS])
    assert rc == 0
    other = [str(gen / p.replace(".proto", "_pb2.py")) for p in PROTOS]
    load_other = ("import importlib.util\n"
                  f"for i, f in enumerate({other!r}):\n"
                  "    spec = importlib.util.spec_from_file_location(f'other_pb2_{i}', f)\n"
                  "    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n")
    load_ours = ("import sharenotelib.snp07, sharenotelib._descriptors as d\n"
                 "assert [f['path'] for f in d.files()] == ['sharenote/types/v1/types.proto', "
                 "'sharenote/snp03/v1/snp03.proto', 'sharenote/snp07/v1/snp07.proto']\n")
    code = (load_ours + load_other if ours_first else load_other + load_ours) + "print('ok')\n"
    # The other package's generated snp07 module imports sharenote.types.v1 by its canonical module name: run with
    # this repository on the path, as a consumer that installed sharenotelib would.
    r = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert r.returncode == 0 and r.stdout.strip() == "ok", r.stderr
