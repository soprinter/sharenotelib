"""The package layout: one module per SNP; the protobuf runtime is a dependency (SNP-07 v1 messages, receipts and
canonical encodings are protobuf), the grpc runtime is not needed to import it."""
import subprocess
import sys

import sharenotelib


def test_modules_and_version():
    assert sharenotelib.__version__ == "2.0.0rc1"
    for n in range(1, 10):
        assert hasattr(sharenotelib, f"snp0{n}")
    assert issubclass(sharenotelib.snp01.RecordError, sharenotelib.SharenoteError)


def test_import_without_grpc():
    code = "import sys; sys.modules['grpc'] = None; import sharenotelib.snp07; sharenotelib.snp07.check_block"
    subprocess.run([sys.executable, "-c", code], check=True)
