"""The package layout: one module per SNP, no grpc runtime needed to import it."""
import subprocess
import sys

import sharenotelib


def test_modules_and_version():
    assert sharenotelib.__version__ == "6.0.0"
    for n in range(1, 10):
        assert hasattr(sharenotelib, f"snp0{n}")
    assert issubclass(sharenotelib.snp01.RecordError, sharenotelib.SharenoteError)


def test_import_without_grpc():
    code = "import sys; sys.modules['grpc'] = None; sys.modules['google.protobuf'] = None; import sharenotelib.snp07"
    subprocess.run([sys.executable, "-c", code], check=True)
