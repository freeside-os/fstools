"""Tests that fstools.pkg preloads stdlib codecs needed after python3 install."""

import subprocess
import sys


def test_stdlib_encodings_preloaded():
    script = """
import sys
import fstools.pkg  # noqa: F401

for module_name in (
    "encodings.ascii",
    "encodings.idna",
    "encodings.latin_1",
    "encodings.punycode",
    "encodings.utf_8",
    "stringprep",
):
    assert module_name in sys.modules, f"{module_name} should be preloaded"
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"


def test_codecs_lookup_idna_works():
    script = """
import codecs
import sys
import fstools.pkg  # noqa: F401

class _BlockCodecImports:
    def find_spec(self, fullname, path, target=None):
        if fullname.startswith("encodings.") or fullname == "stringprep":
            raise ModuleNotFoundError(f"Blocked import: {fullname}")
        return None

sys.meta_path.insert(0, _BlockCodecImports())

info = codecs.lookup("idna")
assert info.encode("example.com")[0] == b"example.com"
assert info.encode("bücher.example")[0] == b"xn--bcher-kva.example"
for encoding in ("ascii", "utf-8", "latin-1"):
    assert codecs.lookup(encoding) is not None
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"

