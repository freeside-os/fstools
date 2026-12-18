import os
import tomllib
from pathlib import Path

from fstools.pkg import generate_files_ledger


def test_generate_files_ledger_handles_files_symlinks_hardlinks_and_meta(tmp_path: Path):
    staging = tmp_path / "staging"
    (staging / "usr" / "bin").mkdir(parents=True)
    (staging / "usr" / "lib").mkdir(parents=True)
    (staging / "meta").mkdir(parents=True)

    # Regular file
    bin_file = staging / "usr" / "bin" / "hello"
    bin_file.write_bytes(b"#!/bin/sh\necho hi\n")
    os.chmod(bin_file, 0o755)

    # Hardlink to regular file
    hard_file = staging / "usr" / "bin" / "hello-hard"
    os.link(bin_file, hard_file)

    # Relative symlink
    rel_link = staging / "usr" / "lib" / "libfoo.so"
    os.symlink("libfoo.so.1", rel_link)

    # Absolute symlink (also broken / dangling)
    abs_link = staging / "usr" / "bin" / "sh"
    os.symlink("/usr/bin/busybox", abs_link)

    # Meta file that must be excluded
    (staging / "meta" / "package.manifest").write_text('[package]\nname = "demo"\n')

    ledger_toml = generate_files_ledger(str(staging))
    parsed = tomllib.loads(ledger_toml)
    records = {entry["path"]: entry for entry in parsed["files"]}

    assert "./meta/package.manifest" not in records

    # Regular file + hardlink: one must be "file" and the other "hardlink" pointing to it
    hello_rec = records["./usr/bin/hello"]
    hard_rec = records["./usr/bin/hello-hard"]
    assert {hello_rec["type"], hard_rec["type"]} == {"file", "hardlink"}
    if hello_rec["type"] == "file":
        assert hard_rec["target"] == "./usr/bin/hello"
        assert hello_rec["mode"] == "0755"
        assert hello_rec["size"] == len(b"#!/bin/sh\necho hi\n")
        assert len(hello_rec["sha256"]) == 64
    else:
        assert hello_rec["target"] == "./usr/bin/hello-hard"
        assert hard_rec["mode"] == "0755"

    # Relative symlink
    rel_rec = records["./usr/lib/libfoo.so"]
    assert rel_rec["type"] == "symlink"
    assert rel_rec["target"] == "libfoo.so.1"
    assert "sha256" not in rel_rec

    # Broken absolute symlink
    abs_rec = records["./usr/bin/sh"]
    assert abs_rec["type"] == "symlink"
    assert abs_rec["target"] == "/usr/bin/busybox"
    assert "sha256" not in abs_rec
