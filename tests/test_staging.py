import os
import stat
import tarfile
import tomllib
from pathlib import Path

from fstools.pkg import create_package_tarball, generate_files_ledger
from fstools.staging import stage_destdir


def _write_manifest(path: Path, content: str = '[package]\nname = "demo"\n') -> str:
    path.write_text(content)
    return str(path)


def test_stage_destdir_preserves_regular_files_and_hardlinks(tmp_path: Path):
    dest_dir = tmp_path / "dest"
    staging_dir = tmp_path / "staging"
    manifest_path = _write_manifest(tmp_path / "package.manifest")

    bin_dir = dest_dir / "usr" / "bin"
    libexec_dir = dest_dir / "usr" / "libexec" / "git-core"
    bin_dir.mkdir(parents=True)
    libexec_dir.mkdir(parents=True)

    # Regular standalone file with specific mode and mtime
    standalone = bin_dir / "standalone"
    standalone.write_bytes(b"#!/bin/sh\necho ok\n")
    os.chmod(standalone, 0o755)
    os.utime(standalone, (1700000000, 1700000000))

    # 5-way hardlink group across usr/bin and usr/libexec/git-core
    git_payload = b"\x7fELF-fake-git-binary"
    git_rel_paths = [
        "usr/bin/git",
        "usr/bin/git-receive-pack",
        "usr/libexec/git-core/git-upload-pack",
        "usr/libexec/git-core/git-fetch",
        "usr/libexec/git-core/git-commit",
    ]
    primary_src = dest_dir / git_rel_paths[0]
    primary_src.write_bytes(git_payload)
    os.chmod(primary_src, 0o755)
    for rel in git_rel_paths[1:]:
        os.link(primary_src, dest_dir / rel)

    stage_destdir(str(dest_dir), str(staging_dir), manifest_path)

    # Standalone file preserved
    dst_standalone = staging_dir / "usr" / "bin" / "standalone"
    assert dst_standalone.read_bytes() == b"#!/bin/sh\necho ok\n"
    st_standalone = os.lstat(dst_standalone)
    assert stat.S_IMODE(st_standalone.st_mode) == 0o755
    assert int(st_standalone.st_mtime) == 1700000000
    assert st_standalone.st_nlink == 1

    # All 5 staged files share the same (st_dev, st_ino) and have st_nlink == 5
    staged_paths = [staging_dir / rel for rel in git_rel_paths]
    stats = [os.lstat(p) for p in staged_paths]
    inodes = {(s.st_dev, s.st_ino) for s in stats}
    assert len(inodes) == 1
    assert all(s.st_nlink == 5 for s in stats)
    # Distinct from source inode (copied, not linked to dest_dir)
    src_stat = os.lstat(primary_src)
    assert (src_stat.st_dev, src_stat.st_ino) not in inodes

    # generate_files_ledger emits 1 "file" + 4 "hardlink" entries for the group
    ledger_toml = generate_files_ledger(str(staging_dir))
    parsed = tomllib.loads(ledger_toml)
    records = {entry["path"]: entry for entry in parsed["files"]}
    git_records = [records[f"./{rel}"] for rel in git_rel_paths]
    file_entries = [r for r in git_records if r["type"] == "file"]
    hardlink_entries = [r for r in git_records if r["type"] == "hardlink"]
    assert len(file_entries) == 1
    assert len(hardlink_entries) == 4
    primary_ledger_path = file_entries[0]["path"]
    assert all(r["target"] == primary_ledger_path for r in hardlink_entries)

    # create_package_tarball preserves hardlinks in exact ledger order:
    # the REGTYPE member MUST match primary_ledger_path, and all LNKTYPE members link to it.
    tarball = tmp_path / "pkg.tar.gz"
    create_package_tarball(str(staging_dir), str(tarball))
    with tarfile.open(tarball, "r:gz") as tar:
        members = {m.name: m for m in tar.getmembers()}
        git_members = [members[f"./{rel}"] for rel in git_rel_paths]
        reg_members = [m for m in git_members if m.isfile()]
        lnk_members = [m for m in git_members if m.islnk()]
        assert len(reg_members) == 1
        assert len(lnk_members) == 4
        assert reg_members[0].name == primary_ledger_path
        assert all(m.linkname == primary_ledger_path for m in lnk_members)
        for rel in git_rel_paths:
            rec = records[f"./{rel}"]
            m = members[f"./{rel}"]
            if rec["type"] == "file":
                assert m.isfile()
            elif rec["type"] == "hardlink":
                assert m.islnk()
                assert m.linkname == rec["target"]


def test_stage_destdir_preserves_symlinks_without_dereferencing(tmp_path: Path):
    dest_dir = tmp_path / "dest"
    staging_dir = tmp_path / "staging"
    manifest_path = _write_manifest(tmp_path / "package.manifest")

    (dest_dir / "usr" / "bin").mkdir(parents=True)
    (dest_dir / "usr" / "lib").mkdir(parents=True)
    (dest_dir / "usr" / "share" / "terminfo").mkdir(parents=True)
    (dest_dir / "etc" / "xdg").mkdir(parents=True)

    # Relative file symlink
    rel_link = dest_dir / "usr" / "lib" / "libfoo.so"
    os.symlink("libfoo.so.1", rel_link)

    # Dangling absolute symlink
    dangling_abs = dest_dir / "usr" / "bin" / "sh"
    os.symlink("/nonexistent/usr/bin/busybox", dangling_abs)

    # Relative directory symlink pointing to existing directory inside dest_dir
    term_file = dest_dir / "usr" / "share" / "terminfo" / "xterm"
    term_file.write_bytes(b"xterm-data")
    rel_dir_link = dest_dir / "usr" / "lib" / "terminfo"
    os.symlink("../share/terminfo", rel_dir_link)

    # Absolute directory symlink pointing outside dest_dir
    abs_dir_link = dest_dir / "etc" / "xdg" / "tmpref"
    os.symlink("/tmp", abs_dir_link)

    stage_destdir(str(dest_dir), str(staging_dir), manifest_path)

    dst_rel = staging_dir / "usr" / "lib" / "libfoo.so"
    assert os.path.islink(dst_rel)
    assert os.readlink(dst_rel) == "libfoo.so.1"

    dst_dangling = staging_dir / "usr" / "bin" / "sh"
    assert os.path.islink(dst_dangling)
    assert os.readlink(dst_dangling) == "/nonexistent/usr/bin/busybox"

    dst_rel_dir = staging_dir / "usr" / "lib" / "terminfo"
    assert os.path.islink(dst_rel_dir)
    assert os.readlink(dst_rel_dir) == "../share/terminfo"
    assert (staging_dir / "usr" / "share" / "terminfo" / "xterm").read_bytes() == b"xterm-data"

    dst_abs_dir = staging_dir / "etc" / "xdg" / "tmpref"
    assert os.path.islink(dst_abs_dir)
    assert os.readlink(dst_abs_dir) == "/tmp"


def test_stage_destdir_handles_readonly_directories(tmp_path: Path):
    dest_dir = tmp_path / "dest"
    staging_dir = tmp_path / "staging"
    manifest_path = _write_manifest(tmp_path / "package.manifest")

    ro_parent = dest_dir / "usr" / "share" / "ro"
    ro_child = ro_parent / "nested"
    ro_child.mkdir(parents=True)

    payload = ro_child / "data.txt"
    payload.write_text("immutable")
    os.chmod(payload, 0o444)
    os.chmod(ro_child, 0o555)
    os.chmod(ro_parent, 0o555)

    try:
        stage_destdir(str(dest_dir), str(staging_dir), manifest_path)

        dst_parent = staging_dir / "usr" / "share" / "ro"
        dst_child = dst_parent / "nested"
        dst_payload = dst_child / "data.txt"

        assert dst_payload.read_text() == "immutable"
        assert stat.S_IMODE(os.lstat(dst_payload).st_mode) == 0o444
        assert stat.S_IMODE(os.lstat(dst_child).st_mode) == 0o555
        assert stat.S_IMODE(os.lstat(dst_parent).st_mode) == 0o555
    finally:
        # Restore write permission so pytest can cleanly remove tmp_path
        for root in (dest_dir, staging_dir):
            for dirpath, dirnames, _ in os.walk(root):
                for d in dirnames:
                    p = os.path.join(dirpath, d)
                    if not os.path.islink(p):
                        os.chmod(p, 0o755)


def test_stage_destdir_copies_manifest_and_skips_top_level_meta(tmp_path: Path):
    dest_dir = tmp_path / "dest"
    staging_dir = tmp_path / "staging"
    expected_manifest = '[package]\nname = "real-pkg"\nversion = "1.2.3"\n'
    manifest_path = _write_manifest(tmp_path / "package.manifest", expected_manifest)

    # Top-level meta in dest_dir must be ignored so it cannot clobber staging/meta
    bogus_meta = dest_dir / "meta"
    bogus_meta.mkdir(parents=True)
    (bogus_meta / "package.manifest").write_text('[package]\nname = "bogus"\n')
    (bogus_meta / "extra.txt").write_text("should not be staged")

    # Nested meta directory below top-level should still be staged normally
    nested_meta = dest_dir / "usr" / "share" / "pkg" / "meta"
    nested_meta.mkdir(parents=True)
    (nested_meta / "info.txt").write_text("keep me")

    stage_destdir(str(dest_dir), str(staging_dir), manifest_path)

    staged_manifest = staging_dir / "meta" / "package.manifest"
    assert staged_manifest.read_text() == expected_manifest
    assert not (staging_dir / "meta" / "extra.txt").exists()
    assert (staging_dir / "usr" / "share" / "pkg" / "meta" / "info.txt").read_text() == "keep me"


def test_create_package_tarball_matches_ledger_hardlink_primary_across_dirs(tmp_path: Path):
    """Regression: tar member order must match generate_files_ledger() even when
    files and subdirectories interleave or readdir order differs from sorted order.
    """
    staging = tmp_path / "staging"
    (staging / "meta").mkdir(parents=True)
    (staging / "meta" / "package.manifest").write_text('[package]\nname = "git"\nversion = "1.0"\n')

    # Case 1: Create deeper path BEFORE usr/bin/git to provoke readdir order mismatch
    libexec = staging / "usr" / "libexec" / "git-core"
    libexec.mkdir(parents=True)
    unpack_bin = libexec / "git-unpack-objects"
    unpack_bin.write_bytes(b"\x7fELF-git")
    (staging / "usr" / "bin").mkdir(parents=True)
    os.link(unpack_bin, staging / "usr" / "bin" / "git")

    # Case 2: File in parent dir ('z_file') vs file in alphabetically earlier subdir ('a_dir/bar').
    # os.walk visits files before subdirs -> './usr/z_file' is primary; GNU `tar --sort=name`
    # alone would visit './usr/a_dir/bar' first and disagree with files.toml.
    (staging / "usr" / "a_dir").mkdir(parents=True)
    bar = staging / "usr" / "a_dir" / "bar"
    bar.write_bytes(b"shared-payload")
    os.link(bar, staging / "usr" / "z_file")

    ledger_toml = generate_files_ledger(str(staging))
    (staging / "meta" / "files.toml").write_text(ledger_toml)
    records = {e["path"]: e for e in tomllib.loads(ledger_toml)["files"]}

    tarball = tmp_path / "git-1.0-1.tar.gz"
    create_package_tarball(str(staging), str(tarball))

    with tarfile.open(tarball, "r:gz") as tar:
        members = {m.name: m for m in tar.getmembers()}
        for path, rec in records.items():
            m = members[path]
            if rec["type"] == "file":
                assert m.isfile(), f"{path} declared 'file' in ledger but is {m.type!r} in tar"
            elif rec["type"] == "hardlink":
                assert m.islnk(), f"{path} declared 'hardlink' in ledger but is {m.type!r} in tar"
                assert m.linkname == rec["target"]
            elif rec["type"] == "symlink":
                assert m.issym()
