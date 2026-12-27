"""Tests for build/meta/ tracking, hash-based staleness, init-meta, and status."""

from __future__ import annotations

import json
import os
import tarfile
from pathlib import Path

from click.testing import CliRunner

from fstools.build_meta import (
    compute_recipe_sha256,
    detect_clean_git_commit,
    evaluate_live_status,
    evaluate_sandbox_status,
    format_build_provenance_toml,
    init_packages_info,
    load_live_info,
    load_packages_info,
    load_sandbox_info,
    record_live_build,
    record_package_build,
)
from fstools.cli import main as cli_main
from fstools.pkg import check_package_staleness, load_all_manifests, resolve_stale_packages


T_FIXED = 1_700_000_000.0


def _set_mtime(path: Path, mtime: float) -> None:
    os.utime(path, (mtime, mtime))


def _write_pkg(
    packages_dir: Path,
    name: str,
    version: str = "1.0.0",
    group: str = "base",
    deps: list[str] | None = None,
    build_deps: list[str] | None = None,
    local_sources: list[str] | None = None,
    mtime: float = T_FIXED,
) -> Path:
    pkg_dir = packages_dir / name
    pkg_dir.mkdir(parents=True, exist_ok=True)

    deps_toml = ", ".join(f'"{d}"' for d in (deps or []))
    bdeps_toml = ", ".join(f'"{d}"' for d in (build_deps or []))
    sources_toml = ""
    for src in local_sources or []:
        sources_toml += f'\n[[sources]]\nfile = "{src}"\n'
        src_path = pkg_dir / src
        src_path.write_text(f"# {src}\n", encoding="utf-8")
        _set_mtime(src_path, mtime)

    manifest_path = pkg_dir / "package.manifest"
    manifest_path.write_text(
        f"""
[package]
name = "{name}"
version = "{version}"
description = "{name} package"
dependencies = [{deps_toml}]
group = "{group}"

[build]
dependencies = [{bdeps_toml}]
{sources_toml}
""",
        encoding="utf-8",
    )
    _set_mtime(manifest_path, mtime)

    justfile_path = pkg_dir / "package.justfile"
    justfile_path.write_text("build:\n\techo build\npackage:\n\techo package\n", encoding="utf-8")
    _set_mtime(justfile_path, mtime)

    return pkg_dir


def _write_real_tarball(output_dir: Path, name: str, version: str, payload: bytes = b"bin", mtime: float = T_FIXED) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    tb = output_dir / f"{name}-{version}-1.tar.gz"
    stage = output_dir / f".stage-{name}"
    (stage / "usr" / "bin").mkdir(parents=True, exist_ok=True)
    bin_file = stage / "usr" / "bin" / name
    bin_file.write_bytes(payload)
    with tarfile.open(tb, "w:gz") as tar:
        tar.add(stage / "usr", arcname="usr")
    _set_mtime(tb, mtime)
    return tb


def test_recipe_sha256_detects_edits_with_same_mtime(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    pkg_dir = _write_pkg(packages_dir, "curl", local_sources=["fix.patch"])
    manifest = load_all_manifests(str(packages_dir))["curl"]
    h0 = compute_recipe_sha256(str(pkg_dir), manifest)

    # Modify package.justfile and reset mtime to identical T_FIXED
    jf = pkg_dir / "package.justfile"
    jf.write_text("build:\n\techo changed\npackage:\n\techo package\n", encoding="utf-8")
    _set_mtime(jf, T_FIXED)
    h1 = compute_recipe_sha256(str(pkg_dir), manifest)
    assert h1 != h0

    # Modify local source file and reset mtime
    patch = pkg_dir / "fix.patch"
    patch.write_text("# modified patch\n", encoding="utf-8")
    _set_mtime(patch, T_FIXED)
    h2 = compute_recipe_sha256(str(pkg_dir), manifest)
    assert h2 != h1


def test_packages_info_staleness_and_dep_propagation(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    build_dir = tmp_path / "build"
    output_dir = build_dir / "packages"

    _write_pkg(packages_dir, "musl", version="1.2.6")
    _write_pkg(packages_dir, "zlib", version="1.3.1", deps=["musl"])
    _write_pkg(packages_dir, "curl", version="8.12.0", deps=["zlib"])

    tb_musl = _write_real_tarball(output_dir, "musl", "1.2.6", b"musl-v1")
    tb_zlib = _write_real_tarball(output_dir, "zlib", "1.3.1", b"zlib-v1")
    tb_curl = _write_real_tarball(output_dir, "curl", "8.12.0", b"curl-v1")

    manifests = load_all_manifests(str(packages_dir))
    record_package_build(str(build_dir), "musl", "1.2.6", str(tb_musl), str(packages_dir / "musl"), manifests["musl"], set(), str(output_dir), manifests)
    record_package_build(str(build_dir), "zlib", "1.3.1", str(tb_zlib), str(packages_dir / "zlib"), manifests["zlib"], {"musl"}, str(output_dir), manifests)
    record_package_build(str(build_dir), "curl", "8.12.0", str(tb_curl), str(packages_dir / "curl"), manifests["curl"], {"musl", "zlib"}, str(output_dir), manifests)

    pkg_info = load_packages_info(str(build_dir))
    assert "curl" in pkg_info

    # Fresh initially
    assert check_package_staleness(
        str(tb_curl), str(packages_dir / "curl"), manifests["curl"],
        str(packages_dir), str(output_dir), pkg_name="curl", manifests=manifests, build_dir=str(build_dir), packages_info=pkg_info,
    ) is None

    # Recipe edit with identical mtime -> stale
    jf = packages_dir / "curl" / "package.justfile"
    jf.write_text("build:\n\techo tweaked\npackage:\n\techo pkg\n", encoding="utf-8")
    _set_mtime(jf, T_FIXED)
    assert check_package_staleness(
        str(tb_curl), str(packages_dir / "curl"), manifests["curl"],
        str(packages_dir), str(output_dir), pkg_name="curl", manifests=manifests, build_dir=str(build_dir), packages_info=pkg_info,
    ) == "recipe modified"

    # Restore curl justfile, then rebuild musl with different content -> curl becomes stale transitively
    jf.write_text("build:\n\techo build\npackage:\n\techo package\n", encoding="utf-8")
    _set_mtime(jf, T_FIXED)
    tb_musl2 = _write_real_tarball(output_dir, "musl", "1.2.6", b"musl-v2-longer")
    record_package_build(str(build_dir), "musl", "1.2.6", str(tb_musl2), str(packages_dir / "musl"), manifests["musl"], set(), str(output_dir), manifests)
    pkg_info = load_packages_info(str(build_dir))

    reason = check_package_staleness(
        str(tb_curl), str(packages_dir / "curl"), manifests["curl"],
        str(packages_dir), str(output_dir), pkg_name="curl", manifests=manifests, build_dir=str(build_dir), packages_info=pkg_info,
    )
    assert reason == "dependency 'musl' changed"

    # Out-of-band tarball modification (size mismatch) -> stale
    tb_curl.write_bytes(b"tampered")
    reason_oob = check_package_staleness(
        str(tb_curl), str(packages_dir / "curl"), manifests["curl"],
        str(packages_dir), str(output_dir), pkg_name="curl", manifests=manifests, build_dir=str(build_dir), packages_info=pkg_info,
    )
    assert reason_oob == "tarball modified out-of-band"


def test_init_packages_info_skips_mtime_stale_unless_forced(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    build_dir = tmp_path / "build"
    output_dir = build_dir / "packages"

    _write_pkg(packages_dir, "freshpkg", mtime=T_FIXED)
    stalepkg_dir = _write_pkg(packages_dir, "stalepkg", mtime=T_FIXED)
    _write_pkg(packages_dir, "missingpkg", mtime=T_FIXED)

    _write_real_tarball(output_dir, "freshpkg", "1.0.0", mtime=T_FIXED + 100)
    _write_real_tarball(output_dir, "stalepkg", "1.0.0", mtime=T_FIXED + 100)
    _set_mtime(stalepkg_dir / "package.manifest", T_FIXED + 200)

    res = init_packages_info(str(packages_dir), str(build_dir), str(output_dir), force=False)
    assert res["indexed"] == ["freshpkg"]
    assert res["missing"] == ["missingpkg"]
    assert len(res["skipped_stale"]) == 1
    assert res["skipped_stale"][0][0] == "stalepkg"

    # Second run sees freshpkg as already tracked
    res2 = init_packages_info(str(packages_dir), str(build_dir), str(output_dir), force=False)
    assert res2["already_tracked"] == ["freshpkg"]

    # Force re-indexes all existing tarballs, including stalepkg
    res3 = init_packages_info(str(packages_dir), str(build_dir), str(output_dir), force=True)
    assert res3["indexed"] == ["freshpkg", "stalepkg"]
    assert "stalepkg" in load_packages_info(str(build_dir))


def test_sandbox_and_live_status_and_fail_fast(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    build_dir = tmp_path / "build"
    output_dir = build_dir / "packages"

    _write_pkg(packages_dir, "musl", group="base")
    _write_pkg(packages_dir, "gcc", group="builder", deps=["musl"])
    _write_pkg(packages_dir, "systemd", group="system", deps=["musl"])

    tb_musl = _write_real_tarball(output_dir, "musl", "1.0.0", b"musl1")
    tb_gcc = _write_real_tarball(output_dir, "gcc", "1.0.0", b"gcc1")
    tb_systemd = _write_real_tarball(output_dir, "systemd", "1.0.0", b"sys1")

    manifests = load_all_manifests(str(packages_dir))
    for name, tb, deps in [("musl", tb_musl, set()), ("gcc", tb_gcc, {"musl"}), ("systemd", tb_systemd, {"musl"})]:
        record_package_build(str(build_dir), name, "1.0.0", str(tb), str(packages_dir / name), manifests[name], deps, str(output_dir), manifests)

    # Missing initially
    assert evaluate_sandbox_status(str(packages_dir), str(build_dir), str(output_dir))["state"] == "MISSING"
    assert evaluate_live_status(str(packages_dir), str(build_dir), str(output_dir))["state"] == "MISSING"

    # Build sandbox via CLI -> UP-TO-DATE
    runner = CliRunner()
    env = {
        "FSTOOLS_PACKAGES_DIR": str(packages_dir),
        "FSTOOLS_BUILD_DIR": str(build_dir),
        "FSTOOLS_OUTPUT_DIR": str(output_dir),
    }
    res_sb = runner.invoke(cli_main, ["sandbox", "build"], env=env)
    assert res_sb.exit_code == 0, res_sb.output
    assert "packages" in load_sandbox_info(str(build_dir))
    assert evaluate_sandbox_status(str(packages_dir), str(build_dir), str(output_dir))["state"] == "UP-TO-DATE"

    # Record live ISO -> UP-TO-DATE
    iso_path = build_dir / "freeside-live.iso"
    iso_path.write_bytes(b"fake-iso-image")
    pkg_info = load_packages_info(str(build_dir))
    record_live_build(
        str(build_dir),
        str(iso_path),
        ["base", "system"],
        {
            "musl": pkg_info["musl"]["tarball_sha256"],
            "systemd": pkg_info["systemd"]["tarball_sha256"],
        },
    )
    assert "image_sha256" in load_live_info(str(build_dir))
    assert evaluate_live_status(str(packages_dir), str(build_dir), str(output_dir))["state"] == "UP-TO-DATE"

    # Edit musl recipe -> musl becomes stale -> sandbox & live status become STALE, and sandbox build refuses
    (packages_dir / "musl" / "package.justfile").write_text("build:\n\techo new\n", encoding="utf-8")
    _set_mtime(packages_dir / "musl" / "package.justfile", T_FIXED)

    sb_status = evaluate_sandbox_status(str(packages_dir), str(build_dir), str(output_dir))
    assert sb_status["state"] == "STALE"
    assert any(p == "musl" for p, _ in sb_status["stale_inputs"])

    live_status = evaluate_live_status(str(packages_dir), str(build_dir), str(output_dir))
    assert live_status["state"] == "STALE"

    res_fail = runner.invoke(cli_main, ["sandbox", "build"], env=env)
    assert res_fail.exit_code != 0
    assert "Refusing to build sandbox with stale input packages" in res_fail.output

    # --allow-stale overrides
    res_allow = runner.invoke(cli_main, ["sandbox", "build", "--allow-stale"], env=env)
    assert res_allow.exit_code == 0, res_allow.output

    # status --json CLI
    res_status = runner.invoke(cli_main, ["status", "--json"], env=env)
    assert res_status.exit_code == 0, res_status.output
    data = json.loads(res_status.stdout)
    assert data["sandbox"]["state"] == "STALE"
    assert data["live"]["state"] == "STALE"
    assert any(p == "musl" for p, _ in data["packages"]["stale"])

    # image build refuses stale input packages
    from fstools import image as image_mod
    monkeypatch_orig = image_mod.check_host_dependencies
    image_mod.check_host_dependencies = lambda: None
    try:
        res_img_fail = runner.invoke(
            cli_main,
            [
                "image", "build",
                "--packages-dir", str(packages_dir),
                "--build-dir", str(build_dir),
                "--output", str(iso_path),
            ],
            env=env,
        )
        assert res_img_fail.exit_code != 0
        assert "Refusing to build live ISO with stale input packages" in res_img_fail.output
    finally:
        image_mod.check_host_dependencies = monkeypatch_orig

    # init-meta CLI
    res_init = runner.invoke(cli_main, ["pkg", "init-meta"], env=env)
    assert res_init.exit_code == 0, res_init.output
    assert "packages-info.toml updated:" in res_init.output


def test_resolve_stale_packages_and_cli(tmp_path: Path) -> None:
    packages_dir = tmp_path / "packages"
    build_dir = tmp_path / "build"
    output_dir = build_dir / "packages"

    _write_pkg(packages_dir, "musl", group="base")
    _write_pkg(packages_dir, "zlib", group="base", deps=["musl"])
    _write_pkg(packages_dir, "curl", group="system", deps=["zlib"])
    _write_pkg(packages_dir, "unbuilt", group="extra", deps=["curl"])
    _write_pkg(packages_dir, "vim", group="extra", deps=["musl"])

    tb_musl = _write_real_tarball(output_dir, "musl", "1.0.0", b"musl1")
    tb_zlib = _write_real_tarball(output_dir, "zlib", "1.0.0", b"zlib1")
    tb_curl = _write_real_tarball(output_dir, "curl", "1.0.0", b"curl1")
    tb_vim = _write_real_tarball(output_dir, "vim", "1.0.0", b"vim1")

    manifests = load_all_manifests(str(packages_dir))
    for name, tb, deps in [
        ("musl", tb_musl, set()),
        ("zlib", tb_zlib, {"musl"}),
        ("curl", tb_curl, {"musl", "zlib"}),
        ("vim", tb_vim, {"musl"}),
    ]:
        record_package_build(
            str(build_dir), name, "1.0.0", str(tb), str(packages_dir / name),
            manifests[name], deps, str(output_dir), manifests,
        )

    # Missing package is included in stale targets immediately (along with its deps for sandbox install)
    ordered_missing, stale_missing = resolve_stale_packages(
        str(packages_dir), str(build_dir), str(output_dir)
    )
    assert [name for name, _ in stale_missing] == ["unbuilt"]
    assert "missing tarball unbuilt-1.0.0-1.tar.gz" in stale_missing[0][1]
    assert ordered_missing == ["musl", "zlib", "curl", "unbuilt"]

    # Make zlib stale -> zlib, curl, and unbuilt are stale/missing targets; musl is included for
    # sandbox install; vim (unrelated) is excluded
    (packages_dir / "zlib" / "package.justfile").write_text("build:\n\techo changed\n", encoding="utf-8")
    _set_mtime(packages_dir / "zlib" / "package.justfile", T_FIXED)

    ordered, stale_targets = resolve_stale_packages(str(packages_dir), str(build_dir), str(output_dir))
    stale_names = [name for name, _ in stale_targets]
    assert stale_names == ["zlib", "curl", "unbuilt"]
    assert ordered == ["musl", "zlib", "curl", "unbuilt"]

    runner = CliRunner()
    env = {
        "FSTOOLS_PACKAGES_DIR": str(packages_dir),
        "FSTOOLS_BUILD_DIR": str(build_dir),
        "FSTOOLS_OUTPUT_DIR": str(output_dir),
    }
    res = runner.invoke(cli_main, ["pkg", "resolve", "--stale"], env=env)
    assert res.exit_code == 0, res.output
    assert res.stdout.strip().splitlines() == ["musl", "zlib", "curl", "unbuilt"]


def test_format_build_provenance_toml_and_clean_git_commit(tmp_path: Path) -> None:
    import tomllib

    pkg_dir = _write_pkg(tmp_path, "zlib", version="1.3.2")
    assert detect_clean_git_commit(str(tmp_path), "zlib") is None

    toml_text = format_build_provenance_toml(
        pkg_name="zlib",
        version="1.3.2",
        recipe_sha256="a" * 64,
        deps_hashes={"musl": "b" * 64},
        src_commit="c" * 40,
        built_at="2026-12-20T15:00:00Z",
    )
    parsed = tomllib.loads(toml_text)
    assert parsed["pkg"] == "zlib"
    assert parsed["version"] == "1.3.2"
    assert parsed["recipe_sha256"] == "a" * 64
    assert parsed["src_commit"] == "c" * 40
    assert parsed["deps"] == {"musl": "b" * 64}
    assert pkg_dir.is_dir()
