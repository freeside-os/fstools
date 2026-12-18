import tomllib
from pathlib import Path

import pytest

from fstools.pkg import load_all_manifests
from fstools.repo import (
    compute_merkle_tree_hash,
    generate_repo,
    load_profiles,
    resolve_profile_packages,
)


def _write_manifest(packages_dir: Path, name: str, group: str, deps=None, build_deps=None, version="1.0.0"):
    pkg_dir = packages_dir / name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    deps_toml = ", ".join(f'"{d}"' for d in (deps or []))
    bdeps_toml = ", ".join(f'"{d}"' for d in (build_deps or []))
    (pkg_dir / "package.manifest").write_text(
        f'[package]\nname = "{name}"\nversion = "{version}"\n'
        f'description = "{name}"\ngroup = "{group}"\ndependencies = [{deps_toml}]\n\n'
        f'[build]\ndependencies = [{bdeps_toml}]\n',
        encoding="utf-8",
    )


def test_resolve_profile_inheritance_and_runtime_deps_only(tmp_path: Path):
    packages_dir = tmp_path / "packages"
    _write_manifest(packages_dir, "musl", "base")
    _write_manifest(packages_dir, "systemd", "system", deps=["musl"], build_deps=["meson"])
    _write_manifest(packages_dir, "meson", "builder")
    _write_manifest(packages_dir, "openssh", "server", deps=["musl"])
    _write_manifest(packages_dir, "extra-app", "extra", deps=["musl"])

    profiles_path = tmp_path / "profiles.toml"
    profiles_path.write_text(
        '[profiles.core]\ngroups = ["base", "system"]\npackages = []\n\n'
        '[profiles.server]\ninherits = "core"\ngroups = ["server"]\npackages = []\n\n'
        '[profiles.dev]\ninherits = "server"\ngroups = ["builder"]\npackages = []\n',
        encoding="utf-8",
    )

    manifests = load_all_manifests(str(packages_dir))
    profiles = load_profiles(str(profiles_path))

    core_pkgs = resolve_profile_packages("core", profiles, manifests)
    server_pkgs = resolve_profile_packages("server", profiles, manifests)
    dev_pkgs = resolve_profile_packages("dev", profiles, manifests)

    assert core_pkgs == ["musl", "systemd"]
    assert "meson" not in core_pkgs  # build-only dep must not leak into core
    assert server_pkgs == ["musl", "openssh", "systemd"]
    assert dev_pkgs == ["meson", "musl", "openssh", "systemd"]
    assert "extra-app" not in dev_pkgs


def test_resolve_profile_cycle_detection(tmp_path: Path):
    profiles_path = tmp_path / "profiles.toml"
    profiles_path.write_text(
        '[profiles.a]\ninherits = "b"\ngroups = []\n\n'
        '[profiles.b]\ninherits = "a"\ngroups = []\n',
        encoding="utf-8",
    )
    profiles = load_profiles(str(profiles_path))
    with pytest.raises(ValueError, match="Circular profile inheritance"):
        resolve_profile_packages("a", profiles, {})


def test_merkle_tree_hash_deterministic_and_sensitive():
    profiles_a = {"core": ["musl", "systemd"], "dev": ["llvm", "musl", "systemd"]}
    pkgs_a = {
        "musl": {"version": "1.2.6", "sha256": "aaa"},
        "systemd": {"version": "261.1", "sha256": "bbb"},
        "llvm": {"version": "18.1.6", "sha256": "ccc"},
    }
    h1 = compute_merkle_tree_hash(profiles_a, pkgs_a)
    h2 = compute_merkle_tree_hash(profiles_a, pkgs_a)
    assert h1 == h2
    assert len(h1) == 64

    pkgs_b = {
        "musl": {"version": "1.2.6", "sha256": "aaa"},
        "systemd": {"version": "261.1", "sha256": "ddd"},
        "llvm": {"version": "18.1.6", "sha256": "ccc"},
    }
    assert compute_merkle_tree_hash(profiles_a, pkgs_b) != h1

    profiles_b = {"core": ["musl"], "dev": ["llvm", "musl", "systemd"]}
    assert compute_merkle_tree_hash(profiles_b, pkgs_a) != h1


def test_generate_repo_emits_valid_channel_and_tree_manifests(tmp_path: Path):
    packages_dir = tmp_path / "packages"
    tarballs_dir = tmp_path / "tarballs"
    output_dir = tmp_path / "repo"
    tarballs_dir.mkdir(parents=True)

    _write_manifest(packages_dir, "musl", "base", version="1.2.6")
    _write_manifest(packages_dir, "openssh", "server", deps=["musl"], version="9.8")
    _write_manifest(packages_dir, "kitty", "extra", deps=["musl"], version="0.35.0")

    (tarballs_dir / "musl-1.2.6-1.tar.gz").write_bytes(b"musl-tarball")
    (tarballs_dir / "openssh-9.8-2.tar.gz").write_bytes(b"openssh-tarball")
    (tarballs_dir / "kitty-0.35.0-1.tar.gz").write_bytes(b"kitty-tarball")

    uki_file = tmp_path / "freeside.efi"
    uki_file.write_bytes(b"fake-uki-efi-payload")

    profiles_path = tmp_path / "profiles.toml"
    profiles_path.write_text(
        '[profiles.core]\ngroups = ["base"]\n\n'
        '[profiles.server]\ninherits = "core"\ngroups = ["server"]\n',
        encoding="utf-8",
    )

    summary = generate_repo(
        packages_dir=str(packages_dir),
        tarballs_dir=str(tarballs_dir),
        profiles_path=str(profiles_path),
        output_dir=str(output_dir),
        channel="stable",
        uki_path=str(uki_file),
        copy_artifacts=True,
    )

    tree_hash = summary["tree_hash"]
    channel_data = tomllib.loads((output_dir / "channel.toml").read_text(encoding="utf-8"))
    tree_data = tomllib.loads(
        (output_dir / "trees" / f"{tree_hash}.toml").read_text(encoding="utf-8")
    )

    assert channel_data["channel"] == "stable"
    assert channel_data["latest_tree"] == tree_hash
    assert channel_data["sequence"] == 1
    assert "tree_sha256" in channel_data
    assert "uki_path" not in channel_data

    assert tree_data["tree"] == tree_hash
    assert tree_data["profiles"]["core"]["packages"] == ["musl"]
    assert tree_data["profiles"]["server"]["packages"] == ["musl", "openssh"]

    # Additive extra app ('kitty') is also indexed in [packages] with size
    assert set(tree_data["packages"].keys()) == {"kitty", "musl", "openssh"}
    assert tree_data["packages"]["openssh"]["tarball"] == "packages/openssh-9.8-2.tar.gz"
    assert tree_data["packages"]["openssh"]["size"] == len(b"openssh-tarball")
    assert (output_dir / tree_data["packages"]["openssh"]["tarball"]).is_file()


def test_generate_repo_ed25519_signing_and_sequence_increment(tmp_path: Path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    packages_dir = tmp_path / "packages"
    tarballs_dir = tmp_path / "tarballs"
    output_dir = tmp_path / "repo"
    tarballs_dir.mkdir(parents=True)

    _write_manifest(packages_dir, "musl", "base", version="1.2.6")
    (tarballs_dir / "musl-1.2.6-1.tar.gz").write_bytes(b"musl-tarball")
    profiles_path = tmp_path / "profiles.toml"
    profiles_path.write_text('[profiles.core]\ngroups = ["base"]\n', encoding="utf-8")

    sk = Ed25519PrivateKey.generate()
    key_path = tmp_path / "release.key"
    key_path.write_bytes(sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))

    s1 = generate_repo(
        packages_dir=str(packages_dir),
        tarballs_dir=str(tarballs_dir),
        profiles_path=str(profiles_path),
        output_dir=str(output_dir),
        signing_key=str(key_path),
    )
    assert s1["sequence"] == 1
    assert s1["signed"] is True

    ch_bytes = (output_dir / "channel.toml").read_bytes()
    ch_sig = bytes.fromhex((output_dir / "channel.toml.sig").read_text(encoding="utf-8").strip())
    sk.public_key().verify(ch_sig, b"freeside-channel-v1\n" + ch_bytes)

    tree_bytes = (output_dir / "trees" / f"{s1['tree_hash']}.toml").read_bytes()
    tree_sig = bytes.fromhex(
        (output_dir / "trees" / f"{s1['tree_hash']}.toml.sig").read_text(encoding="utf-8").strip()
    )
    sk.public_key().verify(tree_sig, b"freeside-tree-v1\n" + tree_bytes)

    # Second generation auto-increments sequence
    s2 = generate_repo(
        packages_dir=str(packages_dir),
        tarballs_dir=str(tarballs_dir),
        profiles_path=str(profiles_path),
        output_dir=str(output_dir),
        signing_key=str(key_path),
    )
    assert s2["sequence"] == 2


def test_real_system_profiles_toml_resolves_cleanly():
    workspace_root = Path(__file__).resolve().parents[2]
    profiles_path = workspace_root / "system" / "profiles.toml"
    packages_dir = workspace_root / "packages"
    if not profiles_path.is_file() or not packages_dir.is_dir():
        pytest.skip("Requires full freeside workspace (system/profiles.toml and packages/)")

    manifests = load_all_manifests(str(packages_dir))
    profiles = load_profiles(str(profiles_path))

    core = set(resolve_profile_packages("core", profiles, manifests))
    server = set(resolve_profile_packages("server", profiles, manifests))
    dev = set(resolve_profile_packages("dev", profiles, manifests))

    assert core < server < dev
    assert {"musl", "systemd", "straylight", "polkit", "linux-modules"}.issubset(core)
    assert "openssh" in server
    assert "llvm" in dev
    assert "llvm" not in core


def test_generate_repo_quotes_non_bare_toml_package_names(tmp_path: Path):
    packages_dir = tmp_path / "packages"
    tarballs_dir = tmp_path / "tarballs"
    output_dir = tmp_path / "repo"
    tarballs_dir.mkdir(parents=True)

    _write_manifest(packages_dir, "libstdc++", "base", version="14.2.0")
    _write_manifest(packages_dir, "python3.13", "base", version="3.13.2")
    (tarballs_dir / "libstdc++-14.2.0-1.tar.gz").write_bytes(b"libstdcpp")
    (tarballs_dir / "python3.13-3.13.2-1.tar.gz").write_bytes(b"py313")

    profiles_path = tmp_path / "profiles.toml"
    profiles_path.write_text('[profiles."core+cxx"]\ngroups = ["base"]\n', encoding="utf-8")

    summary = generate_repo(
        packages_dir=str(packages_dir),
        tarballs_dir=str(tarballs_dir),
        profiles_path=str(profiles_path),
        output_dir=str(output_dir),
    )
    tree_data = tomllib.loads(
        (output_dir / "trees" / f"{summary['tree_hash']}.toml").read_text(encoding="utf-8")
    )
    assert set(tree_data["packages"].keys()) == {"libstdc++", "python3.13"}
    assert tree_data["profiles"]["core+cxx"]["packages"] == ["libstdc++", "python3.13"]
