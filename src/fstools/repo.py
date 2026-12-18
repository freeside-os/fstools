"""Release repository metadata generator for Freeside OS.

Resolves profile inheritance from system/profiles.toml, computes deterministic
Merkle tree hashes over package digests, and emits channel.toml and
trees/<tree_hash>.toml for consumption by straylightd sync.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import sys
import tomllib
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

import click

from fstools.common import compute_sha256
from fstools.pkg import load_all_manifests


_BARE_TOML_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _format_toml_key(key: str) -> str:
    """Emit a TOML bare key if safe, otherwise a JSON-quoted basic string key."""
    if _BARE_TOML_KEY_RE.fullmatch(key):
        return key
    return json.dumps(key)


def load_profiles(profiles_path: str) -> Dict[str, dict]:
    """Load and validate profile definitions from system/profiles.toml."""
    if not os.path.isfile(profiles_path):
        raise ValueError(f"Profiles file not found: {profiles_path}")

    with open(profiles_path, "rb") as f:
        data = tomllib.load(f)

    profiles = data.get("profiles")
    if not isinstance(profiles, dict) or not profiles:
        raise ValueError(f"No [profiles] table found in {profiles_path}")

    return profiles


def collect_runtime_deps(pkg_name: str, manifests: dict, visited: Set[str]) -> None:
    """Recursively collect runtime dependencies only (never build dependencies)."""
    if pkg_name in visited:
        return
    if pkg_name not in manifests:
        return
    visited.add(pkg_name)
    for dep in manifests[pkg_name].package.dependencies:
        collect_runtime_deps(dep, manifests, visited)


def resolve_profile_packages(
    profile_name: str,
    profiles: Dict[str, dict],
    manifests: dict,
) -> List[str]:
    """Resolve profile inheritance, groups, explicit packages, and runtime deps."""
    chain: List[str] = []
    seen_profiles: Set[str] = set()
    cur: Optional[str] = profile_name

    while cur is not None:
        if cur in seen_profiles:
            raise ValueError(f"Circular profile inheritance detected involving '{cur}'")
        if cur not in profiles:
            raise ValueError(f"Unknown profile '{cur}'")
        seen_profiles.add(cur)
        chain.append(cur)
        cur = profiles[cur].get("inherits")

    # Apply from base profile down to child profile
    chain.reverse()

    direct_packages: Set[str] = set()
    for p_name in chain:
        p_def = profiles[p_name]
        groups = set(p_def.get("groups", []))
        if groups:
            for pkg_name, manifest in manifests.items():
                if manifest.package.group in groups:
                    direct_packages.add(pkg_name)

        for pkg_name in p_def.get("packages", []):
            if pkg_name not in manifests:
                raise ValueError(
                    f"Profile '{p_name}' references unknown package '{pkg_name}'"
                )
            direct_packages.add(pkg_name)

    resolved: Set[str] = set()
    for pkg_name in sorted(direct_packages):
        collect_runtime_deps(pkg_name, manifests, resolved)

    return sorted(resolved)


def compute_merkle_tree_hash(
    resolved_profiles: Dict[str, List[str]],
    package_records: Dict[str, dict],
) -> str:
    """Compute a deterministic Merkle root over profiles and package digests."""
    leaves: List[str] = []
    for pkg_name in sorted(package_records.keys()):
        rec = package_records[pkg_name]
        leaf_payload = f"pkg:{pkg_name}:{rec['version']}:{rec['sha256']}".encode("utf-8")
        leaves.append(hashlib.sha256(leaf_payload).hexdigest())

    if not leaves:
        packages_root = hashlib.sha256(b"").hexdigest()
    else:
        level = leaves
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            next_level: List[str] = []
            for i in range(0, len(level), 2):
                combined = f"{level[i]}:{level[i + 1]}".encode("utf-8")
                next_level.append(hashlib.sha256(combined).hexdigest())
            level = next_level
        packages_root = level[0]

    profile_hasher = hashlib.sha256()
    for profile_name in sorted(resolved_profiles.keys()):
        pkgs_csv = ",".join(sorted(resolved_profiles[profile_name]))
        profile_hasher.update(f"profile:{profile_name}:{pkgs_csv}\n".encode("utf-8"))
    profiles_hash = profile_hasher.hexdigest()

    return hashlib.sha256(f"tree:{profiles_hash}:{packages_root}".encode("utf-8")).hexdigest()


def find_package_tarball_any_build(
    tarballs_dir: str,
    pkg_name: str,
    version: str,
) -> Optional[str]:
    """Find a compiled tarball for pkg_name-version across any build ID."""
    default_path = os.path.join(tarballs_dir, f"{pkg_name}-{version}-1.tar.gz")
    pattern = os.path.join(tarballs_dir, f"{pkg_name}-{version}-*.tar.gz")
    candidates = [p for p in glob.glob(pattern) if os.path.isfile(p)]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    candidates.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    if default_path in candidates and os.path.getmtime(default_path) == os.path.getmtime(candidates[0]):
        return default_path
    return candidates[0]


def _copy_if_needed(src: str, dst: str) -> None:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.isfile(dst):
        s_stat = os.stat(src)
        d_stat = os.stat(dst)
        if s_stat.st_size == d_stat.st_size and int(s_stat.st_mtime) == int(d_stat.st_mtime):
            return
    shutil.copy2(src, dst)


DOMAIN_CHANNEL_V1 = b"freeside-channel-v1\n"
DOMAIN_TREE_V1 = b"freeside-tree-v1\n"


def _load_ed25519_private_key(private_key_path: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    raw = open(private_key_path, "rb").read()
    if b"-----BEGIN" in raw:
        key = load_pem_private_key(raw, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"Key {private_key_path} is not an Ed25519 private key")
        return key
    text = raw.decode("utf-8").strip()
    if len(text) == 64:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text))
    if len(raw) == 32:
        return Ed25519PrivateKey.from_private_bytes(raw)
    raise ValueError(f"Unsupported Ed25519 private key format in {private_key_path}")


def sign_manifest_bytes(domain: bytes, payload: bytes, private_key_path: str) -> str:
    """Sign domain-separated manifest bytes with an Ed25519 private key, returning hex."""
    key = _load_ed25519_private_key(private_key_path)
    return key.sign(domain + payload).hex()


def generate_repo(
    packages_dir: str,
    tarballs_dir: str,
    profiles_path: str,
    output_dir: str,
    *,
    channel: str = "stable",
    uki_path: Optional[str] = None,
    copy_artifacts: bool = True,
    signing_key: Optional[str] = None,
    sequence: Optional[int] = None,
) -> dict:
    """Generate channel.toml and trees/<tree_hash>.toml in output_dir."""
    if uki_path:
        print(
            "Warning: --uki / uki_path is deprecated per FLIP-0002; UKIs are staged from linux-uki inside the rootfs.",
            file=sys.stderr,
        )

    manifests = load_all_manifests(packages_dir)
    profiles = load_profiles(profiles_path)

    resolved_profiles: Dict[str, List[str]] = {}
    for profile_name in sorted(profiles.keys()):
        resolved_profiles[profile_name] = resolve_profile_packages(
            profile_name, profiles, manifests
        )

    package_records: Dict[str, dict] = {}
    for pkg_name in sorted(manifests.keys()):
        version = str(manifests[pkg_name].package.version)
        tarball = find_package_tarball_any_build(tarballs_dir, pkg_name, version)
        if not tarball:
            continue
        filename = os.path.basename(tarball)
        sha256 = compute_sha256(tarball)
        size_bytes = os.path.getsize(tarball)
        if copy_artifacts:
            _copy_if_needed(tarball, os.path.join(output_dir, "packages", filename))
        package_records[pkg_name] = {
            "version": version,
            "tarball": f"packages/{filename}",
            "sha256": sha256,
            "size": size_bytes,
        }

    for profile_name, pkgs in resolved_profiles.items():
        missing = [p for p in pkgs if p not in package_records]
        if missing:
            print(
                f"Warning: profile '{profile_name}' has {len(missing)} unbuilt package(s): "
                f"{', '.join(missing[:5])}{'...' if len(missing) > 5 else ''}",
                file=sys.stderr,
            )

    tree_hash = compute_merkle_tree_hash(resolved_profiles, package_records)

    os.makedirs(os.path.join(output_dir, "trees"), exist_ok=True)
    tree_toml_path = os.path.join(output_dir, "trees", f"{tree_hash}.toml")

    tree_lines = [f"tree = {json.dumps(tree_hash)}", ""]
    for profile_name in sorted(resolved_profiles.keys()):
        pkgs_toml = ", ".join(json.dumps(p) for p in resolved_profiles[profile_name])
        tree_lines.append(f"[profiles.{_format_toml_key(profile_name)}]")
        tree_lines.append(f"packages = [{pkgs_toml}]")
        tree_lines.append("")

    for pkg_name in sorted(package_records.keys()):
        rec = package_records[pkg_name]
        tree_lines.append(f"[packages.{_format_toml_key(pkg_name)}]")
        tree_lines.append(f"version = {json.dumps(rec['version'])}")
        tree_lines.append(f"tarball = {json.dumps(rec['tarball'])}")
        tree_lines.append(f"sha256 = {json.dumps(rec['sha256'])}")
        tree_lines.append(f"size = {rec['size']}")
        tree_lines.append("")

    tree_bytes = "\n".join(tree_lines).encode("utf-8")
    with open(tree_toml_path, "wb") as f:
        f.write(tree_bytes)
    tree_sha256 = hashlib.sha256(tree_bytes).hexdigest()

    channel_toml_path = os.path.join(output_dir, "channel.toml")
    if sequence is None:
        prev_seq = 0
        if os.path.isfile(channel_toml_path):
            try:
                with open(channel_toml_path, "rb") as f:
                    prev_data = tomllib.load(f)
                prev_seq = int(prev_data.get("sequence", 0))
            except Exception:
                prev_seq = 0
        sequence = prev_seq + 1

    updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    channel_lines = [
        f"channel = {json.dumps(channel)}",
        f"updated_at = {json.dumps(updated_at)}",
        f"latest_tree = {json.dumps(tree_hash)}",
        f"sequence = {sequence}",
        f"tree_sha256 = {json.dumps(tree_sha256)}",
        "",
    ]
    channel_bytes = "\n".join(channel_lines).encode("utf-8")
    with open(channel_toml_path, "wb") as f:
        f.write(channel_bytes)

    signed = False
    if signing_key:
        tree_sig = sign_manifest_bytes(DOMAIN_TREE_V1, tree_bytes, signing_key)
        with open(f"{tree_toml_path}.sig", "w", encoding="utf-8") as f:
            f.write(tree_sig + "\n")
        channel_sig = sign_manifest_bytes(DOMAIN_CHANNEL_V1, channel_bytes, signing_key)
        with open(f"{channel_toml_path}.sig", "w", encoding="utf-8") as f:
            f.write(channel_sig + "\n")
        signed = True

    return {
        "tree_hash": tree_hash,
        "tree_sha256": tree_sha256,
        "sequence": sequence,
        "channel": channel,
        "profiles": resolved_profiles,
        "packages_count": len(package_records),
        "signed": signed,
    }


@click.group(name="repo")
def repo_group() -> None:
    """Release repository metadata commands."""
    pass


@repo_group.command(name="keygen")
@click.option("--output-dir", required=True, help="Directory to write release.key and <key_id>.pub")
def keygen_cmd(output_dir: str) -> None:
    """Generate an Ed25519 signing keypair for repository manifests."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    os.makedirs(output_dir, exist_ok=True)
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    pk_raw = pk.public_bytes(Encoding.Raw, PublicFormat.Raw)
    key_id = hashlib.sha256(pk_raw).hexdigest()[:16]

    sk_path = os.path.join(output_dir, f"{key_id}.key")
    pk_path = os.path.join(output_dir, f"{key_id}.pub")
    with open(sk_path, "wb") as f:
        f.write(sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    os.chmod(sk_path, 0o600)
    with open(pk_path, "w", encoding="utf-8") as f:
        f.write(pk_raw.hex() + "\n")
    click.echo(f"Generated Ed25519 keypair: {sk_path} / {pk_path}")


@repo_group.command(name="generate")
@click.option("--profiles", default=None, help="Path to system/profiles.toml")
@click.option("--output", default=None, help="Output repository directory")
@click.option("--channel", default="stable", show_default=True, help="Release channel name")
@click.option("--uki", default=None, hidden=True, help="Deprecated (FLIP-0002): UKIs are staged from linux-uki")
@click.option("--signing-key", default=None, help="Path to Ed25519 private key (.key/.pem) for signing")
@click.option("--sequence", default=None, type=int, help="Explicit monotonic channel sequence number")
@click.option("--no-copy", is_flag=True, help="Generate metadata without copying tarballs")
@click.pass_context
def generate_cmd(ctx, profiles, output, channel, uki, signing_key, sequence, no_copy):
    """Generate channel.toml and trees/<tree_hash>.toml from built packages."""
    cfg = ctx.obj["CONFIG"]
    workspace_root = os.path.dirname(cfg.packages_dir)
    profiles_path = profiles or os.path.join(workspace_root, "system", "profiles.toml")
    output_dir = output or os.path.join(cfg.build_dir, "repo")

    result = generate_repo(
        packages_dir=cfg.packages_dir,
        tarballs_dir=cfg.output_dir,
        profiles_path=profiles_path,
        output_dir=output_dir,
        channel=channel,
        uki_path=uki,
        copy_artifacts=not no_copy,
        signing_key=signing_key,
        sequence=sequence,
    )

    click.echo(f"Channel:   {result['channel']} (seq {result['sequence']})")
    click.echo(f"Tree Hash: {result['tree_hash']}")
    click.echo(f"Packages:  {result['packages_count']} indexed")
    click.echo(f"Signed:    {result['signed']}")
    click.echo(f"Output:    {output_dir}")
