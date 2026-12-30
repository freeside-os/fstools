import codecs
import encodings.ascii  # noqa: F401
import encodings.idna  # noqa: F401
import encodings.latin_1  # noqa: F401
import encodings.punycode  # noqa: F401
import encodings.utf_8  # noqa: F401
import stringprep  # noqa: F401
import glob
import os
import stat
import sys
import re
import shutil
import subprocess
import tempfile
import urllib.request
import urllib.error
import textwrap
import tomllib
import ssl
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Set, Tuple
from datetime import datetime
import json
import click
from fstools.common import FstoolsConfig, compute_sha256
from fstools.staging import stage_destdir
from fstools.strip import strip_staging_dir
from fstools.build_meta import (
    collect_deps_hashes,
    compute_recipe_sha256,
    detect_clean_git_commit,
    format_build_provenance_toml,
    get_current_tarball_sha256,
    get_valid_package_record,
    init_packages_info,
    load_packages_info,
    record_package_build,
)

# Preload codec entries before install_package() can replace /usr's Python stdlib
# while fstools is still running inside the sandbox.
for _encoding in ("idna", "ascii", "utf-8", "latin-1"):
    codecs.lookup(_encoding)
del _encoding

VALID_GROUPS = {
    "base", 
    "builder", 
    "system", 
    "linux",
    "server", 
    "desktop", 
    "extra",
    "live-image"
}

# ==============================================================================
# Typed Manifest Dataclasses
# ==============================================================================

@dataclass
class ChecksumInfo:
    algorithm: str
    value: str

@dataclass
class SourceInfo:
    url: Optional[str] = None
    file: Optional[str] = None
    git: Optional[str] = None
    ref: str = "HEAD"
    checksum: Optional[ChecksumInfo] = None

@dataclass
class BuildInfo:
    dependencies: List[str] = field(default_factory=list)
    environment: Dict[str, str] = field(default_factory=dict)
    strip: bool = True

@dataclass
class PackageInfo:
    name: str
    version: str
    description: str
    dependencies: List[str] = field(default_factory=list)
    group: Optional[str] = None
    meta: bool = False

@dataclass
class SecurityInfo:
    cpe: Optional[str] = None
    purl: Optional[str] = None
    ignore_cves: List[str] = field(default_factory=list)
    skip_audit: bool = False

@dataclass
class UpstreamInfo:
    github: Optional[str] = None
    pypi: Optional[str] = None
    gitlab: Optional[str] = None
    anitya_id: Optional[int] = None
    anitya_project: Optional[str] = None
    ignore: bool = False

@dataclass
class PackageManifest:
    package: PackageInfo
    sources: List[SourceInfo] = field(default_factory=list)
    build: BuildInfo = field(default_factory=BuildInfo)
    security: SecurityInfo = field(default_factory=SecurityInfo)
    upstream: UpstreamInfo = field(default_factory=UpstreamInfo)

# ==============================================================================
# Helper Functions
# ==============================================================================

def load_manifest(manifest_path: str) -> PackageManifest:
    """Loads and parses a package.manifest file into structured dataclasses."""
    with open(manifest_path, "rb") as f:
        data = tomllib.load(f)
    
    pkg_data = data.get("package", {})
    package = PackageInfo(
        name=pkg_data.get("name"),
        version=str(pkg_data.get("version")),
        description=pkg_data.get("description", ""),
        dependencies=pkg_data.get("dependencies", []),
        group=pkg_data.get("group"),
        meta=bool(pkg_data.get("meta", False)),
    )
    
    sources = []
    for src in data.get("sources", []):
        checksum = None
        if "checksum" in src:
            checksum = ChecksumInfo(
                algorithm=src["checksum"].get("algorithm"),
                value=src["checksum"].get("value")
            )
        sources.append(SourceInfo(
            url=src.get("url"),
            file=src.get("file"),
            git=src.get("git"),
            ref=src.get("ref", "HEAD"),
            checksum=checksum
        ))
        
    build_data = data.get("build", {})
    env_block = build_data.get("environment", build_data.get("env", {}))
    build = BuildInfo(
        dependencies=build_data.get("dependencies", []),
        environment={k: str(v) for k, v in env_block.items()},
        strip=bool(build_data.get("strip", True)),
    )

    sec_data = data.get("security", {})
    if not isinstance(sec_data, dict):
        sec_data = {}
    raw_ignore = sec_data.get("ignore_cves", [])
    security = SecurityInfo(
        cpe=str(sec_data["cpe"]).strip() if sec_data.get("cpe") else None,
        purl=str(sec_data["purl"]).strip() if sec_data.get("purl") else None,
        ignore_cves=[str(c).strip() for c in raw_ignore if str(c).strip()]
        if isinstance(raw_ignore, list)
        else [],
        skip_audit=bool(sec_data.get("skip_audit", False)),
    )
    
    up_data = data.get("upstream", {})
    if not isinstance(up_data, dict):
        up_data = {}
    raw_anitya_id = up_data.get("anitya_id")
    anitya_id: Optional[int] = None
    if raw_anitya_id is not None and str(raw_anitya_id).strip() != "":
        try:
            anitya_id = int(raw_anitya_id)
        except (TypeError, ValueError):
            anitya_id = None
    upstream = UpstreamInfo(
        github=str(up_data["github"]).strip() if up_data.get("github") else None,
        pypi=str(up_data["pypi"]).strip() if up_data.get("pypi") else None,
        gitlab=str(up_data["gitlab"]).strip() if up_data.get("gitlab") else None,
        anitya_id=anitya_id,
        anitya_project=str(up_data["anitya_project"]).strip() if up_data.get("anitya_project") else None,
        ignore=bool(up_data.get("ignore", False)),
    )
    
    return PackageManifest(package=package, sources=sources, build=build, security=security, upstream=upstream)


def load_all_manifests(packages_dir: str) -> Dict[str, PackageManifest]:
    """Loads all package manifests from the packages directory."""
    manifests = {}
    if not os.path.isdir(packages_dir):
        return manifests
    for entry in sorted(os.listdir(packages_dir)):
        manifest_path = os.path.join(packages_dir, entry, "package.manifest")
        if not os.path.isfile(manifest_path):
            continue
        manifests[entry] = load_manifest(manifest_path)
    return manifests


def load_all_manifests_safe(packages_dir: str) -> Dict[str, PackageManifest]:
    """Loads all package manifests, ignoring files that fail to parse."""
    manifests = {}
    if not os.path.isdir(packages_dir):
        return manifests
    for entry in sorted(os.listdir(packages_dir)):
        manifest_path = os.path.join(packages_dir, entry, "package.manifest")
        if not os.path.isfile(manifest_path):
            continue
        try:
            manifests[entry] = load_manifest(manifest_path)
        except Exception:
            pass
    return manifests


def create_readme_file(pkg_dir: str, pkg_name: str, version: str, upstream_ref: str, source_url: str, checksum: str):
    readme_path = os.path.join(pkg_dir, "README.md")
    readme_content = textwrap.dedent(f"""\
        # {pkg_name}
        
        Maintainer reference documentation for package version upgrades and security updates.
        
        | Field | Value |
        | :--- | :--- |
        | **Package Name** | {pkg_name} |
        | **Version** | {version} |
        | **Upstream Reference** | {upstream_ref} |
        | **Source URL** | {source_url} |
        | **Source Checksum (SHA256)** | {checksum} |
        
        ## Upgrade Notes
        <!-- Wintermute or maintainers will add valuable upgrade notes below -->
    """)
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(readme_content)
    print(f"Created file: {os.path.relpath(readme_path)}")

# ==============================================================================
# Operational Logic: RESOLVE
# ==============================================================================

def collect_deps(name: str, manifests: Dict[str, PackageManifest], visited: Set[str]):
    """Recursively collects transitive dependencies."""
    if name in visited or name not in manifests:
        return
    visited.add(name)
    data = manifests[name]
    runtime_deps = data.package.dependencies
    build_deps = data.build.dependencies
    for dep in set(runtime_deps + build_deps):
        collect_deps(dep, manifests, visited)


def _toposort_packages(subset: Set[str], manifests: Dict[str, PackageManifest]) -> List[str]:
    """Topologically sorts a subset of packages based on their runtime and build dependencies."""
    in_degree = {name: 0 for name in subset}
    adj = {name: [] for name in subset}

    for name in subset:
        data = manifests[name]
        runtime_deps = data.package.dependencies
        build_deps = data.build.dependencies
        for dep in set(runtime_deps + build_deps):
            if dep in subset:
                adj[dep].append(name)
                in_degree[name] += 1

    from collections import deque
    queue = deque(sorted(n for n in subset if in_degree[n] == 0))
    ordered = []
    while queue:
        node = queue.popleft()
        ordered.append(node)
        for neighbour in sorted(adj[node]):
            in_degree[neighbour] -= 1
            if in_degree[neighbour] == 0:
                queue.append(neighbour)

    if len(ordered) != len(subset):
        raise Exception("Dependency cycle detected among packages")

    return ordered


def resolve_dependencies(target_groups: Set[str], packages_dir: str) -> List[str]:
    """Returns a topologically sorted list of packages belonging to targeted groups."""
    manifests = load_all_manifests(packages_dir)
    
    target_pkgs = {
        name for name, data in manifests.items()
        if data.package.group in target_groups
    }

    all_needed = set()
    for name in target_pkgs:
        collect_deps(name, manifests, all_needed)

    return _toposort_packages(all_needed, manifests)


def resolve_reverse_dependencies(pkg_name: str, packages_dir: str) -> List[str]:
    """Returns a topologically sorted list of all packages that depend on pkg_name (direct and transitive)."""
    manifests = load_all_manifests(packages_dir)

    if pkg_name not in manifests:
        raise Exception(f"Package {pkg_name} not found in manifests")

    reverse_adj: Dict[str, Set[str]] = {name: set() for name in manifests}
    for name, data in manifests.items():
        for dep in set(data.package.dependencies + data.build.dependencies):
            if dep in reverse_adj and dep != name:
                reverse_adj[dep].add(name)

    from collections import deque
    dependents: Set[str] = set()
    queue = deque([pkg_name])
    visited = {pkg_name}
    while queue:
        curr = queue.popleft()
        for rdep in reverse_adj[curr]:
            if rdep not in visited:
                visited.add(rdep)
                dependents.add(rdep)
                queue.append(rdep)

    return _toposort_packages(dependents, manifests)


def resolve_package_dependencies(pkg_name: str, packages_dir: str) -> List[str]:
    """Returns a topologically sorted list of packages needed to build pkg_name (including pkg_name itself)."""
    manifests = load_all_manifests(packages_dir)
    
    if pkg_name not in manifests:
        raise Exception(f"Package {pkg_name} not found in manifests")
        
    all_needed = set()
    collect_deps(pkg_name, manifests, all_needed)

    in_degree = {name: 0 for name in all_needed}
    adj = {name: [] for name in all_needed}

    for name in all_needed:
        data = manifests[name]
        runtime_deps = data.package.dependencies
        build_deps = data.build.dependencies
        for dep in set(runtime_deps + build_deps):
            if dep in all_needed:
                adj[dep].append(name)
                in_degree[name] += 1

    from collections import deque
    queue = deque(sorted(n for n in all_needed if in_degree[n] == 0))
    ordered = []
    while queue:
        node = queue.popleft()
        ordered.append(node)
        for neighbour in sorted(adj[node]):
            in_degree[neighbour] -= 1
            if in_degree[neighbour] == 0:
                queue.append(neighbour)

    if len(ordered) != len(all_needed):
        raise Exception("Dependency cycle detected among packages")

    return ordered


def resolve_group_dependencies(group_name: str, packages_dir: str) -> List[str]:
    """Returns a topologically sorted list of packages needed to build a group (including all transitive dependencies)."""
    manifests = load_all_manifests(packages_dir)
    
    target_pkgs = {
        name for name, data in manifests.items()
        if data.package.group == group_name
    }

    all_needed = set()
    for name in target_pkgs:
        collect_deps(name, manifests, all_needed)

    in_degree = {name: 0 for name in all_needed}
    adj = {name: [] for name in all_needed}

    for name in all_needed:
        data = manifests[name]
        runtime_deps = data.package.dependencies
        build_deps = data.build.dependencies
        for dep in set(runtime_deps + build_deps):
            if dep in all_needed:
                adj[dep].append(name)
                in_degree[name] += 1

    from collections import deque
    queue = deque(sorted(n for n in all_needed if in_degree[n] == 0))
    ordered = []
    while queue:
        node = queue.popleft()
        ordered.append(node)
        for neighbour in sorted(adj[node]):
            in_degree[neighbour] -= 1
            if in_degree[neighbour] == 0:
                queue.append(neighbour)

    if len(ordered) != len(all_needed):
        raise Exception("Dependency cycle detected among packages")

    return ordered

# ==============================================================================
# Operational Logic: VERIFY
# ==============================================================================

def check_dependency_cycle(pkg_name: str, manifests: dict) -> Optional[str]:
    """Checks if there is a dependency cycle starting from pkg_name."""
    if pkg_name not in manifests:
        return None
    
    visited = {}  # name -> state: 0=unvisited, 1=visiting, 2=visited
    path = []
    
    def dfs(name):
        if name not in manifests:
            return None
        visited[name] = 1
        path.append(name)
        
        data = manifests[name]
        deps = []
        if hasattr(data, 'package') and data.package:
            pkg_deps = getattr(data.package, 'dependencies', [])
            if isinstance(pkg_deps, list):
                for d in pkg_deps:
                    if isinstance(d, str):
                        deps.append(d)
            elif isinstance(pkg_deps, str):
                deps.append(pkg_deps)
                
        if hasattr(data, 'build') and data.build:
            build_deps = getattr(data.build, 'dependencies', [])
            if isinstance(build_deps, list):
                for d in build_deps:
                    if isinstance(d, str):
                        deps.append(d)
            elif isinstance(build_deps, str):
                deps.append(build_deps)
                
        for dep in sorted(set(deps)):
            if visited.get(dep) == 1:
                cycle_path = path[path.index(dep):] + [dep]
                return " -> ".join(cycle_path)
            elif visited.get(dep) != 2:
                cycle_str = dfs(dep)
                if cycle_str:
                    return cycle_str
                    
        path.pop()
        visited[name] = 2
        return None
        
    return dfs(pkg_name)


def verify_package(pkg_name: str, all_pkg_dirs: set, manifests: dict, packages_dir: str) -> List[str]:
    """Validates a package directory structure and manifests, returning a list of error strings."""
    errors = []
    pkg_dir = os.path.join(packages_dir, pkg_name)
    
    if not os.path.isdir(pkg_dir):
        return [f"Package directory '{pkg_dir}' does not exist."]
        
    manifest_path = os.path.join(pkg_dir, "package.manifest")
    justfile_path = os.path.join(pkg_dir, "package.justfile")
    
    if not os.path.isfile(manifest_path):
        errors.append("package.manifest is missing.")
    if not os.path.isfile(justfile_path):
        errors.append("package.justfile is missing.")
        
    if not os.path.isfile(manifest_path):
        return errors

    data = None
    try:
        with open(manifest_path, "rb") as f:
            data = tomllib.load(f)
    except Exception as e:
        errors.append(f"package.manifest is not valid TOML: {e}")
        return errors

    misplaced_keys = ["CFLAGS", "CXXFLAGS", "LDFLAGS", "CONFIGURE_ARGS", "MAKE_FLAGS"]
    for key in misplaced_keys:
        if key in data:
            errors.append(f"Build environment variable '{key}' must be placed under [build.environment] or [build.env], not in the root table.")
    
    pkg_data = data.get("package")
    if pkg_data is None:
        errors.append("Missing [package] table.")
    elif not isinstance(pkg_data, dict):
        errors.append("[package] must be a table.")
    else:
        name = pkg_data.get("name")
        if not name:
            errors.append("[package].name is missing or empty.")
        elif not isinstance(name, str):
            errors.append("[package].name must be a string.")
        elif name != pkg_name:
            errors.append(f"[package].name '{name}' does not match the directory name '{pkg_name}'.")
            
        version = pkg_data.get("version")
        if version is None or str(version).strip() == "":
            errors.append("[package].version is missing or empty.")
            
        if "description" not in pkg_data:
            errors.append("[package].description is missing.")
        elif not isinstance(pkg_data.get("description"), str):
            errors.append("[package].description must be a string.")
            
        group = pkg_data.get("group")
        if group is None:
            errors.append("[package].group is missing.")
        elif not isinstance(group, str):
            errors.append("[package].group must be a string.")
        elif group not in VALID_GROUPS:
            errors.append(f"[package].group '{group}' is invalid. Allowed groups are: {', '.join(sorted(VALID_GROUPS))}")
            
        deps = pkg_data.get("dependencies")
        if deps is not None:
            if not isinstance(deps, list):
                errors.append("[package].dependencies must be a list of strings.")
            else:
                for dep in deps:
                    if not isinstance(dep, str):
                        errors.append(f"Dependency '{dep}' in [package].dependencies must be a string.")
                    elif dep not in all_pkg_dirs:
                        errors.append(f"Runtime dependency '{dep}' does not exist under '{packages_dir}'.")
                        
    if isinstance(pkg_data, dict):
        for key in misplaced_keys:
            if key in pkg_data:
                errors.append(f"Build environment variable '{key}' must be placed under [build.environment] or [build.env], not in [package] table.")

    build_data = data.get("build")
    if build_data is not None:
        if not isinstance(build_data, dict):
            errors.append("[build] must be a table.")
        else:
            build_deps = build_data.get("dependencies")
            if build_deps is not None:
                if not isinstance(build_deps, list):
                    errors.append("[build].dependencies must be a list of strings.")
                else:
                    for dep in build_deps:
                        if not isinstance(dep, str):
                            errors.append(f"Dependency '{dep}' in [build].dependencies must be a string.")
                        elif dep not in all_pkg_dirs:
                            errors.append(f"Build dependency '{dep}' does not exist under '{packages_dir}'.")
            
            for key in misplaced_keys:
                if key in build_data:
                    errors.append(f"Build environment variable '{key}' must be placed under [build.environment] or [build.env], not in [build] table.")

            if "strip" in build_data and not isinstance(build_data["strip"], bool):
                errors.append("[build].strip must be a boolean.")

    sources = data.get("sources")
    if sources is not None:
        if not isinstance(sources, list):
            errors.append("'sources' must be an array of tables.")
        else:
            for idx, src in enumerate(sources):
                if not isinstance(src, dict):
                    errors.append(f"Source at index {idx} must be a table.")
                    continue
                
                keys = [k for k in ["url", "file", "git"] if k in src]
                if len(keys) != 1:
                    errors.append(f"Source at index {idx} must specify exactly one of 'url', 'file', or 'git' (found: {', '.join(keys) if keys else 'none'}).")
                    continue
                
                src_type = keys[0]
                if src_type in ["url", "file"]:
                    checksum = src.get("checksum")
                    if checksum is None:
                        errors.append(f"Source at index {idx} ({src_type}) is missing a 'checksum' table.")
                    elif not isinstance(checksum, dict):
                        errors.append(f"Source at index {idx} has invalid 'checksum' (must be a table).")
                    else:
                        algo = checksum.get("algorithm")
                        val = checksum.get("value")
                        if algo != "sha256":
                            errors.append(f"Source at index {idx} has invalid checksum algorithm '{algo}' (only 'sha256' is supported).")
                        if not val:
                            errors.append(f"Source at index {idx} has missing or empty checksum value.")
                        elif not (isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdefABCDEF" for c in val)):
                            errors.append(f"Source at index {idx} has invalid SHA256 checksum value format.")
                    
                    if src_type == "file":
                        filename = src.get("file")
                        if isinstance(filename, str):
                            local_file_path = os.path.join(pkg_dir, filename)
                            if not os.path.isfile(local_file_path):
                                errors.append(f"Local file source '{filename}' does not exist at '{local_file_path}'.")
                
                elif src_type == "git":
                    if "checksum" in src:
                        errors.append(f"Source at index {idx} (git) should not have a 'checksum' table.")
                    ref = src.get("ref")
                    if ref is not None and not isinstance(ref, str):
                        errors.append(f"Source at index {idx} (git) has invalid 'ref' (must be a string).")

    if os.path.isfile(justfile_path):
        try:
            with open(justfile_path, "r", encoding="utf-8") as f:
                just_content = f.read()
            
            build_match = re.search(r"^build\b[^:]*:", just_content, re.MULTILINE)
            package_match = re.search(r"^package\b[^:]*:", just_content, re.MULTILINE)
            
            if not build_match:
                errors.append("package.justfile is missing the 'build' target.")
            if not package_match:
                errors.append("package.justfile is missing the 'package' target.")
        except Exception as e:
            errors.append(f"Failed to read package.justfile: {e}")

    cycle_str = check_dependency_cycle(pkg_name, manifests)
    if cycle_str:
        errors.append(f"Dependency cycle detected: {cycle_str}")

    return errors

# ==============================================================================
# Operational Logic: BUILD
# ==============================================================================

def _format_symlink_entry(path_str: str, full_path: str, lstat_info: os.stat_result) -> str:
    target = os.readlink(full_path)
    return (
        f"[[files]]\n"
        f"path = {json.dumps(path_str)}\n"
        f'type = "symlink"\n'
        f"target = {json.dumps(target)}\n"
        f"uid = {lstat_info.st_uid}\n"
        f"gid = {lstat_info.st_gid}\n"
    )


def _collect_tar_members(staging_dir: str) -> List[str]:
    """Return staging_dir paths in the exact deterministic order used by generate_files_ledger."""
    members: List[str] = ["."]
    meta_dir = os.path.join(staging_dir, "meta")
    if os.path.isdir(meta_dir):
        members.append("./meta")
        for root, dirs, files in os.walk(meta_dir):
            dirs.sort()
            files.sort()
            rel_root = os.path.relpath(root, staging_dir)
            for d in dirs:
                members.append(f"./{os.path.join(rel_root, d)}")
            for fname in files:
                members.append(f"./{os.path.join(rel_root, fname)}")

    for root, dirs, files in os.walk(staging_dir):
        dirs.sort()
        files.sort()
        rel_root = os.path.relpath(root, staging_dir)
        if rel_root == "meta" or rel_root.startswith("meta" + os.sep):
            continue
        if rel_root == ".":
            dirs[:] = [d for d in dirs if d != "meta"]
        else:
            members.append(f"./{rel_root}")

        real_dirs = []
        for d in dirs:
            full_path = os.path.join(root, d)
            if os.path.islink(full_path):
                rel_path = os.path.relpath(full_path, staging_dir)
                members.append(f"./{rel_path}")
            else:
                real_dirs.append(d)
        dirs[:] = real_dirs

        for fname in files:
            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, staging_dir)
            members.append(f"./{rel_path}")

    return members


def create_package_tarball(staging_dir: str, tarball_path: str) -> None:
    """Create a .tar.gz from staging_dir whose member order matches generate_files_ledger().

    Passing the exact NUL-delimited traversal list to ``tar --no-recursion``
    guarantees that for every hardlink inode group, the first entry written to
    the archive (REGTYPE) is identical to the entry marked ``type = "file"`` in
    ``meta/files.toml``, and all subsequent entries (LNKTYPE) match
    ``type = "hardlink"``.
    """
    members = _collect_tar_members(staging_dir)
    payload = ("\0".join(members) + "\0").encode("utf-8")
    subprocess.run(
        [
            "tar",
            "-czf",
            tarball_path,
            "-C",
            staging_dir,
            "--no-recursion",
            "--null",
            "-T",
            "-",
        ],
        input=payload,
        check=True,
    )


def generate_files_ledger(staging_dir: str) -> str:
    """Generates the meta/files.toml file registry list."""
    entries = []
    seen_inodes: Dict[Tuple[int, int], str] = {}

    for root, dirs, files in os.walk(staging_dir):
        dirs.sort()
        files.sort()
        rel_root = os.path.relpath(root, staging_dir)
        if rel_root == "meta" or rel_root.startswith("meta" + os.sep):
            continue
        if rel_root == ".":
            dirs[:] = [d for d in dirs if d != "meta"]

        real_dirs = []
        for d in dirs:
            full_path = os.path.join(root, d)
            if os.path.islink(full_path):
                lstat_info = os.lstat(full_path)
                rel_path = os.path.relpath(full_path, staging_dir)
                entries.append(_format_symlink_entry(f"./{rel_path}", full_path, lstat_info))
            else:
                real_dirs.append(d)
        dirs[:] = real_dirs

        for file in files:
            full_path = os.path.join(root, file)
            lstat_info = os.lstat(full_path)
            rel_path = os.path.relpath(full_path, staging_dir)
            path_str = f"./{rel_path}"

            if os.path.islink(full_path):
                entries.append(_format_symlink_entry(path_str, full_path, lstat_info))
                continue

            if not stat.S_ISREG(lstat_info.st_mode):
                continue

            inode_key = (lstat_info.st_dev, lstat_info.st_ino)
            if lstat_info.st_nlink > 1 and inode_key in seen_inodes:
                entries.append(
                    f"[[files]]\n"
                    f"path = {json.dumps(path_str)}\n"
                    f'type = "hardlink"\n'
                    f"target = {json.dumps(seen_inodes[inode_key])}\n"
                )
                continue

            if lstat_info.st_nlink > 1:
                seen_inodes[inode_key] = path_str

            sha256 = compute_sha256(full_path)
            size = lstat_info.st_size
            mode = f"{lstat_info.st_mode & 0o7777:04o}"
            uid = lstat_info.st_uid
            gid = lstat_info.st_gid

            entries.append(
                f"[[files]]\n"
                f"path = {json.dumps(path_str)}\n"
                f'type = "file"\n'
                f"sha256 = {json.dumps(sha256)}\n"
                f"size = {size}\n"
                f"mode = {json.dumps(mode)}\n"
                f"uid = {uid}\n"
                f"gid = {gid}\n"
            )
    return "\n".join(entries) if entries else "files = []\n"


def install_package(tarball_path: str, prefix: str = ""):
    """Installs a compiled package tarball into the container root /.

    Skips only the base ``musl-<version>`` package (already present in the
    sandbox) so companion packages like ``musl-fts`` and ``musl-obstack``
    are still installed.
    """
    pkg_basename = os.path.basename(tarball_path)
    if re.match(r"^musl-\d", pkg_basename):
        print(f"{prefix}Skipping installation of {pkg_basename} (base C library already present in sandbox)")
        return
    print(f"{prefix}Installing {pkg_basename}")
    from fstools.image import extract_package_tarball
    extract_package_tarball(tarball_path, "/")

    usr_sbin = "/usr/sbin"
    if os.path.exists(usr_sbin) and not os.path.islink(usr_sbin):
        usr_bin = "/usr/bin"
        for name in os.listdir(usr_sbin):
            src = os.path.join(usr_sbin, name)
            dst = os.path.join(usr_bin, name)
            if os.path.exists(dst):
                if os.path.islink(dst) or os.path.isfile(dst):
                    os.remove(dst)
                else:
                    shutil.rmtree(dst)
            shutil.move(src, dst)
        shutil.rmtree(usr_sbin)
        os.symlink("bin", usr_sbin)


def fetch_source_url(url: str, dest_dir: str, checksum_algo: Optional[str] = None, checksum_val: Optional[str] = None, prefix: str = "", skip_ssl: bool = False):
    """Downloads source from a URL and verifies checksum."""
    filename = url.split('/')[-1].split('?')[0]
    dest_path = os.path.join(dest_dir, filename)
    print(f"{prefix}  Downloading {url}...")
    
    if skip_ssl:
        print(f"{prefix} Disabling SSL check") 
        import ssl
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(url, context=ctx) as response, open(dest_path, 'wb') as out_file:
            shutil.copyfileobj(response, out_file)
    else:
        urllib.request.urlretrieve(url, dest_path)
    
    if checksum_val and checksum_algo == "sha256":
        actual = compute_sha256(dest_path)
        if actual != checksum_val:
            os.remove(dest_path)
            raise Exception(f"Integrity check failed for {filename}! Expected SHA256: {checksum_val}, Got: {actual}")
        print(f"{prefix}  Checksum OK: {filename}")


def check_package_staleness(
    tarball_path: str,
    pkg_dir: str,
    manifest: PackageManifest,
    packages_dir: str,
    output_dir: str,
    pkg_name: Optional[str] = None,
    rebuilt_packages: Optional[Set[str]] = None,
    manifests: Optional[Dict[str, PackageManifest]] = None,
    build_dir: Optional[str] = None,
    packages_info: Optional[Dict[str, dict]] = None,
) -> Optional[str]:
    """Returns a human-readable reason if an existing tarball is stale, or None if up-to-date."""
    if not os.path.isfile(tarball_path):
        return None

    target_pkg = pkg_name or manifest.package.name
    effective_manifests = manifests
    if effective_manifests is None:
        effective_manifests = load_all_manifests_safe(packages_dir)
    if target_pkg not in effective_manifests:
        effective_manifests = {**effective_manifests, target_pkg: manifest}

    transitive_deps: Set[str] = set()
    collect_deps(target_pkg, effective_manifests, transitive_deps)
    transitive_deps.discard(target_pkg)

    if packages_info is None and build_dir is not None:
        packages_info = load_packages_info(build_dir)

    if packages_info is not None and target_pkg in packages_info:
        rec = get_valid_package_record(
            target_pkg, manifest.package.version, output_dir, packages_info
        )
        if rec is None:
            if str(packages_info[target_pkg].get("version", "")) == str(manifest.package.version):
                return "tarball modified out-of-band"
        else:
            if compute_recipe_sha256(pkg_dir, manifest) != rec.get("recipe_sha256"):
                return "recipe modified"

            for dep in sorted(transitive_deps):
                if rebuilt_packages and dep in rebuilt_packages:
                    return f"dependency '{dep}' rebuilt in current run"

            rec_deps = rec.get("deps", {})
            if not isinstance(rec_deps, dict):
                rec_deps = {}
            expected_deps = {d for d in transitive_deps if d in effective_manifests}
            if set(rec_deps.keys()) != expected_deps:
                return "dependency graph changed"

            for dep in sorted(expected_deps):
                dep_manifest = effective_manifests[dep]
                cur_sha = get_current_tarball_sha256(
                    dep, dep_manifest.package.version, output_dir, packages_info
                )
                if cur_sha is None:
                    return f"dependency '{dep}' tarball missing"
                if cur_sha != rec_deps.get(dep):
                    return f"dependency '{dep}' changed"

            return None

    tarball_mtime = os.path.getmtime(tarball_path)

    manifest_path = os.path.join(pkg_dir, "package.manifest")
    if os.path.isfile(manifest_path) and os.path.getmtime(manifest_path) > tarball_mtime:
        return "package.manifest modified"

    justfile_path = os.path.join(pkg_dir, "package.justfile")
    if os.path.isfile(justfile_path) and os.path.getmtime(justfile_path) > tarball_mtime:
        return "package.justfile modified"

    for source in manifest.sources:
        if source.file:
            src_file_path = os.path.join(pkg_dir, source.file)
            if os.path.exists(src_file_path) and os.path.getmtime(src_file_path) > tarball_mtime:
                return f"local source '{source.file}' modified"

    for dep in sorted(transitive_deps):
        if rebuilt_packages and dep in rebuilt_packages:
            return f"dependency '{dep}' rebuilt in current run"
        dep_manifest = effective_manifests.get(dep)
        if dep_manifest is None:
            continue
        dep_tarball_name = f"{dep}-{dep_manifest.package.version}-1.tar.gz"
        dep_tarball_path = os.path.join(output_dir, dep_tarball_name)
        if os.path.isfile(dep_tarball_path) and os.path.getmtime(dep_tarball_path) > tarball_mtime:
            return f"dependency '{dep}' ({dep_tarball_name}) updated"

    return None


def build_package_impl(
    pkg_name: str,
    packages_dir: str,
    build_dir: str,
    output_dir: str,
    keep_all_logs: bool = False,
    keep_sandbox: bool = False,
    current_idx: int = 1,
    total_count: int = 1,
    rebuilt_packages: Optional[Set[str]] = None,
    manifests: Optional[Dict[str, PackageManifest]] = None,
    packages_info: Optional[Dict[str, dict]] = None,
):
    """Builds and packages a single package inside the container."""
    progress = f"[{current_idx}/{total_count}]"
    pkg_name_fmt = f"[{pkg_name}]"
    prefix = f"{progress:<10}{pkg_name_fmt:<20}"
    pkg_dir = os.path.join(packages_dir, pkg_name)
    manifest_path = os.path.join(pkg_dir, "package.manifest")
    
    if not os.path.isfile(manifest_path):
        raise Exception(f"Manifest not found for package {pkg_name} at {manifest_path}")
        
    manifest = load_manifest(manifest_path)
    pkg_version = manifest.package.version
    pkg_description = manifest.package.description
    pkg_group = manifest.package.group or ""
    pkg_dependencies = " ".join(manifest.package.dependencies)
    
    tarball_name = f"{pkg_name}-{pkg_version}-1.tar.gz"
    tarball_path = os.path.join(output_dir, tarball_name)
    
    stale_reason = check_package_staleness(
        tarball_path=tarball_path,
        pkg_dir=pkg_dir,
        manifest=manifest,
        packages_dir=packages_dir,
        output_dir=output_dir,
        pkg_name=pkg_name,
        rebuilt_packages=rebuilt_packages,
        manifests=manifests,
        build_dir=build_dir,
        packages_info=packages_info,
    )

    if os.path.isfile(tarball_path) and stale_reason is None:
        print(f"{prefix}Compiling... skipped")
        install_package(tarball_path, prefix)
        return True

    if stale_reason is not None:
        print(f"{prefix}Stale ({stale_reason}), recompiling...")
        if os.path.lexists(tarball_path):
            os.unlink(tarball_path)


    print(f"{prefix}Compiling {pkg_name}-{pkg_version} (group: {pkg_group})...")

    ws = os.path.join(build_dir, f"workspace/{pkg_name}-{pkg_version}")
    src_dir = f"{ws}/src"
    dest_dir = f"{ws}/dest"
    
    if os.path.exists(ws) and not keep_sandbox:
        shutil.rmtree(ws)
    os.makedirs(src_dir, exist_ok=True)
    os.makedirs(dest_dir, exist_ok=True)
    
    print(f"{prefix}Fetching sources...")
    for source in manifest.sources:
        if source.url:
            algo = source.checksum.algorithm if source.checksum else None
            val = source.checksum.value if source.checksum else None
            from fstools.common import load_config
            config = load_config()
            skip_ssl = pkg_name in config.skip_ssl_packages
            fetch_source_url(source.url, src_dir, algo, val, prefix, skip_ssl=skip_ssl)
        elif source.file:
            src_file_path = os.path.join(pkg_dir, source.file)
            if not os.path.exists(src_file_path):
                raise Exception(f"Local source file not found at {src_file_path}")
            print(f"{prefix}  Copying local file: {source.file}")
            shutil.copy(src_file_path, os.path.join(src_dir, source.file))
        elif source.git:
            git_url = source.git
            ref = source.ref
            print(f"{prefix}  Cloning git repo: {git_url} (ref: {ref})")
            subprocess.run(["git", "clone", "--depth=1", git_url, os.path.join(src_dir, pkg_name)], check=True)
            if ref != "HEAD":
                subprocess.run(["git", "-C", os.path.join(src_dir, pkg_name), "checkout", ref], check=True)

    shutil.copy(os.path.join(pkg_dir, "package.justfile"), os.path.join(ws, "package.justfile"))

    build_env = os.environ.copy()
    build_env["PKG_NAME"] = pkg_name
    build_env["PKG_VERSION"] = pkg_version
    build_env["PKG_DESCRIPTION"] = pkg_description
    build_env["PKG_DEPENDENCIES"] = pkg_dependencies
    build_env["PKG_GROUP"] = pkg_group
    # Never leak DESTDIR into the `build` phase — tools like `cmake --install`
    # inside Cargo `build.rs` (e.g. libz-ng-sys) redirect artifacts into $DESTDIR.
    build_env.pop("DESTDIR", None)

    for k, v in manifest.build.environment.items():
        build_env[k] = str(v)

    package_env = build_env.copy()
    package_env["DESTDIR"] = dest_dir

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    logs_dir = os.path.join(build_dir, "logs")
    os.makedirs(logs_dir, exist_ok=True)
    log_path = os.path.join(logs_dir, f"{pkg_name}-{ts}.log")
    print(f"{prefix}Logging build output to {log_path}")

    build_success = False
    try:
        with open(log_path, "w", encoding="utf-8") as log_file:
            print(f"{prefix}Running: just build")
            subprocess.run(
                ["just", "-f", os.path.join(ws, "package.justfile"), "-d", src_dir, "build"], 
                env=build_env, 
                stdout=log_file,
                stderr=subprocess.STDOUT,
                check=True
            )
            print(f"{prefix}Running: just package")
            subprocess.run(
                ["just", "-f", os.path.join(ws, "package.justfile"), "-d", src_dir, "package"], 
                env=package_env, 
                stdout=log_file,
                stderr=subprocess.STDOUT,
                check=True
            )
        build_success = True
    except subprocess.CalledProcessError as e:
        print(f"{prefix}Build failed! See log at {log_path}", file=sys.stderr)
        raise e
    finally:
        if build_success and not keep_all_logs:
            try:
                os.remove(log_path)
            except OSError:
                pass

    staging_dir = os.path.join(ws, "staging")
    stage_destdir(dest_dir, staging_dir, manifest_path)

    if manifest.build.strip:
        strip_stats = strip_staging_dir(staging_dir, prefix=prefix)
        if strip_stats.stripped > 0:
            saved_mb = strip_stats.bytes_saved / (1024 * 1024)
            print(
                f"{prefix}Stripped {strip_stats.stripped} ELF file(s) "
                f"(saved {saved_mb:.1f} MiB)"
            )
    else:
        print(f"{prefix}Skipping binary stripping ([build].strip = false)")

    print(f"{prefix}Generating files.toml ledger...")
    ledger_content = generate_files_ledger(staging_dir)
    if ledger_content.strip() == "files = []" and not manifest.package.meta:
        raise RuntimeError(
            f"Package '{pkg_name}' produced 0 payload files in DESTDIR "
            "(set 'meta = true' under [package] if this is intentionally a meta-package)."
        )
    with open(os.path.join(staging_dir, "meta/files.toml"), "w", encoding="utf-8") as f:
        f.write(ledger_content)

    effective_manifests = manifests if manifests is not None else load_all_manifests_safe(packages_dir)
    if pkg_name not in effective_manifests:
        effective_manifests = {**effective_manifests, pkg_name: manifest}
    transitive_deps: Set[str] = set()
    collect_deps(pkg_name, effective_manifests, transitive_deps)
    transitive_deps.discard(pkg_name)

    pkg_info_map = packages_info if packages_info is not None else load_packages_info(build_dir)
    deps_hashes = collect_deps_hashes(
        pkg_name, transitive_deps, output_dir, effective_manifests, pkg_info_map
    )
    recipe_sha = compute_recipe_sha256(pkg_dir, manifest)
    src_commit = detect_clean_git_commit(packages_dir, pkg_name)
    build_toml = format_build_provenance_toml(
        pkg_name=pkg_name,
        version=pkg_version,
        recipe_sha256=recipe_sha,
        deps_hashes=deps_hashes,
        src_commit=src_commit,
    )
    with open(os.path.join(staging_dir, "meta/build.toml"), "w", encoding="utf-8") as f:
        f.write(build_toml)

    os.makedirs(output_dir, exist_ok=True)
    if os.path.lexists(tarball_path):
        os.unlink(tarball_path)
    print(f"{prefix}Creating tarball: {tarball_name}")
    create_package_tarball(staging_dir, tarball_path)

    record_package_build(
        build_dir=build_dir,
        pkg_name=pkg_name,
        version=pkg_version,
        tarball_path=tarball_path,
        pkg_dir=pkg_dir,
        manifest=manifest,
        transitive_deps=transitive_deps,
        output_dir=output_dir,
        manifests=effective_manifests,
        packages_info=packages_info,
    )

    install_package(tarball_path, prefix)

    if not keep_sandbox:
        shutil.rmtree(ws)
    if rebuilt_packages is not None:
        rebuilt_packages.add(pkg_name)
    print(f"{prefix}Compiling... done")
    return True

# ==============================================================================
# CLI Commands Definition
# ==============================================================================

@click.group(name="pkg")
def pkg_group():
    """Freeside Package Manager (fspack) subcommands."""
    pass


@pkg_group.command(name="init-meta")
@click.option("--force", is_flag=True, help="Index all existing tarballs even if mtime-stale")
@click.pass_context
def init_meta_cmd(ctx, force):
    """Populate build/meta/packages-info.toml from existing compiled tarballs."""
    cfg = ctx.obj["CONFIG"]
    try:
        res = init_packages_info(cfg.packages_dir, cfg.build_dir, cfg.output_dir, force=force)
        click.echo(
            f"packages-info.toml updated: "
            f"{len(res['indexed'])} indexed, "
            f"{len(res['already_tracked'])} already tracked, "
            f"{len(res['skipped_stale'])} skipped (mtime-stale), "
            f"{len(res['missing'])} missing."
        )
        for pkg_name, reason in res["skipped_stale"]:
            click.secho(f"  skipped (stale): {pkg_name} ({reason})", fg="yellow")
    except Exception as e:
        click.secho(f"Error: {e}", err=True, fg="red")
        sys.exit(1)


def resolve_stale_packages(
    packages_dir: str,
    build_dir: str,
    output_dir: str,
) -> Tuple[List[str], List[Tuple[str, str]]]:
    """Resolve all stale and missing packages, packages depending on them, and their sandbox deps."""
    manifests = load_all_manifests(packages_dir)
    packages_info = load_packages_info(build_dir)
    ordered_all = _toposort_packages(set(manifests.keys()), manifests)

    rebuilt_sim: Set[str] = set()
    stale_targets: List[Tuple[str, str]] = []

    for pkg_name in ordered_all:
        manifest = manifests[pkg_name]
        tarball_name = f"{pkg_name}-{manifest.package.version}-1.tar.gz"
        tarball_path = os.path.join(output_dir, tarball_name)
        if not os.path.isfile(tarball_path):
            stale_targets.append((pkg_name, f"missing tarball {tarball_name}"))
            rebuilt_sim.add(pkg_name)
            continue

        reason = check_package_staleness(
            tarball_path=tarball_path,
            pkg_dir=os.path.join(packages_dir, pkg_name),
            manifest=manifest,
            packages_dir=packages_dir,
            output_dir=output_dir,
            pkg_name=pkg_name,
            rebuilt_packages=rebuilt_sim,
            manifests=manifests,
            build_dir=build_dir,
            packages_info=packages_info,
        )
        if reason is not None:
            stale_targets.append((pkg_name, reason))
            rebuilt_sim.add(pkg_name)

    if not stale_targets:
        return [], []

    all_needed: Set[str] = set()
    for pkg_name, _ in stale_targets:
        collect_deps(pkg_name, manifests, all_needed)

    ordered_to_run = _toposort_packages(all_needed, manifests)
    return ordered_to_run, stale_targets


@pkg_group.command(name="resolve")
@click.option("--pkg", help="Resolve dependencies for a single package")
@click.option("--group", help="Resolve dependencies for a package group")
@click.option("--dependents", help="Resolve all packages that depend on a given package")
@click.option("--stale", is_flag=True, help="Resolve stale/missing packages and their dependents")
@click.argument("groups", nargs=-1)
@click.pass_context
def resolve_cmd(ctx, pkg, group, dependents, stale, groups):
    """Resolve topologically sorted package order."""
    cfg = ctx.obj["CONFIG"]
    try:
        if pkg:
            ordered = resolve_package_dependencies(pkg, cfg.packages_dir)
        elif group:
            ordered = resolve_group_dependencies(group, cfg.packages_dir)
        elif dependents:
            ordered = resolve_reverse_dependencies(dependents, cfg.packages_dir)
        elif stale:
            ordered, _ = resolve_stale_packages(cfg.packages_dir, cfg.build_dir, cfg.output_dir)
        elif groups:
            ordered = resolve_dependencies(set(groups), cfg.packages_dir)
        else:
            raise click.UsageError("Specify --pkg <pkg_name>, --group <group_name>, --dependents <pkg_name>, --stale, or positional group names")
        for p in ordered:
            click.echo(p)
    except Exception as e:
        click.secho(f"Error: {e}", err=True, fg="red")
        sys.exit(1)


@pkg_group.command(name="convert")
@click.argument("pkgname")
def convert_cmd(pkgname):
    """Convert an Arch Linux PKGBUILD to Freeside format."""
    pkgname = pkgname.strip()
    url = f"https://gitlab.archlinux.org/archlinux/packaging/packages/{pkgname}/-/raw/main/PKGBUILD"
    try:
        print(f"Fetching PKGBUILD from {url}...")
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req) as response:
            if response.status != 200:
                raise Exception(f"Unable to retrieve PKGBUILD. [HTTP Status Code: {response.status}]")
            pkgbuild_content = response.read().decode('utf-8')
            
        os.makedirs(pkgname, exist_ok=True)
        print(f"Created directory: ./{pkgname}/")
        
        with open(os.path.join(pkgname, "PKGBUILD"), 'w', encoding='utf-8') as f:
            f.write(pkgbuild_content)
        
        # Parse logic
        from fstools.pkg_parser import generate_freeside_package
        manifest, justfile, pkgver, source_url, checksum = generate_freeside_package(pkgbuild_content)
        with open(os.path.join(pkgname, "package.manifest"), 'w', encoding='utf-8') as f:
            f.write(manifest)
        with open(os.path.join(pkgname, "package.justfile"), 'w', encoding='utf-8') as f:
            f.write(justfile)
            
        create_readme_file(pkgname, pkgname, pkgver, url, source_url, checksum)
        click.echo("Conversion successful!")
    except Exception as e:
        click.secho(f"Error: {e}", err=True, fg="red")
        sys.exit(1)


def _build_ordered_packages(
    ordered_packages: List[str],
    cfg: FstoolsConfig,
    keep_all_logs: bool,
    keep_sandbox: bool,
) -> None:
    """Build a topologically ordered list of packages, tracking rebuilt packages for staleness checks."""
    manifests = load_all_manifests(cfg.packages_dir)
    packages_info = load_packages_info(cfg.build_dir)
    rebuilt_packages: Set[str] = set()
    total = len(ordered_packages)
    for idx, p in enumerate(ordered_packages, 1):
        build_package_impl(
            p,
            cfg.packages_dir,
            cfg.build_dir,
            cfg.output_dir,
            keep_all_logs=keep_all_logs,
            keep_sandbox=keep_sandbox,
            current_idx=idx,
            total_count=total,
            rebuilt_packages=rebuilt_packages,
            manifests=manifests,
            packages_info=packages_info,
        )


@pkg_group.command(name="build")
@click.option("--pkg", help="Build a single package")
@click.option("--group", help="Build a package group")
@click.option("--dependents", help="Build all packages that depend on a given package")
@click.option("--stale", is_flag=True, help="Build all stale/missing packages and their dependents")
@click.option("--with-deps", is_flag=True, help="Build package dependencies too")
@click.option("--keep-all-logs", is_flag=True, help="Keep build log files even on success")
@click.option("--keep-sandbox", is_flag=True, help="Keep the build sandbox and workspace directories")
@click.pass_context
def build_cmd(ctx, pkg, group, dependents, stale, with_deps, keep_all_logs, keep_sandbox):
    """Build package(s) as root, it should run inside the container sandbox."""
    if os.getuid() != 0:
        click.secho("Error: build command must be run with root/sudo privileges.", err=True, fg="red")
        sys.exit(1)

    selected = sum(bool(x) for x in (pkg, group, dependents, stale))
    if selected > 1:
        click.secho("Error: Specify only one of --pkg, --group, --dependents, or --stale", err=True, fg="red")
        sys.exit(1)

    if (group or dependents or stale) and with_deps:
        click.secho("Error: --with-deps is only supported with --pkg", err=True, fg="red")
        sys.exit(1)

    cfg = ctx.obj["CONFIG"]

    if pkg:
        try:
            if with_deps:
                print(f"Resolving build order for package: {pkg} and its dependencies...")
                ordered_packages = resolve_package_dependencies(pkg, cfg.packages_dir)
                print(f"Found {len(ordered_packages)} packages to build: {ordered_packages}")
                _build_ordered_packages(ordered_packages, cfg, keep_all_logs, keep_sandbox)
                print(f"\nBuild Complete for: {pkg} and dependencies ✓")
            else:
                manifests = load_all_manifests(cfg.packages_dir)
                packages_info = load_packages_info(cfg.build_dir)
                build_package_impl(
                    pkg,
                    cfg.packages_dir,
                    cfg.build_dir,
                    cfg.output_dir,
                    keep_all_logs=keep_all_logs,
                    keep_sandbox=keep_sandbox,
                    current_idx=1,
                    total_count=1,
                    manifests=manifests,
                    packages_info=packages_info,
                )
        except Exception as e:
            click.secho(f"Build Failed: {e}", err=True, fg="red")
            sys.exit(1)
    elif group:
        try:
            print(f"Resolving build order for group: {group}...")
            ordered_packages = resolve_dependencies({group}, cfg.packages_dir)
            print(f"Found {len(ordered_packages)} packages in group: {ordered_packages}")
            _build_ordered_packages(ordered_packages, cfg, keep_all_logs, keep_sandbox)
            print(f"\nGroup Build Complete for: {group} ✓")
        except Exception as e:
            click.secho(f"Group Build Failed: {e}", err=True, fg="red")
            sys.exit(1)
    elif dependents:
        try:
            print(f"Resolving reverse dependencies for package: {dependents}...")
            ordered_packages = resolve_reverse_dependencies(dependents, cfg.packages_dir)
            if not ordered_packages:
                print(f"No packages depend on '{dependents}'.")
                return
            print(f"Found {len(ordered_packages)} dependent package(s) to build: {ordered_packages}")
            _build_ordered_packages(ordered_packages, cfg, keep_all_logs, keep_sandbox)
            print(f"\nDependents Build Complete for: {dependents} ✓")
        except Exception as e:
            click.secho(f"Dependents Build Failed: {e}", err=True, fg="red")
            sys.exit(1)
    elif stale:
        try:
            print("Resolving stale/missing packages and their dependents...")
            ordered_packages, stale_targets = resolve_stale_packages(
                cfg.packages_dir, cfg.build_dir, cfg.output_dir
            )
            if not stale_targets:
                print("All packages are up-to-date. Nothing to build.")
                return
            print(f"Found {len(stale_targets)} stale/missing package(s) to build:")
            for stale_pkg, reason in stale_targets:
                print(f"  - {stale_pkg}: {reason}")
            print(f"Sandbox build order ({len(ordered_packages)} package(s)): {ordered_packages}")
            _build_ordered_packages(ordered_packages, cfg, keep_all_logs, keep_sandbox)
            print("\nStale Packages Build Complete ✓")
        except Exception as e:
            click.secho(f"Stale Build Failed: {e}", err=True, fg="red")
            sys.exit(1)
    else:
        click.secho("Error: Specify --pkg <pkg_name>, --group <group_name>, --dependents <pkg_name>, or --stale", err=True, fg="red")
        sys.exit(1)


@pkg_group.command(name="info")
@click.argument("pkgname")
@click.option("--simple", is_flag=True, help="Override/supplement global --simple for raw info scripting")
@click.pass_context
def info_cmd(ctx, pkgname, simple):
    """Get metadata info for a package."""
    cfg = ctx.obj["CONFIG"]
    simple_mode = simple or ctx.obj.get("SIMPLE", False)
    pkg_dir = os.path.join(cfg.packages_dir, pkgname)
    manifest_path = os.path.join(pkg_dir, "package.manifest")
    
    if not os.path.isfile(manifest_path):
        click.secho(f"Error: Manifest not found for package {pkgname}", err=True, fg="red")
        sys.exit(1)
        
    try:
        manifest = load_manifest(manifest_path)
        if simple_mode:
            click.echo(manifest.package.name)
            click.echo(manifest.package.version)
            click.echo(manifest.package.group or "")
            click.echo(pkg_dir)
            click.echo(manifest.package.description)
            click.echo(" ".join(manifest.package.dependencies))
            
            for src in manifest.sources:
                src_dict = {}
                if src.url:
                    src_dict["url"] = src.url
                if src.file:
                    src_dict["file"] = src.file
                if src.git:
                    src_dict["git"] = src.git
                if src.ref != "HEAD":
                    src_dict["ref"] = src.ref
                if src.checksum:
                    src_dict["checksum"] = {
                        "algorithm": src.checksum.algorithm,
                        "value": src.checksum.value
                    }
                click.echo("SOURCE:" + json.dumps(src_dict))
                
            for k, v in manifest.build.environment.items():
                click.echo(f"ENV:{k}={v}")
        else:
            click.echo(f"Package:      {manifest.package.name}")
            click.echo(f"Version:      {manifest.package.version}")
            click.echo(f"Group:        {manifest.package.group or 'None'}")
            click.echo(f"Path:         {pkg_dir}")
            click.echo(f"Description:  {manifest.package.description}")
            click.echo(f"Dependencies: {', '.join(manifest.package.dependencies) if manifest.package.dependencies else 'None'}")
            
            if manifest.sources:
                click.echo("\nSources:")
                for src in manifest.sources:
                    if src.url:
                        checksum_str = f" [{src.checksum.algorithm}: {src.checksum.value}]" if src.checksum else ""
                        click.echo(f"  - {src.url}{checksum_str}")
                    elif src.file:
                        click.echo(f"  - Local File: {src.file}")
                    elif src.git:
                        click.echo(f"  - Git Repo: {src.git} (ref: {src.ref})")
            
            env_vars = {}
            env_vars["PKG_NAME"] = manifest.package.name
            env_vars["PKG_VERSION"] = manifest.package.version
            env_vars["PKG_DESCRIPTION"] = manifest.package.description
            env_vars["PKG_GROUP"] = manifest.package.group or ""
            env_vars["PKG_DEPENDENCIES"] = " ".join(manifest.package.dependencies)
            
            for k, v in manifest.build.environment.items():
                env_vars[k] = str(v)
                
            if env_vars:
                click.echo("\nEnvironment Variables:")
                for k, v in sorted(env_vars.items()):
                    click.echo(f"  - {k} = {v}")
    except Exception as e:
        click.secho(f"Error: {e}", err=True, fg="red")
        sys.exit(1)


@pkg_group.command(name="create")
@click.argument("pkgname")
@click.option("--version", default="1.0.0", help="Version of the package (default: 1.0.0)")
@click.option("--description", default="", help="Description of the package")
@click.option("--group", default="extra", help="Group of the package (default: extra)")
@click.pass_context
def create_cmd(ctx, pkgname, version, description, group):
    """Create a new package skeleton."""
    cfg = ctx.obj["CONFIG"]
    pkg_dir = os.path.join(cfg.packages_dir, pkgname)
    
    if os.path.exists(pkg_dir):
        click.secho(f"Error: Directory for package '{pkgname}' already exists at {pkg_dir}.", err=True, fg="red")
        sys.exit(1)
        
    try:
        os.makedirs(pkg_dir)
        
        manifest_path = os.path.join(pkg_dir, "package.manifest")
        manifest_content = textwrap.dedent(f"""\
            [package]
            name = "{pkgname}"
            version = "{version}"
            description = "{description or f"Template package description for {pkgname}"}"
            dependencies = []
            group = "{group}"

            [[sources]]
            url = "https://example.com/{pkgname}-{version}.tar.gz"
            checksum = {{ algorithm = "sha256", value = "" }}

            [build]
            dependencies = []

            [build.environment]
            CONFIGURE_ARGS = "--prefix=/usr"
        """)
        with open(manifest_path, "w", encoding="utf-8") as f:
            f.write(manifest_content)
            
        justfile_path = os.path.join(pkg_dir, "package.justfile")
        justfile_content = textwrap.dedent("""\
            build:
                tar -xf $PKG_NAME-$PKG_VERSION.tar.gz
                cd $PKG_NAME-$PKG_VERSION && ./configure $CONFIGURE_ARGS && make -j$(nproc)

            package:
                cd $PKG_NAME-$PKG_VERSION && make DESTDIR="$DESTDIR" install
                find "$DESTDIR" -type d -exec chmod 755 {} +
                if [ -d "$DESTDIR/usr/lib" ]; then find "$DESTDIR/usr/lib" -name "*.so*" -exec chmod 755 {} + || true; fi
        """)
        with open(justfile_path, "w", encoding="utf-8") as f:
            f.write(justfile_content)
            
        create_readme_file(pkg_dir, pkgname, version, "None", f"https://example.com/{pkgname}-{version}.tar.gz", "")
            
        click.echo(f"Successfully created package skeleton for '{pkgname}' at {pkg_dir} ✓")
    except Exception as e:
        click.secho(f"Error creating package skeleton: {e}", err=True, fg="red")
        sys.exit(1)


_PKG_TARBALL_RE = re.compile(
    r"^([a-z0-9][a-z0-9._+-]*?)-(\d[0-9a-zA-Z._+-]*)-(\d+)\.tar\.gz$"
)


def parse_pkg_tarball_name(filename: str) -> Optional[Tuple[str, str, str]]:
    """Parse `<pkg>-<ver>-<rel>.tar.gz` into `(name, version, release)` or None."""
    m = _PKG_TARBALL_RE.match(filename)
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3)


def scan_built_tarballs(output_dir: str) -> Dict[str, Dict[str, object]]:
    """Scan built `.tar.gz` artifacts in `output_dir`, keeping the newest per package."""
    built: Dict[str, Dict[str, object]] = {}
    if not os.path.isdir(output_dir):
        return built
    for entry_name in os.listdir(output_dir):
        if not entry_name.endswith(".tar.gz"):
            continue
        parsed = parse_pkg_tarball_name(entry_name)
        if parsed is None:
            continue
        full_path = os.path.join(output_dir, entry_name)
        if not os.path.isfile(full_path):
            continue
        pkg_name, version, release = parsed
        try:
            st = os.stat(full_path)
            mtime = st.st_mtime
            size_bytes = st.st_size
        except OSError:
            mtime = 0.0
            size_bytes = 0
        prev = built.get(pkg_name)
        if prev is not None and float(prev["mtime"]) >= mtime:
            continue
        from datetime import timezone as _tz

        built_at = (
            datetime.fromtimestamp(mtime, tz=_tz.utc).isoformat(timespec="seconds")
            if mtime > 0
            else ""
        )
        built[pkg_name] = {
            "version": version,
            "release": release,
            "filename": entry_name,
            "size_bytes": size_bytes,
            "mtime": mtime,
            "built_at": built_at,
        }
    return built


def _pkg_dir_modified_iso(pkg_dir: str, manifest_path: str) -> str:
    """Return latest UTC ISO-8601 mtime among files in `pkg_dir`."""
    from datetime import timezone as _tz

    latest_mtime = 0.0
    if os.path.isdir(pkg_dir):
        for root, _dirs, files in os.walk(pkg_dir):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    latest_mtime = max(latest_mtime, os.stat(fpath).st_mtime)
                except OSError:
                    continue
    if latest_mtime <= 0:
        try:
            latest_mtime = os.stat(manifest_path).st_mtime
        except OSError:
            return ""
    return datetime.fromtimestamp(latest_mtime, tz=_tz.utc).isoformat(timespec="seconds")


def build_package_inventory(
    packages_dir: str,
    output_dir: str,
    *,
    group: Optional[str] = None,
) -> Dict[str, object]:
    """Return structured package manifests merged with built tarball metadata."""
    manifests = load_all_manifests_safe(packages_dir)
    built_map = scan_built_tarballs(output_dir)
    packages: List[Dict[str, object]] = []
    groups_set: Set[str] = set()

    for name in sorted(manifests.keys()):
        m = manifests[name]
        pkg = m.package
        pkg_group = pkg.group or ""
        if pkg_group:
            groups_set.add(pkg_group)
        if group and pkg_group != group:
            continue

        built_info = built_map.get(name)
        is_built = built_info is not None
        built_version = str(built_info["version"]) if built_info else None
        up_to_date = bool(is_built and pkg.version and built_version == pkg.version)
        if not is_built:
            build_status = "not_built"
        elif up_to_date:
            build_status = "built"
        else:
            build_status = "outdated"

        pkg_dir = os.path.join(packages_dir, name)
        manifest_path = os.path.join(pkg_dir, "package.manifest")
        source_urls = [s.url.strip() for s in m.sources if s.url and s.url.strip()]
        up = m.upstream
        upstream_dict: Dict[str, object] = {}
        if up.github:
            upstream_dict["github"] = up.github
        if up.pypi:
            upstream_dict["pypi"] = up.pypi
        if up.gitlab:
            upstream_dict["gitlab"] = up.gitlab
        if up.anitya_id is not None:
            upstream_dict["anitya_id"] = up.anitya_id
        if up.anitya_project:
            upstream_dict["anitya_project"] = up.anitya_project
        if up.ignore:
            upstream_dict["ignore"] = True

        packages.append(
            {
                "name": pkg.name or name,
                "version": pkg.version,
                "manifest_version": pkg.version,
                "group": pkg_group,
                "description": pkg.description,
                "dependencies": list(pkg.dependencies),
                "source_urls": source_urls,
                "upstream": upstream_dict,
                "modified_at": _pkg_dir_modified_iso(pkg_dir, manifest_path),
                "built": is_built,
                "built_version": built_version,
                "built_release": built_info["release"] if built_info else None,
                "built_filename": built_info["filename"] if built_info else None,
                "built_size_bytes": built_info["size_bytes"] if built_info else 0,
                "built_at": built_info["built_at"] if built_info else "",
                "up_to_date": up_to_date,
                "build_status": build_status,
            }
        )

    built_count = sum(1 for p in packages if p["build_status"] == "built")
    outdated_count = sum(1 for p in packages if p["build_status"] == "outdated")
    not_built_count = sum(1 for p in packages if p["build_status"] == "not_built")

    return {
        "packages": packages,
        "groups": sorted(groups_set),
        "packages_dir": packages_dir,
        "output_dir": output_dir,
        "summary": {
            "total": len(packages),
            "built": built_count,
            "outdated": outdated_count,
            "not_built": not_built_count,
        },
    }


@pkg_group.command(name="list")
@click.option("--group", help="List all packages in a given group")
@click.option("--groups", is_flag=True, help="List only the names of the groups")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON inventory (manifests + built artifacts).")
@click.pass_context
def list_cmd(ctx, group, groups, as_json):
    """List package groups and packages."""
    cfg = ctx.obj["CONFIG"]
    try:
        if as_json:
            if groups:
                manifests = load_all_manifests_safe(cfg.packages_dir)
                g_names = sorted({m.package.group for m in manifests.values() if m.package.group})
                click.echo(json.dumps({"groups": g_names}, indent=2))
                return
            inv = build_package_inventory(cfg.packages_dir, cfg.output_dir, group=group)
            if group and not inv["packages"] and group not in inv["groups"]:
                click.secho(f"Error: Group '{group}' not found", err=True, fg="red")
                sys.exit(1)
            click.echo(json.dumps(inv, indent=2))
            return

        manifests = load_all_manifests(cfg.packages_dir)
        
        g_map = {}
        for name, manifest in manifests.items():
            g = manifest.package.group
            if g:
                g_map.setdefault(g, []).append(name)
        
        if group:
            if group not in g_map:
                click.secho(f"Error: Group '{group}' not found", err=True, fg="red")
                sys.exit(1)
            for p in sorted(g_map[group]):
                version = manifests[p].package.version
                click.echo(f"{p:<25} ({version})")
        elif groups:
            for g in sorted(g_map.keys()):
                click.echo(g)
        else:
            for g in sorted(g_map.keys()):
                click.echo(f"{g}:")
                for p in sorted(g_map[g]):
                    version = manifests[p].package.version
                    click.echo(f"  {p:<25} ({version})")
    except Exception as e:
        click.secho(f"Error: {e}", err=True, fg="red")
        sys.exit(1)


@pkg_group.command(name="verify")
@click.argument("pkgname", required=False)
@click.option("--all", is_flag=True, help="Verify all packages in the repository")
@click.pass_context
def verify_cmd(ctx, pkgname, all):
    """Verify package validity."""
    if pkgname and all:
        click.secho("Error: Cannot specify both a package name and --all", err=True, fg="red")
        sys.exit(1)
    if not pkgname and not all:
        click.secho("Error: Specify either a package name or --all", err=True, fg="red")
        sys.exit(1)
        
    cfg = ctx.obj["CONFIG"]
    
    if all:
        pkg_names = []
        if os.path.isdir(cfg.packages_dir):
            for entry in sorted(os.listdir(cfg.packages_dir)):
                if os.path.isdir(os.path.join(cfg.packages_dir, entry)) and not entry.startswith("."):
                    pkg_names.append(entry)
        if not pkg_names:
            click.secho("No packages found to verify.", err=True, fg="red")
            sys.exit(0)
    else:
        pkg_names = [pkgname]
        
    manifests = load_all_manifests_safe(cfg.packages_dir)
    
    all_pkg_dirs = set()
    if os.path.isdir(cfg.packages_dir):
        for entry in os.listdir(cfg.packages_dir):
            if os.path.isdir(os.path.join(cfg.packages_dir, entry)) and not entry.startswith("."):
                all_pkg_dirs.add(entry)
                
    invalid_packages = 0
    total_packages = len(pkg_names)
    
    for p in pkg_names:
        errors = verify_package(p, all_pkg_dirs, manifests, cfg.packages_dir)
        if errors:
            invalid_packages += 1
            click.echo(f"✗ [{p}] Package is invalid:")
            for err in errors:
                click.echo(f"  - {err}")
        else:
            click.echo(f"✓ [{p}] Package is valid.")
            
    if invalid_packages > 0:
        click.secho(f"\nVerification failed: {invalid_packages}/{total_packages} package(s) are invalid.", err=True, fg="red")
        sys.exit(1)
    else:
        click.echo(f"\nVerification successful: {total_packages}/{total_packages} package(s) are valid.")
        sys.exit(0)


# ==============================================================================
# Operational Logic & CLI: CHECKSUM / LOGS / AUDIT
# ==============================================================================

_LOG_ERROR_PATTERNS = (
    re.compile(r"(?i)\berror:"),
    re.compile(r"(?i)fatal error:"),
    re.compile(r"(?i)undefined reference"),
    re.compile(r"(?i)CMake Error"),
    re.compile(r"(?i)configure: error:"),
    re.compile(r"(?i)collect2: error:"),
    re.compile(r"(?i)cannot find -l"),
)


def extract_log_diagnostics(log_content: str, tail: int = 120) -> str:
    """Extracts compiler/linker error context and trailing lines from a build log."""
    lines = log_content.splitlines()
    matched_sections: List[str] = []
    seen_lines: Set[int] = set()

    for idx, line in enumerate(lines):
        if any(pat.search(line) for pat in _LOG_ERROR_PATTERNS):
            start = max(0, idx - 2)
            end = min(len(lines), idx + 3)
            matched_sections.append(f"--- Context around line {idx + 1} ---")
            for j in range(start, end):
                if j not in seen_lines:
                    prefix = ">> " if j == idx else "   "
                    matched_sections.append(f"{prefix}{j + 1}: {lines[j]}")
                    seen_lines.add(j)

    tail_lines = lines[-tail:] if tail > 0 else []
    out_parts: List[str] = []
    if matched_sections:
        out_parts.append("=== Extracted Error Signatures ===")
        out_parts.extend(matched_sections)
    if tail_lines:
        out_parts.append(f"=== Last {len(tail_lines)} Lines ===")
        out_parts.extend(tail_lines)
    return "\n".join(out_parts)


from fstools.audit import audit_packages  # noqa: E402, F401


@pkg_group.command(name="checksum")
@click.argument("target")
@click.option("--insecure", is_flag=True, help="Skip SSL verification for remote downloads.")
def checksum_cmd(target: str, insecure: bool):
    """Fetch a source URL (or inspect a local file) and print its SHA256 checksum."""
    try:
        if os.path.isfile(target):
            click.echo(compute_sha256(target))
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            dest_path = os.path.join(tmpdir, "artifact")
            if insecure:
                ctx = ssl._create_unverified_context()
                with urllib.request.urlopen(target, context=ctx) as resp, open(dest_path, "wb") as out_f:
                    shutil.copyfileobj(resp, out_f)
            else:
                with urllib.request.urlopen(target) as resp, open(dest_path, "wb") as out_f:
                    shutil.copyfileobj(resp, out_f)
            click.echo(compute_sha256(dest_path))
    except Exception as e:
        click.secho(f"Error computing checksum for '{target}': {e}", err=True, fg="red")
        sys.exit(1)


@pkg_group.command(name="logs")
@click.argument("pkgname")
@click.option("--tail", default=120, show_default=True, type=int, help="Number of trailing log lines to display.")
@click.pass_context
def logs_cmd(ctx, pkgname: str, tail: int):
    """Display extracted compiler errors and tail output from the latest build log."""
    cfg = ctx.obj["CONFIG"]
    pattern = os.path.join(cfg.build_dir, "logs", f"{pkgname}-*.log")
    log_files = sorted(glob.glob(pattern), key=os.path.getmtime, reverse=True)
    if not log_files:
        legacy_pattern = os.path.join(cfg.build_dir, f"{pkgname}-*.log")
        log_files = sorted(glob.glob(legacy_pattern), key=os.path.getmtime, reverse=True)
    if not log_files:
        click.secho(f"No build logs found for package '{pkgname}' in {cfg.build_dir}.", err=True, fg="red")
        sys.exit(1)

    latest = log_files[0]
    try:
        with open(latest, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
        click.echo(f"Log file: {latest}")
        click.echo(extract_log_diagnostics(content, tail=tail))
    except Exception as e:
        click.secho(f"Failed to read log '{latest}': {e}", err=True, fg="red")
        sys.exit(1)


@pkg_group.command(name="audit")
@click.argument("pkgnames", nargs=-1)
@click.option("--group", default=None, help="Audit all packages in a specific group (e.g. base).")
@click.option("--all", "all_pkgs", is_flag=True, help="Audit all packages in the repository.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON output.")
@click.option(
    "--min-severity",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    default="low",
    show_default=True,
    help="Minimum CVE severity to report.",
)
@click.option("--only-fixed", is_flag=True, help="Only report CVEs that have a known fixed version.")
@click.option("--ignore", "ignored_pkgs", multiple=True, help="Package name to ignore (repeatable).")
@click.pass_context
def audit_cmd(
    ctx,
    pkgnames: Tuple[str, ...],
    group: Optional[str],
    all_pkgs: bool,
    as_json: bool,
    min_severity: str,
    only_fixed: bool,
    ignored_pkgs: Tuple[str, ...],
):
    """Audit package manifests for CVEs (via Grype SBOM) and missing checksums."""
    if pkgnames and all_pkgs:
        click.secho("Error: Cannot specify both package name(s) and --all", err=True, fg="red")
        sys.exit(1)
    if not pkgnames and not group:
        all_pkgs = True

    cfg = ctx.obj["CONFIG"]
    manifests = load_all_manifests_safe(cfg.packages_dir)
    if pkgnames:
        wanted = [p.strip() for p in pkgnames if p.strip()]
        targets = [name for name in wanted if name in manifests]
    elif group:
        targets = sorted(name for name, m in manifests.items() if m.package.group == group)
    else:
        targets = sorted(manifests.keys())

    if not targets:
        click.secho(f"No matching packages found to audit in {cfg.packages_dir}.", err=True, fg="red")
        sys.exit(1)

    try:
        report = audit_packages(
            manifests,
            targets,
            sbom_builder=generate_sbom,
            min_severity=min_severity,
            only_fixed=only_fixed,
            ignored_packages=ignored_pkgs,
        )
    except Exception as exc:
        click.secho(f"Audit failed: {exc}", err=True, fg="red")
        sys.exit(1)

    if as_json:
        click.echo(json.dumps(report, indent=2))
        return

    pkgs_out = report["packages"]
    clean_count = sum(1 for r in pkgs_out if r["audit_status"] == "clean")
    click.echo(
        f"Audit summary: {report['scanned_count']}/{report['total_components']} scanned "
        f"({report['vulnerable_count']} vulnerable, {clean_count} clean, "
        f"{report['skipped_count']} skipped, {report['unscanned_count']} unscanned)"
    )
    order = {"vulnerable": 0, "unscanned": 1, "clean": 2, "skipped": 3}
    for r in sorted(pkgs_out, key=lambda item: (order.get(str(item["audit_status"]), 9), str(item["package"]))):
        st = r["audit_status"]
        warn = " [MISSING_CHECKSUM]" if r["missing_checksum"] else ""
        if st == "vulnerable":
            findings = r["findings"]
            preview = []
            for f in findings[:5]:
                fix = f", fix: {f['fixed_version']}" if f.get("fixed_version") else ""
                preview.append(f"{f['cve_id']} ({f['severity']}{fix})")
            extra = f" (+{len(findings) - 5} more)" if len(findings) > 5 else ""
            click.echo(f"✗ {r['package']} ({r['version']}): {len(findings)} CVE(s) — {', '.join(preview)}{extra}{warn}")
        elif st == "unscanned":
            click.echo(f"? {r['package']} ({r['version']}): unscanned (missing [security].cpe or supported purl){warn}")
        elif st == "skipped":
            click.echo(f"- {r['package']} ({r['version']}): skipped{warn}")
        else:
            click.echo(f"✓ {r['package']} ({r['version']}): 0 known CVEs{warn}")


# ==============================================================================
# Operational Logic & CLI: CHECK-UPDATES
# ==============================================================================

from fstools.upstream import (  # noqa: E402, F401
    check_package_updates,
    check_single_package_update as _check_single_package_update,
    is_newer_version,
    is_prerelease,
    is_valid_version,
    normalize_version,
    parse_version_key,
)


def parse_version_tuple(ver: str) -> tuple:
    """Backward-compatible wrapper around `parse_version_key`."""
    return parse_version_key(ver)


@pkg_group.command(name="check-updates")
@click.argument("pkgnames", nargs=-1)
@click.option("--group", default=None, help="Check all packages in a specific group (e.g. base).")
@click.option("--all", "all_pkgs", is_flag=True, help="Check all packages in the repository.")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON output.")
@click.option("--timeout", default=10, show_default=True, type=int, help="Per-request HTTP timeout in seconds.")
@click.option("--workers", default=8, show_default=True, type=int, help="Maximum concurrent HTTP workers.")
@click.option("--include-prereleases", is_flag=True, help="Include alpha/beta/rc/pre versions as update candidates.")
@click.option("--ignore", "ignored_pkgs", multiple=True, help="Package name to mark as ignored (repeatable).")
@click.pass_context
def check_updates_cmd(
    ctx,
    pkgnames: Tuple[str, ...],
    group: Optional[str],
    all_pkgs: bool,
    as_json: bool,
    timeout: int,
    workers: int,
    include_prereleases: bool,
    ignored_pkgs: Tuple[str, ...],
):
    """Check upstream versions in parallel for package(s), a group, or all packages."""
    cfg = ctx.obj["CONFIG"]
    manifests = load_all_manifests_safe(cfg.packages_dir)

    if pkgnames:
        wanted = [p.strip() for p in pkgnames if p.strip()]
        targets = [name for name in wanted if name in manifests]
    elif group:
        targets = sorted(
            name for name, m in manifests.items() if m.package.group == group
        )
    else:
        targets = sorted(manifests.keys())

    if not targets:
        click.secho("No matching packages found to check.", err=True, fg="red")
        sys.exit(1)

    results = check_package_updates(
        manifests,
        targets,
        timeout=timeout,
        max_workers=workers,
        include_prereleases=include_prereleases,
        ignored_packages=ignored_pkgs,
    )
    counts = {
        "outdated": sum(1 for r in results if r["status"] == "outdated"),
        "up_to_date": sum(1 for r in results if r["status"] == "up_to_date"),
        "ignored": sum(1 for r in results if r["status"] == "ignored"),
        "local": sum(1 for r in results if r["status"] == "local"),
        "error": sum(1 for r in results if r["status"] == "error"),
        "unknown": sum(1 for r in results if r["status"] == "unknown"),
    }

    if as_json:
        click.echo(json.dumps({"counts": counts, "packages": results}, indent=2))
        return

    click.echo(
        f"Checked {len(results)} package(s): "
        f"{counts['outdated']} outdated, {counts['up_to_date']} up-to-date, "
        f"{counts['ignored']} ignored, {counts['local']} local, "
        f"{counts['error']} error, {counts['unknown']} unknown."
    )
    for r in results:
        st = r["status"]
        pkg = r["package"]
        cur = r["current"]
        lat = r["latest"]
        prov = f"[{r['provider']}] " if r.get("provider") else ""
        url = r["source_url"]
        if st == "outdated":
            click.echo(f"↑ {pkg:<22} {cur} -> {lat}  {prov}({url})")
        elif st == "up_to_date":
            click.echo(f"✓ {pkg:<22} {cur} {prov}(up-to-date)")
        elif st == "ignored":
            click.echo(f"- {pkg:<22} {cur} (ignored)")
        elif st == "local":
            click.echo(f"- {pkg:<22} {cur} (local-only)")
        elif st == "error":
            click.echo(f"! {pkg:<22} {cur} (error: {r['note']})  [{url}]")
        else:
            click.echo(f"? {pkg:<22} {cur} (unknown: {r['note']})  [{url}]")


_SBOM_GITHUB_RE = re.compile(r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+?)(?:\.git|/.*)?$", re.IGNORECASE)
_SBOM_PYPI_RE = re.compile(r"^https?://files\.pythonhosted\.org/packages/.+/([^/]+?)-[^/-]+\.(?:tar\.gz|zip|whl)$", re.IGNORECASE)


def _infer_purl(name: str, manifest: PackageManifest) -> str:
    if manifest.security.purl:
        base = manifest.security.purl
        if "@" in base:
            return base
        return f"{base}@{manifest.package.version}"
    for src in manifest.sources:
        url = (src.url or "").strip()
        if not url:
            continue
        m_pypi = _SBOM_PYPI_RE.match(url)
        if m_pypi:
            return f"pkg:pypi/{m_pypi.group(1)}@{manifest.package.version}"
        m_gh = _SBOM_GITHUB_RE.match(url)
        if m_gh:
            return f"pkg:github/{m_gh.group(1)}/{m_gh.group(2)}@{manifest.package.version}"
    return f"pkg:generic/{name}@{manifest.package.version}"


def _resolve_cpe(manifest: PackageManifest) -> Optional[str]:
    cpe = manifest.security.cpe
    if not cpe:
        return None
    parts = cpe.split(":")
    # cpe:2.3:a:vendor:product:version:...
    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3" and parts[5] in {"*", "-"}:
        parts[5] = re.sub(r"-r\d+$", "", manifest.package.version)
        return ":".join(parts)
    return cpe


def generate_sbom(
    manifests: Dict[str, PackageManifest],
    targets: Optional[List[str]] = None,
) -> Dict[str, object]:
    """Generate a CycloneDX 1.5 JSON SBOM from Freeside package manifests."""
    from datetime import timezone

    selected = sorted(targets) if targets is not None else sorted(manifests.keys())
    components: List[Dict[str, object]] = []
    dependencies: List[Dict[str, object]] = []

    for name in selected:
        m = manifests.get(name)
        if m is None:
            continue
        pkg = m.package
        purl = _infer_purl(name, m)
        comp: Dict[str, object] = {
            "type": "library",
            "bom-ref": name,
            "name": pkg.name or name,
            "version": pkg.version,
            "purl": purl,
        }
        if pkg.description:
            comp["description"] = pkg.description
        cpe = _resolve_cpe(m)
        if cpe:
            comp["cpe"] = cpe

        props: List[Dict[str, str]] = []
        if pkg.group:
            props.append({"name": "freeside:group", "value": pkg.group})
        if m.security.ignore_cves:
            props.append({"name": "freeside:ignore_cves", "value": ",".join(m.security.ignore_cves)})
        if props:
            comp["properties"] = props

        components.append(comp)
        dependencies.append(
            {
                "ref": name,
                "dependsOn": [dep for dep in pkg.dependencies if dep in manifests],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "component": {
                "type": "operating-system",
                "bom-ref": "freeside-os",
                "name": "freeside-os",
            },
        },
        "components": components,
        "dependencies": dependencies,
    }


@pkg_group.command(name="sbom")
@click.argument("pkgname", required=False)
@click.option("--group", default=None, help="Include only packages in a specific group (e.g. base).")
@click.option("--output", "output_path", default=None, type=click.Path(dir_okay=False), help="Write CycloneDX JSON to file instead of stdout.")
@click.pass_context
def sbom_cmd(ctx, pkgname: Optional[str], group: Optional[str], output_path: Optional[str]):
    """Generate a CycloneDX 1.5 JSON SBOM from package manifests (for Trivy/Grype)."""
    cfg = ctx.obj["CONFIG"]
    manifests = load_all_manifests_safe(cfg.packages_dir)

    if pkgname:
        if pkgname not in manifests:
            click.secho(f"Package '{pkgname}' not found.", err=True, fg="red")
            sys.exit(1)
        targets = [pkgname]
    elif group:
        targets = sorted(name for name, m in manifests.items() if m.package.group == group)
    else:
        targets = sorted(manifests.keys())

    if not targets:
        click.secho("No matching packages found for SBOM.", err=True, fg="red")
        sys.exit(1)

    sbom = generate_sbom(manifests, targets=targets)
    payload = json.dumps(sbom, indent=2)
    if output_path:
        out_dir = os.path.dirname(os.path.abspath(output_path))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(payload + "\n")
        click.echo(f"Wrote CycloneDX SBOM ({len(sbom['components'])} components) to {output_path}")
    else:
        click.echo(payload)
