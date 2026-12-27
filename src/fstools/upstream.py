"""Unified deterministic upstream package version checker for Freeside OS.

Supports explicit `[upstream]` manifest overrides, GitHub, PyPI, GitLab,
HTTP directory index scraping (GNU, kernel.org, python.org, dated PEMs),
and Fedora Anitya (`release-monitoring.org`) fallback with URL scoring.
Uses only Python stdlib so `fstools` keeps zero extra runtime dependencies.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlparse

if TYPE_CHECKING:
    from fstools.pkg import PackageManifest

Fetcher = Callable[..., str]

DEFAULT_ANITYA_BASE_URL = "https://release-monitoring.org"
_USER_AGENT = "freeside-fstools/1.1 (+https://github.com/freeside-os)"
_MAX_HTML_BYTES = 512 * 1024
_MAX_JSON_BYTES = 8 * 1024 * 1024

_PRERELEASE_RE = re.compile(
    r"(?:^|[._+-])(alpha|beta|rc|pre|dev|snapshot|nightly|preview|a\d+|b\d+|rc\d+)(?:[._+\d-]|$)",
    re.IGNORECASE,
)
_SEGMENT_RE = re.compile(r"(\d+|[A-Za-z]+)")
_PREFIX_RE = re.compile(r"^(?:release[-_]?|rel[-_]?|version[-_]?|ver[-_]?|[rv]_?(?=\d))", re.IGNORECASE)
_REVISION_RE = re.compile(r"-r\d+$")
_VALID_VERSION_RE = re.compile(r"^\d+(?:[._+-][0-9A-Za-z]+)*$")
_DATE_VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_NON_VERSION_LABELS = frozenset(
    {
        "master",
        "main",
        "latest",
        "head",
        "trunk",
        "edge",
        "nightly",
        "canary",
        "rolling",
        "stable",
        "current",
        "default",
        "tip",
        "dev",
        "snapshot",
        "git",
        "svn",
    }
)

_GITHUB_URL_RE = re.compile(r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+?)(?:\.git|/.*)?$", re.IGNORECASE)
_PYPI_URL_RE = re.compile(
    r"^https?://files\.pythonhosted\.org/packages/.+/([^/]+?)-[^/-]+\.(?:tar\.gz|zip|whl)$",
    re.IGNORECASE,
)
_GITLAB_URL_RE = re.compile(r"^https?://([^/]*gitlab[^/]*)/(.+?)/-/.*$", re.IGNORECASE)
_ARCHIVE_EXT_RE = r"(?:\.tar\.(?:xz|gz|bz2|zst|lz)|\.tgz|\.pem)"

_ANITYA_SCORE_EXACT_URL = 100
_ANITYA_SCORE_GITHUB_MATCH = 80
_ANITYA_SCORE_SAME_HOST = 40
_ANITYA_SCORE_REF_HOST = 30
_ANITYA_SCORE_GNU_BACKEND = 25
_ANITYA_SCORE_REF_BASE = 20

_STATUS_ORDER = {
    "outdated": 0,
    "error": 1,
    "unknown": 2,
    "up_to_date": 3,
    "ignored": 4,
    "local": 5,
}


# ==============================================================================
# Version Normalization & Comparison
# ==============================================================================


def normalize_version(raw: str, package_name: str = "") -> str:
    """Strip common tag/archive/revision prefixes and normalize numeric separators."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return ""
    cleaned = _REVISION_RE.sub("", cleaned).strip()
    if package_name:
        pkg_lower = package_name.lower()
        for sep in ("-", "_"):
            prefix = f"{pkg_lower}{sep}"
            if cleaned.lower().startswith(prefix):
                rest = cleaned[len(prefix) :]
                if rest and (rest[0].isdigit() or rest[0].lower() in {"v", "r"}):
                    cleaned = rest
                    break
    cleaned = _PREFIX_RE.sub("", cleaned).strip()
    if _DATE_VERSION_RE.fullmatch(cleaned):
        cleaned = cleaned.replace("-", ".")
    elif "_" in cleaned and re.fullmatch(r"\d+(?:_\d+)+", cleaned):
        cleaned = cleaned.replace("_", ".")
    return cleaned


def is_valid_version(raw: str, package_name: str = "") -> bool:
    """Return True only if `raw` normalizes to a real version starting with a digit."""
    norm = normalize_version(raw, package_name=package_name)
    if not norm:
        return False
    if norm.lower() in _NON_VERSION_LABELS:
        return False
    return bool(_VALID_VERSION_RE.match(norm))


def is_prerelease(version: str) -> bool:
    """Return True if a version string contains pre-release markers."""
    cleaned = normalize_version(version)
    if not cleaned:
        return False
    return bool(_PRERELEASE_RE.search(cleaned))


def _prerelease_rank(token: str) -> Tuple[int, str]:
    low = token.lower()
    if low.startswith(("dev", "snapshot", "nightly")):
        return (0, low)
    if low.startswith(("alpha", "a")):
        return (1, low)
    if low.startswith(("beta", "b")):
        return (2, low)
    if low.startswith(("pre", "preview")):
        return (3, low)
    if low.startswith("rc"):
        return (4, low)
    return (5, low)


def parse_version_key(
    version: str,
    package_name: str = "",
) -> Tuple[Tuple[int, ...], int, Tuple[Tuple[int, object], ...]]:
    """Convert a version string into a comparable sort key.

    Format: `(numeric_parts, is_final_flag, prerelease_parts)` where `is_final_flag`
    is `1` for stable releases and `0` for pre-releases so `1.0.0 > 1.0.0-rc1`.
    Non-version strings return `((), 0, ())`.
    """
    norm = normalize_version(version, package_name=package_name)
    if not is_valid_version(norm):
        return ((), 0, ())

    pre_match = _PRERELEASE_RE.search(norm)
    if pre_match:
        core = norm[: pre_match.start()]
        suffix = norm[pre_match.start() :]
        is_final = 0
    else:
        core = norm
        suffix = ""
        is_final = 1

    nums: List[int] = []
    for tok in _SEGMENT_RE.findall(core):
        if tok.isdigit():
            nums.append(int(tok))
        elif len(tok) == 1 and nums:
            nums.append(ord(tok.lower()) - ord("a") + 1)

    pre_parts: List[Tuple[int, object]] = []
    if suffix:
        for tok in _SEGMENT_RE.findall(suffix):
            if tok.isdigit():
                pre_parts.append((1, int(tok)))
            else:
                rank, label = _prerelease_rank(tok)
                pre_parts.append((0, rank))
                pre_parts.append((0, label))

    return (tuple(nums), is_final, tuple(pre_parts))


def is_newer_version(
    current: str,
    candidate: str,
    *,
    package_name: str = "",
    include_prereleases: bool = False,
) -> bool:
    """Return True if `candidate` is strictly newer than `current`."""
    curr_norm = normalize_version(current, package_name=package_name)
    cand_norm = normalize_version(candidate, package_name=package_name)
    if not is_valid_version(curr_norm) or not is_valid_version(cand_norm):
        return False
    if not include_prereleases and is_prerelease(cand_norm) and not is_prerelease(curr_norm):
        return False
    curr_nums, curr_final, curr_pre = parse_version_key(curr_norm)
    cand_nums, cand_final, cand_pre = parse_version_key(cand_norm)
    if not curr_nums or not cand_nums:
        return False
    max_len = max(len(curr_nums), len(cand_nums))
    curr_padded = curr_nums + (0,) * (max_len - len(curr_nums))
    cand_padded = cand_nums + (0,) * (max_len - len(cand_nums))
    return (cand_padded, cand_final, cand_pre) > (curr_padded, curr_final, curr_pre)


def _pick_best_version(
    candidates: Sequence[str],
    *,
    package_name: str,
    include_prereleases: bool,
) -> Optional[str]:
    valid: List[Tuple[Tuple[Tuple[int, ...], int, Tuple[Tuple[int, object], ...]], str]] = []
    for raw in candidates:
        norm = normalize_version(raw, package_name=package_name)
        if not norm:
            continue
        if not include_prereleases and is_prerelease(norm):
            continue
        key = parse_version_key(norm, package_name=package_name)
        if not key[0]:
            continue
        valid.append((key, norm))
    if not valid:
        return None
    max_len = max(len(item[0][0]) for item in valid)
    best = max(
        valid,
        key=lambda item: (
            item[0][0] + (0,) * (max_len - len(item[0][0])),
            item[0][1],
            item[0][2],
        ),
    )
    return best[1]


# ==============================================================================
# HTTP Helpers
# ==============================================================================


def _http_get_text(
    url: str,
    timeout: int = 10,
    headers: Optional[Dict[str, str]] = None,
    *,
    max_bytes: int = _MAX_HTML_BYTES,
) -> str:
    merged_headers = {"User-Agent": _USER_AGENT}
    if headers:
        merged_headers.update(headers)
    req = urllib.request.Request(url, headers=merged_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(max_bytes).decode("utf-8", errors="replace")


def _fetch_text(
    url: str,
    *,
    timeout: int,
    fetcher: Fetcher,
    headers: Optional[Dict[str, str]] = None,
    max_bytes: int = _MAX_HTML_BYTES,
) -> str:
    if fetcher is _http_get_text:
        return _http_get_text(url, timeout=timeout, headers=headers, max_bytes=max_bytes)
    return fetcher(url, timeout=timeout)


def _fetch_json(
    url: str,
    *,
    timeout: int,
    fetcher: Fetcher,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[object], Optional[str]]:
    try:
        raw = _fetch_text(url, timeout=timeout, fetcher=fetcher, headers=headers, max_bytes=_MAX_JSON_BYTES)
        return json.loads(raw), None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}"
    except Exception as exc:
        return None, str(exc) or exc.__class__.__name__


def _github_headers(github_token_env: str = "GITHUB_TOKEN") -> Dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get(github_token_env, "").strip() if github_token_env else ""
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _base_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _result_dict(
    name: str,
    group: str,
    current: str,
    *,
    latest: Optional[str] = None,
    status: str,
    provider: str,
    source_url: str = "",
    note: str = "",
) -> Dict[str, object]:
    return {
        "package": name,
        "group": group,
        "current": current,
        "latest": latest,
        "status": status,
        "provider": provider,
        "source_url": source_url,
        "note": note,
    }


def _resolved_result(
    name: str,
    group: str,
    current: str,
    latest: str,
    *,
    provider: str,
    source_url: str,
    note: str = "",
    include_prereleases: bool = False,
) -> Dict[str, object]:
    status = (
        "outdated"
        if is_newer_version(
            current,
            latest,
            package_name=name,
            include_prereleases=include_prereleases,
        )
        else "up_to_date"
    )
    return _result_dict(
        name,
        group,
        current,
        latest=latest,
        status=status,
        provider=provider,
        source_url=source_url,
        note=note,
    )


# ==============================================================================
# Providers
# ==============================================================================


def _extract_versions_from_directory_html(html: str, prefix: str, *, date_based: bool = False) -> List[str]:
    escaped = re.escape(prefix)
    if date_based:
        pat = re.compile(rf"{escaped}-(\d{{4}}-\d{{2}}-\d{{2}}){_ARCHIVE_EXT_RE}")
    else:
        pat = re.compile(
            rf"{escaped}-(\d+(?:\.\d+)+(?:[a-z]\d*)?){_ARCHIVE_EXT_RE}",
            re.IGNORECASE,
        )
    found: set[str] = set()
    for match in pat.finditer(html):
        found.add(match.group(1))
    return sorted(found, key=lambda v: parse_version_key(v))


def _check_github(
    repo_slug: str,
    *,
    package_name: str,
    timeout: int,
    fetcher: Fetcher,
    include_prereleases: bool,
    github_token_env: str,
) -> Tuple[Optional[str], str, Optional[str]]:
    headers = _github_headers(github_token_env)
    base = f"https://api.github.com/repos/{repo_slug}"
    html_base = f"https://github.com/{repo_slug}"
    last_err: Optional[str] = None

    # 1. /releases/latest
    rel_data, err = _fetch_json(f"{base}/releases/latest", timeout=timeout, fetcher=fetcher, headers=headers)
    if err:
        last_err = err
    elif isinstance(rel_data, dict):
        tag = str(rel_data.get("tag_name") or rel_data.get("name") or "").strip()
        norm = normalize_version(tag, package_name=package_name)
        if is_valid_version(norm) and (
            include_prereleases or (not rel_data.get("prerelease") and not is_prerelease(norm))
        ):
            return norm, str(rel_data.get("html_url") or f"{html_base}/releases"), None

    # 2. /releases?per_page=10 (skip drafts; skip prereleases unless enabled)
    rels_data, err = _fetch_json(f"{base}/releases?per_page=10", timeout=timeout, fetcher=fetcher, headers=headers)
    if err:
        last_err = err
    elif isinstance(rels_data, list):
        candidates: List[str] = []
        for item in rels_data:
            if not isinstance(item, dict) or item.get("draft"):
                continue
            if not include_prereleases and item.get("prerelease"):
                continue
            tag = str(item.get("tag_name") or item.get("name") or "").strip()
            if tag:
                candidates.append(tag)
        best = _pick_best_version(
            candidates,
            package_name=package_name,
            include_prereleases=include_prereleases,
        )
        if best:
            return best, f"{html_base}/releases", None

    # 3. /tags?per_page=20
    tags_data, err = _fetch_json(f"{base}/tags?per_page=20", timeout=timeout, fetcher=fetcher, headers=headers)
    if err:
        last_err = err
    elif isinstance(tags_data, list):
        candidates = [
            str(item.get("name") or "").strip()
            for item in tags_data
            if isinstance(item, dict) and item.get("name")
        ]
        best = _pick_best_version(
            candidates,
            package_name=package_name,
            include_prereleases=include_prereleases,
        )
        if best:
            return best, f"{html_base}/tags", None

    detail = last_err or "no usable releases or tags"
    return None, html_base, f"github:{repo_slug} ({detail})"


def _check_pypi(
    dist_name: str,
    *,
    package_name: str,
    timeout: int,
    fetcher: Fetcher,
    include_prereleases: bool,
) -> Tuple[Optional[str], str, Optional[str]]:
    source_url = f"https://pypi.org/project/{dist_name}/"
    payload, err = _fetch_json(
        f"https://pypi.org/pypi/{quote(dist_name, safe='')}/json",
        timeout=timeout,
        fetcher=fetcher,
    )
    if err or not isinstance(payload, dict):
        return None, source_url, f"pypi:{dist_name} ({err or 'invalid response'})"
    info = payload.get("info", {})
    info_ver = str(info.get("version") or "").strip() if isinstance(info, dict) else ""
    releases = payload.get("releases", {})
    candidates: List[str] = []
    if info_ver:
        candidates.append(info_ver)
    if isinstance(releases, dict):
        candidates.extend(str(k) for k in releases)
    best = _pick_best_version(
        candidates,
        package_name=package_name,
        include_prereleases=include_prereleases,
    )
    if best:
        return best, source_url, None
    return None, source_url, f"pypi:{dist_name} (no usable version)"


def _check_gitlab(
    host: str,
    project_path: str,
    *,
    package_name: str,
    timeout: int,
    fetcher: Fetcher,
    include_prereleases: bool,
) -> Tuple[Optional[str], str, Optional[str]]:
    encoded = quote(project_path.strip("/"), safe="")
    base = f"https://{host}/api/v4/projects/{encoded}"
    web_url = f"https://{host}/{project_path.strip('/')}"
    last_err: Optional[str] = None

    rel_data, err = _fetch_json(f"{base}/releases?per_page=10", timeout=timeout, fetcher=fetcher)
    if err:
        last_err = err
    elif isinstance(rel_data, list):
        candidates = [
            str(item.get("tag_name") or item.get("name") or "").strip()
            for item in rel_data
            if isinstance(item, dict)
        ]
        best = _pick_best_version(
            candidates,
            package_name=package_name,
            include_prereleases=include_prereleases,
        )
        if best:
            return best, f"{web_url}/-/releases", None

    tags_data, err = _fetch_json(f"{base}/repository/tags?per_page=20", timeout=timeout, fetcher=fetcher)
    if err:
        last_err = err
    elif isinstance(tags_data, list):
        candidates = [
            str(item.get("name") or "").strip()
            for item in tags_data
            if isinstance(item, dict)
        ]
        best = _pick_best_version(
            candidates,
            package_name=package_name,
            include_prereleases=include_prereleases,
        )
        if best:
            return best, f"{web_url}/-/tags", None

    detail = last_err or "no usable releases or tags"
    return None, web_url, f"gitlab:{host}/{project_path} ({detail})"


def _check_dir_index(
    primary_url: str,
    *,
    package_name: str,
    current: str,
    timeout: int,
    fetcher: Fetcher,
    include_prereleases: bool,
) -> Tuple[Optional[str], str, Optional[str]]:
    filename = primary_url.rstrip("/").rsplit("/", 1)[-1]
    parent_url = primary_url.rsplit("/", 1)[0] + "/"
    is_dated = bool(re.search(r"-\d{4}-\d{2}-\d{2}\.", filename))
    m_prefix = re.match(r"^([A-Za-z0-9_+]+?)-(\d[\d.\-_]*)" + _ARCHIVE_EXT_RE + r"$", filename)
    if not m_prefix:
        return None, primary_url, None

    prefix = m_prefix.group(1)
    try:
        parent_seg = parent_url.rstrip("/").rsplit("/", 1)[-1]
        if parent_seg == current or parent_seg == f"v{current}":
            grandparent_url = parent_url.rstrip("/").rsplit("/", 1)[0] + "/"
            html = _fetch_text(grandparent_url, timeout=timeout, fetcher=fetcher)
            dir_vers = [m.group(1) for m in re.finditer(r'href="(\d+\.\d+(?:\.\d+)?)/"', html)]
            best = _pick_best_version(
                dir_vers,
                package_name=package_name,
                include_prereleases=include_prereleases,
            )
            if best:
                return best, grandparent_url, None

        html = _fetch_text(parent_url, timeout=timeout, fetcher=fetcher)
        versions = _extract_versions_from_directory_html(html, prefix, date_based=is_dated)
        best = _pick_best_version(
            versions,
            package_name=package_name,
            include_prereleases=include_prereleases,
        )
        if best:
            return best, parent_url, None
        return None, parent_url, None
    except urllib.error.HTTPError as exc:
        return None, parent_url, f"dir_index (HTTP {exc.code})"
    except Exception as exc:
        return None, parent_url, f"dir_index ({exc})"


def _select_anitya_project(
    items: List[object],
    *,
    target_name: str,
    source_urls: Tuple[str, ...] = (),
) -> Optional[Dict[str, object]]:
    dict_items = [item for item in items if isinstance(item, dict)]
    if not dict_items:
        return None
    exact = [
        item for item in dict_items if str(item.get("name") or "").strip().lower() == target_name
    ]
    pool = exact or dict_items
    if len(pool) == 1 or not source_urls:
        return pool[0]

    parsed_sources: List[Tuple[str, str, str]] = []
    for raw_url in source_urls:
        src_lower = raw_url.strip().lower()
        if not src_lower:
            continue
        src_host = (urlparse(src_lower).hostname or "").lower()
        parsed_sources.append((src_lower, src_host, _base_domain(src_host)))

    if not parsed_sources:
        return pool[0]

    def _score(item: Dict[str, object]) -> int:
        score = 0
        version_url = str(item.get("version_url") or "").strip().lower()
        homepage = str(item.get("homepage") or "").strip().lower()
        ecosystem = str(item.get("ecosystem") or "").strip().lower()
        backend = str(item.get("backend") or "").strip().lower()

        for src_lower, src_host, src_base in parsed_sources:
            if version_url.startswith(("http://", "https://", "ftp://")):
                v_prefix = version_url.rstrip("/") + "/"
                if src_lower.startswith(v_prefix) or src_lower == version_url:
                    score += _ANITYA_SCORE_EXACT_URL
                elif src_host and (urlparse(version_url).hostname or "").lower() == src_host:
                    score += _ANITYA_SCORE_SAME_HOST
            elif version_url and backend == "github" and src_host == "github.com":
                if f"github.com/{version_url}" in src_lower:
                    score += _ANITYA_SCORE_GITHUB_MATCH

            for ref_url in (homepage, ecosystem):
                if not ref_url.startswith(("http://", "https://", "ftp://")):
                    continue
                ref_host = (urlparse(ref_url).hostname or "").lower()
                if not ref_host:
                    continue
                if src_host and ref_host == src_host:
                    score += _ANITYA_SCORE_REF_HOST
                elif src_base and _base_domain(ref_host) == src_base:
                    score += _ANITYA_SCORE_REF_BASE

            if src_host.endswith("gnu.org") and backend == "gnu project":
                score += _ANITYA_SCORE_GNU_BACKEND

        return score

    return max(pool, key=_score)


def _check_anitya(
    *,
    package_name: str,
    anitya_base_url: str,
    anitya_id: Optional[int] = None,
    anitya_project: Optional[str] = None,
    source_urls: Tuple[str, ...] = (),
    timeout: int,
    fetcher: Fetcher,
    include_prereleases: bool,
) -> Tuple[Optional[str], str, Optional[str]]:
    base = anitya_base_url.rstrip("/")
    if anitya_id is not None:
        url = f"{base}/api/v2/projects/?id={anitya_id}"
    else:
        query_name = (anitya_project or package_name).strip()
        url = f"{base}/api/v2/projects/?name={quote(query_name, safe='')}"

    payload, err = _fetch_json(url, timeout=timeout, fetcher=fetcher)
    if err or not isinstance(payload, dict):
        return None, url, f"anitya ({err or 'invalid response'})"

    items = payload.get("items") or []
    if not isinstance(items, list) or not items:
        return None, url, f"no Anitya project found for {anitya_project or package_name}"

    chosen = _select_anitya_project(
        items,
        target_name=(anitya_project or package_name).strip().lower(),
        source_urls=source_urls,
    )
    if chosen is None:
        return None, url, "malformed Anitya project item"

    candidates: List[str] = []
    stable_versions = chosen.get("stable_versions")
    if isinstance(stable_versions, list):
        candidates.extend(str(v) for v in stable_versions if v)
    if include_prereleases:
        all_versions = chosen.get("versions")
        if isinstance(all_versions, list):
            candidates.extend(str(v) for v in all_versions if v)
    latest_raw = str(chosen.get("version") or "").strip()
    if latest_raw:
        candidates.append(latest_raw)

    best = _pick_best_version(
        candidates,
        package_name=package_name,
        include_prereleases=include_prereleases,
    )
    proj_id = chosen.get("id")
    homepage = str(chosen.get("homepage") or (f"{base}/project/{proj_id}/" if proj_id else base))
    if best:
        return best, homepage, None
    return None, homepage, f"Anitya had no parseable version for {package_name}"


# ==============================================================================
# Orchestration
# ==============================================================================


def _infer_strategy_from_url(url: str) -> Optional[Tuple[str, Tuple[str, ...]]]:
    cleaned = url.strip()
    gh = _GITHUB_URL_RE.match(cleaned)
    if gh:
        return ("github", (f"{gh.group(1)}/{gh.group(2)}",))
    pypi = _PYPI_URL_RE.match(cleaned)
    if pypi:
        return ("pypi", (pypi.group(1),))
    gl = _GITLAB_URL_RE.match(cleaned)
    if gl:
        return ("gitlab", (gl.group(1), gl.group(2)))
    return None


def check_single_package_update(
    name: str,
    manifest: PackageManifest,
    *,
    timeout: int = 10,
    fetcher: Fetcher = _http_get_text,
    include_prereleases: bool = False,
    ignored_packages: Sequence[str] = (),
    anitya_base_url: Optional[str] = None,
    github_token_env: str = "GITHUB_TOKEN",
) -> Dict[str, object]:
    """Check upstream version for a single package using all configured strategies."""
    current = manifest.package.version
    group = manifest.package.group or ""
    upstream = getattr(manifest, "upstream", None)
    anitya_base = (
        anitya_base_url
        or os.environ.get("FSTOOLS_ANITYA_BASE_URL", "").strip()
        or DEFAULT_ANITYA_BASE_URL
    ).rstrip("/")

    # 1. Ignored via CLI or manifest [upstream].ignore
    if name in ignored_packages or (upstream is not None and upstream.ignore):
        return _result_dict(
            name,
            group,
            current,
            status="ignored",
            provider="config",
            note="ignored by config",
        )

    remote_urls = tuple(
        s.url.strip() for s in manifest.sources if s.url and s.url.strip().startswith(("http://", "https://"))
    )
    primary_url = remote_urls[0] if remote_urls else ""

    # 2. Explicit [upstream] overrides in package.manifest
    if upstream is not None:
        if upstream.github:
            latest, src_url, err = _check_github(
                upstream.github.strip(),
                package_name=name,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
                github_token_env=github_token_env,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="github", source_url=src_url,
                    note=f"github:{upstream.github.strip()}",
                    include_prereleases=include_prereleases,
                )
            return _result_dict(
                name, group, current, status="error", provider="github",
                source_url=src_url, note=err or "github lookup failed",
            )
        if upstream.pypi:
            latest, src_url, err = _check_pypi(
                upstream.pypi.strip(),
                package_name=name,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="pypi", source_url=src_url,
                    note=f"pypi:{upstream.pypi.strip()}",
                    include_prereleases=include_prereleases,
                )
            return _result_dict(
                name, group, current, status="error", provider="pypi",
                source_url=src_url, note=err or "pypi lookup failed",
            )
        if upstream.gitlab:
            raw_gl = upstream.gitlab.strip().removeprefix("https://").removeprefix("http://")
            parsed = urlparse(f"https://{raw_gl}")
            host = parsed.netloc
            proj_path = parsed.path.lstrip("/")
            latest, src_url, err = _check_gitlab(
                host,
                proj_path,
                package_name=name,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="gitlab", source_url=src_url,
                    note=f"gitlab:{host}/{proj_path}",
                    include_prereleases=include_prereleases,
                )
            return _result_dict(
                name, group, current, status="error", provider="gitlab",
                source_url=src_url, note=err or "gitlab lookup failed",
            )
        if upstream.anitya_id is not None:
            latest, src_url, err = _check_anitya(
                package_name=name,
                anitya_base_url=anitya_base,
                anitya_id=int(upstream.anitya_id),
                source_urls=remote_urls,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="anitya", source_url=src_url,
                    note=f"anitya:id={upstream.anitya_id}",
                    include_prereleases=include_prereleases,
                )
            return _result_dict(
                name, group, current, status="error", provider="anitya",
                source_url=src_url, note=err or "anitya lookup failed",
            )
        if upstream.anitya_project:
            latest, src_url, err = _check_anitya(
                package_name=name,
                anitya_base_url=anitya_base,
                anitya_project=upstream.anitya_project.strip(),
                source_urls=remote_urls,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="anitya", source_url=src_url,
                    note=f"anitya:{upstream.anitya_project.strip()}",
                    include_prereleases=include_prereleases,
                )
            return _result_dict(
                name, group, current, status="error", provider="anitya",
                source_url=src_url, note=err or "anitya lookup failed",
            )

    # 3. Local-only package
    if not primary_url:
        return _result_dict(
            name, group, current, status="local", provider="local",
            note="local-only sources",
        )

    errors: List[str] = []

    # 4. Inferred API strategies (GitHub, PyPI, GitLab)
    for url in remote_urls:
        inferred = _infer_strategy_from_url(url)
        if inferred is None:
            continue
        kind, args = inferred
        if kind == "github":
            latest, src_url, err = _check_github(
                args[0],
                package_name=name,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
                github_token_env=github_token_env,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="github", source_url=src_url,
                    note=f"github:{args[0]}",
                    include_prereleases=include_prereleases,
                )
            if err:
                errors.append(err)
        elif kind == "pypi":
            latest, src_url, err = _check_pypi(
                args[0],
                package_name=name,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="pypi", source_url=src_url,
                    note=f"pypi:{args[0]}",
                    include_prereleases=include_prereleases,
                )
            if err:
                errors.append(err)
        elif kind == "gitlab":
            latest, src_url, err = _check_gitlab(
                args[0],
                args[1],
                package_name=name,
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
            )
            if latest:
                return _resolved_result(
                    name, group, current, latest,
                    provider="gitlab", source_url=src_url,
                    note=f"gitlab:{args[0]}/{args[1]}",
                    include_prereleases=include_prereleases,
                )
            if err:
                errors.append(err)

    # 5. Directory index scraping (GNU, kernel.org, python.org/ftp, dated PEMs)
    latest, dir_url, err = _check_dir_index(
        primary_url,
        package_name=name,
        current=current,
        timeout=timeout,
        fetcher=fetcher,
        include_prereleases=include_prereleases,
    )
    if latest:
        return _resolved_result(
            name, group, current, latest,
            provider="dir_index", source_url=dir_url,
            note=dir_url,
            include_prereleases=include_prereleases,
        )
    if err:
        errors.append(err)

    # 6. Anitya fallback with URL/host/backend disambiguation
    latest, anitya_url, err = _check_anitya(
        package_name=name,
        anitya_base_url=anitya_base,
        source_urls=remote_urls,
        timeout=timeout,
        fetcher=fetcher,
        include_prereleases=include_prereleases,
    )
    if latest:
        return _resolved_result(
            name, group, current, latest,
            provider="anitya", source_url=anitya_url,
            note=anitya_url,
            include_prereleases=include_prereleases,
        )
    if err:
        errors.append(err)

    if errors:
        return _result_dict(
            name, group, current, status="error", provider="error",
            source_url=primary_url, note="; ".join(errors),
        )
    return _result_dict(
        name, group, current, status="unknown", provider="",
        source_url=primary_url, note="could not auto-detect upstream version from source URL",
    )


def check_package_updates(
    manifests: Dict[str, PackageManifest],
    targets: Sequence[str],
    *,
    timeout: int = 10,
    max_workers: int = 8,
    fetcher: Fetcher = _http_get_text,
    include_prereleases: bool = False,
    ignored_packages: Sequence[str] = (),
    anitya_base_url: Optional[str] = None,
    github_token_env: str = "GITHUB_TOKEN",
) -> List[Dict[str, object]]:
    """Check upstream versions for a list of packages concurrently."""
    if not targets:
        return []
    workers = max(1, min(max_workers, len(targets)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            name: pool.submit(
                check_single_package_update,
                name,
                manifests[name],
                timeout=timeout,
                fetcher=fetcher,
                include_prereleases=include_prereleases,
                ignored_packages=ignored_packages,
                anitya_base_url=anitya_base_url,
                github_token_env=github_token_env,
            )
            for name in targets
            if name in manifests
        }
        results = [futures[name].result() for name in targets if name in futures]
    results.sort(key=lambda r: (_STATUS_ORDER.get(str(r["status"]), 9), str(r["package"])))
    return results
