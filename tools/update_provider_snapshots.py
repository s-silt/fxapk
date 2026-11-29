"""Maintenance-only, opt-in tool for checking and syncing the PSL/cdncheck upstream snapshots.

Default mode is an offline dry-run (no network, no writes). It verifies, for each file pinned
in ``fxapk.core.leakscan._PINNED_DOMAIN_FILES`` (the PSL and its MPL-2.0 license text):

- effective ``text`` attribute is ``unset`` (``-text``) per ``git check-attr`` for both the
  worktree/index attribute sources and ``--cached`` (so wildcards, overrides and index-only
  ``.gitattributes`` are honoured exactly as Git sees them);
- exact raw-byte SHA-256 of the index blob (``git cat-file blob :<path>``) and of the
  checkout file both equal the existing leakscan pin;
- the PSL is UTF-8 with exactly one private-domain section, and the NOTICES SHA-256 pin agrees.

The repository ships no vendored cdncheck snapshot. cdncheck's upstream ``provider.yaml`` at
the pinned commit is used only as maintenance-side corroboration of local ``providers.yaml``
facts; nothing is copied and no generated feeds are read.

``--fetch`` (explicit maintainer network action) downloads only from official immutable
``raw.githubusercontent.com`` commit URLs, bounded in size, without redirects, and prints a
deterministic diff summary. Unapproved digest or commit drift is surfaced for manual review and
exits non-zero. ``--sync`` (requires ``--fetch``) writes the exact original PSL bytes only when
their SHA-256 equals the existing pin. Pins, ``leakscan.py``, ``.gitattributes``, notices,
YAML metadata and fixtures are never modified.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from fxapk.core.atomic import atomic_write_bytes  # noqa: E402
from fxapk.core.leakscan import _PINNED_DOMAIN_FILES  # noqa: E402

SourceName = Literal["psl", "cdncheck"]
SourceChoice = Literal["all", "psl", "cdncheck"]
Fetcher = Callable[[str, int, float], bytes]
GitRunner = Callable[[Sequence[str], Path], bytes]

ALLOWED_DOWNLOAD_HOSTS: frozenset[str] = frozenset({"raw.githubusercontent.com"})
MAX_PSL_BYTES: int = 512 * 1024
MAX_CDNCHECK_BYTES: int = 256 * 1024
MAX_META_BYTES: int = 256 * 1024
DEFAULT_TIMEOUT_SECONDS: float = 20.0
_GIT_TIMEOUT_SECONDS: float = 30.0
_DOWNLOAD_CHUNK_BYTES: int = 64 * 1024
_PREVIEW_DIFF_LIMIT: int = 20

PSL_REPO: str = "publicsuffix/list"
PSL_UPSTREAM_PATH: str = "public_suffix_list.dat"
PSL_LOCAL_REL: str = "fxapk/rules/public_suffix_list.dat"
MPL_LOCAL_REL: str = "fxapk/rules/MPL-2.0.txt"

CDNCHECK_REPO: str = "projectdiscovery/cdncheck"
CDNCHECK_UPSTREAM_PATH: str = "cmd/generate-index/provider.yaml"
CDNCHECK_SECTION: str = "common.fqdn"

NOTICES_REL: str = "fxapk/rules/THIRD_PARTY_NOTICES.md"
CDN_SNAPSHOT_REL: str = "fxapk/rules/cdn_provider_snapshot.yaml"
PROVIDERS_REL: str = "fxapk/rules/providers.yaml"
CDNCHECK_LICENSE_REL: str = "fxapk/rules/cdncheck-MIT.txt"

PINNED_RAW_FILES: tuple[str, ...] = (PSL_LOCAL_REL, MPL_LOCAL_REL)

_PSL_PRIVATE_BEGIN: str = "// ===BEGIN PRIVATE DOMAINS==="
_PSL_PRIVATE_END: str = "// ===END PRIVATE DOMAINS==="

_COMMIT_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_PSL_BLOB_RE: re.Pattern[str] = re.compile(
    r"https://github\.com/publicsuffix/list/blob/([0-9a-f]{40})/public_suffix_list\.dat\b"
)
_PSL_SHA_RE: re.Pattern[str] = re.compile(r"^-\s*SHA-256:\s*`([0-9a-f]{64})`\s*$", re.MULTILINE)
_CDNCHECK_BLOB_RE: re.Pattern[str] = re.compile(
    r"https://github\.com/projectdiscovery/cdncheck/blob/([0-9a-f]{40})"
    r"/cmd/generate-index/provider\.yaml\b"
)
_OFFICIAL_URL_PATHS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/publicsuffix/list/[0-9a-f]{40}/public_suffix_list\.dat$"),
    re.compile(r"^/projectdiscovery/cdncheck/[0-9a-f]{40}/cmd/generate-index/provider\.yaml$"),
)


class SnapshotError(RuntimeError):
    """Base error for snapshot verification and bounded download failures."""


class SnapshotConfigError(SnapshotError):
    """Raised when pinned local metadata or invariants are missing or malformed."""


class BoundedDownloadError(SnapshotError):
    """Raised when an official bounded upstream download fails or exceeds limits."""


@dataclass(frozen=True, slots=True)
class NoticesPins:
    psl_commit: str
    psl_sha256: str
    cdncheck_commit: str


@dataclass(frozen=True, slots=True)
class CdnSnapshotPin:
    version: str
    commit: str
    corroborates: tuple[str, ...]
    entries_copied: bool
    generated_ip_feeds_included: bool


@dataclass(frozen=True, slots=True)
class LocalVerificationReport:
    ok: bool
    issues: tuple[str, ...]
    #: Issues other than a repairable PSL checkout-byte problem; any of these blocks ``--sync``.
    sync_blocking_issues: tuple[str, ...]
    checkout_digests: dict[str, str]
    index_digests: dict[str, str]
    text_attributes: dict[str, dict[str, str]]
    psl_commit: str | None
    psl_sha256: str | None
    cdncheck_commit: str | None
    cdncheck_version: str | None
    corroborated_local_suffixes: dict[str, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class PslCheckResult:
    url: str
    pinned_commit: str
    requested_commit: str
    pinned_sha256: str
    local_sha256: str | None
    fetched_sha256: str
    local_size: int | None
    fetched_size: int
    bytes_identical: bool
    matches_pin: bool
    drift_detected: bool
    private_rules_added: tuple[str, ...]
    private_rules_removed: tuple[str, ...]
    line_diff_added: int
    line_diff_removed: int
    crlf_lines_fetched: int
    trailing_newline_fetched: bool
    action: str
    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProviderCorroborationDiff:
    provider_id: str
    corroborated: tuple[str, ...]
    local_only: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CdncheckResult:
    url: str
    pinned_commit: str
    requested_commit: str
    expected_sha256: str | None
    fetched_sha256: str
    fetched_size: int
    drift_detected: bool
    upstream_provider_keys: tuple[str, ...]
    upstream_fqdn_count: int
    corroborations: tuple[ProviderCorroborationDiff, ...]
    action: str
    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RunSummary:
    mode: str
    source: SourceChoice
    ok: bool
    drift_detected: bool
    local: LocalVerificationReport
    psl: PslCheckResult | None = None
    cdncheck: CdncheckResult | None = None
    errors: tuple[str, ...] = ()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    if path.is_symlink():
        raise SnapshotConfigError(f"refusing symlink: {path}")
    if not path.is_file():
        raise SnapshotConfigError(f"missing regular file: {path}")
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SnapshotConfigError(f"file exceeds {max_bytes} bytes: {path}")
    return data


def _read_utf8(path: Path, label: str) -> str:
    try:
        return _read_regular_bytes(path, max_bytes=MAX_META_BYTES).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotConfigError(f"{label} is not valid UTF-8: {exc}") from exc


def _normalize_suffix(value: str) -> str:
    normalized = value.strip().lower()
    if normalized.startswith("*."):
        normalized = normalized[2:]
    return normalized.strip(".")


def run_git(args: Sequence[str], repo_root: Path) -> bytes:
    """Run a local, read-only git plumbing command; never contacts a remote."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            check=False,
            timeout=_GIT_TIMEOUT_SECONDS,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SnapshotConfigError(f"git {' '.join(args)} failed: {exc}") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SnapshotConfigError(f"git {' '.join(args)} failed: {stderr}")
    return proc.stdout


def effective_text_attribute(
    git: GitRunner, repo_root: Path, rel_path: str, *, cached: bool
) -> str:
    """Return Git's effective ``text`` value: ``set``, ``unset``, ``unspecified`` or a value."""
    args = ["check-attr", "-z"]
    if cached:
        args.append("--cached")
    args.extend(["text", "--", rel_path])
    fields = git(args, repo_root).split(b"\0")
    if len(fields) != 4 or fields[1] != b"text" or fields[3] != b"":
        raise SnapshotConfigError(f"unexpected git check-attr output for {rel_path}")
    return fields[2].decode("utf-8", errors="replace")


def read_index_blob(git: GitRunner, repo_root: Path, rel_path: str) -> bytes:
    """Return the exact staged blob bytes (no filters applied)."""
    return git(["cat-file", "blob", f":{rel_path}"], repo_root)


def parse_notices_pins(notices_path: Path) -> NoticesPins:
    text = _read_utf8(notices_path, NOTICES_REL)
    psl_blob = _PSL_BLOB_RE.search(text)
    psl_sha = _PSL_SHA_RE.search(text)
    cdncheck_blob = _CDNCHECK_BLOB_RE.search(text)
    if psl_blob is None:
        raise SnapshotConfigError(f"{NOTICES_REL} missing pinned PSL GitHub blob URL")
    if psl_sha is None:
        raise SnapshotConfigError(f"{NOTICES_REL} missing pinned PSL SHA-256")
    if cdncheck_blob is None:
        raise SnapshotConfigError(f"{NOTICES_REL} missing pinned cdncheck GitHub blob URL")
    return NoticesPins(
        psl_commit=psl_blob.group(1),
        psl_sha256=psl_sha.group(1),
        cdncheck_commit=cdncheck_blob.group(1),
    )


def _load_yaml_mapping(path: Path, label: str) -> dict[str, Any]:
    try:
        loaded: object = yaml.safe_load(_read_utf8(path, label))
    except yaml.YAMLError as exc:
        raise SnapshotConfigError(f"{label} parse error: {exc}") from exc
    if not isinstance(loaded, dict):
        raise SnapshotConfigError(f"{label} root must be a mapping")
    return {str(k): v for k, v in loaded.items()}  # pyright: ignore[reportUnknownVariableType]


def load_cdn_snapshot_pin(snapshot_path: Path) -> CdnSnapshotPin:
    loaded = _load_yaml_mapping(snapshot_path, CDN_SNAPSHOT_REL)
    sources: object = loaded.get("upstream_sources")
    entry: dict[str, Any] | None = None
    if isinstance(sources, list):
        for item in sources:  # pyright: ignore[reportUnknownVariableType]
            if isinstance(item, dict) and item.get("repo") == CDNCHECK_REPO:  # pyright: ignore[reportUnknownMemberType]
                entry = {str(k): v for k, v in item.items()}  # pyright: ignore[reportUnknownVariableType]
                break
    if entry is None:
        raise SnapshotConfigError(f"{CDN_SNAPSHOT_REL} missing {CDNCHECK_REPO} upstream entry")

    commit = entry.get("commit")
    version = entry.get("version")
    corroborates: object = entry.get("corroborates")
    entries_copied = entry.get("entries_copied")
    generated = entry.get("generated_ip_feeds_included")
    if not isinstance(commit, str) or not _COMMIT_RE.fullmatch(commit):
        raise SnapshotConfigError(f"{CDN_SNAPSHOT_REL} invalid cdncheck commit: {commit!r}")
    if not isinstance(version, str) or not version.strip():
        raise SnapshotConfigError(f"{CDN_SNAPSHOT_REL} missing cdncheck version")
    if entry.get("path") != CDNCHECK_UPSTREAM_PATH:
        raise SnapshotConfigError(f"{CDN_SNAPSHOT_REL} unexpected cdncheck path")
    if entry.get("section") != CDNCHECK_SECTION:
        raise SnapshotConfigError(f"{CDN_SNAPSHOT_REL} unexpected cdncheck section")
    if not isinstance(corroborates, list) or not all(
        isinstance(item, str) and "#" in item for item in corroborates  # pyright: ignore[reportUnknownVariableType]
    ):
        raise SnapshotConfigError(f"{CDN_SNAPSHOT_REL} invalid corroborates list")
    if not isinstance(entries_copied, bool) or not isinstance(generated, bool):
        raise SnapshotConfigError(f"{CDN_SNAPSHOT_REL} boolean flags missing or invalid")
    return CdnSnapshotPin(
        version=version.strip(),
        commit=commit,
        corroborates=tuple(str(item) for item in corroborates),  # pyright: ignore[reportUnknownVariableType]
        entries_copied=entries_copied,
        generated_ip_feeds_included=generated,
    )


def load_canonical_corroborated_suffixes(
    providers_path: Path, corroborates: Sequence[str]
) -> dict[str, tuple[str, ...]]:
    loaded = _load_yaml_mapping(providers_path, PROVIDERS_REL)
    providers: object = loaded.get("edge_providers")
    if not isinstance(providers, list):
        raise SnapshotConfigError(f"{PROVIDERS_REL} missing edge_providers list")
    by_id: dict[str, dict[str, Any]] = {}
    for entry in providers:  # pyright: ignore[reportUnknownVariableType]
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):  # pyright: ignore[reportUnknownMemberType]
            by_id[str(entry["id"])] = {str(k): v for k, v in entry.items()}  # pyright: ignore[reportUnknownVariableType]

    result: dict[str, tuple[str, ...]] = {}
    for ref in sorted(corroborates):
        filename, _, provider_id = ref.partition("#")
        if filename != "providers.yaml" or not provider_id:
            raise SnapshotConfigError(f"unsupported corroborate reference: {ref!r}")
        provider = by_id.get(provider_id)
        if provider is None:
            raise SnapshotConfigError(f"corroborated provider missing in {PROVIDERS_REL}: {ref}")
        signals: object = provider.get("signals")
        dns: object = signals.get("dns") if isinstance(signals, dict) else None  # pyright: ignore[reportUnknownMemberType]
        cnames: object = dns.get("cname_suffix") if isinstance(dns, dict) else None  # pyright: ignore[reportUnknownMemberType]
        suffixes: set[str] = set()
        if isinstance(cnames, list):
            for item in cnames:  # pyright: ignore[reportUnknownVariableType]
                value: object = item.get("value") if isinstance(item, dict) else item  # pyright: ignore[reportUnknownMemberType]
                if isinstance(value, str) and _normalize_suffix(value):
                    suffixes.add(_normalize_suffix(value))
        result[provider_id] = tuple(sorted(suffixes))
    return result


def parse_psl_private_rules(raw: bytes) -> tuple[str, ...]:
    """Validate PSL UTF-8 + single private-domain section and return sorted rule lines."""
    if len(raw) > MAX_PSL_BYTES:
        raise SnapshotConfigError(f"PSL exceeds max size ({len(raw)} > {MAX_PSL_BYTES} bytes)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SnapshotConfigError(f"PSL is not valid UTF-8: {exc}") from exc

    begins = 0
    ends = 0
    in_private = False
    rules: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == _PSL_PRIVATE_BEGIN:
            begins += 1
            in_private = True
        elif stripped == _PSL_PRIVATE_END:
            if not in_private:
                raise SnapshotConfigError("PSL has END PRIVATE DOMAINS marker before BEGIN")
            ends += 1
            in_private = False
        elif in_private and stripped and not stripped.startswith("//"):
            rules.add(stripped)
    if begins != 1 or ends != 1:
        raise SnapshotConfigError("PSL must contain exactly one private domains section")
    return tuple(sorted(rules))


def parse_cdncheck_common_fqdn(raw: bytes) -> dict[str, tuple[str, ...]]:
    """Parse ``common.fqdn`` from cdncheck ``cmd/generate-index/provider.yaml``."""
    if len(raw) > MAX_CDNCHECK_BYTES:
        raise SnapshotConfigError(f"cdncheck provider.yaml exceeds {MAX_CDNCHECK_BYTES} bytes")
    try:
        loaded: object = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise SnapshotConfigError(f"cdncheck provider.yaml parse error: {exc}") from exc
    common: object = loaded.get("common") if isinstance(loaded, dict) else None  # pyright: ignore[reportUnknownMemberType]
    fqdn: object = common.get("fqdn") if isinstance(common, dict) else None  # pyright: ignore[reportUnknownMemberType]
    if not isinstance(fqdn, dict):
        raise SnapshotConfigError("cdncheck provider.yaml missing common.fqdn mapping")
    parsed: dict[str, tuple[str, ...]] = {}
    for key, values in fqdn.items():  # pyright: ignore[reportUnknownVariableType]
        if isinstance(key, str) and isinstance(values, list):
            parsed[key] = tuple(
                sorted(
                    {
                        _normalize_suffix(v)
                        for v in values  # pyright: ignore[reportUnknownVariableType]
                        if isinstance(v, str) and _normalize_suffix(v)
                    }
                )
            )
    return dict(sorted(parsed.items()))


def verify_local_state(
    repo_root: Path = _REPO_ROOT,
    *,
    leakscan_pins: Mapping[str, str] | None = None,
    git: GitRunner = run_git,
) -> LocalVerificationReport:
    """Verify Git -text attributes, index/checkout raw-byte pins, and metadata invariants."""
    pins = dict(_PINNED_DOMAIN_FILES if leakscan_pins is None else leakscan_pins)
    issues: list[str] = []
    repairable: list[str] = []
    checkout_digests: dict[str, str] = {}
    index_digests: dict[str, str] = {}
    text_attributes: dict[str, dict[str, str]] = {}

    if set(pins) != set(PINNED_RAW_FILES):
        issues.append(f"leakscan pins cover {sorted(pins)}, expected {list(PINNED_RAW_FILES)}")

    for rel in PINNED_RAW_FILES:
        attrs: dict[str, str] = {}
        for label, cached in (("worktree", False), ("cached", True)):
            try:
                attrs[label] = effective_text_attribute(git, repo_root, rel, cached=cached)
            except SnapshotConfigError as exc:
                issues.append(str(exc))
                continue
            if attrs[label] != "unset":
                issues.append(
                    f"effective {label} text attribute for {rel} is {attrs[label]!r}, "
                    "expected unset (-text)"
                )
        text_attributes[rel] = attrs

        expected = pins.get(rel)
        if expected is None or not _SHA256_RE.fullmatch(expected):
            issues.append(f"leakscan pin missing or malformed for {rel}")
            continue

        try:
            index_bytes = read_index_blob(git, repo_root, rel)
        except SnapshotConfigError as exc:
            issues.append(str(exc))
        else:
            index_digests[rel] = sha256_bytes(index_bytes)
            if index_digests[rel] != expected:
                issues.append(
                    f"index raw-byte SHA-256 mismatch for {rel}: "
                    f"expected {expected}, actual {index_digests[rel]}"
                )

        checkout_issue: str | None = None
        try:
            raw = _read_regular_bytes(repo_root / rel, max_bytes=MAX_PSL_BYTES)
        except SnapshotConfigError as exc:
            checkout_issue = str(exc)
        else:
            checkout_digests[rel] = sha256_bytes(raw)
            if checkout_digests[rel] != expected:
                checkout_issue = (
                    f"checkout raw-byte SHA-256 mismatch for {rel}: "
                    f"expected {expected}, actual {checkout_digests[rel]}"
                )
            elif rel == PSL_LOCAL_REL:
                try:
                    parse_psl_private_rules(raw)
                except SnapshotConfigError as exc:
                    checkout_issue = str(exc)
        if checkout_issue is not None:
            issues.append(checkout_issue)
            if rel == PSL_LOCAL_REL:
                repairable.append(checkout_issue)

    notices: NoticesPins | None = None
    try:
        notices = parse_notices_pins(repo_root / NOTICES_REL)
    except SnapshotConfigError as exc:
        issues.append(str(exc))
    if notices is not None and notices.psl_sha256 != pins.get(PSL_LOCAL_REL):
        issues.append(
            f"PSL SHA-256 pin drift between {NOTICES_REL} ({notices.psl_sha256}) "
            f"and leakscan ({pins.get(PSL_LOCAL_REL)})"
        )

    cdn_pin: CdnSnapshotPin | None = None
    try:
        cdn_pin = load_cdn_snapshot_pin(repo_root / CDN_SNAPSHOT_REL)
    except SnapshotConfigError as exc:
        issues.append(str(exc))

    corroborated: dict[str, tuple[str, ...]] = {}
    if cdn_pin is not None:
        if cdn_pin.entries_copied:
            issues.append(f"{CDN_SNAPSHOT_REL} must keep entries_copied: false")
        if cdn_pin.generated_ip_feeds_included:
            issues.append(f"{CDN_SNAPSHOT_REL} must keep generated_ip_feeds_included: false")
        if notices is not None and cdn_pin.commit != notices.cdncheck_commit:
            issues.append(
                f"cdncheck commit mismatch between {CDN_SNAPSHOT_REL} ({cdn_pin.commit}) "
                f"and {NOTICES_REL} ({notices.cdncheck_commit})"
            )
        try:
            corroborated = load_canonical_corroborated_suffixes(
                repo_root / PROVIDERS_REL, cdn_pin.corroborates
            )
        except SnapshotConfigError as exc:
            issues.append(str(exc))

    try:
        _read_regular_bytes(repo_root / CDNCHECK_LICENSE_REL, max_bytes=64 * 1024)
    except SnapshotConfigError as exc:
        issues.append(str(exc))

    return LocalVerificationReport(
        ok=not issues,
        issues=tuple(issues),
        sync_blocking_issues=tuple(i for i in issues if i not in repairable),
        checkout_digests=checkout_digests,
        index_digests=index_digests,
        text_attributes=text_attributes,
        psl_commit=None if notices is None else notices.psl_commit,
        psl_sha256=None if notices is None else notices.psl_sha256,
        cdncheck_commit=None if cdn_pin is None else cdn_pin.commit,
        cdncheck_version=None if cdn_pin is None else cdn_pin.version,
        corroborated_local_suffixes=corroborated,
    )


def build_official_url(source: SourceName, commit: str) -> str:
    """Build an immutable official raw.githubusercontent.com URL for a pinned commit."""
    if not _COMMIT_RE.fullmatch(commit):
        raise ValueError(f"commit must be a 40-char lowercase hex SHA-1: {commit!r}")
    if source == "psl":
        url = f"https://raw.githubusercontent.com/{PSL_REPO}/{commit}/{PSL_UPSTREAM_PATH}"
    else:
        url = f"https://raw.githubusercontent.com/{CDNCHECK_REPO}/{commit}/{CDNCHECK_UPSTREAM_PATH}"
    return validate_official_url(url)


def validate_official_url(url: str) -> str:
    """Enforce HTTPS-only, official host, no credentials/port/query/fragment, pinned path."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise ValueError(f"only https URLs are allowed: {url!r}")
    if parts.hostname not in ALLOWED_DOWNLOAD_HOSTS:
        raise ValueError(f"unapproved download host {parts.hostname!r}: {url!r}")
    if parts.username is not None or parts.password is not None or parts.port is not None:
        raise ValueError(f"credentials and custom ports are not allowed: {url!r}")
    if parts.query or parts.fragment:
        raise ValueError(f"query strings and fragments are not allowed: {url!r}")
    if not any(pattern.fullmatch(parts.path) for pattern in _OFFICIAL_URL_PATHS):
        raise ValueError(f"unapproved upstream path {parts.path!r}: {url!r}")
    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise BoundedDownloadError(f"redirects are disabled for snapshot downloads (HTTP {code})")


def fetch_bounded_bytes(
    url: str,
    *,
    max_bytes: int,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    opener: urllib.request.OpenerDirector | None = None,
) -> bytes:
    """Download raw bytes from an official pinned URL with strict byte and timeout bounds."""
    validated = validate_official_url(url)
    if max_bytes <= 0 or timeout <= 0:
        raise ValueError("max_bytes and timeout must be positive")
    request = urllib.request.Request(
        validated,
        headers={"User-Agent": "fxapk-snapshot-maintainer/1", "Accept-Encoding": "identity"},
        method="GET",
    )
    active = urllib.request.build_opener(_NoRedirectHandler) if opener is None else opener
    try:
        with active.open(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise BoundedDownloadError(f"unexpected HTTP status {status} for {validated}")
            declared = response.headers.get("Content-Length")
            if declared is not None:
                try:
                    declared_len = int(declared)
                except ValueError as exc:
                    raise BoundedDownloadError(f"invalid Content-Length {declared!r}") from exc
                if declared_len < 0 or declared_len > max_bytes:
                    raise BoundedDownloadError(
                        f"declared Content-Length {declared_len} exceeds limit {max_bytes}"
                    )
            buf = bytearray()
            while True:
                chunk = response.read(min(_DOWNLOAD_CHUNK_BYTES, max_bytes + 1 - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > max_bytes:
                    raise BoundedDownloadError(
                        f"response exceeded byte limit ({max_bytes} bytes) for {validated}"
                    )
            return bytes(buf)
    except BoundedDownloadError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise BoundedDownloadError(f"download failed for {validated}: {exc}") from exc


def _count_line_diff(local_bytes: bytes | None, fetched_bytes: bytes) -> tuple[int, int]:
    if local_bytes is None:
        return len(fetched_bytes.splitlines()), 0
    if local_bytes == fetched_bytes:
        return 0, 0
    a = local_bytes.splitlines(keepends=True)
    b = fetched_bytes.splitlines(keepends=True)
    added = removed = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if tag != "equal":
            removed += i2 - i1
            added += j2 - j1
    return added, removed


def evaluate_psl_snapshot(
    *,
    repo_root: Path,
    url: str,
    pinned_commit: str,
    requested_commit: str,
    pinned_sha256: str,
    fetched_bytes: bytes,
    sync: bool,
    sync_blocked: bool,
) -> PslCheckResult:
    """Compare fetched PSL raw bytes to pin and checkout; optionally write approved bytes."""
    local_path = repo_root / PSL_LOCAL_REL
    issues: list[str] = []
    local_bytes: bytes | None = None
    local_rules: tuple[str, ...] = ()
    try:
        local_bytes = _read_regular_bytes(local_path, max_bytes=MAX_PSL_BYTES)
        local_rules = parse_psl_private_rules(local_bytes)
    except SnapshotConfigError as exc:
        issues.append(f"local PSL: {exc}")

    fetched_rules: tuple[str, ...] = ()
    try:
        fetched_rules = parse_psl_private_rules(fetched_bytes)
    except SnapshotConfigError as exc:
        issues.append(f"fetched PSL invalid: {exc}")

    local_sha256 = None if local_bytes is None else sha256_bytes(local_bytes)
    fetched_sha256 = sha256_bytes(fetched_bytes)
    matches_pin = fetched_sha256 == pinned_sha256
    commit_drifted = requested_commit != pinned_commit
    drift_detected = not matches_pin or commit_drifted
    if not matches_pin:
        issues.append(
            f"unapproved PSL digest drift: pinned {pinned_sha256}, fetched {fetched_sha256}"
        )
    if commit_drifted:
        issues.append(
            f"unapproved PSL commit drift: pinned {pinned_commit}, requested {requested_commit}"
        )
    bytes_identical = local_bytes == fetched_bytes
    line_added, line_removed = _count_line_diff(local_bytes, fetched_bytes)

    if drift_detected:
        action = "drift_review_required"
    elif bytes_identical:
        action = "up_to_date"
    elif not sync:
        action = "dry_run_would_sync"
    elif sync_blocked or local_path.is_symlink():
        action = "blocked_invariant_failure"
    else:
        atomic_write_bytes(local_path, fetched_bytes)
        written = sha256_bytes(_read_regular_bytes(local_path, max_bytes=MAX_PSL_BYTES))
        if written != pinned_sha256:
            issues.append(f"post-sync SHA-256 mismatch: expected {pinned_sha256}, got {written}")
            action = "sync_verification_failed"
        else:
            issues.clear()
            local_sha256 = written
            bytes_identical = True
            action = "synced"

    return PslCheckResult(
        url=url,
        pinned_commit=pinned_commit,
        requested_commit=requested_commit,
        pinned_sha256=pinned_sha256,
        local_sha256=local_sha256,
        fetched_sha256=fetched_sha256,
        local_size=None if local_bytes is None else len(local_bytes),
        fetched_size=len(fetched_bytes),
        bytes_identical=bytes_identical,
        matches_pin=matches_pin,
        drift_detected=drift_detected,
        private_rules_added=tuple(sorted(set(fetched_rules) - set(local_rules))),
        private_rules_removed=tuple(sorted(set(local_rules) - set(fetched_rules))),
        line_diff_added=line_added,
        line_diff_removed=line_removed,
        crlf_lines_fetched=fetched_bytes.count(b"\r\n"),
        trailing_newline_fetched=fetched_bytes.endswith(b"\n"),
        action=action,
        issues=tuple(issues),
    )


def evaluate_cdncheck_snapshot(
    *,
    url: str,
    pinned_commit: str,
    requested_commit: str,
    expected_sha256: str | None,
    fetched_bytes: bytes,
    corroborated_local_suffixes: Mapping[str, tuple[str, ...]],
) -> CdncheckResult:
    """Read-only corroboration of local providers.yaml facts against upstream common.fqdn."""
    fetched_sha256 = sha256_bytes(fetched_bytes)
    issues: list[str] = []
    upstream: dict[str, tuple[str, ...]] = {}
    try:
        upstream = parse_cdncheck_common_fqdn(fetched_bytes)
    except SnapshotConfigError as exc:
        issues.append(str(exc))

    commit_drifted = requested_commit != pinned_commit
    digest_drifted = expected_sha256 is not None and fetched_sha256 != expected_sha256
    if commit_drifted:
        issues.append(
            f"unapproved cdncheck commit drift: pinned {pinned_commit}, "
            f"requested {requested_commit}"
        )
    if digest_drifted:
        issues.append(
            f"unapproved cdncheck digest drift: expected {expected_sha256}, "
            f"fetched {fetched_sha256}"
        )

    all_upstream = {s for values in upstream.values() for s in values}
    corroborations = tuple(
        ProviderCorroborationDiff(
            provider_id=pid,
            corroborated=tuple(s for s in suffixes if s in all_upstream),
            local_only=tuple(s for s in suffixes if s not in all_upstream),
        )
        for pid, suffixes in sorted(corroborated_local_suffixes.items())
    )
    for item in corroborations:
        if not item.corroborated:
            issues.append(f"no upstream corroboration for providers.yaml#{item.provider_id}")

    drift_detected = commit_drifted or digest_drifted
    action = (
        "drift_review_required"
        if drift_detected
        else ("failed" if issues else "corroborated_readonly")
    )
    return CdncheckResult(
        url=url,
        pinned_commit=pinned_commit,
        requested_commit=requested_commit,
        expected_sha256=expected_sha256,
        fetched_sha256=fetched_sha256,
        fetched_size=len(fetched_bytes),
        drift_detected=drift_detected,
        upstream_provider_keys=tuple(upstream),
        upstream_fqdn_count=len(all_upstream),
        corroborations=corroborations,
        action=action,
        issues=tuple(issues),
    )


def run_check(
    *,
    repo_root: Path = _REPO_ROOT,
    source: SourceChoice = "all",
    fetch: bool = False,
    sync: bool = False,
    psl_ref: str | None = None,
    cdncheck_ref: str | None = None,
    cdncheck_sha256: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    fetcher: Fetcher | None = None,
    leakscan_pins: Mapping[str, str] | None = None,
    git: GitRunner = run_git,
) -> RunSummary:
    """Run offline verification and optional explicit bounded upstream fetch/sync."""
    if sync and not fetch:
        raise ValueError("sync requires fetch")
    local = verify_local_state(repo_root, leakscan_pins=leakscan_pins, git=git)
    mode = "offline-check" if not fetch else ("sync" if sync else "fetch-dry-run")
    if not fetch:
        return RunSummary(mode=mode, source=source, ok=local.ok, drift_detected=False, local=local)

    def _default_fetch(url: str, limit: int, seconds: float) -> bytes:
        return fetch_bounded_bytes(url, max_bytes=limit, timeout=seconds)

    active_fetcher: Fetcher = _default_fetch if fetcher is None else fetcher
    psl_result: PslCheckResult | None = None
    cdn_result: CdncheckResult | None = None
    errors: list[str] = []

    if source in ("all", "psl"):
        if local.psl_commit is None or local.psl_sha256 is None:
            errors.append("cannot fetch PSL: local pinned commit or SHA-256 is unavailable")
        else:
            requested = local.psl_commit if psl_ref is None else psl_ref
            try:
                url = build_official_url("psl", requested)
                fetched = active_fetcher(url, MAX_PSL_BYTES, timeout)
            except (ValueError, SnapshotError) as exc:
                errors.append(f"PSL fetch error: {exc}")
            else:
                psl_result = evaluate_psl_snapshot(
                    repo_root=repo_root,
                    url=url,
                    pinned_commit=local.psl_commit,
                    requested_commit=requested,
                    pinned_sha256=local.psl_sha256,
                    fetched_bytes=fetched,
                    sync=sync,
                    sync_blocked=bool(local.sync_blocking_issues),
                )

    if source in ("all", "cdncheck"):
        if local.cdncheck_commit is None:
            errors.append("cannot fetch cdncheck: local pinned commit is unavailable")
        else:
            requested = local.cdncheck_commit if cdncheck_ref is None else cdncheck_ref
            try:
                url = build_official_url("cdncheck", requested)
                fetched = active_fetcher(url, MAX_CDNCHECK_BYTES, timeout)
            except (ValueError, SnapshotError) as exc:
                errors.append(f"cdncheck fetch error: {exc}")
            else:
                cdn_result = evaluate_cdncheck_snapshot(
                    url=url,
                    pinned_commit=local.cdncheck_commit,
                    requested_commit=requested,
                    expected_sha256=cdncheck_sha256,
                    fetched_bytes=fetched,
                    corroborated_local_suffixes=local.corroborated_local_suffixes,
                )

    if psl_result is not None and psl_result.action == "synced":
        local = verify_local_state(repo_root, leakscan_pins=leakscan_pins, git=git)

    drift = bool(
        (psl_result is not None and psl_result.drift_detected)
        or (cdn_result is not None and cdn_result.drift_detected)
    )
    ok = (
        local.ok
        and not errors
        and not drift
        and (psl_result is None or not psl_result.issues)
        and (cdn_result is None or not cdn_result.issues)
    )
    return RunSummary(
        mode=mode,
        source=source,
        ok=ok,
        drift_detected=drift,
        local=local,
        psl=psl_result,
        cdncheck=cdn_result,
        errors=tuple(errors),
    )


def _plain(value: Any) -> Any:
    if isinstance(value, tuple | list):
        return [_plain(v) for v in value]  # pyright: ignore[reportUnknownVariableType]
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in sorted(value.items())}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    if hasattr(value, "__dataclass_fields__"):
        return {name: _plain(getattr(value, name)) for name in value.__dataclass_fields__}
    return value


def summary_to_dict(summary: RunSummary) -> dict[str, Any]:
    """Convert RunSummary into a deterministic JSON-serializable dictionary."""
    data: dict[str, Any] = _plain(summary)
    return data


def format_summary_text(summary: RunSummary) -> str:
    """Render a deterministic, human-readable diff and verification summary."""
    local = summary.local
    lines = [
        f"mode: {summary.mode}",
        f"source: {summary.source}",
        f"status: {'ok' if summary.ok else 'failed'}",
        f"drift_detected: {'yes' if summary.drift_detected else 'no'}",
        "",
        "[local]",
        f"  psl_commit: {local.psl_commit or '<missing>'}",
        f"  psl_sha256: {local.psl_sha256 or '<missing>'}",
        f"  cdncheck: {local.cdncheck_version or '<missing>'} {local.cdncheck_commit or ''}",
    ]
    for rel in PINNED_RAW_FILES:
        attrs = local.text_attributes.get(rel, {})
        lines.append(
            f"  pinned[{rel}]: text(worktree)={attrs.get('worktree', '<error>')} "
            f"text(cached)={attrs.get('cached', '<error>')} "
            f"index={local.index_digests.get(rel, '<unreadable>')} "
            f"checkout={local.checkout_digests.get(rel, '<unreadable>')}"
        )
    lines.extend(f"  issue: {issue}" for issue in local.issues)

    if summary.psl is not None:
        p = summary.psl
        lines.extend(
            [
                "",
                "[psl]",
                f"  action: {p.action}",
                f"  url: {p.url}",
                f"  pinned_sha256:  {p.pinned_sha256}",
                f"  local_sha256:   {p.local_sha256 or '<missing>'}",
                f"  fetched_sha256: {p.fetched_sha256}",
                f"  bytes: local={p.local_size} fetched={p.fetched_size}",
                f"  line_diff: +{p.line_diff_added} -{p.line_diff_removed} "
                f"(crlf={p.crlf_lines_fetched}, trailing_nl={p.trailing_newline_fetched})",
                f"  private_rules: +{len(p.private_rules_added)} -{len(p.private_rules_removed)}",
            ]
        )
        for sign, rules in (("+", p.private_rules_added), ("-", p.private_rules_removed)):
            lines.extend(f"    {sign} {rule}" for rule in rules[:_PREVIEW_DIFF_LIMIT])
            if len(rules) > _PREVIEW_DIFF_LIMIT:
                lines.append(f"    ... ({sign}{len(rules) - _PREVIEW_DIFF_LIMIT} more)")
        lines.extend(f"  issue: {issue}" for issue in p.issues)

    if summary.cdncheck is not None:
        c = summary.cdncheck
        lines.extend(
            [
                "",
                "[cdncheck]",
                f"  action: {c.action}",
                f"  url: {c.url}",
                f"  fetched_sha256: {c.fetched_sha256}",
                f"  upstream_keys: {len(c.upstream_provider_keys)} "
                f"upstream_fqdns: {c.upstream_fqdn_count}",
            ]
        )
        for item in c.corroborations:
            lines.append(
                f"  corroborate[{item.provider_id}]: "
                f"matched={len(item.corroborated)} local_only={len(item.local_only)}"
            )
        lines.extend(f"  issue: {issue}" for issue in c.issues)

    if summary.errors:
        lines.extend(["", "[errors]", *(f"  {err}" for err in summary.errors)])
    if summary.drift_detected:
        lines.extend(
            [
                "",
                "[manual_review_required]",
                "  Unapproved upstream drift detected; bytes were NOT written.",
                f"  Review manually; pins live in {NOTICES_REL} and fxapk/core/leakscan.py.",
            ]
        )
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Maintenance-only PSL/cdncheck snapshot check. Offline dry-run by default; "
            "network downloads require explicit --fetch."
        )
    )
    parser.add_argument("--source", choices=("all", "psl", "cdncheck"), default="all")
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--fetch", action="store_true", help="Explicit network opt-in (dry-run).")
    parser.add_argument(
        "--sync", action="store_true", help="Write approved PSL bytes (requires --fetch)."
    )
    parser.add_argument("--psl-ref", default=None, help="40-hex commit for drift inspection.")
    parser.add_argument("--cdncheck-ref", default=None, help="40-hex commit for drift inspection.")
    parser.add_argument("--cdncheck-sha256", default=None, help="Expected provider.yaml SHA-256.")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON summary.")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    fetcher: Fetcher | None = None,
    git: GitRunner = run_git,
) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    error: str | None = None
    if args.sync and not args.fetch:
        error = "--sync requires explicit --fetch (maintainer network opt-in)"
    elif not args.fetch and (
        args.psl_ref is not None or args.cdncheck_ref is not None or args.cdncheck_sha256
    ):
        error = "--psl-ref, --cdncheck-ref, and --cdncheck-sha256 require --fetch"
    elif args.psl_ref is not None and not _COMMIT_RE.fullmatch(args.psl_ref):
        error = "--psl-ref must be 40-char lowercase hex"
    elif args.cdncheck_ref is not None and not _COMMIT_RE.fullmatch(args.cdncheck_ref):
        error = "--cdncheck-ref must be 40-char lowercase hex"
    elif args.cdncheck_sha256 is not None and not _SHA256_RE.fullmatch(args.cdncheck_sha256):
        error = "--cdncheck-sha256 must be 64-char lowercase hex"
    elif args.timeout <= 0:
        error = "--timeout must be positive"
    if error is not None:
        print(f"error: {error}", file=sys.stderr)
        return 2

    summary = run_check(
        repo_root=args.repo_root,
        source=args.source,
        fetch=args.fetch,
        sync=args.sync,
        psl_ref=args.psl_ref,
        cdncheck_ref=args.cdncheck_ref,
        cdncheck_sha256=args.cdncheck_sha256,
        timeout=args.timeout,
        fetcher=fetcher,
        git=git,
    )
    if args.json:
        print(json.dumps(summary_to_dict(summary), ensure_ascii=False, sort_keys=True, indent=2))
    else:
        sys.stdout.write(format_summary_text(summary))
    return 0 if summary.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
