"""Maintenance-only, opt-in tool for checking and syncing the PSL/cdncheck upstream snapshots.

Default mode is an offline dry-run (no network, no writes). It verifies, for each file pinned
in ``fxapk.core.leakscan._PINNED_DOMAIN_FILES`` (the PSL and its MPL-2.0 license text):

- effective ``text`` attribute is ``unset`` per ``git check-attr`` for both the worktree/index
  attribute sources and ``--cached``. ``check-attr`` prints ``unset`` for both ``-text`` and the
  string value ``text=unset``, so byte preservation is also proven directly: under
  ``core.autocrlf=true`` the checkout (smudge, ``git cat-file --filters``) conversion of the index
  blob and the add (clean, ``git hash-object --path``) conversion of the checkout file must both
  be byte-identical to the unfiltered bytes;
- exact raw-byte SHA-256 of the index blob (``git cat-file blob :<path>``) and of the
  checkout file both equal the existing leakscan pin;
- the PSL is UTF-8 with exactly one private-domain section, and the NOTICES SHA-256 pin agrees.

The repository ships no vendored cdncheck snapshot. cdncheck's upstream ``provider.yaml`` at
the pinned commit is used only as maintenance-side corroboration of local ``providers.yaml``
facts; nothing is copied and no generated feeds are read. The approved upstream bytes are pinned
only in this tool (commit, Git blob id, SHA-256, size); any other bytes are never a success.
Each local provider is compared only against its mapped upstream ``common.fqdn`` key.

``--fetch`` (explicit maintainer network action) downloads only from official immutable
``raw.githubusercontent.com`` commit URLs, bounded in size, without redirects, and prints a
deterministic diff summary. Unapproved digest or commit drift is surfaced for manual review and
exits non-zero. ``--sync`` (requires ``--fetch``) writes the exact original PSL bytes only when
their SHA-256 equals the existing pin and every selected source passed. Pins, ``leakscan.py``,
``.gitattributes``, notices, YAML metadata and fixtures are never modified.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from fxapk.core.atomic import _replace_temp  # noqa: E402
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

#: Approved PSL ``public_suffix_list.dat`` bytes (maintenance-only pin).
PSL_PINNED_COMMIT: str = "73edc270543c9a079e6a21f310adc5744ee7c20d"
PSL_PINNED_BLOB: str = "21d87850ffa4fc11ba04d7bab256ce23467a56ea"
PSL_PINNED_SHA256: str = "1031f51ef0e253ed7fb74c5864232068a27c7456b52890df0a8c1ba837a812e4"
PSL_PINNED_SIZE: int = 345679

#: Approved cdncheck ``cmd/generate-index/provider.yaml`` bytes (maintenance-only pin).
CDNCHECK_PINNED_COMMIT: str = "f070c9bf504f3d31772050d22f4fbf02b095cabe"
CDNCHECK_PINNED_BLOB: str = "b50896e4bf0b989de5bb04a1987584c66a855d60"
CDNCHECK_PINNED_SHA256: str = "78f82c560567e6d4980dfe3c0f23f0d253b74e8d2495fed180f784b1d6518b49"
CDNCHECK_PINNED_SIZE: int = 18024

#: providers.yaml id -> cdncheck ``common.fqdn`` key. Unmapped ids are never corroborated.
UPSTREAM_PROVIDER_KEYS: dict[str, str] = {"cdn.aliyun": "阿里云 CDN", "cdn.tencent": "腾讯云 CDN"}

_PUBLIC_FILE_MODE: int = 0o644
_AUTOCRLF_ARGS: tuple[str, ...] = ("-c", "core.autocrlf=true", "-c", "core.safecrlf=false")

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


class LocalIOError(SnapshotError):
    """Raised for unexpected local stat/open/read/write failures; never a repairable state."""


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
    declared_provider_ids: tuple[str, ...]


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
    lines_only_fetched: int
    lines_only_local: int
    crlf_lines_fetched: int
    trailing_newline_fetched: bool
    action: str
    issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProviderCorroborationDiff:
    provider_id: str
    upstream_key: str | None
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


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def _read_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    try:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            raise SnapshotConfigError(f"missing regular file: {path}") from None
        if stat.S_ISLNK(mode):
            raise SnapshotConfigError(f"refusing symlink: {path}")
        if not stat.S_ISREG(mode):
            raise SnapshotConfigError(f"missing regular file: {path}")
        with path.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise SnapshotConfigError(f"missing regular file: {path}")
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise LocalIOError(f"local read failed for {path}: {exc}") from exc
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
    index_file = env.get("GIT_INDEX_FILE")
    if index_file and not os.path.isabs(index_file):
        # Relative index paths resolve against git's cwd; pin to repo_root so ``-C <temp>``
        # staged views keep reading the caller's index.
        env["GIT_INDEX_FILE"] = os.path.abspath(os.path.join(repo_root, index_file))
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


def staged_blob_oid(git: GitRunner, repo_root: Path, rel_path: str) -> str:
    """Return the stage-0 regular-file index OID for ``rel_path``."""
    listing = git(["ls-files", "-s", "-z", "--", rel_path], repo_root)
    records = [r for r in listing.split(b"\0") if r]
    if len(records) != 1:
        raise SnapshotConfigError(f"expected exactly one stage-0 index entry for {rel_path}")
    meta, sep, path = records[0].partition(b"\t")
    fields = meta.split(b" ")
    if (
        not sep
        or path.decode("utf-8", errors="replace") != rel_path
        or len(fields) != 3
        or fields[0] not in (b"100644", b"100755")
        or fields[2] != b"0"
        or not _COMMIT_RE.fullmatch(fields[1].decode("ascii", errors="replace"))
    ):
        raise SnapshotConfigError(f"unexpected index entry for {rel_path}")
    return fields[1].decode("ascii")


def read_index_blob(
    git: GitRunner, repo_root: Path, rel_path: str, *, max_bytes: int
) -> tuple[str, bytes]:
    """Return ``(oid, bytes)`` of the stage-0 index blob; size is bounded before any read."""
    oid = staged_blob_oid(git, repo_root, rel_path)
    size_text = git(["cat-file", "-s", oid], repo_root).strip()
    if not size_text.isdigit():
        raise SnapshotConfigError(f"unexpected git cat-file -s output for {rel_path}")
    size = int(size_text)
    if size > max_bytes:
        raise SnapshotConfigError(
            f"index blob {oid} for {rel_path} exceeds {max_bytes} bytes ({size})"
        )
    data = git(["cat-file", "blob", oid], repo_root)
    if len(data) != size or git_blob_sha1(data) != oid:
        raise SnapshotConfigError(f"index blob {oid} for {rel_path} changed while reading")
    return oid, data


_FILTER_ATTR_SAFE = ("unspecified", "unset")
# Git prints a driver literally named "unspecified"/"unset" the same as no driver. If such a
# driver is configured the attribute is ambiguous and verification fails; the neutralizing
# options below remain as defense in depth on every conversion command.
_NEUTRALIZE_FILTER_ARGS: tuple[str, ...] = tuple(
    arg
    for name in _FILTER_ATTR_SAFE
    for key in ("clean", "smudge", "process")
    for arg in ("-c", f"filter.{name}.{key}=")
) + tuple(arg for name in _FILTER_ATTR_SAFE for arg in ("-c", f"filter.{name}.required=false"))


def effective_filter_attribute(
    git: GitRunner, repo_root: Path, rel_path: str, prefix: Sequence[str]
) -> str:
    """Return the ``filter`` attribute as resolved by the conversion command's own view."""
    fields = git([*prefix, "check-attr", "-z", "filter", "--", rel_path], repo_root).split(b"\0")
    if len(fields) != 4 or fields[1] != b"filter" or fields[3] != b"":
        raise SnapshotConfigError(f"unexpected git check-attr output for {rel_path}")
    return fields[2].decode("utf-8", errors="replace")


def configured_filter_drivers(git: GitRunner, repo_root: Path) -> frozenset[str]:
    """Return configured ``filter.<driver>.*`` driver names (config names only, never values)."""
    drivers: set[str] = set()
    for raw in git(["config", "-z", "--name-only", "--list"], repo_root).split(b"\0"):
        name = raw.decode("utf-8", errors="replace").strip()
        if name.startswith("filter."):
            driver, sep, _key = name[len("filter.") :].rpartition(".")
            if sep:
                drivers.add(driver)
    return frozenset(drivers)


def filter_conversion_issues(
    git: GitRunner,
    repo_root: Path,
    rel_path: str,
    index_blob: tuple[str, bytes] | None,
    checkout: bool,
) -> list[str]:
    """Prove checkout (smudge) and add (clean) conversions are byte-identical under autocrlf.

    Each probe runs twice: with the real worktree (worktree ``.gitattributes`` win) and with an
    empty throwaway ``--work-tree`` so Git falls back to the staged ``.gitattributes`` only.
    Neither view writes to the checkout or the object store.
    """
    issues: list[str] = []
    git_dir = git(["rev-parse", "--absolute-git-dir"], repo_root).decode("utf-8").strip()
    configured = configured_filter_drivers(git, repo_root)
    with tempfile.TemporaryDirectory(prefix="fxapk-attrs-") as empty_worktree:
        views: tuple[tuple[str, tuple[str, ...]], ...] = (
            ("worktree", ()),
            (
                "staged",
                ("-C", empty_worktree, f"--git-dir={git_dir}", f"--work-tree={empty_worktree}"),
            ),
        )
        checkout_file = str((repo_root / rel_path).resolve())
        for view, prefix in views:
            driver = effective_filter_attribute(git, repo_root, rel_path, prefix)
            if driver not in _FILTER_ATTR_SAFE:
                issues.append(
                    f"{rel_path} has filter={driver} with {view} attributes; custom filter drivers "
                    "are refused and never invoked"
                )
                continue
            if driver in configured:
                issues.append(
                    f"{rel_path} filter attribute prints {driver!r} with {view} attributes and a "
                    f"filter.{driver}.* driver is configured; ambiguous driver refused"
                )
                continue
            conv = (*prefix, *_NEUTRALIZE_FILTER_ARGS, *_AUTOCRLF_ARGS)
            if index_blob is not None:
                index_oid, index_bytes = index_blob
                if staged_blob_oid(git, repo_root, rel_path) != index_oid:
                    raise SnapshotConfigError(
                        f"index entry for {rel_path} changed since its size-checked read"
                    )
                # ``:<path>`` makes Git load attributes like a checkout of that index entry
                # (incl. the staged .gitattributes fallback); ``--path=`` with a bare OID does not.
                smudged = git([*conv, "cat-file", "--filters", f":{rel_path}"], repo_root)
                if smudged != index_bytes:
                    issues.append(
                        f"checkout filter under core.autocrlf=true alters {rel_path} with {view} "
                        f"attributes ({len(index_bytes)} -> {len(smudged)} bytes); expected -text"
                    )
            if checkout:
                raw_oid = git(["hash-object", "--no-filters", "--", checkout_file], repo_root).strip()
                clean_oid = git(
                    [*conv, "hash-object", f"--path={rel_path}", "--", checkout_file],
                    repo_root,
                ).strip()
                if raw_oid != clean_oid:
                    issues.append(
                        f"add filter under core.autocrlf=true alters {rel_path} with {view} "
                        f"attributes (raw {raw_oid.decode()}, filtered {clean_oid.decode()}); "
                        "expected -text"
                    )
    return issues


def _atomic_replace_public(path: Path, data: bytes, mode: int) -> None:
    """Write ``data`` to a sibling temp file carrying ``mode`` (POSIX), then ``os.replace``."""
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            if os.name != "nt":
                os.fchmod(handle.fileno(), mode)
        _replace_temp(Path(tmp), path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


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
    declared: object = loaded.get("entries")
    declared_ids: set[str] = set()
    if isinstance(declared, list):
        for item in declared:  # pyright: ignore[reportUnknownVariableType]
            if isinstance(item, dict) and isinstance(item.get("provider_id"), str):  # pyright: ignore[reportUnknownMemberType]
                pid = str(item["provider_id"])  # pyright: ignore[reportUnknownArgumentType]
                source_id: object = item.get("source_id")  # pyright: ignore[reportUnknownMemberType]
                if source_id != f"providers.yaml#{pid}":
                    raise SnapshotConfigError(
                        f"{CDN_SNAPSHOT_REL} entry {pid} source_id {source_id!r} "
                        f"must equal 'providers.yaml#{pid}'"
                    )
                declared_ids.add(pid)
    return CdnSnapshotPin(
        version=version.strip(),
        commit=commit,
        corroborates=tuple(str(item) for item in corroborates),  # pyright: ignore[reportUnknownVariableType]
        entries_copied=entries_copied,
        generated_ip_feeds_included=generated,
        declared_provider_ids=tuple(sorted(declared_ids)),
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

        index_blob: tuple[str, bytes] | None = None
        try:
            index_blob = read_index_blob(git, repo_root, rel, max_bytes=MAX_PSL_BYTES)
        except SnapshotConfigError as exc:
            issues.append(str(exc))
        else:
            index_digests[rel] = sha256_bytes(index_blob[1])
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
        try:
            issues.extend(
                filter_conversion_issues(
                    git, repo_root, rel, index_blob, checkout=rel in checkout_digests
                )
            )
        except SnapshotConfigError as exc:
            issues.append(str(exc))
        if checkout_issue is not None:
            issues.append(checkout_issue)
            if rel == PSL_LOCAL_REL:
                repairable.append(checkout_issue)

    notices: NoticesPins | None = None
    try:
        notices = parse_notices_pins(repo_root / NOTICES_REL)
    except SnapshotConfigError as exc:
        issues.append(str(exc))
    if notices is not None:
        if notices.psl_commit != PSL_PINNED_COMMIT:
            issues.append(
                f"PSL commit in {NOTICES_REL} ({notices.psl_commit}) differs from tool pin "
                f"PSL_PINNED_COMMIT ({PSL_PINNED_COMMIT})"
            )
        if notices.psl_sha256 != PSL_PINNED_SHA256:
            issues.append(
                f"PSL SHA-256 in {NOTICES_REL} ({notices.psl_sha256}) differs from tool pin "
                f"PSL_PINNED_SHA256 ({PSL_PINNED_SHA256})"
            )
        if notices.psl_sha256 != pins.get(PSL_LOCAL_REL):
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
        for label, commit in ((CDN_SNAPSHOT_REL, cdn_pin.commit),) + (
            () if notices is None else ((NOTICES_REL, notices.cdncheck_commit),)
        ):
            if commit != CDNCHECK_PINNED_COMMIT:
                issues.append(
                    f"cdncheck commit in {label} ({commit}) differs from tool pin "
                    f"CDNCHECK_PINNED_COMMIT ({CDNCHECK_PINNED_COMMIT})"
                )
        if notices is not None and cdn_pin.commit != notices.cdncheck_commit:
            issues.append(
                f"cdncheck commit mismatch between {CDN_SNAPSHOT_REL} ({cdn_pin.commit}) "
                f"and {NOTICES_REL} ({notices.cdncheck_commit})"
            )
        expected_refs = sorted(f"providers.yaml#{pid}" for pid in UPSTREAM_PROVIDER_KEYS)
        missing_entries = sorted(
            pid for pid in UPSTREAM_PROVIDER_KEYS if pid not in cdn_pin.declared_provider_ids
        )
        if missing_entries:
            issues.append(
                f"{CDN_SNAPSHOT_REL} entries missing required providers {missing_entries}"
            )
        if not cdn_pin.corroborates:
            issues.append(f"{CDN_SNAPSHOT_REL} cdncheck corroborates list is empty")
        if len(set(cdn_pin.corroborates)) != len(cdn_pin.corroborates):
            issues.append(f"{CDN_SNAPSHOT_REL} cdncheck corroborates has duplicates")
        if sorted(set(cdn_pin.corroborates)) != expected_refs:
            issues.append(
                f"{CDN_SNAPSHOT_REL} cdncheck corroborates {sorted(set(cdn_pin.corroborates))} "
                f"must equal required source refs {expected_refs}"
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
            declared_len: int | None = None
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
            if declared_len is not None and len(buf) != declared_len:
                raise BoundedDownloadError(
                    f"incomplete download for {validated}: received {len(buf)} of "
                    f"{declared_len} declared bytes"
                )
            return bytes(buf)
    except BoundedDownloadError:
        raise
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise BoundedDownloadError(f"download failed for {validated}: {exc}") from exc


def _count_line_multiset(local_bytes: bytes | None, fetched_bytes: bytes) -> tuple[int, int]:
    """Order-insensitive line multiset difference: (only in fetched, only in local). O(n)."""
    fetched = Counter(fetched_bytes.splitlines(keepends=True))
    if local_bytes is None:
        return fetched.total(), 0
    local = Counter(local_bytes.splitlines(keepends=True))
    return (fetched - local).total(), (local - fetched).total()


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
    if (
        pinned_commit != PSL_PINNED_COMMIT
        or requested_commit != PSL_PINNED_COMMIT
        or pinned_sha256 != PSL_PINNED_SHA256
        or fetched_sha256 != PSL_PINNED_SHA256
        or len(fetched_bytes) != PSL_PINNED_SIZE
        or git_blob_sha1(fetched_bytes) != PSL_PINNED_BLOB
    ):
        issues.append(
            "PSL bytes do not match the tool pin "
            f"(commit {PSL_PINNED_COMMIT}, blob {PSL_PINNED_BLOB}, "
            f"sha256 {PSL_PINNED_SHA256}, {PSL_PINNED_SIZE} bytes)"
        )
        matches_pin = False
        drift_detected = True
    bytes_identical = local_bytes == fetched_bytes
    only_fetched, only_local = _count_line_multiset(local_bytes, fetched_bytes)
    local_size = None if local_bytes is None else len(local_bytes)

    if drift_detected:
        action = "drift_review_required"
    elif bytes_identical:
        action = "up_to_date"
    elif not sync:
        action = "dry_run_would_sync"
    elif sync_blocked or local_path.is_symlink():
        action = "blocked_invariant_failure"
    else:
        prior_mode = (
            stat.S_IMODE(local_path.stat().st_mode) if local_path.is_file() else _PUBLIC_FILE_MODE
        )
        _atomic_replace_public(local_path, fetched_bytes, prior_mode)
        written_bytes = _read_regular_bytes(local_path, max_bytes=MAX_PSL_BYTES)
        written = sha256_bytes(written_bytes)
        local_sha256 = written
        local_size = len(written_bytes)
        bytes_identical = written_bytes == fetched_bytes
        if written != pinned_sha256 or not bytes_identical:
            issues.append(f"post-sync SHA-256 mismatch: expected {pinned_sha256}, got {written}")
            action = "sync_verification_failed"
        else:
            issues.clear()
            action = "synced"

    return PslCheckResult(
        url=url,
        pinned_commit=pinned_commit,
        requested_commit=requested_commit,
        pinned_sha256=pinned_sha256,
        local_sha256=local_sha256,
        fetched_sha256=fetched_sha256,
        local_size=local_size,
        fetched_size=len(fetched_bytes),
        bytes_identical=bytes_identical,
        matches_pin=matches_pin,
        drift_detected=drift_detected,
        private_rules_added=tuple(sorted(set(fetched_rules) - set(local_rules))),
        private_rules_removed=tuple(sorted(set(local_rules) - set(fetched_rules))),
        lines_only_fetched=only_fetched,
        lines_only_local=only_local,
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
    cdncheck_sha256_override: str | None,
    fetched_bytes: bytes,
    corroborated_local_suffixes: Mapping[str, tuple[str, ...]],
) -> CdncheckResult:
    """Read-only corroboration of local providers.yaml facts against upstream common.fqdn."""
    fetched_sha256 = sha256_bytes(fetched_bytes)
    expected_sha256 = cdncheck_sha256_override or CDNCHECK_PINNED_SHA256
    issues: list[str] = []
    upstream: dict[str, tuple[str, ...]] = {}
    try:
        upstream = parse_cdncheck_common_fqdn(fetched_bytes)
    except SnapshotConfigError as exc:
        issues.append(str(exc))

    commit_drifted = requested_commit != pinned_commit
    digest_drifted = fetched_sha256 != expected_sha256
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
    if (
        pinned_commit != CDNCHECK_PINNED_COMMIT
        or requested_commit != CDNCHECK_PINNED_COMMIT
        or fetched_sha256 != CDNCHECK_PINNED_SHA256
        or len(fetched_bytes) != CDNCHECK_PINNED_SIZE
        or git_blob_sha1(fetched_bytes) != CDNCHECK_PINNED_BLOB
    ):
        issues.append(
            "cdncheck bytes do not match the tool pin "
            f"(commit {CDNCHECK_PINNED_COMMIT}, blob {CDNCHECK_PINNED_BLOB}, "
            f"sha256 {CDNCHECK_PINNED_SHA256}, {CDNCHECK_PINNED_SIZE} bytes)"
        )
        digest_drifted = True

    all_upstream = {s for values in upstream.values() for s in values}
    corroborations: list[ProviderCorroborationDiff] = []
    for pid, suffixes in sorted(corroborated_local_suffixes.items()):
        key = UPSTREAM_PROVIDER_KEYS.get(pid)
        if key is None:
            issues.append(f"no upstream provider key mapping for providers.yaml#{pid}")
        matched = set(upstream.get(key, ())) if key is not None else set[str]()
        corroborations.append(
            ProviderCorroborationDiff(
                provider_id=pid,
                upstream_key=key,
                corroborated=tuple(s for s in suffixes if s in matched),
                local_only=tuple(s for s in suffixes if s not in matched),
            )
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
        corroborations=tuple(corroborations),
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
    psl_fetch: tuple[str, str, bytes] | None = None

    if source in ("all", "psl"):
        if local.psl_commit is None or local.psl_sha256 is None:
            errors.append("cannot fetch PSL: local pinned commit or SHA-256 is unavailable")
        else:
            requested = local.psl_commit if psl_ref is None else psl_ref
            try:
                url = build_official_url("psl", requested)
                psl_fetch = (url, requested, active_fetcher(url, MAX_PSL_BYTES, timeout))
            except (ValueError, SnapshotError) as exc:
                errors.append(f"PSL fetch error: {exc}")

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
                    cdncheck_sha256_override=cdncheck_sha256,
                    fetched_bytes=fetched,
                    corroborated_local_suffixes=local.corroborated_local_suffixes,
                )

    if psl_fetch is not None and local.psl_commit is not None and local.psl_sha256 is not None:
        url, requested, fetched = psl_fetch
        other_failed = bool(errors) or (
            cdn_result is not None and (cdn_result.drift_detected or bool(cdn_result.issues))
        )
        psl_result = evaluate_psl_snapshot(
            repo_root=repo_root,
            url=url,
            pinned_commit=local.psl_commit,
            requested_commit=requested,
            pinned_sha256=local.psl_sha256,
            fetched_bytes=fetched,
            sync=sync,
            sync_blocked=bool(local.sync_blocking_issues) or other_failed,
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
                f"  line_multiset (order-insensitive): +{p.lines_only_fetched} "
                f"-{p.lines_only_local} "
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
    parser.add_argument(
        "--source",
        choices=("all", "psl", "cdncheck"),
        default="all",
        help="Sources to fetch/check (default: all). --sync writes only if all selected pass.",
    )
    parser.add_argument("--repo-root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--fetch", action="store_true", help="Explicit network opt-in (dry-run).")
    parser.add_argument(
        "--sync", action="store_true", help="Write approved PSL bytes (requires --fetch)."
    )
    parser.add_argument("--psl-ref", default=None, help="40-hex commit for drift inspection.")
    parser.add_argument("--cdncheck-ref", default=None, help="40-hex commit for drift inspection.")
    parser.add_argument("--cdncheck-sha256", default=None, help="Expected provider.yaml SHA-256.")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Per-download network timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS:g}).",
    )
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

    try:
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
    except (LocalIOError, OSError) as exc:
        receipt = {"ok": False, "error_kind": "local_io_error", "error": str(exc)}
        if args.json:
            print(json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            print(f"error: local I/O failure: {exc}", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(summary_to_dict(summary), ensure_ascii=False, sort_keys=True, indent=2))
    else:
        sys.stdout.write(format_summary_text(summary))
    return 0 if summary.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
