"""样本库存储：派生索引读写与路由、物化清单与查询会话、报告入库 / 重建 / 哈希回填（自 ``fxapk.core.corpus`` 拆出）。"""

from __future__ import annotations

import importlib
import hashlib
import json
import logging
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from fxapk.core._corpus_verify import (
    VERIFY_MISMATCH as VERIFY_MISMATCH,
    VERIFY_MISSING as VERIFY_MISSING,
    VERIFY_OK as VERIFY_OK,
    VERIFY_ORPHAN as VERIFY_ORPHAN,
    VERIFY_UNVERIFIABLE as VERIFY_UNVERIFIABLE,
    _stored_report_conflict as _stored_report_conflict,
    load_stored_report_checked as load_stored_report_checked,
    verify_reports as verify_reports,
)
from fxapk.core.redact import safe_exception_diagnostic
from fxapk.core.atomic import atomic_create_bytes
from fxapk.core import corpus_catalog
from fxapk.core.json_contract import (
    parse_finite_json_float as _parse_finite_float,
    reject_nonfinite_json_constant as _reject_json_constant,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.core.corpus as _facade_module

logger = logging.getLogger("fxapk.core.corpus")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.core.corpus``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.core.corpus``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.core.corpus")


DERIVED_INDEX_DIR = ".derived_index"


#: Entry-count threshold for automatic single-shot SQLite WAL routing.
#: Corpora with strictly fewer non-empty manifest rows use the lightweight
#: in-memory streaming path to avoid per-invocation SQLite/WAL and ACL overhead.
DERIVED_INDEX_MIN_ROWS = 256


_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


@dataclass(frozen=True, slots=True)
class _SourceFileStamp:
    """Bounded lstat signature for manifest.jsonl or catalog.jsonl freshness."""

    exists: bool
    size: int = 0
    mtime_ns: int = 0
    dev: int = 0
    ino: int = 0


@dataclass(frozen=True, slots=True)
class _CorpusSourceStamp:
    """Combined lstat signature for catalog.jsonl and manifest.jsonl."""

    catalog: _SourceFileStamp
    manifest: _SourceFileStamp


def _is_reparse_or_symlink_stat(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _stat_source_file(path: Path) -> _SourceFileStamp | None:
    """Return a regular-file lstat stamp, missing marker, or None on unsafe/error."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return _SourceFileStamp(exists=False)
    except OSError:
        return None
    if _is_reparse_or_symlink_stat(st) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        return None
    return _SourceFileStamp(
        exists=True,
        size=int(st.st_size),
        mtime_ns=int(st.st_mtime_ns),
        dev=int(st.st_dev),
        ino=int(st.st_ino),
    )


def _corpus_source_stamp(root: Path) -> _CorpusSourceStamp | None:
    cat = _stat_source_file(corpus_catalog.catalog_path(root))
    man = _stat_source_file(_facade().manifest_path(root))
    if cat is None or man is None:
        return None
    return _CorpusSourceStamp(catalog=cat, manifest=man)


def _derived_index_dir(corpus_dir: str | Path) -> Path:
    return Path(corpus_dir) / DERIVED_INDEX_DIR


def _derived_index_db_exists(root: Path, backend: Any) -> bool:
    db_path = _derived_index_dir(root) / backend.DEFAULT_DB_FILENAME
    try:
        st = os.lstat(db_path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not _is_reparse_or_symlink_stat(st)


def _load_derived_index_backend() -> Any | None:
    try:
        from fxapk.core import corpus_sqlite
    except ImportError:
        logger.debug("derived corpus index backend unavailable")
        return None
    return corpus_sqlite


def _derived_index_revision(
    backend: Any,
    catalog_rev: str,
    manifest_rev: str,
) -> Any:
    combined = hashlib.sha256(
        f"catalog:{catalog_rev}\nmanifest:{manifest_rev}\nrelation:{_facade().RELATION_INDEX_VERSION}".encode(
            "utf-8"
        )
    ).hexdigest()
    return backend.CorpusRevision(
        revision_id=combined,
        source_fingerprint=f"catalog={catalog_rev};manifest={manifest_rev}",
        manifest_version=str(_facade().RELATION_INDEX_VERSION),
    )


def _materialize_manifest_rows(
    manifest_entries: list[dict],
    catalog_rows: list[dict],
) -> list[dict]:
    """Join catalog authority into manifest rows in O(N + M) time."""
    if not manifest_entries:
        return []
    if not catalog_rows:
        return [
            _facade()._sanitize_case_ioc_projection(corpus_catalog.materialize(entry, []))
            for entry in manifest_entries
        ]
    catalog_by_key = {corpus_catalog.key_of(row): row for row in catalog_rows}
    out: list[dict] = []
    for entry in manifest_entries:
        annotation = catalog_by_key.get(corpus_catalog.key_of(entry))
        row_catalog = [annotation] if annotation is not None else []
        out.append(
            _facade()._sanitize_case_ioc_projection(
                corpus_catalog.materialize(entry, row_catalog)
            )
        )
    return out


def _try_read_derived_index(
    root: Path,
    catalog_rev: str,
    manifest_rev: str,
    *,
    sqlite_index: Any | None = None,
) -> list[dict] | None:
    backend = _load_derived_index_backend()
    if backend is None or not backend.is_supported_sqlite_version():
        return None
    if sqlite_index is None and not _derived_index_db_exists(root, backend):
        return None
    cache_dir = _derived_index_dir(root)
    try:
        index = (
            sqlite_index
            if sqlite_index is not None
            else backend.CorpusSqliteIndex(cache_dir)
        )
        snapshot = index.read_snapshot(
            expected_revision=_derived_index_revision(
                backend, catalog_rev, manifest_rev
            )
        )
    except Exception:
        logger.debug("derived corpus index read fallback")
        return None
    if snapshot is None:
        return None
    return list(snapshot.rows)


def _try_write_derived_index(
    root: Path,
    rows: list[dict],
    catalog_rev: str,
    manifest_rev: str,
    *,
    sqlite_index: Any | None = None,
) -> bool:
    backend = _load_derived_index_backend()
    if backend is None or not backend.is_supported_sqlite_version():
        return False
    try:
        cache_dir = backend.ensure_private_derived_index_dir(
            root, DERIVED_INDEX_DIR
        )
        if cache_dir is None:
            return False
        index = (
            sqlite_index
            if sqlite_index is not None
            else backend.CorpusSqliteIndex(cache_dir)
        )
        index.replace_rows(
            rows,
            revision=_derived_index_revision(backend, catalog_rev, manifest_rev),
        )
    except Exception:
        logger.debug("derived corpus index write fallback")
    return True


def load_materialized_package_candidates(
    corpus_dir: str | Path,
    package_name: object,
    *,
    strip: bool,
    use_derived_index: bool | None = True,
    min_rows: int = DERIVED_INDEX_MIN_ROWS,
    sqlite_index: Any | None = None,
) -> list[dict] | None:
    """Warm-cache superset of materialized rows whose ``package_name`` matches.

    Matching is ``_s(row["package_name"]) == package_name`` (``strip=False``,
    ``query`` semantics) or ``.strip()`` on both sides (``strip=True``,
    ``find_by`` semantics).  Callers MUST re-apply their predicate and
    ``visible_entries``.  ``None`` means "not proven": use
    :func:`load_materialized_manifest`, which also reproduces its errors.

    ``use_derived_index=None`` enables deterministic threshold routing (skips
    SQLite below ``min_rows``); ``use_derived_index=True`` (default for direct
    warm-cache callers) queries an existing warm cache regardless of row count;
    ``use_derived_index=False`` always returns ``None``.
    """
    if use_derived_index is False:
        return None
    if not isinstance(package_name, str):
        return None
    target = package_name.strip() if strip else package_name
    if not target:
        return None
    root = Path(corpus_dir)
    if (
        use_derived_index is None
        and sqlite_index is None
        and not _facade().should_use_derived_index(root, min_rows=min_rows)
    ):
        return None
    backend = _load_derived_index_backend()
    if backend is None:
        return None
    if not backend.is_supported_sqlite_version():
        return None
    if sqlite_index is None and not _derived_index_db_exists(root, backend):
        return None
    try:
        cache_dir = _derived_index_dir(root)
        stamp_before = _corpus_source_stamp(root)
        catalog_before = corpus_catalog.catalog_revision(root)
        manifest_before = _facade().manifest_revision(root)
        if catalog_before == "missing" and manifest_before == "missing":
            return None
        index = (
            sqlite_index
            if sqlite_index is not None
            else backend.CorpusSqliteIndex(cache_dir)
        )
        rows = index.read_package_candidates(
            target,
            expected_revision=_derived_index_revision(
                backend, catalog_before, manifest_before
            ),
            require_unstripped_values=strip,
        )
        if rows is None:
            return None
        if stamp_before is not None and _corpus_source_stamp(root) != stamp_before:
            return None
        if (
            corpus_catalog.catalog_revision(root) != catalog_before
            or _facade().manifest_revision(root) != manifest_before
        ):
            return None
    except Exception:
        logger.debug("derived corpus package read fallback")
        return None
    return rows


def _load_materialized_streaming(root: Path) -> list[dict]:
    """Lightweight in-memory streaming path for small corpora (< threshold)."""
    for _attempt in range(5):
        stamp_before = _corpus_source_stamp(root)
        if (
            stamp_before is not None
            and not stamp_before.catalog.exists
            and not stamp_before.manifest.exists
        ):
            if _corpus_source_stamp(root) == stamp_before:
                return []
            continue
        catalog_before = corpus_catalog.catalog_revision(root)
        manifest_before = _facade().manifest_revision(root)
        catalog_rows = corpus_catalog.load_catalog_strict(root)
        manifest_entries = _facade().load_manifest_strict(root)
        if stamp_before is not None and _corpus_source_stamp(root) != stamp_before:
            continue
        if (
            corpus_catalog.catalog_revision(root) != catalog_before
            or _facade().manifest_revision(root) != manifest_before
        ):
            continue
        corpus_catalog.assert_manifest_catalog_coverage(
            manifest_entries, catalog_rows, root
        )
        materialized = _materialize_manifest_rows(manifest_entries, catalog_rows)
        if stamp_before is not None and _corpus_source_stamp(root) != stamp_before:
            continue
        if (
            corpus_catalog.catalog_revision(root) == catalog_before
            and _facade().manifest_revision(root) == manifest_before
        ):
            return materialized
    raise TimeoutError("corpus catalog/manifest 在查询期间持续变化，拒绝返回可能过期的结果")


def load_materialized_manifest(
    corpus_dir: str | Path,
    *,
    use_derived_index: bool | None = None,
    min_rows: int = DERIVED_INDEX_MIN_ROWS,
    sqlite_index: Any | None = None,
) -> list[dict]:
    """Strictly join catalog authority into the derived manifest for queries.

    The revision checks avoid observing an old active catalog immediately
    before a concurrent quarantine commit.  Catalog corruption is never
    tolerated on a query path because skipping a bad quarantine row would
    re-expose the record.

    Routing policy (``use_derived_index``):
    - ``None`` (default): deterministic threshold routing.  Corpora with
      strictly fewer than ``min_rows`` entries (and no persistent
      ``sqlite_index``) stream ``manifest.jsonl`` + ``catalog.jsonl`` directly
      in memory; larger corpora use the SQLite WAL derived index when supported.
    - ``True``: force the SQLite WAL derived index regardless of row count
      (still honoring ``is_supported_sqlite_version()`` and path/ACL gates).
    - ``False``: never read or write the derived SQLite index.
    """
    root = Path(corpus_dir)
    if use_derived_index is None:
        if sqlite_index is None and not _facade().should_use_derived_index(
            root, min_rows=min_rows
        ):
            return _load_materialized_streaming(root)
        effective_use_derived = True
    else:
        effective_use_derived = bool(use_derived_index)

    for _attempt in range(5):
        stamp_before = _corpus_source_stamp(root) if effective_use_derived else None
        catalog_before = corpus_catalog.catalog_revision(root)
        manifest_before = _facade().manifest_revision(root)
        has_source = not (
            catalog_before == "missing" and manifest_before == "missing"
        )
        if effective_use_derived and has_source:
            cached = _try_read_derived_index(
                root,
                catalog_before,
                manifest_before,
                sqlite_index=sqlite_index,
            )
            if cached is not None:
                if (
                    (stamp_before is None or _corpus_source_stamp(root) == stamp_before)
                    and corpus_catalog.catalog_revision(root) == catalog_before
                    and _facade().manifest_revision(root) == manifest_before
                ):
                    return cached
                continue
        catalog_rows = corpus_catalog.load_catalog_strict(root)
        manifest_entries = _facade().load_manifest_strict(root)
        if (
            corpus_catalog.catalog_revision(root) != catalog_before
            or _facade().manifest_revision(root) != manifest_before
        ):
            continue
        corpus_catalog.assert_manifest_catalog_coverage(
            manifest_entries, catalog_rows, root
        )
        materialized = _materialize_manifest_rows(manifest_entries, catalog_rows)
        if (
            corpus_catalog.catalog_revision(root) == catalog_before
            and _facade().manifest_revision(root) == manifest_before
        ):
            if effective_use_derived and has_source:
                attempted_io = _try_write_derived_index(
                    root,
                    materialized,
                    catalog_before,
                    manifest_before,
                    sqlite_index=sqlite_index,
                )
                if attempted_io and (
                    corpus_catalog.catalog_revision(root) != catalog_before
                    or _facade().manifest_revision(root) != manifest_before
                ):
                    continue
            return materialized
    raise TimeoutError("corpus catalog/manifest 在查询期间持续变化，拒绝返回可能过期的结果")


class CorpusQuerySession:
    """Reusable SQLite WAL query session for persistent/resident callers.

    Forces the SQLite WAL derived index (when supported and safe), reuses a
    single read-only WAL connection across calls, and checks freshness via
    ``(size, mtime_ns, dev, ino)`` + current SHA-256 revision digests of
    ``manifest.jsonl`` and ``catalog.jsonl`` without re-reading ``reports/``.
    Falls back transparently to authoritative JSONL parsing if SQLite is
    unsupported (e.g. SQLite 3.49.1) or unavailable.
    """

    def __init__(self, corpus_dir: str | Path) -> None:
        self._root = Path(corpus_dir)
        self._index: Any | None = None

    def __enter__(self) -> CorpusQuerySession:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def close(self) -> None:
        if self._index is not None:
            self._index.close()
            self._index = None

    def _get_index(self) -> tuple[Any, Any] | tuple[None, None]:
        backend = _load_derived_index_backend()
        if backend is None or not backend.is_supported_sqlite_version():
            return None, None
        if self._index is None:
            self._index = backend.CorpusSqliteIndex(
                _derived_index_dir(self._root),
                reuse_read_connection=True,
            )
        return backend, self._index

    def _fresh_revisions(
        self,
    ) -> tuple[_CorpusSourceStamp | None, str, str]:
        stamp = _corpus_source_stamp(self._root)
        catalog_rev = corpus_catalog.catalog_revision(self._root)
        manifest_rev = _facade().manifest_revision(self._root)
        return stamp, catalog_rev, manifest_rev

    def load_manifest(self) -> list[dict]:
        backend, index = self._get_index()
        if backend is not None and index is not None:
            stamp_before, catalog_rev, manifest_rev = self._fresh_revisions()
            if catalog_rev != "missing" or manifest_rev != "missing":
                cached = _try_read_derived_index(
                    self._root,
                    catalog_rev,
                    manifest_rev,
                    sqlite_index=index,
                )
                if cached is not None:
                    if (
                        (stamp_before is None or _corpus_source_stamp(self._root) == stamp_before)
                        and corpus_catalog.catalog_revision(self._root) == catalog_rev
                        and _facade().manifest_revision(self._root) == manifest_rev
                    ):
                        return cached
        return _facade().load_materialized_manifest(
            self._root,
            use_derived_index=True,
            sqlite_index=index,
        )

    def load_package_candidates(
        self,
        package_name: object,
        *,
        strip: bool,
    ) -> list[dict] | None:
        if not isinstance(package_name, str):
            return None
        target = package_name.strip() if strip else package_name
        if not target:
            return None
        backend, index = self._get_index()
        if backend is None or index is None:
            return None
        stamp_before, catalog_rev, manifest_rev = self._fresh_revisions()
        if catalog_rev == "missing" and manifest_rev == "missing":
            return None
        try:
            rows = index.read_package_candidates(
                target,
                expected_revision=_derived_index_revision(
                    backend, catalog_rev, manifest_rev
                ),
                require_unstripped_values=strip,
            )
        except Exception:
            logger.debug("session corpus package read fallback")
            return None
        if rows is None:
            return None
        if stamp_before is not None and _corpus_source_stamp(self._root) != stamp_before:
            return None
        if (
            corpus_catalog.catalog_revision(self._root) != catalog_rev
            or _facade().manifest_revision(self._root) != manifest_rev
        ):
            return None
        return rows


_DEVELOPMENT_VERSION_RE = re.compile(
    r"(?:^|[.\-_]|\d)(?:dev|alpha|beta|rc|pre|preview|a\d|b\d)(?:[.\-_\d]|$)",
    re.I,
)


_STABLE_RELEASE_RE = re.compile(r"^[vV]?(\d+(?:\.\d+)*)$")


def _stable_release(value: str) -> tuple[int, ...] | None:
    match = _STABLE_RELEASE_RE.fullmatch(value.strip())
    if match is None:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def audit_versions(entries: list[dict]) -> dict[str, dict[str, object]]:
    """Read-only version/lifecycle census; it never quarantines automatically."""
    out: dict[str, dict[str, object]] = {}
    for entry in entries:
        version = _facade()._s(entry.get("tool_version")).strip() or "unknown"
        row = out.setdefault(
            version,
            {"records": 0, "active": 0, "quarantined": 0, "development": False},
        )
        record_count = row.get("records")
        row["records"] = (record_count if isinstance(record_count, int) else 0) + 1
        state = _facade()._s(entry.get("record_state")) or corpus_catalog.RECORD_ACTIVE
        bucket = "quarantined" if state == corpus_catalog.RECORD_QUARANTINED else "active"
        bucket_count = row.get(bucket)
        row[bucket] = (bucket_count if isinstance(bucket_count, int) else 0) + 1
        row["development"] = bool(_DEVELOPMENT_VERSION_RE.search(version))
    stable = {
        version: parsed
        for version in out
        if not bool(out[version]["development"])
        and (parsed := _stable_release(version)) is not None
    }
    current_release = max(stable.values(), default=None)
    for version, row in out.items():
        if bool(row["development"]):
            state = "development"
        elif (parsed := stable.get(version)) is None:
            state = "unknown"
        elif parsed == current_release:
            state = "current_release"
        else:
            state = "legacy_release"
        row["version_state"] = state
        row["version_state_basis"] = "highest_stable_release_in_corpus"
    return dict(sorted(out.items()))


def report_relpath(report: dict) -> str:
    """报告在库内的相对路径。

    ``reports/<sha>/<tool_version>_<ruleset_digest>[_<证据面>].report.json``

    ★证据面后缀**只在非 static 时才加**：静态分析的路径与后缀引入前完全一致，
    存量记录不需要搬家，reindex 也不会把它们算成新记录。
    """
    meta = _facade()._meta(report)
    sha, _synthetic = _facade().sample_identity(report)
    sha_dir = _facade()._safe_component(sha, "unknown")
    tv = _facade()._safe_component(_facade()._s(meta.get("tool_version")) or "unknown", "unknown")
    digest = _facade()._safe_component(_facade()._s(meta.get("ruleset_digest")) or "unknown", "unknown")
    surface = _facade().evidence_surface(report)
    suffix = "" if surface == _facade()._SURFACE_STATIC else f"_{_facade()._safe_component(surface, 'unknown')}"
    return f"{_facade().REPORTS_DIR}/{sha_dir}/{tv}_{digest}{suffix}.report.json"


def add_report(
    corpus_dir: str | Path,
    report: dict,
    raw_text: str,
    case_id: str | None = None,
    *,
    package_id: str | None = None,
) -> dict:
    """Store immutable report bytes and atomically union explicit case bindings.

    A corpus-wide catalog lock serializes the report -> catalog -> derived
    manifest write order.  It prevents two processes binding different cases
    (or ingesting different reports) from losing one another's updates.
    """
    # Validate every value that would enter the key/catalog before the lock
    # creates even its operational sidecar, and before any evidence path can
    # be created.  Legacy reports may use a synthetic sample id, but a corpus
    # revision without tool/rules anchors is not reproducible.
    if case_id is not None:
        corpus_catalog.normalize_case_id(case_id)
    if package_id is not None and (
        not isinstance(package_id, str)
        or len(package_id) != 64
        or set(package_id) - set("0123456789abcdef")
    ):
        raise ValueError("package_id 必须是 64 位小写十六进制 SHA-256")
    raw_text.encode("utf-8")
    parsed_report = _facade()._strict_json_object(raw_text)
    if not _facade()._same_json_value(parsed_report, report):
        raise ValueError("report 参数与 raw_text 解析结果不一致，拒绝存证")
    preview = _facade().manifest_entry(parsed_report)
    key = _facade()._key_of(preview)
    if not key[1] or not key[2]:
        raise ValueError("report 缺少 tool_version/ruleset_digest，拒绝入库")
    for component in key:
        component.encode("utf-8")
    with corpus_catalog.catalog_write_lock(corpus_dir):
        return _add_report_locked(
            corpus_dir, parsed_report, raw_text, case_id=case_id, package_id=package_id
        )


def _create_report_exclusive(path: Path, data: bytes) -> bool:
    """Create evidence bytes only if the target does not already exist.

    Returns ``False`` on an existence race so the caller can re-read and
    compare.  Complete bytes are fsynced under a unique same-directory name
    before an atomic no-replace publication; the canonical path is never
    streamed into and therefore cannot become a permanent crash remnant.
    """
    return atomic_create_bytes(path, data)


def _add_report_locked(
    corpus_dir: str | Path,
    report: dict,
    raw_text: str,
    *,
    case_id: str | None,
    package_id: str | None = None,
) -> dict:
    """Implementation of :func:`add_report`; caller holds catalog lock."""
    root = Path(corpus_dir)
    normalized_case = corpus_catalog.normalize_case_id(case_id) if case_id is not None else None
    cited_package = package_id if isinstance(package_id, str) and package_id else None
    entry = _facade().manifest_entry(report)
    incoming_bytes = raw_text.encode("utf-8")
    incoming_hash = hashlib.sha256(incoming_bytes).hexdigest()
    entry["report_bytes_sha256"] = incoming_hash
    entry["report_bytes_sha256_origin"] = _facade().HASH_ORIGIN_INGEST
    catalog_rows = corpus_catalog.load_catalog_strict(root)
    manifest_entries = _facade().load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(
        manifest_entries, catalog_rows, root
    )
    entries = [
        corpus_catalog.materialize(item, catalog_rows) for item in manifest_entries
    ]
    manifest_needs_refresh = entries != manifest_entries
    key = _facade()._key_of(entry)
    existing = next((item for item in entries if _facade()._key_of(item) == key), None)
    raw_existing = next(
        (item for item in manifest_entries if _facade()._key_of(item) == key),
        None,
    )
    catalog_has_key = any(corpus_catalog.key_of(item) == key for item in catalog_rows)

    # A duplicate key is idempotent only when the immutable report bytes are
    # identical.  Do not silently bind a changed report to another case.
    if existing is not None:
        conflict_reason = _stored_report_conflict(root, existing, incoming_bytes)
        if conflict_reason == "stored_report_hash_missing" and not catalog_has_key:
            # Explicitly adopting a true pre-catalog/reindex orphan is the one
            # safe exception to the three-way recorded-hash rule: compare the
            # actual immutable bytes to the caller's strict raw JSON, then pin
            # a backfill baseline now.  A managed catalog row with a missing
            # hash remains a hard conflict (it may have been tampered with).
            stored_path = resolve_report_file(root, _facade()._s(existing.get("report_path")))
            try:
                stored_bytes = stored_path.read_bytes() if stored_path is not None else None
            except OSError:
                stored_bytes = None
            if stored_bytes == incoming_bytes:
                conflict_reason = None
                refreshed_entries: list[dict] = []
                for candidate in entries:
                    updated = dict(candidate)
                    if _facade()._key_of(updated) == key:
                        updated["report_bytes_sha256"] = incoming_hash
                        updated["report_bytes_sha256_origin"] = _facade().HASH_ORIGIN_BACKFILL
                        existing = updated
                    refreshed_entries.append(updated)
                entries = refreshed_entries
                manifest_needs_refresh = True
        if conflict_reason is not None:
            return {
                "added": False,
                "report_path": existing.get("report_path") or entry["report_path"],
                "key": list(key),
                "synthetic": entry.get("sample_sha256_synthetic", False),
                "collision": False,
                "content_conflict": True,
                "conflict_reason": conflict_reason,
                "case_bound": False,
            }

    catalog_changed = False
    if existing is not None and not catalog_has_key and raw_existing is not None:
        # Compatibility migration: before adding a second case, preserve any
        # true pre-catalog single ``case_id``.  Catalog-era ``case_ids`` are a
        # derived projection and must never be promoted after catalog loss or
        # manifest tampering.
        legacy_case = raw_existing.get("case_id")
        if "case_ids" not in raw_existing and isinstance(legacy_case, str) and legacy_case.strip():
            try:
                catalog_rows, migrated = corpus_catalog.bind_case_in_memory(
                    catalog_rows, key, legacy_case
                )
            except ValueError:
                logger.warning("忽略 manifest 中无效的 legacy case_id：%r", legacy_case)
            else:
                catalog_changed = catalog_changed or migrated
    # Only a key first indexed by this transaction gets an ingest sequence.
    # A legacy/reindexed row has already lost its original order; assigning
    # max+1 during a later bind/adoption would falsely call it the newest run.
    if existing is None:
        catalog_rows, sequence_added = corpus_catalog.ensure_ingest_sequence_in_memory(
            catalog_rows, key
        )
        catalog_changed = catalog_changed or sequence_added
    case_bound = False
    if normalized_case is not None:
        catalog_rows, case_bound = corpus_catalog.bind_case_in_memory(
            catalog_rows, key, normalized_case
        )
        catalog_changed = catalog_changed or case_bound
    entry = corpus_catalog.materialize(entry, catalog_rows)
    existing_packages = existing.get("package_ids") if isinstance(existing, dict) else None
    merged = {
        item for item in existing_packages
        if isinstance(item, str) and len(item) == 64 and set(item) <= set("0123456789abcdef")
    } if isinstance(existing_packages, list) else set()
    if cited_package:
        merged.add(cited_package)
        entry["package_ids"] = sorted(merged)
    new_entries, added = _facade().upsert(entries, entry)
    report_path = entry["report_path"]
    base = {
        "report_path": report_path,
        "key": list(key),
        "synthetic": entry.get("sample_sha256_synthetic", False),
        "case_id": normalized_case,
        "package_ids": sorted(merged),
    }

    if added:
        report_file = resolve_report_file(root, report_path)
        if report_file is None:
            return {
                **base,
                "added": False,
                "collision": True,
                "content_conflict": True,
                "conflict_reason": "target_report_path_outside_corpus",
                "case_bound": False,
            }
        if report_file.exists():
            try:
                on_disk = report_file.read_bytes()
            except OSError as exc:
                logger.warning(
                    "路径碰撞目标无法读取，拒绝覆盖：%s：%s",
                    report_path,
                    safe_exception_diagnostic(exc),
                )
                return {
                    **base,
                    "added": False,
                    "collision": True,
                    "content_conflict": True,
                    "conflict_reason": "target_report_unreadable",
                    "case_bound": False,
                }
            if on_disk != incoming_bytes:
                logger.warning(
                    "路径碰撞：%s 已存在且字节不同（不同主键净化后同路径），拒绝覆盖已入库证据", report_path
                )
                return {
                    **base,
                    "added": False,
                    "collision": True,
                    "content_conflict": True,
                    "conflict_reason": "target_report_bytes_differ",
                    "case_bound": False,
                }
        else:
            created = _facade()._create_report_exclusive(report_file, incoming_bytes)
            if not created:
                # Another process outside the corpus lock created this exact
                # target after exists().  Never overwrite it; re-read and only
                # adopt identical bytes.
                try:
                    raced_bytes = report_file.read_bytes()
                except OSError:
                    return {
                        **base,
                        "added": False,
                        "collision": True,
                        "content_conflict": True,
                        "conflict_reason": "target_report_unreadable",
                        "case_bound": False,
                    }
                if raced_bytes != incoming_bytes:
                    return {
                        **base,
                        "added": False,
                        "collision": True,
                        "content_conflict": True,
                        "conflict_reason": "target_report_bytes_differ",
                        "case_bound": False,
                    }
        # Evidence bytes now exist unchanged.  Re-resolve immediately before
        # indexing: if a parent link changed after the pre-check, the manifest
        # must not certify a different path.  Writes use the first resolved
        # absolute target, so a link swap cannot redirect the write outside.
        final_report_file = resolve_report_file(root, report_path)
        if final_report_file != report_file:
            return {
                **base,
                "added": False,
                "collision": True,
                "content_conflict": True,
                "conflict_reason": "target_report_path_changed_before_index",
                "case_bound": False,
            }
        try:
            if report_file.read_bytes() != incoming_bytes:
                return {
                    **base,
                    "added": False,
                    "collision": True,
                    "content_conflict": True,
                    "conflict_reason": "target_report_changed_before_index",
                    "case_bound": False,
                }
        except OSError:
            return {
                **base,
                "added": False,
                "collision": True,
                "content_conflict": True,
                "conflict_reason": "target_report_unreadable",
                "case_bound": False,
            }
        # Evidence first, then the non-derived catalog, then the rebuildable
        # manifest.  A crash can leave an orphan report, never a false index.
        if catalog_changed:
            corpus_catalog._save_catalog_unlocked(root, catalog_rows)
        _facade()._save_manifest_unlocked(root, new_entries, catalog_rows=catalog_rows)
        logger.info("入库：%s（case=%s）", report_path, normalized_case or "-")
    else:
        if catalog_changed:
            corpus_catalog._save_catalog_unlocked(root, catalog_rows)
        if cited_package and isinstance(existing, dict):
            prior = existing.get("package_ids")
            known = {
                item for item in prior
                if isinstance(item, str)
                and len(item) == 64
                and set(item) <= set("0123456789abcdef")
            } if isinstance(prior, list) else set()
            if cited_package not in known:
                patched: list[dict] = []
                for item in entries:
                    updated = dict(item)
                    if _facade()._key_of(updated) == key:
                        updated["package_ids"] = sorted(known | {cited_package})
                    patched.append(updated)
                entries = patched
                manifest_needs_refresh = True
        if catalog_changed or manifest_needs_refresh:
            refreshed = [corpus_catalog.materialize(item, catalog_rows) for item in entries]
            _facade()._save_manifest_unlocked(root, refreshed, catalog_rows=catalog_rows)
        logger.info("已在库，幂等跳过：%s", report_path)

    return {
        **base,
        "added": added,
        "collision": False,
        "content_conflict": False,
        "case_bound": case_bound,
    }


def reindex(corpus_dir: str | Path, *, allow_shrink: bool = False) -> list[dict]:
    """Rebuild the derived manifest under the catalog mutation lock."""
    with corpus_catalog.catalog_write_lock(corpus_dir):
        return _reindex_locked(corpus_dir, allow_shrink=allow_shrink)


def _reindex_locked(corpus_dir: str | Path, *, allow_shrink: bool = False) -> list[dict]:
    """扫 reports/ 下全部 *.report.json 全量重建 manifest，并写回。

    manifest 是缓存不是事实源：本函数从报告重算每条记录，案件关联/隔离状态从独立 catalog
    合入；旧 manifest 的单值 case_id 只作迁移兼容。完整性哈希
    （report_bytes_sha256/…origin）仍按主键继承。坏报告（无法解析）记 warning 跳过；路径越界、
    重复主键或已有入库哈希不符则拒绝整个重建。

    ★完整性哈希必须**照抄**、绝不按当前文件字节重算：重算 = 把此刻的内容重新钉成基准——若
    文件在重建前已被篡改，重算会把篡改「洗白」。同主键已有哈希时，本函数先比当前真实字节；
    不符即拒绝重建，因此也不会拿篡改内容刷新 ``key_iocs/domains`` 等派生索引。篡改若改变主键，
    默认 key-set 单调门同样拒绝旧主键消失。旧记录没有哈希则保持 unverifiable，不发明历史基准。

    ★缩减语义：重建条数少于现有 manifest 时，默认被 save_manifest 的缩减护栏拒绝
    （抛 :class:`ManifestShrinkError`，manifest 分毫未动）。条数变少只有两种可能：报告文件真被
    删了（合法，显式传 ``allow_shrink=True`` / CLI ``--allow-shrink`` 自证故意），或**报告读不
    出来**——语料库在 OneDrive 上，文件未按需下载（占位符）/同步中断时读取会失败，上面那句
    「坏报告记 warning 跳过」就会把这些样本静默丢出索引。默认拒绝防的正是这后一种：
    warning 会刷屏而过，条数护栏会硬停。

    Raises:
        ManifestShrinkError: 重建条数少于现有 manifest 且未显式 ``allow_shrink=True``。
    """
    root = Path(corpus_dir)
    reports_root = root / _facade().REPORTS_DIR
    catalog_rows = corpus_catalog.load_catalog_strict(root)

    # 旧单值 case_id 仅作迁移兼容；完整性哈希仍是不能由当前报告重算的历史事实。
    old_case: dict[tuple[str, ...], str] = {}
    old_hash: dict[tuple[str, ...], tuple[str, str | None]] = {}
    old_hash_by_path: dict[Path, str] = {}
    old_packages: dict[tuple[str, ...], list[str]] = {}
    current_manifest = _facade().load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(
        current_manifest, catalog_rows, root
    )
    for e in current_manifest:
        key = _facade()._key_of(e)
        cid = e.get("case_id")
        if cid:
            old_case[key] = cid
        recorded = _facade()._s(e.get("report_bytes_sha256")).strip()
        if recorded:
            old_hash[key] = (recorded, _facade()._s(e.get("report_bytes_sha256_origin")).strip() or None)
            resolved_old_path = resolve_report_file(
                root, _facade()._s(e.get("report_path")).strip()
            )
            if resolved_old_path is not None:
                old_hash_by_path[resolved_old_path] = recorded
        raw_packages = e.get("package_ids")
        if isinstance(raw_packages, list):
            packages = sorted({
                item for item in raw_packages
                if isinstance(item, str) and len(item) == 64 and set(item) <= set("0123456789abcdef")
            })
            if packages:
                old_packages[key] = packages

    entries: list[dict] = []
    seen_report_keys: dict[tuple[str, ...], Path] = {}
    if reports_root.exists():
        for report_file in sorted(reports_root.rglob("*.report.json")):
            rel = report_file.relative_to(root).as_posix()
            safe_report_file = resolve_report_file(root, rel)
            if safe_report_file is None:
                raise _facade().ManifestCorruptError(
                    _facade().manifest_path(root),
                    [{"line": 0, "reason": f"reports/ 候选路径越出 corpus：{rel}"}],
                )
            try:
                report_bytes = safe_report_file.read_bytes()
                path_recorded = old_hash_by_path.get(safe_report_file)
                if (
                    path_recorded is not None
                    and hashlib.sha256(report_bytes).hexdigest() != path_recorded
                ):
                    raise _facade().ManifestCorruptError(
                        _facade().manifest_path(root),
                        [
                            {
                                "line": 0,
                                "reason": (
                                    "reindex 拒绝消费与该路径既有入库哈希不符的报告："
                                    f"{rel}"
                                ),
                            }
                        ],
                    )
                report = json.loads(
                    report_bytes.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                    parse_float=_parse_finite_float,
                )
            except _facade().ManifestCorruptError:
                raise
            except (OSError, UnicodeError, ValueError, RecursionError):
                # ValueError 含 JSONDecodeError + UnicodeDecodeError；一个坏文件不得让自愈工具崩。
                logger.warning("reindex 跳过无法解析的报告：%s", report_file)
                continue
            if not isinstance(report, dict):
                logger.warning("reindex 跳过非 dict 报告：%s", report_file)
                continue
            entry = _facade().manifest_entry(report)
            entry_key = _facade()._key_of(entry)
            previous_path = seen_report_keys.get(entry_key)
            if previous_path is not None:
                raise _facade().ManifestCorruptError(
                    _facade().manifest_path(root),
                    [
                        {
                            "line": 0,
                            "reason": (
                                "reports/ 中多个文件声明同一 manifest 主键："
                                f"{previous_path} / {report_file}"
                            ),
                        }
                    ],
                )
            seen_report_keys[entry_key] = report_file
            # reindex 的路径事实来自本次实际扫描到的库内文件；旧版可能把 unpacked 内容写进
            # 无 ``_unpacked`` 后缀的文件名，按元数据重新推导会制造 missing + orphan 假象。
            entry["report_path"] = rel
            carried = old_case.get(entry_key)
            if carried:
                entry["case_id"] = carried
            carried_packages = old_packages.get(entry_key)
            if carried_packages:
                entry["package_ids"] = carried_packages
            # ★哈希照抄不重算（洗白风险见函数 docstring）；旧记录没有哈希则新记录也没有——
            #   reindex 不发明完整性基准，补录是 backfill_report_hashes 的显式职责。
            carried_hash = old_hash.get(entry_key)
            if carried_hash:
                actual_hash = hashlib.sha256(report_bytes).hexdigest()
                if actual_hash != carried_hash[0]:
                    raise _facade().ManifestCorruptError(
                        _facade().manifest_path(root),
                        [
                            {
                                "line": 0,
                                "reason": (
                                    "reindex 拒绝消费与既有入库哈希不符的报告："
                                    f"{rel}"
                                ),
                            }
                        ],
                    )
                entry["report_bytes_sha256"] = carried_hash[0]
                entry["report_bytes_sha256_origin"] = carried_hash[1]
            entries.append(corpus_catalog.materialize(entry, catalog_rows))

    _facade()._save_manifest_unlocked(
        root,
        entries,
        catalog_rows=catalog_rows,
        allow_shrink=allow_shrink,
    )
    logger.info("reindex 完成：%d 条记录", len(entries))
    return entries


def resolve_report_file(root: str | Path, rel: str) -> Path | None:
    """按 manifest 的 report_path 定位 ``reports/`` 内文件；越界 → None。

    manifest 是可重建的派生缓存、非路径权威（与 commands 层 events 命令的防线同一思路）：
    绝不据一条可能被编辑过的记录读语料库之外的文件。返回解析后的绝对路径，避免校验后
    又用未解析路径读取而被可替换的符号链接带出根目录。
    """
    rel = _facade()._s(rel).strip()
    if not rel:
        return None
    posix_path = PurePosixPath(rel)
    windows_path = PureWindowsPath(rel)
    if (
        posix_path.is_absolute()
        or windows_path.is_absolute()
        or bool(windows_path.drive)
        or ".." in posix_path.parts
        or ".." in windows_path.parts
    ):
        return None
    parts = (
        posix_path.parts
        if posix_path.parts and posix_path.parts[0] == _facade().REPORTS_DIR
        else windows_path.parts
    )
    if (
        not parts
        or parts[0] != _facade().REPORTS_DIR
        or not parts[-1].endswith(".report.json")
    ):
        return None
    root_path = Path(root)
    candidate = root_path / rel
    try:
        root_resolved = root_path.resolve()
        reports_resolved = (root_resolved / _facade().REPORTS_DIR).resolve()
        resolved = candidate.resolve()
        if (
            not reports_resolved.is_relative_to(root_resolved)
            or not resolved.is_relative_to(reports_resolved)
        ):
            return None
    except OSError:
        return None
    return resolved


def backfill_report_hashes(corpus_dir: str | Path) -> dict:
    """Backfill under the catalog lock so derived annotations cannot regress."""
    root = Path(corpus_dir)
    try:
        with corpus_catalog.catalog_write_lock(root):
            return _backfill_report_hashes_locked(root)
    except (
        OSError,
        TimeoutError,
        corpus_catalog.CatalogCorruptError,
        _facade().ManifestCorruptError,
    ) as exc:
        return {
            "total": len(_facade().load_manifest(root)),
            "already_hashed": 0,
            "backfilled": 0,
            "unreadable": [],
            "written": False,
            "error": f"写入 manifest 失败：{exc}",
        }


def _backfill_report_hashes_locked(corpus_dir: str | Path) -> dict:
    """给没有内容哈希的存量记录按**当前**文件字节补算哈希并回填 manifest。执行层：被调用即真写
    （dry-run 与 ``--apply`` 确认在 commands 层做，同 :func:`restore_manifest` 的分工）。

    ★★证据边界（本函数最重要的一条）：补录哈希以补录那一刻的文件内容为基准，只能证明
    「从补录起」未被改动，**不能**追溯证明补录之前没被改过——若文件在补录前已被篡改，
    补录会把篡改后的内容钉成基准、verify 从此恒 ok。因此：

      ① 回填一律打 ``origin="backfill"``，与入库哈希（ingest）在 manifest 与 verify 输出里
         都不同貌——不打标记，就是在给一批来历不明的哈希发"入库即验"的合格证；
      ② 已有哈希的记录（无论 ingest 还是 backfill）**绝不重算覆盖**：覆盖 = 销毁旧基准，
         恰好抹掉 mismatch 本可揭发的篡改。

    文件取不到的记录原样保留（仍 unverifiable），逐条列入返回值——补不上要说出来，
    静默跳过会让人以为补齐了。

    写 manifest 条数不变：缩减护栏放行、写前快照照常触发（补录前的 manifest 状态可回滚，
    快照文件名的时间戳顺带钉住了"补录发生在何时"）。

    Returns:
        ``{"total": int, "already_hashed": int, "backfilled": int, "unreadable": [...],
        "written": bool, "error": str | None}``。绝不抛（写失败进 error）。
    """
    root = Path(corpus_dir)
    catalog_rows = corpus_catalog.load_catalog_strict(root)
    current_manifest = _facade().load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(
        current_manifest, catalog_rows, root
    )
    entries = [
        corpus_catalog.materialize(entry, catalog_rows) for entry in current_manifest
    ]
    new_entries: list[dict] = []
    backfilled = 0
    already = 0
    unreadable: list[dict] = []
    for e in entries:
        if _facade()._s(e.get("report_bytes_sha256")).strip():
            already += 1
            new_entries.append(e)
            continue
        target = resolve_report_file(root, _facade()._s(e.get("report_path")))
        data: bytes | None = None
        if target is not None and target.is_file():
            try:
                data = target.read_bytes()
            except OSError:
                data = None
        if data is None:
            unreadable.append({
                "sample_sha256": _facade()._s(e.get("sample_sha256")) or None,
                "report_path": _facade()._s(e.get("report_path")) or None,
            })
            new_entries.append(e)
            continue
        new_entries.append({
            **e,
            "report_bytes_sha256": hashlib.sha256(data).hexdigest(),
            "report_bytes_sha256_origin": _facade().HASH_ORIGIN_BACKFILL,
        })
        backfilled += 1

    base = {
        "total": len(entries),
        "already_hashed": already,
        "unreadable": unreadable,
        "written": False,
        "error": None,
    }
    if not backfilled:
        return {**base, "backfilled": 0}
    try:
        # 条数不变 → 缩减护栏放行；真写前自动拍快照（补录前状态可回滚）。
        _facade()._save_manifest_unlocked(root, new_entries, catalog_rows=catalog_rows)
    except (OSError, _facade().ManifestShrinkError) as exc:
        return {**base, "backfilled": 0, "error": f"写入 manifest 失败：{exc}"}
    return {**base, "backfilled": backfilled, "written": True}
