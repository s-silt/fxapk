"""样本库：把历次分析的 report.json 累积成可查询、可回归、可重建的语料库（纯逻辑层）。

设计地基（资产沉淀主线 P0/P1）：report.json 是报告内容的事实源；无法从报告重建的显式案件关联与
生命周期隔离状态由 ``catalog.jsonl`` 保存。``manifest.jsonl`` 仍是两者合成的可重建派生索引——
零数据库、零外部 workflow 依赖。任何索引损坏 :func:`reindex` 即可从报告 + catalog 全量重建。

库布局（根目录经 CLI 的 --corpus 或环境变量 FXAPK_CORPUS 注入，必须位于工作树外，案件数据不入 git）::

    <corpus>/
      reports/<sample_sha256>/<tool_version>_<ruleset_digest>[_<证据面>].report.json  ← 报告原样字节入库
      catalog.jsonl                                                         ← case_ids / 隔离状态（非派生）
      .catalog.lock                                                         ← 跨进程写事务锁
      manifest.jsonl                                                        ← 派生索引，一报告一行
      .snapshots/manifest-<UTC时间戳>-<pid>-<seq>.jsonl                     ← manifest 写前快照（可 restore 回滚）

记录单元 = 一份 report.json 原样（schema_version 已版本化、meta 已带 sample_sha256/tool_version/
ruleset_digest 三可复现锚点、finding 已带 analyzer/confidence/kind 溯源）。入库 = 复制 + 登记，无
转换层。库内主键 = ``(sample_sha256, tool_version, ruleset_digest, evidence_surface)``：同一样本用
同一版 fxapk + 同一套规则、且看的是同一个证据面时，重复入库幂等跳过；换版本 / 换规则 / 换证据面
则并存一份新报告，天然支撑跨版本回归对比。

★证据面（evidence_surface）为什么必须入主键：同一样本、同一版本、同一套规则，**脱壳前后看到的
不是同一批内容**——脱壳后能读到壳内 dex，端点与线索通常显著更多。此前它不在主键里，两份报告
主键完全相同，后入库的被幂等跳过，于是**更完整的那份被静默丢弃**。
static 不加路径后缀，故该维度引入后存量记录的路径与主键一字不变。

★存证自证未被篡改（完整性三件套）：入库时对**存盘原样字节**计 sha256 记进 manifest
（``report_bytes_sha256`` + origin="ingest"，与样本 APK 的 ``sample_sha256`` 是两回事）；
``fxapk corpus verify`` 逐条校验并把 ok / mismatch / unverifiable 严格分开——「没法验」绝不能
呈现成「验过没问题」；``fxapk corpus backfill-hash`` 给存量记录补录哈希（origin="backfill"），
补录哈希只证明「从补录起」未改、**不追溯**证明此前历史。绕过 API 直接改 reports/ 文件的脚本
永远防不住，但从此**可检测**——2026-07-28 那次 28 份存证被一次性脚本覆盖，事后定位靠的是
「文件名里编的版本号 vs 内容里的 meta.tool_version 对不上」这种巧合，这里把巧合变成机制。

★铁律（与 report/json.py、core/diff.py 一致）：纯函数层**禁** print/typer；普通缺失可结构化返回，
catalog/manifest 损坏与证据冲突则 fail closed 抛命名异常；打印与退出码只在 commands/corpus.py。

★入库顺序不是报告内容的派生值：新主键首次由 ``add_report`` 建索引时，catalog 锁内分配单调
``ingest_sequence``；reindex 只重建 manifest 并从 catalog 恢复它。旧库/孤儿一旦失去原顺序就保持
``None``，消费方必须要求显式版本，绝不能拿 manifest 行序或文件 mtime 猜“最新”。
"""

from __future__ import annotations

import functools
import hashlib
import itertools
import json
import logging
import os
import posixpath
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import MappingProxyType
from typing import BinaryIO, Any, Mapping, TypeGuard

from fxapk.core.corpus_errors import CorpusRecordError, CorpusRecordErrorCode
# 只读完整性校验在 _corpus_verify.py；re-export 保留 corpus.<名> 属性面（verify 分档常量也在其中）。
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
from fxapk.core.redact import safe_exception_diagnostic, safe_exception_text
from fxapk.core.atomic import atomic_create_bytes, atomic_write_bytes, atomic_write_text
from fxapk.core import corpus_catalog
from fxapk.core.evidence_scope import (
    project_serialized_leads,
    serialized_has_case_evidence,
)
from fxapk.core.json_contract import (
    parse_finite_json_float as _parse_finite_float,
    reject_nonfinite_json_constant as _reject_json_constant,
)
from fxapk.core.json_io import (
    BoundedJsonError,
    REPORT_JSON_MAX_BYTES,
    SMALL_JSON_MAX_BYTES,
    read_bytes_bounded,
)
from fxapk.core import rea_intake as _rea_intake
from fxapk.core.rea_intake import (
    ReaIntakeBudget,
    refuse_unverified_rea_direct_intake,
)
from fxapk.core.source_status import provider_payload_if_hit

logger = logging.getLogger(__name__)


def _strict_json_object(raw_text: str) -> dict:
    parsed = json.loads(
        raw_text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
    )
    if not isinstance(parsed, dict):
        raise ValueError("report 原文顶层必须是 JSON 对象")
    return parsed


def _same_json_value(parsed: object, supplied: object) -> bool:
    """Type-strict semantic equality for a parsed JSON value.

    Python considers ``True == 1`` and ``1 == 1.0``.  Those are distinct JSON
    representations and must not let a caller index one object while storing
    another object's bytes.
    """
    if isinstance(parsed, dict):
        return (
            isinstance(supplied, dict)
            and parsed.keys() == supplied.keys()
            and all(_same_json_value(value, supplied[key]) for key, value in parsed.items())
        )
    if isinstance(parsed, list):
        return (
            isinstance(supplied, list)
            and len(parsed) == len(supplied)
            and all(_same_json_value(left, right) for left, right in zip(parsed, supplied))
        )
    if parsed is None or isinstance(parsed, (str, bool, int, float)):
        return type(parsed) is type(supplied) and parsed == supplied
    return False

#: 语料库内报告子目录名。
REPORTS_DIR = "reports"
#: 派生索引文件名（JSONL，一报告一行）。
MANIFEST_NAME = "manifest.jsonl"

#: 证据面：同一样本 × 同一版本 × 同一套规则，**脱壳前后看到的不是同一批内容**——
#: 脱壳后能读到壳内的 dex，端点与线索通常显著更多（实测某样本：静态 100 端点、脱壳后 239）。
#: 若不入主键，两份报告主键完全相同，后入库的那份被幂等跳过，
#: 结果是**更完整的那份被静默丢弃**——正是取证上最不该发生的一类损失。
_SURFACE_STATIC = "static"
_SURFACE_UNPACKED = "unpacked"
RELATION_INDEX_VERSION = "evidence-admission/1"


def evidence_surface(report: dict) -> str:
    """本次分析看到的证据面：脱壳产物 or 原始包。

    判据是脱壳路径写下的 ``meta.unpacked`` 标记，不靠端点数量之类的启发式——
    数量会随规则变化，标记不会。
    """
    return _SURFACE_UNPACKED if _meta(report).get("unpacked") else _SURFACE_STATIC


#: 库内主键字段：唯一标识"某样本 × 某版 fxapk × 某套规则 × 某个证据面"的一次分析。
KEY_FIELDS: tuple[str, ...] = (
    "sample_sha256", "tool_version", "ruleset_digest", "evidence_surface",
)

#: 主键字段的缺省值。``evidence_surface`` 是后加的一维，**存量 manifest 行没有这个字段**；
#: 不给缺省值的话，同一份存量报告在 reindex 前算出 ""、reindex 后算出 "static"，
#: 主键对不上、会被当成两条记录。缺省对齐到 static 后，存量记录的主键与路径都一字不变。
_KEY_DEFAULTS: dict[str, str] = {"evidence_surface": _SURFACE_STATIC}

#: manifest 里能被 ``corpus seen --by`` 反查的字段（值 → 命中记录）。
SEEN_FIELDS: tuple[str, ...] = ("sample_sha256", "package_name", "sign_sha256")
#: 其中**哈希类**字段（十六进制、大小写等价）——find_by 比对前两侧归一小写，避免传大写 SHA256 假阴性；
#: package_name 大小写敏感（com.Foo ≠ com.foo），**不归一**。
_HASH_SEEN_FIELDS: frozenset[str] = frozenset({"sample_sha256", "sign_sha256"})

#: key_iocs 每条报告最多摘取的高价值线索值数（供快速 grep，非全量）。
_MAX_KEY_IOCS = 8
#: 代表"应进情报平台当 IOC"的研判建议取值（与 report/ioc.py 对齐）。
_ADVICE_INVESTIGATE = "建议调证"
#: 文件名安全化：路径组件里非 [A-Za-z0-9._-] 的字符统一替换为下划线。
_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
#: 单个路径组件最大长度（真 sha256 恒 64 hex、tool_version/digest 都远短，仅防畸形超长 meta）。
_MAX_COMPONENT = 120
#: Windows 保留设备名（作为文件名 stem 会导致创建失败）——命中则加前缀规避。
_WIN_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
#: 派生占位身份的保留前缀（见 sample_identity）；真 sha256 是纯 hex，不可能以此开头。
_NOSHA_PREFIX = "nosha-"

#: 报告内容哈希（manifest 字段 ``report_bytes_sha256``）的来源标记。
#:
#: ★与 ``sample_sha256`` 是两回事，混同会出大事：sample_sha256 是**样本 APK 检材**的身份哈希
#:   （定"分析的是哪个检材"）；report_bytes_sha256 是**入库报告文件存盘原样字节**的哈希
#:   （定"这份存证自哈希钉下起有没有被改过一字节"）。字段名带 ``bytes`` 就是为了把两者拉开。
#:
#: 两个来源值的证据强度不同，绝不能在任何输出里长得一样：
#:   · ``ingest``   —— :func:`add_report` 在落盘同一时刻对即将写盘的字节计算，
#:     覆盖该存证的整个库内生命期；
#:   · ``backfill`` —— 事后按文件**当时**的内容补算，只证明「从补录那一刻起」未被改动，
#:     **不能**追溯证明补录之前没被改过。若补录前文件已被篡改，补录会把篡改后的内容钉成
#:     基准、verify 从此恒 ok——这正是补录必须打独立标记的原因：不打标记，就是在给一批
#:     来历不明的哈希发"入库即验"的合格证。
HASH_ORIGIN_INGEST = "ingest"
HASH_ORIGIN_BACKFILL = "backfill"


def _s(value: Any) -> str:
    """转字符串；None → 空串（用于路径/键，不留 None）。"""
    return "" if value is None else str(value)


def _safe_component(value: str, fallback: str) -> str:
    """把一个值净化成单个安全的路径组件：过滤非法字符 + 限长 + 规避 Windows 保留设备名（空 → fallback）。

    ★注意：本函数是**有损**映射（如 ``abc?123``/``abc*123`` 都 → ``abc_123``）；库内主键用的是**原始
    值**（见 _key_of），二者可能对不上 → 不同主键落同一路径。故 :func:`add_report` 写盘前有碰撞守卫，
    绝不静默覆写已入库的取证字节。
    """
    cleaned = (_UNSAFE_RE.sub("_", value).strip("._") or fallback)[:_MAX_COMPONENT]
    if cleaned.split(".", 1)[0].upper() in _WIN_RESERVED:
        cleaned = f"_{cleaned}"
    return cleaned


def _meta(report: dict) -> dict:
    """取 report 的 meta 子 dict（非 dict / 缺失 → 空 dict）。"""
    m = report.get("meta")
    return m if isinstance(m, dict) else {}


def sample_identity(report: dict) -> tuple[str, bool]:
    """求样本身份哈希：优先 ``meta.sample_sha256``；缺失（旧报告）→ 按报告内容派生占位哈希。

    Returns:
        (sample_sha256, synthetic)。synthetic=True 表示原报告无 sample_sha256（取证完整性功能
        之前产出的旧报告），此处按报告规范化内容算 ``nosha-<16hex>`` 占位——身份不确定但仍可入库、
        不塌缩、不谎报真实样本哈希。
    """
    real = _s(_meta(report).get("sample_sha256")).strip()
    # 拒绝把伪造的保留前缀当真实身份：否则一份 meta.sample_sha256="nosha-XXXX" 的报告能抢占某旧报告
    # 将来派生的占位身份、使真报告入库被幂等跳过、证据永不落盘（synthetic 命名空间必须保留）。
    if real and not real.startswith(_NOSHA_PREFIX):
        return real, False
    try:
        canonical = json.dumps(report, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        logger.warning("样本身份：报告无法规范化序列化，退回空占位")
        canonical = repr(report)
    digest = hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"{_NOSHA_PREFIX}{digest}", True


def _key_of(entry: dict) -> tuple[str, ...]:
    """从一条 manifest 记录取库内主键元组。

    缺字段取 ``_KEY_DEFAULTS`` 的缺省值——后加的主键维度在存量行里不存在，
    不归一就会让同一份报告在 reindex 前后算出两个不同主键。
    """
    return tuple(_s(entry.get(f)) or _KEY_DEFAULTS.get(f, "") for f in KEY_FIELDS)


def manifest_key(entry: Mapping[str, object]) -> tuple[str, ...]:
    """Return the stable four-part key of a manifest/catalog record."""
    return _key_of(dict(entry))


def visible_entries(entries: list[dict], *, include_quarantined: bool = False) -> list[dict]:
    """Hide explicitly quarantined records from normal queries by default."""
    if include_quarantined:
        return list(entries)
    return [
        entry
        for entry in entries
        if entry.get("record_state", corpus_catalog.RECORD_ACTIVE)
        != corpus_catalog.RECORD_QUARANTINED
    ]


_CASE_IOC_FIELDS: tuple[str, ...] = (
    "key_iocs",
    "domains",
    "cname_edges",
    "remote_config_objects",
)


def _sanitize_case_ioc_projection(entry: dict) -> dict:
    """Fail closed for legacy/unmarked case-level IOC projections."""
    row = dict(entry)
    # The marker means the projection was computed by the current
    # scope-aware extractor.  It is sufficient even when the source report is
    # an older schema: producer-owned remote_config_artifacts remain valid,
    # while Lead/Endpoint-derived values were gated during this reindex/add.
    # Pre-marker manifest rows still fail closed regardless of schema label.
    if row.get("case_ioc_scope_indexed") is not True:
        for field in _CASE_IOC_FIELDS:
            row[field] = []
    if row.get("relation_index_version") != RELATION_INDEX_VERSION:
        for field in ("key_iocs", "domains", "cname_edges", "remote_config_objects"):
            row[field] = []
        row["relation_status"] = "unknown"
    return row


DERIVED_INDEX_DIR = ".derived_index"

#: Entry-count threshold for automatic single-shot SQLite WAL routing.
#: Corpora with strictly fewer non-empty manifest rows use the lightweight
#: in-memory streaming path to avoid per-invocation SQLite/WAL and ACL overhead.
DERIVED_INDEX_MIN_ROWS = 256

#: Byte-size fast cutoff below which a valid manifest cannot contain
#: ``DERIVED_INDEX_MIN_ROWS`` entries (every valid row has >= 96 UTF-8 bytes
#: for its four mandatory keys).
DERIVED_INDEX_MIN_BYTES = DERIVED_INDEX_MIN_ROWS * 64

#: Hard byte cap for the route-decision scan; larger manifests route directly
#: to SQLite WAL without scanning the full file.
DERIVED_INDEX_ROUTE_SCAN_MAX_BYTES = 2 * 1024 * 1024

_DERIVED_INDEX_SCAN_CHUNK_BYTES = 65_536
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
    man = _stat_source_file(manifest_path(root))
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


def should_use_derived_index(
    corpus_dir: str | Path,
    *,
    min_rows: int = DERIVED_INDEX_MIN_ROWS,
    min_bytes: int | None = None,
    max_scan_bytes: int = DERIVED_INDEX_ROUTE_SCAN_MAX_BYTES,
) -> bool:
    """Deterministic, bounded route heuristic: SQLite WAL iff corpus is large.

    Returns ``False`` when ``manifest.jsonl`` is missing, empty, smaller than
    ``min_bytes`` (defaults to ``min_rows * 64``), or contains strictly fewer
    than ``min_rows`` non-empty lines within ``max_scan_bytes``.  Never writes
    files, never reads ``reports/``, never implies coverage, and never bypasses
    manifest/catalog verification (both routes return identical materialized rows).
    """
    if min_rows < 1:
        raise ValueError("min_rows must be >= 1")
    byte_floor = min_rows * 64 if min_bytes is None else min_bytes
    if byte_floor < 0:
        raise ValueError("min_bytes must be >= 0")
    if max_scan_bytes < 1:
        raise ValueError("max_scan_bytes must be >= 1")

    root_dir = Path(corpus_dir)
    try:
        root_st = os.lstat(root_dir)
    except OSError:
        return False
    if _is_reparse_or_symlink_stat(root_st) or not stat.S_ISDIR(root_st.st_mode):
        return False

    path = manifest_path(root_dir)
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if (
        _is_reparse_or_symlink_stat(st)
        or not stat.S_ISREG(st.st_mode)
        or st.st_nlink > 1
    ):
        return False
    if st.st_size == 0 or st.st_size < byte_floor:
        return False
    if st.st_size > max_scan_bytes:
        return True

    non_empty_lines = 0
    bytes_read = 0
    line_has_content = False
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            fst = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(fst.st_mode)
                or fst.st_nlink > 1
                or (st.st_ino != 0 and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino))
            ):
                return False
            while bytes_read < max_scan_bytes:
                chunk = handle.read(
                    min(_DERIVED_INDEX_SCAN_CHUNK_BYTES, max_scan_bytes - bytes_read)
                )
                if not chunk:
                    break
                bytes_read += len(chunk)
                parts = chunk.split(b"\n")
                for part in parts[:-1]:
                    if line_has_content or part.strip():
                        non_empty_lines += 1
                        if non_empty_lines >= min_rows:
                            return True
                    line_has_content = False
                tail = parts[-1]
                if tail and not line_has_content and tail.strip():
                    line_has_content = True
            if bytes_read >= max_scan_bytes and handle.read(1):
                return True
    except OSError:
        return False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                logger.debug("manifest route scan close failed")
    if line_has_content:
        non_empty_lines += 1
    return non_empty_lines >= min_rows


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
        f"catalog:{catalog_rev}\nmanifest:{manifest_rev}\nrelation:{RELATION_INDEX_VERSION}".encode(
            "utf-8"
        )
    ).hexdigest()
    return backend.CorpusRevision(
        revision_id=combined,
        source_fingerprint=f"catalog={catalog_rev};manifest={manifest_rev}",
        manifest_version=str(RELATION_INDEX_VERSION),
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
            _sanitize_case_ioc_projection(corpus_catalog.materialize(entry, []))
            for entry in manifest_entries
        ]
    catalog_by_key = {corpus_catalog.key_of(row): row for row in catalog_rows}
    out: list[dict] = []
    for entry in manifest_entries:
        annotation = catalog_by_key.get(corpus_catalog.key_of(entry))
        row_catalog = [annotation] if annotation is not None else []
        out.append(
            _sanitize_case_ioc_projection(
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
        and not should_use_derived_index(root, min_rows=min_rows)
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
        manifest_before = manifest_revision(root)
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
            or manifest_revision(root) != manifest_before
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
        manifest_before = manifest_revision(root)
        catalog_rows = corpus_catalog.load_catalog_strict(root)
        manifest_entries = load_manifest_strict(root)
        if stamp_before is not None and _corpus_source_stamp(root) != stamp_before:
            continue
        if (
            corpus_catalog.catalog_revision(root) != catalog_before
            or manifest_revision(root) != manifest_before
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
            and manifest_revision(root) == manifest_before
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
        if sqlite_index is None and not should_use_derived_index(
            root, min_rows=min_rows
        ):
            return _load_materialized_streaming(root)
        effective_use_derived = True
    else:
        effective_use_derived = bool(use_derived_index)

    for _attempt in range(5):
        stamp_before = _corpus_source_stamp(root) if effective_use_derived else None
        catalog_before = corpus_catalog.catalog_revision(root)
        manifest_before = manifest_revision(root)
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
                    and manifest_revision(root) == manifest_before
                ):
                    return cached
                continue
        catalog_rows = corpus_catalog.load_catalog_strict(root)
        manifest_entries = load_manifest_strict(root)
        if (
            corpus_catalog.catalog_revision(root) != catalog_before
            or manifest_revision(root) != manifest_before
        ):
            continue
        corpus_catalog.assert_manifest_catalog_coverage(
            manifest_entries, catalog_rows, root
        )
        materialized = _materialize_manifest_rows(manifest_entries, catalog_rows)
        if (
            corpus_catalog.catalog_revision(root) == catalog_before
            and manifest_revision(root) == manifest_before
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
                    or manifest_revision(root) != manifest_before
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
        manifest_rev = manifest_revision(self._root)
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
                        and manifest_revision(self._root) == manifest_rev
                    ):
                        return cached
        return load_materialized_manifest(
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
            or manifest_revision(self._root) != manifest_rev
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
        version = _s(entry.get("tool_version")).strip() or "unknown"
        row = out.setdefault(
            version,
            {"records": 0, "active": 0, "quarantined": 0, "development": False},
        )
        record_count = row.get("records")
        row["records"] = (record_count if isinstance(record_count, int) else 0) + 1
        state = _s(entry.get("record_state")) or corpus_catalog.RECORD_ACTIVE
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
    meta = _meta(report)
    sha, _synthetic = sample_identity(report)
    sha_dir = _safe_component(sha, "unknown")
    tv = _safe_component(_s(meta.get("tool_version")) or "unknown", "unknown")
    digest = _safe_component(_s(meta.get("ruleset_digest")) or "unknown", "unknown")
    surface = evidence_surface(report)
    suffix = "" if surface == _SURFACE_STATIC else f"_{_safe_component(surface, 'unknown')}"
    return f"{REPORTS_DIR}/{sha_dir}/{tv}_{digest}{suffix}.report.json"


def _key_iocs(report: dict) -> list[str]:
    """从 leads 摘取高价值线索值（is_c2 或 advice=建议调证）供快速 grep，去重、限量。

    ★``shape_uncertain`` 的值不收：它们的地址性尚未确证（形态与版本号无法区分）。串案时
    两个毫不相干的样本恰好含同一个版本号字面，会被呈现成「共享基础设施」——那是凭空造出
    一条串案信号，方向上正是本项目最重的那类错误。要串案，先把它确证成地址。
    """
    out: list[str] = []
    seen: set[str] = set()
    from fxapk.core.admission import admitted_refs
    for lead in project_serialized_leads(report):
        if not admitted_refs(lead.get("source_refs") or [], "corpus_relation"):
            continue
        if not (lead.get("is_c2") or lead.get("advice") == _ADVICE_INVESTIGATE):
            continue
        if lead.get("shape_uncertain"):
            continue
        value = _s(lead.get("value")).strip()
        if value and value not in seen:
            seen.add(value)
            out.append(value)
        if len(out) >= _MAX_KEY_IOCS:
            break
    return out


def _remote_config_objects(report: dict) -> list[dict]:
    """报告引用的远程配置对象，供跨样本串联「同一 OSS 对象 / 同一份配置」。

    取下载解码产物的 ``(source_url, sha256)``（producer 写入的
    meta["remote_config_artifacts"]）并上**显式 case_evidence** 的 ``REMOTE_CONFIG`` 线索 URL。
    artifact 是报告生产阶段的逐案事实，暂不套用 Lead scope；Lead 缺/坏 scope 一律不索引。
    """
    from fxapk.core.admission import admitted_refs

    objects: dict[str, dict] = {}
    for art in _meta(report).get("remote_config_artifacts") or []:
        if not isinstance(art, dict):
            continue
        url = _s(art.get("source_url")).strip()
        if url:
            objects.setdefault(url, {"url": url, "sha256": _s(art.get("sha256")).strip().lower() or None})
    for lead in project_serialized_leads(report):
        if (
            lead.get("category") == "REMOTE_CONFIG"
            and serialized_has_case_evidence(lead, "source_refs")
            and admitted_refs(lead.get("source_refs") or [], "corpus_relation")
        ):
            url = _s(lead.get("value")).strip()
            if url:
                objects.setdefault(url, {"url": url, "sha256": None})
    return [objects[url] for url in sorted(objects)]


def _normalize_domain(value: object) -> str:
    """用于串案索引的域名规范化（大小写不敏感、DNS 末点等价）。"""
    return _s(value).strip().lower().rstrip(".")


def _has_case_runtime_dns_evidence(endpoint: Mapping[str, object]) -> bool:
    from fxapk.core.admission import admitted_refs

    evidences = endpoint.get("evidences")
    if not isinstance(evidences, list):
        return False
    eligible_refs = admitted_refs(evidences, "corpus_relation")
    return any(
        isinstance(evidence, Mapping)
        and _s(evidence.get("scope")) == "case_evidence"
        and _s(evidence.get("source")) == "runtime-pcap"
        and _s(evidence.get("location")) == "pcap-dns"
        for evidence in eligible_refs
    )


def _domain_control_iocs(report: dict) -> tuple[list[str], list[dict[str, str]]]:
    """提取逐案报告内的域名及**明确观测** CNAME 边。

    只收报告自身的 endpoints/leads，不读取同目录批次附件，避免批次汇总被误算成每案命中。
    ``dns`` 仅在 provider 状态为 hit（或报告完全没有 source_status 的真正旧格式）时可用；失败/
    无记录/跳过后的残留 payload 不得进索引。``dns_runtime`` 是逐案运行时观测，不受被动 DNS
    provider 状态抑制。旧版 ``dns.cname`` 没有 RR owner，只能补域名集合，不能臆造边；带 from/to
    的 ``cname_edges`` 才进入边索引。
    """
    domains: set[str] = set()
    edges: set[tuple[str, str]] = set()
    from fxapk.core.admission import admitted_refs
    for lead in project_serialized_leads(report):
        if (
            serialized_has_case_evidence(lead, "source_refs")
            and admitted_refs(lead.get("source_refs") or [], "corpus_relation")
            and _s(lead.get("category")).upper() == "DOMAIN"
        ):
            value = _normalize_domain(lead.get("value"))
            if value:
                domains.add(value)
    for endpoint in report.get("endpoints") or []:
        if (
            not isinstance(endpoint, dict)
            or not serialized_has_case_evidence(endpoint, "evidences")
            or not admitted_refs(endpoint.get("evidences") or [], "corpus_relation")
            or _s(endpoint.get("kind")).lower() != "domain"
        ):
            continue
        value = _normalize_domain(endpoint.get("value"))
        if value:
            domains.add(value)
        enrichment = endpoint.get("enrichment")
        if not isinstance(enrichment, dict):
            continue
        dns_runtime = enrichment.get("dns_runtime")
        runtime_block = (
            dns_runtime
            if isinstance(dns_runtime, dict) and _has_case_runtime_dns_evidence(endpoint)
            else {}
        )
        for block in (provider_payload_if_hit(enrichment, "dns"), runtime_block):
            for cname in block.get("cname") or []:
                target = _normalize_domain(cname)
                if target:
                    domains.add(target)
            for edge in block.get("cname_edges") or []:
                if not isinstance(edge, dict):
                    continue
                src = _normalize_domain(edge.get("from"))
                dst = _normalize_domain(edge.get("to"))
                if src and dst:
                    domains.update((src, dst))
                    edges.add((src, dst))
    return sorted(domains), [
        {"from": src, "to": dst} for src, dst in sorted(edges)
    ]


#: 构建标识的合法形态：编译器写进 ``__FILE__`` 的路径段，长度与字符集都有限。
#: 过长/含路径分隔符的一律丢——那是提取没切干净，不是标识。
_MAX_BUILD_ID = 80
_BUILD_ID_BAD = frozenset("/\\\n\r\t")

#: 进**串案维度**所需的最少残留路径数。
#:
#: 真实的构建环境会在几十个源文件里留下痕迹；只留下一两条路径的，分不清是构建环境
#: 还是「恰好被引用的某个文件」——而串案对假阳性最敏感：一条噪音就能把两个互不相干的
#: 案件聚成一簇，读的人会当成并案依据。
#:
#: 阈值经真实检材实测标定，两侧分得很开、中间是空的：
#:   · 已核实的真构建环境 —— 路径数为**两位数**；
#:   · 实测噪音 3 个 —— 路径数 **1 – 2**：
#:       ``c:/content/test-UHD-HEVC_01_FMV_Med_track1.hvc``（HEVC 测试码流）、
#:       ``z:/jc/units/javascript.jc``（JavaCC 语法文件）、
#:       ``e:/tingyunandroid-oom/koom-*``（第三方 APM/OOM 监控库）。
#: 取 3 而非贴着 26，是给「路径少但真实」的环境留余量：宁可放进来几条弱证据，
#: 也不要把真环境挡在门外——门槛是为了挡噪音，不是为了挑最强的。
#:
#: ★只作用于串案维度：分析器的 ``meta.build_provenance`` 仍**全量如实**记录，
#:   人核报告看得到全部，这里只决定「哪些够格拿去跨案聚簇」。
_MIN_BUILD_PATHS = 3


def _build_environments(report: dict) -> list[dict]:
    """报告登记的**自建构建环境标识**（meta["build_provenance"]，由 build_provenance 分析器产）。

    ★为什么这比 .so 哈希更耐用：同源库的文件名与 sha256 可以逐份不同，文件名锚与
    :func:`_native_lib_hashes` 反查因此双双失效；而构建路径是编译器写进 ``__FILE__`` 的，
    对**已编译产物**做改名、重打包、重签名都动不了它。

    ★但它不是终审，别当成并案依据：重新编译（换机器、换 CI 工作区、换项目根目录）就会改写它；
    相同标识只说明构建环境相同，是否同一主体须另有独立证据。反向的"标识不同"同理——
    足以排除"同一次构建环境"，不足以单独排除同一主体。

    ★只收 ``self_hosted`` 那层：第三方 SDK 的构建路径会随源码继承进来（如某开源客户端作者的
    开发机目录出现在 多个样本里），拿它串案会把互不相干的样本串成一团，还会把无关的开源作者
    卷进来。分层由分析器负责，这里只信它的 self_hosted 分类。
    """
    out: dict[str, dict] = {}
    prov = _meta(report).get("build_provenance")
    if not isinstance(prov, dict):
        return []
    for item in prov.get("self_hosted") or []:
        if isinstance(item, dict):
            ident = _s(item.get("identifier") or item.get("root")).strip()
            root = _s(item.get("root")).strip() or None
            count = item.get("count")
        else:
            ident, root, count = _s(item).strip(), None, None
        if not ident or len(ident) > _MAX_BUILD_ID or any(c in _BUILD_ID_BAD for c in ident):
            continue
        # 残留路径太少 → 不够格进串案维度（见 _MIN_BUILD_PATHS）。
        # count 缺失（旧报告没这个字段）时**放行**：不因少个字段就丢掉已有数据。
        if isinstance(count, int) and count < _MIN_BUILD_PATHS:
            continue
        out.setdefault(ident, {"identifier": ident, "root": root})
    return [out[k] for k in sorted(out)]


def find_by_build_env(entries: list[dict], value: str) -> list[dict]:
    """反查用同一构建环境打出来的样本（列表维度，故不走 :func:`find_by`）。

    大小写敏感：构建标识是开发方自己写的字面量，``Env0000-Aaaa`` 与 ``env0000-aaaa`` 不应等同。
    空值 → 空列表。绝不抛。
    """
    target = _s(value).strip()
    if not target:
        return []
    return [
        e for e in entries
        if any(_s(b.get("identifier")).strip() == target
               for b in (e.get("build_environments") or []) if isinstance(b, dict))
    ]


def shared_build_environments(entries: list[dict]) -> list[dict]:
    """跨样本共享的构建环境簇：同一标识被 **≥2 个不同样本** 使用。

    返回按样本数降序的 ``[{identifier, root, samples: [...]}]``。绝不抛。
    """
    groups: dict[str, set[str]] = {}
    roots: dict[str, str | None] = {}
    for entry in entries:
        sample = _s(entry.get("sample_sha256")).strip().lower()
        if not sample:
            continue
        for b in entry.get("build_environments") or []:
            if not isinstance(b, dict):
                continue
            ident = _s(b.get("identifier")).strip()
            if ident:
                groups.setdefault(ident, set()).add(sample)
                roots.setdefault(ident, b.get("root"))
    out = [
        {"identifier": k, "root": roots.get(k), "samples": sorted(v)}
        for k, v in groups.items() if len(v) >= 2
    ]
    out.sort(key=lambda c: (-len(c["samples"]), c["identifier"]))
    return out


_RECOGNIZED_NATIVE_STRUCT_SCHEMAS: frozenset[str] = frozenset({"elf-struct-v1"})
_RECOGNIZED_NATIVE_STRUCT_FAILURE_STATUSES: frozenset[str] = frozenset(
    {"malformed", "generic_only", "conflict"}
)


def native_struct_shape_invalid(item: Mapping[str, Any]) -> bool:
    if item.get("struct_invalid_shape") is True:
        return True

    raw_schema = item.get("struct_schema")
    schema = raw_schema.strip() if isinstance(raw_schema, str) and len(raw_schema) <= 64 else ""
    if raw_schema is not None and (
        not schema or len(schema) > 64 or any(ord(c) < 32 for c in schema)
    ):
        return True

    raw_status = item.get("struct_status")
    status = raw_status.strip() if isinstance(raw_status, str) and len(raw_status) <= 64 else ""
    if raw_status is not None and status not in {
        "ok", "malformed", "generic_only", "unavailable", "conflict"
    }:
        return True

    raw_struct = item.get("struct_sha256")
    if raw_struct is not None and (not isinstance(raw_struct, str) or len(raw_struct) > 64):
        return True
    if "struct_exclusion_sha256" in item:
        raw_exclusion = item.get("struct_exclusion_sha256")
        if (
            item.get("alias_coverage") != "incomplete"
            or status not in {"ok", "unavailable"}
            or not isinstance(raw_exclusion, str)
            or len(raw_exclusion) != 64
            or any(c not in "0123456789abcdefABCDEF" for c in raw_exclusion)
            or (isinstance(raw_struct, str) and raw_struct.strip().lower() != raw_exclusion.lower())
        ):
            return True
    if raw_struct is None:
        return status == "ok"
    digest = raw_struct.strip().lower() if isinstance(raw_struct, str) else ""
    return (
        status != "ok"
        or not schema
        or len(digest) != 64
        or any(c not in "0123456789abcdef" for c in digest)
    )


NATIVE_ALIAS_LIMIT = 32


def native_aliases_require_review(item: Mapping[str, Any], field: str) -> bool:
    """Absent legacy coverage is allowed; present non-complete coverage is not."""
    return field in item and item[field] != "complete"


def native_measured_aliases(item: Mapping[str, Any]) -> tuple[set[str], bool]:
    """Read bounded basename-only aliases; invalid or truncated aliases imply incomplete coverage."""
    aliases: set[str] = set()
    raw = item.get("native_aliases")
    incomplete = native_aliases_require_review(item, "alias_coverage") or item.get("native_aliases_overflow") is True
    if "native_aliases" in item:
        if not isinstance(raw, list):
            incomplete = True
        else:
            incomplete = incomplete or len(raw) > NATIVE_ALIAS_LIMIT
            for name in raw[:NATIVE_ALIAS_LIMIT]:
                if (
                    not isinstance(name, str) or not name or len(name) > 512
                    or "/" in name or chr(92) in name or any(ord(c) < 32 for c in name)
                ):
                    incomplete = True
                    continue
                aliases.add(name.lower())
    name = item.get("name")
    if isinstance(name, str) and len(name) <= 512:
        base = posixpath.basename(name.replace(chr(92), "/")).strip().lower()
        if base and len(base) <= 512 and not any(ord(c) < 32 for c in base):
            aliases.add(base)
    elif name is not None:
        incomplete = True
    return aliases, incomplete or not aliases


_MAX_NATIVE_CONFLICT_DIGESTS = 16


def native_struct_conflict_exclusions(item: Mapping[str, Any]) -> tuple[set[str], bool]:
    """Parse bounded conflict-only measurements without admitting structural support."""
    schema = item.get("struct_schema")
    if not isinstance(schema, str) or len(schema) > 64 or schema.strip() not in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS:
        return set(), False
    if "struct_conflict_exclusions" not in item:
        return set(), item.get("struct_conflict_exclusions_truncated") is True
    raw = item.get("struct_conflict_exclusions")
    if item.get("struct_status") != "conflict" or not isinstance(raw, list):
        return set(), True
    digests = {
        value.lower()
        for value in raw[:_MAX_NATIVE_CONFLICT_DIGESTS]
        if isinstance(value, str) and len(value) == 64
        and all(c in "0123456789abcdefABCDEF" for c in value)
    }
    unreadable = any(
        not isinstance(value, str) or len(value) != 64
        or any(c not in "0123456789abcdefABCDEF" for c in value)
        for value in raw[:_MAX_NATIVE_CONFLICT_DIGESTS]
    )
    return digests, unreadable or len(raw) > _MAX_NATIVE_CONFLICT_DIGESTS or (
        item.get("struct_conflict_exclusions_truncated") is True
    )


_MAX_NATIVE_PROJECTION_ROWS = 256


def _native_lib_projection(report: dict) -> tuple[list[dict], bool, bool]:
    """报告登记的 App .so 指纹（meta["native_lib_hashes"]，由 native_fingerprint 分析器产）。

    每项 ``{name, sha256, size}``：
    - 同一字节 SHA 的任一行含 ``alias_coverage="incomplete"`` 时保留该标记；
    - 同一字节 SHA 的任一行含形状无效的可选结构字段或已有 ``struct_invalid_shape=True`` 时，保留该标记；
    - 仅当同一字节 SHA 无上述标记，且在已识别 ``struct_schema`` 下存在唯一有效 ``ok`` 声明时，透传
      ``struct_sha256`` / ``struct_status="ok"`` / ``struct_schema``；
    - 同一字节 SHA 在已识别 ``struct_schema`` 下存在失败（``malformed`` / ``generic_only``）
      或矛盾/畸形声明时，保留不含 ``struct_sha256`` 的受控标记（``struct_status`` +
      ``struct_schema``），防止 linkage 把失败或矛盾行误当成未评估（``unavailable``/legacy）；
    - 真正未评估的 ``unavailable``（``struct_sha256=None``）、旧报告或未识别版本保持裸精确字节项。

    供 ``corpus seen --by so_sha256`` 召回字节相同或名称相同的候选。
    SHA-256 相同只证明所取字节相同；名称或结构哈希相同甚至不证明字节相同。
    均不能单独认定家族或主体。按 sha256 去重排序确定；空/坏 → 空列表。绝不抛。
    """
    objects: dict[str, dict[str, Any]] = {}
    recognized_claims: dict[str, set[tuple[str, str, str | None]]] = {}
    exclusion_claims: dict[str, set[tuple[str, str]]] = {}
    aliases_by_sha: dict[str, set[str]] = {}
    conflict_digests: dict[str, set[str]] = {}

    def remember_claim(sha: str, claim: tuple[str, str, str | None]) -> None:
        claims = recognized_claims.setdefault(sha, set())
        if claim in claims:
            return
        if len(claims) < _MAX_NATIVE_CONFLICT_DIGESTS:
            claims.add(claim)
            return
        objects[sha]["struct_conflict_exclusions_truncated"] = True
        def key(row: tuple[str, str, str | None]) -> tuple[str, str, str]:
            return row[0], row[1], row[2] or ""
        highest = max(claims, key=key)
        if key(claim) < key(highest):
            claims.remove(highest)
            claims.add(claim)

    def remember_exclusion(sha: str, claim: tuple[str, str]) -> None:
        claims = exclusion_claims.setdefault(sha, set())
        if claim in claims:
            return
        if len(claims) < _MAX_NATIVE_CONFLICT_DIGESTS:
            claims.add(claim)
            return
        objects[sha]["struct_conflict_exclusions_truncated"] = True
        last = max(claims)
        if claim < last:
            claims.remove(last)
            claims.add(claim)

    raw_rows = _meta(report).get("native_lib_hashes")
    if not isinstance(raw_rows, list):
        return [], False, raw_rows is not None
    projection_truncated = len(raw_rows) > _MAX_NATIVE_PROJECTION_ROWS
    alias_coverage_incomplete = False
    # Bound the total row and per-digest state before allocating any entries.
    for h in raw_rows[:_MAX_NATIVE_PROJECTION_ROWS]:
        if not isinstance(h, dict):
            alias_coverage_incomplete = True
            continue
        raw_sha = h.get("sha256")
        if not isinstance(raw_sha, str) or len(raw_sha) > 64:
            alias_coverage_incomplete = True
            continue
        sha = raw_sha.strip().lower()
        # ★形状校验：sha256 须 64 位十六进制——否则坏/导入的旧报告能凭任意串（截断哈希 / 占位符 / 路径）
        #   造出虚假的共享哈希候选簇。size 须非负 int，否则记 None。不合形状即丢，绝不索引。
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            alias_coverage_incomplete = True
            continue
        size = h.get("size")
        raw_name = h.get("name")
        name = raw_name.strip() if isinstance(raw_name, str) and len(raw_name) <= 512 else ""
        if sha not in objects:
            objects[sha] = {
                "name": name or None,
                "sha256": sha,
                "size": size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None,
            }
        elif name and native_anchor_weakness(name) is not None:
            current_name = objects[sha]["name"]
            if current_name is None or native_anchor_weakness(current_name) is None or name < current_name:
                objects[sha]["name"] = name
        observed, dropped = native_measured_aliases(h)
        aliases = aliases_by_sha.get(sha, set()) | observed
        raw_aliases = h.get("native_aliases")
        if (
            h.get("native_aliases_overflow") is True
            or (isinstance(raw_aliases, list) and len(raw_aliases) > NATIVE_ALIAS_LIMIT)
            or len(aliases) > NATIVE_ALIAS_LIMIT
        ):
            objects[sha]["native_aliases_overflow"] = True
        if dropped or len(aliases) > NATIVE_ALIAS_LIMIT or h.get("alias_coverage") == "incomplete":
            objects[sha]["alias_coverage"] = "incomplete"
        retained = sorted(aliases)[:NATIVE_ALIAS_LIMIT]
        # Keep one deterministically chosen observed SDK/packer alias even when
        # it falls outside the lexical prefix. It is negative evidence only.
        weak_aliases = [(reason, alias) for alias in aliases if (reason := native_anchor_weakness(alias))]
        if retained and weak_aliases:
            _, weakest_alias = min(weak_aliases)
            if weakest_alias not in retained:
                retained[-1] = weakest_alias
        aliases_by_sha[sha] = set(retained)
        inherited, truncated = native_struct_conflict_exclusions(h)
        negative = conflict_digests.get(sha, set()) | inherited
        raw_schema = h.get("struct_schema")
        schema = raw_schema.strip() if isinstance(raw_schema, str) and len(raw_schema) <= 64 else ""
        if truncated or len(negative) > _MAX_NATIVE_CONFLICT_DIGESTS:
            objects[sha]["struct_conflict_exclusions_truncated"] = True
            if schema in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS:
                objects[sha]["struct_schema"] = schema
        if negative:
            conflict_digests[sha] = set(sorted(negative)[:_MAX_NATIVE_CONFLICT_DIGESTS])
        raw_status = h.get("struct_status")
        raw_struct = h.get("struct_sha256")
        status = raw_status.strip() if isinstance(raw_status, str) and len(raw_status) <= 64 else ""
        struct_sha: str | None = None
        if isinstance(raw_struct, str) and len(raw_struct) <= 64:
            candidate = raw_struct.strip().lower()
            if len(candidate) == 64 and all(c in "0123456789abcdef" for c in candidate):
                struct_sha = candidate
        shape_invalid = native_struct_shape_invalid(h)
        if shape_invalid:
            objects[sha]["struct_invalid_shape"] = True
        if schema not in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS:
            continue
        if shape_invalid and status == "ok":
            remember_claim(sha, ("conflict", schema, None))
            continue
        raw_exclusion = h.get("struct_exclusion_sha256")
        if (
            not shape_invalid
            and h.get("alias_coverage") == "incomplete"
            and isinstance(raw_exclusion, str)
            and len(raw_exclusion) == 64
            and all(c in "0123456789abcdefABCDEF" for c in raw_exclusion)
        ):
            remember_exclusion(sha, (schema, raw_exclusion.lower()))
        if status == "unavailable" and raw_struct is None:
            continue
        if status == "ok" and struct_sha is not None:
            if h.get("alias_coverage") == "incomplete":
                remember_exclusion(sha, (schema, struct_sha))
            remember_claim(sha, ("ok", schema, struct_sha))
        elif status in _RECOGNIZED_NATIVE_STRUCT_FAILURE_STATUSES and raw_struct is None:
            remember_claim(sha, (status, schema, None))
        else:
            remember_claim(sha, ("conflict", schema, None))
    for sha, item in objects.items():
        aliases = aliases_by_sha[sha]
        primary_aliases, _ = native_measured_aliases(item)
        if aliases - primary_aliases:
            item["native_aliases"] = sorted(aliases)
        claims = recognized_claims.get(sha)
        if not claims:
            continue
        if len(claims) == 1:
            claim_status, claim_schema, claim_struct_sha = next(iter(claims))
            if claim_status == "ok" and claim_struct_sha is not None:
                if item.get("struct_invalid_shape") is True:
                    continue
                if item.get("alias_coverage") == "incomplete":
                    remember_exclusion(sha, (claim_schema, claim_struct_sha))
                    continue
                item["struct_sha256"] = claim_struct_sha
                item["struct_status"] = "ok"
                item["struct_schema"] = claim_schema
            else:
                item["struct_status"] = claim_status
                item["struct_schema"] = claim_schema
        else:
            schemas = sorted({claim_schema for _st, claim_schema, _ssha in claims})
            item["struct_status"] = "conflict"
            item["struct_schema"] = schemas[0]
    for sha, exclusions in exclusion_claims.items():
        item = objects[sha]
        claims = recognized_claims.get(sha, ())
        if len(exclusions) > 1 or any(
            claim_status == "ok" and claim_digest != exclusion_digest
            for claim_status, _claim_schema, claim_digest in claims
            for _exclusion_schema, exclusion_digest in exclusions
        ):
            schemas = {schema for schema, _digest in exclusions}
            schemas.update(claim_schema for _status, claim_schema, _digest in claims)
            item.pop("struct_sha256", None)
            item["struct_status"] = "conflict"
            item["struct_schema"] = min(schemas)
            continue
        schema, digest = next(iter(exclusions))
        if any(claim_status != "ok" for claim_status, _schema, _digest in claims):
            item["struct_status"] = "conflict"
            item["struct_schema"] = schema
            continue
        if item.get("struct_schema", schema) == schema:
            item["struct_exclusion_sha256"] = digest
            item.setdefault("struct_schema", schema)
            item.setdefault("struct_status", "unavailable")
    for sha, item in objects.items():
        if item.get("struct_status") != "conflict" and item.get("struct_invalid_shape") is not True:
            continue
        negative = conflict_digests.get(sha, set()) | {
            digest for status, _schema, digest in recognized_claims.get(sha, ())
            if status == "ok" and digest is not None
        } | {digest for _schema, digest in exclusion_claims.get(sha, ())}
        if len(negative) > _MAX_NATIVE_CONFLICT_DIGESTS:
            item["struct_conflict_exclusions_truncated"] = True
        if negative:
            item["struct_status"] = "conflict"
            item["struct_schema"] = min(
                schema for _, schema, _ in recognized_claims.get(sha, ())
            ) if recognized_claims.get(sha) else item.get("struct_schema", "elf-struct-v1")
            item.pop("struct_sha256", None)
            item.pop("struct_exclusion_sha256", None)
            item["struct_conflict_exclusions"] = sorted(negative)[:_MAX_NATIVE_CONFLICT_DIGESTS]
    return [objects[sha] for sha in sorted(objects)], projection_truncated, alias_coverage_incomplete


def _native_lib_hashes(report: dict) -> list[dict]:
    return _native_lib_projection(report)[0]


def _finding_ids(report: dict) -> list[str]:
    """报告命中的规则 id 去重排序（供规则库命中反查，Finding.id 即规则 id）。"""
    findings = report.get("findings")
    if not isinstance(findings, list):
        return []
    ids = {
        _s(f.get("id")).strip()
        for f in findings
        if isinstance(f, dict) and _s(f.get("id")).strip()
    }
    return sorted(ids)


def _count(report: dict, key: str) -> int:
    """report 顶层某列表字段的长度（非 list → 0）。"""
    v = report.get(key)
    return len(v) if isinstance(v, list) else 0


def _visibility_text_list(value: object) -> TypeGuard[list[str]]:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def visibility_summary(report: Any) -> dict | None:
    """``meta.visibility`` 的可比结构化指纹；**无求值（旧版报告）→ None**，与「求过值但全空」严格区分。

    给 ``corpus regress`` 用：换版后「受限主张凭空消失」是漏报放大器——办案人会把一句「未发现远程
    配置」当成已穷尽，而真相可能只是求值退化把警示弄丢了。这类退化此前完全在回归护网之外。

    ★只收**方向可判的结构化字段**。``notes``/``why``/``next_actions`` 的文案不入指纹：措辞一改
    全库样本都会被标「有变化」，人很快就不看 regress 输出了，真退化反被淹没。``next_actions``
    只记条数，因为「仍有受限主张、补法建议却归零」是有过先例的缺陷形态（见 pipeline 里可见性
    求值排序那段注释），值得单独看得见。

    ★字段缺失 / None 不得被读成「无受限主张」——那正是本函数要防的误读（同 :func:`advice_counts`
    的 None-vs-{} 教训）。畸形值一律折到 None，表现同「求值丢失」、会被标出而非静默吞掉。
    """
    return inspect_visibility(report)[0]


def inspect_visibility(report: Any, *, reconcile_java: bool = False) -> tuple[dict | None, bool]:
    """Return the fingerprint and whether a present assessment was malformed.

    Regression comparisons reconcile proven Java receipt conflicts; the manifest
    keeps the original saved assessment's fingerprint for reproducible indexing.
    """
    if not isinstance(report, dict):
        return None, False
    meta = _meta(report)
    visibility = meta.get("visibility")
    if visibility is None:  # Older reports used both omission and explicit null for "not assessed".
        return None, False
    summary = _project_visibility_fingerprint(visibility)
    if summary is None:
        return None, True
    if reconcile_java:
        from fxapk.core.visibility import project_saved_java_visibility

        corrected = project_saved_java_visibility(meta)
        if corrected is not visibility:
            summary = _project_visibility_fingerprint(corrected)
    return summary, summary is None


def _project_visibility_fingerprint(vis: object) -> dict | None:
    if not isinstance(vis, dict):
        return None
    raw_sources = vis.get("sources", {})
    raw_claims = vis.get("claims", {})
    blocked = vis.get("blocked_claims")  # An explicit empty list is evidence; absence is not.
    actions = vis.get("next_actions", [])
    degraded = vis.get("degraded", False)
    remediation = vis.get("remediation")
    if (
        not isinstance(raw_sources, dict)
        or not isinstance(raw_claims, dict)
        or not _visibility_text_list(blocked)
        or not _visibility_text_list(actions)
        or not isinstance(degraded, bool)
        or (remediation is not None and not isinstance(remediation, str))
    ):
        return None

    sources: dict[str, str] = {}
    for name, entry in raw_sources.items():
        if not isinstance(name, str):
            return None
        if isinstance(entry, str):
            continue  # Keep the existing corpus fingerprint for older scalar source entries.
        if not isinstance(entry, dict) or not isinstance(level := entry.get("visibility"), str):
            return None
        sources[name] = level

    claims: dict[str, dict[str, list[str]]] = {}
    for claim, entry in raw_claims.items():
        if not isinstance(claim, str) or not isinstance(entry, dict):
            return None
        missing = entry.get("missing_sources", [])
        unassessed = entry.get("unassessed_sources", [])
        if not _visibility_text_list(missing) or not _visibility_text_list(unassessed):
            return None
        # Confirmed missing and merely unassessed inputs have different effects on closure.
        claims[claim] = {"missing_sources": sorted(missing), "unassessed_sources": sorted(unassessed)}

    return {
        "blocked_claims": sorted(blocked),
        "sources": sources,
        "claims": claims,
        "degraded": degraded,
        "remediation": (remediation or None),
        "next_actions": len(actions),
    }


_REPACK_IDENTITY_VERDICTS = frozenset({"self_built", "repack_suspected", "unknown"})


def _repack_identity_verdict(report: dict) -> str | None:
    """Project only the bounded ownership verdict, never analyzer detail.

    ``meta.repack_identity`` also contains certificate and content-profile
    material.  Linkage needs only the ownership uncertainty gate; copying the
    full object would widen the corpus index and could turn unrelated report
    detail into an accidental feature.
    """
    raw = _meta(report).get("repack_identity")
    if not isinstance(raw, dict):
        return None
    verdict = raw.get("verdict")
    return verdict if isinstance(verdict, str) and verdict in _REPACK_IDENTITY_VERDICTS else None


_PASSIVE_JA4_MAX = 16
_PASSIVE_JA4_MAX_ROWS = 4096
_PASSIVE_JA4_MAX_EVIDENCE = 10000
_CANONICAL_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_JA4_CANONICAL_RE = re.compile(r"[tq](?:1[0-3]|s3|00)[di][0-9]{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}", re.ASCII)
_JA4S_CANONICAL_RE = re.compile(r"[tqd](?:1[0-3]|s[23]|d[1-3]|00)[0-9]{2}[0-9A-Za-z]{2}_[0-9a-f]{4}_[0-9a-f]{12}", re.ASCII)
_JA4X_CANONICAL_RE = re.compile(r"[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}", re.ASCII)


def _passive_pcap_fingerprints(
    report: dict, provenance_key: str, pattern: re.Pattern[str]
) -> list[str]:
    """Project bounded canonical passive TLS/QUIC fingerprints from case-scoped PCAP evidence."""
    if not isinstance(report, Mapping):
        return []
    raw_endpoints = report.get("endpoints")
    if raw_endpoints is None:
        endpoints: list[object] = []
    elif not isinstance(raw_endpoints, list) or len(raw_endpoints) > _PASSIVE_JA4_MAX_ROWS:
        return []
    else:
        endpoints = raw_endpoints
    raw_leads = report.get("leads")
    if raw_leads is not None and (not isinstance(raw_leads, list) or len(raw_leads) > _PASSIVE_JA4_MAX_ROWS):
        return []
    leads = project_serialized_leads(report)
    if len(endpoints) + len(leads) > _PASSIVE_JA4_MAX_ROWS:
        return []
    fps: set[str] = set()
    evidence_lists: list[object] = []
    for endpoint in endpoints:
        if isinstance(endpoint, Mapping):
            evidence_lists.append(endpoint.get("evidences"))
    for lead in leads:
        evidence_lists.append(lead.get("source_refs"))
        if "evidences" in lead:
            evidence_lists.append(lead.get("evidences"))
    reviewed_evidence = 0
    for evidences in evidence_lists:
        if evidences is None:
            continue
        if not isinstance(evidences, list):
            return []
        reviewed_evidence += len(evidences)
        if reviewed_evidence > _PASSIVE_JA4_MAX_EVIDENCE:
            return []
        for evidence in evidences:
            if (
                not isinstance(evidence, Mapping)
                or evidence.get("location") != "pcap"
                or evidence.get("scope") != "case_evidence"
            ):
                continue
            provenance = evidence.get("provenance")
            if not isinstance(provenance, Mapping):
                continue
            raw_vals = provenance.get(provenance_key)
            if raw_vals is None:
                continue
            if not isinstance(raw_vals, list) or len(raw_vals) > _PASSIVE_JA4_MAX:
                return []
            for item in raw_vals:
                if isinstance(item, str) and pattern.fullmatch(item):
                    fps.add(item)
    if not fps:
        return []
    return sorted(fps)[:_PASSIVE_JA4_MAX]


def _passive_ja4_fingerprints(report: dict) -> list[str]:
    """Project bounded canonical passive JA4 fingerprints from case-scoped PCAP evidence."""
    return _passive_pcap_fingerprints(report, "passive_ja4", _JA4_CANONICAL_RE)


def _passive_ja4s_fingerprints(report: dict) -> list[str]:
    """Project bounded canonical passive JA4S server fingerprints from case-scoped PCAP evidence."""
    return _passive_pcap_fingerprints(report, "passive_ja4s", _JA4S_CANONICAL_RE)


def _passive_ja4x_fingerprints(report: dict) -> list[str]:
    """Project bounded canonical passive JA4X cert fingerprints from case-scoped PCAP evidence."""
    return _passive_pcap_fingerprints(report, "passive_ja4x", _JA4X_CANONICAL_RE)


def manifest_entry(report: dict, case_id: str | None = None) -> dict:
    """把一份 report dict 提炼成一条 manifest 记录（纯函数，坏输入容错，绝不抛）。

    只提取索引/研判/可复现所需字段；报告全文另存于 :func:`report_relpath`。``case_id`` 仅供
    旧 manifest 调用方兼容；新写入以独立 catalog 的 ``case_ids`` 多对多关联为准。另有一对
    非派生的**机器**字段不在本函数里产：
    ``report_bytes_sha256`` / ``report_bytes_sha256_origin`` 由 :func:`add_report`（入库时）或
    :func:`backfill_report_hashes`（事后补录）追加在条目上、:func:`reindex` 按主键照抄继承——
    它们记录的是「哈希是什么时候钉下的」这一历史事实，从报告内容重算不出来（重算得到的是
    "此刻的哈希"，不是"当时的哈希"）。其余字段全部由报告内容决定 → reindex 可全量重建。
    """
    if not isinstance(report, dict):
        report = {}
    meta = _meta(report)
    sha, synthetic = sample_identity(report)
    classification = meta.get("app_classification")
    classification = classification if isinstance(classification, dict) else {}
    derived_only_classification = classification.get("derived_only") is True
    raw_direct_score = classification.get("direct_score")
    use_direct_score = derived_only_classification or (
        isinstance(raw_direct_score, (int, float))
        and not isinstance(raw_direct_score, bool)
    )
    domains, cname_edges = _domain_control_iocs(report)
    key_iocs = _key_iocs(report)
    remote_config_objects = _remote_config_objects(report)
    native_lib_hashes, native_input_truncated, native_alias_incomplete = _native_lib_projection(report)
    entry = {
        "relation_index_version": RELATION_INDEX_VERSION,
        "relation_status": (
            "qualified_candidates"
            if domains or cname_edges or key_iocs or remote_config_objects
            else "unknown"
        ),
        # ---- 库内主键 ----
        "sample_sha256": sha,
        "sample_sha256_synthetic": synthetic,
        "tool_version": _s(meta.get("tool_version")) or None,
        "ruleset_digest": _s(meta.get("ruleset_digest")) or None,
        # 证据面（static / unpacked）：脱壳前后看到的不是同一批内容，不入主键会丢掉更完整的那份。
        "evidence_surface": evidence_surface(report),
        # ---- 身份 / 版本 ----
        "package_name": _s(report.get("package_name") or meta.get("package_name")) or None,
        "version_name": meta.get("version_name"),
        "version_code": meta.get("version_code"),
        # 依赖版本（androguard 等）复现锚点：不入主键（避免改 corpus 路径 schema 冲击既有证据库），
        # 但登记于此，供 upsert 检出「同主键不同依赖版本」时告警（codex P1，不静默丢 dep 变体报告）。
        "dependency_versions": meta.get("dependency_versions")
        if isinstance(meta.get("dependency_versions"), dict) else None,
        # App .so 指纹（列表维度）：仅供 corpus seen --by so_sha256 召回待复核候选。
        "native_lib_hashes": native_lib_hashes,
        # 自建构建环境标识（列表维度）：.so 名与 sha256 都随机化时仍能串案的锚，见 _build_environments。
        "build_environments": _build_environments(report),
        # 签名证书摘要用于候选召回；共享证书不能单独证明家族、开发者或运营主体相同。
        "sign_sha256": meta.get("sign_sha256"),
        # ---- 加固 / 分类 ----
        "packer": meta.get("packer"),
        "is_hardened": bool(meta.get("is_hardened", False)),
        "app_type": "未定" if derived_only_classification else classification.get("type"),
        "app_score": (
            raw_direct_score if use_direct_score and isinstance(raw_direct_score, (int, float)) and not isinstance(raw_direct_score, bool)
            else (0.0 if derived_only_classification else classification.get("score"))
        ),
        # ---- 可信度 / 可复现 ----
        "mode": meta.get("mode"),
        "analysis_status": report.get("analysis_status"),
        "completeness": report.get("completeness"),
        "schema_version": report.get("schema_version"),
        # 证据可见性指纹（None = 该报告没做可见性求值，★不等于「没有受限主张」）。纯追加字段：
        # upsert 按主键幂等跳过，存量行须经 corpus reindex 全量重建才补齐，消费方须把缺字段当未知。
        "visibility": visibility_summary(report),
        # Scope-aware case-level IOC projection marker.  Query paths clear
        # these fields on legacy/unmarked rows until an explicit reindex.
        "case_ioc_scope_indexed": True,
        # ---- 旧单案兼容别名 + 定位 ----
        "case_id": case_id or None,
        "report_path": report_relpath(report),
        # ---- 计数 / 反查料 ----
        "counts": {
            "leads": _count(report, "leads"),
            "endpoints": _count(report, "endpoints"),
            "findings": _count(report, "findings"),
        },
        "finding_ids": _finding_ids(report),
        "key_iocs": key_iocs,
        # 域名控制面反查：完整域名与明确观测的 CNAME 边。共享 NS 不在此处自动升级为同控锚点。
        "domains": domains,
        "cname_edges": cname_edges,
        # ---- config-chain 跨样本串联维度（同 OSS 对象 / 同配置内容）----
        "remote_config_objects": remote_config_objects,
    }
    if native_alias_incomplete or native_aliases_require_review(meta, "native_alias_coverage"):
        entry["native_alias_coverage"] = "incomplete"
    # Omit the field when the analyzer did not produce a bounded verdict.
    # ``unknown`` is an explicit assessed verdict; missing means unassessed and
    # must keep linkage generation partial until the report is re-analysed.
    repack_verdict = _repack_identity_verdict(report)
    if repack_verdict is not None:
        entry["repack_identity_verdict"] = repack_verdict
    if native_input_truncated:
        entry["native_input_truncated"] = True
    if meta.get("native_struct_budget_exhausted") is True:
        entry["native_struct_budget_exhausted"] = True
    if meta.get("native_structure_unavailable") is True:
        entry["native_structure_unavailable"] = True
    passive_ja4 = _passive_ja4_fingerprints(report)
    if passive_ja4:
        entry["passive_ja4"] = passive_ja4
    passive_ja4s = _passive_ja4s_fingerprints(report)
    if passive_ja4s:
        entry["passive_ja4s"] = passive_ja4s
    passive_ja4x = _passive_ja4x_fingerprints(report)
    if passive_ja4x:
        entry["passive_ja4x"] = passive_ja4x
    return entry


# Public generic manifest replacement may carry caller-owned extension fields,
# but every field emitted by manifest_entry is a projection of immutable report
# bytes and can only be refreshed by add/reindex after digest/scope checks.
_REPORT_DERIVED_MANIFEST_FIELDS = (
    frozenset(manifest_entry({})) | {
        "repack_identity_verdict", "passive_ja4", "passive_ja4s", "passive_ja4x",
        "native_input_truncated", "native_alias_coverage",
        "native_struct_budget_exhausted", "native_structure_unavailable",
    }
) - {
    "case_id",  # legacy/catalog authority has a more specific guard below
    "report_path",  # immutable evidence locator has a specific guard below
}


# ---------------------------------------------------------------------------
# manifest 读写（JSONL；写走原子全量重写，非 append）
# ---------------------------------------------------------------------------


def manifest_path(corpus_dir: str | Path) -> Path:
    """语料库 manifest.jsonl 的完整路径。"""
    return Path(corpus_dir) / MANIFEST_NAME


class ManifestCorruptError(RuntimeError):
    """Raised when a mutation/query would discard malformed manifest facts."""

    def __init__(self, path: Path, diagnostics: list[dict[str, object]]) -> None:
        self.path = path
        self.diagnostics = diagnostics
        details = "; ".join(
            f"line {item.get('line', 0)}: {item.get('reason', 'invalid')}"
            for item in diagnostics
        )
        super().__init__(f"corpus manifest 损坏，拒绝继续 {path}: {details}")


class ManifestStaleError(RuntimeError):
    """Raised when a public manifest CAS would overwrite newer bytes."""


class ManifestIntegrityMutationError(RuntimeError):
    """Raised when generic manifest replacement would rewrite evidence anchors."""


class ManifestAuthorityMutationError(RuntimeError):
    """Raised when generic manifest replacement contradicts catalog authority."""


def _manifest_row_reason(entry: Mapping[str, object]) -> str | None:
    for field in ("sample_sha256", "tool_version", "ruleset_digest"):
        value = entry.get(field)
        if not isinstance(value, str) or not value.strip():
            return f"manifest {field} 必须是非空字符串"
    raw_path = entry.get("report_path")
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        return "manifest report_path 必须是非空相对路径"
    posix_path = PurePosixPath(raw_path)
    windows_path = PureWindowsPath(raw_path)
    if (
        posix_path.is_absolute()
        or windows_path.is_absolute()
        or bool(windows_path.drive)
        or ".." in posix_path.parts
        or ".." in windows_path.parts
    ):
        return "manifest report_path 必须留在 corpus 根内"
    path_parts = (
        posix_path.parts
        if posix_path.parts and posix_path.parts[0] == REPORTS_DIR
        else windows_path.parts
    )
    if (
        not path_parts
        or path_parts[0] != REPORTS_DIR
        or not path_parts[-1].endswith(".report.json")
    ):
        return "manifest report_path 必须位于 reports/ 且以 .report.json 结尾"
    if "evidence_surface" in entry and entry.get("evidence_surface") not in {
        _SURFACE_STATIC,
        _SURFACE_UNPACKED,
    }:
        return "manifest evidence_surface 非法"
    legacy_case = entry.get("case_id")
    if legacy_case is not None:
        if not isinstance(legacy_case, str):
            return "manifest case_id 必须是字符串或 null"
        try:
            normalized = corpus_catalog.normalize_case_id(legacy_case)
        except ValueError as exc:
            return f"manifest case_id 非法：{exc}"
        if normalized != legacy_case:
            return "manifest case_id 必须已按 NFC/首尾空白规则规范化"
    if "case_ids" in entry:
        case_ids = entry.get("case_ids")
        if not isinstance(case_ids, list):
            return "manifest case_ids 必须是数组"
        for case_id in case_ids:
            if not isinstance(case_id, str):
                return "manifest case_ids 只能包含字符串"
            try:
                normalized = corpus_catalog.normalize_case_id(case_id)
            except ValueError as exc:
                return f"manifest case_ids 非法：{exc}"
            if normalized != case_id:
                return "manifest case_ids 必须已规范化"
    return None


def _read_manifest_file(path: Path) -> tuple[list[dict], list[dict[str, object]]]:
    if not path.exists():
        return [], []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [], [{"line": 0, "reason": f"{type(exc).__name__}: {exc}"}]
    entries: list[dict] = []
    diagnostics: list[dict[str, object]] = []
    seen_keys: set[tuple[str, ...]] = set()
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(
                line,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
            )
        except (ValueError, RecursionError) as exc:
            diagnostics.append({"line": lineno, "reason": f"不是合法 JSON: {exc}"})
            continue
        if not isinstance(obj, dict):
            diagnostics.append({"line": lineno, "reason": "manifest 行必须是 JSON 对象"})
            continue
        reason = _manifest_row_reason(obj)
        if reason is not None:
            diagnostics.append({"line": lineno, "reason": reason})
            continue
        key = _key_of(obj)
        if key in seen_keys:
            diagnostics.append({"line": lineno, "reason": "manifest 主键重复"})
            continue
        seen_keys.add(key)
        entries.append(obj)
    return entries, diagnostics


def _log_manifest_diagnostics(path: Path, diagnostics: list[dict[str, object]]) -> None:
    for item in diagnostics:
        logger.warning(
            "manifest 第 %s 行损坏：%s：%s",
            item.get("line", 0),
            item.get("reason", "invalid"),
            path,
        )


def load_manifest(corpus_dir: str | Path) -> list[dict]:
    """读 manifest.jsonl → 记录列表。文件不存在 → 空列表；坏行记 warning 跳过、绝不抛。"""
    return load_manifest_file(manifest_path(corpus_dir))


def load_manifest_strict(corpus_dir: str | Path) -> list[dict]:
    """Read the whole derived index or fail; mutations must never skip rows."""
    path = manifest_path(corpus_dir)
    entries, diagnostics = _read_manifest_file(path)
    if diagnostics:
        _log_manifest_diagnostics(path, diagnostics)
        raise ManifestCorruptError(path, diagnostics)
    return entries


def load_manifest_file(path: str | Path) -> list[dict]:
    """按文件路径读一份 JSONL manifest（当前 manifest 或某份快照）→ 记录列表。

    容错语义同 :func:`load_manifest`：不存在 → 空列表；坏行记 warning 跳过、绝不抛。
    独立成函数是为了让快照（.snapshots/ 下的历史 manifest）能用同一套解析口径计数/预览——
    缩减护栏与 restore 的条数比对必须与 load_manifest 同基准，否则「磁盘上有坏行」会被误判成缩减。
    """
    path = Path(path)
    entries, diagnostics = _read_manifest_file(path)
    _log_manifest_diagnostics(path, diagnostics)
    return entries


def manifest_revision(corpus_dir: str | Path) -> str:
    """Hash current manifest bytes, or return ``missing`` without writing."""
    path = manifest_path(corpus_dir)
    if not path.exists():
        return "missing"
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_MANIFEST_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


#: Streaming chunk size for manifest_revision; bounds memory, hash is byte-identical.
_MANIFEST_HASH_CHUNK = 1 << 20


def load_manifest_snapshot(corpus_dir: str | Path) -> tuple[list[dict], str]:
    """Return a strict manifest plus the revision required by public save."""
    root = Path(corpus_dir)
    with corpus_catalog.catalog_write_lock(root):
        return load_manifest_strict(root), manifest_revision(root)


# ---------------------------------------------------------------------------
# 写前快照 + 缩减护栏
#
# ★事故形态（2026-07-28，这两道门的存在理由）：一个一次性脚本的替换判据写成「某字段有差异就
#   替换」，而旧版本记录压根没有那个字段——条件恒真；glob 又扫了全部版本而非当前那份。结果
#   28 份跨 4 个工具版本的历史存证被本机一份产物覆盖。语料库在库外（OneDrive）、没有版本控制，
#   事后只能靠「文件名里编的版本号 vs 内容里的 meta.tool_version」比对才定位出污染面。
#   save_manifest 的原子写保证的是「要么旧内容完整、要么新内容完整」，保证不了「新内容是对的」：
#   调用方把 entries 算错，一次调用就抹掉整库。下面把这类不可逆损失变成可逆：
#   ① 缩减护栏——正常操作只增不减，条数变少默认拒写（见 save_manifest / ManifestShrinkError）；
#   ② 写前快照——真写之前把现状逐字节复制进 .snapshots/，可 `fxapk corpus restore` 回滚。
# ---------------------------------------------------------------------------

#: 写前快照目录名（位于语料库根下）。reindex 只扫 reports/、load_manifest 只读 manifest.jsonl，
#: 都不受本目录影响。
SNAPSHOT_DIR = ".snapshots"

#: 快照保留份数。取 50 的理由：
#: · 一次批量 ``corpus add`` 会连环触发写入（每份报告一次 save = 一次快照），历史最大一批是
#:   几十份报告——窗口必须大于常见批量规模，批量结束后「批前状态」才仍在窗口内、没被中间态挤掉；
#: · manifest 目前百级样本、单文件几百 KB，50 份合计不过几十 MB，对 OneDrive 无压力；
#: · 同内容不重复建快照（见 :func:`snapshot_manifest` 去重），窗口不会被无变化的重写刷穿。
SNAPSHOT_KEEP = 50

#: 进程内快照序号：快照文件名的时间戳部分在 Windows 上挂钟粒度约 15.6ms，批量入库连环快照
#: 大概率同刻——若光用时间戳，后一份会**覆盖**前一份、写前状态白拍。名字里再编入 pid + 进程内
#: 递增序号：绝不覆盖已有快照，且同进程内文件名字典序 == 时间序（列表/去重/淘汰都按名字排）。
_SNAPSHOT_SEQ = itertools.count()


class ManifestShrinkError(RuntimeError):
    """save_manifest 缩减护栏：新列表比磁盘现有条数少、且调用方未显式声明 ``allow_shrink``。

    抛出时磁盘分毫未动。错误信息自带现有几条/本次几条/怎么显式缩减。
    """


def snapshot_dir(corpus_dir: str | Path) -> Path:
    """语料库快照目录的完整路径。"""
    return Path(corpus_dir) / SNAPSHOT_DIR


def list_snapshots(corpus_dir: str | Path) -> list[Path]:
    """现有快照文件，新 → 旧。目录不存在/读失败 → 空列表，绝不抛。

    排序按文件名：时间戳定宽 + pid + 进程内序号定宽，字典序即时间序（见 ``_SNAPSHOT_SEQ`` 注释）。
    """
    d = snapshot_dir(corpus_dir)
    try:
        if not d.is_dir():
            return []
        return sorted(
            (p for p in d.glob("manifest-*.jsonl") if p.is_file()),
            key=lambda p: p.name,
            reverse=True,
        )
    except OSError:
        logger.warning("列举快照失败：%s", d, exc_info=True)
        return []


def snapshot_manifest(corpus_dir: str | Path) -> Path | None:
    """把当前 manifest.jsonl 逐字节复制进 ``.snapshots/``，返回代表当前内容的快照路径。

    · manifest 尚不存在（首写）→ None（无可快照，不是失败）。
    · 内容与最新快照逐字节相同 → 不新建，直接返回既有最新快照——防同内容重写把保留窗口
      刷穿、挤掉真正不同的旧状态。
    · 新建后按文件名时间序淘汰到 :data:`SNAPSHOT_KEEP` 份。
    · ★任何失败 → warning + 返回 None，**绝不抛**：快照是保险，保险坏了不该让正事（主写入）
      停下；但必须出声——沉默降级会让人以为有保险，等真出事才发现快照区早就是空的。
      调用方若把快照当前置条件（如 restore 恢复前拍现状），须自查返回值。
    """
    root = Path(corpus_dir)
    src = manifest_path(root)
    try:
        if not src.exists():
            return None
        data = src.read_bytes()
        snaps = list_snapshots(root)
        if snaps:
            try:
                if snaps[0].read_bytes() == data:
                    return snaps[0]  # 内容未变：复用最新快照，不占保留窗口
            except OSError:
                pass  # 最新快照读不出来 → 照常新建，不因保险的保险坏了就不投保
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%f")
        dest = snapshot_dir(root) / (
            f"manifest-{ts}Z-{os.getpid():08d}-{next(_SNAPSHOT_SEQ):06d}.jsonl"
        )
        atomic_write_bytes(dest, data)
        for stale in list_snapshots(root)[SNAPSHOT_KEEP:]:
            try:
                stale.unlink()
            except OSError:
                logger.warning("淘汰过期快照失败（不阻断）：%s", stale, exc_info=True)
        return dest
    except Exception:
        logger.warning(
            "manifest 写前快照失败（主写入继续，但此刻没有保险，请尽快排查）：%s", src, exc_info=True
        )
        return None


def resolve_snapshot(corpus_dir: str | Path, name: str) -> Path | None:
    """按文件名定位一份快照；不存在或名字越出快照目录（路径穿越）→ None。

    ``name`` 来自 CLI 用户输入——与 commands/corpus.py events 对 report_path 的防线同一思路：
    绝不据外部输入读快照目录之外的文件。
    """
    raw = _s(name).strip()
    if not raw:
        return None
    d = snapshot_dir(corpus_dir)
    candidate = d / raw
    try:
        if not candidate.resolve().is_relative_to(d.resolve()):
            return None
    except OSError:
        return None
    return candidate if candidate.is_file() else None


def restore_manifest(corpus_dir: str | Path, snapshot_name: str) -> dict:
    """Restore a manifest snapshot without rolling back catalog annotations."""
    root = Path(corpus_dir)
    try:
        with corpus_catalog.catalog_write_lock(root):
            catalog_rows = corpus_catalog.load_catalog_strict(root)
            return _restore_manifest_locked(root, snapshot_name, catalog_rows)
    except (
        OSError,
        TimeoutError,
        corpus_catalog.CatalogCorruptError,
        ManifestCorruptError,
    ) as exc:
        return {
            "applied": False,
            "error": safe_exception_text(exc),
            "restored_entries": None,
            "current_entries": len(load_manifest(root)),
            "pre_restore_snapshot": None,
        }


def _restore_manifest_locked(
    corpus_dir: str | Path,
    snapshot_name: str,
    catalog_rows: list[dict],
) -> dict:
    """把指定快照恢复为当前 manifest.jsonl，并重新合入 catalog 权威注解。

    dry-run 与 ``--apply`` 确认在 commands 层做；本函数的不变式是**真写之前必给当前状态打快照**——
    否则「恢复」本身就是又一次不可逆的全量覆盖，正是本模块要消灭的那类操作。与
    :func:`snapshot_manifest` 在 save_manifest 里的角色（保险，失败不阻断）不同，这里快照失败
    必须**中止恢复**：恢复是显式的破坏性写入，保险装不上就不该动手。

    Returns:
        ``{"applied": bool, "error": str | None, "restored_entries": int | None,
        "current_entries": int, "pre_restore_snapshot": str | None}``。失败不抛（错误进 error）。
    """
    root = Path(corpus_dir)
    current_rows = load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(
        current_rows, catalog_rows, root
    )
    base: dict = {
        "applied": False,
        "error": None,
        "restored_entries": None,
        "current_entries": len(current_rows),
        "pre_restore_snapshot": None,
    }
    target = resolve_snapshot(root, snapshot_name)
    if target is None:
        return {**base, "error": f"快照不存在或名字越出快照目录：{snapshot_name!r}"}
    try:
        data = target.read_bytes()
    except OSError:
        # 既不回显快照路径（可能带账户名/工作区），也不回显 OS 异常消息。
        logger.exception("读取快照失败：%s", target)
        return {**base, "error": "读取快照失败（详见日志）"}
    try:
        raw_restored_rows: list[dict] = []
        for number, line in enumerate(data.decode("utf-8").splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(
                line,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
            )
            if not isinstance(row, dict):
                raise ValueError(f"第 {number} 行不是对象")
            raw_restored_rows.append(row)
        _validate_manifest_entries(raw_restored_rows)
        corpus_catalog.assert_manifest_catalog_coverage(
            raw_restored_rows, catalog_rows, root
        )
        restored_rows = [
            corpus_catalog.materialize(row, catalog_rows)
            for row in raw_restored_rows
        ]
    except (UnicodeError, ValueError, RecursionError, ManifestCorruptError) as exc:
        return {**base, "error": f"快照 manifest 无法解析：{exc}"}
    payload = "\n".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True, allow_nan=False)
        for row in restored_rows
    )
    data = (payload + "\n").encode("utf-8") if payload else b""
    pre: Path | None = None
    if manifest_path(root).exists():
        pre = snapshot_manifest(root)
        if pre is None:
            return {**base, "error": "恢复前给当前状态打快照失败，中止恢复（保险装不上就不动手）"}
    try:
        atomic_write_bytes(manifest_path(root), data)
    except OSError as exc:
        return {
            **base,
            "error": f"写入 manifest 失败：{exc}",
            "pre_restore_snapshot": str(pre) if pre else None,
        }
    return {
        **base,
        "applied": True,
        "restored_entries": len(restored_rows),
        "pre_restore_snapshot": str(pre) if pre else None,
    }


def _validate_manifest_entries(entries: list[dict]) -> None:
    diagnostics: list[dict[str, object]] = []
    seen: set[tuple[str, ...]] = set()
    for number, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            diagnostics.append({"line": number, "reason": "manifest 行必须是 JSON 对象"})
            continue
        reason = _manifest_row_reason(entry)
        if reason is not None:
            diagnostics.append({"line": number, "reason": reason})
            continue
        key = _key_of(entry)
        if key in seen:
            diagnostics.append({"line": number, "reason": "manifest 主键重复"})
        seen.add(key)
    if diagnostics:
        raise ManifestCorruptError(Path(MANIFEST_NAME), diagnostics)


def _save_manifest_unlocked(
    corpus_dir: str | Path,
    entries: list[dict],
    *,
    catalog_rows: list[dict],
    allow_shrink: bool = False,
) -> None:
    """Lock-internal atomic rewrite; callers already own ``.catalog.lock``."""
    root = Path(corpus_dir)
    current = load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(current, catalog_rows, root)
    catalog_keys = {corpus_catalog.key_of(row) for row in catalog_rows}
    canonical_entries: list[dict] = []
    for entry in entries:
        if _key_of(entry) in catalog_keys:
            canonical_entries.append(corpus_catalog.materialize(entry, catalog_rows))
            continue
        # A genuinely unannotated legacy/orphan row stays legacy.  Writing
        # catalog-era projection fields without a catalog row would make a
        # later catalog loss indistinguishable from intentional absence.
        legacy = dict(entry)
        for field in (
            "case_ids",
            "record_state",
            "record_state_reason",
            corpus_catalog.INGEST_SEQUENCE_FIELD,
            "catalog_authority_materialized",
        ):
            legacy.pop(field, None)
        canonical_entries.append(legacy)
    entries = canonical_entries
    _validate_manifest_entries(entries)
    existing = len(current)
    missing_keys = {_key_of(entry) for entry in current} - {
        _key_of(entry) for entry in entries
    }
    if missing_keys and not allow_shrink:
        raise ManifestShrinkError(
            f"manifest 缩减被拒：本次写入 {len(entries)} 条，磁盘现有 {existing} 条，"
            f"但将丢失 {len(missing_keys)} 个既有主键。正常入库/重建只能保留全部既有主键；"
            f"即使总条数相同，以新记录替换坏/缺旧记录也属于缩减。确认要缩减"
            f"（如删除报告文件后重建索引）：save_manifest(..., allow_shrink=True)，"
            f"CLI 用 fxapk corpus reindex --allow-shrink。"
        )
    payload = "\n".join(
        json.dumps(e, ensure_ascii=False, sort_keys=True, allow_nan=False)
        for e in entries
    )
    if payload:
        payload += "\n"
    # Serialize before making a snapshot: a non-JSON value must be a pure
    # rejection, not a failed mutation that still writes an operational file.
    snapshot_manifest(root)
    atomic_write_text(manifest_path(root), payload)


def save_manifest(
    corpus_dir: str | Path,
    entries: list[dict],
    *,
    allow_shrink: bool = False,
    expected_revision: str | None = None,
) -> None:
    """CAS-rewrite derived fields of the exact current manifest key set.

    Callers first obtain ``(rows, revision)`` from
    :func:`load_manifest_snapshot`.  Generic replacement cannot add/delete
    keys, rewrite report path/digest/origin, alter a legacy ``case_id``, or
    contradict catalog-projected case/state/sequence facts.  Named locked
    workflows own those mutations: :func:`add_report`, :func:`reindex`,
    :func:`backfill_report_hashes`, and catalog state/bind APIs.

    Serialization is validated before the recovery snapshot, then the whole
    JSONL is atomically replaced.  ``allow_shrink`` is retained for internal
    compatibility but does not weaken the public exact-key-set guard.
    """
    if expected_revision is None:
        raise ManifestStaleError(
            "save_manifest requires expected_revision from load_manifest_snapshot"
        )
    root = Path(corpus_dir)
    with corpus_catalog.catalog_write_lock(root):
        current = load_manifest_strict(root)
        current_revision = manifest_revision(root)
        if current_revision != expected_revision:
            raise ManifestStaleError(
                "manifest changed since snapshot: "
                f"expected {expected_revision}, got {current_revision}"
            )
        catalog_rows = corpus_catalog.load_catalog_strict(root)
        corpus_catalog.assert_manifest_catalog_coverage(current, catalog_rows, root)
        _validate_manifest_entries(entries)
        current_by_key = {_key_of(entry): entry for entry in current}
        proposed_by_key = {_key_of(entry): entry for entry in entries}
        if set(current_by_key) != set(proposed_by_key):
            raise ManifestShrinkError(
                "save_manifest 只能替换现有派生字段，不能新增/删除主键；"
                "新增走 add_report，重建/删除走 reindex 的显式路径"
            )
        for key, before in current_by_key.items():
            after = proposed_by_key[key]
            for field in (
                "report_path",
                "report_bytes_sha256",
                "report_bytes_sha256_origin",
            ):
                if before.get(field) != after.get(field):
                    raise ManifestIntegrityMutationError(
                        f"save_manifest 不得改写 {field}；请走命名完整性流程：{key}"
                    )
            for field in _REPORT_DERIVED_MANIFEST_FIELDS:
                if (field in before) != (field in after) or before.get(
                    field
                ) != after.get(field):
                    raise ManifestAuthorityMutationError(
                        "save_manifest 不得改写报告派生索引字段 "
                        f"{field}；请从已核哈希报告走 reindex：{key}"
                    )
            annotation = next(
                (
                    row
                    for row in catalog_rows
                    if corpus_catalog.key_of(row) == key
                ),
                None,
            )
            if annotation is not None:
                expected = corpus_catalog.materialize(after, catalog_rows)
                for field in (
                    "case_ids",
                    "case_id",
                    "record_state",
                    "record_state_reason",
                    corpus_catalog.INGEST_SEQUENCE_FIELD,
                    "catalog_authority_materialized",
                ):
                    if after.get(field) != expected.get(field):
                        raise ManifestAuthorityMutationError(
                            f"save_manifest 的 {field} 与 catalog 权威事实不一致：{key}"
                        )
            elif before.get("case_id") != after.get("case_id"):
                raise ManifestAuthorityMutationError(
                    f"save_manifest 不得改写 legacy case_id；请先走显式迁移/绑定：{key}"
                )
        _save_manifest_unlocked(
            root,
            entries,
            catalog_rows=catalog_rows,
            allow_shrink=allow_shrink,
        )


def upsert(entries: list[dict], entry: dict) -> tuple[list[dict], bool]:
    """按库内主键把 entry 并入 entries（纯函数，不落盘）。

    主键已存在 → **幂等跳过**（保留原记录），返回 added=False；不存在 → 追加，
    返回 added=True。返回新列表（不原地改入参）。
    """
    key = _key_of(entry)
    for e in entries:
        if _key_of(e) == key:
            # ★同主键不同依赖版本（codex P1）：主键 (样本,版本,规则) 不含依赖版本，androguard 小版本变更
            #   可能产出不同报告，幂等跳过会静默丢这份 dep 变体。主键不变（不冲击 corpus 路径 schema），
            #   但此处告警让操作者知悉——需保留变体则手工换 tool_version/另库入库。
            old_dep = e.get("dependency_versions")
            new_dep = entry.get("dependency_versions")
            if old_dep != new_dep:
                logger.warning(
                    "corpus 幂等跳过：同主键 %s 但依赖版本不同（库内 %s / 本次 %s）——"
                    "该依赖变体报告未入库", key, old_dep, new_dep,
                )
            return list(entries), False
    return [*entries, entry], True


# ---------------------------------------------------------------------------
# 入库 / 重建 / 查询
# ---------------------------------------------------------------------------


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
    parsed_report = _strict_json_object(raw_text)
    if not _same_json_value(parsed_report, report):
        raise ValueError("report 参数与 raw_text 解析结果不一致，拒绝存证")
    preview = manifest_entry(parsed_report)
    key = _key_of(preview)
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
    entry = manifest_entry(report)
    incoming_bytes = raw_text.encode("utf-8")
    incoming_hash = hashlib.sha256(incoming_bytes).hexdigest()
    entry["report_bytes_sha256"] = incoming_hash
    entry["report_bytes_sha256_origin"] = HASH_ORIGIN_INGEST
    catalog_rows = corpus_catalog.load_catalog_strict(root)
    manifest_entries = load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(
        manifest_entries, catalog_rows, root
    )
    entries = [
        corpus_catalog.materialize(item, catalog_rows) for item in manifest_entries
    ]
    manifest_needs_refresh = entries != manifest_entries
    key = _key_of(entry)
    existing = next((item for item in entries if _key_of(item) == key), None)
    raw_existing = next(
        (item for item in manifest_entries if _key_of(item) == key),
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
            stored_path = resolve_report_file(root, _s(existing.get("report_path")))
            try:
                stored_bytes = stored_path.read_bytes() if stored_path is not None else None
            except OSError:
                stored_bytes = None
            if stored_bytes == incoming_bytes:
                conflict_reason = None
                refreshed_entries: list[dict] = []
                for candidate in entries:
                    updated = dict(candidate)
                    if _key_of(updated) == key:
                        updated["report_bytes_sha256"] = incoming_hash
                        updated["report_bytes_sha256_origin"] = HASH_ORIGIN_BACKFILL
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
    new_entries, added = upsert(entries, entry)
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
            created = _create_report_exclusive(report_file, incoming_bytes)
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
        _save_manifest_unlocked(root, new_entries, catalog_rows=catalog_rows)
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
                    if _key_of(updated) == key:
                        updated["package_ids"] = sorted(known | {cited_package})
                    patched.append(updated)
                entries = patched
                manifest_needs_refresh = True
        if catalog_changed or manifest_needs_refresh:
            refreshed = [corpus_catalog.materialize(item, catalog_rows) for item in entries]
            _save_manifest_unlocked(root, refreshed, catalog_rows=catalog_rows)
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
    reports_root = root / REPORTS_DIR
    catalog_rows = corpus_catalog.load_catalog_strict(root)

    # 旧单值 case_id 仅作迁移兼容；完整性哈希仍是不能由当前报告重算的历史事实。
    old_case: dict[tuple[str, ...], str] = {}
    old_hash: dict[tuple[str, ...], tuple[str, str | None]] = {}
    old_hash_by_path: dict[Path, str] = {}
    old_packages: dict[tuple[str, ...], list[str]] = {}
    current_manifest = load_manifest_strict(root)
    corpus_catalog.assert_manifest_catalog_coverage(
        current_manifest, catalog_rows, root
    )
    for e in current_manifest:
        key = _key_of(e)
        cid = e.get("case_id")
        if cid:
            old_case[key] = cid
        recorded = _s(e.get("report_bytes_sha256")).strip()
        if recorded:
            old_hash[key] = (recorded, _s(e.get("report_bytes_sha256_origin")).strip() or None)
            resolved_old_path = resolve_report_file(
                root, _s(e.get("report_path")).strip()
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
                raise ManifestCorruptError(
                    manifest_path(root),
                    [{"line": 0, "reason": f"reports/ 候选路径越出 corpus：{rel}"}],
                )
            try:
                report_bytes = safe_report_file.read_bytes()
                path_recorded = old_hash_by_path.get(safe_report_file)
                if (
                    path_recorded is not None
                    and hashlib.sha256(report_bytes).hexdigest() != path_recorded
                ):
                    raise ManifestCorruptError(
                        manifest_path(root),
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
            except ManifestCorruptError:
                raise
            except (OSError, UnicodeError, ValueError, RecursionError):
                # ValueError 含 JSONDecodeError + UnicodeDecodeError；一个坏文件不得让自愈工具崩。
                logger.warning("reindex 跳过无法解析的报告：%s", report_file)
                continue
            if not isinstance(report, dict):
                logger.warning("reindex 跳过非 dict 报告：%s", report_file)
                continue
            entry = manifest_entry(report)
            entry_key = _key_of(entry)
            previous_path = seen_report_keys.get(entry_key)
            if previous_path is not None:
                raise ManifestCorruptError(
                    manifest_path(root),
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
                    raise ManifestCorruptError(
                        manifest_path(root),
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

    _save_manifest_unlocked(
        root,
        entries,
        catalog_rows=catalog_rows,
        allow_shrink=allow_shrink,
    )
    logger.info("reindex 完成：%d 条记录", len(entries))
    return entries


# ---------------------------------------------------------------------------
# 完整性自证：verify（只读校验，实现在 _corpus_verify.py）+ backfill（存量补录）
#
# 防的不是"绕过 API 直接写文件"本身——语料库就是一个普通目录，那永远防不住——而是让这种
# 篡改**可检测**：manifest（及其 .snapshots/ 历史）记着每份存证入库那一刻的字节哈希，改过
# 就对不上。走 API 的路径本已安全（add_report 幂等 + 碰撞守卫，库内报告没有合法改写路径），
# 这两个函数补的是 API 之外那条路的检测面。
# ---------------------------------------------------------------------------


def resolve_report_file(root: str | Path, rel: str) -> Path | None:
    """按 manifest 的 report_path 定位 ``reports/`` 内文件；越界 → None。

    manifest 是可重建的派生缓存、非路径权威（与 commands 层 events 命令的防线同一思路）：
    绝不据一条可能被编辑过的记录读语料库之外的文件。返回解析后的绝对路径，避免校验后
    又用未解析路径读取而被可替换的符号链接带出根目录。
    """
    rel = _s(rel).strip()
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
        if posix_path.parts and posix_path.parts[0] == REPORTS_DIR
        else windows_path.parts
    )
    if (
        not parts
        or parts[0] != REPORTS_DIR
        or not parts[-1].endswith(".report.json")
    ):
        return None
    root_path = Path(root)
    candidate = root_path / rel
    try:
        root_resolved = root_path.resolve()
        reports_resolved = (root_resolved / REPORTS_DIR).resolve()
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
        ManifestCorruptError,
    ) as exc:
        return {
            "total": len(load_manifest(root)),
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
    current_manifest = load_manifest_strict(root)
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
        if _s(e.get("report_bytes_sha256")).strip():
            already += 1
            new_entries.append(e)
            continue
        target = resolve_report_file(root, _s(e.get("report_path")))
        data: bytes | None = None
        if target is not None and target.is_file():
            try:
                data = target.read_bytes()
            except OSError:
                data = None
        if data is None:
            unreadable.append({
                "sample_sha256": _s(e.get("sample_sha256")) or None,
                "report_path": _s(e.get("report_path")) or None,
            })
            new_entries.append(e)
            continue
        new_entries.append({
            **e,
            "report_bytes_sha256": hashlib.sha256(data).hexdigest(),
            "report_bytes_sha256_origin": HASH_ORIGIN_BACKFILL,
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
        _save_manifest_unlocked(root, new_entries, catalog_rows=catalog_rows)
    except (OSError, ManifestShrinkError) as exc:
        return {**base, "backfilled": 0, "error": f"写入 manifest 失败：{exc}"}
    return {**base, "backfilled": backfilled, "written": True}


_RECONCILE_STATUSES: tuple[str, ...] = (
    "in_sync",
    "missing_record",
    "case_unbound",
    "content_conflict",
    "quarantined",
    "invalid_report",
)


def _reconcile_record_status(
    root: Path,
    entries: list[dict],
    key: tuple[str, ...],
    case_id: str,
    incoming_bytes: bytes,
) -> tuple[str, str | None]:
    existing = next((candidate for candidate in entries if _key_of(candidate) == key), None)
    if existing is None:
        return "missing_record", None
    conflict_reason = _stored_report_conflict(root, existing, incoming_bytes)
    if conflict_reason is not None:
        return "content_conflict", conflict_reason
    if existing.get("record_state") == corpus_catalog.RECORD_QUARANTINED:
        return "quarantined", None
    case_ids = existing.get("case_ids")
    bound_cases = (
        {_s(value) for value in case_ids}
        if isinstance(case_ids, list)
        else {_s(existing.get("case_id"))}
    )
    if case_id not in bound_cases:
        return "case_unbound", None
    return "in_sync", None


RECONCILE_MAX_INVENTORY_BYTES = SMALL_JSON_MAX_BYTES
RECONCILE_MAX_REPORT_BYTES = REPORT_JSON_MAX_BYTES


def _read_reconcile_bytes(path: Path, limit: int) -> bytes:
    """Read a regular non-symlink file with a hard byte ceiling for corpus reconcile."""
    st = os.lstat(path)
    if _is_reparse_or_symlink_stat(st) or not stat.S_ISREG(st.st_mode):
        raise ValueError("unsafe non-regular or symlink path")
    if st.st_size > limit:
        raise BoundedJsonError(f"file exceeds {limit} bytes")
    return read_bytes_bounded(path, limit)


def _case_package_inventory_row(
    package_path: Path,
    *,
    rea_cache: dict[str, bool] | None = None,
    rea_budget: ReaIntakeBudget | None = None,
    package_rea_checked: bool = False,
) -> tuple[dict[str, object] | None, str]:
    """Verify a Phase-1 package and project its sole hashed report artifact."""
    from fxapk.core.case_package import verify_case_package

    try:
        before = _read_reconcile_bytes(package_path, RECONCILE_MAX_INVENTORY_BYTES)
    except OSError as exc:
        return None, f"cannot read case package: {type(exc).__name__}"
    except ValueError as exc:
        return None, safe_exception_text(exc)
    if not package_rea_checked:
        try:
            refuse_unverified_rea_direct_intake(
                package_path,
                root=package_path.parent,
                cache=rea_cache,
                budget=rea_budget,
            )
        except ValueError as exc:
            return None, safe_exception_text(exc)
    try:
        payload = json.loads(
            before.decode("utf-8"),
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
        if not isinstance(payload, dict):
            raise ValueError("case package root must be an object")
        raw_case_id = payload.get("case_id")
        if not isinstance(raw_case_id, str):
            raise ValueError("case package case_id must be a string")
        case_id = corpus_catalog.normalize_case_id(raw_case_id)
        artifacts = payload.get("artifacts")
        if not isinstance(artifacts, list):
            raise ValueError("case package artifacts must be an array")
        reports = [
            item
            for item in artifacts
            if isinstance(item, dict) and item.get("kind") == "report"
        ]
        if len(reports) != 1:
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_ARTIFACT_COUNT)
        artifact = reports[0]
        rel = artifact.get("path")
        if not isinstance(rel, str) or not rel:
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_PATH_MISSING)
        candidate = Path(rel)
        if candidate.is_absolute():
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_PATH_ABSOLUTE)
        package_root = package_path.parent.resolve()
        raw_report_path = package_path.parent / candidate
        report_path = (package_root / candidate).resolve()
        if not report_path.is_relative_to(package_root):
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_PATH_ESCAPES_ROOT)
        cur = package_path.parent
        for part in candidate.parts:
            if part in {"", "."}:
                continue
            if part == "..":
                raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_PATH_ESCAPES_ROOT)
            cur = cur / part
            if _is_reparse_or_symlink_stat(os.lstat(cur)):
                raise ValueError("unsafe non-regular or symlink path")
        expected_hash = artifact.get("sha256")
        expected_size = artifact.get("size")
        if not isinstance(expected_hash, str) or len(expected_hash) != 64:
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_SHA256_INVALID)
        if not isinstance(expected_size, int) or isinstance(expected_size, bool):
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_SIZE_INVALID)
        pre_report_bytes = _read_reconcile_bytes(raw_report_path, RECONCILE_MAX_REPORT_BYTES)
    except (OSError, UnicodeError, ValueError, RecursionError, RuntimeError) as exc:
        return None, safe_exception_text(exc)

    checked = verify_case_package(
        package_path,
        rea_cache=rea_cache,
        rea_budget=rea_budget,
    )
    try:
        after = _read_reconcile_bytes(package_path, RECONCILE_MAX_INVENTORY_BYTES)
    except OSError as exc:
        return None, f"cannot reread case package: {type(exc).__name__}"
    except ValueError as exc:
        return None, safe_exception_text(exc)
    if before != after:
        return None, "case package changed during verification"
    if checked.get("status") != "verified":
        issues = checked.get("issues")
        details = "; ".join(str(item) for item in issues) if isinstance(issues, list) else ""
        return None, details or "case package integrity verification failed"
    try:
        report_bytes = _read_reconcile_bytes(raw_report_path, RECONCILE_MAX_REPORT_BYTES)
        if report_bytes != pre_report_bytes or len(report_bytes) != expected_size:
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_SIZE_CHANGED)
        if hashlib.sha256(report_bytes).hexdigest() != expected_hash:
            raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_HASH_CHANGED)
    except (OSError, UnicodeError, ValueError, RecursionError, RuntimeError) as exc:
        return None, safe_exception_text(exc)
    return {
        "case_id": case_id,
        "report_path": str(report_path),
        "_artifact_sha256": expected_hash,
        "_artifact_size": expected_size,
        "package_id": checked.get("package_id"),
    }, ""


def reconcile_inventory(
    corpus_dir: str | Path,
    inventory_path: str | Path,
    *,
    apply: bool = False,
) -> dict:
    """Compare an explicit Phase-1 JSONL inventory with the external corpus.

    Each line is ``{"case_id": "...", "report_path": "..."}``.  Relative
    report paths are resolved beside the inventory.  Missing case ids are
    invalid; directory names and list positions are never used as fallbacks.
    The default is a read-only plan.  ``apply=True`` may add immutable reports
    or add a case binding, but never overwrites, unquarantines, or deletes.
    """
    root = Path(corpus_dir)
    inventory = Path(inventory_path)
    counts = {status: 0 for status in _RECONCILE_STATUSES}
    items: list[dict[str, object]] = []
    added = bound = 0
    input_kind = "inventory_jsonl"
    rea_cache: dict[str, bool] = {}
    rea_budget = ReaIntakeBudget(_rea_intake.INTAKE_READ_BUDGET_BYTES)
    package_report_rea_checked = False
    try:
        raw_inventory = _read_reconcile_bytes(inventory, RECONCILE_MAX_INVENTORY_BYTES)
        refuse_unverified_rea_direct_intake(
            inventory,
            root=inventory.parent,
            cache=rea_cache,
            budget=rea_budget,
        )
        input_text = raw_inventory.decode("utf-8")
    except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
        return {
            "input_kind": input_kind,
            "applied": False,
            "added": 0,
            "case_bound": 0,
            "counts": {**counts, "invalid_report": 1},
            "items": [{"line": 0, "status": "invalid_report", "reason": safe_exception_text(exc)}],
        }
    package_like = False
    try:
        whole = json.loads(
            input_text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
        package_like = isinstance(whole, dict) and (
            whole.get("phase") == "phase1"
            or "package_id" in whole
            or "artifacts" in whole
        )
    except (ValueError, RecursionError):
        pass
    if package_like:
        input_kind = "case_package"
        package_row, package_error = _case_package_inventory_row(
            inventory,
            rea_cache=rea_cache,
            rea_budget=rea_budget,
            package_rea_checked=True,
        )
        if package_row is None:
            counts["invalid_report"] = 1
            return {
                "input_kind": input_kind,
                "applied": False,
                "added": 0,
                "case_bound": 0,
                "counts": counts,
                "items": [
                    {"line": 1, "status": "invalid_report", "reason": package_error}
                ],
            }
        package_report_rea_checked = True
        lines = [json.dumps(package_row, ensure_ascii=False, allow_nan=False)]
    else:
        lines = input_text.splitlines()

    staged_rows: list[tuple[dict[str, object], dict[str, Any] | None]] = []
    intake_blocked = False
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        item: dict[str, object] = {"line": line_number}
        try:
            row = json.loads(
                line,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
            )
            if not isinstance(row, dict):
                raise CorpusRecordError(CorpusRecordErrorCode.INVENTORY_ROW_NOT_OBJECT)
            raw_case_id = row.get("case_id")
            if not isinstance(raw_case_id, str):
                raise CorpusRecordError(CorpusRecordErrorCode.CASE_ID_NOT_STRING)
            case_id = corpus_catalog.normalize_case_id(raw_case_id)
            raw_path = row.get("report_path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise CorpusRecordError(CorpusRecordErrorCode.REPORT_PATH_EMPTY)
            report_file = Path(raw_path.strip())
            if not report_file.is_absolute():
                report_file = inventory.parent / report_file
            raw_bytes = _read_reconcile_bytes(report_file, RECONCILE_MAX_REPORT_BYTES)
            expected_size = row.get("_artifact_size")
            expected_hash = row.get("_artifact_sha256")
            if isinstance(expected_size, int) and len(raw_bytes) != expected_size:
                raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_SIZE_CHANGED)
            if isinstance(expected_hash, str) and hashlib.sha256(raw_bytes).hexdigest() != expected_hash:
                raise CorpusRecordError(CorpusRecordErrorCode.PACKAGE_REPORT_HASH_CHANGED)
            if not package_report_rea_checked:
                refuse_unverified_rea_direct_intake(
                    report_file,
                    root=inventory.parent,
                    cache=rea_cache,
                    budget=rea_budget,
                )
            raw_text = raw_bytes.decode("utf-8")
            report = json.loads(
                raw_text,
                parse_constant=_reject_json_constant,
                parse_float=_parse_finite_float,
            )
            if not isinstance(report, dict):
                raise CorpusRecordError(CorpusRecordErrorCode.REPORT_ROOT_NOT_OBJECT)
            entry = manifest_entry(report)
            key = _key_of(entry)
            if entry.get("sample_sha256_synthetic"):
                raise CorpusRecordError(CorpusRecordErrorCode.REPORT_MISSING_SAMPLE_SHA256)
            if not entry.get("tool_version") or not entry.get("ruleset_digest"):
                raise CorpusRecordError(CorpusRecordErrorCode.REPORT_MISSING_TOOL_IDENTITY)
        except (OSError, UnicodeError, ValueError, RecursionError, RuntimeError) as exc:
            item.update({"status": "invalid_report", "reason": safe_exception_text(exc)})
            intake_blocked = True
            staged_rows.append((item, None))
            continue

        item.update({"case_id": case_id, "report_path": str(report_file), "key": list(key)})
        package_id = row.get("package_id")
        if isinstance(package_id, str) and package_id:
            item["package_id"] = package_id
        staged_rows.append(
            (
                item,
                {
                    "case_id": case_id,
                    "key": key,
                    "raw_bytes": raw_bytes,
                    "raw_text": raw_text,
                    "report": report,
                    "package_id": package_id if isinstance(package_id, str) and package_id else None,
                },
            )
        )

    effective_apply = apply and not intake_blocked
    for item, parsed in staged_rows:
        if parsed is None:
            counts["invalid_report"] += 1
            items.append(item)
            continue
        case_id = str(parsed["case_id"])
        key = parsed["key"]
        raw_bytes = parsed["raw_bytes"]
        raw_text = str(parsed["raw_text"])
        report = parsed["report"]
        cited_package = parsed["package_id"]
        entries = load_materialized_manifest(root, use_derived_index=False)
        status, reason = _reconcile_record_status(
            root, entries, key, case_id, raw_bytes
        )
        if reason:
            item["reason"] = reason
        mutation_conflict: str | None = None
        if effective_apply and status in {"missing_record", "case_unbound"}:
            result = add_report(root, report, raw_text, case_id=case_id, package_id=cited_package)
            added += int(bool(result.get("added")))
            bound += int(bool(result.get("case_bound")))
            if result.get("content_conflict") or result.get("collision"):
                mutation_conflict = _s(result.get("conflict_reason")).strip() or (
                    "report path/content conflict"
                )

        if effective_apply:
            # Re-read the authoritative joined view even for an apparent
            # no-write state.  This gives each final status a post-action
            # snapshot and prevents a concurrent quarantine/bind from being
            # reported from a stale hand-joined catalog/manifest pair.
            entries = load_materialized_manifest(root, use_derived_index=False)
            status, reason = _reconcile_record_status(
                root, entries, key, case_id, raw_bytes
            )
            # A path collision can leave the incoming key absent from the
            # final view.  Preserve the named mutation failure instead of
            # incorrectly reporting the rejected item as merely missing.
            if mutation_conflict is not None and status in {
                "missing_record",
                "case_unbound",
            }:
                status, reason = "content_conflict", mutation_conflict
            if reason:
                item["reason"] = reason
            else:
                item.pop("reason", None)
        item["status"] = status
        counts[status] += 1
        items.append(item)

    return {
        "input_kind": input_kind,
        "applied": effective_apply,
        "added": added,
        "case_bound": bound,
        "counts": counts,
        "items": items,
    }


def query(entries: list[dict], **filters: str) -> list[dict]:
    """按字段等值过滤 manifest 记录（空值过滤项忽略）。字段名见 manifest_entry。"""
    active = {k: v for k, v in filters.items() if v}
    if not active:
        return list(entries)
    out: list[dict] = []
    for e in entries:
        def matches(field: str, wanted: str) -> bool:
            if field == "case_id" and isinstance(e.get("case_ids"), list):
                return wanted in {_s(item) for item in e["case_ids"]}
            return _s(e.get(field)) == wanted

        if all(matches(k, v) for k, v in active.items()):
            out.append(e)
    return out


def refresh_catalog_fields(corpus_dir: str | Path) -> list[dict]:
    """Join the non-derived catalog into manifest and persist the derived view."""
    root = Path(corpus_dir)
    with corpus_catalog.catalog_write_lock(root):
        catalog_rows = corpus_catalog.load_catalog_strict(root)
        current_manifest = load_manifest_strict(root)
        corpus_catalog.assert_manifest_catalog_coverage(
            current_manifest, catalog_rows, root
        )
        entries = [
            corpus_catalog.materialize(entry, catalog_rows) for entry in current_manifest
        ]
        _save_manifest_unlocked(root, entries, catalog_rows=catalog_rows)
        return entries


def find_by(entries: list[dict], value: str, by: str = "sample_sha256") -> list[dict]:
    """反查："这个值见过没"。按 ``by`` 字段等值匹配（支持 sample_sha256/package_name/sign_sha256）。"""
    if by not in SEEN_FIELDS:
        logger.warning("find_by 不支持的字段：%s（支持 %s）", by, SEEN_FIELDS)
        return []
    target = _s(value).strip()
    if not target:
        return []
    if by in _HASH_SEEN_FIELDS:
        # ★哈希是十六进制、大小写等价：两侧归一小写再比，避免传大写 SHA256（或库内大写）漏报——
        # seen 是权威口吻，假阴性取证致命。package_name 不归一（大小写敏感）。
        target = target.lower()
        return [e for e in entries if _s(e.get(by)).strip().lower() == target]
    return [e for e in entries if _s(e.get(by)).strip() == target]


def find_by_config_object(entries: list[dict], value: str) -> list[dict]:
    """反查引用了某远程配置对象的样本：``value`` 匹配任一对象的 url（精确）或 sha256（大小写归一）。

    config-chain 层⑧ 的列表维度反查（``remote_config_objects`` 是列表，非 :func:`find_by` 的标量字段）。
    空值 → 空列表。绝不抛。
    """
    target = _s(value).strip()
    if not target:
        return []
    target_lower = target.lower()
    out: list[dict] = []
    for entry in entries:
        if entry.get("relation_index_version") != RELATION_INDEX_VERSION:
            continue
        for obj in entry.get("remote_config_objects") or []:
            if not isinstance(obj, dict):
                continue
            sha = _s(obj.get("sha256")).strip().lower()
            if _s(obj.get("url")).strip() == target or (sha and sha == target_lower):
                out.append(entry)
                break
    return out


def find_by_domain(entries: list[dict], value: str) -> list[dict]:
    """按规范化完整域名反查；大小写和 DNS 末点等价。"""
    target = _normalize_domain(value)
    if not target:
        return []
    return [
        entry for entry in entries
        if entry.get("relation_index_version") == RELATION_INDEX_VERSION
        and target in {_normalize_domain(v) for v in entry.get("domains") or []}
    ]


def find_by_cname(entries: list[dict], value: str) -> list[dict]:
    """按 ``source->target`` 精确反查明确观测的 CNAME 边。"""
    raw = _s(value)
    if "->" not in raw:
        return []
    src, dst = (_normalize_domain(part) for part in raw.split("->", 1))
    if not src or not dst:
        return []
    out: list[dict] = []
    for entry in entries:
        if entry.get("relation_index_version") != RELATION_INDEX_VERSION:
            continue
        for edge in entry.get("cname_edges") or []:
            if not isinstance(edge, dict):
                continue
            if (_normalize_domain(edge.get("from")), _normalize_domain(edge.get("to"))) == (src, dst):
                out.append(entry)
                break
    return out


def shared_config_objects(entries: list[dict]) -> list[dict]:
    """跨样本共享的远程配置对象簇：同一 url（同一 OSS 对象）或同一 sha256（配置内容字节相同）被 **≥2 个
    不同样本** 引用，供关联候选召回。URL 或内容相同不能单独认定同一家族或主体；须排除公开对象、镜像、
    复用与重打包继承，并结合独立证据复核。

    返回按样本数降序的簇 ``[{key_type: url|sha256, key, samples: [sample_sha256...]}]``（url 与 sha256 各成
    簇；内容一致的 sha256 是比 URL 相同更具体的候选信号，但仍不是主体结论）。绝不抛。
    """
    groups: dict[tuple[str, str], set[str]] = {}
    for entry in entries:
        if entry.get("relation_index_version") != RELATION_INDEX_VERSION:
            continue
        sample = _s(entry.get("sample_sha256")).strip().lower()
        if not sample:
            continue
        for obj in entry.get("remote_config_objects") or []:
            if not isinstance(obj, dict):
                continue
            url = _s(obj.get("url")).strip()
            sha = _s(obj.get("sha256")).strip().lower()
            if url:
                groups.setdefault(("url", url), set()).add(sample)
            if sha:
                groups.setdefault(("sha256", sha), set()).add(sample)
    clusters = [
        {"key_type": key_type, "key": key, "samples": sorted(samples)}
        for (key_type, key), samples in groups.items()
        if len(samples) >= 2
    ]
    clusters.sort(key=lambda c: (-len(c["samples"]), c["key_type"], c["key"]))
    return clusters


def find_by_native_lib(entries: list[dict], value: str) -> list[dict]:
    """按 .so SHA-256 或精确名称召回匹配样本候选。

    为保持既有 API，``value`` 仍匹配任一 native lib 的 sha256（大小写归一）或精确 ``name``。
    哈希命中只证明记录的字节相同，名称命中只证明观测名称相同；返回值不构成家族或主体结论。
    ``native_lib_hashes`` 是列表，非 :func:`find_by` 的标量字段。空值 → 空列表。绝不抛。
    """
    target = _s(value).strip()
    if not target:
        return []
    target_lower = target.lower()
    out: list[dict] = []
    for entry in entries:
        for h in entry.get("native_lib_hashes") or []:
            if not isinstance(h, dict):
                continue
            sha = _s(h.get("sha256")).strip().lower()
            if (sha and sha == target_lower) or _s(h.get("name")).strip() == target:
                out.append(entry)
                break
    return out


_PACKER_SO_POLICY_COMPLETE: bool | None = None


@functools.lru_cache(maxsize=1)
def _packer_so_names() -> Mapping[str, str]:
    """``{小写 .so 库名: 加固产品名}``，取自 ``rules/packers.yaml`` 的 ``so_names``。

    复用现成规则而非新建壳指纹库：判据必须**可命名、可解释**，且与 ``analyzers/packing.py``
    共用同一份真源，避免两处「什么算加固壳」的口径漂移。加载失败 → 空 mapping（静默降级为
    不降噪，宁可少标注也不误标）。

    ★缓存 + 返回只读视图：``load_rules`` 每次都重读并解析 YAML，而本函数会被每个候选簇调用
    （原实现是 O(簇数) 次文件读）。``MappingProxyType`` 保证调用方拿不到可变的缓存对象——
    否则任何一处就地修改都会污染后续全部调用。
    """
    global _PACKER_SO_POLICY_COMPLETE
    out: dict[str, str] = {}
    try:
        from fxapk.core.registry import load_rules

        raw = load_rules("packers")
        packers = raw.get("packers") if isinstance(raw, dict) else None
        if not isinstance(packers, list):
            _PACKER_SO_POLICY_COMPLETE = False
            return MappingProxyType({})
        for entry in packers:
            if not isinstance(entry, dict):
                continue
            product = _s(entry.get("name")).strip()
            so_names = entry.get("so_names")
            weak_only = entry.get("weak_anchor_so_names")
            combined_so: list[object] = []
            if isinstance(so_names, list):
                combined_so.extend(so_names)
            if isinstance(weak_only, list):
                combined_so.extend(weak_only)
            if not product or not combined_so:
                continue
            for so in combined_so:
                key = _s(so).strip().lower()
                if key:
                    out.setdefault(key, product)
    except Exception:
        _PACKER_SO_POLICY_COMPLETE = False
        logger.exception("加载加固壳 so 名单失败，本次不做共享 .so 降噪标注")
        return MappingProxyType({})
    _PACKER_SO_POLICY_COMPLETE = True
    return MappingProxyType(out)


def native_anchor_policy_snapshot() -> dict[str, object]:
    """Return the exact native weak-anchor inputs and whether all loaded safely."""
    packers = _packer_so_names()
    complete = _PACKER_SO_POLICY_COMPLETE is True
    own_code_libs: list[str] = []
    benign_substrings: list[str] = []
    try:
        from fxapk.core.appframework import APP_OWN_CODE_LIBS

        own_code_libs = sorted(APP_OWN_CODE_LIBS)
    except Exception:
        complete = False
        logger.exception("加载 App 自有 native 库名单失败")
    try:
        from fxapk.analyzers._common import NATIVE_LIB_BENIGN_SUBSTR

        benign_substrings = sorted(NATIVE_LIB_BENIGN_SUBSTR)
    except Exception:
        complete = False
        logger.exception("加载第三方 native 库名单失败")
    return {
        "version": "1.0",
        "status": "complete" if complete else "partial",
        "packer_so_names": [list(item) for item in sorted(packers.items())],
        "app_own_code_libs": own_code_libs,
        "benign_substrings": benign_substrings,
    }


def native_anchor_weakness(name: str) -> str | None:
    """按库名识别已知通用组件并返回弱候选理由；未命中返回 None。

    ``None`` 只表示当前规则未把该名称识别为通用组件，不表示锚点已被验证为强，也不表示家族或主体相同。

    ★为什么必须降噪：``shared_native_libs`` 若把「被 ≥2 样本共享的 .so」直接当家族或主体证据，
    而实测有两类共享**与主体归属无关**：

    1. **加固壳运行时库** —— 同一款商用加固的壳 so 逐字节相同，凡用该加固的样本全都共享它。
       实测一个加固壳 so 让 多个样本聚成一簇，其中多数互不相干。
    2. **第三方 SDK / 引擎库** —— RN/Flutter/FFmpeg/播放器等预编译库随 SDK 继承进任何接入方。

    两类的共同点是：**共享它只说明「用了同一个第三方组件」**，不说明同一开发主体。
    与 :mod:`fxapk.analyzers.build_provenance` 对第三方 SDK 构建路径的处置同一思路。

    ★判据只用**可命名、可解释**的名单（壳产品名 / 已知 SDK 库名），**绝不用统计阈值**：
    被很多样本共享的业务代码仍可能是较高价值的关联候选，按频次降噪会误杀候选；但即便没有
    命中弱锚规则，也须结合独立证据复核，不能直接认定家族或主体。
    """
    base = posixpath.basename(_s(name).strip().replace("\\", "/")).lower()
    if not base:
        return None

    packers = _packer_so_names()
    product = packers.get(base)
    if product:
        return f"packer:{product}"
    # 规则容忍不带 .so 后缀 / 前缀写法（如 libnllvm* / libsgmainso*），与 packing.py 同款语义。
    for key, prod in packers.items():
        if not key.endswith(".so") and base.startswith(key):
            return f"packer:{prod}"

    # ★先问「这是不是本应用自己的业务代码容器」。Flutter 的 libapp.so、Unity 的
    #   libil2cpp.so 装的是这个 App 自己的全部业务逻辑——两份样本共享同一份**逐字节相同**的
    #   业务代码容器，是较高特异性的关联候选，不能仅因框架名被当作第三方运行时降噪掉；
    #   但字节相同仍不能单独认定家族或主体。
    #   而第三方名单是按子串匹配的，"libil2cpp" 就在里面（它服务于另一个用途：给扫描器
    #   划定输入范围）。同一张表被两处消费、目的相反，这里按用途取自己的口径。
    try:
        from fxapk.core.appframework import is_app_own_code

        if is_app_own_code(base):
            return None
    except Exception:
        logger.exception("加载 App 自有 native 库名单失败，本次不做共享 .so 降噪标注")
        return None

    try:
        from fxapk.analyzers._common import NATIVE_LIB_BENIGN_SUBSTR

        for substr in NATIVE_LIB_BENIGN_SUBSTR:
            if substr in base:
                return "third-party-sdk"
    except Exception:
        logger.exception("加载第三方库名单失败，本次不做第三方 SDK 降噪标注")
    return None


def shared_native_libs(entries: list[dict]) -> list[dict]:
    """列出被 **≥2 个不同样本** 引用的相同 .so SHA-256，供关联候选召回。

    返回 ``[{sha256, name, samples, weak_anchor, weak_anchor_reason}]``。绝不抛。

    ★ ``weak_anchor=True`` 表示名称命中已知加固壳/第三方 SDK 规则，不能据此并案。
    ``weak_anchor=False`` 只表示未命中当前弱锚规则，不表示家族或主体已确认。标注而非删除，
    以保留共享事实；排序把未命名为通用组件的候选放前、已标弱候选沉底，同组内按样本数降序。
    """
    groups: dict[str, set[str]] = {}
    names: dict[str, set[str]] = {}
    for entry in entries:
        sample = _s(entry.get("sample_sha256")).strip().lower()
        if not sample:
            continue
        for h in entry.get("native_lib_hashes") or []:
            if not isinstance(h, dict):
                continue
            sha = _s(h.get("sha256")).strip().lower()
            if not sha:
                continue
            groups.setdefault(sha, set()).add(sample)
            name = _s(h.get("name")).strip()
            if name:
                names.setdefault(sha, set()).add(name)
    clusters: list[dict] = []
    for sha, samples in groups.items():
        if len(samples) < 2:
            continue
        observed_names = sorted(names.get(sha) or [])
        classified = [
            (0 if reason.startswith("packer:") else 1, name, reason)
            for name in observed_names
            if (reason := native_anchor_weakness(name)) is not None
        ]
        if classified:
            _rank, name, reason = min(classified)
        else:
            name = observed_names[0] if observed_names else None
            reason = None
        clusters.append(
            {
                "sha256": sha,
                "name": name,
                "samples": sorted(samples),
                "weak_anchor": reason is not None,
                "weak_anchor_reason": reason,
            }
        )
    clusters.sort(key=lambda c: (bool(c["weak_anchor"]), -len(c["samples"]), c["sha256"]))
    return clusters


# ---- 被动 JA4 指纹目击索引（fingerprint sighting index） ----
# 仅消费调用方显式给出的、已完整观测的被动 JA4 值；不解析原始抓包、不推断字段、不联网。
# 输出只表示“弱描述性兼容”，不代表同一行为者/租户/来源/身份或活跃端点。

_JA4_DEFAULT_STACKS = frozenset({"okhttp", "cronet", "system"})
_JA4_SERVER_DEFAULT_STACKS = frozenset({
    "nginx", "cloudflare", "cloudfront", "akamai", "fastly", "caddy", "envoy",
    "apache", "cdn", "default", "letsencrypt", "digicert", "globalsign", "sectigo", "zerossl",
})
_JA4_MAX_OBSERVATIONS = 10000
_JA4_MAX_CASE_IDS = 64
_JA4_MAX_ID = 120
_JA4_ID_RE = re.compile(rf"[A-Za-z0-9][A-Za-z0-9_-]{{0,{_JA4_MAX_ID - 1}}}", re.ASCII)
JA4_COMMON_SAMPLE_THRESHOLD = 5


def _ja4_id(value: object) -> str | None:
    if not isinstance(value, str) or not _JA4_ID_RE.fullmatch(value):
        return None
    return value


def _ja4_case_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        normalized = corpus_catalog.normalize_case_id(value)
    except ValueError:
        return None
    if "/" in normalized or "\\" in normalized or (
        len(normalized) >= 2 and normalized[0].isascii() and normalized[0].isalpha() and normalized[1] == ":"
    ):
        return None
    return normalized


def _shared_fingerprint_sightings(
    observations: list[Mapping[str, object]],
    *,
    field: str,
    pattern: re.Pattern[str],
    default_stacks: frozenset[str],
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    if len(observations) > _JA4_MAX_OBSERVATIONS:
        return []
    by_fp: dict[str, set[tuple[str, str]]] = {}
    default_fp: set[str] = set()
    for obs in observations:
        if not isinstance(obs, Mapping) or obs.get("complete") is not True:
            continue
        fp = obs.get(field)
        case = _ja4_case_id(obs.get("case"))
        sample = _ja4_id(obs.get("sample"))
        if not isinstance(fp, str) or not pattern.fullmatch(fp) or case is None or sample is None:
            continue
        label = obs.get("stack_label")
        if isinstance(label, str) and label.strip().lower() in default_stacks:
            default_fp.add(fp)
        by_fp.setdefault(fp, set()).add((case, sample))
    out: list[dict] = []
    for fp, sightings in by_fp.items():
        if fp in default_fp:
            continue
        samples = {s for _c, s in sightings}
        cases = {c for c, _s in sightings}
        if len(samples) > common_threshold or len(cases) < 2 or len(samples) < 2:
            continue
        out.append(
            {
                field: fp,
                "cases": sorted(cases),
                "samples": sorted(samples),
                "strength": "weak",
                "meaning": "descriptive_compatibility_only",
            }
        )
    out.sort(key=lambda c: (-len(c["cases"]), c[field]))
    return out


def _shared_fingerprint_from_entries(
    entries: list[Mapping[str, object]],
    *,
    manifest_key: str,
    field: str,
    pattern: re.Pattern[str],
    default_stacks: frozenset[str],
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    if not isinstance(entries, list) or len(entries) > _JA4_MAX_OBSERVATIONS:
        return []
    observations: list[Mapping[str, object]] = []
    dict_entries: list[dict] = [e for e in entries if isinstance(e, dict)]
    for entry in visible_entries(dict_entries):
        if entry.get("sample_sha256_synthetic") is True:
            continue
        sample = entry.get("sample_sha256")
        if not isinstance(sample, str) or not _CANONICAL_SHA256_RE.fullmatch(sample):
            continue
        raw_fps = entry.get(manifest_key)
        if not isinstance(raw_fps, list) or len(raw_fps) > _PASSIVE_JA4_MAX:
            continue
        if "case_ids" in entry:
            raw_cases = entry.get("case_ids")
            if not isinstance(raw_cases, list) or len(raw_cases) > _JA4_MAX_CASE_IDS:
                continue
            cases = [cid for c in raw_cases if (cid := _ja4_case_id(c)) is not None]
        else:
            legacy_case = _ja4_case_id(entry.get("case_id"))
            cases = [legacy_case] if legacy_case is not None else []
        if not cases:
            continue
        for fp in raw_fps:
            if not isinstance(fp, str) or not pattern.fullmatch(fp):
                continue
            for case in cases:
                observations.append(
                    {
                        "case": case,
                        "sample": sample,
                        field: fp,
                        "complete": True,
                    }
                )
                if len(observations) > _JA4_MAX_OBSERVATIONS:
                    return []
    return _shared_fingerprint_sightings(
        observations,
        field=field,
        pattern=pattern,
        default_stacks=default_stacks,
        common_threshold=common_threshold,
    )


def shared_ja4_sightings(
    observations: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """跨案件 JA4 重叠：同一指纹出现在 ≥2 个不同案件的不同样本中。

    observation 须为 {"case", "sample", "ja4", "complete": True[, "stack_label"]}；
    非规范 JA4、未完整观测项被丢弃；同一样本内重复目击只计一次；
    出现在 > common_threshold 个样本的常见指纹、或任一目击显式标注默认栈（OkHttp/Cronet/system）的指纹被抑制。
    """
    return _shared_fingerprint_sightings(
        observations,
        field="ja4",
        pattern=_JA4_CANONICAL_RE,
        default_stacks=_JA4_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4_from_entries(
    entries: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """Map verified, non-quarantined manifest rows to :func:`shared_ja4_sightings`."""
    return _shared_fingerprint_from_entries(
        entries,
        manifest_key="passive_ja4",
        field="ja4",
        pattern=_JA4_CANONICAL_RE,
        default_stacks=_JA4_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4s_sightings(
    observations: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """跨案件 JA4S 服务端指纹重叠（仅描述性弱共享，抑制常见服务器/CDN 栈与高频样本）。"""
    return _shared_fingerprint_sightings(
        observations,
        field="ja4s",
        pattern=_JA4S_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4s_from_entries(
    entries: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """Map verified, non-quarantined manifest rows to :func:`shared_ja4s_sightings`."""
    return _shared_fingerprint_from_entries(
        entries,
        manifest_key="passive_ja4s",
        field="ja4s",
        pattern=_JA4S_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4x_sightings(
    observations: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """跨案件 JA4X 证书结构指纹重叠（仅描述性弱共享，抑制常见 CA/默认模板与高频样本）。"""
    return _shared_fingerprint_sightings(
        observations,
        field="ja4x",
        pattern=_JA4X_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def shared_ja4x_from_entries(
    entries: list[Mapping[str, object]],
    *,
    common_threshold: int = JA4_COMMON_SAMPLE_THRESHOLD,
) -> list[dict]:
    """Map verified, non-quarantined manifest rows to :func:`shared_ja4x_sightings`."""
    return _shared_fingerprint_from_entries(
        entries,
        manifest_key="passive_ja4x",
        field="ja4x",
        pattern=_JA4X_CANONICAL_RE,
        default_stacks=_JA4_SERVER_DEFAULT_STACKS,
        common_threshold=common_threshold,
    )


def bridge_cross_view_preview(
    root: Path,
    runtime_report: Path,
    *,
    limit: int = 10,
    use_stored_reports: bool = False,
) -> dict[str, object]:
    """Rank only local candidate rows; never verify APK identity or mutate corpus."""
    from fxapk.core import _rd13_bridge as bridge

    if type(limit) is not int or not 1 <= limit <= bridge.MAX_RESULTS:
        raise ValueError("invalid bridge result limit")
    query_raw, _ = _bridge_read_file(runtime_report, 8 * 1024 * 1024)
    query = bridge.dynamic_from_report(_bridge_json(query_raw))
    result: dict[str, object] = {
        "schema": "fxapk.corpus.cross_view_preview.v1",
        "kind": "cross_view_preview",
        "review_only": True,
        "sample_binding_verified": False,
        "identity_established": False,
        "runtime_variant": query.runtime_variant,
        "candidates": [],
        "adapter_validation": "post_training_codebook",
        "model_validation": "synthetic_only_no_real_report_efficacy_claim",
        "static_source": "pinned_stored_report" if use_stored_reports else "manifest_findings_only",
    }
    if not query.features:
        return {**result, "status": "not_evaluated", "reason": "no_admitted_dynamic_features"}

    rows = _bridge_materialized_rows(root, bridge.MAX_GALLERY)
    galleries: dict[str, bridge.Sparse] = {}
    conflicts: set[str] = set()
    required_presence: dict[str, int] = {}
    remaining = 32 * 1024 * 1024
    for row in rows:
        ident = row.get("sample_sha256")
        if (
            row.get("record_state") != corpus_catalog.RECORD_ACTIVE
            or row.get("sample_sha256_synthetic") is not False
            or not isinstance(ident, str)
            or not re.fullmatch(r"[0-9a-f]{64}", ident)
        ):
            continue
        if use_stored_reports:
            expected = row.get("report_bytes_sha256")
            value = row.get("report_path")
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                continue
            if not isinstance(value, str):
                raise ValueError("bridge invalid corpus report path")
            # A registered report name is only an input location, never identity evidence.
            rel = PurePosixPath(value)
            if (
                len(rel.parts) != 3 or rel.parts[0] != REPORTS_DIR or rel.parts[1] != ident
                or not rel.name.endswith(".report.json") or "\\" in value
                or ":" in value or ".." in rel.parts or value != rel.as_posix()
            ):
                raise ValueError("bridge corpus report path is outside admitted layout")
            raw, _ = _bridge_read_file(root / rel, min(8 * 1024 * 1024, remaining))
            remaining -= len(raw)
            if hashlib.sha256(raw).hexdigest() != expected:
                raise ValueError("bridge registered report digest differs")
            report = _bridge_json(raw)
            report_meta = report.get("meta")
            if (
                not isinstance(report_meta, dict)
                or report_meta.get("sample_sha256") != ident
                or report_meta.get("tool_version") != row.get("tool_version")
                or report_meta.get("ruleset_digest") != row.get("ruleset_digest")
                or evidence_surface(report) != row.get("evidence_surface", "static")
                or report_relpath(report) != rel.as_posix()
            ):
                raise ValueError("bridge registered report revision differs")
            features = bridge.static_from_report(report)
            if not features or ident in conflicts:
                continue
            strict, presence = bridge.split_static_revision(features)
            previous = galleries.get(ident)
            if previous is not None:
                previous_strict, previous_presence = bridge.split_static_revision(previous)
                if strict != previous_strict:
                    conflicts.add(ident)
                    continue
                if presence.bit_count() > previous_presence.bit_count():
                    galleries[ident] = features
            else:
                galleries[ident] = features
            # If a dominating revision exists, it has the most M1 lanes.
            # The union is only a coverage requirement, never a scoring input.
            required_presence[ident] = required_presence.get(ident, 0) | presence
            continue
        else:
            features = bridge.static_from_manifest(row)
        if not features:
            continue
        if ident in galleries and galleries[ident] != features:
            conflicts.add(ident)
        galleries[ident] = features
    records = [(ident, features) for ident, features in galleries.items() if ident not in conflicts]
    if use_stored_reports:
        records = [
            (ident, features) for ident, features in records
            if features and bridge.split_static_revision(features)[1] == required_presence[ident]
        ]
    if not records:
        return {**result, "status": "not_evaluated", "reason": "no_admitted_static_features"}
    candidates = bridge.retrieve(bridge.load_policy(), records, query.features, limit=limit)
    return {
        **result,
        "status": "evaluated" if candidates else "not_evaluated",
        **({} if candidates else {"reason": "no_nonzero_projection"}),
        "candidates": candidates,
    }


def _bridge_json(raw: bytes) -> dict:
    from fxapk.core._rd13_bridge import _bad_number, _one_key
    from fxapk.core.json_contract import parse_finite_json_float
    from fxapk.core.json_io import loads_bounded

    parsed = loads_bounded(
        raw.decode("utf-8"), depth_limit=32, object_pairs_hook=_one_key,
        parse_constant=_bad_number, parse_float=parse_finite_json_float,
    )
    if not isinstance(parsed, dict):
        raise TypeError("bridge input must be an object")
    return parsed


def _bridge_read_file(path: Path, limit: int) -> tuple[bytes, tuple[int, ...]]:
    """Use a verified read-only regular-file handle and a limited read on it."""
    import stat

    from fxapk.core.atomic import open_windows_leaf_read, pin_windows_directory
    from fxapk.core.bounded_io import read_limited

    if limit <= 0:
        raise OverflowError("bridge input budget exhausted")
    absolute = path.absolute()
    if ".." in absolute.parts or len(absolute.parts) > 128:
        raise ValueError("bridge input path is not admitted")

    def stamp(info: os.stat_result) -> tuple[int, ...]:
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def read(stream: BinaryIO) -> tuple[bytes, tuple[int, ...]]:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("bridge input is not a single-link regular file")
        if not 0 < before.st_size <= limit:
            raise ValueError("bridge input exceeds byte budget or is empty")
        raw = read_limited(stream, limit)
        after = stamp(os.fstat(stream.fileno()))
        if stamp(before) != after or len(raw) != before.st_size:
            raise ValueError("bridge input changed during read")
        return raw, after

    if os.name == "nt":
        with (
            pin_windows_directory(absolute.parent, leaf_budget=absolute.name) as parent,
            open_windows_leaf_read(parent, absolute.name) as stream,
        ):
            return read(stream)
    dir_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    dir_fd = os.open(absolute.anchor, dir_flags)
    try:
        for component in absolute.parent.parts[1:]:
            child = os.open(component, dir_flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = child
        fd = os.open(absolute.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        try:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                return read(stream)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _bridge_materialized_rows(root: Path, row_limit: int) -> list[dict]:
    """Read strict snapshots with matched catalog authority, without SQLite/WAL."""
    max_bytes = 8 * 1024 * 1024

    def inputs(path: Path, *, missing_ok: bool = False) -> bytes:
        try:
            return _bridge_read_file(path, max_bytes)[0]
        except FileNotFoundError:
            if missing_ok:
                return b""
            raise

    def rows(raw: bytes) -> list[dict]:
        out = []
        for line in raw.split(b"\n"):
            if line.strip():
                if len(out) == row_limit or len(line) > 1024 * 1024:
                    raise OverflowError("bridge corpus row budget exceeded")
                out.append(_bridge_json(line))
        return out

    manifest_file, catalog_file = manifest_path(root), corpus_catalog.catalog_path(root)
    manifest_raw, catalog_raw = inputs(manifest_file, missing_ok=True), inputs(catalog_file, missing_ok=True)
    manifest_entries, catalog_rows = rows(manifest_raw), rows(catalog_raw)
    if any(_manifest_row_reason(row) is not None for row in manifest_entries):
        raise ValueError("invalid bridge corpus manifest")
    if any(corpus_catalog._validate_row(row) is not None for row in catalog_rows):
        raise ValueError("invalid bridge corpus catalog")
    if len({manifest_key(row) for row in manifest_entries}) != len(manifest_entries):
        raise ValueError("duplicate bridge corpus manifest row")
    by_key = {corpus_catalog.key_of(row): row for row in catalog_rows}
    if len(by_key) != len(catalog_rows):
        raise ValueError("duplicate bridge corpus catalog row")
    corpus_catalog.assert_manifest_catalog_coverage(manifest_entries, catalog_rows, root)
    if manifest_raw != inputs(manifest_file, missing_ok=True) or catalog_raw != inputs(catalog_file, missing_ok=True):
        raise ValueError("bridge corpus changed during query")
    materialized = []
    for row in manifest_entries:
        # Preserve the catalog lifecycle authority; never admit quarantined rows.
        entry = dict(row)
        annotation = by_key.get(corpus_catalog.key_of(row))
        entry["record_state"] = (annotation or {}).get("record_state", corpus_catalog.RECORD_ACTIVE)
        materialized.append(entry)
    return materialized
