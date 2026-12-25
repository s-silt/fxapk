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
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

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
from fxapk.core.redact import safe_exception_text
from fxapk.core.atomic import atomic_write_bytes
from fxapk.core import corpus_catalog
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
from fxapk.core._corpus_store import (
    DERIVED_INDEX_DIR as DERIVED_INDEX_DIR,
    DERIVED_INDEX_MIN_ROWS as DERIVED_INDEX_MIN_ROWS,
    _FILE_ATTRIBUTE_REPARSE_POINT as _FILE_ATTRIBUTE_REPARSE_POINT,
    _SourceFileStamp as _SourceFileStamp,
    _CorpusSourceStamp as _CorpusSourceStamp,
    _is_reparse_or_symlink_stat as _is_reparse_or_symlink_stat,
    _stat_source_file as _stat_source_file,
    _corpus_source_stamp as _corpus_source_stamp,
    _derived_index_dir as _derived_index_dir,
    _derived_index_db_exists as _derived_index_db_exists,
    _load_derived_index_backend as _load_derived_index_backend,
    _derived_index_revision as _derived_index_revision,
    _materialize_manifest_rows as _materialize_manifest_rows,
    _try_read_derived_index as _try_read_derived_index,
    _try_write_derived_index as _try_write_derived_index,
    load_materialized_package_candidates as load_materialized_package_candidates,
    _load_materialized_streaming as _load_materialized_streaming,
    load_materialized_manifest as load_materialized_manifest,
    CorpusQuerySession as CorpusQuerySession,
    _DEVELOPMENT_VERSION_RE as _DEVELOPMENT_VERSION_RE,
    _STABLE_RELEASE_RE as _STABLE_RELEASE_RE,
    _stable_release as _stable_release,
    audit_versions as audit_versions,
    report_relpath as report_relpath,
    add_report as add_report,
    _create_report_exclusive as _create_report_exclusive,
    _add_report_locked as _add_report_locked,
    reindex as reindex,
    _reindex_locked as _reindex_locked,
    resolve_report_file as resolve_report_file,
    backfill_report_hashes as backfill_report_hashes,
    _backfill_report_hashes_locked as _backfill_report_hashes_locked,
)
from fxapk.core._corpus_manifest import (
    _key_iocs as _key_iocs,
    _remote_config_objects as _remote_config_objects,
    _normalize_domain as _normalize_domain,
    _has_case_runtime_dns_evidence as _has_case_runtime_dns_evidence,
    _domain_control_iocs as _domain_control_iocs,
    _BUILD_ID_BAD as _BUILD_ID_BAD,
    _build_environments as _build_environments,
    find_by_build_env as find_by_build_env,
    shared_build_environments as shared_build_environments,
    _RECOGNIZED_NATIVE_STRUCT_SCHEMAS as _RECOGNIZED_NATIVE_STRUCT_SCHEMAS,
    _RECOGNIZED_NATIVE_STRUCT_FAILURE_STATUSES as _RECOGNIZED_NATIVE_STRUCT_FAILURE_STATUSES,
    native_struct_shape_invalid as native_struct_shape_invalid,
    native_aliases_require_review as native_aliases_require_review,
    native_measured_aliases as native_measured_aliases,
    native_struct_conflict_exclusions as native_struct_conflict_exclusions,
    _native_lib_projection as _native_lib_projection,
    _native_lib_hashes as _native_lib_hashes,
    _finding_ids as _finding_ids,
    _count as _count,
    _visibility_text_list as _visibility_text_list,
    visibility_summary as visibility_summary,
    inspect_visibility as inspect_visibility,
    _project_visibility_fingerprint as _project_visibility_fingerprint,
    _REPACK_IDENTITY_VERDICTS as _REPACK_IDENTITY_VERDICTS,
    _repack_identity_verdict as _repack_identity_verdict,
    _CANONICAL_SHA256_RE as _CANONICAL_SHA256_RE,
    _JA4_CANONICAL_RE as _JA4_CANONICAL_RE,
    _JA4S_CANONICAL_RE as _JA4S_CANONICAL_RE,
    _JA4X_CANONICAL_RE as _JA4X_CANONICAL_RE,
    _passive_pcap_fingerprints as _passive_pcap_fingerprints,
    _passive_ja4_fingerprints as _passive_ja4_fingerprints,
    _passive_ja4s_fingerprints as _passive_ja4s_fingerprints,
    _passive_ja4x_fingerprints as _passive_ja4x_fingerprints,
    manifest_entry as manifest_entry,
    manifest_path as manifest_path,
    ManifestCorruptError as ManifestCorruptError,
    ManifestStaleError as ManifestStaleError,
    ManifestIntegrityMutationError as ManifestIntegrityMutationError,
    ManifestAuthorityMutationError as ManifestAuthorityMutationError,
    _manifest_row_reason as _manifest_row_reason,
    _read_manifest_file as _read_manifest_file,
    _log_manifest_diagnostics as _log_manifest_diagnostics,
    load_manifest as load_manifest,
    load_manifest_strict as load_manifest_strict,
    load_manifest_file as load_manifest_file,
    manifest_revision as manifest_revision,
    load_manifest_snapshot as load_manifest_snapshot,
    SNAPSHOT_DIR as SNAPSHOT_DIR,
    ManifestShrinkError as ManifestShrinkError,
    snapshot_dir as snapshot_dir,
    list_snapshots as list_snapshots,
    resolve_snapshot as resolve_snapshot,
    restore_manifest as restore_manifest,
    _restore_manifest_locked as _restore_manifest_locked,
    _validate_manifest_entries as _validate_manifest_entries,
    _save_manifest_unlocked as _save_manifest_unlocked,
    save_manifest as save_manifest,
    upsert as upsert,
)
from fxapk.core._corpus_bridge import (
    _JA4_DEFAULT_STACKS as _JA4_DEFAULT_STACKS,
    _JA4_SERVER_DEFAULT_STACKS as _JA4_SERVER_DEFAULT_STACKS,
    JA4_COMMON_SAMPLE_THRESHOLD as JA4_COMMON_SAMPLE_THRESHOLD,
    _ja4_id as _ja4_id,
    _ja4_case_id as _ja4_case_id,
    _shared_fingerprint_sightings as _shared_fingerprint_sightings,
    _shared_fingerprint_from_entries as _shared_fingerprint_from_entries,
    shared_ja4_sightings as shared_ja4_sightings,
    shared_ja4_from_entries as shared_ja4_from_entries,
    shared_ja4s_sightings as shared_ja4s_sightings,
    shared_ja4s_from_entries as shared_ja4s_from_entries,
    shared_ja4x_sightings as shared_ja4x_sightings,
    shared_ja4x_from_entries as shared_ja4x_from_entries,
    bridge_cross_view_preview as bridge_cross_view_preview,
    _bridge_json as _bridge_json,
    _bridge_read_file as _bridge_read_file,
    _bridge_materialized_rows as _bridge_materialized_rows,
)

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




#: Byte-size fast cutoff below which a valid manifest cannot contain
#: ``DERIVED_INDEX_MIN_ROWS`` entries (every valid row has >= 96 UTF-8 bytes
#: for its four mandatory keys).
DERIVED_INDEX_MIN_BYTES = DERIVED_INDEX_MIN_ROWS * 64

#: Hard byte cap for the route-decision scan; larger manifests route directly
#: to SQLite WAL without scanning the full file.
DERIVED_INDEX_ROUTE_SCAN_MAX_BYTES = 2 * 1024 * 1024

_DERIVED_INDEX_SCAN_CHUNK_BYTES = 65_536
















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






































#: 构建标识的合法形态：编译器写进 ``__FILE__`` 的路径段，长度与字符集都有限。
#: 过长/含路径分隔符的一律丢——那是提取没切干净，不是标识。
_MAX_BUILD_ID = 80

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












NATIVE_ALIAS_LIMIT = 32






_MAX_NATIVE_CONFLICT_DIGESTS = 16




_MAX_NATIVE_PROJECTION_ROWS = 256






















_PASSIVE_JA4_MAX = 16
_PASSIVE_JA4_MAX_ROWS = 4096
_PASSIVE_JA4_MAX_EVIDENCE = 10000












# Public generic manifest replacement may carry caller-owned extension fields,
# but every field emitted by manifest_entry is a projection of immutable report
# bytes and can only be refreshed by add/reindex after digest/scope checks.
_REPORT_DERIVED_MANIFEST_FIELDS = (
    frozenset(manifest_entry({})) | {
        "repack_identity_verdict", "passive_ja4", "passive_ja4s", "passive_ja4x", "platform_anchors", "sign_public_scaffold",
        "sign_authenticode_unverified",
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


























#: Streaming chunk size for manifest_revision; bounds memory, hash is byte-identical.
_MANIFEST_HASH_CHUNK = 1 << 20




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
















# ---------------------------------------------------------------------------
# 入库 / 重建 / 查询
# ---------------------------------------------------------------------------












# ---------------------------------------------------------------------------
# 完整性自证：verify（只读校验，实现在 _corpus_verify.py）+ backfill（存量补录）
#
# 防的不是"绕过 API 直接写文件"本身——语料库就是一个普通目录，那永远防不住——而是让这种
# 篡改**可检测**：manifest（及其 .snapshots/ 历史）记着每份存证入库那一刻的字节哈希，改过
# 就对不上。走 API 的路径本已安全（add_report 幂等 + 碰撞守卫，库内报告没有合法改写路径），
# 这两个函数补的是 API 之外那条路的检测面。
# ---------------------------------------------------------------------------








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

_JA4_MAX_OBSERVATIONS = 10000
_JA4_MAX_CASE_IDS = 64
_JA4_MAX_ID = 120
_JA4_ID_RE = re.compile(rf"[A-Za-z0-9][A-Za-z0-9_-]{{0,{_JA4_MAX_ID - 1}}}", re.ASCII)




























