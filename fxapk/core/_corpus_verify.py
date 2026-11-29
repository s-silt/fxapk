"""语料库存证完整性校验（只读）：verify 分档、带校验的库内报告读取、入库碰撞时的字节比对。

为什么单独成模块：这组函数只读、只比哈希，与 :mod:`fxapk.core.corpus` 的入库 / 重建 / 快照写路径
无关，拆出后 corpus.py 只保留写侧与查询。对外仍从 ``fxapk.core.corpus`` 取用（re-export）。

依赖方向：corpus 在模块顶层 import 本模块；本模块对 corpus 的依赖（``REPORTS_DIR`` / ``_s`` /
``resolve_report_file`` / ``load_materialized_manifest``）一律在函数体内调用时导入，杜绝循环导入，
且调用时按 corpus 模块属性解析——patch ``fxapk.core.corpus.<名>`` 对这里照样生效。
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Mapping

from fxapk.core.json_contract import (
    parse_finite_json_float as _parse_finite_float,
    reject_nonfinite_json_constant as _reject_json_constant,
)

# 沿用搬移前的 logger 名：日志格式带 %(name)s，verify 的告警行与搬移前逐字一致。
logger = logging.getLogger("fxapk.core.corpus")

#: :func:`verify_reports` 的分档。★前三档都是"manifest 有记录"的情形，必须严格分开——
#: 把 unverifiable 折进 ok，等于替一批无从验证的文件背书（本项目最忌讳的一类塌缩）。
VERIFY_OK = "ok"  # 有记录哈希，且文件当前字节与之相符（origin 决定这句话覆盖多长的历史）
VERIFY_MISMATCH = "mismatch"  # 有记录哈希但对不上——文件在库内被改过，要报警
VERIFY_UNVERIFIABLE = "unverifiable"  # 没有记录哈希（存量记录）——是「没法验」，不是「验过没问题」
VERIFY_MISSING = "missing"  # manifest 有记录但文件取不到（不存在/路径越界/读失败）
VERIFY_ORPHAN = "orphan"  # reports/ 下有报告文件但 manifest 无对应记录


def load_stored_report_checked(
    root: str | Path, entry: Mapping[str, object]
) -> tuple[dict | None, str]:
    """Read one indexed report with path, digest and strict-JSON checks.

    Modern rows with ``report_bytes_sha256`` fail closed on a byte mismatch.
    A true legacy row without a recorded digest remains readable for backward
    compatibility, but callers must not describe that row as integrity-verified.
    """
    from fxapk.core.corpus import _s, resolve_report_file

    report_file = resolve_report_file(root, _s(entry.get("report_path")))
    if report_file is None or not report_file.is_file():
        return None, "report_path missing or outside corpus reports root"
    try:
        data = report_file.read_bytes()
    except OSError as exc:
        return None, f"cannot read stored report: {exc}"
    recorded = _s(entry.get("report_bytes_sha256")).strip().lower()
    if recorded and hashlib.sha256(data).hexdigest() != recorded:
        return None, "stored report bytes do not match report_bytes_sha256"
    try:
        decoded = data.decode("utf-8")
        report = json.loads(
            decoded,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        return None, f"stored report is not strict JSON: {exc}"
    if not isinstance(report, dict):
        return None, "stored report top level must be an object"
    return report, ""


def _stored_report_conflict(root: Path, entry: Mapping[str, object], incoming: bytes) -> str | None:
    """Validate manifest hash, actual stored bytes, and incoming bytes together."""
    from fxapk.core.corpus import _s, resolve_report_file

    report_file = resolve_report_file(root, _s(entry.get("report_path")))
    if report_file is None or not report_file.is_file():
        return "stored_report_missing_or_unreadable"
    try:
        stored = report_file.read_bytes()
    except OSError:
        return "stored_report_missing_or_unreadable"
    stored_hash = hashlib.sha256(stored).hexdigest()
    recorded = _s(entry.get("report_bytes_sha256")).strip()
    if not recorded:
        return "stored_report_hash_missing"
    if stored_hash != recorded:
        return "stored_report_hash_mismatch"
    if stored != incoming:
        return "incoming_report_bytes_differ"
    return None


def verify_reports(corpus_dir: str | Path) -> dict:
    """逐条校验存证完整性（只读，不写任何文件）。

    损坏的 manifest/catalog 会 fail closed 抛出明确的 corrupt 异常；CLI 将其转换为结构化非零
    结果。只有一条合法索引对应的报告缺失/不可读时才进入下列逐条状态，而不是跳过坏索引伪装全绿。

    每条 manifest 记录归入且仅归入一档。★"文件读得到"的三种情形必须严格分开——把
    unverifiable 折进 ok，等于替一批无从验证的文件背书；把读失败折进 ok 同理：

      · ``ok``           —— 有记录哈希，且文件当前字节与之相符。origin 决定这句话覆盖多长的
                            历史：ingest 覆盖整个库内生命期，backfill 只覆盖补录之后。
      · ``mismatch``     —— 有记录哈希但对不上：文件在库内被改过，要报警。
      · ``unverifiable`` —— 没有记录哈希（完整性功能之前的存量记录）：无从验起，
                            **不等于验过没问题**。
      · ``missing``      —— 文件取不到：不存在 / report_path 越出库根 / 读失败。OneDrive 未按
                            需下载也落这档——宁可误报，也不把「读不到」静默当「没问题」。

    另扫 reports/ 下全部 ``*.report.json`` 找 ``orphan``（有文件、manifest 无记录）：那是绕过
    add_report 直接落盘的产物或索引丢条，两种都该有人看。范围与 :func:`reindex` 的扫描口径
    一致，故 reports/ 下的其它制品（如 remote_config/ 落盘的配置对象）不会被误报成 orphan。

    Returns:
        ``{"counts": {ok, mismatch, unverifiable, missing, orphan}, "ok_by_origin": {...},
        "entries": [每条 manifest 记录一行], "orphans": [库内相对路径]}``。
    """
    from fxapk.core.corpus import REPORTS_DIR, _s, load_materialized_manifest, resolve_report_file

    root = Path(corpus_dir)
    counts = {VERIFY_OK: 0, VERIFY_MISMATCH: 0, VERIFY_UNVERIFIABLE: 0, VERIFY_MISSING: 0}
    ok_by_origin: dict[str, int] = {}
    rows: list[dict] = []
    referenced: set[Path] = set()
    # Integrity verification includes the non-derived catalog.  A missing or
    # corrupt case/quarantine/ingest-order row is itself an integrity failure;
    # verifying only report bytes would otherwise return a misleading green.
    for e in load_materialized_manifest(root, use_derived_index=False):
        rel = _s(e.get("report_path")).strip()
        recorded = _s(e.get("report_bytes_sha256")).strip().lower() or None
        # origin 只在有哈希时才有意义；有哈希却没标来源（手编 manifest）→ "unknown"，不猜。
        origin = (_s(e.get("report_bytes_sha256_origin")).strip() or "unknown") if recorded else None
        row: dict[str, Any] = {
            "sample_sha256": _s(e.get("sample_sha256")) or None,
            "report_path": rel or None,
            "origin": origin,
            "recorded_sha256": recorded,
        }
        target = resolve_report_file(root, rel)
        if target is not None:
            try:
                referenced.add(target.resolve())
            except OSError:
                # 解析不了就记不进 referenced，下方 orphan 扫描可能把它误报成孤儿。
                logger.warning("verify 无法解析报告路径，孤儿结果可能偏多：%s", target, exc_info=True)
        data: bytes | None = None
        if target is None:
            row |= {
                "status": VERIFY_MISSING,
                "reason": "report_path 缺失或越出语料库根（索引坏条可 corpus reindex 自愈）",
            }
        elif not target.is_file():
            row |= {"status": VERIFY_MISSING, "reason": "manifest 有记录但文件不在"}
        else:
            try:
                data = target.read_bytes()
            except OSError as exc:
                row |= {"status": VERIFY_MISSING, "reason": f"文件读取失败（OneDrive 未下载/权限？）：{exc}"}
        if data is not None:
            if recorded is None:
                row |= {
                    "status": VERIFY_UNVERIFIABLE,
                    "reason": "manifest 未记录内容哈希（存量记录）——没法验，不等于验过没问题；"
                              "corpus backfill-hash 可补录（只证明补录起点之后）",
                }
            else:
                actual = hashlib.sha256(data).hexdigest()
                if actual == recorded:
                    row["status"] = VERIFY_OK
                    ok_by_origin[origin or "unknown"] = ok_by_origin.get(origin or "unknown", 0) + 1
                else:
                    row |= {"status": VERIFY_MISMATCH, "actual_sha256": actual}
        counts[row["status"]] += 1
        rows.append(row)

    orphans: list[str] = []
    reports_root = root / REPORTS_DIR
    try:
        if reports_root.is_dir():
            for f in sorted(reports_root.rglob("*.report.json")):
                try:
                    if f.is_file() and f.resolve() not in referenced:
                        orphans.append(f.relative_to(root).as_posix())
                except OSError:
                    logger.warning("orphan 扫描无法处理文件，跳过：%s", f, exc_info=True)
    except OSError:
        logger.warning("orphan 扫描失败：%s", reports_root, exc_info=True)

    return {
        "counts": {**counts, VERIFY_ORPHAN: len(orphans)},
        "ok_by_origin": ok_by_origin,
        "entries": rows,
        "orphans": orphans,
    }
