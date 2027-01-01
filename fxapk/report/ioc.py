"""fxapk.report.ioc — 把 report.json 的 leads 扁平成 IOC 行，导出 CSV。

目的：让调证线索能进 MISP / i2 / Maltego 做**跨案碰撞**。fxapk 自有的 HTML/JSON/PDF
是给人看的自定义 schema，无法直接喂情报平台；本模块产出零依赖、零风险的扁平 CSV。

铁律（与 report/json.py 一致）：纯函数层**禁** print/typer，对坏输入容错返回空/留空，
**绝不抛**。唯一打印的地方是 cli 的 export 命令。

列设计（10 列）::

    type,value,subject,where_to_request,advice,confidence,is_c2,sample_sha256,source,shape_uncertain

  - type            = Lead.category（DOMAIN/PAYMENT/CONFIG_KEY/CONTACT/CHANNEL…）
  - value/subject/where_to_request/advice = Lead 对应字段（None → 空串）
  - confidence      = Lead.confidence 枚举值字符串（report.json 已序列化为 "HIGH" 等）
  - is_c2           = 按 advice/category 与显式 case_evidence 重新投影的派生标注；不盲信磁盘缓存
  - sample_sha256   = report["meta"]["sample_sha256"]（取证完整性功能将来才写，取不到留空）
  - source          = Lead.source_refs 第一个 Evidence 的 "source:location"（无则空）
  - shape_uncertain = 形态存疑标注（见 Lead.shape_uncertain）：值仍导出，但如实带标记，
    免得"靠外部佐证才捞回来的低段位裸 IP"在情报平台里与确凿地址混作一谈

★新增列一律**追加在末尾**：列顺序是下游平台字段映射的契约，插在中间会让已配好的映射错位。

保守映射：默认导出**全部** leads，但如实带 advice 列，让下游能按「建议调证」自行过滤；
``only_investigate=True`` 时只导 advice=建议调证 的（默认 False 全导）。
"""

from __future__ import annotations

import csv
import logging
from typing import Any

from fxapk.core.evidence_scope import project_serialized_leads
from fxapk.core.models import display_lead_category
from fxapk.core.restore import restore_index, restored_sources_for
from fxapk.core.upload_config.presentation import filter_serialized_upload_report, project_upload

logger = logging.getLogger(__name__)

# CSV 列顺序（DictWriter 表头）。改这里即改导出 schema，下游平台映射依赖此顺序。
IOC_COLUMNS: list[str] = [
    "type",
    "value",
    "subject",
    "where_to_request",
    "advice",
    "confidence",
    "is_c2",
    "sample_sha256",
    "source",
    # ★末列追加，不插在中间：列顺序是下游平台（MISP/i2/Maltego）的映射契约，
    #   插中间会让已配好的字段映射整体错位。新增一律追加。
    "shape_uncertain",
    # ★人工放行的抑制来源（``|`` 分隔，无则空）。这行本已被自动判据压住、不该进 IOC，是
    #   人放回来的——不带这列，进了情报平台的行就与判据确认的线索长得一模一样，机器消费方
    #   完全看不到人工判断介入过。它是该行 provenance 的必要组成，不是可选装饰。
    "manually_restored",
    "origin_check_summary",
]

# 研判建议中代表「应进情报平台当 IOC」的取值（only_investigate 过滤依据）。
_ADVICE_INVESTIGATE = "建议调证"

#: Excel 公式注入触发字符：单元格首字符 ∈ 此集合时，Excel/WPS 会把整格当公式求值。
#: IOC 值（域名/配置键/联系串）直接来自不可信样本内容，攻击者可构造 ``=cmd|...`` 等载荷，
#: 分析员一打开导出的 CSV 就触发。与 OneDrive 富化工具的 csv_safe 同口径。
_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@")


def _csv_safe(value: Any) -> str:
    """防 Excel/WPS 公式注入：首字符是公式触发符时前置单引号（值本身不变、只加显示转义）。"""
    s = _str_or_empty(value)
    if s.startswith(("\t", "\r", "\n")) or s.lstrip().startswith(_CSV_FORMULA_TRIGGERS):
        return "'" + s
    return s


def _str_or_empty(value: Any) -> str:
    """把字段值转成字符串；None / 缺失 → 空串（CSV 列不留 None）。"""
    if value is None:
        return ""
    return str(value)


def _first_source(lead: dict[str, Any]) -> str:
    """取 Lead.source_refs 第一个 Evidence 的 "source:location"；任何异常形状 → 空串。

    source_refs 是 Evidence dict 列表（report.json 已把 dataclass 序列化为 dict）。
    容错：非 list、空、首元素非 dict、缺 source/location 键，统统返回空串，绝不抛。
    """
    refs = lead.get("source_refs")
    if not isinstance(refs, list) or not refs:
        return ""
    first = refs[0]
    if not isinstance(first, dict):
        return ""
    source = first.get("source")
    location = first.get("location")
    if not source and not location:
        return ""
    return f"{_str_or_empty(source)}:{_str_or_empty(location)}"


def _lead_to_row(
    lead: dict[str, Any],
    sample_sha256: str,
    restored_index: set[tuple[str, str, str]] | None = None,
) -> dict[str, Any]:
    """把单条 Lead dict 映射成一行 IOC dict（列见 IOC_COLUMNS）。"""
    return {
        # 未识别类别显式标注「（未识别类别）」（见 Lead.raw_category）；已知类别原样。
        "type": display_lead_category(lead.get("category"), lead.get("raw_category")),
        "value": _str_or_empty(lead.get("value")),
        "subject": _str_or_empty(lead.get("subject")),
        "where_to_request": _str_or_empty(lead.get("where_to_request")),
        "advice": _str_or_empty(lead.get("advice")),
        "confidence": _str_or_empty(lead.get("confidence")),
        # is_c2 是 report.json 已落的派生 bool；缺失容错为 False。
        "is_c2": bool(lead.get("is_c2", False)),
        "sample_sha256": sample_sha256,
        "source": _first_source(lead),
        # ★形态存疑（Lead.shape_uncertain）：值的**字面形态本身**不足以证明它属于本类别，
        #   研判靠外部佐证（ASN 归属）撑起来。这条保留意见的唯一意义就是让下游出口看得见它——
        #   写进 notes 那次，letters 全文不渲染 notes，承诺在出口断裂（见该字段注释）。
        #   CSV 是又一个出口：不带这列，进了情报平台的行就与确凿地址长得一模一样。
        #   ★仍然全导、只标注，不静默丢弃：跨案 IOC 库（core/corpus.py）不收这类值，是因为
        #   碰撞要求地址性已确证；而本 CSV 是给人配映射、自行过滤的，丢掉等于替下游做了决定。
        "shape_uncertain": bool(lead.get("shape_uncertain", False)),
        # 人工放行的抑制来源（见 IOC_COLUMNS 处的说明）。多条以 ``|`` 连接，稳定排序。
        "manually_restored": "|".join(sorted(restored_sources_for(lead, restored_index or set()))),
        "origin_check_summary": "\n".join(str(ev.get("snippet", "")) for ev in lead.get("source_refs", [])
                                           if isinstance(ev, dict) and ev.get("source") == "origin-check"),
    }


def leads_to_ioc_rows(report: dict[str, Any], only_investigate: bool = False) -> list[dict[str, Any]]:
    """把一份 report（report.json 解析结果）的 leads 映射成扁平 IOC 行。

    Args:
        report: report.json 解析出的 dict。坏输入（非 dict、缺 leads、leads 非 list、
            元素非 dict）一律容错——返回空列表或跳过坏元素，绝不抛。
        only_investigate: True 时只导 advice=建议调证 的行（默认 False 全导，但带 advice
            列让下游自行按「建议调证」过滤）。

    Returns:
        IOC 行列表，每行是列见 IOC_COLUMNS 的 dict。
    """
    if not isinstance(report, dict):
        return []

    raw_leads = report.get("leads")
    if not isinstance(raw_leads, list):
        return []
    # Keep reference-only values visible in the normal all-rows export, but
    # project them to 待核/non-C2 before filtering or rendering.  Thus
    # ``--only-investigate`` cannot turn batch/legacy material into a case IOC.
    report = filter_serialized_upload_report(report, project_upload(report.get("meta")))
    leads = project_serialized_leads(report)

    # sample_sha256 容错：meta 缺失 / 非 dict / 无该键 → 空串（取证完整性功能将来才写 meta）。
    meta = report.get("meta")
    sample_sha256 = ""
    if isinstance(meta, dict):
        sample_sha256 = _str_or_empty(meta.get("sample_sha256"))

    # 人工放行索引（据报告自身的墓碑）：让「这行是人放回来的」随行导出，机器消费方看得见。
    restored_index = restore_index(meta if isinstance(meta, dict) else None)

    rows: list[dict[str, Any]] = []
    for lead in leads:
        if only_investigate and lead.get("advice") != _ADVICE_INVESTIGATE:
            continue
        rows.append(_lead_to_row(lead, sample_sha256, restored_index))
    return rows


def write_csv(rows: list[dict[str, Any]], path: str) -> None:
    """把 IOC 行写成 CSV 文件。

    编码：UTF-8 with BOM（``utf-8-sig``）——Excel 默认按本地代码页（中文 Windows 为 GBK）
    解 CSV，会把无 BOM 的 UTF-8 中文显示成乱码；带 BOM 则 Excel 正确识别为 UTF-8。下游
    平台（MISP/i2/pandas）读 utf-8-sig 也兼容（BOM 被当空白跳过）。

    newline=""：Python csv 模块约定，避免 Windows 下多写一个 \\r 产生空行。

    表头恒为 IOC_COLUMNS（即使 rows 为空也只写表头），保证下游 schema 稳定。绝不抛由调用
    方（cli）负责的 IO 异常——本函数只做写入。

    ★公式注入中性化：每个单元格经 _csv_safe——IOC 值直接来自不可信样本，未转义的
    ``=``/``+``/``-``/``@`` 开头值在 Excel/WPS 里会被当公式执行（CSV 注入）。
    """
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=IOC_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({col: _csv_safe(row.get(col)) for col in IOC_COLUMNS})
