from __future__ import annotations

import json
from typing import Any

from fxapk.core.lead_review import review_leads
from fxapk.core.method_links import mapping, rows

Row = dict[str, Any]
CHANGE_LABELS = {
    "promoted": "升档", "demoted": "降档", "recipient_changed": "受文对象变化", "eligibility_lost": "依据减少",
    "changed": "有变化", "added": "新增", "removed": "仅旧版", "unchanged": "无变化",
    "review_weakened": "复核依据减弱", "review_changed": "复核事实变化",
    "incomparable": "不可比", "single": "当前报告",
}
GAP_LABELS = {
    "ambiguous_identity": "同一对象缺少可区分的来源，实例待核",
    "evidence_id_mismatch": "来源编号与位置不符", "capture_scope_mismatch": "采集来源或范围不符",
    "sample_missing": "缺样本指纹", "method_missing": "未定位方法", "partial_index": "索引仅部分覆盖",
    "reference_only": "含参考来源", "reference_limit": "部分引用未展开", "method_limit": "方法已截断",
    "no_index_link": "无索引定位", "no_admitted_source": "缺可用的本案来源", "operator_unverified": "运营主体待核",
    "receipt_mismatch": "回执与位置不符", "unverified_receipt": "回执未核实", "index_mismatch": "索引不匹配",
    "outside_method": "仅方法外常量", "bridge_call_missing": "缺桥接调用", "query_limit": "查询预算已用尽",
    "consumption_missing": "缺配置消费依据", "bidirectional_missing": "缺同连接双向依据",
    "bidirectional_incomplete": "双向业务复核未完成",
    "observation_unconfirmed": "观测记录不完整，目标归因待核",
    "observation_conflict": "同一采集来源的观测冲突", "unbound_upload": "上传配置依据已撤回",
    "consumed_missing": "缺配置消费绑定", "contacted_missing": "缺匹配的实连观测",
    "bridge_registered_missing": "缺桥接注册依据", "context_only": "仅有方法上下文",
    "declaration_missing": "缺可用的静态来源", "draft_eligible_missing": "未满足起草条件",
    "recipient_or_request_missing": "受文对象或事项待核", "flow_mismatch": "流量归属或时间不符",
    "field_scope_mismatch": "字段与运行范围不符", "bridge_scope_mismatch": "桥接与运行范围不符",
    "origin_missing": "字段来源待核", "unrelated_contact": "端点或时段不符", "field_unbound": "字段未绑定",
    "sample_not_aligned": "样本指纹不同或缺失，仅比较报告值", "ambiguous_endpoint": "端点存在多个归属",
    "caller_limit": "调用者已截断", "runtime_limit": "观测已截断", "binding_limit": "关联已截断",
    "flow_limit": "流量已截断", "observation_limit": "观测已截断",
}
FACT_LABELS = {
    "declaration": "静态发现", "consumed": "配置已消费", "contacted": "可归属实连",
    "bidirectional": "同连接双向业务", "bridge_registered": "已注册桥接", "bridge_called": "已调用桥接",
    "operator_verified": "主体已核实",
}
_COMPARISON_LABELS = {
    **FACT_LABELS, "reference": "方法引用", "draft_eligible": "起草资格",
    "recipient_role": "受文角色", "subject_role": "主体角色", "role": "角色",
}


def _fact_text(key: str, change: Row, side: str) -> str:
    state = str(change[side + "_state"])
    if state != "recorded":
        return {"incomplete": "复核未完成", "withdrawn": "依据已撤回", "missing": "未记录",
                "null": "未赋值", "empty": "空值", "malformed": "格式异常"}.get(state, state)
    value = change[side]
    if isinstance(value, bool):
        return "已核实" if value else "未获支持"
    if key == "reference":
        return {"exact": "精确引用", "method_context": "方法上下文", "missing": "未定位方法"}[value]
    return str(value)


def _facts(fields: Row) -> Row:
    facts = {}
    for field, change in fields.items():
        if not field.startswith("review_") and field not in ("role", "recipient_role", "subject_role"):
            continue
        key = field.removeprefix("review_")
        facts[key] = {**change, "label": _COMPARISON_LABELS[key],
                      "old_text": _fact_text(key, change, "old"), "new_text": _fact_text(key, change, "new")}
    return facts


def _token(row: Row) -> str:
    from fxapk.core.lead_changes import _ordered

    return json.dumps(_ordered(row), sort_keys=True, ensure_ascii=False)


def _review(report: Row, package_id: str, batch: int, priorities: dict[int, int]) -> Row:
    tagged = [{**r, "_review_order": i} for i, r in enumerate(rows(report.get("leads")))]
    return review_leads({**report, "leads": tagged}, package_id=package_id, all_leads=True,
                        batch=batch, priorities=priorities)


def _withdrawn(delta: Row, coverage: Row) -> Row:
    limit = coverage["limit"]
    offset = (coverage["batch"] - 1) * limit
    total = 0
    locations = []
    for key in ("changed", "added", "removed"):
        records = delta[key] if key == "changed" else delta[key + "_effective"]
        for i, record in enumerate(records):
            effective = record["new_effective"] if key == "changed" else record
            if effective["state"] != "withdrawn":
                continue
            if offset <= total < offset + limit:
                locations.append(f"leads.{key}[{i}]")
            total += 1
    return {"total": total, "locations": locations}


def _compare(current: Row, previous: Row, package_id: str, batch: int) -> Row:
    from fxapk.core.diff import diff_leads

    current_meta, old_meta = mapping(current.get("meta")), mapping(previous.get("meta"))
    sample = current_meta.get("sample_sha256")
    old_sample = old_meta.get("sample_sha256")
    same = bool(sample and sample == old_sample)
    delta = diff_leads(previous, current)
    details: Row = {"status": delta["comparison"]["status"], "counts": delta["counts"],
                    "same_sample": same, "previous_sample": old_sample, "current_sample": sample}
    changed = {_token(c["new"]): c for c in delta["changed"]}
    added = {_token(r) for r in delta["added"]}
    removed = {_token(r) for r in delta["removed"]}
    incomparable = {_token(r) for c in delta["incomparable"] for r in rows(c.get("new"))}
    tokens = [_token(r) for r in rows(current.get("leads"))]
    priorities = {i: 0 if token in changed else 1 if token in added or token in incomparable else 2
                  for i, token in enumerate(tokens)}
    view = _review(current, package_id, batch, priorities)
    for item in view["items"]:
        token = tokens[item.pop("_review_order")]
        if token in incomparable or details["status"] == "not_compared":
            item["change"] = ["incomparable"]
        elif token in changed:
            event = changed[token]
            item["change"] = event["signals"] + ["changed"] + event["review_signals"]
            item["previous"] = {
                "advice": event["old_effective"].get("advice"),
                "raw_advice": event["old"].get("advice"), "current_raw_advice": event["new"].get("advice"),
                "current_advice": event["new_effective"].get("advice"),
                "recipient": event["old_effective"].get("where_to_request"),
                "facts": _facts(event["fields"]),
                "fields": sorted(event["fields"]), "matched_by": event["matched_by"],
            }
        else:
            item["change"] = ["added" if token in added else "unchanged"]
        if not same:
            item["conflicts"].append("sample_not_aligned")
    if removed:
        old_positions = {i: 0 for i, r in enumerate(rows(previous["leads"])) if _token(r) in removed}
        prior = _review(previous, "", batch, old_positions)
        for item in prior["items"]:
            item.pop("_review_order")
            item["previous_position"] = item.pop("position")
            view["items"].append({**item, "change": ["removed"], "historical": True})
        details["removed_omitted"] = len(delta["removed"]) - len(prior["items"])
        view["coverage"]["batches"] = max(view["coverage"]["batches"], prior["coverage"]["batches"])
    details["in_batch"] = {
        key: sum(key in r["change"] for r in view["items"])
        for key in details["counts"] if key != "incomparable"
    }
    coverage = view["coverage"]
    withdrawn = _withdrawn(delta, coverage)
    if withdrawn["total"]:
        details["withdrawn"] = withdrawn
        coverage["batches"] = max(coverage["batches"], 1 + (withdrawn["total"] - 1) // coverage["limit"])
    view["comparison"] = details
    return view


def build_review(report: Row, previous: Row | None = None, *, package_id: str = "", batch: int = 1) -> Row:
    if previous is not None:
        result = _compare(report, previous, package_id, batch)
    else:
        result = review_leads(report, package_id=package_id, all_leads=True, batch=batch)
        for row in result["items"]:
            row["change"] = ["single"]
    if batch > result["coverage"]["batches"]:
        raise ValueError("invalid_review_batch")
    result["items"].sort(key=lambda r: (
        bool(r.get("historical")), r["change"] == ["unchanged"], not r["claims"]["draft_eligible"],
        not r["claims"]["advice"], not r["conflicts"],
    ))
    return result
