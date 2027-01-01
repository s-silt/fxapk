from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fxapk.core.diff import diff_leads
from fxapk.core.integrity import sha256_canonical_json
from fxapk.core.json_io import JSON_MAX_DEPTH, REPORT_JSON_MAX_BYTES, load_json_file, read_json_bounded
from fxapk.core.models import ADVICE_INVESTIGATE, ADVICE_REVIEW, ADVICE_SKIP


RULE = "release-lead-review-v1"
_RANK = (ADVICE_SKIP, ADVICE_REVIEW, ADVICE_INVESTIGATE)


def _unique(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("复核文件包含重复键")
        result[key] = value
    return result


def load_decisions(path: Path | None) -> dict[str, dict]:
    if path is None:
        return {}
    decisions = load_json_file(path, limit=REPORT_JSON_MAX_BYTES, object_pairs_hook=_unique)
    if not isinstance(decisions, dict):
        raise ValueError("复核文件须为 JSON 对象")
    for key, record in decisions.items():
        if not (
            re.fullmatch("[0-9a-f]{64}", key) and isinstance(record, dict)
            and record.get("decision") in ("accept", "reject")
            and all(isinstance(record.get(k), str) and record[k].strip() not in ("", "*")
                    for k in ("review_id", "reason"))
        ):
            raise ValueError("复核记录须含完整编号、accept 或 reject、review_id 和非空 reason")
    return decisions


def read_report(path: Path) -> dict:
    report, raw = read_json_bounded(path, REPORT_JSON_MAX_BYTES, JSON_MAX_DEPTH)
    if not isinstance(report, dict):
        raise ValueError("报告顶层须为 JSON 对象")
    return {"report": report, "report_sha256": hashlib.sha256(raw).hexdigest()}


def read_bindings(directory: Path, digest: str, labels: list[str]) -> tuple[dict, list]:
    receipt = read_report(directory / "baseline-diff.json")
    if receipt["report_sha256"] != digest:
        raise ValueError("原始回执摘要不匹配")
    payload = receipt["report"]
    static = payload.get("samples")
    saved = payload.get("report_pairs")
    if (payload.get("execution") != "analysis" or not isinstance(static, dict)
            or set(static) != set(labels) or not isinstance(saved, list)
            or not all(isinstance(row, dict) and isinstance(row.get("binding"), dict)
                       for row in [*static.values(), *saved])):
        raise ValueError("原始回执缺失分析记录或样本清单已变化")
    return {k: v["binding"] for k, v in static.items()}, [row["binding"] for row in saved]


def frozen_summary(path: Path, samples: set[str]) -> dict:
    summary = read_report(path)
    report = summary["report"]
    meta = report.get("meta")
    if not isinstance(meta, dict) or not isinstance(meta.get("sample_sha256"), str) or meta["sample_sha256"] not in samples:
        raise ValueError("报告未绑定到本轮样本")
    if not isinstance(report.get("leads"), list):
        raise ValueError("报告缺少可用的线索集合")
    summary.update(report_found=True, leads=[
        [str(row.get(k)) for k in ("category", "value", "advice", "confidence")]
        for row in report["leads"] if isinstance(row, dict)
    ])
    return summary


def _reasons(row: dict) -> list[str]:
    signals = row["signals"]
    old, new = row["old"], row["new"]
    before, after = old.get("advice"), new.get("advice")
    ranked = before in _RANK and after in _RANK
    reasons = []
    if "promoted" in signals or (ranked and _RANK.index(before) < _RANK.index(after)) or (
        before != ADVICE_INVESTIGATE and after == ADVICE_INVESTIGATE
    ):
        reasons.append("promoted")
    if "recipient_changed" in signals:
        reasons.append("recipient_changed")
    prior, current = row["old_effective"], row["new_effective"]
    weaker = (
        "eligibility_lost" in signals
        or "review_weakened" in row["review_signals"]
        or (current["state"] == "withdrawn" and prior["state"] == "projected")
    )
    if weaker and not (ranked and _RANK.index(before) > _RANK.index(after)):
        reasons.append("weaker_evidence")
    return reasons


def compare(base: Mapping[str, Any], candidate: Mapping[str, Any]) -> dict:
    left, right = base["report"], candidate["report"]
    result = diff_leads(left, right)
    items = []
    for row, effective in zip(result["added"], result["added_effective"], strict=True):
        if ADVICE_INVESTIGATE in (row.get("advice"), effective.get("advice")):
            items.append({"reasons": ["added_investigation"], "new": row, "new_effective": effective})
    for change in result["changed"]:
        if reasons := _reasons(change):
            items.append({**change, "reasons": reasons})
    for group in result["incomparable"]:
        items.append({**group, "reasons": ["incomparable"]})
    return {"lead_changes": result["counts"], "lead_review": items}


def binding(
    before: dict, after: dict, *, sample: str, channel: str, revisions: tuple[str, str, str],
) -> dict:
    for row in (before, after):
        report = row.get("report")
        meta = report.get("meta") if isinstance(report, dict) else None
        if isinstance(meta, dict) and "sample_sha256" in meta and meta["sample_sha256"] != sample:
            raise ValueError("报告样本摘要不一致")
    return {
        "rule": RULE, "sample_sha256": sample, "channel": channel, "revisions": list(revisions),
        "summary_sha256": [row.get("summary_sha256") for row in (before, after)],
        "reports": [row["report_sha256"] if "report_sha256" in row else sha256_canonical_json(row.get("report"))
                    for row in (before, after)],
    }


def resolve(outcome: dict, binding: dict, decisions: dict[str, dict]) -> list[dict]:
    outcome["binding"] = binding
    public = []
    for number, item in enumerate(outcome.get("lead_review", [])):
        key = sha256_canonical_json([binding, number, item])
        decision = decisions.get(key)
        status = decision["decision"] if decision else "pending"
        item.update(id=key, status=status)
        if decision:
            item.update(reason_record=decision["reason"], review_id=decision["review_id"])
        if status == "reject":
            outcome["regressions"].append("lead_review_rejected:" + key)
        public.append({"id": key, "status": status})
    return public
