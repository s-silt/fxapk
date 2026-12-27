"""复发规则契约：存量逐条钉住，新增立刻变红，消除后也要同步基线。"""

from __future__ import annotations

import textwrap

import pytest

from tests.contracts import recurrence_rules as rr

RULE_BY_NAME = {rule.name: rule for rule in rr.RULES}
EXPECTED_TOTALS = {
    "silent_limit_exit": 18,
    "unbounded_read": 137,
    "evidence_hand_copy": 3,
    "status_default": 50,
    "fake_clock_reads_real_clock": 5,
}
SCOPED_PATH = {
    "silent_limit_exit": "fxapk/analyzers/sample.py",
    "unbounded_read": "fxapk/core/sample.py",
    "evidence_hand_copy": "fxapk/core/sample.py",
    "status_default": "fxapk/core/sample.py",
    "fake_clock_reads_real_clock": "tests/test_sample.py",
}


def found(name: str, source: str, rel: str | None = None) -> list[str]:
    path = rel or SCOPED_PATH[name]
    keys = rr.scan_file(textwrap.dedent(source), path).get(name, [])
    return sorted(key.removeprefix(f"{path}::") for key in keys)


@pytest.fixture(scope="module")
def repository_scan() -> dict[str, dict[str, int]]:
    return rr.scan_repository()


@pytest.mark.parametrize("name", sorted(RULE_BY_NAME))
def test_violations_match_the_baseline_both_ways(name: str, repository_scan: dict[str, dict[str, int]]) -> None:
    rule = RULE_BY_NAME[name]
    baseline = rr.baseline_counts(rr.load_baseline())
    problems = rr.diff_against_baseline(repository_scan[name], baseline.get(name, {}))
    assert not problems, (
        f"[{rule.category}] {name} 与基线不一致。新增项：{rule.remedy}。"
        "确认可以保留或已经消除的，用 python -m tests.contracts.recurrence_rules --write 更新基线"
        + ("并补 reason" if name in rr.REASONED_RULES else "")
        + "：\n  " + "\n  ".join(problems)
    )


def test_baseline_is_nonvacuous_and_points_at_real_files() -> None:
    baseline = rr.load_baseline()
    assert set(baseline) == set(RULE_BY_NAME)
    totals = {name: sum(counts.values()) for name, counts in rr.baseline_counts(baseline).items()}
    assert totals == EXPECTED_TOTALS
    missing = sorted({key.split("::")[0] for entries in baseline.values() for key in entries
                      if not (rr.REPO / key.split("::")[0]).is_file()})
    assert missing == []


def test_reasoned_rules_explain_every_entry() -> None:
    baseline = rr.load_baseline()
    missing = [
        f"{name}::{key}" for name in sorted(rr.REASONED_RULES) for key, entry in baseline[name].items()
        if not str(entry.get("reason", "")).strip()
    ]
    assert not missing, "以下基线条目没写理由：\n  " + "\n  ".join(missing)


def test_rules_only_apply_inside_their_scope() -> None:
    silent = "for p in files:\n    if total >= _MAX_TOTAL_BYTES:\n        break\n"
    assert found("silent_limit_exit", silent)
    assert found("silent_limit_exit", silent, "fxapk/core/sample.py") == []
    read = "data = path.read_bytes()\n"
    assert found("unbounded_read", read)
    assert found("unbounded_read", read, "tests/test_sample.py") == []
    assert found("unbounded_read", read, "plugins/fxapk-demo/src/fxapk_demo/plugin.py")


def test_silent_limit_exit_flags_unrecorded_caps_and_accepts_recorded_ones() -> None:
    silent = """
        def _scan_resources(files):
            total = 0
            for path in files:
                if total >= _MAX_TOTAL_RESOURCE_BYTES:
                    logger.warning("budget")
                    break
                data = read(path)
                if not data or len(data) > _MAX_RESOURCE_BYTES:
                    continue
                total += len(data)
    """
    assert found("silent_limit_exit", silent) == [
        "_scan_resources::_MAX_RESOURCE_BYTES::continue",
        "_scan_resources::_MAX_TOTAL_RESOURCE_BYTES::break",
    ]
    recorded = """
        def _scan_resources(files):
            total = oversize = 0
            budget_hit = False
            for path in files:
                if total >= _MAX_TOTAL_RESOURCE_BYTES:
                    budget_hit = True
                    logger.warning("budget")
                    break
                data = read(path)
                if not data:
                    continue
                if len(data) > _MAX_RESOURCE_BYTES:
                    oversize += 1
                    continue
                total += len(data)
            return {"budget_exhausted": budget_hit, "oversize_skipped": oversize}
    """
    assert found("silent_limit_exit", recorded) == []
    assert found("silent_limit_exit", "for x in xs:\n    if x > threshold:\n        break\n") == []
    assert found("silent_limit_exit", "def f(x):\n    if len(x) > _MAX_BYTES:\n        return None\n") == []
    assert found("silent_limit_exit", "for x in xs:\n    if n >= _MAX_ITEMS:\n        gaps.append(x)\n        continue\n") == []


def test_unbounded_read_flags_whole_file_reads_only() -> None:
    assert found("unbounded_read", """
        import json as _json
        def load(path, fh):
            payload = _json.loads(path.read_text(encoding="utf-8"))
            raw = path.read_bytes()
            body = fh.read()
            return _json.load(fh), payload, raw, body
    """) == ["load::json.load", "load::read", "load::read_bytes", "load::read_text"]
    assert found("unbounded_read", """
        import json
        from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file, read_text_bounded
        def load(path, fh, registry):
            head = fh.read(4096)
            text = read_text_bounded(path, REPORT_JSON_MAX_BYTES)
            return load_json_file(path, limit=REPORT_JSON_MAX_BYTES), json.loads(text), registry.load(fh), head
    """) == []


def test_evidence_hand_copy_flags_field_by_field_rebuilds() -> None:
    assert found("evidence_hand_copy", """
        def rebuild(ev, ref):
            a = scoped_evidence(source=src, location=str(ev.get("location", "")), snippet=str(ev.get("snippet", "")),
                                scope=scope, observed_at=float(ev["observed_at"]))
            b = Evidence(source=ref.source, location=ref.location, snippet=ref.snippet, scope=BATCH)
            return a, b
    """) == ["rebuild::Evidence", "rebuild::scoped_evidence"]
    assert found("evidence_hand_copy", """
        import dataclasses
        def build(ck, ref, raw):
            a = Evidence(source=ck.source, location=ck.location, snippet=f"{ck.name}={ck.value}")
            b = dataclasses.replace(ref, scope=BATCH)
            return a, b, _evidence_from_dict(raw), Evidence(source="js", location=path, snippet=text)
    """) == []


def test_status_default_flags_definite_claims_for_missing_status() -> None:
    assert found("status_default", """
        def project(payload, closure):
            return (
                payload.get("analysis_status", ANALYSIS_STATUS_COMPLETE),
                payload.get("completeness", 1.0),
                closure.get("status") or "failed",
                closure.get("origin_status", "confirmed"),
            )
    """) == [
        "project::get('analysis_status', ANALYSIS_STATUS_COMPLETE)",
        "project::get('completeness', 1.0)",
        "project::get('origin_status', 'confirmed')",
        "project::get('status') or 'failed'",
    ]
    assert found("status_default", """
        def project(payload, closure):
            return (
                payload.get("status"),
                payload.get("status", None),
                payload.get("status") or "",
                payload.get("status", "unknown"),
                payload.get("state", _STATE_UNKNOWN),
                payload.get("name", "report"),
                closure.get("status") or fallback,
            )
    """) == []


def test_status_default_also_reads_templates() -> None:
    template = '<div>{{ closure.get("status") or "failed" }}</div><td>{{ layer.get("status") or "missing" }}</td>'
    rel = "fxapk/report/templates/sample.html.j2"
    assert found("status_default", template, rel) == ["<template>::get('status') default 'failed'"]
    assert found("status_default", '{{ row.get("state") | default("ok") }}', rel) == [
        "<template>::get('state') default 'ok'"
    ]
    assert found("status_default", '{{ closure_status or "未记录" }}', rel) == []


def test_fake_clock_flags_real_clock_reads_next_to_a_faked_clock() -> None:
    mixed = """
        def test_wait(monkeypatch):
            now = time.monotonic()
            monkeypatch.setattr(proctree, "time", SimpleNamespace(monotonic=lambda: now))
            assert capture.wait_for_root(proc, now + 1.0) is timed_out
    """
    assert found("fake_clock_reads_real_clock", mixed) == ["test_wait::time"]
    fixed = mixed.replace("time.monotonic()", "100.0")
    assert found("fake_clock_reads_real_clock", fixed) == []
    assert found("fake_clock_reads_real_clock", """
        def test_elapsed():
            t0 = time.monotonic()
            run()
            assert time.monotonic() - t0 < 1.0

        def helper(monkeypatch):
            monkeypatch.setattr(mod, "_monotonic", lambda: time.monotonic())

        def test_other(monkeypatch):
            monkeypatch.setattr(mod, "LIMIT", 3)
            assert time.time() > 0
    """) == []


def test_keys_do_not_depend_on_line_numbers() -> None:
    source = "def f(path):\n    return path.read_bytes()\n"
    assert found("unbounded_read", source) == found("unbounded_read", "\n\n\n" + source)


def test_diff_reports_additions_and_removals_separately() -> None:
    problems = rr.diff_against_baseline({"a": 2, "b": 1}, {"a": 1, "c": 1})
    assert problems == ["新增 a（1 → 2）", "新增 b（0 → 1）", "已消除 c（1 → 0），请同步基线"]
    assert rr.diff_against_baseline({"a": 1}, {"a": 1}) == []
