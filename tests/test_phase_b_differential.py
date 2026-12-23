"""Phase B 差分测试：基准提交与候选版本在同一输入、同一环境下经 ``fxapk analyze`` 真实入口运行，
逐项比较 ``report.json``、``stage_status``、退出码与逐阶段运行记录（录制与回放）。

只在设置 ``FXAPK_PHASE_B_BASE=<基准提交>`` 时运行（G1 设置，CI 不设置）。基准版用 ``git worktree``
检出到 ``%TEMP%``，用后删除，不触碰工作树。输入为合成 APK；另设 ``FXAPK_TEST_APK`` 时追加真实样本。

逐阶段运行记录由同一段录制代码包住两侧的 ``pipeline._run_stage`` 得到（基准版没有 ``StageHub``）：
每个阶段的状态、写入的顶层 meta 键及其取值摘要、端点 / 线索 / 发现计数。差分报红时先看
``first_divergent_stage``，它指出证据第一次消失或结论第一次改变的阶段。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
BASE = os.environ.get("FXAPK_PHASE_B_BASE", "")

needs_base = pytest.mark.skipif(not BASE, reason="set FXAPK_PHASE_B_BASE=<commit> to run the Phase B differential")

#: 两次运行之间本来就会变化的字段（墙钟时间）。只替换这些路径的取值，键本身仍要两侧一致。
VOLATILE_PATHS = (
    ("meta", "analysis_started_at"),
    ("meta", "evidence_manifest", "analyzed_at"),
)
#: 逐阶段记录里只记键、不记取值摘要的 meta 键（取值含墙钟时间）。
VOLATILE_META_KEYS = frozenset({path[1] for path in VOLATILE_PATHS})

_RECORDER = r'''
import dataclasses, hashlib, json, sys
from pathlib import Path

_records = []
_VOLATILE = set(json.loads('{volatile}'))


def _plain(value):
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=repr)
    return str(value)


def _digest(value):
    text = json.dumps(value, sort_keys=True, default=_plain, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _counts(state):
    return [len(state.endpoints), len(state.leads), len(state.findings)]


def _recorded(state, name, fn):
    before = dict(state.meta)
    counts_before = _counts(state)
    entries_before = len(state.stage_status)
    try:
        _ORIG(state, name, fn)
    finally:
        after = state.meta
        written = sorted({k for k in after if k not in before or after[k] is not before[k]} | {k for k in before if k not in after})
        _records.append({
            "name": name,
            "status_entries": state.stage_status[entries_before:],
            "meta_written": written,
            # 每个阶段结束时整份 meta 的逐键摘要：原地修改（含动态键）也会在发生的阶段显出差异。
            "meta_digest": {k: (None if k in _VOLATILE else _digest(v)) for k, v in sorted(after.items())},
            "counts_before": counts_before,
            "counts_after": _counts(state),
            # 证据与结论摘要：端点 / 线索 / 发现的完整内容，数量不变而判据改变时也会不同。
            "endpoints_digest": _digest(state.endpoints),
            "leads_digest": _digest(state.leads),
            "findings_digest": _digest(state.findings),
        })


# 多进程 spawn 会在子进程里重新执行本脚本顶层（模块名 __mp_main__），入口必须放在 main 守卫内。
if __name__ == "__main__":
    out_records = Path(sys.argv[1])
    argv = sys.argv[2:]
    from fxapk.core import pipeline

    _ORIG = pipeline._run_stage
    pipeline._run_stage = _recorded
    from fxapk.cli import main

    code = 0
    try:
        sys.argv = ["fxapk", *argv]
        main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    out_records.write_text(json.dumps({"exit_code": code, "stages": _records}, ensure_ascii=False, indent=1),
                           encoding="utf-8")
'''


def _synthetic_apk(path: Path) -> Path:
    from tests.test_dex_string_deobf import _build_all_patterns_dex, _minimal_axml

    dex, _expected = _build_all_patterns_dex()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", _minimal_axml("com.example.phaseb.diff"))
        zf.writestr("classes.dex", dex)
        zf.writestr("assets/config.json", json.dumps({
            "api": "https://api.phaseb-diff.example.test/v1/login",
            "backup": "http://203.0.113.45:8080/gateway",
            "ws": "wss://push.phaseb-diff.example.test/socket",
        }))
    return path


def _inputs(tmp: Path) -> list[Path]:
    apks = [_synthetic_apk(tmp / "synthetic.apk")]
    real = os.environ.get("FXAPK_TEST_APK", "")
    if real and Path(real).is_file():
        apks.append(Path(real))
    return apks


def _env_for(tree: Path) -> dict[str, str]:
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    plugins = sorted(str(p) for p in (tree / "plugins").glob("*/src"))
    env["PYTHONPATH"] = os.pathsep.join([str(tree), *plugins])
    env.pop("FXAPK_PHASE_B_BASE", None)
    return env


def _run(tree: Path, apk: Path, out: Path) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    runner = out / "recorder.py"
    runner.write_text(_RECORDER.replace("{volatile}", json.dumps(sorted(VOLATILE_META_KEYS))), encoding="utf-8")
    records = out / "stage-records.json"
    proc = subprocess.run(
        [sys.executable, str(runner), str(records), "analyze", str(apk), "--offline", "--out", str(out / "out")],
        cwd=tree, env=_env_for(tree), capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=1800,
    )
    assert records.is_file(), proc.stdout[-4000:] + proc.stderr[-4000:]
    report = out / "out" / f"{apk.stem}.json"
    digest = out / "out" / "digest.json"
    assert report.is_file(), sorted(p.name for p in (out / "out").iterdir())
    return {
        "records": json.loads(records.read_text(encoding="utf-8")),
        "report": json.loads(report.read_text(encoding="utf-8")),
        "digest": json.loads(digest.read_text(encoding="utf-8")) if digest.is_file() else None,
        "process_exit": proc.returncode,
    }


def normalize_report(report: dict[str, Any], *, expected_commit: str | None = None) -> dict[str, Any]:
    """把 :data:`VOLATILE_PATHS` 的取值替换为占位（保留键）后返回副本。

    ``meta.evidence_manifest.build_commit`` 只在等于该侧真实检出的提交（``expected_commit``）时
    换成占位；不等就保留原值，差分会报出来。``build_dirty`` 不归一化。
    """
    doc = json.loads(json.dumps(report))
    for path in VOLATILE_PATHS:
        node: Any = doc
        for key in path[:-1]:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict) and path[-1] in node:
            node[path[-1]] = "<volatile>"
    manifest = doc.get("meta", {}).get("evidence_manifest")
    if expected_commit and isinstance(manifest, dict) and manifest.get("build_commit") == expected_commit:
        manifest["build_commit"] = "<checked-out commit>"
    return doc


def _head(tree: Path) -> str:
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=tree, check=True, capture_output=True,
                          text=True).stdout.strip()


def flat_diff(expected: Any, actual: Any, prefix: str = "") -> Iterator[str]:
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(expected) | set(actual), key=str):
            path = f"{prefix}.{key}" if prefix else str(key)
            if key not in actual:
                yield f"{path}: only in base"
            elif key not in expected:
                yield f"{path}: only in candidate"
            else:
                yield from flat_diff(expected[key], actual[key], path)
    elif isinstance(expected, list) and isinstance(actual, list) and len(expected) == len(actual):
        for index, (left, right) in enumerate(zip(expected, actual, strict=True)):
            yield from flat_diff(left, right, f"{prefix}[{index}]")
    elif type(expected) is not type(actual) or expected != actual:  # true 与 1、1 与 1.0 都算差异
        yield f"{prefix}: {json.dumps(expected, default=str)[:200]} -> {json.dumps(actual, default=str)[:200]}"


def first_divergent_stage(base: list[dict[str, Any]], candidate: list[dict[str, Any]]) -> str | None:
    """回放比对：按阶段顺序找第一个运行记录不同的阶段。"""
    for left, right in zip(base, candidate, strict=False):
        if left != right:
            return str(right.get("name"))
    if len(base) != len(candidate):
        return "<stage sequence length differs>"
    return None


def test_first_divergent_stage_points_at_first_changed_record() -> None:
    base = [{"name": "analyze", "meta_written": {"a": "1"}}, {"name": "enrich", "meta_written": {}}]
    moved = [{"name": "analyze", "meta_written": {"a": "1"}}, {"name": "enrich", "meta_written": {"x": "2"}}]
    assert first_divergent_stage(base, base) is None
    assert first_divergent_stage(base, moved) == "enrich"
    assert first_divergent_stage(base, base[:1]) == "<stage sequence length differs>"


def test_flat_diff_reports_json_type_drift() -> None:
    assert list(flat_diff({"a": True}, {"a": 1})) == ["a: true -> 1"]
    assert list(flat_diff({"a": 1}, {"a": 1.0})) == ["a: 1 -> 1.0"]
    assert list(flat_diff({"a": [1, "x"]}, {"a": [1, "x"]})) == []


def test_build_commit_is_normalized_only_when_it_matches_the_checkout() -> None:
    report = {"meta": {"evidence_manifest": {"build_commit": "a" * 40, "build_dirty": True}}}
    same = normalize_report(report, expected_commit="a" * 40)["meta"]["evidence_manifest"]
    other = normalize_report(report, expected_commit="b" * 40)["meta"]["evidence_manifest"]
    assert same == {"build_commit": "<checked-out commit>", "build_dirty": True}
    assert other == {"build_commit": "a" * 40, "build_dirty": True}


@pytest.fixture(scope="module")
def base_tree() -> Iterator[Path]:
    if not BASE:
        pytest.skip("FXAPK_PHASE_B_BASE not set")
    root = Path(tempfile.mkdtemp(prefix="fxapk-phase-b-base-"))
    tree = root / "tree"
    subprocess.run(["git", "worktree", "add", "--detach", str(tree), BASE], cwd=REPO, check=True,
                   capture_output=True)
    try:
        yield tree
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=REPO, capture_output=True)
        shutil.rmtree(root, ignore_errors=True)


@needs_base
def test_phase_b_candidate_matches_base_on_cli_entry(base_tree: Path, tmp_path: Path) -> None:
    failures: list[str] = []
    for apk in _inputs(tmp_path):
        base = _run(base_tree, apk, tmp_path / "base" / apk.stem)
        cand = _run(REPO, apk, tmp_path / "cand" / apk.stem)
        label = apk.name if apk.parent == tmp_path else f"FXAPK_TEST_APK:{apk.stem[:8]}"
        if base["records"]["exit_code"] != cand["records"]["exit_code"]:
            failures.append(f"{label}: exit {base['records']['exit_code']} -> {cand['records']['exit_code']}")
        stage = first_divergent_stage(base["records"]["stages"], cand["records"]["stages"])
        if stage is not None:
            failures.append(f"{label}: first divergent stage = {stage}")
        base_commit, cand_commit = _head(base_tree), _head(REPO)
        diffs = list(flat_diff(normalize_report(base["report"], expected_commit=base_commit),
                               normalize_report(cand["report"], expected_commit=cand_commit)))
        failures.extend(f"{label}: report {line}" for line in diffs[:50])
        digest_diffs = list(flat_diff(normalize_report(base["digest"] or {}, expected_commit=base_commit),
                                      normalize_report(cand["digest"] or {}, expected_commit=cand_commit)))
        failures.extend(f"{label}: digest {line}" for line in digest_diffs[:50])
        assert base["report"]["meta"]["stage_status"], f"{label}: empty stage_status"
    assert not failures, "\n".join(failures)
