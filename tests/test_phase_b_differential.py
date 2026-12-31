"""Phase B 差分测试：基准提交与候选版本在同一输入、同一环境下经 ``fxapk analyze`` 真实入口运行，
逐项比较 ``report.json``、``digest.json``、退出码与逐阶段运行记录（录制与回放）。

只在设置 ``FXAPK_PHASE_B_BASE=<基准提交>`` 时运行（G1 设置，CI 不设置）。基准版用 ``git worktree``
检出到 ``%TEMP%``，用后删除，不触碰工作树。输入为合成 APK；另设 ``FXAPK_TEST_APK`` 时追加真实样本。

逐阶段运行记录由同一段录制代码包住两侧的 ``pipeline._run_stage`` 得到（基准版没有 ``StageHub``）：
每个阶段的状态、写入的顶层 meta 键、阶段结束时整份 meta 的逐键摘要、端点 / 线索 / 发现的内容
摘要与计数。差分报红时先看 ``first divergent stage``，它指出证据第一次消失或结论第一次改变的阶段。

基准跑两次、候选跑一次。两次基准之间必须一致（归一化之后）；不一致说明基准有未登记的不确定性，
直接报出路径，不会被悄悄剔除。构建来源逐侧对照 Git。跨越 X01–H02 时仅向旧版期望
补入固定的两处复核摘要，合成样本按输入写死语义，外部样本另用首版独立重放。
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
BASE = os.environ.get("FXAPK_PHASE_B_BASE", "")
REVIEW_V1 = "680257e97f57cdf18100a1c0516c93cef2415036"
CONFIG_VALUE = "https://cfg.beta.test/config/keys.json"

needs_base = pytest.mark.skipif(not BASE, reason="set FXAPK_PHASE_B_BASE=<commit> to run the Phase B differential")

#: 两次运行之间本来就会变化的字段（墙钟时间）。只替换这些路径的取值，键本身仍要两侧一致。
VOLATILE_PATHS: tuple[tuple[str, ...], ...] = (
    ("meta", "analysis_started_at"),
    ("meta", "evidence_manifest", "analyzed_at"),
)
#: 逐阶段记录里只记键、不记取值摘要的 meta 键（取值含墙钟时间）。
VOLATILE_META_KEYS = frozenset({path[1] for path in VOLATILE_PATHS})

#: 基准 e7ab870 自身两次独立运行就会变的部分（G1 @b70c3ce 与本文件重复运行实测，固定 PYTHONHASHSEED 也一样）：
#: 真实样本上导出 Activity 的顺序（meta.all_activities、meta.components 及由它派生的 findings 顺序）；
#: 任意样本上的反混淆耗时（毫秒值写进了报告）。顺序类路径只对真实样本按元素排序；耗时叶值对所有样本
#: 只保留类型名（键与类型仍要一致）。
REAL_SAMPLE_UNORDERED_PATHS: tuple[tuple[str, ...], ...] = (
    ("meta", "all_activities"),
    ("meta", "components"),
    ("findings",),
)
TIMING_PATHS: tuple[tuple[str, ...], ...] = (
    ("meta", "dex_decode_visibility", "deobf_elapsed_ms"),
)

_RECORDER = r'''
import dataclasses, hashlib, json, os, sys
from pathlib import Path

_records = []
_VOLATILE = set(json.loads('{volatile}'))
_REAL = os.environ.get("FXAPK_DIFF_REAL_SAMPLE") == "1"
_UNORDERED_META = {p[1] for p in json.loads('{unordered}') if len(p) == 2 and p[0] == "meta"}
_UNORDERED_FINDINGS = ["findings"] in json.loads('{unordered}')
_TIMING_META = [p[1:] for p in json.loads('{timing}') if p[0] == "meta"]


def _plain(value):
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=repr)
    return str(value)


def _json(value):
    return json.loads(json.dumps(value, sort_keys=True, default=_plain, ensure_ascii=False))


def _sorted(items):
    return sorted(items, key=lambda v: json.dumps(v, sort_keys=True, ensure_ascii=False))


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _meta_value(key, value):
    value = _json(value)
    if _REAL and key in _UNORDERED_META and isinstance(value, list):
        value = _sorted(value)
    for path in _TIMING_META:
        if path[0] == key:
            node = value
            for part in path[1:-1]:
                node = node.get(part) if isinstance(node, dict) else None
            if isinstance(node, dict) and path[-1] in node:
                node[path[-1]] = "<" + type(node[path[-1]]).__name__ + ">"
    return value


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
        findings = _json(state.findings)
        if _REAL and _UNORDERED_FINDINGS:
            findings = _sorted(findings)
        _records.append({
            "name": name,
            "status_entries": state.stage_status[entries_before:],
            "meta_written": written,
            # 每个阶段结束时整份 meta 的逐键摘要：原地修改（含动态键）也会在发生的阶段显出差异。
            "meta_digest": {k: (None if k in _VOLATILE else _digest(_meta_value(k, v))) for k, v in sorted(after.items())},
            "counts_before": counts_before,
            "counts_after": _counts(state),
            # 证据与结论摘要：端点 / 线索 / 发现的完整内容，数量不变而判据改变时也会不同。
            "endpoints_digest": _digest(_json(state.endpoints)),
            "leads_digest": _digest(_json(state.leads)),
            "findings_digest": _digest(findings),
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


def _inputs(tmp: Path) -> list[tuple[Path, bool]]:
    """(输入, 是否真实样本)。"""
    apks = [(_synthetic_apk(tmp / "synthetic.apk"), False)]
    real = os.environ.get("FXAPK_TEST_APK", "")
    if real and Path(real).is_file():
        apks.append((Path(real), True))
    return apks


def _env_for(tree: Path, *, real_sample: bool) -> dict[str, str]:
    env = dict(os.environ, PYTHONUTF8="1", PYTHONDONTWRITEBYTECODE="1")
    plugins = sorted(str(p) for p in (tree / "plugins").glob("*/src"))
    env["PYTHONPATH"] = os.pathsep.join([str(tree), *plugins])
    env.pop("FXAPK_PHASE_B_BASE", None)
    env["FXAPK_DIFF_REAL_SAMPLE"] = "1" if real_sample else "0"
    return env


def _recorder_source() -> str:
    return (_RECORDER
            .replace("{volatile}", json.dumps(sorted(VOLATILE_META_KEYS)))
            .replace("{unordered}", json.dumps([list(p) for p in REAL_SAMPLE_UNORDERED_PATHS]))
            .replace("{timing}", json.dumps([list(p) for p in TIMING_PATHS])))


def _run(tree: Path, apk: Path, out: Path, *, real_sample: bool) -> dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    runner = out / "recorder.py"
    runner.write_text(_recorder_source(), encoding="utf-8")
    records = out / "stage-records.json"
    proc = subprocess.run(
        [sys.executable, str(runner), str(records), "analyze", str(apk), "--offline", "--out", str(out / "out")],
        cwd=tree, env=_env_for(tree, real_sample=real_sample), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=1800,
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


def _at(doc: Any, path: tuple[str, ...]) -> tuple[Any, str] | None:
    """返回 (父节点, 末级键)；路径不存在时返回 None。"""
    node = doc
    for key in path[:-1]:
        node = node.get(key) if isinstance(node, dict) else None
    return (node, path[-1]) if isinstance(node, dict) and path[-1] in node else None


def _sorted_json(items: list[Any]) -> list[Any]:
    return sorted(items, key=lambda v: json.dumps(v, sort_keys=True, ensure_ascii=False))


def normalize_report(report: dict[str, Any], *, expected_commit: str | None = None,
                     real_sample: bool = False) -> dict[str, Any]:
    """返回归一化副本：

    - :data:`VOLATILE_PATHS` 的取值换成占位（保留键）；
    - ``meta.evidence_manifest.build_commit`` 只在等于该侧真实检出的提交时换成占位，``build_dirty`` 不动；
    - ``real_sample=True`` 时，:data:`REAL_SAMPLE_UNORDERED_PATHS` 的列表按元素排序；
      :data:`TIMING_PATHS` 的叶值对所有样本只保留类型名。
    """
    doc = json.loads(json.dumps(report))
    for path in VOLATILE_PATHS:
        if (hit := _at(doc, path)) is not None:
            hit[0][hit[1]] = "<volatile>"
    manifest = doc.get("meta", {}).get("evidence_manifest")
    if expected_commit and isinstance(manifest, dict) and manifest.get("build_commit") == expected_commit:
        manifest["build_commit"] = "<checked-out commit>"
    if real_sample:
        for path in REAL_SAMPLE_UNORDERED_PATHS:
            if (hit := _at(doc, path)) is not None and isinstance(hit[0][hit[1]], list):
                hit[0][hit[1]] = _sorted_json(hit[0][hit[1]])
    for path in TIMING_PATHS:
        if (hit := _at(doc, path)) is not None:
            hit[0][hit[1]] = f"<{type(hit[0][hit[1]]).__name__}>"
    return doc


def _head(tree: Path) -> str:
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=tree, check=True, capture_output=True,
                          text=True).stdout.strip()


def diff_items(expected: Any, actual: Any, prefix: str = "") -> Iterator[tuple[str, str]]:
    """逐叶子比较，产出 (路径, 说明)。JSON 值类型不同也算差异（true 与 1、1 与 1.0）。"""
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(expected) | set(actual), key=str):
            path = f"{prefix}.{key}" if prefix else str(key)
            if key not in actual:
                yield path, "only in base"
            elif key not in expected:
                yield path, "only in candidate"
            else:
                yield from diff_items(expected[key], actual[key], path)
    elif isinstance(expected, list) and isinstance(actual, list):
        for index, (left, right) in enumerate(zip(expected, actual, strict=False)):
            yield from diff_items(left, right, f"{prefix}[{index}]")
        for index in range(len(actual), len(expected)):
            yield f"{prefix}[{index}]", "only in base"
        for index in range(len(expected), len(actual)):
            yield f"{prefix}[{index}]", "only in candidate"
    elif type(expected) is not type(actual) or expected != actual:
        yield prefix, f"{json.dumps(expected, default=str)[:200]} -> {json.dumps(actual, default=str)[:200]}"


def flat_diff(expected: Any, actual: Any, prefix: str = "") -> Iterator[str]:
    for path, text in diff_items(expected, actual, prefix):
        yield f"{path}: {text}"


def first_divergent_stage(base: list[dict[str, Any]], candidate: list[dict[str, Any]]) -> str | None:
    """回放比对：按阶段顺序找第一个运行记录不同的阶段（按 :func:`diff_items` 判定，含 JSON 类型）。"""
    for index, (left, right) in enumerate(zip(base, candidate, strict=False)):
        if next(diff_items(left, right, f"[{index}]"), None) is not None:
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
    assert first_divergent_stage([{"name": "a", "n": 1}], [{"name": "a", "n": True}]) == "a"
    assert first_divergent_stage([{"name": "a", "n": 1}], [{"name": "a", "n": 1.0}]) == "a"


def test_flat_diff_reports_json_type_drift() -> None:
    assert list(flat_diff({"a": True}, {"a": 1})) == ["a: true -> 1"]
    assert list(flat_diff({"a": 1}, {"a": 1.0})) == ["a: 1 -> 1.0"]
    assert list(flat_diff({"a": [1, "x"]}, {"a": [1, "x"]})) == []
    assert list(flat_diff([1, 2, 3], [1])) == ["[1]: only in base", "[2]: only in base"]
    assert list(flat_diff([1], [1, 2])) == ["[1]: only in candidate"]


def test_real_sample_normalization_is_limited_to_declared_paths() -> None:
    report = {
        "meta": {
            "all_activities": ["b", "a"],
            "dex_decode_visibility": {"deobf_elapsed_ms": 266.0, "status": "ok"},
            "other_list": ["b", "a"],
        },
        "findings": [{"id": 2}, {"id": 1}],
    }
    real = normalize_report(report, real_sample=True)
    assert real["meta"]["all_activities"] == ["a", "b"]
    assert real["findings"] == [{"id": 1}, {"id": 2}]
    assert real["meta"]["other_list"] == ["b", "a"]  # 未登记的列表保持原序
    assert real["meta"]["dex_decode_visibility"] == {"deobf_elapsed_ms": "<float>", "status": "ok"}
    timing_type_drift = normalize_report(
        {"meta": {"dex_decode_visibility": {"deobf_elapsed_ms": "266"}}}, real_sample=True)
    assert list(flat_diff(real["meta"]["dex_decode_visibility"]["deobf_elapsed_ms"],
                          timing_type_drift["meta"]["dex_decode_visibility"]["deobf_elapsed_ms"]))
    synthetic = normalize_report(report)
    assert synthetic["meta"]["all_activities"] == ["b", "a"]  # 合成样本不排序
    assert synthetic["findings"] == [{"id": 2}, {"id": 1}]
    assert synthetic["meta"]["dex_decode_visibility"]["deobf_elapsed_ms"] == "<float>"


def test_build_commit_is_normalized_only_when_it_matches_the_checkout() -> None:
    report = {"meta": {"evidence_manifest": {"build_commit": "a" * 40, "build_dirty": True}}}
    same = normalize_report(report, expected_commit="a" * 40)["meta"]["evidence_manifest"]
    other = normalize_report(report, expected_commit="b" * 40)["meta"]["evidence_manifest"]
    assert same == {"build_commit": "<checked-out commit>", "build_dirty": True}
    assert other == {"build_commit": "a" * 40, "build_dirty": True}


@contextmanager
def _checkout(commit: str) -> Iterator[Path]:
    root = Path(tempfile.mkdtemp(prefix="fxapk-phase-b-base-"))
    tree = root / "tree"
    subprocess.run(["git", "worktree", "add", "--detach", str(tree), commit], cwd=REPO, check=True,
                   capture_output=True)
    try:
        yield tree
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(tree)], cwd=REPO, capture_output=True)
        shutil.rmtree(root, ignore_errors=True)


@pytest.fixture(scope="module")
def base_tree() -> Iterator[Path]:
    if not BASE:
        pytest.skip("FXAPK_PHASE_B_BASE not set")
    with _checkout(BASE) as tree:
        yield tree


def _pre_review(commit: str) -> bool:
    proc = subprocess.run(["git", "merge-base", "--is-ancestor", commit, REVIEW_V1 + "^"], cwd=REPO)
    if proc.returncode != 1:
        proc.check_returncode()
    return proc.returncode == 0


def _dirty(tree: Path) -> bool:
    return bool(subprocess.run(["git", "status", "--porcelain"], cwd=tree, check=True, capture_output=True).stdout)


def _check_build(report: dict[str, Any], commit: str, dirty: bool) -> None:
    manifest = report["meta"]["evidence_manifest"]
    assert manifest["build_commit"] == commit
    assert manifest["build_dirty"] is dirty


def _synthetic_review(sample: str) -> dict[str, Any]:
    """合成 DEX 只声明一个远程配置，无方法引用回执、运行观测或调证建议。"""
    identity = [sample, "REMOTE_CONFIG", CONFIG_VALUE]
    key = hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()
    return {
        "schema": "lead-review/1", "counts": {"missing": 1}, "quality": {}, "omitted": 0,
        "items": [{
            "id": key, "source_groups": 1, "source_count": 1, "sources_omitted": 0,
            "claims": {
                "declaration": True, "reference": "missing", "consumed": False, "contacted": False,
                "bidirectional": False, "bridge_registered": False, "bridge_called": False,
                "advice": False, "draft_eligible": False, "operator_verified": False,
            },
        }],
    }


def _review_at_release(apk: Path, out: Path) -> dict[str, Any] | None:
    with _checkout(REVIEW_V1) as tree:
        ref = _run(tree, apk, out, real_sample=True)
        _check_build(ref["report"], REVIEW_V1, False)
    assert ref["process_exit"] == ref["records"]["exit_code"] == 0
    meta, digest = ref["report"]["meta"], ref["digest"]
    assert ("lead_review" in meta) == ("lead_review" in digest)
    if "lead_review" not in meta:
        return None
    assert isinstance(meta["lead_review"], dict)
    assert not list(flat_diff(meta["lead_review"], digest["lead_review"]))
    return meta["lead_review"]


def _expected_outputs(base: dict[str, Any], dirty: bool, addition: dict[str, Any] | None) -> dict[str, Any]:
    """仅构造期望副本。基准两次稳定性、候选实值和逐阶段记录均不经过此处。"""
    meta = base["report"]["meta"]
    manifest = meta["evidence_manifest"]
    assert manifest["build_dirty"] is False
    meta = {**meta, "evidence_manifest": {**manifest, "build_dirty": dirty}}
    digest = base["digest"]
    if addition is not None:
        assert "lead_review" not in meta and "lead_review" not in digest
        meta["lead_review"] = addition
        digest = {**digest, "lead_review": addition}
    return {"report": {**base["report"], "meta": meta}, "digest": digest}


def test_review_extension_keeps_both_copies_and_every_old_field_strict() -> None:
    base = {"report": {"meta": {"evidence_manifest": {"build_dirty": False}}, "leads": [{"value": "x"}]},
            "digest": {"count": 1}}
    contract = _synthetic_review("a" * 64)
    expected = _expected_outputs(base, False, contract)
    assert list(flat_diff(base, expected)) == [
        "digest.lead_review: only in candidate", "report.meta.lead_review: only in candidate",
    ]
    assert _expected_outputs(expected, False, None) == expected
    with pytest.raises(AssertionError):
        _expected_outputs(expected, False, contract)
    broken = json.loads(json.dumps(expected))
    for doc in (broken["report"]["meta"], broken["digest"]):
        row = doc["lead_review"]["items"][0]
        row["claims"]["contacted"] = True
        row["claims"]["declaration"] = 1
        row["id"] = "wrong"
        row["value"] = "leaked"
    broken["report"]["leads"].clear()
    broken["digest"]["count"] = 0
    assert {p for p, _ in diff_items(expected, broken)} == {
        "report.leads[0]", "digest.count",
        *(f"{path}.lead_review.items[0].{key}" for path in ("report.meta", "digest")
          for key in ("claims.contacted", "claims.declaration", "id", "value")),
    }


def test_build_provenance_must_match_git_including_dirty_type() -> None:
    manifest = {"build_commit": "a" * 40, "build_dirty": True}
    report = {"meta": {"evidence_manifest": manifest}}
    _check_build(report, "a" * 40, True)
    with pytest.raises(AssertionError):
        _check_build(report, "b" * 40, True)
    for invalid in (False, 1, None):
        manifest["build_dirty"] = invalid
        with pytest.raises(AssertionError):
            _check_build(report, "a" * 40, True)


@needs_base
def test_phase_b_candidate_matches_base_on_cli_entry(base_tree: Path, tmp_path: Path,
                                                     record_property: Any) -> None:
    failures: list[str] = []
    base_commit, cand_commit = _head(base_tree), _head(REPO)
    legacy = not (base_tree / "fxapk/core/lead_review.py").exists() and _pre_review(base_commit)
    assert not _dirty(base_tree)
    for apk, real_sample in _inputs(tmp_path):
        dirty = _dirty(REPO)
        label = f"FXAPK_TEST_APK:{apk.stem[:8]}" if real_sample else apk.name
        runs = {
            side: _run(tree, apk, tmp_path / side / apk.stem, real_sample=real_sample)
            for side, tree in (("base", base_tree), ("base-again", base_tree), ("cand", REPO))
        }
        commits = {"base": base_commit, "base-again": base_commit, "cand": cand_commit}
        assert _dirty(REPO) is dirty and _head(REPO) == cand_commit
        for side, run in runs.items():
            _check_build(run["report"], commits[side], dirty if side == "cand" else False)
        normalized = {
            side: {part: (normalize_report(run[part], expected_commit=commits[side], real_sample=real_sample)
                          if isinstance(run[part], dict) else run[part])  # 缺失（None）与其他类型原样比较
                   for part in ("report", "digest")}
            for side, run in runs.items()
        }
        addition = None
        if not real_sample:
            sample = hashlib.sha256(apk.read_bytes()).hexdigest()
            assert runs["base"]["report"]["meta"]["sample_sha256"] == sample
            config, = [r for r in runs["base"]["report"]["leads"] if r["category"] == "REMOTE_CONFIG"]
            assert config["advice"] == "待核" and config["value"] == CONFIG_VALUE
            ref, = config["source_refs"]
            assert (ref["source"], ref["location"], ref["scope"]) == ("dex", "dex-string[27]", "case_evidence")
            contract = _synthetic_review(sample)
            if legacy:
                addition = contract
            else:
                for doc in (normalized["base"]["report"]["meta"], normalized["base"]["digest"]):
                    assert not list(flat_diff(contract, doc["lead_review"]))
        elif legacy:
            addition = _review_at_release(apk, tmp_path / "review-v1" / apk.stem)
        expected = _expected_outputs(normalized["base"], dirty, addition)
        record_property(f"candidate_dirty:{label}", dirty)
        record_property(f"real_sample:{label}", real_sample)
        for part in ("report", "digest"):
            unstable = [f"{p}: {t}" for p, t in diff_items(normalized["base"][part], normalized["base-again"][part])]
            record_property(f"base_unstable_paths:{label}:{part}", unstable)
            failures.extend(f"{label}: base itself unstable in {part} {line}" for line in unstable[:20])
            drift = list(flat_diff(expected[part], normalized["cand"][part]))
            failures.extend(f"{label}: {part} {line}" for line in drift[:50])
        base_stages, again_stages = runs["base"]["records"]["stages"], runs["base-again"]["records"]["stages"]
        unstable_stages = [f"{p}: {t}" for p, t in diff_items(base_stages, again_stages)]
        record_property(f"base_unstable_paths:{label}:stages", unstable_stages)
        if (unstable_stage := first_divergent_stage(base_stages, again_stages)) is not None:
            failures.append(f"{label}: base itself unstable at stage {unstable_stage}: {unstable_stages[:5]}")
        exits = {side: run["records"]["exit_code"] for side, run in runs.items()}
        if len(set(exits.values())) != 1:
            failures.append(f"{label}: exit codes differ {exits}")
        recorder_exits = {side: run["process_exit"] for side, run in runs.items()}
        if set(recorder_exits.values()) != {0}:
            failures.append(f"{label}: recorder process exited abnormally {recorder_exits}")
        if (stage := first_divergent_stage(base_stages, runs["cand"]["records"]["stages"])) is not None:
            failures.append(f"{label}: first divergent stage = {stage}")
        assert runs["base"]["report"]["meta"]["stage_status"], f"{label}: empty stage_status"
    assert not failures, "\n".join(failures)
