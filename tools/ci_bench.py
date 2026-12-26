"""CI 计时基准：同一台 runner 上按 A-B-B-A 顺序跑两种 pytest 配置，汇总配对差。

只产出测量数据，不是门禁：用例集合与 CI 门禁仍以 ``.github/workflows/ci.yml`` 为准。

run 模式（由 ``.github/workflows/ci-bench.yml`` 调用）::

    python tools/ci_bench.py run --platform windows --rounds 1 --out DIR

两种配置来自环境变量 ``FXAPK_BENCH_A_ARGS`` / ``FXAPK_BENCH_B_ARGS``（追加到基础命令的 pytest
参数）与 ``FXAPK_BENCH_A_ENV`` / ``FXAPK_BENCH_B_ENV``（空格分隔的 ``KEY=VALUE``）。基础命令按
平台复刻 ci.yml 的 xdist 调度方式；Linux 另排除 ci.yml 在并行阶段之外单独跑的节点（列在
``LINUX_EXCLUDED``，写进结果）。每次运行前清掉 ``__pycache__``、``.pytest_cache`` 与
``.coverage*``，记录墙钟、退出码、JUnit 用例集合摘要与 xdist 实际 worker 数。

cpu 模式（ci.yml 每个测试 job 调用一次）：打印 CPU 型号、``os.cpu_count``、psutil 物理/逻辑核数，
以及 xdist ``-n auto`` / ``-n logical`` 在本机会启动的 worker 数。

summarize 模式（本地汇总多个 run 结果）::

    python tools/ci_bench.py summarize RESULT.json [RESULT.json ...]

输出每对 B−A 墙钟差的中位数与 bootstrap 90% 区间（按对重抽样，seed 固定；不足 ``MIN_PAIRS``
对时只列数据、不下结论），并核对所有运行
退出码为 0、收集到的用例集合与 skip 集合完全一致；带 ``--cov`` 的配置另比对总覆盖率与逐文件
已执行行。任一核对不过 exit 1。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "fxapk.ci_bench.v1"
_ENV_KEY = re.compile(r"[A-Z_][A-Z0-9_]*")
_CLEAN_DIRS = ("fxapk", "tests", "plugins", "tools")
MIN_PAIRS = 6

WINDOWS_EXCLUDED = ("tests/test_node_stage_diagnostic.py::test_benign_node_arithmetic_output",)
LINUX_EXCLUDED = (
    "tests/test_proctree.py::test_linux_preexisting_nondumpable_process_does_not_break_owned_run",
    "tests/test_proctree.py::test_descendants_after_root_exit_force_killed",
    "tests/test_recovery_pipeline.py::test_execution_budgets_and_missing_environment_fail_explicitly[010000d4-system_instruction_unsupported]",
    "tests/test_recovery_pipeline.py::test_execution_budgets_and_missing_environment_fail_explicitly[000040f9c0035fd6-emulation_fault]",
    "tests/test_recovery_pipeline.py::test_real_unicorn_calls_and_negative_vectors",
    "tests/test_evidence_archive.py::test_archive_apk_real_offline_pipeline_preserves_hash_and_reports_storage",
    "tests/test_dex_query_midpoint.py::test_query_does_not_hash_and_inventory_separately",
    "tests/test_dex_query_import_trust.py::test_directory_before_dex_uses_inventory_ordinal",
    "tests/test_isolated_ingest.py::test_har_isolated_matches_in_process_losslessly",
)


def base_args(plat: str) -> tuple[list[str], list[str]]:
    """Return (pytest args, excluded node ids) mirroring ci.yml's parallel stage for ``plat``."""
    common = ["-m", "pytest", "-q", "-p", "no:cacheprovider", "--durations=50", "--durations-min=1"]
    if plat == "linux":
        linux: list[str] = list(LINUX_EXCLUDED)
        return [*common, "--dist", "loadscope", "--ignore=tests/test_ci_descendant_fixture.py",
                *(f"--deselect={n}" for n in linux)], [*linux, "tests/test_ci_descendant_fixture.py"]
    excluded: list[str] = list(WINDOWS_EXCLUDED) if plat == "windows" else []
    return [*common, "--dist", "worksteal", *(f"--deselect={n}" for n in excluded)], excluded


def parse_env(spec: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in shlex.split(spec):
        key, sep, value = item.partition("=")
        if not sep or not _ENV_KEY.fullmatch(key):
            raise ValueError(f"bad env item {item!r}: expected KEY=VALUE with KEY matching {_ENV_KEY.pattern}")
        out[key] = value
    return out


def abba(rounds: int) -> list[tuple[int, str]]:
    """``rounds`` A-B-B-A cycles as (pair index, label); each cycle holds two adjacent pairs."""
    seq: list[tuple[int, str]] = []
    for r in range(rounds):
        seq += [(2 * r, "A"), (2 * r, "B"), (2 * r + 1, "B"), (2 * r + 1, "A")]
    return seq


def resolved_workers(args: list[str]) -> int | None:
    """Worker count xdist will start for ``-n``/``--numprocesses`` in ``args`` (None if absent)."""
    value: str | None = None
    for i, a in enumerate(args):
        if a in ("-n", "--numprocesses") and i + 1 < len(args):
            value = args[i + 1]
        elif a.startswith("--numprocesses="):
            value = a.split("=", 1)[1]
        elif a.startswith("-n") and len(a) > 2:
            value = a[2:]
    if value is None:
        return None
    if value.isdigit():
        return int(value)
    from types import SimpleNamespace

    import xdist.plugin as xplugin

    return int(xplugin.pytest_xdist_auto_num_workers(SimpleNamespace(option=SimpleNamespace(numprocesses=value))))  # pyright: ignore[reportArgumentType]


def cpu_info() -> dict[str, Any]:
    import psutil

    model = platform.processor()
    if sys.platform.startswith("linux"):
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    elif sys.platform == "darwin":
        model = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True, check=False).stdout.strip() or model
    elif sys.platform == "win32":
        model = os.environ.get("PROCESSOR_IDENTIFIER", model)
    return {
        "model": model,
        "os_cpu_count": os.cpu_count(),
        "psutil_physical": psutil.cpu_count(logical=False),
        "psutil_logical": psutil.cpu_count(logical=True),
        "xdist_auto": resolved_workers(["-n", "auto"]),
        "xdist_logical": resolved_workers(["-n", "logical"]),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
    }


def _clean() -> None:
    for top in _CLEAN_DIRS:
        for d in (ROOT / top).rglob("__pycache__"):
            shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(ROOT / ".pytest_cache", ignore_errors=True)
    for f in ROOT.glob(".coverage*"):
        f.unlink(missing_ok=True)


def _digest(items: list[str]) -> str:
    return hashlib.sha256("\n".join(sorted(items)).encode("utf-8")).hexdigest()


def junit_summary(path: Path) -> dict[str, Any]:
    root = ET.parse(path).getroot()
    cases = list(root.iter("testcase"))
    ids = [f"{c.get('classname', '')}::{c.get('name', '')}" for c in cases]
    skipped = [i for i, c in zip(ids, cases) if c.find("skipped") is not None]
    failed = [i for i, c in zip(ids, cases) if c.find("failure") is not None or c.find("error") is not None]
    return {
        "cases": len(cases),
        "skipped": len(skipped),
        "failed": failed[:50],
        "failed_count": len(failed),
        "case_time_sum": round(sum(float(c.get("time") or 0) for c in cases), 2),
        "collected_sha256": _digest(ids),
        "skipped_sha256": _digest(skipped),
    }


def coverage_summary(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    files = {name: _digest([str(n) for n in info.get("executed_lines") or []])
             for name, info in (data.get("files") or {}).items()}
    return {"percent": data["totals"]["percent_covered"], "files": files}


def run_one(out: Path, idx: int, pair: int, label: str, plat: str, extra: list[str], env_extra: dict[str, str]) -> dict[str, Any]:
    _clean()
    junit = out / f"run-{idx:02d}-{label}.junit.xml"
    args, _ = base_args(plat)
    cmd = [sys.executable, *args, *extra, f"--junitxml={junit}"]
    cov_json: Path | None = None
    if any(a == "--cov" or a.startswith("--cov=") for a in extra):
        cov_json = out / f"run-{idx:02d}-{label}.coverage.json"
        cmd.append(f"--cov-report=json:{cov_json}")
    env = {**os.environ, **env_extra}
    log = out / f"run-{idx:02d}-{label}.log"
    print(f"[ci_bench] run {idx} pair {pair} {label}: {shlex.join(cmd[1:])}", flush=True)
    t0 = time.perf_counter()
    with log.open("wb") as fh:
        rc = subprocess.run(cmd, cwd=ROOT, env=env, stdout=fh, stderr=subprocess.STDOUT, check=False).returncode
    wall = round(time.perf_counter() - t0, 2)
    rec: dict[str, Any] = {"index": idx, "pair": pair, "label": label, "exit_code": rc, "wall_sec": wall,
                           "workers": resolved_workers(extra), "junit": junit_summary(junit) if junit.is_file() else None}
    if cov_json is not None:
        rec["coverage"] = coverage_summary(cov_json) if cov_json.is_file() else None
    print(f"[ci_bench] run {idx} {label}: exit={rc} wall={wall}s", flush=True)
    return rec


def cmd_run(ns: argparse.Namespace) -> int:
    out = Path(ns.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    variants = {
        label: {"args": shlex.split(os.environ.get(f"FXAPK_BENCH_{label}_ARGS", "")),
                "env": parse_env(os.environ.get(f"FXAPK_BENCH_{label}_ENV", ""))}
        for label in ("A", "B")
    }
    _, excluded = base_args(ns.platform)
    runs = [run_one(out, i, pair, label, ns.platform, variants[label]["args"], variants[label]["env"])
            for i, (pair, label) in enumerate(abba(ns.rounds))]
    result = {"schema": SCHEMA, "platform": ns.platform, "rounds": ns.rounds, "cpu": cpu_info(),
              "variants": variants, "base_excluded": excluded, "runs": runs,
              "run_id": os.environ.get("GITHUB_RUN_ID"), "replica": os.environ.get("FXAPK_BENCH_REPLICA"),
              "sha": os.environ.get("GITHUB_SHA")}
    path = out / f"result-{ns.platform}-{result['replica'] or 0}.json"
    path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    report, ok = summarize([result])
    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")
    return 0 if ok else 1


def bootstrap_ci(diffs: list[float], *, n: int = 10000, seed: int = 0, level: float = 0.90) -> tuple[float, float]:
    rng = random.Random(seed)
    meds = sorted(statistics.median(rng.choices(diffs, k=len(diffs))) for _ in range(n))
    lo = meds[int((1 - level) / 2 * n)]
    hi = meds[min(n - 1, int((1 + level) / 2 * n))]
    return lo, hi


def summarize(results: list[dict[str, Any]]) -> tuple[str, bool]:
    problems: list[str] = []
    diffs: list[float] = []
    walls: dict[str, list[float]] = {"A": [], "B": []}
    collected: set[str] = set()
    skipped: set[str] = set()
    cov: dict[str, list[dict[str, Any]]] = {"A": [], "B": []}
    lines = ["| 来源 | CPU | worker A/B | pair | A 秒 | B 秒 | B−A 秒 |", "|---|---|---|---|---|---|---|"]
    for res in results:
        if res.get("schema") != SCHEMA:
            problems.append(f"unexpected schema {res.get('schema')!r}")
            continue
        src = f"{res.get('run_id') or 'local'}#{res.get('replica') or 0}"
        by_pair: dict[int, dict[str, dict[str, Any]]] = {}
        for run in res["runs"]:
            by_pair.setdefault(run["pair"], {})[run["label"]] = run
            if run["exit_code"] != 0:
                problems.append(f"{src} run {run['index']} {run['label']} exit={run['exit_code']}")
            junit = run.get("junit")
            if junit is None:
                problems.append(f"{src} run {run['index']} {run['label']} has no JUnit")
            else:
                collected.add(junit["collected_sha256"])
                skipped.add(junit["skipped_sha256"])
            if "coverage" in run:
                if run["coverage"] is None:
                    problems.append(f"{src} run {run['index']} {run['label']} has no coverage JSON")
                else:
                    cov[run["label"]].append(run["coverage"])
            walls[run["label"]].append(run["wall_sec"])
        for pair, ab in sorted(by_pair.items()):
            if set(ab) != {"A", "B"}:
                problems.append(f"{src} pair {pair} incomplete")
                continue
            d = ab["B"]["wall_sec"] - ab["A"]["wall_sec"]
            diffs.append(d)
            lines.append(f"| {src} | {res['cpu'].get('model', '?')} | {ab['A']['workers']}/{ab['B']['workers']} | {pair} | "
                         f"{ab['A']['wall_sec']:.1f} | {ab['B']['wall_sec']:.1f} | {d:+.1f} |")
    if len(collected) > 1:
        problems.append(f"collected test sets differ across runs ({len(collected)} distinct)")
    if len(skipped) > 1:
        problems.append(f"skipped test sets differ across runs ({len(skipped)} distinct)")
    if cov["A"] and cov["B"]:
        a, b = cov["A"][0], cov["B"][0]
        changed = sorted(f for f in set(a["files"]) | set(b["files"]) if a["files"].get(f) != b["files"].get(f))
        lines.append(f"\n覆盖率：A {a['percent']:.2f}% / B {b['percent']:.2f}%，逐文件已执行行不同的文件 {len(changed)} 个"
                     + (f"：{', '.join(changed[:20])}" if changed else ""))
    if diffs:
        med = statistics.median(diffs)
        lo, hi = bootstrap_ci(diffs) if len(diffs) > 1 else (med, med)
        lines.append(f"\n配对数 {len(diffs)}；B−A 中位数 {med:+.1f} 秒，bootstrap 90% 区间 [{lo:+.1f}, {hi:+.1f}]"
                     f"；A 中位 {statistics.median(walls['A']):.1f} 秒，B 中位 {statistics.median(walls['B']):.1f} 秒。")
        if len(diffs) < MIN_PAIRS:
            verdict = f"配对不足 {MIN_PAIRS} 对，不下结论"
        else:
            verdict = "B 更快" if hi < 0 else ("B 更慢" if lo > 0 else "区间含 0，未证明差异")
        lines.append(f"结论：{verdict}。")
    else:
        problems.append("no complete A/B pairs")
    if problems:
        lines.append("\n核对未通过：\n" + "\n".join(f"- {p}" for p in problems))
    return "\n".join(lines), not problems


def cmd_summarize(ns: argparse.Namespace) -> int:
    report, ok = summarize([json.loads(Path(p).read_text(encoding="utf-8")) for p in ns.results])
    print(report)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CI 计时基准：A-B-B-A 配对运行与汇总。")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--platform", choices=("windows", "linux", "macos"), required=True)
    r.add_argument("--rounds", type=int, default=1)
    r.add_argument("--out", required=True)
    r.set_defaults(func=cmd_run)
    c = sub.add_parser("cpu", help="打印 CPU 型号、核数与 xdist -n auto/logical 实际 worker 数")
    c.set_defaults(func=lambda _ns: print(json.dumps(cpu_info(), ensure_ascii=False)) or 0)
    s = sub.add_parser("summarize")
    s.add_argument("results", nargs="+")
    s.set_defaults(func=cmd_summarize)
    ns = ap.parse_args(argv)
    return int(ns.func(ns))


if __name__ == "__main__":
    sys.exit(main())
