"""热路径基准，三种模式，均纯离线、合成输入（按 seed 确定性生成，不读真实样本、不联网）。

1. 原语模式（默认）：DEX 字符串扫描**底层原语**对比——baseline（每消费者各自 collect_dex_strings）
   vs candidate（共享 DexScanIndex）。只测这两个函数在合成字符串上的成本，**不是**真实全分析器
   端到端耗时（集成前不代表 analyze 整体收益）。每模式在全新子进程中跑，父进程校验语料/输出摘要一致。

2. CLI 模式（--cli-roots BASELINE_ROOT CANDIDATE_ROOT）：对两个显式给出的检出根目录，用**同一解释器**
   （sys.executable）、同一份本工具自建的合成 report.json，逐次新起子进程运行真实
   `python -m fxapk.cli --version` 与 `python -m fxapk.cli digest <report>`；每轮交替 baseline/candidate
   先后顺序，校验两侧均成功且 stdout 字节一致，报告 median/p90。
   计时口径：墙钟时间含解释器启动与全部导入。OS 文件缓存未清空——warm-up 轮次让两个检出的
   .py/.pyc 与解释器进入页缓存，因此结果是「热缓存」启动耗时，不代表冷启动；交替顺序用于抵消
   先后次序带来的缓存/调度偏差。.pyc 是否已生成同样影响结果，需由控制方在相同条件下运行。
   本工具只产出测量数据，不作性能结论。

3. 分析器阶段模式（--analyzer-roots BASELINE_ROOT CANDIDATE_ROOT）：两个**真实检出根**（baseline=缺
   fxapk/core/dex_scan_index.py 的旧 master；candidate=含它的候选），各自子进程只导入本检出的 fxapk，
   跑该检出自己的 pipeline._init_pipeline_state + **_stage_run_analyzers**（真实注册表、真实门控/聚合）。
   上下文：该检出的真实 ApkContext 构造器 + 惰性 APK/DEX 桩（无清单组件、无文件、apk_path=""；DEX 桩
   get_strings() 返回按 seed 生成的合成字符串），计时前先遍历一次 dex_strings() 使原生 tuple 已解码。
   强制串行：FXAPK_NO_PARALLEL=1 且 apk_path 为空；PYTHONHASHSEED=0；其余 FXAPK_*/PYTHON* 环境剔除。
   每个子进程：warm-up 次（新上下文，不计时）+ 1 次计时（新上下文）；每轮交替 baseline/candidate 先后。
   校验：两侧 stage 产物（analyzer_status/endpoints/leads/findings/meta 规范化 JSON）sha256 逐字节一致；
   baseline 必须无 dex_scan_index；candidate 必须有且其 _native_tuple_owner(ctx) 为真（共享视图可生效）。
   所有不同失败均汇总输出（不在首个失败处截断），任一失败 exit 1。
   范围：仅分析器阶段墙钟，不含 APK 解析/androguard、富化、Lead 生成、报告写出；惰性桩使依赖清单/
   资源/证书的分析器走空输入分支，故结果只代表 dex 字符串驱动部分的成本，不代表真实样本端到端。

用法：python tools/bench_hotpaths.py [--strings N] [--consumers K] [--cap C] [--rounds R] [--warmup W]
      python tools/bench_hotpaths.py --cli-roots BASELINE_ROOT CANDIDATE_ROOT [--rounds R] [--warmup W]
      python tools/bench_hotpaths.py --analyzer-roots BASELINE_ROOT CANDIDATE_ROOT [--strings N]
                                     [--rounds R] [--warmup W] [--seed S]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_MODES = ("baseline", "candidate")


def _corpus(n: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    pool = ["onCreate", "Lcom/app/Main;", "", "https://c2a.synthetic.test/api", "a.b.c"]
    out = []
    for i in range(n):
        if i % 7 == 0:
            out.append(rng.choice(pool))  # 重复 + 空串
        else:
            out.append(f"s{rng.getrandbits(48):012x}/{i}")
    return out


def _digest(values: list[str]) -> str:
    h = hashlib.sha256()
    for v in values:
        b = v.encode("utf-8")
        h.update(len(b).to_bytes(8, "big"))
        h.update(b)
    return h.hexdigest()


def _child(args: argparse.Namespace) -> None:
    if args.analyzer_root:
        _analyzer_child(args)
        return
    sys.path.insert(0, str(_ROOT))
    from fxapk.analyzers._common import collect_dex_strings
    from fxapk.core.dex_scan_index import DexScanIndex
    from fxapk.core.pipeline import _tool_version

    values = _corpus(args.strings, args.seed)

    class _Ctx:
        def dex_strings(self):  # noqa: ANN202
            return iter(values)

    ctx = _Ctx()

    def baseline() -> list[list[str]]:
        return [collect_dex_strings(ctx, "bench", max_strings=args.cap)[1] for _ in range(args.consumers)]

    def candidate() -> list[list[str]]:
        index = DexScanIndex(ctx.dex_strings())  # 建索引计入每轮成本
        return [index.collect(args.cap)[1] for _ in range(args.consumers)]

    fn = baseline if args.child == "baseline" else candidate
    for _ in range(args.warmup):
        fn()
    times = []
    last: list[list[str]] = []
    for _ in range(args.rounds):
        t0 = time.perf_counter()
        last = fn()
        times.append(time.perf_counter() - t0)
    out_digest = hashlib.sha256("".join(_digest(x) for x in last).encode()).hexdigest()
    print(json.dumps({
        "mode": args.child,
        "version": _tool_version(),
        "corpus_digest": _digest(values),
        "output_digest": out_digest,
        "outputs": len(last),
        "strings_per_output": len(last[0]) if last else 0,
        "times": times,
    }))


_SYN_PACKAGE = "com.synthetic.bench"
_SYN_MANIFEST = (
    '<?xml version="1.0" encoding="utf-8"?><manifest '
    'xmlns:android="http://schemas.android.com/apk/res/android" package="com.synthetic.bench">'
    "<application/></manifest>"
)


class _InertAxml:
    def get_xml(self) -> bytes:
        return _SYN_MANIFEST.encode("utf-8")


class _InertApk:
    """androguard APK 的惰性形状桩：固定包名/清单文本，无组件、无文件、无证书。"""

    def get_package(self) -> str:
        return _SYN_PACKAGE

    def get_android_manifest_axml(self) -> _InertAxml:
        return _InertAxml()

    def get_android_manifest_xml(self) -> None:
        return None

    def get_file(self, name: str) -> bytes:  # noqa: ARG002
        return b""

    def get_files(self) -> list:
        return []

    def __getattr__(self, name: str):  # noqa: ANN204
        # 其余 androguard 访问器（get_permissions/get_activities/证书等）一律空结果。
        if name.startswith(("get_", "is_")):
            return lambda *a, **k: None
        raise AttributeError(name)


class _InertDex:
    """androguard DEX 的惰性形状桩：无 raw strings 属性，get_strings() 给合成字符串。"""

    def __init__(self, values: tuple[str, ...]) -> None:
        self._values = values

    def get_strings(self) -> list[str]:
        return list(self._values)


def _canon(obj: object) -> object:
    import dataclasses
    import enum

    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _canon(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, enum.Enum):
        return _canon(obj.value)
    if isinstance(obj, dict):
        return {str(k): _canon(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_canon(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted((_canon(v) for v in obj), key=repr)
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    return repr(obj)


def _analyzer_child(args: argparse.Namespace) -> None:
    """在给定检出根内跑真实 _stage_run_analyzers；只导入该根的 fxapk（PYTHONPATH 由父进程设定）。"""
    import importlib.util
    import logging

    root = Path(args.analyzer_root).resolve()
    sys.path.insert(0, str(root))
    logging.disable(logging.CRITICAL)  # 两侧同样静默；分析器异常仍记入 analyzer_status
    import fxapk
    from fxapk.core import pipeline
    from fxapk.core.apk import ApkContext
    from fxapk.core.models import AnalysisConfig

    loaded_from = Path(fxapk.__file__).resolve().parent.parent
    if loaded_from != root:
        raise SystemExit(f"imported fxapk from {loaded_from}, expected {root}")
    has_index = importlib.util.find_spec("fxapk.core.dex_scan_index") is not None
    frozen = tuple(_corpus(args.strings, args.seed))

    def new_state():  # noqa: ANN202
        config = AnalysisConfig(online=False)
        ctx = ApkContext(_InertApk(), [_InertDex(frozen)], config, apk_path="")
        for _ in ctx.dex_strings():  # 预解码：计时区内 dex 源已物化
            pass
        pipeline._canonicalize_ctx_config(ctx, config)
        return ctx, pipeline._init_pipeline_state(ctx, config)

    native_owner = None
    for _ in range(args.warmup):
        pipeline._stage_run_analyzers(new_state()[1])
    ctx, state = new_state()
    if has_index:
        from fxapk.core.dex_scan_index import _native_tuple_owner

        native_owner = _native_tuple_owner(ctx)
    t0 = time.perf_counter()
    pipeline._stage_run_analyzers(state)
    elapsed = time.perf_counter() - t0
    semantic = {
        "analyzer_status": state.analyzer_status, "endpoints": state.endpoints,
        "leads": state.leads, "findings": state.findings, "meta": state.meta,
    }
    blob = json.dumps(_canon(semantic), sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8", "surrogatepass")
    statuses: dict[str, int] = {}
    for row in state.analyzer_status:
        statuses[row.get("status", "")] = statuses.get(row.get("status", ""), 0) + 1
    print(json.dumps({
        "mode": args.child, "root": str(root), "has_dex_scan_index": has_index,
        "native_tuple_owner": native_owner, "corpus_digest": _digest(list(frozen)),
        "output_sha256": hashlib.sha256(blob).hexdigest(), "output_bytes": len(blob),
        "analyzer_statuses": statuses, "errors": sorted(
            f"{r.get('name')}: {r.get('reason')}" for r in state.analyzer_status
            if r.get("status") == "error"),
        "time_s": elapsed,
    }))


def _analyzer_bench(args: argparse.Namespace) -> int:
    roots = {"baseline": _checkout_root(args.analyzer_roots[0]),
             "candidate": _checkout_root(args.analyzer_roots[1])}
    if roots["baseline"] == roots["candidate"]:
        print("baseline and candidate roots must differ", file=sys.stderr)
        return 2
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith(("PYTHON", "FXAPK_"))}
    env.update({"PYTHONHASHSEED": "0", "PYTHONIOENCODING": "utf-8:strict", "FXAPK_NO_PARALLEL": "1"})
    passthrough = ["--strings", str(args.strings), "--warmup", str(args.warmup), "--seed", str(args.seed)]
    failures: list[str] = []

    def fail(msg: str) -> None:
        if msg not in failures:
            failures.append(msg)

    times: dict[str, list[float]] = {m: [] for m in _MODES}
    first: dict[str, dict] = {}
    for r in range(args.rounds):
        order = _MODES if r % 2 == 0 else _MODES[::-1]
        for mode in order:
            root = roots[mode]
            proc = subprocess.run(  # noqa: S603 — 固定参数列表，自身脚本，无 shell
                [sys.executable, str(Path(__file__).resolve()), "--child", mode,
                 "--analyzer-root", str(root), *passthrough],
                cwd=str(root), env={**env, "PYTHONPATH": str(root)},
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                encoding="utf-8", errors="replace", check=False,
            )
            if proc.returncode != 0:
                tail = (proc.stderr.strip().splitlines() or ["<no stderr>"])[-1]
                fail(f"{mode} child exit {proc.returncode}: {tail}")
                continue
            res = json.loads(proc.stdout.strip().splitlines()[-1])
            times[mode].append(res["time_s"])
            ref = first.setdefault(mode, res)
            for key in ("output_sha256", "corpus_digest"):
                if res[key] != ref[key]:
                    fail(f"{mode} nondeterministic {key} across rounds")
    for mode, res in first.items():
        if mode == "baseline" and res["has_dex_scan_index"]:
            fail("baseline root has fxapk/core/dex_scan_index (expected old master without it)")
        if mode == "candidate" and not res["has_dex_scan_index"]:
            fail("candidate root lacks fxapk/core/dex_scan_index")
        if mode == "candidate" and res["has_dex_scan_index"] and res["native_tuple_owner"] is not True:
            fail("candidate ApkContext not accepted by _native_tuple_owner (shared scan inactive)")
    if len(first) == 2:
        base, cand = first["baseline"], first["candidate"]
        for key in ("corpus_digest", "output_sha256", "analyzer_statuses", "errors"):
            if base[key] != cand[key]:
                fail(f"MISMATCH {key}: baseline={base[key]!r} candidate={cand[key]!r}")
    if failures:
        for msg in failures:
            print(f"FAILED {msg}", file=sys.stderr)
        return 1
    base = first["baseline"]
    print(json.dumps({
        "kind": "real_stage_run_analyzers_two_checkouts",
        "measurement": (
            "wall clock of pipeline._stage_run_analyzers only (serial, FXAPK_NO_PARALLEL=1, apk_path empty); "
            "real ApkContext constructor with inert APK/DEX stubs, dex strings pre-decoded outside timing; "
            "one fresh subprocess per sample, warm-up runs in-process before it; order alternates per round; "
            "excludes APK parsing, enrichment, lead building, report output; no performance claim"
        ),
        "environment": {
            "python": platform.python_version(), "executable": sys.executable,
            "implementation": platform.python_implementation(),
            "os": platform.system(), "machine": platform.machine(),
        },
        "roots": {m: str(p) for m, p in roots.items()},
        "counts": {"strings": args.strings, "seed": args.seed, "warmup": args.warmup, "rounds": args.rounds},
        "corpus_digest": base["corpus_digest"],
        "output_sha256": base["output_sha256"],
        "output_bytes": base["output_bytes"],
        "analyzer_statuses": base["analyzer_statuses"],
        "analyzer_errors": base["errors"],
        "modes": {m: {"median_s": statistics.median(ts), "p90_s": _p90(ts)} for m, ts in times.items()},
    }, indent=2))
    return 0


def _p90(xs: list[float]) -> float:
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, int(round(0.9 * len(s) + 0.5)) - 1))]


_CLI_COMMANDS = {"version": ["--version"], "digest": ["digest", "{report}"]}


def _synthetic_report() -> dict:
    # 自建合成报告：无真实 IOC/样本，仅 .test 保留域名。
    return {
        "analysis_status": "complete", "completeness": 1.0,
        "critical_failures": [], "leads": [],
        "package": "test.synthetic.bench", "source": "https://bench.synthetic.test/",
    }


def _checkout_root(raw: str) -> Path:
    root = Path(raw).resolve()
    if not (root / "fxapk" / "cli.py").is_file():
        raise SystemExit(f"not an fxapk checkout root: {root}")
    return root


def _run_cli(root: Path, argv: list[str]) -> tuple[float, int, bytes]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
    env["PYTHONPATH"] = str(root)  # 只导入该检出的 fxapk
    env["PYTHONIOENCODING"] = "utf-8:strict"
    t0 = time.perf_counter()
    proc = subprocess.run(  # noqa: S603 — 固定参数列表，无 shell
        [sys.executable, "-m", "fxapk.cli", *argv],
        cwd=str(root), env=env, stdin=subprocess.DEVNULL, capture_output=True, check=False,
    )
    return time.perf_counter() - t0, proc.returncode, proc.stdout


def _cli_bench(args: argparse.Namespace) -> int:
    roots = {"baseline": _checkout_root(args.cli_roots[0]), "candidate": _checkout_root(args.cli_roots[1])}
    if roots["baseline"] == roots["candidate"]:
        print("baseline and candidate roots must differ", file=sys.stderr)
        return 2
    times: dict[str, dict[str, list[float]]] = {c: {m: [] for m in _MODES} for c in _CLI_COMMANDS}
    out_digest: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="fxapk-bench-") as tmp:
        report = Path(tmp) / "report.json"
        report.write_text(json.dumps(_synthetic_report(), sort_keys=True), encoding="utf-8")
        for name, template in _CLI_COMMANDS.items():
            argv = [a.replace("{report}", str(report)) for a in template]
            for r in range(args.warmup + args.rounds):
                order = _MODES if r % 2 == 0 else _MODES[::-1]
                outs = {}
                for mode in order:
                    elapsed, code, stdout = _run_cli(roots[mode], argv)
                    if code != 0:
                        print(f"FAILED {name} {mode}: exit {code}", file=sys.stderr)
                        return 1
                    outs[mode] = stdout
                    if r >= args.warmup:
                        times[name][mode].append(elapsed)
                if outs["baseline"] != outs["candidate"]:
                    print(f"MISMATCH {name}: stdout bytes differ", file=sys.stderr)
                    return 1
                out_digest[name] = hashlib.sha256(outs["baseline"]).hexdigest()
    print(json.dumps({
        "kind": "actual_cli_subprocess",
        "measurement": (
            "wall clock per fresh subprocess incl. interpreter startup and imports; "
            "OS file cache not flushed (warm cache after warm-up); order alternates per round; "
            "no performance claim"
        ),
        "environment": {
            "python": platform.python_version(), "executable": sys.executable,
            "implementation": platform.python_implementation(),
            "os": platform.system(), "machine": platform.machine(),
        },
        "roots": {m: str(p) for m, p in roots.items()},
        "counts": {"warmup": args.warmup, "rounds": args.rounds},
        "stdout_sha256": out_digest,
        "commands": {
            name: {m: {"median_s": statistics.median(ts), "p90_s": _p90(ts)} for m, ts in per.items()}
            for name, per in times.items()
        },
    }, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--strings", type=int, default=120_000)
    ap.add_argument("--consumers", type=int, default=20)
    ap.add_argument("--cap", type=int, default=200_000)
    ap.add_argument("--rounds", type=int, default=7)
    ap.add_argument("--warmup", type=int, default=2)
    ap.add_argument("--seed", type=int, default=20261201)
    ap.add_argument("--cli-roots", nargs=2, metavar=("BASELINE_ROOT", "CANDIDATE_ROOT"))
    ap.add_argument("--analyzer-roots", nargs=2, metavar=("BASELINE_ROOT", "CANDIDATE_ROOT"),
                    help="两个检出根上的真实 _stage_run_analyzers 串行对比")
    ap.add_argument("--child", choices=_MODES, help=argparse.SUPPRESS)
    ap.add_argument("--analyzer-root", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.rounds < 1 or args.warmup < 0:
        ap.error("--rounds must be >= 1 and --warmup >= 0")
    if args.cli_roots and args.analyzer_roots:
        ap.error("--cli-roots and --analyzer-roots are mutually exclusive")
    if args.child:
        _child(args)
        return 0
    if args.cli_roots:
        return _cli_bench(args)
    if args.analyzer_roots:
        return _analyzer_bench(args)

    passthrough = [
        "--strings", str(args.strings), "--consumers", str(args.consumers), "--cap", str(args.cap),
        "--rounds", str(args.rounds), "--warmup", str(args.warmup), "--seed", str(args.seed),
    ]
    results = {}
    for mode in _MODES:
        proc = subprocess.run(  # noqa: S603 — 固定参数列表，自身脚本，无 shell
            [sys.executable, str(Path(__file__).resolve()), "--child", mode, *passthrough],
            capture_output=True, text=True, check=True, cwd=str(_ROOT),
        )
        results[mode] = json.loads(proc.stdout.strip().splitlines()[-1])

    base, cand = results["baseline"], results["candidate"]
    for key in ("version", "corpus_digest", "output_digest", "outputs", "strings_per_output"):
        if base[key] != cand[key]:
            print(f"MISMATCH {key}: {base[key]!r} != {cand[key]!r}", file=sys.stderr)
            return 1

    report = {
        "kind": "primitive_dex_string_scan",
        "scope": "low-level collect_dex_strings vs DexScanIndex on synthetic strings; not all-analyzer end-to-end",
        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "os": platform.system(),
            "machine": platform.machine(),
        },
        "fxapk_version": base["version"],
        "corpus_digest": base["corpus_digest"],
        "output_digest": base["output_digest"],
        "counts": {
            "strings": args.strings, "consumers": args.consumers, "cap": args.cap,
            "warmup": args.warmup, "rounds": args.rounds,
            "strings_per_output": base["strings_per_output"],
        },
        "modes": {
            m: {"median_s": statistics.median(r["times"]), "p90_s": _p90(r["times"])}
            for m, r in results.items()
        },
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
