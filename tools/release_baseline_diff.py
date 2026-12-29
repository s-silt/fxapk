"""发版基线对照：同一批样本在基准版本与当前工作树上各跑一次离线静态分析，比较端点 / 线索 / 发现的增减。

用法::

    python tools/release_baseline_diff.py --base v2.12.1 --sample <样本> [--sample <样本> ...] [--out <目录>]

基准版本用 ``git archive`` 导出到临时目录，不动工作树。两边都在子进程里跑 ``analyze --offline``，
子进程拦截全部套接字调用与 adb / frida 等外部工具，非回环目标另记为出网尝试。相对基准出现下列任一情况，退出码为 1：

- 端点、线索或发现少了条目（未在 ``--allow-removed`` 里登记原因的）；
- 分析器状态变差（``ran`` → ``skipped`` → ``error``，或该分析器不再出现）、``analysis_status`` 由 ``complete`` 变成别的、
  退出码由 0 变成非 0；
- 出现基准没有的出网尝试。

多出来的条目只列出、不判失败。默认只打印取值的长度与摘要前缀，``--show-values`` 才打印原值。
基准或候选自身跑不起来时退出码为 2。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
CATEGORIES = ("endpoints", "leads", "findings")
_STATUS_RANK = {"ran": 0, "skipped": 1, "error": 2}
_KEEP_ENV = frozenset({
    "PATH", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "USERPROFILE", "TEMP", "TMP", "TMPDIR",
    "PATHEXT", "APPDATA", "LOCALAPPDATA", "HOME", "LANG", "LC_ALL",
})

_RUNNER = r'''
import ipaddress, json, sys
from pathlib import Path

tree, sample, out_dir = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
outbound, blocked_tools = [], []


def _loopback(host):
    text = str(host).strip("[]").lower()
    if text in {"localhost", ""}:
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def _hook(name, args):
    if name == "subprocess.Popen":
        tool = Path(str(args[0])).stem.lower()
        if tool in {"adb", "frida", "curl", "wget", "powershell", "pwsh"}:
            blocked_tools.append(tool)
            raise RuntimeError("release_baseline_diff: external tool blocked")
        return
    if name == "socket.getaddrinfo":
        host = args[0]
    elif name in {"socket.connect", "socket.sendto"}:
        address = args[1]
        host = address[0] if isinstance(address, tuple) and address else address
    else:
        return
    if not _loopback(host):
        outbound.append(name)
    raise RuntimeError("release_baseline_diff: offline only")


sys.addaudithook(_hook)


def main():
    import fxapk

    assert Path(fxapk.__file__).resolve().is_relative_to(tree.resolve()), fxapk.__file__
    from typer.testing import CliRunner

    from fxapk import cli

    out_dir.mkdir(parents=True)
    run = CliRunner().invoke(
        cli.app, ["analyze", str(sample), "--offline", "--no-companion", "--fmt", "json", "--out", str(out_dir)],
    )
    summary = {
        "exit": run.exit_code,
        "exception": type(run.exception).__name__ if run.exception and not isinstance(run.exception, SystemExit) else None,
        "outbound_attempts": sorted(set(outbound)),
        "blocked_tools": sorted(set(blocked_tools)),
        "report_found": False,
    }
    reports = [p for p in out_dir.glob("*.json") if p.name != "intake.json"]
    if reports:
        report = json.loads(max(reports, key=lambda p: p.stat().st_size).read_text("utf-8"))

        def val(row, key):
            value = row.get(key) if isinstance(row, dict) else None
            if value is None or isinstance(value, (str, int, float, bool)):
                return str(value)
            return json.dumps(value, ensure_ascii=False, sort_keys=True)

        def rows(name, keys):
            return sorted({tuple(val(row, k) for k in keys) for row in report.get(name, []) if isinstance(row, dict)})

        findings = sorted({
            (val(f, "analyzer"), str(f.get("id") or f.get("rule_id") or f.get("title")), val(f, "severity"))
            for f in report.get("findings", []) if isinstance(f, dict)
        })
        summary.update(
            report_found=True,
            analysis_status=report.get("analysis_status"),
            completeness=report.get("completeness"),
            endpoints=rows("endpoints", ("kind", "value")),
            leads=rows("leads", ("category", "value", "advice", "confidence")),
            findings=findings,
            analyzer_status={
                str(row.get("name")): str(row.get("status"))
                for row in report.get("analyzer_status", []) if isinstance(row, dict)
            },
        )
    (out_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
'''


def item_id(category: str, item: Sequence[str]) -> str:
    """一条端点 / 线索 / 发现的稳定短编号，``--allow-removed`` 用它登记。"""
    payload = json.dumps([category, list(item)], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def mask(value: str) -> str:
    return f"<{len(value)} 字符 sha8={hashlib.sha256(value.encode('utf-8')).hexdigest()[:8]}>"


def describe(category: str, item: Sequence[str], *, show_values: bool) -> str:
    value = (lambda text: text) if show_values else mask
    if category == "endpoints":
        return f"kind={item[0]} value={value(item[1])}"
    if category == "leads":
        return f"category={item[0]} advice={item[2]} confidence={item[3]} value={value(item[1])}"
    return f"analyzer={item[0]} id={item[1]} severity={item[2]}"


def compare_summaries(
    base: Mapping[str, Any], candidate: Mapping[str, Any], allowed_removed: Mapping[str, str],
) -> dict[str, Any]:
    """比较两份摘要。``regressions`` 非空即判失败；``added`` 只供查看。"""
    result: dict[str, Any] = {"regressions": [], "removed": {}, "added": {}, "allowed_removed": {}}
    for side, summary in (("base", base), ("candidate", candidate)):
        if not summary.get("report_found"):
            result["regressions"].append(f"{side}:no_report")
    if result["regressions"]:
        return result
    for category in CATEGORIES:
        base_items = {tuple(row) for row in base.get(category, [])}
        cand_items = {tuple(row) for row in candidate.get(category, [])}
        removed = sorted(base_items - cand_items)
        unexplained = [item for item in removed if item_id(category, item) not in allowed_removed]
        result["removed"][category] = unexplained
        result["allowed_removed"][category] = [item for item in removed if item not in unexplained]
        result["added"][category] = sorted(cand_items - base_items)
        if unexplained:
            result["regressions"].append(f"{category}:removed={len(unexplained)}")
    base_status = base.get("analyzer_status") or {}
    cand_status = candidate.get("analyzer_status") or {}
    unknown = len(_STATUS_RANK)
    worse = sorted(
        name for name, status in base_status.items()
        if _STATUS_RANK.get(cand_status.get(name, ""), unknown) > _STATUS_RANK.get(status, unknown)
    )
    if worse:
        result["regressions"].append("analyzer_status_worse:" + ",".join(worse))
    if base.get("analysis_status") == "complete" and candidate.get("analysis_status") != "complete":
        result["regressions"].append(f"analysis_status:{candidate.get('analysis_status')}")
    if base.get("exit") == 0 and candidate.get("exit") != 0:
        result["regressions"].append(f"exit:{candidate.get('exit')}")
    new_outbound = sorted(set(candidate.get("outbound_attempts") or []) - set(base.get("outbound_attempts") or []))
    if new_outbound:
        result["regressions"].append("outbound_attempts:" + ",".join(new_outbound))
    return result


def export_base(ref: str, target: Path) -> None:
    """把 ``ref`` 的 ``fxapk`` 与 ``plugins`` 导出到 ``target``。"""
    with tempfile.TemporaryFile() as buffer:
        subprocess.run(
            ["git", "-C", str(REPO), "archive", "--format=tar", ref, "fxapk", "plugins"],
            stdout=buffer, check=True,
        )
        buffer.seek(0)
        with tarfile.open(fileobj=buffer, mode="r:") as archive:
            archive.extractall(target, filter="data")


def run_tree(tree: Path, sample: Path, out_dir: Path, runner: Path) -> dict[str, Any]:
    """在 ``tree`` 的代码上离线分析 ``sample``，返回摘要。"""
    plugin_srcs = sorted(str(p) for p in (tree / "plugins").glob("*/src") if p.is_dir())
    env = {key: value for key, value in os.environ.items() if key.upper() in _KEEP_ENV}
    env.update(
        PYTHONPATH=os.pathsep.join([str(tree), *plugin_srcs]),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONUTF8="1",
    )
    completed = subprocess.run(
        [sys.executable, str(runner), str(tree), str(sample), str(out_dir)],
        cwd=tree, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    summary_path = out_dir / "summary.json"
    if completed.returncode != 0 or not summary_path.is_file():
        tail = (completed.stderr or completed.stdout or "").strip().splitlines()[-3:]
        raise RuntimeError(f"{tree.name} 上分析 {sample.name} 没有产出摘要（退出码 {completed.returncode}）：{tail}")
    return json.loads(summary_path.read_text(encoding="utf-8"))


def _load_allowed(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) and v.strip() for k, v in data.items()):
        raise ValueError("--allow-removed 须为 {编号: 原因} 的 JSON 对象，原因不能为空")
    return data


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--base", required=True, help="基准版本（标签、分支或提交）")
    parser.add_argument("--sample", action="append", required=True, type=Path, help="样本路径，可重复")
    parser.add_argument("--out", type=Path, help="保留两边报告与对照结果的目录；缺省用临时目录并在结束时删除")
    parser.add_argument("--allow-removed", type=Path, help="JSON：{条目编号: 原因}，登记有意去掉的条目")
    parser.add_argument("--show-values", action="store_true", help="打印取值原文（默认只打印长度与摘要前缀）")
    args = parser.parse_args(argv)

    samples = [path.resolve() for path in args.sample]
    labels = [path.stem for path in samples]
    if len(set(labels)) != len(labels) or not all(path.is_file() for path in samples):
        print("样本必须是存在的文件，且文件名（不含扩展名）互不相同", file=sys.stderr)
        return 2
    try:
        allowed = _load_allowed(args.allow_removed)
    except (OSError, ValueError) as exc:
        print(f"读取 --allow-removed 失败：{exc}", file=sys.stderr)
        return 2

    if args.out and args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
        print(f"--out 须为不存在或空的目录，避免读到上一轮的摘要：{args.out}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="fxapk-baseline-") as scratch:
        work = args.out.resolve() if args.out else Path(scratch) / "out"
        work.mkdir(parents=True, exist_ok=True)
        base_tree = Path(scratch) / "base"
        base_tree.mkdir()
        runner = Path(scratch) / "runner.py"
        runner.write_text(_RUNNER, encoding="utf-8")
        try:
            export_base(args.base, base_tree)
        except (subprocess.CalledProcessError, tarfile.TarError, OSError) as exc:
            print(f"导出基准 {args.base} 失败：{exc}", file=sys.stderr)
            return 2

        failed = False
        results: dict[str, Any] = {"base": args.base, "samples": {}}
        for sample, label in zip(samples, labels, strict=True):
            try:
                base = run_tree(base_tree, sample, work / label / "base", runner)
                candidate = run_tree(REPO, sample, work / label / "candidate", runner)
            except (RuntimeError, OSError, ValueError) as exc:
                print(f"== {label}: {exc}", file=sys.stderr)
                return 2
            outcome = compare_summaries(base, candidate, allowed)
            results["samples"][label] = outcome
            failed = failed or bool(outcome["regressions"])
            print(f"== {label}: {'回退' if outcome['regressions'] else '无回退'} {outcome['regressions']}")
            for category in CATEGORIES:
                removed, added = outcome["removed"].get(category, []), outcome["added"].get(category, [])
                excused = outcome["allowed_removed"].get(category, [])
                print(f"   {category}: 少 {len(removed)}，已登记去掉 {len(excused)}，多 {len(added)}")
                for item in removed:
                    print(f"      - [{item_id(category, item)}] {describe(category, item, show_values=args.show_values)}")
                for item in added:
                    print(f"      + {describe(category, item, show_values=args.show_values)}")
        (work / "baseline-diff.json").write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
        if args.out:
            print(f"对照结果与两边报告在 {work}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
