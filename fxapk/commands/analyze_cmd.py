"""静态分析相关子命令与辅助（自 ``fxapk.cli`` 拆出；``analyze`` 本身读写 report.meta，留在门面）。"""

from __future__ import annotations

import importlib
import logging
from pathlib import Path
import typer
from fxapk.core.redact import safe_exception_text
from fxapk.core.models import (
    Report,
)
from fxapk.commands._shared import (
    _parse_formats,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.cli as _facade_module

logger = logging.getLogger("fxapk.cli")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.cli``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.cli``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.cli")


def _validate_mode(mode: str) -> None:
    """校验 --mode 值合法（analyze / auto / batch 共用）；非法值 → typer.Exit(2)。"""
    if mode not in _facade().ANALYSIS_MODES:
        typer.echo(
            f"错误：--mode 只能是 {' | '.join(_facade().ANALYSIS_MODES)}（收到 {mode!r}）", err=True
        )
        raise typer.Exit(code=2)


def _invalidate_hermes_after_identity_change(report: Report) -> None:
    """Drop derived-hermes projections when post-analysis APK identity mismatches."""
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX
    from fxapk.core.models import LeadCategory
    from fxapk.core.pipeline import reconcile_hermes_identity_mismatch

    def _is_hermes_ref(ref: object) -> bool:
        src = getattr(ref, "source", None)
        return isinstance(src, str) and src.strip().casefold() == "derived-hermes"

    surviving_endpoints = []
    for ep in report.endpoints:
        evidences = list(getattr(ep, "evidences", []) or [])
        if any(_is_hermes_ref(ev) for ev in evidences):
            kept = [ev for ev in evidences if not _is_hermes_ref(ev)]
            if not kept:
                continue
            ep.evidences = kept
        surviving_endpoints.append(ep)
    report.endpoints = surviving_endpoints

    classification_prefix = f"{_LEAD_VALUE_PREFIX}："
    surviving_leads = []
    for lead in report.leads:
        if (
            getattr(lead, "category", None) == LeadCategory.CONFIG_KEY
            and isinstance(getattr(lead, "value", None), str)
            and lead.value.startswith(classification_prefix)
        ):
            continue
        refs = list(getattr(lead, "source_refs", []) or [])
        if any(_is_hermes_ref(ref) for ref in refs):
            kept_refs = [ref for ref in refs if not _is_hermes_ref(ref)]
            if not kept_refs:
                continue
            lead.source_refs = kept_refs
        surviving_leads.append(lead)
    report.leads = surviving_leads

    for row in report.analyzer_status:
        if isinstance(row, dict) and row.get("name") == "hermes":
            row["status"] = "error"
            row["reason"] = "sample_sha256_mismatch"

    reconcile_hermes_identity_mismatch(report)


_SINGLE_APK_REQUIRED = "Dynamic collection requires a single APK; split inputs are static-only."


def _require_single_apk(apk: Path) -> None:
    if _facade()._split_input(apk):
        raise typer.BadParameter(_SINGLE_APK_REQUIRED)


def batch_impl(
    folder: Path,
    out: str,
    online: bool,
    duration: int,
    fmt: str,
    force: bool,
    mode: str,
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # 批量逐个走 auto（含体检/脱壳/抓包），全经 adb；finally 收掉自起的 adb server。
    _adb_owned = _facade()._adb_owned_at_start()  # ★P0-5：起手判 adb server 归属（外部/先前存在则收尾不杀）
    try:
        try:
            from fxapk.dynamic import batch as _batch
        except ImportError:
            typer.echo("该功能未安装：fxapk.dynamic.batch 不可用（批量分析模块尚未就绪）。")
            raise typer.Exit(code=1) from None

        formats = _parse_formats(fmt)
        _validate_mode(mode)
        typer.echo(f"===== 批量分析文件夹：{folder} =====")
        result = _batch.run_folder(
            str(folder),
            out_dir=out,
            online=online,
            capture_duration=duration,
            formats=formats,
            force=force,
            mode=mode,
            on_progress=lambda m: typer.echo(f"... {m}"),
        )
        _facade()._print_batch_result(result)
    finally:
        _facade()._cleanup_adb_quiet(_adb_owned)


def selfcheck_impl(
    online: bool,
    probe: bool,
) -> None:
    from fxapk import selfcheck as _selfcheck

    payload = _selfcheck.run_selfcheck(
        online=online,
        probe_network=probe,
        _static_inventory=True,
    )
    _facade()._echo_pretty_json(payload)


def _resolve_extra_dex(spec: str) -> list[str]:
    """解析 --extra-dex（逗号分隔的 .dex 路径或目录）为 .dex 文件路径列表。

    - 目录：递归收集其下所有 .dex 文件（frida-dexdump 常把 dump 放子目录，
      与 unpack._collect_dex 的 rglob 行为对齐，避免子目录 dex 静默漏掉）。
    - 文件：原样保留。
    - 不存在的条目记 warning 跳过（不静默吞错），交由 load_apk 对单个失败再降级。
    """
    files: list[str] = []
    for raw in spec.split(","):
        item = raw.strip()
        if not item:
            continue
        p = Path(item)
        if p.is_dir():
            dexes = sorted(p.rglob("*.dex"))
            if not dexes:
                logger.warning("--extra-dex 目录内无 .dex 文件：%s", p)
            files.extend(str(d) for d in dexes)
        elif p.is_file():
            files.append(str(p))
        else:
            logger.warning("--extra-dex 路径不存在，跳过：%s", item)
    return files


def leak_scan_cmd_impl(
    diff_path: str,
    base: str,
    staged: bool,
    paths: list[str],
    tracked: bool,
    strict: bool,
) -> None:
    import subprocess
    import sys

    from fxapk.core import leakscan

    if tracked and not paths:
        typer.echo("错误：--tracked 需要至少一个 --path 指定扫描根。", err=True)
        raise typer.Exit(code=2)

    if paths:
        scan_errors: list[str] = []
        if tracked:
            targets = leakscan.tracked_files(list(paths), errors=scan_errors)
        else:
            targets = leakscan.expand_paths(list(paths), scan_errors)
        if scan_errors:
            for message in scan_errors:
                typer.echo(f"错误：{message}", err=True)
            typer.echo("错误：扫描目标不完整，拒绝给出「未发现」结论。", err=True)
            raise typer.Exit(code=2)
        if not targets:
            typer.echo("错误：没有枚举到任何待扫文件，拒绝假绿。", err=True)
            raise typer.Exit(code=2)
        findings = leakscan.scan_paths(targets, scan_errors)
        if scan_errors:
            for message in scan_errors:
                typer.echo(f"错误：{message}", err=True)
            raise typer.Exit(code=2)
        typer.echo(f"leak-scan: 已扫描 {len(targets)} 个文件。")
    else:
        if diff_path == "-":
            diff_text = sys.stdin.read()
        elif diff_path:
            try:
                diff_text = Path(diff_path).read_bytes().decode("utf-8", errors="replace")
            except OSError as exc:
                typer.echo(f"错误：读不到 diff 文件 {diff_path}：{safe_exception_text(exc)}", err=True)
                raise typer.Exit(code=2) from None
        else:
            # 无 -U 上下文行：只要新增行，少读一大截无关内容。
            cmd = ["git", "diff", "--unified=0"]
            if staged:
                cmd.append("--cached")
            if base:
                cmd.append(f"{base}...HEAD")
                # ★`base...HEAD` 是三点：只比**已提交**的 commit，工作树里未提交的改动一律不进
                #   diff。不提示的话，改完直接跑本地校验会看到与改动前一模一样的结果——
                #   人会以为「豁免没生效 / 判据有 bug」，实际是根本没扫到。踩过一次，故显式说明。
                dirty = leakscan.uncommitted_paths()
                if dirty:
                    typer.echo(
                        f"提示：检测到 {len(dirty)} 个未提交改动，本次按 {base}...HEAD 扫描、"
                        f"**不含它们**；要校验未提交内容请先 commit（或改用 --path / --diff）。",
                        err=True,
                    )
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=120, check=False)
            except (OSError, subprocess.SubprocessError) as exc:
                typer.echo(f"错误：取 git diff 失败（{' '.join(cmd)}）：{safe_exception_text(exc)}", err=True)
                raise typer.Exit(code=2) from None
            if proc.returncode != 0:
                detail = proc.stderr.decode("utf-8", errors="replace").strip()
                typer.echo(f"错误：git diff 退出码 {proc.returncode}：{detail}", err=True)
                raise typer.Exit(code=2)
            diff_text = proc.stdout.decode("utf-8", errors="replace")
        # diff 自身只有新增行；用当前 HEAD 工作树的完整文件做 Python token 映射。
        # 行号/内容不吻合或 tokenize 失败时 scan_diff 会回退原始正则（保守多报）。
        findings = leakscan.scan_diff(diff_text, source_root=Path.cwd())
        # ★把"这次按掉了多少护栏"如实打出来。此前完全不可见：加 1 条豁免与加 30 条，
        #   在输出里同形，review 时也不会被顶到眼前——而批量按掉正是护栏失效的主要形态。
        exemptions = leakscan.iter_exemptions(diff_text)
        if exemptions:
            reasons = sorted({" ".join(r.split()) for _p, _l, r in exemptions})
            typer.echo(
                f"leak-scan: 本次改动新增 {len(exemptions)} 条行内豁免"
                f"（{len(reasons)} 种理由，跨 {len({p for p, _l, _r in exemptions})} 个文件）"
            )
            for reason in reasons:
                count = sum(1 for _p, _l, r in exemptions if " ".join(r.split()) == reason)
                typer.echo(f"  ×{count}  {reason[:88]}")

    typer.echo(leakscan.format_findings(findings, strict=strict))
    if leakscan.blocking(findings, strict=strict):
        raise typer.Exit(code=1)
