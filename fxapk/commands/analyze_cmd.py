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
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import fxapk.cli as _facade_module

logger = logging.getLogger("fxapk.cli")

META_WRITE_OWNER = "commands.analyze_cmd"
META_WRITE_CATEGORIES = {
    'hermes_analysis': 'coverage',
    'decode_provenance': 'coverage',
    'visibility': 'signal',
}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)


def _snapshot_identity(
    apk: Path, snapshot_sha256: str, split_receipt: dict | None, dir_bundle_input: bool,
) -> tuple[dict, bool, bool]:
    """Both legacy decoding and optional review must use the accepted snapshot."""
    input_identity_changed = False
    from fxapk import __version__
    from fxapk.core.integrity import sample_fingerprint

    is_split_directory = split_receipt is not None and split_receipt.get("input_kind") == "directory"
    is_closed_directory = is_split_directory or dir_bundle_input
    if is_closed_directory:
        manifest = {
            "sha256": snapshot_sha256,
            "sha256_scope": (
                "fxapk-split-directory-v1" if is_split_directory else "fxapk-dir-bundle-v1"
            ),
            "input_kind": "directory",
            "tool_version": __version__,
        }
    else:
        manifest = sample_fingerprint(str(apk), tool_version=__version__)
    if snapshot_sha256 and manifest.get("sha256") != snapshot_sha256:
        input_identity_changed = True
        manifest = {**manifest, "post_analysis_sha256": manifest.get("sha256", ""),
                    "sha256": snapshot_sha256, "sha1": "", "md5": "", "size": 0,
                    "status": "input_changed"}
    decode_identity_verified = (
        not is_closed_directory
        and isinstance(snapshot_sha256, str)
        and len(snapshot_sha256) == 64
        and all(c in "0123456789abcdef" for c in snapshot_sha256)
        and manifest.get("sha256") == snapshot_sha256
        and not input_identity_changed
    )
    return manifest, input_identity_changed, decode_identity_verified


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
    mirror: bool = True,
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
            mirror=mirror,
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


def _reconcile_hermes_receipt(
    report: Report,
    apk: Path,
    *,
    ctx_platform: str,
    effective_hermes: str,
    hermes_explicit: bool,
    hermes_ran_in_pipeline: bool,
    input_identity_changed: bool,
    split_input: bool,
    split_receipt: Any,
    decode_identity_verified: bool,
) -> None:
    """核对并补齐流水线之后的 Hermes 回执、可见性与解码溯源指针（自 ``analyze`` 原样搬出）。"""
    if effective_hermes != "off" and ctx_platform == "ios" and input_identity_changed:
        if "hermes_analysis" in report.meta or hermes_explicit:
            from fxapk.commands.hermes_bridge import _base_receipt as _hermes_base_receipt_ios

            report.meta["hermes_analysis"] = _hermes_base_receipt_ios(
                status="failed",
                reason="sample_sha256_mismatch",
                coverage_gaps=["sample_sha256_mismatch"],
            )
            _invalidate_hermes_after_identity_change(report)
            from fxapk.core.visibility import with_hermes_coverage as _with_hermes_coverage_ios

            coverage_ios = report.meta.get("visibility")
            if isinstance(coverage_ios, dict):
                report.meta["visibility"] = _with_hermes_coverage_ios(
                    coverage_ios, report.meta["hermes_analysis"]
                )
            report.meta.pop("decode_provenance", None)
    elif effective_hermes != "off" and ctx_platform == "android":
        from fxapk.commands.hermes_bridge import (
            _base_receipt as _hermes_base_receipt,
            build_decode_provenance,
            run_offline_hermes_analysis,
        )
        from fxapk.core.hermes_analysis import probe_hermes_candidates, split_receipt_member_hashes

        if input_identity_changed:
            if "hermes_analysis" in report.meta or hermes_explicit:
                report.meta["hermes_analysis"] = _hermes_base_receipt(
                    status="failed",
                    reason="sample_sha256_mismatch",
                    coverage_gaps=["sample_sha256_mismatch"],
                )
                _invalidate_hermes_after_identity_change(report)
        elif split_input:
            split_receipt_hermes = report.meta.get("hermes_analysis")
            # split 上只有带双哈希的回执可信：ok/partial 却缺 member_sha256 同样作废。
            if isinstance(split_receipt_hermes, dict) and (
                "member_sha256" in split_receipt_hermes
                or split_receipt_hermes.get("status") in ("ok", "partial")
            ):
                raw_sources = split_receipt.get("file_sources")
                verified_file_sources = {
                    src.get("split_sha256")
                    for src in (raw_sources.values() if isinstance(raw_sources, dict) else ())
                    if isinstance(src, dict)
                }
                if not (
                    split_receipt_hermes.get("container_sha256") == report.meta.get("sample_sha256")
                    and set(split_receipt_member_hashes(split_receipt_hermes)) <= verified_file_sources
                ):
                    report.meta["hermes_analysis"] = _hermes_base_receipt(
                        status="failed",
                        reason="sample_sha256_mismatch",
                        coverage_gaps=["sample_sha256_mismatch"],
                    )
                    _invalidate_hermes_after_identity_change(report)
        elif "hermes_analysis" not in report.meta:
            if hermes_explicit or (
                not hermes_ran_in_pipeline and any(probe_hermes_candidates(apk, limit=1))
            ):
                expected_hermes_sha = report.meta.get("sample_sha256")
                receipt = run_offline_hermes_analysis(
                    apk,
                    expected_sha256=expected_hermes_sha,
                    split_input=split_input,
                )
                if not split_input and (
                    (receipt.get("status") == "skipped" and receipt.get("reason") == "no_hbc_members")
                    or receipt.get("status") == "unavailable"
                ):
                    from fxapk.core.hermes_analysis import (
                        MAX_HBC_MEMBERS as _HERMES_MAX_MEMBERS,
                        _base_metadata as _hermes_v2_metadata,
                        _resolve_rich_inspector,
                        scan_hermes_candidates_verified,
                    )

                    verified_candidates, scan_err = scan_hermes_candidates_verified(
                        apk,
                        expected_sha256=str(expected_hermes_sha or ""),
                    )
                    if scan_err == "sample_sha256_mismatch":
                        receipt = _hermes_base_receipt(
                            status="failed",
                            reason="sample_sha256_mismatch",
                            coverage_gaps=["sample_sha256_mismatch"],
                        )
                        decode_identity_verified = False
                        report.analysis_status = "failed"
                        report.completeness = 0.0
                    elif scan_err is not None:
                        prev_gaps = [
                            g for g in receipt.get("coverage_gaps", []) if isinstance(g, str) and g
                        ]
                        prev_skipped = [
                            m for m in receipt.get("skipped_members", []) if isinstance(m, str) and m
                        ]
                        receipt = _hermes_v2_metadata(
                            status="failed",
                            reason=scan_err,
                            member_count=int(receipt.get("member_count", 0) or 0),
                            skipped_members=prev_skipped,
                            coverage_gaps=sorted(set(prev_gaps) | {scan_err}),
                        )
                    elif verified_candidates:
                        if receipt.get("status") == "unavailable":
                            receipt = {
                                **receipt,
                                "member_count": len(verified_candidates),
                                "skipped_members": verified_candidates[:_HERMES_MAX_MEMBERS],
                            }
                        else:
                            rich_inspector, plugin_err = _resolve_rich_inspector()
                            if rich_inspector is None:
                                receipt = _hermes_v2_metadata(
                                    status="unavailable",
                                    reason=plugin_err,
                                    member_count=len(verified_candidates),
                                    skipped_members=verified_candidates[:_HERMES_MAX_MEMBERS],
                                    coverage_gaps=[plugin_err],
                                )
                report.meta["hermes_analysis"] = receipt

        if "hermes_analysis" in report.meta:
            from fxapk.core.visibility import with_hermes_coverage

            coverage = report.meta.get("visibility")
            if isinstance(coverage, dict):
                report.meta["visibility"] = with_hermes_coverage(
                    coverage, report.meta["hermes_analysis"]
                )

        if not decode_identity_verified:
            report.meta.pop("decode_provenance", None)
        else:
            from fxapk.core.framework_decode_provenance import project_static_framework_receipts

            pointers = build_decode_provenance(report.meta)
            seen_pointers = {
                (row["framework"], row["json_pointer"]) for row in pointers
            }
            for receipt in project_static_framework_receipts(report.meta):
                if receipt["framework"] == "unity_il2cpp":
                    continue
                key = (receipt["framework"], receipt["receipt_pointer"])
                if key not in seen_pointers:
                    seen_pointers.add(key)
                    pointers.append({
                        "framework": receipt["framework"],
                        "json_pointer": receipt["receipt_pointer"],
                    })
            if pointers:
                report.meta["decode_provenance"] = pointers
            else:
                report.meta.pop("decode_provenance", None)
