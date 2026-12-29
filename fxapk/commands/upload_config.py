"""CLI surface for local upload destination review. Native dependencies stay lazy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from fxapk.core.apk import ApkParseError
from fxapk.core.models import AnalysisConfig, Report


def validate(
    upload_config: bool | None,
    upload_peer: Path | None,
    upload_trace: Path | None,
    upload_vdex: Path | None,
) -> None:
    if (upload_peer or upload_trace or upload_vdex) and not upload_config:
        raise typer.BadParameter("upload supplements require --upload-config")
    if upload_vdex and not upload_trace:
        raise typer.BadParameter("--upload-vdex requires --upload-trace")


def finish(report: Report, verified: bool) -> None:
    """The pipeline owns the receipt. Never re-run a review during report delivery."""
    if "upload_config" not in report.meta:
        return
    if not verified:
        from fxapk.core.pipeline import invalidate_upload_config

        invalidate_upload_config(report)
    upload = report.meta["upload_config"]
    typer.echo(
        f"上传配置核查 {upload['status']}，候选 {len(upload['targets'])} 项，"
        f"IP {', '.join(upload['unique_ips']) or '未提取'}。配置不代表已发送。"
    )
    if upload["gaps"]:
        typer.echo("专项覆盖缺口 " + ", ".join(upload["gaps"]), err=True)


def upload_config_review(
    sample: Annotated[
        Path, typer.Argument(exists=True, dir_okay=False, help="单个 APK 或 IPA 原件。")
    ],
    peer: Annotated[
        Path | None, typer.Option("--peer", exists=True, dir_okay=False, help="对照安装包。")
    ] = None,
    trace: Annotated[
        Path | None,
        typer.Option("--trace", exists=True, file_okay=False, help="已有 Android 进程日志目录。"),
    ] = None,
    vdex: Annotated[
        Path | None,
        typer.Option("--vdex", exists=True, dir_okay=False, help="对应日志的运行时映射。"),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", dir_okay=False, help="新建 JSON 文件，默认写入标准输出。"),
    ] = None,
    strict: Annotated[bool, typer.Option("--strict", help="部分覆盖时保留结果并返回 3。")] = False,
) -> None:
    """离线专项核查上传地址和配置文件，跳过联网富化、设备探测和完整反编译。"""
    from fxapk.core.apk import load_sample
    from fxapk.core.upload_config import inspect as inspect_upload
    from fxapk.core.upload_config.model import unsupported_memory_limit

    if vdex and not trace:
        raise typer.BadParameter("--vdex requires --trace")
    if output and output.exists():
        raise typer.BadParameter("--output must be a new file")
    try:
        context = load_sample(str(sample), AnalysisConfig(online=False))
    except ApkParseError as exc:
        if (exc.parser_receipt or {}).get("reason") != "parser_memory_limit_unavailable":
            typer.echo("原件解析失败，无法绑定样本指纹。", err=True)
            raise typer.Exit(code=2) from exc
        review = unsupported_memory_limit()
    else:
        review = inspect_upload(
            sample,
            getattr(context, "sample_sha256", ""),
            getattr(context, "platform", "android"),
            context.package_name or "",
            peer=peer,
            trace=trace,
            vdex=vdex,
        )
    payload = json.dumps(review, ensure_ascii=False, allow_nan=False, indent=2)
    if output is None:
        typer.echo(payload)
    else:
        try:
            with output.open("x", encoding="utf-8") as stream:
                stream.write(payload + "\n")
        except OSError as exc:
            typer.echo("专项结果写入失败，请指定可写的新文件。", err=True)
            raise typer.Exit(code=1) from exc
        typer.echo(
            f"专项核查 {review['status']}，候选 {len(review['targets'])} 项。结果已写入 {output}"
        )
    if review["status"] in ("failed", "unsupported"):
        raise typer.Exit(code=2)
    if strict and review["status"] == "partial":
        raise typer.Exit(code=3)
