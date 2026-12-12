"""CLI result summaries. Callers own exit codes, delivery and cleanup."""

from __future__ import annotations

import typer

from fxapk.core.report_delivery import ReportDelivery


def _print_auto_result(result: object) -> None:
    """打印 auto.run 的结构化结果：逐步状态 + 报告路径。"""
    if not isinstance(result, dict):
        typer.echo("一键全自动：返回值非预期格式，已忽略。")
        return
    typer.echo("")
    typer.echo("===== 步骤摘要 =====")
    raw_steps = result.get("steps")
    steps = raw_steps if isinstance(raw_steps, (list, tuple)) else ()
    if raw_steps is not None and not isinstance(raw_steps, (list, tuple)):
        typer.echo("步骤摘要：步骤列表格式非预期")
    _tags = {"done": "[OK]  ", "skipped": "[SKIP]", "error": "[ERR] ", "degraded": "[DEGRADED]"}
    for step in steps:
        if not isinstance(step, dict):
            continue
        status = str(step.get("status", "?"))
        name = str(step.get("name", "?"))
        detail = str(step.get("detail", ""))
        tag = _tags.get(status, "[?]   ")
        typer.echo(f"{tag} {name}{('：' + detail) if detail else ''}")

    if result.get("status") == "cancelled" and result.get("cancel_reason") != "closure_interrupted":
        typer.echo("后续步骤：未执行（已取消）")

    pkg = str(result.get("package_name") or "(未知)")
    out_dir = str(result.get("out_dir") or "")
    typer.echo("")
    typer.echo(f"包名：{pkg}  输出目录：{out_dir}")

    report_paths = result.get("report_paths")
    if report_paths is not None and (
        not isinstance(report_paths, (list, tuple))
        or any(not isinstance(path, str) for path in report_paths)
    ):
        typer.echo("报告路径列表格式非预期，不判断是否已写出。")
    elif report_paths:
        typer.echo(f"报告（{len(report_paths)}）：")
        for p in report_paths:
            typer.echo(f"  - {p}")
    else:
        typer.echo("未产出报告（详见步骤摘要）。")

    delivery = result.get("report_delivery")
    if isinstance(delivery, ReportDelivery):
        # A later successful write can coexist with an earlier mandatory write failure.
        failed = [fmt for fmt in ("json", "html") if fmt in delivery.requested and fmt in delivery.failed]
        if failed:
            typer.echo(f"报告写出：必需格式曾写出失败（{','.join(failed)}）")
        elif delivery.blocks_success():
            typer.echo("报告写出：未写出请求的报告")
        if "pdf" in delivery.skipped and "pdf" not in delivery.written:
            typer.echo("报告写出：可选 PDF 已跳过")
    elif delivery is not None:
        typer.echo("报告写出：回执格式非预期")

    closure = result.get("closure")
    if isinstance(closure, dict):
        typer.echo("")
        typer.echo(f"案件闭环：{closure.get('status', 'failed')}")
        gaps = closure.get("gaps")
        if isinstance(gaps, list) and gaps:
            typer.echo(f"未闭环项（{len(gaps)}）：")
            for gap in gaps[:6]:
                typer.echo(f"  - {gap}")


def _print_batch_result(result: object) -> None:
    """打印 batch.run_folder 的结构化汇总：计数行 + 逐个 [OK]/[ERR]/[SKIP]。"""
    if not isinstance(result, dict):
        typer.echo("批量分析：返回值非预期格式，已忽略。")
        return
    summary = result.get("summary") or {}
    typer.echo("")
    typer.echo("===== 批量汇总 =====")
    had = "有" if summary.get("had_device") else "无（仅静态）"
    typer.echo(
        f"共 {summary.get('total', 0)} 个 · 分析 {summary.get('analyzed', 0)}"
        f" · 跳过 {summary.get('skipped', 0)} · 失败 {summary.get('failed', 0)} · 设备：{had}"
    )
    clusters = result.get("clusters") or []
    if clusters:
        typer.echo(
            f"关联候选簇：{len(clusters)} 个（共享指纹召回，仅供人工复核；"
            "不能独立认定同一主体，也不会自动并案。详见 case_correlation.json）"
        )
        for c in clusters:
            if not isinstance(c, dict):
                continue
            members = c.get("members") or []
            shared = c.get("shared") or []
            kind_counts: dict[str, int] = {}
            for fingerprint in shared:
                if not isinstance(fingerprint, dict):
                    continue
                kind = str(fingerprint.get("kind") or "unknown")
                kind_counts[kind] = kind_counts.get(kind, 0) + 1
            kinds = "、".join(
                f"{kind}×{count}" for kind, count in sorted(kind_counts.items())[:3]
            ) or "未标注类型"
            typer.echo(
                f"  候选簇#{c.get('cluster_id')}：{len(members)} 个样本，"
                f"共享指纹类型：{kinds}（stdout 不输出原值）"
            )
    for item in result.get("analyzed") or []:
        if isinstance(item, dict):
            typer.echo(f"[OK]   {item.get('apk')} → {item.get('out_dir')}")
    for item in result.get("failed") or []:
        if isinstance(item, dict):
            typer.echo(f"[ERR]  {item.get('apk')}：{item.get('detail')}")
    for item in result.get("skipped") or []:
        if isinstance(item, dict):
            typer.echo(f"[SKIP] {item.get('apk')}（已分析过）")


def _print_doctor_result(result: object) -> None:
    """打印 doctor.run 的结构化结果：逐项 [OK]/[FAIL] + 缩进列出 fix_cmd。"""
    if not isinstance(result, dict):
        typer.echo("体检：返回值非预期格式，已忽略。")
        return
    items = result.get("items") or []
    typer.echo("")
    for item in items:
        if not isinstance(item, dict):
            continue
        ok = bool(item.get("ok"))
        name = str(item.get("name", "?"))
        detail = str(item.get("detail", ""))
        tag = "[OK]  " if ok else "[FAIL]"
        typer.echo(f"{tag} {name}{('：' + detail) if detail else ''}")
        if not ok:
            fix_cmd = item.get("fix_cmd") or []
            if isinstance(fix_cmd, list) and fix_cmd:
                typer.echo("       建议命令：")
                for cmd in fix_cmd:
                    typer.echo(f"         {cmd}")
    typer.echo("")
    if result.get("profile") == "device-only":
        state = "基础信息可读" if result.get("ok") else "基础信息不全"
        typer.echo(f"体检结论：{state}。未执行修复，不代表采集条件满足。")
        return
    overall = "全部关键项通过" if result.get("ok", False) else "存在未通过的关键项（详见上方 [FAIL]）"
    typer.echo(f"体检结论：{overall}")


def _echo_extra_dex_result(report: object) -> None:
    """加载完额外 DEX 后如实报数：发现几个、成功并入几个、失败几个。

    ★不能在加载前只报"发现 N 个并入分析"——脱壳 dump 的 DEX 成批不被 androguard 接受
    是常态（Android 10+ hidden-api flag），实测 33 个只成功 10 个，而读到的却是
    "33 个并入" + 分析器 error=0，等于把"没看见"说成"看过了"。
    """
    if not isinstance(report, dict) or not report:
        return
    requested = report.get("requested")
    loaded = report.get("loaded")
    failed = int(report.get("failed") or 0)
    if not failed:
        typer.echo(f"额外 DEX：{loaded} 个已并入静态分析")
        return
    by_error = report.get("failures_by_error")
    kinds = (
        "；".join(f"{k} ×{v}" for k, v in list(by_error.items())[:3])
        if isinstance(by_error, dict) and by_error
        else ""
    )
    typer.echo(
        f"额外 DEX：发现 {requested} 个，成功并入 {loaded} 个，失败 {failed} 个"
        + (f"（{kinds}）" if kinds else "")
    )
    typer.echo("       ★静态 DEX 面不完整，报告 visibility.dex 已标 partial")


def _print_dynamic_result(label: str, result: object) -> None:
    """打印 DynamicResult（dict 契约）摘要；容错非 dict 返回。"""
    if not isinstance(result, dict):
        typer.echo(f"{label}：返回值非预期格式，已忽略。")
        return
    status = result.get("status", "?")
    reason = result.get("reason", "")
    typer.echo(f"{label}：status={status}{('  ' + reason) if reason else ''}")
    for key, title in (("artifacts", "产物"), ("report_paths", "报告"), ("playbook", "操作步骤")):
        items = result.get(key) or []
        if items:
            typer.echo(f"  {title}（{len(items)}）：")
            for it in items:
                typer.echo(f"    - {it}")
