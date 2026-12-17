"""fxapk CLI（typer）。

analyze: load_apk → pipeline.run → report.html.render + report.json.dump，写到 out 目录，
并打印线索数量摘要。

report.html / report.json 由其它 agent 实现；报告写出在 ``fxapk.commands._shared``（与 analyze-web
共用），惰性导入它们，缺失时记 warning 并跳过对应格式，不影响其余流程。
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any

import click
import typer

from fxapk.core.redact import safe_exception_text
from fxapk.core import device
from fxapk.core.apk import ApkParseError
from fxapk.core.apk import _split_input, load_apk
from fxapk.core.models import (
    ANALYSIS_MODE_AUTHORIZED_ACTIVE,
    ANALYSIS_MODE_PASSIVE,
    ANALYSIS_MODES,
    ANALYSIS_STATUS_COMPLETE,
    DEFAULT_ANALYZE_ENRICH_MAX_TARGETS,
    DEFAULT_ANALYZE_STATIC_IP_MAX_TARGETS,
    MAX_ANALYZE_ENRICH_TARGETS,
    MAX_ANALYZE_STATIC_IP_TARGETS,
    AnalysisConfig,
    Report,
)
from fxapk.core.report_delivery import ReportDelivery, combine_deliveries
from fxapk.core.report_naming import report_base
from fxapk.core.evidence_archive import Compression

# analyze / analyze-web 共用的报告出口（re-export 保留 cli.<名> 属性面与 cli 命令的 patch 点）。
from fxapk.commands._shared import (
    _VALID_FORMATS as _VALID_FORMATS,
    _acquire_offline_single_run_lock as _acquire_offline_single_run_lock,
    _check_offline_single_run_out_dir as _check_offline_single_run_out_dir,
    _exit_if_report_delivery_failed as _exit_if_report_delivery_failed,
    _parse_formats as _parse_formats,
    _print_summary as _print_summary,
    _publish_offline_local_artifacts as _publish_offline_local_artifacts,
    _release_offline_single_run_lock as _release_offline_single_run_lock,
    _write_reports as _write_reports,
    _write_sha256_sidecar as _write_sha256_sidecar,
)
from fxapk.commands._result_display import (
    _echo_extra_dex_result,
    _print_auto_result,
    _print_batch_result,
    _print_doctor_result,
    _print_dynamic_result,
)

# 样本库 / 案件子命令已物理拆到 fxapk/commands/（纯搬移）；add_typer 留此处以引用主 app。
from fxapk.commands.corpus import corpus_app
from fxapk.commands.case import case_app, closure_exit_code
from fxapk.commands.enrich import enrich_app
from fxapk.commands.dex_query import dex_app
from fxapk.commands.jadx_query import jadx_app
from fxapk.commands.reanalysis_cli import recognize_app
from fxapk.commands.lead import lead_app
from fxapk.commands.web import analyze_web, capture_web
from fxapk.commands.web_supplement import supplement_web
from fxapk.commands.origin_check import origin_check
from fxapk.commands.probe_target import probe_target
from fxapk.commands.addressing_evaluate import addressing_evaluate
from fxapk.commands.evidence_review import evidence_review, intake_fetch, recover_runtime
from fxapk.commands.evidence_archive import app as evidence_archive_app

_ORIG_LOAD_APK = load_apk

META_WRITE_OWNER = "cli"
META_WRITE_CATEGORIES = {
    'config_probe_run': 'coverage',
    'config_probe_runs': 'coverage',
    'device_detected': 'coverage',
    'evidence_manifest': 'record',
    'hermes_analysis': 'coverage',
    'decode_provenance': 'coverage',
    # 以下三个都与 pipeline 里的同名键同类别——同一个键两处归类不一致会被契约测试挡下
    # （本就该挡：消费方按类别决定怎么读它）。
    'mode': 'signal',
    'online': 'signal',
    'remote_config_artifacts': 'signal',
    'repack_quarantine': 'signal',
    'sample_sha256': 'record',
    'visibility': 'signal',
}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)

logger = logging.getLogger(__name__)

_NETWORK_MODE_HELP = (
    "静态富化/在线核验网络模式：passive（默认，这些步骤不直连目标业务服务；"
    "会把目标标识提交给第三方数据源，"
    "DNS 查询可能被解析服务或权威 DNS 观察）| authorized-active（显式授权下才放行会向目标 / "
    "其基础设施发起请求的动作：下载样本引用的远程配置对象、Telegram getMe 在线核验等）。"
    "该选项不是设备网络沙箱；启用动态分析时，被启动 APK 自身的网络流量不受它阻断。"
)

app = typer.Typer(
    add_completion=False,
    help="涉诈 APK 调证分析 CLI：静态分析 + 端点/服务归属提取，产出调证线索清单。",
)
app.add_typer(corpus_app, name="corpus")
app.add_typer(case_app, name="case")
app.add_typer(enrich_app, name="enrich")
app.add_typer(dex_app, name="dex")
app.add_typer(jadx_app, name="jadx")
app.add_typer(lead_app, name="lead")
app.add_typer(recognize_app, name="recognize")
app.command("evidence-review")(evidence_review)
app.command("intake-fetch")(intake_fetch)
app.command("recover-runtime")(recover_runtime)
app.add_typer(evidence_archive_app, name="evidence")

# Optional command groups are discovered in main(), after core registration and
# only for the invocation that needs them. A missing or broken plugin must not
# prevent the core CLI from running.
_PLUGIN_CLI_STATUS: list[dict[str, str]] = []


def _core_command_names() -> set[str]:
    names = {group.name for group in app.registered_groups if group.name}
    for command in app.registered_commands:
        if command.name:
            names.add(command.name)
        elif command.callback is not None:
            names.add(command.callback.__name__.lower().replace("_", "-"))
    return names


def _register_plugins_for(argv: list[str]) -> None:
    """Load only the optional plugin(s) this argv can dispatch to."""
    global _PLUGIN_CLI_STATUS
    try:
        from fxapk.plugins.registry import (
            disabled_plugins_from_argv,
            plugins_for_argv,
            register_plugin_clis,
            set_cli_disabled_plugins,
        )

        names = plugins_for_argv(argv, _core_command_names())
        if names is not None and not names:
            _PLUGIN_CLI_STATUS = []
            return
        previous = set_cli_disabled_plugins(disabled_plugins_from_argv(argv))
        try:
            _PLUGIN_CLI_STATUS = register_plugin_clis(app, names)
        finally:
            set_cli_disabled_plugins(previous)
    except Exception:  # noqa: BLE001 - plugin failure stays optional
        logger.exception("[plugins] CLI registration failed")
        _PLUGIN_CLI_STATUS = []


@app.command(
    name="phase2",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True, "help_option_names": []},
    add_help_option=False,
)
def phase2_command(ctx: typer.Context) -> None:
    """已并入 ``fxapk case phase2`` 的别名。本版参数与退出码不变，下一版删除。"""
    from fxapk.commands.phase2 import main as phase2_main

    typer.echo(
        "fxapk phase2 已并入 fxapk case phase2，本版仍可用，下一版删除。",
        err=True,
    )
    raise typer.Exit(code=phase2_main(list(ctx.args) or ["--help"]))

# analyze-web 是**单个命令**（不是子命令组），故用 app.command() 注册而非 add_typer。
# 函数体在 commands/web.py（逻辑不堆进 cli.py）；它与 analyze 共用的 _write_reports 等出口
# 在 commands/_shared.py，两侧单向 import，web.py 不再反向依赖本模块。
app.command(name="analyze-web")(analyze_web)
app.command(name="capture-web")(capture_web)
app.command(name="origin-check")(origin_check)
app.command(name="probe-target")(probe_target)
app.command(name="addressing-evaluate")(addressing_evaluate)
app.command(name="supplement-web")(supplement_web)


def _warn_report_revision(payload: object) -> None:
    """把报告修订差异写到 stderr；不改报告、不改变调用方退出码。"""
    from fxapk.core.report_compat import report_revision_warnings

    report = payload if isinstance(payload, Mapping) else {}
    meta = report.get("meta")
    safe_meta = meta if isinstance(meta, Mapping) else {}
    for warning in report_revision_warnings(safe_meta):
        typer.echo(warning, err=True)


def _warn_report_path_revision(path: str) -> None:
    """尽力读取 ``--into`` 报告并告警；读失败留给既有合并边界处理。"""
    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file

    try:
        payload = load_json_file(Path(path), limit=REPORT_JSON_MAX_BYTES)
    except (OSError, ValueError, UnicodeError):
        return
    _warn_report_revision(payload)


def _echo_pretty_json(obj: object) -> None:
    """以与既有 CLI 逐字节一致的格式把 JSON 对象输出到 stdout。"""
    typer.echo(json.dumps(obj, ensure_ascii=False, indent=2))


def _version_callback(value: bool) -> None:
    if value:
        from fxapk import __version__

        typer.echo(f"fxapk {__version__}")
        raise typer.Exit()


def _version_verbose_callback(value: bool) -> None:
    """``--version-verbose``：报告实际导入的是哪份代码，被遮蔽时非零退出。

    ★为什么单列一个开关而不是只在 selfcheck 里报：在旧源码目录下跑 ``python -m fxapk.cli``
    时，当前目录的 fxapk 包会遮蔽已安装版本，报告里的 tool_version 写的是旧版号，
    而 ``--version`` 与 ``pip show`` 都显示新版——读报告的人无从察觉自己看的是旧版结果。
    这一项要能被脚本单独调用、且不一致时退出码非零，才挡得住批量流程里误用旧代码。
    """
    if not value:
        return
    from fxapk.selfcheck import build_version_component

    item = build_version_component()
    typer.echo(item["detail"].replace(" ", "\n"))
    if item["status"] != "ok":
        typer.echo("", err=True)
        typer.echo(f"★ {item['detail'].split('★')[-1]}", err=True)
        typer.echo(f"  {item['fix']}", err=True)
        raise typer.Exit(code=1)
    raise typer.Exit()


@app.callback()
def _main(
    ctx: typer.Context,
    version: bool = typer.Option(  # noqa: ARG001 - eager callback 内即退出，形参仅供 typer 注册
        False,
        "--version",
        help="显示版本号并退出。",
        callback=_version_callback,
        is_eager=True,
    ),
    version_verbose: bool = typer.Option(  # noqa: ARG001 - 同上
        False,
        "--version-verbose",
        help="显示版本 + 实际导入路径 + 分发位置 + git HEAD；版本被遮蔽时退出码 1。",
        callback=_version_verbose_callback,
        is_eager=True,
    ),
    disable_rea: bool = typer.Option(
        False,
        "--disable-rea",
        help="本次调用显式禁用 fxapk-rea 可选插件（不导入其运行时）。",
    ),
    disable_ebpf: bool = typer.Option(
        False,
        "--disable-ebpf",
        help="本次调用显式禁用 fxapk-ebpf 可选插件（不导入其运行时）。",
    ),
) -> None:
    """应用分析 CLI。"""
    if disable_rea or disable_ebpf:
        from fxapk.plugins.registry import get_cli_disabled_plugins, set_cli_disabled_plugins

        previous = get_cli_disabled_plugins()
        merged = set(previous)
        if disable_rea:
            merged.add("rea")
        if disable_ebpf:
            merged.add("ebpf")
        set_cli_disabled_plugins(merged)
        ctx.call_on_close(lambda: set_cli_disabled_plugins(previous))


def _adb_owned_at_start() -> bool:
    """命令**起手**判本次 adb server 是否归本进程收：起手时无 server 在跑 → 本次动态动作会起
    一个、归我们收（True）；起手时已有 server（外部 / 先前已在跑，可能仍要用于 pull）→ 不归我们、
    收尾不杀（False）。惰性 import、绝不抛（探测失败保守视作外部、不杀）。
    """
    try:
        from fxapk.core import tools

        return not tools.adb_server_running()
    except Exception:
        logger.exception("[cli] 判定 adb server 归属失败（保守：收尾不杀）")
        return False


def _cleanup_adb_quiet(owned: bool = True) -> None:
    """命令收尾：**仅当本次进程自起**的 adb server（owned=True）才收掉（惰性 import tools，绝不抛）。

    adb server 是 adb 全局单例：analyze 的设备探测、doctor/auto/capture 的动态动作都会经 adb 起
    一个常驻 server。GUI 分析走子进程，退出时若不收、adb.exe 残留下次重打 exe 被锁——故收尾要收。
    但 ★P0-5：``owned=False``（命令起手时已有外部 / 先前 server 在跑，可能仍要用于 pull）时**绝不杀**，
    避免误杀外部或仍在 pull 落盘 floor.pcap 的 adb。kill-server 幂等、仅在 adb 可用时执行。
    """
    if not owned:
        logger.info("[cli] adb server 起手时已存在（外部/先前），收尾不杀（避免误杀外部或正在 pull 的 adb）")
        return
    try:
        from fxapk.core import tools

        tools.kill_adb_server()
    except Exception:
        logger.exception("[cli] 收尾清理 adb server 失败（已忽略）")


def _resolve_out(out: str | None, apk: Path) -> str:
    """输出目录解析：显式 --out 原样用（相对则相对 cwd）；未给 --out 时默认落到 **APK 同目录**
    下的 ``out/``。

    动机：旧默认是相对当前工作目录的 ``"out"``——从哪个目录跑就把 out/ 建在哪、GUI/auto 下 cwd
    还不可预测，产物散落（"建在错的位置"）。默认跟着样本走最可预测。
    """
    if out is not None:
        return out
    return str(apk.resolve().parent / "out")


def _resolve_out_cwd(out: str | None) -> str:
    """无样本文件命令（capture）的输出目录解析：统一绝对化到 **当前工作目录** 基准。

    动机：capture 只有包名、没有样本文件路径，无法像 analyze/unpack 那样落到「样本同目录」。
    旧默认是相对 cwd 的裸字符串 ``"out"``——从哪跑就散在哪、GUI/auto 下 cwd 不可预测。这里把
    未给 / 相对的 out 都解析成绝对路径（口径确定、可预测），与 analyze/unpack「产物落点确定」
    的精神一致，只是基准是 cwd（capture 无样本可依）。
    """
    return str((Path(out) if out else Path("out")).resolve())


def _raise_exit_for_status(status: object) -> None:
    """按 DynamicResult 的 status 决定命令退出码：

    - ``done`` → 不抛，进程退出码 0；
    - ``error`` → 1（执行出错，也用于非 dict、缺 status、空值和未知 status）；
    - ``skipped`` → 2（缺前置，没跑起来）；
    - ``degraded`` → 3（跑完但无可用证据）。

    只有已定义的 ``done`` 算成功。人工取消不走这里，``auto`` 用退出码 130。
    """
    from fxapk.dynamic import STATUS_DEGRADED, STATUS_DONE, STATUS_ERROR, STATUS_SKIPPED

    if status == STATUS_DONE:
        return
    if status == STATUS_ERROR:
        raise typer.Exit(code=1)
    if status == STATUS_SKIPPED:
        raise typer.Exit(code=2)
    if status == STATUS_DEGRADED:
        raise typer.Exit(code=3)
    raise typer.Exit(code=1)


def _strict_exit_code(report: Report) -> int | None:
    """analyze --strict 的退出码判定（与 capture 的 _raise_exit_for_status 是不同命令、各自命名空间）：

    - 关键分析器失败（report.critical_failures 非空）→ 4（报告核心不可信）；
    - 其它不完整（analysis_status != complete，即 partial/failed）→ 3；
    - 完整 → None（调用方退 0）。

    纯函数，便于单测；analyze 仅在 --strict 时消费其结果。
    """
    if report.critical_failures:
        return 4
    if report.analysis_status != ANALYSIS_STATUS_COMPLETE:
        return 3
    return None


def _validate_mode(mode: str) -> None:
    """校验 --mode 值合法（analyze / auto / batch 共用）；非法值 → typer.Exit(2)。"""
    if mode not in ANALYSIS_MODES:
        typer.echo(
            f"错误：--mode 只能是 {' | '.join(ANALYSIS_MODES)}（收到 {mode!r}）", err=True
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


@app.command()
def analyze(
    apk: Path = typer.Argument(
        ...,
        exists=True,
        readable=True,
        help="待分析的样本路径：Android（.apk/.xapk/.apks/拆分目录）、iOS（.ipa/.app/Mach-O/.mobileconfig/.mobileprovision）或 Windows（.exe/.dll/.msi/便携 .zip/目录）。",
    ),
    online: bool = typer.Option(
        True,
        "--online/--offline",
        help="是否联网富化归属信息（WHOIS/ICP/ASN）。",
    ),
    out: str | None = typer.Option(None, "--out", help="报告输出目录（默认：样本同目录下的 out/）。"),
    fmt: str = typer.Option(
        "html,json",
        "--fmt",
        help="输出格式，逗号分隔：html,json,pdf。pdf 需本机有 Chrome/Edge/Chromium（无头打印）。",
    ),
    extra_dex: str = typer.Option(
        "",
        "--extra-dex",
        help="额外 DEX（脱壳 dump 的 .dex 文件或含 .dex 的目录），逗号分隔；并入静态分析。",
    ),
    jadx_cache_root: str | None = typer.Option(
        None,
        "--jadx-cache-root",
        help=(
            "jadx 持久索引 cache 目录（opt-in）。给定后 jadx 增强器在反编译产物上"
            "构建/复用内容寻址索引（一次索引、多次廉价定向查询）；索引失败不影响分析本身。"
        ),
    ),
    jadx_baseline_index: str | None = typer.Option(
        None,
        "--jadx-baseline-index",
        help=(
            "调用方断言为官方参照的 jadx 索引 key（64 位小写 hex；须同时给"
            " --jadx-cache-root）。产出 meta.jadx_ownership_summary 结构对比摘要——"
            "仅结构匹配、非鉴真，不影响任何 verdict。"
        ),
    ),
    dynamic: bool = typer.Option(
        False,
        "--dynamic",
        help="静态分析后，若探测到在线设备则自动执行真机 unpack + capture（需设备/工具）。",
    ),
    mode: str = typer.Option(
        ANALYSIS_MODE_PASSIVE,
        "--mode",
        help=_NETWORK_MODE_HELP,
    ),
    enrich_max_targets: int = typer.Option(
        DEFAULT_ANALYZE_ENRICH_MAX_TARGETS,
        "--enrich-max-targets",
        min=1,
        max=MAX_ANALYZE_ENRICH_TARGETS,
        help=(
            "普通 analyze 单轮联网富化候选总数硬门；超过时本轮零联网，"
            "先审阅报告 meta.enrichment_plan。"
        ),
    ),
    enrich_static_ip_max_targets: int = typer.Option(
        DEFAULT_ANALYZE_STATIC_IP_MAX_TARGETS,
        "--enrich-static-ip-max-targets",
        min=1,
        max=MAX_ANALYZE_STATIC_IP_TARGETS,
        help="普通 analyze 单轮纯静态 IP 候选子上限；超过时本轮零联网。",
    ),
    enrichment_dry_run: bool = typer.Option(
        False,
        "--enrichment-dry-run",
        help="只生成联网富化计划和预计供应商调用量，不调用任何富化源。",
    ),
    deep_enrich: bool | None = typer.Option(
        None,
        "--deep-enrich/--no-deep-enrich",
        help="是否启用深度富化源（case_close_only 适配器）；默认在 authorized-active 或配置显式深度富化 Key 时自动启用。",
    ),
    web_supplement: str | None = typer.Option(
        None,
        "--web-supplement",
        help="本地网页补采配置 JSON。mode=auto 时由 fxapk 选择插件并解析；实时 CDP 必须由该配置显式 authorized=true。",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help=(
            "严格模式：分析不完整时非零退出（关键分析器失败=退出码 4，其它分析器报错=3）。"
            "默认关（尽力而为、退出码 0），适合 CI / 批量 / Agent 判定。"
        ),
    ),
    flutter: str = typer.Option("auto", "--flutter", help="Flutter AOT: auto, off, required. Uses prepared local tools only."),
    flutter_toolchain: str | None = typer.Option(None, "--flutter-toolchain", help="Local Flutter toolchain JSON."),
    flutter_timeout: int = typer.Option(300, "--flutter-timeout", min=1, max=1800),
    hermes: Annotated[
        str,
        typer.Option(
            "--hermes",
            help="Offline static Hermes bytecode (.hbc) inspection: auto, off, required (runs in isolated offline subprocess; cannot combine explicitly with --dynamic).",
        ),
    ] = "auto",
    with_offline_artifacts: Annotated[
        bool,
        typer.Option(
            "--with-offline-artifacts",
            help=(
                "在纯离线静态分析成功后，以独占不覆盖方式额外写出 digest.json、"
                "provider-plan.json 及合格调证文书草稿（须配合 --offline 且不得启用 --dynamic）。"
            ),
        ),
    ] = False,
    no_companion: Annotated[
        bool,
        typer.Option(
            "--no-companion",
            help=(
                "禁用纯离线静态分析默认自动写出的伴生辅助产物（digest.json、"
                "provider-plan.json 及合格调证文书草稿），保留传统单报告写出与覆盖语义。"
                "与 --with-offline-artifacts 互斥。"
            ),
        ),
    ] = False,
    typer_ctx: typer.Context = None,  # type: ignore[assignment]
) -> None:
    """分析一个样本（Android / iOS / Windows）并产出报告。"""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if with_offline_artifacts and no_companion:
        typer.echo(
            "错误：--with-offline-artifacts 与 --no-companion 互斥，不能同时指定。",
            err=True,
        )
        raise typer.Exit(code=2)

    if with_offline_artifacts and (online or dynamic):
        typer.echo(
            "错误：--with-offline-artifacts 仅支持纯离线静态分析（须配合 --offline 且不得启用 --dynamic）。",
            err=True,
        )
        raise typer.Exit(code=2)

    if hermes not in {"auto", "off", "required"}:
        raise typer.BadParameter("--hermes must be auto, off or required")
    param_source = (
        typer_ctx.get_parameter_source("hermes")
        if typer_ctx is not None
        else None
    )
    hermes_explicit = getattr(param_source, "name", "") in {"COMMANDLINE", "ENVIRONMENT"}
    if dynamic and (hermes == "required" or (hermes != "off" and hermes_explicit)):
        typer.echo(
            "错误：--hermes 仅支持纯静态分析（不得与 --dynamic 同时启用）。",
            err=True,
        )
        raise typer.Exit(code=2)
    effective_hermes = "off" if dynamic else hermes

    if dynamic:
        _require_single_apk(apk)
    _adb_owned: bool | None = None
    offline_out_lock: Path | None = None
    try:
        formats = _parse_formats(fmt)
        _validate_mode(mode)
        if flutter not in {"auto", "off", "required"}:
            raise typer.BadParameter("--flutter must be auto, off or required")
        out = _resolve_out(out, apk)  # 未给 --out → 默认落到 APK 同目录下的 out/
        from fxapk.core.web_supplement_runtime import static_web_arguments

        static_web, _static_request = static_web_arguments(web_supplement, None)
        config = AnalysisConfig(
            online=online,
            out_dir=out,
            formats=formats,
            mode=mode,
            enrich_max_targets=enrich_max_targets,
            enrich_static_ip_max_targets=enrich_static_ip_max_targets,
            enrichment_dry_run=enrichment_dry_run,
            deep_enrich=deep_enrich,
            web_supplement=static_web,
            flutter=flutter,
            flutter_toolchain=flutter_toolchain,
            flutter_timeout=flutter_timeout,
            hermes=effective_hermes,
        )

        extra_dex_files = _resolve_extra_dex(extra_dex)
        if extra_dex_files:
            typer.echo(f"额外 DEX：发现 {len(extra_dex_files)} 个，加载中 ...")

        typer.echo(f"加载：{apk}")
        from fxapk.core import apk as _apk_mod

        if load_apk is not _ORIG_LOAD_APK:
            _sample_loader = load_apk
        elif _apk_mod.load_apk is not _ORIG_LOAD_APK:
            _sample_loader = _apk_mod.load_apk
        else:
            _sample_loader = _apk_mod.load_sample
        try:
            ctx = _sample_loader(
                str(apk), config, extra_dex=extra_dex_files or None,
                jadx_cache_root=jadx_cache_root,
                jadx_baseline_index=jadx_baseline_index,
            )
        except ApkParseError as exc:
            from fxapk.core.sample_loader import SampleBackendUnavailableError

            if exc.parser_receipt is not None:
                sidecar = Path(out) / f"{apk.stem}.parser-failure.json"
                from fxapk.core.atomic import atomic_write_text

                failure = {
                    "status": "failed",
                    "blocked_claims": exc.parser_receipt.get(
                        "blocked_claims", ["parser_derived_observations"]
                    ),
                    "reason": exc.parser_receipt.get("reason", "parser_worker_failed"),
                    "parser_execution": exc.parser_receipt,
                }
                atomic_write_text(
                    sidecar,
                    json.dumps(
                        failure, ensure_ascii=False, allow_nan=False, indent=2
                    ) + "\n",
                )
                typer.echo(f"解析器失败回执：{sidecar}", err=True)
            if isinstance(exc, SampleBackendUnavailableError):
                typer.echo(
                    f"错误：检测到样本类型 {exc.sample_kind}，当前版本尚未启用对应解析后端。",
                    err=True,
                )
            else:
                typer.echo(f"错误：样本解析失败：{apk}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=2) from exc

        raw_ctx_platform = getattr(ctx, "platform", "android")
        ctx_platform = (
            (raw_ctx_platform.strip().lower() if isinstance(raw_ctx_platform, str) else "")
            or "android"
        )
        if ctx_platform != "android" and (
            dynamic or bool(extra_dex.strip()) or jadx_cache_root or jadx_baseline_index
        ):
            typer.echo("错误：--dynamic、--extra-dex 与 JADX 选项仅支持 Android APK 样本。", err=True)
            raise typer.Exit(code=2)

        # Only the accepted snapshot can authorize device probing. The path's
        # kind at the early CLI check need not match what the parser accepted.
        main_dex_rep = getattr(ctx, "main_dex_report", None) or {}
        split_receipt = main_dex_rep.get("split_bundle")
        dir_receipt = main_dex_rep.get("directory_bundle")
        split_input = split_receipt is not None
        dir_bundle_input = isinstance(dir_receipt, dict) and dir_receipt.get("input_kind") == "directory"
        if (split_input or dir_bundle_input) and dynamic:
            typer.echo(_SINGLE_APK_REQUIRED, err=True)
            raise typer.Exit(code=2)
        # adb_path() blocks commands, but the ownership check itself opens a socket.
        probe_device = (
            ctx_platform == "android"
            and not split_input
            and not dir_bundle_input
            and os.environ.get("FXAPK_NO_DEVICE_PROBE") != "1"
        )
        if probe_device:
            _adb_owned = _adb_owned_at_start()

        # ★加载**之后**才报数：脱壳 dump 的 DEX 成批不被 androguard 接受是常态，
        #   在加载前写"N 个并入"等于替结果打包票。实测 33 个只成功 10 个。
        _echo_extra_dex_result(getattr(ctx, "extra_dex_report", None))

        if ctx_platform == "android":
            typer.echo(f"包名：{ctx.package_name or '(未知)'}  联网富化：{'是' if online else '否'}")
        else:
            typer.echo(
                f"平台：{ctx_platform}  标识：{ctx.package_name or '(未知)'}  联网富化：{'是' if online else '否'}"
            )
        typer.echo("运行分析流水线 ...")
        # 启动提速：pipeline（→registry）延迟到真正分析时才 import；--version/doctor/gui
        # 等不分析的命令不再付这份导入开销。
        from fxapk.core import pipeline

        # ApkContext 用 @cached_property 暴露 package_name/manifest_xml，运行期满足
        # AnalysisContext 协议（324 测试+真机已证）；pyright 对 cached_property→property
        # 的协议匹配有已知局限，故此处显式忽略。
        report = pipeline.run(ctx, config)  # type: ignore[arg-type]

        # 把真实联网状态落到 meta：merge 生成运行时线索时据此决定 online 分级标注，
        # 离线扫描（--no-online）下运行时端点才不会被默认 online=True 当成已联网核实
        # （否则拿不到静态侧"离线扫描，归属未查询"标注，偏乐观、轻微假成功）。
        report.meta["online"] = config.online

        # 取证完整性背书：检材指纹（多算法 + 分析环境）落 meta["evidence_manifest"]，
        # 并把 sha256 提到顶层快捷键 meta["sample_sha256"]（CSV 导出 / 关联候选聚类已预留引用）。
        # 纯函数容错、绝不抛；外层仍包 try 兜底任何意外，失败只 logging 不炸 analyze。
        input_identity_changed = False
        decode_identity_verified = False
        try:
            from fxapk import __version__
            from fxapk.core.integrity import sample_fingerprint

            snapshot_sha256 = getattr(ctx, "sample_sha256", "")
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
                report.analysis_status = "failed"
                report.completeness = 0.0
            report.meta["evidence_manifest"] = manifest
            report.meta["sample_sha256"] = manifest.get("sha256", "")
            decode_identity_verified = (
                not is_closed_directory
                and isinstance(snapshot_sha256, str)
                and len(snapshot_sha256) == 64
                and all(c in "0123456789abcdef" for c in snapshot_sha256)
                and manifest.get("sha256") == snapshot_sha256
                and not input_identity_changed
            )
        except Exception:
            logger.exception("[cli] 写入取证完整性元数据失败（已忽略，不影响报告产出）")

        stage_status = report.meta.get("stage_status")
        hermes_ran_in_pipeline = isinstance(stage_status, list) and any(
            isinstance(row, dict) and row.get("name") == "hermes" for row in stage_status
        )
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
            from fxapk.core.hermes_analysis import probe_hermes_candidates

            if input_identity_changed:
                if "hermes_analysis" in report.meta or hermes_explicit:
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

        # 设备探测：有在线设备则提示并写入 meta，便于报告/后续动态补全感知。
        device_detected = probe_device and device.has_device()
        if device_detected:
            report.meta["device_detected"] = True
            typer.echo("检测到在线 adb 设备：可用 --dynamic 做真机脱壳/抓包补全静态盲区。")

        # 报告文件名 base：用 APK 文件名去后缀（清理非法字符），空/异常回退包名再回退 report。
        base = report_base(str(apk), ctx.package_name or "")

        out_dir = Path(out)
        default_offline_companion = (
            not dynamic
            and mode == ANALYSIS_MODE_PASSIVE
            and "json" in formats
            and not no_companion
        )
        offline_single_run = with_offline_artifacts or default_offline_companion
        if offline_single_run:
            conflict_msg = _check_offline_single_run_out_dir(out_dir, formats, base)
            if conflict_msg is not None:
                typer.echo(conflict_msg, err=True)
                raise typer.Exit(code=2)
            offline_out_lock, lock_error = _acquire_offline_single_run_lock(out_dir)
            if lock_error is not None:
                typer.echo(lock_error, err=True)
                raise typer.Exit(code=2)
            conflict_msg = _check_offline_single_run_out_dir(out_dir, formats, base)
            if conflict_msg is not None:
                typer.echo(conflict_msg, err=True)
                raise typer.Exit(code=2)
        else:
            out_dir.mkdir(parents=True, exist_ok=True)
        if not (dynamic and device_detected):
            from fxapk.core.web_supplement_runtime import route_stripped_cdp

            route_stripped_cdp(
                report, web_supplement, None,
                dynamic=dynamic, device=device_detected, observer_started=False,
            )
        # ★动态运行的覆盖守卫必须在第一次写报告之前生效：_write_reports 会把
        #   <base>.json 原子替换落盘——若它与 runtime_report.json 是同一文件，静态写出
        #   这一步就已经把先前抓包原始字节的目录项顶掉，事后再拒抓包也救不回原始产物。
        #   纯静态运行（无 --dynamic / 无设备）没有 capture 要跑，行为不变。
        dynamic_blocked = dynamic and device_detected and _report_aliases_runtime_artifact(
            out, formats, base
        )
        if dynamic_blocked:
            # 动态运行在此拒绝：不写任何报告、不进动态段。静态报告重跑即可再生，
            # 而目录里既有的抓包原始字节是不可再生证据。exit 2：配置/输入错误。
            typer.echo(
                f"报告文件 {base}.json 与抓包原始产物 runtime_report.json 是同一个文件"
                "（同名，或输出目录不区分大小写，或是硬链接/符号链接），跳过抓包以免互相覆盖；"
                "请把 APK 改成别的文件名，或用 --out 换一个输出目录后重跑。"
            )
            raise typer.Exit(code=2)
        accepted_json_sink: list[tuple[dict[str, object], bytes]] = []
        if offline_single_run:
            deliveries: list[object] = [
                _write_reports(
                    report,
                    out_dir,
                    formats,
                    base,
                    exclusive=True,
                    accepted_json_sink=accepted_json_sink,
                )
            ]
        else:
            deliveries = [_write_reports(report, out_dir, formats, base)]

        _print_summary(report)

        if input_identity_changed:
            _exit_if_report_delivery_failed(combine_deliveries(deliveries))
            typer.echo("APK changed after parsing; retained the snapshot-bound report.", err=True)
            raise typer.Exit(code=4)

        # --dynamic：静态完成后，若有设备则自动 unpack + capture（实现由 dynamic 模块 agent 完成）。
        if dynamic:
            if not probe_device:
                typer.echo("已禁用设备探测（FXAPK_NO_DEVICE_PROBE=1），跳过 --dynamic。")
            elif not device_detected:
                typer.echo("未检测到在线设备，跳过 --dynamic（动态脱壳/抓包需真机）。")
            else:
                # base 透传：merge 重渲必须用与静态写出同一 base，否则静态写 <apk>.* 而
                # 重渲写 report.* 产两套报告。
                _run_dynamic_after_static(
                    str(apk), ctx.package_name or "", out, report, formats, base,
                    web_supplement=web_supplement,
                    delivery_sink=deliveries,
                )

        combined_delivery = combine_deliveries(deliveries)
        _exit_if_report_delivery_failed(combined_delivery)

        if flutter == "required":
            flutter_meta = report.meta.get("flutter_analysis")
            flutter_rows = [
                row
                for row in (report.analyzer_status or [])
                if isinstance(row, dict) and row.get("name") == "flutter"
            ]
            aot_static = flutter_meta.get("aot_static") if isinstance(flutter_meta, dict) else None
            flutter_ok = (
                isinstance(flutter_meta, dict)
                and flutter_meta.get("status") == "ok"
                and flutter_meta.get("admitted") is not False
                and flutter_meta.get("mode") != "aot_static_only"
                and not (isinstance(aot_static, dict) and aot_static.get("status") != "ok")
                and bool(flutter_rows)
                and all(row.get("status") == "ran" for row in flutter_rows)
            )
            if not flutter_ok:
                typer.echo("Flutter analysis incomplete; retained other analysis results.", err=True)
                raise typer.Exit(code=4)

        if effective_hermes == "required" and report.meta.get("hermes_analysis", {}).get("status") != "ok":
            typer.echo("Hermes analysis incomplete; retained other analysis results.", err=True)
            raise typer.Exit(code=4)

        # --strict：所有工作（写报告 / 入账 / 动态）完成后，据完整度决定退出码，供 CI / Agent 判定。
        # 非严格默认退 0（尽力而为，向后兼容）。退出穿过 finally 正常收尾（与 capture 同范式）。
        if strict:
            code = _strict_exit_code(report)
            if code is not None:
                typer.echo(
                    f"[strict] 分析不完整：status={report.analysis_status}"
                    f"，completeness={report.completeness}"
                    f"，critical_failures={report.critical_failures}",
                    err=True,
                )
                raise typer.Exit(code=code)

        if offline_single_run:
            accepted_payload: dict[str, object] | None = None
            accepted_bytes: bytes | None = None
            if accepted_json_sink:
                accepted_payload, accepted_bytes = accepted_json_sink[-1]
            if not _publish_offline_local_artifacts(
                report,
                out_dir,
                accepted_report_dict=accepted_payload,
                accepted_report_bytes=accepted_bytes,
            ):
                typer.echo("离线单次运行产物写出未全部完成，未声明完整成功。", err=True)
                raise typer.Exit(code=1)
    finally:
        if offline_out_lock is not None:
            _release_offline_single_run_lock(offline_out_lock)
        if _adb_owned is not None:
            _cleanup_adb_quiet(_adb_owned)


def _report_dict_for(path: Path, *, online: bool) -> dict:
    """把 diff 的一个参数解析成 report dict：``.json`` → 直接读；否则当 APK → 现分析成报告 dict。

    JSON 读取 / APK 解析失败 → 友好报错 + 非零退出（3=坏输入 JSON，2=APK 解析失败），不打 traceback。
    """
    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file

    if path.suffix.lower() == ".json" and not path.is_dir():
        try:
            # parse_constant：把 NaN/Infinity（json.loads 默认接受、但非 RFC-8259 合法）归一化为
            # None，保证 diff/jsonl 后续 dumps 出的每行都是严格合法 JSON（jq / JSON.parse 不炸）。
            data = load_json_file(
                path, limit=REPORT_JSON_MAX_BYTES, parse_constant=lambda _c: None
            )
        except Exception as exc:  # noqa: BLE001 — 坏 JSON → 友好报错而非 traceback
            typer.echo(f"错误：无法读取报告 JSON：{path}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=3) from exc
        if not isinstance(data, dict):
            typer.echo(f"错误：报告 JSON 顶层必须是对象：{path}", err=True)
            raise typer.Exit(code=3)
        return data

    # 非 .json → 当 APK 现分析（离线默认：diff 通常不需联网富化，也让结果确定/快）。
    from fxapk.core import pipeline
    from fxapk.report import json as report_json

    config = AnalysisConfig(online=online, out_dir=str(path.parent), formats=[])
    try:
        ctx = load_apk(str(path), config)
    except ApkParseError as exc:
        typer.echo(f"错误：APK 解析失败：{path}（{safe_exception_text(exc)}）", err=True)
        raise typer.Exit(code=2) from exc
    report = pipeline.run(ctx, config)  # type: ignore[arg-type]
    data = report_json.to_dict(report)
    # Use the parser's identity, not a second read of a mutable operand path.
    meta = data.get("meta")
    if isinstance(meta, dict):
        digest = getattr(ctx, "sample_sha256", "")
        if digest:
            meta["sample_sha256"] = digest
    return data


@app.command()
def diff(
    old: Path = typer.Argument(..., exists=True, help="旧版：report.json 或 APK。"),
    new: Path = typer.Argument(..., exists=True, help="新版：report.json 或 APK。"),
    online: bool = typer.Option(
        False,
        "--online/--offline",
        help="参数是 APK 时是否联网富化（默认离线：diff 通常只看结构变化、更快更确定）。",
    ),
    report_details: bool = typer.Option(
        False, "--report-details", help="额外输出 SDK 声明、分析失败/跳过和 Java 覆盖提示。",
    ),
    jadx_cache_root: Path | None = typer.Option(
        None,
        "--jadx-cache-root",
        help="jadx 持久索引 cache 目录；启用结构 diff 时三参数必须齐备。",
    ),
    jadx_index_old: str | None = typer.Option(
        None,
        "--jadx-index-old",
        help="旧版 jadx 索引 key（64 位小写 hex）。",
    ),
    jadx_index_new: str | None = typer.Option(
        None,
        "--jadx-index-new",
        help="新版 jadx 索引 key（64 位小写 hex）。",
    ),
) -> None:
    """对比两份分析结果，输出**调证增量**的稳定 JSON：新增 / 删除的线索、端点、发现，加身份 /
    加固 / 分类变化。每个参数可是 report.json（直接读）或 APK（现分析）——适合追踪同一 App 跨版本
    新增了哪些支付通道 / 钱包 / 后台入口、加固是否升级、SDK 是否变了。

    提供任一 jadx 索引参数即启用**结构 diff 分支**：三参数必须齐备，且两个操作数必须都是
    report.json——结构分支绝不现分析 APK（技术上为真，不是措辞上为真）；索引加载失败只让
    ``structure_diff`` 段变 unavailable，报告级 diff 照常（fail-open）。

    ★★**本命令不脱敏，原样输出**：新增 / 删除的线索条目整条带出来，配对键本身就含 ``value``。
      与 ``jsonl`` 同理，它不受 ``digest`` 默认脱敏的保护。
    """
    import hashlib as _hashlib
    import re as _re

    from fxapk.core.redact import warn_unredacted_agent_output

    # 全部结构参数校验在读操作数**之前**：index 组合下 APK 不能进入 _report_dict_for
    # 的分析分支，key 也不能在语法不合法时触碰文件系统。
    index_args = (jadx_cache_root, jadx_index_old, jadx_index_new)
    has_any_index_arg = any(value is not None for value in index_args)
    if has_any_index_arg and not all(value is not None for value in index_args):
        typer.echo(
            "错误：--jadx-cache-root、--jadx-index-old、--jadx-index-new 必须同时提供。",
            err=True,
        )
        raise typer.Exit(code=2)
    if has_any_index_arg:
        if any(path.suffix.lower() != ".json" or path.is_dir() for path in (old, new)):
            typer.echo(
                "错误：提供 jadx 索引参数时，两个操作数必须是 report.json。", err=True
            )
            raise typer.Exit(code=2)
        key_pattern = _re.compile(r"^[0-9a-f]{64}$")
        assert isinstance(jadx_index_old, str) and isinstance(jadx_index_new, str)
        if not key_pattern.fullmatch(jadx_index_old):
            typer.echo("错误：--jadx-index-old 必须是 64 位小写十六进制 key。", err=True)
            raise typer.Exit(code=2)
        if not key_pattern.fullmatch(jadx_index_new):
            typer.echo("错误：--jadx-index-new 必须是 64 位小写十六进制 key。", err=True)
            raise typer.Exit(code=2)

    warn_unredacted_agent_output("diff")

    from fxapk.core.diff import diff_reports, report_package_identity

    old_dict = _report_dict_for(old, online=online)
    new_dict = _report_dict_for(new, online=online)
    output = diff_reports(old_dict, new_dict)
    old_identity = report_package_identity(old_dict)
    new_identity = report_package_identity(new_dict)
    identity_states = (old_identity.state, new_identity.state)
    if "conflict" in identity_states:
        typer.echo(
            "⚠ 报告的应用包名记录冲突。差异仅代表报告内容，不能当作同一应用的版本变化。",
            err=True,
        )
    elif "invalid" in identity_states and (old_identity.has_valid_alias or new_identity.has_valid_alias):
        typer.echo(
            "⚠ 报告的应用包名记录不可用。差异仅代表报告内容，不能当作同一应用的版本变化。",
            err=True,
        )
    elif old_identity.name is not None and new_identity.name is not None and old_identity.name != new_identity.name:
        typer.echo(
            "⚠ 两份报告记录的应用包名不同。差异仅代表报告内容，不能当作同一应用的版本变化。",
            err=True,
        )
    if report_details:
        from fxapk.core.visibility import java_coverage_observation

        output["coverage_observations"] = {"java": {
            "old": java_coverage_observation(old_dict),
            "new": java_coverage_observation(new_dict),
        }}
    else:
        output.pop("manifest_declarations")
        output.pop("analysis_notes")

    if has_any_index_arg:
        assert isinstance(jadx_cache_root, Path)
        assert isinstance(jadx_index_old, str) and isinstance(jadx_index_new, str)

        from fxapk.core.jadx_index import (
            CacheMiss,
            CacheUnavailable,
            JadxIndexError,
            JadxIndexStore,
            LoadedIndex,
        )
        from fxapk.core.jadx_structure_diff import diff_index_structure
        from fxapk.core.structure_diff_report import project_structure_diff

        class _IndexUnavailable(Exception):
            """内部控制流异常；异常文本绝不直接进 JSON。"""

            def __init__(self, reason: str) -> None:
                super().__init__(reason)
                self.reason = reason

        def _stable_reason(value: object) -> str:
            """把缓存/异常原因收敛为不泄露路径与异常文本的稳定 code。"""
            if not isinstance(value, str):
                return "index_unavailable"
            lowered = value.lower()
            if _re.fullmatch(r"[a-z][a-z0-9_]{0,63}", lowered):
                return lowered
            return "index_unavailable"

        def _manifest_digest(index_key: str) -> str:
            """读 cache 内 canonical manifest 字节算 digest（cache root 是信任边界，
            不是真实性证据——输出只带 digest，绝不带路径或"官方"语义）。"""
            from fxapk.core.json_io import SMALL_JSON_MAX_BYTES, read_bytes_bounded

            manifest_path = jadx_cache_root / index_key / "manifest.json"
            manifest_bytes = read_bytes_bounded(manifest_path, SMALL_JSON_MAX_BYTES)
            return "sha256:" + _hashlib.sha256(manifest_bytes).hexdigest()

        def _load_one(index_key: str) -> LoadedIndex:
            store = JadxIndexStore(jadx_cache_root)
            loaded = store.load_index(index_key)
            if isinstance(loaded, (CacheMiss, CacheUnavailable)):
                raise _IndexUnavailable(_stable_reason(loaded.reason))
            if not isinstance(loaded, LoadedIndex):
                raise _IndexUnavailable("index_unavailable")
            return loaded

        structure_section: dict[str, object]
        try:
            old_index = _load_one(jadx_index_old)
            new_index = _load_one(jadx_index_new)
            old_manifest_digest = _manifest_digest(jadx_index_old)
            new_manifest_digest = _manifest_digest(jadx_index_new)
            structural_diff = diff_index_structure(old_index, new_index)
            structure_section = project_structure_diff(
                structural_diff,
                left_index_key=jadx_index_old,
                right_index_key=jadx_index_new,
                left_manifest_digest=old_manifest_digest,
                right_manifest_digest=new_manifest_digest,
            )
        except _IndexUnavailable as exc:
            structure_section = {"status": "unavailable", "reason": exc.reason}
        except JadxIndexError as exc:
            structure_section = {
                "status": "unavailable",
                "reason": _stable_reason(exc.code),
            }
        except Exception:  # noqa: BLE001 — 结构索引失败必须 fail-open
            logger.exception("[diff] 结构 diff 分支异常（fail-open）")
            structure_section = {"status": "unavailable", "reason": "index_unavailable"}
        output["structure_diff"] = structure_section

    _echo_pretty_json(output)


@app.command()
def jsonl(
    report: Path = typer.Argument(..., exists=True, dir_okay=False, help="report.json 路径。"),
) -> None:
    """把 report.json 摊成 **JSONL 事件流**（每行一个 JSON：1 条 meta 头 + 每条线索 / 发现一个事件），
    供 AI agent / 脚本逐条流式消费——据 finding 的 confidence/kind/analyzer 加权、逐条串案、生成文书，
    无需先解析整份嵌套报告。坏 JSON → 退出码 3。

    ★★**本命令不脱敏，原样输出**——包括钱包私钥 / 助记词、后端凭据、个人隐私数据。
      它与 ``digest`` 同样面向 agent 消费，但**不受 ``digest`` 的默认脱敏保护**：那个开关只作用
      在 ``digest`` 一条路径上，本命令走的是 :mod:`fxapk.core.jsonl` 的另一条。要把内容交给
      第三方服务，请改用 ``fxapk digest``（默认已脱敏）。给本命令补脱敏选项是待办。
    """
    from fxapk.core.redact import warn_unredacted_agent_output

    warn_unredacted_agent_output("jsonl")
    import json as _json

    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file
    from fxapk.core.jsonl import report_to_events

    try:
        # parse_constant：NaN/Infinity → None，保证每行输出严格合法 JSON（见 _report_dict_for）。
        data = load_json_file(
            report, limit=REPORT_JSON_MAX_BYTES, parse_constant=lambda _c: None
        )
    except Exception as exc:  # noqa: BLE001 — 坏 JSON → 友好报错而非 traceback
        typer.echo(f"错误：无法读取报告 JSON：{report}（{safe_exception_text(exc)}）", err=True)
        raise typer.Exit(code=3) from exc
    for event in report_to_events(data):
        typer.echo(_json.dumps(event, ensure_ascii=False))


_SINGLE_APK_REQUIRED = "Dynamic collection requires a single APK; split inputs are static-only."


def _require_single_apk(apk: Path) -> None:
    if _split_input(apk):
        raise typer.BadParameter(_SINGLE_APK_REQUIRED)


@app.command()
def unpack(
    apk: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        readable=True,
        help="待脱壳的 APK 文件路径。",
    ),
    out: str | None = typer.Option(None, "--out", help="产物 / 报告输出目录（默认：APK 同目录下的 out/）。"),
    reanalyze: bool = typer.Option(
        True,
        "--reanalyze/--no-reanalyze",
        help="脱壳得到额外 DEX 后是否自动重新静态分析。",
    ),
) -> None:
    """真机脱壳：dump 隐藏 DEX 并（可选）重新静态分析。

    实现由 fxapk.dynamic.unpack 提供；未安装时打印提示并退出，不崩。
    """
    _require_single_apk(apk)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        from fxapk.dynamic import unpack as _unpack
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.unpack 不可用（动态脱壳模块尚未就绪）。")
        raise typer.Exit(code=1) from None

    out = _resolve_out(out, apk)  # 未给 --out → 默认落到 APK 同目录下的 out/
    result = _unpack.run(str(apk), out=out, reanalyze=reanalyze)
    _print_dynamic_result("脱壳", result)
    # 业务失败返回非零退出码：error→1 / skipped（缺 root/frida 等前置）→2，正常→0。
    _raise_exit_for_status(result.get("status") if isinstance(result, dict) else None)


@app.command()
def repackage(
    apk: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        readable=True,
        help="原 APK 路径（以它为基底替换脱壳 DEX 重打包）。",
    ),
    out: str | None = typer.Option(None, "--out", help="产物目录（脱壳 DEX 取自 <out>/dump；默认 APK 同目录 out/）。"),
) -> None:
    """脱壳后重打包出去壳 APK 并装回设备，使其能被重新动态抓包（绕加固壳反 frida）。

    前置：先 unpack 出脱壳 DEX（落 <out>/dump）+ apksigner/zipalign + 在线设备。需 unpack
    先成功；缺工具/设备则 skipped 给手册。实现由 fxapk.dynamic.repackage 提供，未安装优雅退出。
    """
    _require_single_apk(apk)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        from fxapk.dynamic import repackage as _repackage
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.repackage 不可用。")
        raise typer.Exit(code=1) from None

    out = _resolve_out(out, apk)  # 未给 --out → 默认落到 APK 同目录下的 out/
    result = _repackage.run(str(apk), out=out)
    _print_dynamic_result("去壳重打包", result)
    # 业务失败返回非零退出码：error→1 / skipped（缺 unpack 产物/apksigner/设备）→2，正常→0。
    _raise_exit_for_status(result.get("status") if isinstance(result, dict) else None)


@app.command()
def capture(
    package: str = typer.Argument(..., help="目标应用包名（在设备上运行/抓包）。"),
    out: str | None = typer.Option(
        None, "--out", help="产物 / 报告输出目录（默认：当前目录下的 out/，绝对化）。"
    ),
    duration: int = typer.Option(60, "--duration", min=1, help="抓包时长（秒，下限 1）。"),
    serial: str | None = typer.Option(
        None, "--serial", help="目标设备 serial（多设备/一机多 transport 时钉定那台；不给则 -U/自动）。"
    ),
    mode: str = typer.Option(
        "both",
        "--mode",
        help="抓包模式：both（默认，mitm 明文 + 带外 pcap）/ floor-only（不设代理、只带外抓，加固 IM/反 frida 更稳）/ mitm-only（不起 floor）。",
    ),
    allow_behavior_modification: bool = typer.Option(
        False,
        "--allow-behavior-modification",
        help="第二道授权门：显式授权注入行为修改 shim（反检测/root 隐藏）。该门只控制行为修改，不改变抓包 --mode，也不授权其他主动网络动作。",
    ),
    antidetect: str = typer.Option(
        "off",
        "--antidetect",
        help="行为修改 shim 档位：off（默认，不改样本行为）| java（Java shim）| native（内置 Native shim）| both（Native + Java shim）。",
    ),
    tls_backend: str = typer.Option(
        "auto",
        "--tls-backend",
        help="TLS/QUIC 明文捕获后端：auto（默认，ARM64 Root 设备可用时自动启用 eCapture）| frida（仅 Frida）| ecapture（零 Frida 注入内核级 eCapture）。",
    ),
    android_ui: bool = typer.Option(
        True,
        "--android-ui/--no-android-ui",
        help="有设备时是否自动发现并启用 fxapk-android-ui 交互驱动（离线不加载插件）。",
    ),
    archive_out: Path | None = typer.Option(None, "--archive-out", help="采集后校验并压缩为新 ZIP64 包，与 --out 二选一；失败保留暂存证据。"),
    archive_compression: Compression = typer.Option(Compression.zstd, "--archive-compression", help="归档算法：zstd 均衡 / deflate 兼容旧工具；级别 6。"),
) -> None:
    """真机抓包：对运行中的目标应用做流量抓取，提取动态端点。

    实现由 fxapk.dynamic.capture 提供；未安装时打印提示并退出，不崩。业务失败按 status
    返回非零退出码（error→1 / skipped→2），便于脚本区分「跑错了」与「缺前置没跑起来」。
    """
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # 抓包必经 adb（frida -U / mitmproxy 走设备），finally 收掉自起的 adb server。
    _adb_owned = _adb_owned_at_start()  # ★P0-5：起手判 adb server 归属（外部/仍在 pull 则收尾不杀）
    try:
        try:
            from fxapk.dynamic import capture as _capture
        except ImportError:
            typer.echo("该功能未安装：fxapk.dynamic.capture 不可用（动态抓包模块尚未就绪）。")
            raise typer.Exit(code=1) from None

        from fxapk.dynamic.capabilities import ANTIDETECT_MODES, CAPTURE_MODES, TLS_BACKENDS

        if mode not in CAPTURE_MODES:
            typer.echo(f"--mode 取值非法：{mode!r}（可选 {' / '.join(CAPTURE_MODES)}）")
            raise typer.Exit(code=2)
        if antidetect not in ANTIDETECT_MODES:
            typer.echo(
                f"--antidetect 取值非法：{antidetect!r}（可选 {' / '.join(ANTIDETECT_MODES)}）"
            )
            raise typer.Exit(code=2)
        if tls_backend not in TLS_BACKENDS:
            typer.echo(
                f"--tls-backend 取值非法：{tls_backend!r}（可选 {' / '.join(TLS_BACKENDS)}）"
            )
            raise typer.Exit(code=2)
        from fxapk.core.evidence_archive import ArchiveError
        from fxapk.core.evidence_output import EvidenceOutput

        directory = Path(_resolve_out_cwd(out)) if archive_out is None or out is not None else None
        try:
            with EvidenceOutput(directory, archive_out, lambda event: typer.echo(json.dumps(event), err=True),
                                compression=archive_compression.value) as destination:
                tls_extra: dict[str, Any] = {"tls_backend": tls_backend} if tls_backend != "auto" else {}
                result = _capture.run(
                    package, out=str(destination.path), duration=duration, serial=serial,
                    mode=mode, allow_behavior_modification=allow_behavior_modification, antidetect=antidetect,
                    android_ui=android_ui, **tls_extra,
                )
            if archive_out:
                result = destination.display(result)
                typer.echo(json.dumps({"archive": str(archive_out), "storage": destination.storage}))
        except ArchiveError as error:
            typer.echo(json.dumps({"state": "failed", "reason_codes": [str(error)]}), err=True)
            raise typer.Exit(2 if str(error) == "choose_output_directory_or_archive" else 6) from error
        _print_dynamic_result("抓包", result)
        # 业务失败返回非零退出码（在 adb 清理 finally 之前抛，仍会穿过 finally 收 server）。
        _raise_exit_for_status(result.get("status") if isinstance(result, dict) else None)
        if destination.storage and destination.storage["state"] != "verified":
            raise typer.Exit(5)
    finally:
        _cleanup_adb_quiet(_adb_owned)


@app.command()
def doctor(
    serial: str = typer.Option(
        "", "--serial", help="目标设备序列号；device-only 在多台设备在线时须明确指定。"
    ),
    auto_fix: bool = typer.Option(
        True,
        "--fix/--no-fix",
        help="device-only 忽略 --fix。full 默认修复 frida-server / CA，--no-fix 禁止修复。",
    ),
    profile: str = typer.Option(
        "full",
        "--profile",
        help="device-only 只读设备信息，不检查采集条件。"
        " full（默认）检查完整抓包栈；floor-only 仅按底座判定，仍检查增强项。",
    ),
) -> None:
    """设备体检。可用模式均可能启动并清理本机 adb 服务。"""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        from fxapk.dynamic import doctor as _doctor
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.doctor 不可用（环境体检模块尚未就绪）。")
        raise typer.Exit(code=1) from None

    # The Python API retains its historical fallback to full. A CLI typo must not run fixes.
    if profile not in _doctor.DOCTOR_PROFILES:
        raise typer.BadParameter("--profile 仅支持 " + ", ".join(_doctor.DOCTOR_PROFILES))
    device_only = profile == "device-only"
    _adb_owned = _adb_owned_at_start()
    try:
        typer.echo("===== 设备基础信息 =====" if device_only else "===== 动态环境体检 =====")
        result = _doctor.run(
            serial=serial or None,
            auto_fix=auto_fix and not device_only,
            profile=profile,
            on_progress=lambda m: typer.echo(f"... {m}"),
        )
        _print_doctor_result(result)
        if not result.get("ok", False):
            raise typer.Exit(code=1)
    finally:
        _cleanup_adb_quiet(_adb_owned)


@app.command()
def auto(
    apk: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        readable=True,
        help="待分析的 APK 文件路径。",
    ),
    out: str | None = typer.Option(None, "--out", help="报告 / 产物输出目录（默认：APK 同目录下的 out/）。"),
    online: bool = typer.Option(
        True,
        "--online/--offline",
        help="静态分析是否联网富化归属（WHOIS/ICP/ASN）。默认联网（与 analyze 一致）；"
        "网络受限/不想等富化可加 --offline。",
    ),
    auto_fix: bool = typer.Option(
        True,
        "--fix/--no-fix",
        help="体检时对 frida-server / CA 等可自动修的项调 provision 自动修复（--no-fix 仅体检不动设备）。",
    ),
    three_rounds: bool = typer.Option(
        True, "--three-rounds/--single-round",
        help="脱壳重分析后按 PCAP、通用探针、定向采集顺序执行；各轮分别留存，默认开启。",
    ),
    duration: int = typer.Option(60, "--duration", min=1, help="抓包时长（秒，下限 1）。"),
    fmt: str = typer.Option(
        "html,json",
        "--fmt",
        help="输出格式，逗号分隔：html,json,pdf。",
    ),
    repackage: bool = typer.Option(
        True,
        "--repackage/--no-repackage",
        help="允许旁路轮按 best-effort 尝试去壳重打包；成功则抓去壳版，失败或 --no-repackage 时直接在已安装原包上执行旁路抓包。",
    ),
    allow_behavior_modification: bool = typer.Option(
        False,
        "--allow-behavior-modification",
        help="显式授权在旁路轮注入行为修改 shim（反检测/root 隐藏）。与 --mode authorized-active 正交、不合并、不被继承。",
    ),
    antidetect: str = typer.Option(
        "off",
        "--antidetect",
        help="旁路轮的行为修改 shim 档位：off（默认；已 root 设备按 --auto-bypass 自动选 both）| java | native | both。",
    ),
    tls_backend: str = typer.Option(
        "auto",
        "--tls-backend",
        help="TLS/QUIC 明文捕获后端：auto（默认，ARM64 Root 设备可用时自动启用 eCapture）| frida（仅 Frida）| ecapture（零 Frida 注入内核级 eCapture）。",
    ),
    auto_bypass: bool = typer.Option(
        True,
        "--auto-bypass/--no-auto-bypass",
        help="已 root 设备在第一遍基线不足时自动启用旁路轮并并入主报告（默认开；--no-auto-bypass 或单独 --antidetect off 可关闭）。",
    ),
    strict_unmodified_closure: bool = typer.Option(
        False,
        "--strict-unmodified-closure/--no-strict-unmodified-closure",
        help="严格未修改运行闭环门：将 modified-runtime 封顶为 partial（默认关，UID 归属双向载荷可正常闭环）。",
    ),
    android_ui: bool = typer.Option(
        True,
        "--android-ui/--no-android-ui",
        help="有设备时是否自动发现并启用 fxapk-android-ui 交互驱动（离线不加载插件）。",
    ),
    strict_case: bool = typer.Option(
        False,
        "--strict-case/--no-strict-case",
        help="按案件闭环状态返回退出码：complete=0、partial=5、failed=6。默认只报告状态。",
    ),
    mode: str = typer.Option(
        ANALYSIS_MODE_PASSIVE,
        "--mode",
        help=_NETWORK_MODE_HELP,
    ),
    deep_enrich: bool | None = typer.Option(
        None,
        "--deep-enrich/--no-deep-enrich",
        help="是否在静态分析阶段启用深度富化源（case_close_only 适配器）；默认在 authorized-active 或配置显式深度富化 Key 时自动启用。",
    ),
    web_supplement: str | None = typer.Option(
        None,
        "--web-supplement",
        help="本地网页补采配置 JSON。与 analyze 同一份契约；无授权 CDP 目标时不改设备。",
    ),
    typer_ctx: typer.Context = None,  # type: ignore[assignment]
) -> None:
    """一键全自动：体检 → 静态分析 → 脱壳 → 原版基线抓包 → 合并 → 案件闭环。

    无设备时优雅跳过脱壳/抓包，仍产出静态报告。实现由 fxapk.dynamic.auto 提供
    （纯结构化返回 + 回调）；本命令是唯一打印 / 交互（提示操作 app）的薄包装。只有第一遍基线已产出、
    判据建议旁路且行为修改双门已显式给出时，才尝试去壳重打包并重抓。
    """
    _require_single_apk(apk)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # auto 流水线含体检/脱壳/抓包，全经 adb；finally 收掉自起的 adb server。
    _adb_owned = _adb_owned_at_start()  # ★P0-5：起手判 adb server 归属（外部/先前存在则收尾不杀）
    try:
        try:
            from fxapk.dynamic import auto as _auto
        except ImportError:
            typer.echo("该功能未安装：fxapk.dynamic.auto 不可用（一键全自动模块尚未就绪）。")
            raise typer.Exit(code=1) from None

        formats = _parse_formats(fmt)
        _validate_mode(mode)

        def _confirm(msg: str) -> bool:
            """交互终端才读确认。非交互在读取前跳过，按本次已有授权继续。

            交互下拒绝、Abort 或 Ctrl+C 都是取消，不再当成 EOF 继续抓包。
            """
            from fxapk.dynamic.cancel import AutoCancelled

            typer.echo("")
            typer.echo(f">>> {msg}")
            interactive = False
            try:
                import sys

                interactive = sys.stdin is not None and bool(sys.stdin.isatty())
            except Exception:
                logger.exception("[cli] 无法判断是否交互终端，按非交互继续")
                interactive = False
            if not interactive:
                typer.echo("（非交互运行：确认前已跳过交互，按本次授权继续）")
                return True
            try:
                accepted = typer.confirm("已准备好，开始抓包？", default=True)
            except (click.Abort, EOFError, KeyboardInterrupt) as exc:
                raise AutoCancelled("confirm_cancelled") from exc
            if accepted is False:
                raise AutoCancelled("confirm_refused")
            return True

        from fxapk.dynamic.capabilities import ANTIDETECT_MODES, TLS_BACKENDS

        if antidetect not in ANTIDETECT_MODES:
            typer.echo(
                f"--antidetect 取值非法：{antidetect!r}（可选 {' / '.join(ANTIDETECT_MODES)}）"
            )
            raise typer.Exit(code=2)
        if tls_backend not in TLS_BACKENDS:
            typer.echo(
                f"--tls-backend 取值非法：{tls_backend!r}（可选 {' / '.join(TLS_BACKENDS)}）"
            )
            raise typer.Exit(code=2)
        antidetect_source = (
            typer_ctx.get_parameter_source("antidetect")
            if typer_ctx is not None
            else None
        )
        antidetect_explicit = getattr(antidetect_source, "name", "") in {"COMMANDLINE", "ENVIRONMENT"}
        effective_auto_bypass = auto_bypass
        if antidetect_explicit and antidetect == "off" and not allow_behavior_modification:
            effective_auto_bypass = False
        out = _resolve_out(out, apk)  # 未给 --out → 默认落到 APK 同目录下的 out/
        typer.echo(f"===== 一键全自动：{apk} =====")
        tls_extra: dict[str, Any] = {"tls_backend": tls_backend} if tls_backend != "auto" else {}
        result = _auto.run(
            str(apk),
            out_dir=out,
            online=online,
            auto_fix=auto_fix,
            capture_duration=duration,
            three_rounds=three_rounds,
            formats=formats,
            mode=mode,
            deep_enrich=deep_enrich,
            repackage=repackage,
            strict_case=strict_case,
            on_progress=lambda m: typer.echo(f"... {m}"),
            confirm=_confirm,
            allow_behavior_modification=allow_behavior_modification,
            antidetect=antidetect,
            auto_bypass=effective_auto_bypass,
            strict_unmodified_closure=strict_unmodified_closure,
            android_ui=android_ui,
            web_supplement=web_supplement,
            **tls_extra,
        )
        if isinstance(result, dict) and result.get("status") == "cancelled":
            _print_auto_result(result)
            if result.get("cancel_reason") == "closure_interrupted":
                typer.echo("已取消：案件闭环未完成。", err=True)
            else:
                typer.echo("已取消：停止后续抓包、旁路和闭环。", err=True)
            from fxapk.dynamic.cancel import CANCEL_EXIT_CODE

            raise typer.Exit(code=CANCEL_EXIT_CODE)
        _print_auto_result(result)
        _exit_if_report_delivery_failed(
            result.get("report_delivery") if isinstance(result, dict) else None
        )
        if strict_case:
            status = result.get("status") if isinstance(result, dict) else "failed"
            code = closure_exit_code(status)
            if code:
                raise typer.Exit(code=code)
    finally:
        _cleanup_adb_quiet(_adb_owned)


@app.command()
def batch(
    folder: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        help="待扫描的文件夹：逐个分析其中**没分析过**的 APK（顶层 *.apk，不递归）。",
    ),
    out: str = typer.Option(
        "out_batch", "--out", help="批量输出根目录；每个 APK 落到 <out>/<名>__<sha8>/。"
    ),
    online: bool = typer.Option(
        True,
        "--online/--offline",
        help="静态分析是否联网富化归属（WHOIS/ICP/ASN）。默认联网（与 auto 一致）。",
    ),
    duration: int = typer.Option(30, "--duration", min=1, help="launch-only 抓包时长（秒，下限 1）。"),
    fmt: str = typer.Option(
        "html,json", "--fmt", help="输出格式，逗号分隔：html,json,pdf。"
    ),
    force: bool = typer.Option(
        False, "--force", help="无视去重台账、文件夹内全部重跑。"
    ),
    mode: str = typer.Option(
        ANALYSIS_MODE_PASSIVE,
        "--mode",
        help=_NETWORK_MODE_HELP,
    ),
) -> None:
    """批量分析文件夹：扫描没分析过的 APK，逐个「静态 + launch-only 动态」产出报告。

    launch-only = 只启动 app 抓冷启动流量、不等人操作（需登录才出流量的 app 请在场时手动
    单跑 ``auto``）。有设备时每个 app 跑完自动 ``adb uninstall`` 收尾，保持设备干净。去重按
    APK 内容 sha256：同一样本改名也跳过；``--force`` 强制重跑。实现由 fxapk.dynamic.batch
    提供（纯结构化返回 + 回调），本命令是打印薄包装。
    """
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # 批量逐个走 auto（含体检/脱壳/抓包），全经 adb；finally 收掉自起的 adb server。
    _adb_owned = _adb_owned_at_start()  # ★P0-5：起手判 adb server 归属（外部/先前存在则收尾不杀）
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
        _print_batch_result(result)
    finally:
        _cleanup_adb_quiet(_adb_owned)


def _read_report_json(
    path: Path, *, digest_hints: bool = False, read_error: str = "读取报告文件失败",
) -> Any:
    """保留读取与解析两阶段的错误口径；export 和 capture-plan 容忍非对象。"""
    from fxapk.core.json_io import (
        REPORT_JSON_MAX_BYTES,
        BoundedJsonError,
        loads_bounded,
        read_text_bounded,
    )

    try:
        raw = read_text_bounded(path, REPORT_JSON_MAX_BYTES)
    except FileNotFoundError:
        message = f"错误：找不到报告文件：{path}"
        if digest_hints:
            message += "。下一步（离线）：请核对 report.json 路径，或先运行 `fxapk analyze <apk> --offline --out <dir>` 生成报告。"
        typer.echo(message, err=True)
        raise typer.Exit(code=1) from None
    except (BoundedJsonError, OSError) as exc:
        typer.echo(f"错误：{read_error}：{path}（{safe_exception_text(exc)}）", err=True)
        raise typer.Exit(code=1) from exc

    try:
        return loads_bounded(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        message = f"错误：报告 JSON 解析失败：{path}（{safe_exception_text(exc)}）"
        if digest_hints:
            message += (
                "。下一步（离线）：请检查报告文件是否为完整的 UTF-8 JSON，"
                "或重新运行 `fxapk analyze <apk> --offline --out <dir>` 生成报告。"
            )
        typer.echo(message, err=True)
        raise typer.Exit(code=1) from exc


def _read_report_object(path: Path, *, digest_hints: bool = False) -> dict[str, Any]:
    """digest 和 letters 只接受对象，校验通过才显示修订提示。"""
    report = _read_report_json(path, digest_hints=digest_hints)
    if not isinstance(report, dict):
        typer.echo(
            "错误：报告 JSON 必须为对象。"
            "下一步（离线）：请传入 fxapk 产出的顶层 JSON 对象报告，或重新运行 `fxapk analyze <apk> --offline --out <dir>` 生成报告。",
            err=True,
        )
        raise typer.Exit(code=1)

    _warn_report_revision(report)
    return report


@app.command()
def export(
    report_json: Path = typer.Argument(
        ...,
        help="已产出的 report.json 路径（analyze/auto/batch 写出的 JSON 报告）。",
    ),
    out: str = typer.Option(
        "",
        "--out",
        help="导出的 CSV 路径。默认 = 与 report.json 同目录的 <base>.ioc.csv。",
    ),
    only_investigate: bool = typer.Option(
        False,
        "--only-investigate",
        help="只导 advice=建议调证 的线索（默认全导，但带 advice 列让下游自行过滤）。",
    ),
) -> None:
    """把 report.json 的线索导成扁平 IOC CSV，便于进 MISP/i2/Maltego 做跨案碰撞。

    薄包装：读 report.json → leads_to_ioc_rows → write_csv。绝不抛——读不到文件 / 坏 JSON
    都打印友好提示并退出码 1。CSV 为 UTF-8 with BOM（Excel 打开中文不乱码）。
    """
    try:
        report = _read_report_json(report_json)

        from fxapk.report import ioc

        rows = ioc.leads_to_ioc_rows(report, only_investigate=only_investigate)

        # 默认 out = 与 report.json 同目录的 <base>.ioc.csv（base = 去掉 .json 后缀的名）。
        out_path = Path(out) if out else report_json.with_suffix("").with_suffix(".ioc.csv")
        if out_path.parent and not out_path.parent.exists():
            out_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            ioc.write_csv(rows, str(out_path))
        except OSError as exc:
            typer.echo(f"错误：写出 CSV 失败：{out_path}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=1) from exc

        scope = "（仅 建议调证）" if only_investigate else ""
        typer.echo(f"已导出 IOC CSV：{out_path}（{len(rows)} 行{scope}）")
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] export 导出 IOC CSV 异常")
        typer.echo(f"错误：导出失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def digest(
    report_json: Path = typer.Argument(
        ...,
        help="已产出的 report.json 路径（analyze/auto/batch 写出的 JSON 报告）。",
    ),
    redact: bool = typer.Option(
        True,
        "--redact/--no-redact",
        help=(
            "脱敏高敏值（钱包私钥/助记词、后端凭据、个人隐私数据、加密配方）。"
            "**默认脱敏**；确需明文原值时显式加 --no-redact。"
        ),
    ),
) -> None:
    """把 report.json 压成**紧凑摘要 JSON** 打印到 stdout（供任意 AI agent / 脚本低 token 消费）。

    线索按优先级排序（最高档 > 待核 > 无需再核；同档高可信、C2 在前），只保留用于摘要分流与
    回查定位的扁平字段 + 计数摘要，去掉端点全表 / 技术附录 / 富化原始数据等冗长内容。digest 不能
    替代 canonical report 或原始 evidence；形成正式结论、调证动作或报告前必须回查二者。绝不抛——
    读不到 / 坏 JSON 打印友好错误并退出码 1。

    ★**默认脱敏**（本命令的默认值曾是明文，已翻转）。理由是这个出口的实际用法：本工具的主推
      路径就是把 digest 的输出喂给 AI，而报告里可能含钱包私钥 / 助记词、个人手机号 / 身份证 /
      银行卡、后端凭据与加密配方。默认明文意味着「按最省事的方式用」就等于把这些原值交出去，
      而想要安全得额外记得加一个参数——安全选项不该是要额外记得的那个。

      翻转之后两类失误的后果也不对称：忘了加 --no-redact 只是少看见几个值（回头补跑即可），
      忘了加 --redact 则是高敏原值已经出去了、收不回来。
    """
    try:
        report = _read_report_object(report_json, digest_hints=True)

        from fxapk.report.digest import build_digest

        _echo_pretty_json(build_digest(report, redact=redact))
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] digest 生成摘要异常")
        typer.echo(f"错误：生成摘要失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def selfcheck(
    online: bool = typer.Option(
        True,
        "--online/--offline",
        help="是否允许联网与设备探测；--offline 跳过全部出网与 adb 设备探测（仅本机静态检查，零网络/设备副作用）。",
    ),
    probe: bool = typer.Option(
        True,
        "--probe/--no-probe",
        help="是否发起主动网络与 adb 设备探测；--no-probe 跳过全部出网与设备探测，仅做本机静态检查。",
    ),
) -> None:
    """自检诊断：逐项报告**哪个能力通 / 不通 / 怎么修**，输出稳定 JSON（供任意 AI agent 驱动前自检）。

    覆盖：核心、版本、可选依赖（解密 cryptography）、可选 Python extras（extra:jadx/review/pcap/ml，
    仅检查元数据存在性，不校验版本约束且不导入运行时）、外部工具（jadx/adb）、动态（frida/mitmproxy/设备）、
    联网富化、富化凭据存在性（绝不回显值）与 6 个可选插件静态元数据清单（不导入插件运行时）。
    默认 --online --probe 会做网络连通性与 adb 设备探测；传入 --offline 或 --no-probe 时零出网、
    零 adb/设备请求（online-enrichment 与 device 均报 disabled）。每项给 status + 一句话修复指引。绝不抛。
    """
    from fxapk import selfcheck as _selfcheck

    payload = _selfcheck.run_selfcheck(
        online=online,
        probe_network=probe,
        _static_inventory=True,
    )
    _echo_pretty_json(payload)


@app.command()
def letters(
    report_json: Path = typer.Argument(
        ...,
        help="已产出的 report.json 路径（analyze/auto/batch 写出的 JSON 报告）。",
    ),
    out: str = typer.Option(
        "",
        "--out",
        help="文书输出目录（其下生成 letters/ 子目录）。默认 = report.json 同目录。",
    ),
) -> None:
    """把 report.json 的可办案化线索套打成「调证函 / 协查文书」草稿（markdown）。

    薄包装：读 report.json → build_letters → write_letters。只对建议调证、有可调取证据、
    且 where_to_request 为真实受文机关的线索成文（证书指纹/解密配方等占位 Lead 自动跳过）。
    绝不抛——读不到文件 / 坏 JSON 都打印友好提示并退出码 1。每份文书顶部带免责声明草稿标注。
    """
    try:
        report = _read_report_object(report_json)

        from fxapk.report import letters as letters_mod

        drafts = letters_mod.build_letters(report)

        # 默认 out = report.json 同目录（其下再建 letters/ 子目录）。
        out_dir = out or str(report_json.parent)
        try:
            paths = letters_mod.write_letters(drafts, out_dir)
        except OSError as exc:
            typer.echo(f"错误：写出文书失败：{out_dir}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=1) from exc

        letters_dir = Path(out_dir) / "letters"
        typer.echo(f"已生成 {len(drafts)} 份调证 / 协查文书草稿：{letters_dir}（含 index.md）")
        if not drafts:
            typer.echo("提示：本样本无可套打的调证线索（仅生成空索引 index.md）。")
        else:
            logger.info("[cli] letters 写出 %d 个文件", len(paths))
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] letters 套打调证文书异常")
        typer.echo(f"错误：套打失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


@app.command(name="probe-leads")
def probe_leads(
    log: Path = typer.Argument(..., help="frida 探针日志（`frida -o probe.log` 的 console 输出）。"),
    md: str = typer.Option("", "--md", help="台账 markdown 输出路径（默认打到终端）。"),
    json_out: str = typer.Option("", "--json", help="台账 JSON 输出路径（程序化消费/入图）。"),
    into: str = typer.Option("", "--into", help="把线索追加进已有 report.json 的 leads（去重）。"),
    sample_sha: str = typer.Option(
        "",
        "--sample-sha",
        help="探针日志所属样本的 sha256（用 --into 时必填，须等于目标报告 meta.sample_sha256）。",
    ),
) -> None:
    """把独立探针(`-l` 注入)散落的 `[LEAD]` 输出聚成**调证台账**，并可回灌进 report.json。

    首批 8 个探针已脱敏后随包内置于 `fxapk/dynamic/frida_probes/`，其余自备。

    薄包装：读探针日志 → parse_probe_log（按 LeadCategory 分类+where_to_request）→ 去重 →
    build_ledger_md / to_ledger_dict / merge_into_report_json。绝不抛——读不到 / 坏文件打印
    友好提示并退出码 1。线索带合规提示（含高敏个人信息按办案合规留存处置）。
    """
    import json as _json

    from fxapk.core.redact import warn_unredacted_agent_output

    warn_unredacted_agent_output("probe-leads")

    from fxapk.dynamic import probe_ingest

    try:
        try:
            parsed_leads = probe_ingest.load_probe_log(log)
        except probe_ingest.ProbeLogLimitError as exc:
            typer.echo(f"错误：探针日志超过导入预算，未生成部分线索：{exc}", err=True)
            raise typer.Exit(code=2) from exc
        except FileNotFoundError:
            typer.echo(f"错误：找不到探针日志：{log}", err=True)
            raise typer.Exit(code=1) from None
        except OSError as exc:
            typer.echo(f"错误：读取探针日志失败：{log}（{safe_exception_text(exc)}）", err=True)
            raise typer.Exit(code=1) from exc

        leads = probe_ingest.dedup(parsed_leads)
        typer.echo(f"解析出 {len(leads)} 条去重调证线索。")

        ledger_md = probe_ingest.build_ledger_md(leads)
        if md:
            try:
                Path(md).write_text(ledger_md, encoding="utf-8")
                typer.echo(f"台账(markdown) → {md}")
            except OSError as exc:
                typer.echo(f"错误：写台账失败：{md}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if json_out:
            try:
                Path(json_out).write_text(
                    _json.dumps(probe_ingest.to_ledger_dict(leads), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                typer.echo(f"台账(JSON) → {json_out}")
            except OSError as exc:
                typer.echo(f"错误：写台账 JSON 失败：{json_out}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if into:
            # ★样本身份门（fail-closed）：探针日志本身不含任何样本标识（[LEAD] 行无 sha/包名），
            #   无法自证归属，只能由操作者用 --sample-sha 显式断言、再与目标报告核对。
            #   不核对就合并的后果不止"混进别人的线索"——merge_into_report_json 对命中已有
            #   (category, value) 的线索会升 confidence 到 HIGH（两源印证语义），跨样本回灌
            #   等于制造假印证。校验必须在 _warn_report_path_revision / 合并之前。
            their = _sample_id_of(into)  # 读 into 的 meta.sample_sha256，读不到返回 ""
            if not sample_sha:
                typer.echo(
                    "错误：--into 需配 --sample-sha 显式声明日志所属样本"
                    "（探针日志本身不含样本标识）。",
                    err=True,
                )
                raise typer.Exit(code=2)
            if not their or str(their) != str(sample_sha):
                typer.echo(
                    f"错误：--sample-sha 与目标报告不符（报告={their or '缺失'}）。"
                    f"探针线索只能写回同一样本的报告。",
                    err=True,
                )
                raise typer.Exit(code=2)
            _warn_report_path_revision(into)
            added = probe_ingest.merge_into_report_json(into, leads)
            typer.echo(f"已追加 {added} 条探针线索进 {into}（去重）。")
            # report.json 被改后，若同目录有 report.html 则重渲，让人读报告随台账更新。
            rerendered = _rerender_html_if_present(into)
            if rerendered:
                typer.echo(f"已重渲 HTML 报告：{rerendered}")
        if not (md or json_out or into):
            typer.echo("")
            typer.echo(ledger_md)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] probe-leads 聚合台账异常")
        typer.echo(f"错误：聚合台账失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


#: capture 落在 pcap 旁边的 socket 快照文件名（含时间线采样）。
_SOCKET_SNAPSHOT_GLOBS = ("uid_sockets.txt", "socket_timeline.*")


def _discover_socket_snapshots(where: Path) -> list[Path]:
    """在 pcap 同目录找 socket 快照。找不到返回空列表——**绝不向上级目录递归**。

    ★不递归是有意的：往上翻可能捞到**另一次采集**的快照，把 A 次的 UID 表配到 B 次的 pcap 上，
      归因结果看着齐全、实则张冠李戴。这类错误比"没归因"严重得多——没归因只是缺信息，
      配错则是**造出一条不存在的归属**。宁可让人显式传 --uid-sockets。
    """
    try:
        found: list[Path] = []
        for pattern in _SOCKET_SNAPSHOT_GLOBS:
            found.extend(sorted(p for p in where.glob(pattern) if p.is_file()))
        return found
    except OSError:
        return []


@app.command(name="pcap-leads")
def pcap_leads(
    pcap: Path = typer.Argument(..., help="带外抓的 pcap/pcapng（网关 tcpdump / PCAPdroid 免 root 导出 / Wireshark）。"),
    md: str = typer.Option("", "--md", help="台账 markdown 输出路径（默认打到终端）。"),
    json_out: str = typer.Option("", "--json", help="台账 JSON 输出路径（程序化消费）。"),
    into: str = typer.Option("", "--into", help="把线索追加进已有 report.json 的 leads（去重）。"),
    uid_sockets: list[str] = typer.Option(
        [], "--uid-sockets",
        help="设备侧 socket 快照/时间线（uid_sockets.txt / socket_timeline.*，可重复）。"
             "给了才能把接入节点归因到目标 app UID；不给则同目录自动探测，"
             "用 --no-uid-sockets 关掉探测。",
    ),
    auto_uid_sockets: bool = typer.Option(
        True, "--auto-uid-sockets/--no-uid-sockets",
        help="未显式给 --uid-sockets 时，自动在 pcap 同目录找 uid_sockets.txt / socket_timeline.*。",
    ),
) -> None:
    """从**带外 pcap** 抽接入节点 IP:port + TLS SNI + DNS + JA3 → 调证台账，可回灌 report.json。

    针对反分析涉诈 App：即便 TLS 解不开、走 MTProto/native 自建协议（普通抓包 endpoint=0），
    带外抓的 pcap 里仍有真实接入节点 IP/SNI——这就是穿透真源站的调证锚点。纯标准库解析，绝不抛。

    ★带上 socket 快照才能回答"这条流是不是目标 app 的"。带外 tcpdump 抓的是**整机**流量，
      光看 pcap 分不出真后端与背景噪音。快照通常就在 pcap 旁边（capture 一起落的），
      所以默认会自动探测——**探到什么会明确打印出来**，不做无声的事。
    """
    import json as _json

    from fxapk.core.redact import warn_unredacted_agent_output

    warn_unredacted_agent_output("pcap-leads")

    try:
        from fxapk.core.models import LeadCategory
        from fxapk.dynamic import pcap_ingest

        summary = pcap_ingest.parse_pcap(str(pcap))

        # ── UID 归因：把整机 pcap 里的接入节点绑到目标 app ─────────────────
        # ★``None`` = 本次**没做** UID 归因；``{}`` = 做了、但这份 pcap 里没有可归因的远端
        #   （例如纯 DNS 采集）。两者含义相反，不能都塌成假值——下游的 "uid_attributed" 与
        #   台账抬头那句警示全靠这个区别，塌了就会出现"终端说归因了 0 个接入节点、
        #   台账却写本次未做归因"的自相矛盾。
        app_attr: dict[str, dict] | None = None
        snap_paths = [Path(p) for p in (uid_sockets or [])]
        if not snap_paths and auto_uid_sockets:
            # capture 把 pcap 与快照落在同一个目录，这是最常见的形态。
            if "::" in str(pcap):
                from fxapk.core.evidence_archive import archived_siblings

                snap_paths = archived_siblings(pcap, _SOCKET_SNAPSHOT_GLOBS)
            else:
                snap_paths = _discover_socket_snapshots(pcap.parent)
            if snap_paths:
                typer.echo(f"自动探测到 socket 快照：{', '.join(p.name for p in snap_paths)}"
                           f"（--no-uid-sockets 可关闭探测）")
        if snap_paths:
            from fxapk.dynamic import socket_attr

            table, used = socket_attr.load_socket_tables(snap_paths)
            if table is None:
                typer.echo("警告：给定的 socket 快照解析不出任何记录，本次不做 UID 归因。", err=True)
            else:
                app_attr = socket_attr.attribute_remote_endpoints(
                    pcap_ingest.remote_endpoints(summary), table
                )
                c = socket_attr.attribution_counts(app_attr)
                typer.echo(
                    f"UID 归因（来源 {'+'.join(used)}，目标 uid={table.target_uid}）："
                    f"{c['total']} 个接入节点 → confirmed {c['confirmed']} / probable {c['probable']} / "
                    f"ambiguous {c['ambiguous']} / unattributed {c['unattributed']}；"
                    f"其中 {c['target_app']} 个属目标 app"
                    + (f"，另有 {c['target_among_candidates']} 个目标也连过（歧义未定夺）"
                       if c["target_among_candidates"] else "")
                )
        else:
            typer.echo(
                "提示：未给 socket 快照 → **不做 UID 归因**。带外 pcap 抓的是整机流量，"
                "无快照时无法区分目标 app 的真后端与背景噪音；报告里这些端点将不带 "
                "target_attributed —— 那是「未归因」，不是「不属目标」。"
            )

        # ★三处产物（计数 / md 台账 / json 台账）必须与 --into 用**同一份**归因结论。
        #   此前只有 --into 传了 app_attr，于是一条命令同时带 --md --into 时，
        #   报告里已判非目标的节点，台账里仍列在调证锚点下——两份产物结论相反。
        leads = pcap_ingest.to_report_leads(summary, app_attr)
        n_ip = sum(1 for lead in leads if lead.category == LeadCategory.IP)
        n_dom = sum(1 for lead in leads if lead.category == LeadCategory.DOMAIN)
        n_unattributed = sum(1 for lead in leads if pcap_ingest.is_attribution_denied(lead))
        typer.echo(
            f"解析出 {len(summary.flows)} 条流、{n_ip} 个公网接入节点、{n_dom} 个域名、"
            f"{len(summary.dns_queries)} 条 DNS 查询。"
            + (f"其中 {n_unattributed} 条经归因判定不属于目标应用（台账已标注）。"
               if app_attr is not None and n_unattributed else "")
        )
        if getattr(summary, "parse_status", "ok") != "ok":
            typer.echo(
                f"警告：pcap 解析未成功（{summary.parse_status}：{summary.error}）——"
                "空结果**不代表零流量**，请核对文件完整性/格式后重抓。",
                err=True,
            )
        elif not summary.flows and not summary.dns_queries:
            typer.echo("提示：没解析出流量——确认是 pcap/pcapng、且为 Ethernet/RAW/Linux-SLL 链路（pcapng 也支持）。")

        ledger = pcap_ingest.build_ledger_md(summary, app_attr)
        if md:
            try:
                Path(md).write_text(ledger, encoding="utf-8")
                typer.echo(f"台账(markdown) → {md}")
            except OSError as exc:
                typer.echo(f"错误：写台账失败：{md}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if json_out:
            try:
                Path(json_out).write_text(
                    _json.dumps(pcap_ingest.to_ledger_dict(summary, app_attr), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                typer.echo(f"台账(JSON) → {json_out}")
            except OSError as exc:
                typer.echo(f"错误：写台账 JSON 失败：{json_out}（{safe_exception_text(exc)}）", err=True)
                raise typer.Exit(code=1) from exc
        if into:
            _warn_report_path_revision(into)
            added = pcap_ingest.merge_into_report_json(into, summary, app_attr)
            typer.echo(f"已追加 {added} 条带外线索进 {into}（去重）。")
            # report.json 被改后，若同目录有 report.html 则重渲，让人读报告随台账更新。
            rerendered = _rerender_html_if_present(into)
            if rerendered:
                typer.echo(f"已重渲 HTML 报告：{rerendered}")
        if not (md or json_out or into):
            typer.echo("")
            typer.echo(ledger)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] pcap-leads 聚合台账异常")
        typer.echo(f"错误：聚合台账失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


@app.command(name="capture-plan")
def capture_plan_cmd(
    report_json: Path = typer.Argument(..., help="已产出的 report.json（analyze/auto 写出）。"),
    as_json: bool = typer.Option(
        False,
        "--json",
        help="输出机器可读的结构化决策（CaptureDecision：floor 优先 / 秒退阈值 / 总预算 / 信号），供引擎或 Codex 消费，而非人读文本步骤。",
    ),
) -> None:
    """据静态报告的规避信号（加固/endpoint数/加密配方/自建IM），输出**针对该样本的抓包打法**。

    薄包装：读 report.json → capture_plan.plan_capture → 打印有序步骤（起手式带外 pcap 保底 → 按
    规避类型选 frida unpinning / 静态去 pin / pcap-leads / 专项探针）。绝不抛——读不到/坏 JSON
    打印友好提示并退出码 1。供办案人/Codex 决定"这个样本该怎么抓"。``--json`` 则改出与文本同源的
    结构化决策（decide_capture），供自动编排读。
    """
    try:
        report = _read_report_json(report_json, read_error="读取报告失败")

        from fxapk.dynamic import capture_plan

        if as_json:
            import dataclasses

            decision = capture_plan.decide_capture(report)
            _echo_pretty_json(dataclasses.asdict(decision))
            return

        steps = capture_plan.plan_capture(report)
        typer.echo("# 抓包打法（据静态报告规避信号 + 方法目录决策树）\n")
        for i, step in enumerate(steps, 1):
            typer.echo(f"{i}. {step}\n")
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001 - 兜底任何意外，转友好提示而非 traceback
        logger.exception("[cli] capture-plan 生成打法异常")
        typer.echo(f"错误：生成打法失败：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=1) from exc


@app.command(name="config-channel")
def config_channel_cmd(
    prefix: str = typer.Option(..., "--prefix", help="算法前缀常量（从样本里抠出的常量字符串）。"),
    domain: str = typer.Option(..., "--domain", help="基域（从样本里抠出的域名常量）。"),
    path: str = typer.Option("", "--path", help="配置对象路径；空则只到域名。"),
    day: str = typer.Option("", "--date", help="中心日期 YYYY-MM-DD；默认今天。"),
    back: int = typer.Option(3, "--back", help="往前枚举天数。"),
    fwd: int = typer.Option(1, "--fwd", help="往后枚举天数。"),
) -> None:
    """枚举「MD5(前缀+日期)+.基域」算法生成的下发通道候选子域（A4）。

    这类下发 URL 运行时才拼、静态不存在，analyze 发现不了。给定从样本抠出的前缀 + 基域，本命令按日期窗口
    枚举候选子域/URL（**同时**产日历年与 ISO 周年两种，堵 Java SimpleDateFormat 大写 YYYY 的 week-year 坑），
    供被动查历史解析 / passive DNS / 证书透明度反查真实下发。纯离线生成，绝不联网。
    """
    from datetime import date as _date

    from fxapk.config.algo_channel import date_window, md5_date_subdomains

    try:
        center = _date.fromisoformat(day.strip()) if day.strip() else _date.today()
    except ValueError:
        typer.echo(f"错误：--date 格式应为 YYYY-MM-DD：{day!r}", err=True)
        raise typer.Exit(code=2) from None
    days = date_window(center, back=back, fwd=fwd)
    candidates = md5_date_subdomains(prefix, domain, days, path=path)
    _echo_pretty_json(
        {"center": center.isoformat(), "count": len(candidates), "candidates": candidates}
    )


@app.command(name="config-probe")
def config_probe_cmd(
    report_path: Path = typer.Argument(..., help="analyze 产出的 report.json（读其中的 config_probe_plan）。"),
    authorized_active: bool = typer.Option(
        False, "--authorized-active",
        help="真的发起请求。**默认关**：不带此开关只列出将要请求的 URL，零流量。",
    ),
    into: str = typer.Option("", "--into", help="把结果回灌进这份 report.json（默认不写，只打印）。"),
    limit: int = typer.Option(0, "--limit", help="本次最多请求几个候选；0 = 用内建上限。"),
    archive: str = typer.Option("", "--archive", help="原始字节落盘目录；不给则不落盘（线索仍照出）。"),
) -> None:
    """按 report.json 里的配置探测预案实际取回配置对象（授权档）。

    analyze 只出预案不取回：预案要靠资产排序才拼得出，而排序在下载阶段之后，同一轮里赶不上。
    这个时序是有意保留的——主动请求属不可逆的对外动作，让它跨一轮、由人看过预案再决定发不发。

    ★默认不发任何请求。要真发必须显式 ``--authorized-active``，且请自行确认已获授权。

    结果分四种，两两都不能混：**取到并解出**（hit）/ **解开了里面确实没有**（no_content，
    这才是"查了没有"）/ **取到但解码链没走通**（undecoded，内容未知，多为密文而没配方）/
    **没取成**（failed，404、超时、被 SSRF 防护拦下）。
    """
    from fxapk.core.appcrypto import CryptoRecipe
    from fxapk.core.config_probe_run import run_plan
    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file

    try:
        payload = load_json_file(report_path, limit=REPORT_JSON_MAX_BYTES)
    except Exception as exc:  # noqa: BLE001 — CLI 边界：坏输入给明确退出码
        typer.echo(f"错误：读不了 {report_path}：{safe_exception_text(exc)}", err=True)
        raise typer.Exit(code=2) from exc
    if not isinstance(payload, dict):
        typer.echo("错误：report.json 顶层不是对象。", err=True)
        raise typer.Exit(code=2)

    raw_meta = payload.get("meta")
    meta: dict = raw_meta if isinstance(raw_meta, dict) else {}
    plan = meta.get("config_probe_plan")
    if not plan:
        typer.echo(
            "该报告里没有配置探测预案（meta.config_probe_plan）。预案需要样本里同时提取到"
            "配置接口路径与后端域名才拼得出——缺哪一头都不会有。",
            err=True,
        )
        raise typer.Exit(code=1)

    # ★身份校验放在**发请求之前**：预案、解码配方都取自 report_path，结果却写进 --into
    #   指向的报告。两者若不是同一个样本，取回的下发池会被安到别的案子头上——而请求一旦
    #   发出就撤不回来，事后才发现写错地方已经晚了。
    if into and Path(into).resolve() != report_path.resolve():
        their = _sample_id_of(into)
        mine = meta.get("sample_sha256")
        if not (mine and their and str(mine) == str(their)):
            typer.echo(
                f"错误：--into 指向的是另一份报告，且两边的 sample_sha256 对不上"
                f"（预案来自 {report_path.name}={mine or '缺失'}，"
                f"目标 {Path(into).name}={their or '缺失'}）。\n"
                f"取回结果只能写回**同一个样本**的报告。要么把 --into 指向 {report_path.name} "
                f"本身，要么先确认两份报告确实是同一样本（缺 sample_sha256 的旧报告请重跑 "
                f"analyze 生成）。",
                err=True,
            )
            raise typer.Exit(code=2)

    result = run_plan(
        plan,
        authorized=authorized_active,
        archive_dir=Path(archive) if archive else None,
        recipe=CryptoRecipe.from_meta(meta.get("crypto_recipe")),
        limit=limit or None,
    )

    if not authorized_active:
        typer.echo(f"预演：{len(result.outcomes)} 个候选，**未发出任何请求**。")
        for o in result.outcomes:
            typer.echo(f"  {o.url}")
        if result.truncated:
            typer.echo(f"  （另有 {result.truncated} 个候选超出上限未列入）")
        typer.echo("\n确认已获授权后，加 --authorized-active 真正取回。")
        return

    counts = result.counts()
    undecoded = counts.get("undecoded", 0)
    typer.echo(
        f"取回完成：解出内容 {counts.get('hit', 0)} / 解开了但里面没有 "
        f"{counts.get('no_content', 0)} / 取到但解不开 {undecoded} / "
        f"未取成 {counts.get('failed', 0)}"
        + (f"；另有 {result.truncated} 个候选超出上限未请求" if result.truncated else "")
    )
    if undecoded:
        # ★不能让这几条被读成"没有"：字节在手上，内容还不知道。
        typer.echo(
            f"  提示：{undecoded} 个候选取到了字节但解码链没走通，**内容未知**——"
            f"不可据此写「未发现下发域名」。多为密文而报告里没有可用配方；"
            f"拿到配方后重跑，或用 --archive 保下原始字节另行分析。"
        )
    for o in result.outcomes:
        if o.status == "hit":
            typer.echo(f"  [hit] {o.url} → 域名 {len(o.domains)} / IP {len(o.ips)}")
        elif o.status == "undecoded":
            typer.echo(f"  [解不开] {o.url} → {o.size} 字节，内容未知")
    if not into:
        _echo_pretty_json(result.to_meta())
        return

    try:
        added_eps, added_leads = _merge_config_probe_into_report(into, result)
    except Exception as exc:  # noqa: BLE001 — 已经发出去的请求不能白发
        # ★回灌失败时必须把成果吐到 stdout：这些字节是**实发请求**换来的，
        #   报个错就退出等于把它们扔了，而对方那边的请求已经发生、不可撤销。
        typer.echo(f"错误：回灌 {into} 失败：{safe_exception_text(exc)}", err=True)
        typer.echo("以下是本次取回的完整结果（请自行保存，勿重复发起请求）：", err=True)
        _echo_pretty_json(result.to_meta())
        raise typer.Exit(code=1) from exc
    typer.echo(
        f"已回灌 {into}：新增端点 {added_eps} 个、线索 {added_leads} 条"
        f"（source=remote-config，非运行时实测；未做归属查询，需要就跑 `fxapk enrich`）。"
    )


def _sample_id_of(report_json_path: str) -> str:
    """读一份 report.json 的 ``meta.sample_sha256``；读不到（文件坏/缺字段）返回空串。

    只用于「两份报告是不是同一个样本」这一道校验，所以读不到就返回空——由调用方按
    fail-closed 处理（宁可拦下让人确认，也不能把一个案子的取回结果写进另一个案子）。
    """
    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file

    try:
        payload = load_json_file(Path(report_json_path), limit=REPORT_JSON_MAX_BYTES)
    except Exception:  # noqa: BLE001 — 读不出就是「对不上」，交调用方拦下
        logger.debug("[config-probe] 读不了 %s，无法校验样本身份", report_json_path,
                     exc_info=True)
        return ""
    meta = payload.get("meta") if isinstance(payload, dict) else None
    value = meta.get("sample_sha256") if isinstance(meta, dict) else None
    return str(value) if value else ""


def _config_probe_evidence_key(evidence: dict) -> tuple:
    """Exact observation identity for this merge; provenance/locator order is immaterial."""
    import json

    return (
        evidence.get("source"), evidence.get("location"), evidence.get("snippet"),
        evidence.get("scope"), evidence.get("observed_at"),
        json.dumps(evidence.get("provenance") or {}, sort_keys=True),
        json.dumps(evidence.get("locator") or {}, sort_keys=True),
    )


def _merge_config_probe_into_report(report_json_path: str, result: object) -> tuple[int, int]:
    """把取回结果并进 report.json：endpoints + **leads** + meta 记一次运行。原子写。

    ★必须同时产 Lead，否则这批域名到不了任何出口：文书套打、IOC 导出、闭环目标、digest、
    corpus 入库**全部只读 leads**。只往 endpoints 里塞，等于取回来的下发池躺在 JSON 里没人看
    ——而它恰恰是这条命令最有价值的产出。Lead 走 ``build_endpoint_leads`` 这条与静态侧
    同一的链，**四步一步都不能少**：advice 分级 → 默认兜底 → base_advice 封存 →
    重打包隔离。曾经只做前三步，于是重打包件（正版 App 被重签名）里取回的域名——它们属于
    **被仿冒的正版厂商**——会以最高档直通出口，而同一份报告走静态链会被降到「待核」。
    接出口就得连隔离一起接：把 Lead 送进闸门的那只手，也要负责把该拦的拦住。

    ★回灌的端点 source 恒为 ``remote-config``：它是"配置里出现的域名"，**不是**运行时实测
    接触，不得升成确认徽标。

    Returns:
        ``(新增端点数, 新增线索数)``
    """
    import json as _json
    from copy import deepcopy

    from fxapk.core.atomic import atomic_write_text
    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file
    from fxapk.core.leads import (
        _VERDICT_REPACK_SUSPECTED,
        _apply_default_advice,
        apply_repack_quarantine,
        build_endpoint_leads,
    )
    from fxapk.core.models import seal_base_advice
    from fxapk.core.report_schema import ensure_writable_report_version
    from fxapk.report import json as report_json

    path = Path(report_json_path)
    payload = load_json_file(path, limit=REPORT_JSON_MAX_BYTES)
    if not isinstance(payload, dict):
        raise typer.BadParameter(f"{report_json_path} 顶层不是对象")
    ensure_writable_report_version(payload.get("schema_version"))
    endpoints = payload.get("endpoints")
    if not isinstance(endpoints, list):
        endpoints = []
        payload["endpoints"] = endpoints
    existing = {
        (str(e.get("kind")), str(e.get("value"))): e
        for e in endpoints if isinstance(e, dict)
    }
    grouped = {}
    evidence_keys = {}
    for ep in getattr(result, "endpoints", []):
        key = (ep.kind, ep.value)
        if key not in grouped:
            grouped[key] = deepcopy(ep)
            grouped[key].evidences = []
            evidence_keys[key] = set()
        for evidence in ep.evidences:
            identity = _config_probe_evidence_key(report_json._to_jsonable(evidence))
            if identity not in evidence_keys[key]:
                evidence_keys[key].add(identity)
                grouped[key].evidences.append(deepcopy(evidence))
    fresh = []
    added_evidence = 0
    for key in sorted(grouped):
        ep = grouped[key]
        ep.evidences.sort(key=lambda e: _json.dumps(_config_probe_evidence_key(report_json._to_jsonable(e))))
        if key in existing:
            target = existing[key]
            if not isinstance(target.get("evidences"), list):
                target["evidences"] = []
            known_evidence = {_config_probe_evidence_key(e) for e in target["evidences"] if isinstance(e, dict)}
            for evidence in ep.evidences:
                serialized = report_json._to_jsonable(evidence)
                identity = _config_probe_evidence_key(serialized)
                if identity not in known_evidence:
                    known_evidence.add(identity)
                    target["evidences"].append(serialized)
                    added_evidence += 1
            continue
        endpoints.append(report_json._to_jsonable(ep))
        fresh.append(ep)
    logger.info("[config_probe] 已有端点追加 %d 条证据", added_evidence)

    # ★meta 要在产 Lead **之前**取好：第四步的重打包隔离读的就是 meta 里的
    #   repack_identity 判定与人工放行墓碑。末尾的三分运行记录也写在这里。
    meta = payload.get("meta")
    if not isinstance(meta, dict):
        # meta 存在但不是 dict 时，原样保留在 meta_original 里再重建——直接覆盖会毁掉
        # 别人的数据，静默丢弃则会让"已回灌"这句话变成假话（三分记录压根没写进去）。
        if meta is not None:
            payload["meta_original"] = meta
        meta = {}
        payload["meta"] = meta

    # --- 新端点 → Lead ---------------------------------------------------
    # online=False：本命令只取配置对象，没做 WHOIS/ICP/ASN 归属查询。如实标注比假装查过好，
    # 想补归属另跑 `fxapk enrich`。
    leads = payload.get("leads")
    if not isinstance(leads, list):
        leads = []
        payload["leads"] = leads
    lead_keys = {
        (str(x.get("category")), str(x.get("value")))
        for x in leads if isinstance(x, dict)
    }
    added_leads = 0
    if fresh:
        candidates = build_endpoint_leads(fresh, online=False)
        _apply_default_advice(candidates)
        seal_base_advice(candidates)
        # 先去重、再隔离：审计块记的是**真正写进这份报告**的值，被去重丢掉的不算，
        # 否则账目与报告内容对不上。
        new_leads = []
        for lead in candidates:
            key = (lead.category.value, lead.value)
            if key in lead_keys:
                continue
            lead_keys.add(key)
            new_leads.append(lead)
        # ★第四步，与静态链（pipeline._stage_build_leads）和动态回灌（dynamic.merge）同一道闸。
        #   样本判为正版重打包时，配置服务器下发的域名/IP 属**被仿冒的正版厂商**，必须机制化
        #   降到「待核」——advice 的最高档是文书套打 / ioc --only-investigate / HTML 红标 /
        #   closure 的共同闸门，而本函数正是把 Lead 新接进这些出口的地方。
        quarantined = apply_repack_quarantine(new_leads, meta, endpoints=fresh)
        if quarantined:
            # 并入而非覆盖：目标报告多半已带静态侧的隔离记录，整块覆盖会把那批 values 抹掉
            # ——而它们是闭环兜底门放行时查的凭据。
            blob = meta.get("repack_quarantine")
            if not isinstance(blob, dict):
                blob = {"reason": _VERDICT_REPACK_SUSPECTED, "count": 0, "values": []}
                meta["repack_quarantine"] = blob
            merged = list(dict.fromkeys([*(blob.get("values") or []), *quarantined]))
            blob["values"] = merged
            blob["count"] = len(merged)
        for lead in new_leads:
            leads.append(report_json._to_jsonable(lead))
        added_leads = len(new_leads)

    runs = meta.get("config_probe_runs")
    if not isinstance(runs, list):
        runs = []
    runs.append(result.to_meta())  # type: ignore[attr-defined]
    meta["config_probe_runs"] = runs
    meta["config_probe_run"] = runs[-1]  # 最近一次，供只看单次的消费方

    # ★真取到字节的 outcome 还要汇进 remote_config_artifacts —— 那是 config-chain 组装、
    #   corpus 跨样本「同一份配置对象」串联、closure 解密三处**唯一**读的键
    #   （pipeline 内的授权档下载写的也是它）。只写 config_probe_runs 的话，同一份配置
    #   能不能串案就取决于走哪条路取回，控制链还会永远缺最后一段。
    artifacts = meta.get("remote_config_artifacts")
    if not isinstance(artifacts, list):
        artifacts = []
    known = {
        (str(a.get("source_url")), str(a.get("sha256")))
        for a in artifacts if isinstance(a, dict)
    }
    for outcome in getattr(result, "outcomes", []):
        if not outcome.sha256:  # 没取到字节的（planned/failed）不是 artifact
            continue
        if (outcome.url, outcome.sha256) in known:
            continue
        known.add((outcome.url, outcome.sha256))
        outcome_record = outcome.to_dict()
        # 形状与 pipeline._fetch_decode_one 的返回逐字段对齐——消费方按名取值，
        # 差一个字段就会在另一条路上静默取到 None。
        artifacts.append({
            "source_url": outcome.url,
            "sha256": outcome.sha256,
            "size": outcome.size,
            "decoded": outcome.decoded,
            "decode_chain": list(outcome.decode_chain),
            "domains": list(outcome.domains),
            "ips": list(outcome.ips),
            "stored_path": outcome.stored_path,
            "fields": outcome_record["fields"],
            "transforms": outcome_record["transforms"],
            "material": outcome_record["material"],
            "gaps": outcome_record["gaps"],
        })
    if artifacts:
        meta["remote_config_artifacts"] = artifacts

    # ★网络模式痕迹要如实：这条命令真的向目标发过请求，报告不能再声称自己全程被动。
    #   只升不降——静态那轮是 passive 是事实，但"此后又做过授权档主动取回"同样是事实，
    #   而 corpus 与 jsonl 把 mode 当可信度/可复现性的依据在读。
    if getattr(result, "authorized", False):
        meta["mode"] = ANALYSIS_MODE_AUTHORIZED_ACTIVE

    atomic_write_text(path, _json.dumps(payload, ensure_ascii=False, indent=2))
    return len(fresh), added_leads


@app.command(name="port-normalize")
def port_normalize_cmd(
    declared_path: str = typer.Option(..., "--declared", help='声明端口 JSON：{"IP": 端口} 或 [{"ip":…,"port":…}]（解密所得，本命令只读不存）。'),
    report_path: str = typer.Option("", "--report", help="report.json：从中取实测端口（enrichment.runtime.remote_endpoints）。"),
    observed_path: str = typer.Option("", "--observed", help='实测端口 JSON（替代 --report）：{"IP": [端口,…]}。'),
    min_support: int = typer.Option(3, "--min-support", help="最少配对数，低于此不给确认结论。"),
) -> None:
    """用实测端口反推「配置声明端口 → 真实连接端口」的归一化变换（A2 静态×动态交叉校验）。

    部分家族配置里存的是 raw 端口，运行时再按固定规则算真实端口。本命令把**解密所得的声明端口**与
    **fxapk 实测到的连接端口**按 IP 配对，在有界假设空间里找能解释全部配对的最简变换，并给出支持/反例明细。

    ★ 不产生任何端点：observed 侧全是实测值，输出是**可证伪的变换假设**。配对太少或过于齐整时判
    degenerate、拒绝给结论——宁可说数据不足，也不给凑出来的公式。纯离线，绝不联网。
    """
    from pathlib import Path as _Path

    from fxapk.config.port_norm import (
        build_pairs,
        infer_port_transform,
        observed_ports_from_report,
    )

    from fxapk.core.json_io import SMALL_JSON_MAX_BYTES, load_json_file

    def _load(path: str, what: str) -> object:
        try:
            return load_json_file(_Path(path), limit=SMALL_JSON_MAX_BYTES)
        except Exception as exc:  # noqa: BLE001 — CLI 边界：坏输入give 明确退出码
            typer.echo(f"错误：读取{what}失败（{path}）：{safe_exception_text(exc)}", err=True)
            raise typer.Exit(code=2) from None

    raw_declared = _load(declared_path, "--declared")
    declared: dict[str, int] = {}
    if isinstance(raw_declared, dict):
        declared = {str(k): v for k, v in raw_declared.items() if isinstance(v, int)}
    elif isinstance(raw_declared, list):
        for item in raw_declared:
            if isinstance(item, dict) and isinstance(item.get("port"), int):
                declared[str(item.get("ip") or "")] = item["port"]
    if not declared:
        typer.echo('错误：--declared 应为 {"IP": 端口} 或 [{"ip":…,"port":…}]，且端口为整数。', err=True)
        raise typer.Exit(code=2)

    if observed_path:
        raw_obs = _load(observed_path, "--observed")
        observed = {
            str(k): {p for p in v if isinstance(p, int)}
            for k, v in (raw_obs or {}).items()
            if isinstance(v, list)
        } if isinstance(raw_obs, dict) else {}
    elif report_path:
        observed = observed_ports_from_report(_load(report_path, "--report"))
    else:
        typer.echo("错误：须给 --report 或 --observed 之一（实测端口来源）。", err=True)
        raise typer.Exit(code=2)

    pairs, ambiguous, unmatched = build_pairs(declared, observed)
    res = infer_port_transform(pairs, min_support=min_support)
    best = res.best
    _echo_pretty_json({
        "pair_count": len(res.pairs),
        "degenerate": res.degenerate,
        "degenerate_reason": res.degenerate_reason,
        "ambiguous_ips": ambiguous,
        "unmatched_ips": unmatched,
        "notes": res.notes,
        "confirmed": None if best is None else {
            "form": best.form, "constant": best.constant,
            "formula": best.formula, "support": best.support_count,
        },
        "candidates": [
            {
                "form": c.form, "constant": c.constant, "formula": c.formula,
                "support": c.support_count, "contradicted": len(c.contradicted),
                "confirmed": c.confirmed,
            }
            for c in res.candidates
        ],
    })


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


def _defer_cdp_pre_observer(
    report: Report, out: str, formats: list[str], base: str, web_supplement: str | None,
    delivery_sink: list[object] | None = None,
) -> None:
    from fxapk.core.web_supplement_runtime import route_stripped_cdp

    route_stripped_cdp(
        report, web_supplement, None,
        dynamic=True, device=True, observer_started=False,
    )
    meta = getattr(report, "meta", None)
    if isinstance(meta, dict) and meta.get("web_supplement_runtime"):
        written = _write_reports(report, Path(out), formats, base)
        if delivery_sink is not None:
            delivery_sink.append(written)


def _run_dynamic_after_static(
    apk_path: str, package: str, out: str, report: Report, formats: list[str], base: str,
    web_supplement: str | None = None,
    delivery_sink: list[object] | None = None,
) -> None:
    """--dynamic：静态完成且有设备时，顺序执行 unpack + capture，并把运行时端点并回主报告。

    两个动态模块均惰性导入，缺失时打印"该功能未安装"并跳过，绝不崩主流程。
    capture done/degraded 后，惰性 import merge，从本次 capture 列出的 runtime_report.json 读回运行时端点，
    去重并入静态 report.endpoints、按 infra 分级生成线索、重渲 report.html/json，
    让真·C2 进入主线索清单而非游离在 runtime_report.json。合并失败不影响已产出静态报告。
    """
    typer.echo("")
    typer.echo("===== 动态补全（真机） =====")

    try:
        from fxapk.dynamic import unpack as _unpack
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.unpack 不可用，跳过脱壳。")
    else:
        try:
            _print_dynamic_result("脱壳", _unpack.run(apk_path, out=out, reanalyze=True))
        except Exception:
            logger.exception("动态脱壳执行异常（不影响已产出的静态报告）")
            typer.echo("脱壳执行异常（详见日志），已跳过。")

    if not package:
        typer.echo("未知包名，跳过抓包（capture 需目标包名）。")
        _defer_cdp_pre_observer(report, out, formats, base, web_supplement, delivery_sink)
        return

    if _report_aliases_runtime_artifact(out, formats, base):
        typer.echo(
            f"报告文件 {base}.json 与抓包原始产物 runtime_report.json 是同一个文件"
            "（同名，或输出目录不区分大小写，或是硬链接/符号链接），跳过抓包以免互相覆盖；"
            "请把 APK 改成别的文件名，或用 --out 换一个输出目录后重跑。"
        )
        _defer_cdp_pre_observer(report, out, formats, base, web_supplement, delivery_sink)
        return

    try:
        from fxapk.dynamic import capture as _capture
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.capture 不可用，跳过抓包。")
        _defer_cdp_pre_observer(report, out, formats, base, web_supplement, delivery_sink)
        return

    try:
        from fxapk.core.models import AnalysisConfig
        from fxapk.core.web_supplement_runtime import make_capture_observer

        observer = make_capture_observer(
            AnalysisConfig(out_dir=out, web_supplement=web_supplement, hermes="off"),
            report=report, publish_dir=out,
        )
        capture_result = _capture.run(package, out=out, web_observer=observer)
    except Exception:
        logger.exception("动态抓包执行异常（不影响已产出的静态报告）")
        typer.echo("抓包执行异常（详见日志），已跳过。")
        _defer_cdp_pre_observer(report, out, formats, base, web_supplement, delivery_sink)
        return

    _print_dynamic_result("抓包", capture_result)
    meta = getattr(report, "meta", None)
    if isinstance(meta, dict) and meta.get("web_supplement_runtime"):
        written = _write_reports(report, Path(out), formats, base)
        if delivery_sink is not None:
            delivery_sink.append(written)

    # 抓包跑完（done）或跑完但无可用证据（degraded）都并回主报告并重渲：degraded 的采集质量与
    # 读取缺口必须进报告，否则可见性会把「抓过、没拿到」误记成「未做运行时观测」。skipped/error 不调 merge。
    status = capture_result.get("status") if isinstance(capture_result, dict) else None
    from fxapk.dynamic import STATUS_DEGRADED, STATUS_DONE

    if status not in (STATUS_DONE, STATUS_DEGRADED):
        return

    _merge_runtime_into_report(
        capture_result, out, report, formats, base, delivery_sink=delivery_sink,
    )


def _report_aliases_runtime_artifact(out: str, formats: list[str], base: str) -> bool:
    """``<base>.json`` 与 capture 写在同目录的 runtime_report.json 是否同一文件。

    同名时静态报告会被原始产物覆盖，重渲又会覆盖原始产物。只看实际文件身份：
    名字完全相同必冲突；两者都存在时按 samefile 认（覆盖不区分大小写的目录与硬链接/符号链接）；
    仅大小写不同且都不存在时，探测输出目录是否区分大小写。区分大小写的目录里
    ``Runtime_Report.json`` 与 ``runtime_report.json`` 是两个文件，不算冲突。
    """
    if "json" not in formats:
        return False
    rendered = Path(out) / f"{base}.json"
    raw = Path(out) / "runtime_report.json"
    if rendered.name == raw.name:
        return True
    folded = rendered.name.casefold() == raw.name.casefold()
    try:
        rendered_exists, raw_exists = rendered.exists(), raw.exists()
        if rendered_exists and raw_exists:
            return rendered.samefile(raw)
        if rendered_exists or raw_exists or not folded:
            # 一个在、一个不在：两个名字指向不同目录项。
            return False
        return _directory_folds_case(Path(out))
    except OSError:
        # 无法确认身份时只对仅大小写不同的名字保守拒绝。
        return folded


def _directory_folds_case(directory: Path) -> bool:
    """在 ``directory`` 里独占创建一个探测文件，看换大小写的名字能否访问到它；用完即删。"""
    import uuid

    probe = directory / f".fxapk-case-probe-{uuid.uuid4().hex}"
    with open(probe, "x", encoding="utf-8"):
        pass
    try:
        return probe.with_name(probe.name.upper()).exists()
    finally:
        probe.unlink(missing_ok=True)


def _merge_runtime_into_report(
    capture_result: object, out: str, report: Report, formats: list[str], base: str,
    delivery_sink: list[object] | None = None,
) -> None:
    """把 capture 抓到的运行时端点并回主报告并重渲；任何失败不破坏已产出的静态报告。"""
    # 只认本次 capture 列出的产物：目录里的同名旧文件可能来自上一次运行或别的样本。
    runtime_path = _resolve_runtime_report_path(capture_result)

    try:
        from fxapk.dynamic import merge as _merge
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.merge 不可用，跳过运行时端点并入。")
        return

    receipts: list[object] = delivery_sink if delivery_sink is not None else []
    if not runtime_path:
        typer.echo(
            "抓包未列出本次写出的 runtime_report.json，不并入（目录里的旧文件不算本次证据）；"
            "报告的运行时输入记为不可用。"
        )
        try:
            stats = _merge.record_runtime_report_not_listed(
                report, out, base, formats=formats, on_progress=lambda m: typer.echo(f"... {m}"),
            )
            delivery = stats.get("report_delivery")
            if delivery is not None:
                receipts.append(delivery)
            if isinstance(delivery, ReportDelivery) and delivery.blocks_success():
                typer.echo("报告重渲未完成。", err=True)
        except Exception:
            logger.exception("记录运行时输入缺口/重渲异常（不影响已产出的静态报告）")
            typer.echo("运行时输入缺口未能写入报告（详见日志），静态报告不受影响。")
            required = tuple(fmt for fmt in formats if fmt in ("json", "html"))
            receipts.append(ReportDelivery(required, (), required, ()))
    else:
        try:
            stats = _merge.merge_and_rerender(
                report,
                None,
                out,
                base,
                formats=formats,
                on_progress=lambda m: typer.echo(f"... {m}"),
                runtime_report_path=runtime_path,
            )
            merged = stats.get("merged", 0)
            new_leads = stats.get("new_leads", 0)
            report_paths = stats.get("report_paths") or []
            typer.echo(
                f"运行时端点并入：新增端点 {merged}，新增线索 {new_leads}；"
                f"重渲报告 {len(report_paths)} 份"
            )
            for p in report_paths:
                typer.echo(f"  - {p}")
            delivery = stats.get("report_delivery")
            if delivery is not None:
                receipts.append(delivery)
            if isinstance(delivery, ReportDelivery) and delivery.blocks_success():
                typer.echo("报告重渲未完成。", err=True)
        except Exception:
            logger.exception("运行时端点并入/重渲异常（不影响已产出的静态报告）")
            typer.echo("运行时端点并入异常（详见日志），静态报告不受影响。")
            required = tuple(fmt for fmt in formats if fmt in ("json", "html"))
            receipts.append(ReportDelivery(required, (), required, ()))
    # 旁文件按最终落盘内容重算，不留覆盖前的哈希。json/html 都经同目录暂存再原子替换：
    # 重渲失败时目录里仍是本次更早写成的完整产物，哈希的是它；回执里的 failed 照常保留。
    _write_sha256_sidecar(
        Path(out), base,
        [Path(out) / f"{base}.{fmt}" for fmt in ("json", "html", "pdf")
         if any(isinstance(item, ReportDelivery) and fmt in item.written for item in receipts)],
    )


def _resolve_runtime_report_path(capture_result: object) -> str:
    """只认 capture 返回的 report_paths 里列出的 runtime_report.json；没列出 → 空串（不回退旧文件）。"""
    if isinstance(capture_result, dict):
        for p in capture_result.get("report_paths") or []:
            if isinstance(p, str) and Path(p).name == "runtime_report.json":
                return p
    return ""


def _report_from_json_dict(payload: dict) -> Report:
    """Backward-compatible wrapper around the shared report loader."""
    from fxapk.core.report_io import report_from_dict

    return report_from_dict(payload)


def _rerender_html_if_present(report_json_path: str) -> str:
    """``--into`` 回灌改了 report.json 后：若**同目录同名** ``<base>.html`` 存在，则据改后的
    report.json 复用 report.html 渲染入口重渲该 html，让台账新增线索同步进人读报告。

    返回重渲的 html 路径；同目录无对应 html 则不重渲、不新建（返回空串）。绝不抛——读/解析/
    渲染失败只 logging 并返回空串，不影响已回灌的 report.json（--into 主产物）。
    """
    from fxapk.core.json_io import REPORT_JSON_MAX_BYTES, load_json_file

    rp = Path(report_json_path)
    html_path = rp.with_suffix(".html")
    if not html_path.is_file():
        return ""  # 无对应 report.html：不主动生成（尊重用户只要 JSON 的场景）
    try:
        payload = load_json_file(rp, limit=REPORT_JSON_MAX_BYTES)
        if not isinstance(payload, dict):
            logger.warning("[cli] --into 重渲跳过：report.json 顶层非对象：%s", rp)
            return ""
        report = _report_from_json_dict(payload)
        from fxapk.report import html as report_html

        report_html.render(report, str(html_path))
        return str(html_path)
    except Exception:
        logger.exception("[cli] --into 后重渲 report.html 失败（已忽略，不影响 report.json）：%s", html_path)
        return ""


@app.command(name="leak-scan")
def leak_scan_cmd(
    diff_path: str = typer.Option(
        "", "--diff", help="unified diff 文件；'-' 表示从 stdin 读。缺省则自动取 git diff。"
    ),
    base: str = typer.Option(
        "", "--base", help="与该 git ref 比（CI 里给 PR 的 base，如 origin/master）。"
    ),
    staged: bool = typer.Option(
        False, "--staged", help="扫已 staged 的改动（pre-commit hook 用）。"
    ),
    paths: list[str] = typer.Option(
        [], "--path", help="改为全量扫这些路径（文件或目录，目录递归展开）。"
    ),
    tracked: bool = typer.Option(
        False,
        "--tracked",
        help="全树门禁模式：只扫 --path 下 git 已跟踪的文件，枚举不到即 exit 2。",
    ),
    strict: bool = typer.Option(
        False, "--strict", help="把 domain / context 两条噪音较大的判据也升级为阻断。"
    ),
) -> None:
    """扫**新增内容**里不该进公开仓库的字面值。

    七条判据：公网 IP、疑似凭据、域名、语境框架词，以及三条**案件值**判据——
    中文人名（「<姓名>案」语境）、联系方式（QQ / 微信 / Telegram）、二开改包样本包名。

    默认判据只施加在 diff 的新增行上（PR 门禁）。``--path`` 改为全量扫描：目录会**递归
    展开**，``--tracked`` 进一步收窄为"只扫 git 已跟踪文件"，用作全树门禁。

    ★``--path`` 曾是个**假绿门禁**：目录被当成"读不动的文件"静默跳过，
    ``leak-scan --path fxapk --path tests`` 输出"未发现泄漏嫌疑" + exit 0，
    看起来全树干净、实际一个文件都没扫。现在扫不到即 exit 2，"少扫了"绝不与"扫全了"同形。

    默认阻断的是精确、误报可控的那几条：``ip`` / ``secret`` / ``person_name`` /
    ``contact`` / ``package`` / ``exemption``；``domain`` / ``context`` 天生噪音大，
    如实报告但不变红，``--strict`` 才升级为阻断。

    ★案件值判据（人名 / 联系方式 / 包名）的 finding **只报形态不回显原值**：公开仓库的
    CI 日志同样公开，把真名、QQ 号原样打进 Actions 输出等于换个地方泄漏。要看具体是什么，
    打开 finding 指出的那一行。

    放行某行请加行内注释 ``leak-scan: allow <理由>``——理由必须写，无理由的豁免本身即一条阻断项。

    退出码：0 = 无阻断项；1 = 有阻断项；2 = 取不到 diff / 目标路径枚举失败。纯本地，绝不联网。
    """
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


def main() -> None:
    """[project.scripts] 入口。"""
    # 入口先开 UTF-8 环境：修控制台中文乱码 + 让后续 adb/frida 子进程自动带 UTF-8
    # （Windows 默认 GBK，否则读子进程输出遇非 GBK 字节会崩）。
    from fxapk.core.dotenv import load_dotenv
    from fxapk.core.logsetup import setup_logging
    from fxapk.core.utf8 import enable_utf8_runtime

    enable_utf8_runtime()
    # 装「错误定位标识」日志格式器（WARNING+ 末尾带 [@模块.函数:行号]，便于按日志反馈定位）。
    setup_logging()
    # 从项目根 .env 兜底加载密钥（FXAPK_SHODAN_KEY 等）；真实环境变量优先，绝不抛。
    # Public offline entrypoints also run in pre-commit/CI; they never need keys.
    # Keep loading for analysis and other existing commands for compatibility.
    import sys

    argv = sys.argv[1:]
    filtered_argv = [arg for arg in argv if arg not in ("--disable-rea", "--disable-ebpf")]
    if not (filtered_argv[:1] in (["leak-scan"], ["ui"]) or filtered_argv in (["--version"], ["--help"])):
        load_dotenv()
    _register_plugins_for(argv)
    app()


if __name__ == "__main__":
    main()
