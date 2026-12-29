"""动态子命令：脱壳、重打包、抓包、设备体检、一把梭与运行时结果回灌（自 ``fxapk.cli`` 拆出）。"""

from __future__ import annotations

import importlib
import json
import logging
from pathlib import Path
from typing import Any
import typer
from fxapk.core.redact import safe_exception_text
from fxapk.core.models import (
    Report,
)
from fxapk.core.evidence_archive import Compression
from fxapk.commands._shared import (
    _exit_if_report_delivery_failed,
    _parse_formats,
)
from fxapk.commands._result_display import (
    _print_dynamic_result,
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


def unpack_impl(
    apk: Path,
    out: str | None,
    reanalyze: bool,
) -> None:
    _facade()._require_single_apk(apk)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        from fxapk.dynamic import unpack as _unpack
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.unpack 不可用（动态脱壳模块尚未就绪）。")
        raise typer.Exit(code=1) from None

    out = _facade()._resolve_out(out, apk)  # 未给 --out → 默认落到 APK 同目录下的 out/
    result = _unpack.run(str(apk), out=out, reanalyze=reanalyze)
    _print_dynamic_result("脱壳", result)
    # 业务失败返回非零退出码：error→1 / skipped（缺 root/frida 等前置）→2，正常→0。
    _facade()._raise_exit_for_status(result.get("status") if isinstance(result, dict) else None)


def repackage_impl(
    apk: Path,
    out: str | None,
) -> None:
    _facade()._require_single_apk(apk)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        from fxapk.dynamic import repackage as _repackage
    except ImportError:
        typer.echo("该功能未安装：fxapk.dynamic.repackage 不可用。")
        raise typer.Exit(code=1) from None

    out = _facade()._resolve_out(out, apk)  # 未给 --out → 默认落到 APK 同目录下的 out/
    result = _repackage.run(str(apk), out=out)
    _print_dynamic_result("去壳重打包", result)
    # 业务失败返回非零退出码：error→1 / skipped（缺 unpack 产物/apksigner/设备）→2，正常→0。
    _facade()._raise_exit_for_status(result.get("status") if isinstance(result, dict) else None)


def capture_impl(
    package: str,
    out: str | None,
    duration: int,
    serial: str | None,
    mode: str,
    allow_behavior_modification: bool,
    antidetect: str,
    tls_backend: str,
    android_ui: bool,
    archive_out: Path | None,
    archive_compression: Compression,
    mirror: bool = True,
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # 抓包必经 adb（frida -U / mitmproxy 走设备），finally 收掉自起的 adb server。
    _adb_owned = _facade()._adb_owned_at_start()  # ★P0-5：起手判 adb server 归属（外部/仍在 pull 则收尾不杀）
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

        directory = Path(_facade()._resolve_out_cwd(out)) if archive_out is None or out is not None else None
        try:
            with EvidenceOutput(directory, archive_out, lambda event: typer.echo(json.dumps(event), err=True),
                                compression=archive_compression.value) as destination:
                tls_extra: dict[str, Any] = {"tls_backend": tls_backend} if tls_backend != "auto" else {}
                result = _capture.run(
                    package, out=str(destination.path), duration=duration, serial=serial,
                    mode=mode, allow_behavior_modification=allow_behavior_modification, antidetect=antidetect,
                    android_ui=android_ui, mirror=mirror, **tls_extra,
                )
            if archive_out:
                result = destination.display(result)
                typer.echo(json.dumps({"archive": str(archive_out), "storage": destination.storage}))
        except ArchiveError as error:
            typer.echo(json.dumps({"state": "failed", "reason_codes": [str(error)]}), err=True)
            raise typer.Exit(2 if str(error) == "choose_output_directory_or_archive" else 6) from error
        _print_dynamic_result("抓包", result)
        # 业务失败返回非零退出码（在 adb 清理 finally 之前抛，仍会穿过 finally 收 server）。
        _facade()._raise_exit_for_status(result.get("status") if isinstance(result, dict) else None)
        if destination.storage and destination.storage["state"] != "verified":
            raise typer.Exit(5)
    finally:
        _facade()._cleanup_adb_quiet(_adb_owned)


def doctor_impl(
    serial: str,
    auto_fix: bool,
    profile: str,
) -> None:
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
    _adb_owned = _facade()._adb_owned_at_start()
    try:
        typer.echo("===== 设备基础信息 =====" if device_only else "===== 动态环境体检 =====")
        result = _doctor.run(
            serial=serial or None,
            auto_fix=auto_fix and not device_only,
            profile=profile,
            on_progress=lambda m: typer.echo(f"... {m}"),
        )
        _facade()._print_doctor_result(result)
        if not result.get("ok", False):
            raise typer.Exit(code=1)
    finally:
        _facade()._cleanup_adb_quiet(_adb_owned)


def auto_impl(
    apk: Path,
    out: str | None,
    online: bool,
    auto_fix: bool,
    three_rounds: bool,
    duration: int,
    fmt: str,
    repackage: bool,
    allow_behavior_modification: bool,
    antidetect: str,
    tls_backend: str,
    auto_bypass: bool,
    strict_unmodified_closure: bool,
    android_ui: bool,
    strict_case: bool,
    mode: str,
    deep_enrich: bool | None,
    web_supplement: str | None,
    typer_ctx: typer.Context,
    mirror: bool = True,
) -> None:
    _facade()._require_single_apk(apk)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # auto 流水线含体检/脱壳/抓包，全经 adb；finally 收掉自起的 adb server。
    _adb_owned = _facade()._adb_owned_at_start()  # ★P0-5：起手判 adb server 归属（外部/先前存在则收尾不杀）
    try:
        try:
            from fxapk.dynamic import auto as _auto
        except ImportError:
            typer.echo("该功能未安装：fxapk.dynamic.auto 不可用（一键全自动模块尚未就绪）。")
            raise typer.Exit(code=1) from None

        formats = _parse_formats(fmt)
        _facade()._validate_mode(mode)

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
            except (_facade().click.Abort, EOFError, KeyboardInterrupt) as exc:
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
        out = _facade()._resolve_out(out, apk)  # 未给 --out → 默认落到 APK 同目录下的 out/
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
            mirror=mirror,
            web_supplement=web_supplement,
            **tls_extra,
        )
        if isinstance(result, dict) and result.get("status") == "cancelled":
            _facade()._print_auto_result(result)
            if result.get("cancel_reason") == "closure_interrupted":
                typer.echo("已取消：案件闭环未完成。", err=True)
            else:
                typer.echo("已取消：停止后续抓包、旁路和闭环。", err=True)
            from fxapk.dynamic.cancel import CANCEL_EXIT_CODE

            raise typer.Exit(code=CANCEL_EXIT_CODE)
        _facade()._print_auto_result(result)
        _exit_if_report_delivery_failed(
            result.get("report_delivery") if isinstance(result, dict) else None
        )
        if strict_case:
            status = result.get("status") if isinstance(result, dict) else "failed"
            code = _facade().closure_exit_code(status)
            if code:
                raise typer.Exit(code=code)
    finally:
        _facade()._cleanup_adb_quiet(_adb_owned)


def capture_plan_cmd_impl(
    report_json: Path,
    as_json: bool,
) -> None:
    try:
        report = _facade()._read_report_json(report_json, read_error="读取报告失败")

        from fxapk.dynamic import capture_plan

        if as_json:
            import dataclasses

            decision = capture_plan.decide_capture(report)
            _facade()._echo_pretty_json(dataclasses.asdict(decision))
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
            if isinstance(delivery, _facade().ReportDelivery) and delivery.blocks_success():
                typer.echo("报告重渲未完成。", err=True)
        except Exception:
            logger.exception("记录运行时输入缺口/重渲异常（不影响已产出的静态报告）")
            typer.echo("运行时输入缺口未能写入报告（详见日志），静态报告不受影响。")
            required = tuple(fmt for fmt in formats if fmt in ("json", "html"))
            receipts.append(_facade().ReportDelivery(required, (), required, ()))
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
            if isinstance(delivery, _facade().ReportDelivery) and delivery.blocks_success():
                typer.echo("报告重渲未完成。", err=True)
        except Exception:
            logger.exception("运行时端点并入/重渲异常（不影响已产出的静态报告）")
            typer.echo("运行时端点并入异常（详见日志），静态报告不受影响。")
            required = tuple(fmt for fmt in formats if fmt in ("json", "html"))
            receipts.append(_facade().ReportDelivery(required, (), required, ()))
    # 旁文件按最终落盘内容重算，不留覆盖前的哈希。json/html 都经同目录暂存再原子替换：
    # 重渲失败时目录里仍是本次更早写成的完整产物，哈希的是它；回执里的 failed 照常保留。
    _facade()._write_sha256_sidecar(
        Path(out), base,
        [Path(out) / f"{base}.{fmt}" for fmt in ("json", "html", "pdf")
         if any(isinstance(item, _facade().ReportDelivery) and fmt in item.written for item in receipts)],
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
