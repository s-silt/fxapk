"""fxapk.dynamic.auto — 一键全自动流水线（零 AI，确定性编排）。

取证用途：对取证样本自身在分析机上做运行时观测，产出端点/密钥/独特串等线索，不面向任何第三方基础设施。

把已有的离散能力串成一条「按下即跑」的确定性流水线，供 CLI ``fxapk auto`` 与
将来的 GUI 单按钮直接程序化调用：

    1. doctor.run    —— 动态前置环境自检 + 自修（设备/root/frida/mitmproxy/CA）。
    2. 静态分析      —— load_apk → pipeline.run → 写 report.{html,json}，得包名。
    3. 脱壳 unpack   —— 有设备才跑（frida-dexdump dump 隐藏 DEX 并自动回灌重分析）。
    4. 抓包 capture  —— 有设备 + 有包名才跑；先经 confirm 回调提示用户操作 app 触发网络。
    5. 合并 merge    —— 抓包成功则把运行时端点并回主报告并重渲，真·C2 进主线索清单。
    6. 案件闭环      —— 多源再富化 + 五层归因 + 动态证据质量验收，写回主报告。

设计铁律（与 dynamic.__init__ / doctor / unpack / capture / merge 一致，GUI-ready / exe-ready）：

- **核心模块禁 print / typer.* / sys.exit / input()**；仅 logging + 可选 on_progress/confirm
  回调 + 结构化返回。CLI ``auto`` 命令是唯一可 typer.echo / 交互的薄包装。
- ``run`` **绝不把异常抛给调用方**：每一步独立 try/except，单步失败记 status="error"
  但**不中断后续步骤**（失败不中断）；整体再有外层兜底转结构化结果。
- 每个 except 必 logging（warning/exception），不裸 pass、不静默吞错。
- 分阶段前 on_progress 上报进度；回调异常吞掉 + logging，防 GUI 回调炸内核。
- 全量 type hints；Callable 从 collections.abc 导入。

返回结构::

    {
        "steps": [
            {"name": str, "status": "done"|"skipped"|"error"|"degraded", "detail": str},
            ...
        ],
        "report_paths": list[str],   # 产出/重渲的报告路径（去重，保持顺序）
        "package_name": str,         # 静态分析解析出的包名（未知则空串）
        "out_dir": str,              # 报告输出目录
    }
"""

from __future__ import annotations

import contextvars
import hashlib
import json
import logging
import re
from collections.abc import Callable, Iterable, Mapping
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Final, Literal, NotRequired, TypedDict, TYPE_CHECKING

from fxapk.core import device
from fxapk.dynamic.cancel import AutoCancelled
from fxapk.dynamic.mirror import mirror_session
from fxapk.plugins.contracts import CaptureRoundContext, AndroidUiPlugin
from fxapk.core.models import ANALYSIS_MODE_PASSIVE, AnalysisConfig, Report
from fxapk.core.report_naming import report_base
from fxapk.core.stage_preservation import (
    extend_phase_history,
    merge_carried_evidence,
    preserved_web_meta,
)

META_WRITE_OWNER = "dynamic.auto"
META_WRITE_CATEGORIES = {
    'artifact_lineage': 'signal',
    '_web_supplement_raws': 'record',
    'capture_apk_identity': 'record',
    'capture_rounds': 'record',
    'capture_quality': 'coverage',
    'capture_adaptation': 'record',
    'cross_round_decryption': 'record',
    'capture_safety_comparison': 'coverage',
    'online': 'signal',
    'target_serial': 'record',
    'web_observation_plan': 'coverage',
    'web_observations': 'record',
    'web_supplement': 'coverage',
    'web_supplement_runtime': 'record',
}
META_WRITE_KEYS = frozenset(META_WRITE_CATEGORIES)

if TYPE_CHECKING:
    from fxapk.core.report_delivery import ReportDelivery


StepStatus = Literal["done", "skipped", "error", "degraded"]


class StepResult(TypedDict):
    """Existing step projection; typing does not establish evidence or authority."""

    name: str
    status: StepStatus
    detail: str


class RunResult(TypedDict):
    """Keep execution steps, closure and delivery as independent result axes."""

    status: str
    closure: dict[str, object]
    strict_case: bool
    steps: list[StepResult]
    report_paths: list[str]
    package_name: str
    out_dir: str
    report_delivery: ReportDelivery | None
    cancel_reason: NotRequired[str]


logger = logging.getLogger(__name__)

# 线程/协程局部容器：在 _run_doctor 返回 StepResult（保持既有签名与测试 mock 兼容）的同时，
# 把 doctor.run 探测到的「设备 root」真值回传给 auto.run，供默认 rooted auto-bypass 决策使用。
_DOCTOR_ROOT_SINK: contextvars.ContextVar[dict[str, bool] | None] = contextvars.ContextVar(
    "_DOCTOR_ROOT_SINK", default=None
)

# 步骤名常量（避免裸字符串漂移；CLI / 测试以此识别步骤）。
_STEP_DOCTOR = "环境体检"
_STEP_STATIC = "静态分析"
_STEP_INSTALL = "安装到设备"
_STEP_UNPACK = "脱壳"
_STEP_REPACKAGE = "去壳重打包"
_STEP_CAPTURE = "抓包"
# ★P0-c 第二遍（旁路）专用步骤名：与第一遍分开命名，否则同名步骤在 steps 里出现两次、
#   消费方（CLI 展示 / 批量汇总）分不清哪条属于哪一遍，"重打包 skipped" 也会被误读成第一遍出了问题。
_STEP_BYPASS = "旁路轮（行为修改）"
_STEP_BYPASS_REPACKAGE = "旁路轮·去壳重打包"
_STEP_BYPASS_CAPTURE = "旁路轮·抓包"
_STEP_MERGE = "合并运行时端点"
_STEP_CLOSE = "案件闭环"

# 步骤状态常量（与 DynamicResult 的 status 取值口径一致）。
_DONE: Final = "done"
_SKIPPED: Final = "skipped"
_ERROR: Final = "error"
# 抓包跑完但无可用证据路径（与 dynamic.STATUS_DEGRADED 同值）。第一遍即便 degraded 也算「跑出了基线」，
# 可据以判断要不要旁路——它与「压根没跑起来」（skipped/error）是两回事。
_DEGRADED: Final = "degraded"

# 默认报告格式（与 merge / cli 口径一致）。
_DEFAULT_FORMATS = ["html", "json"]


def _emit(on_progress: Callable[[str], None] | None, msg: str) -> None:
    """安全调用进度回调：None 跳过；回调抛异常吞掉 + logging，防 GUI 回调炸内核。"""
    logger.info("[auto] %s", msg)
    if on_progress is None:
        return
    try:
        on_progress(msg)
    except Exception:
        logger.exception("[auto] on_progress 回调异常（已忽略）")


def _confirm(confirm: Callable[[str], object] | None, msg: str) -> bool:
    """抓包前确认。None 表示调用方在读取前就选定了非交互，按原授权继续。

    返回 False、Abort、KeyboardInterrupt，或回调自己失败，都不是同意。
    这些情况抛 ``AutoCancelled``，调用方停止尚未发生的抓包、旁路和闭环。
    """
    if confirm is None:
        logger.info("[auto] confirm 为空，确认前跳过交互，按原授权继续")
        return True
    try:
        result = confirm(msg)
    except AutoCancelled:
        raise
    except KeyboardInterrupt as exc:
        raise AutoCancelled("confirm_cancelled") from exc
    except Exception as exc:
        if type(exc).__name__ == "Abort":
            raise AutoCancelled("confirm_cancelled") from exc
        logger.exception("[auto] confirm 回调失败，停止后续抓包")
        raise AutoCancelled("confirm_callback_failed") from exc
    if result is False:
        raise AutoCancelled("confirm_refused")
    return True


def _step(name: str, status: StepStatus, detail: str) -> StepResult:
    """构造单步结果。"""
    return {"name": name, "status": status, "detail": detail}


def _finish_run(
    *,
    status: str,
    closure: dict[str, object],
    strict_case: bool,
    steps: list[StepResult],
    report_paths: list[str],
    package_name: str,
    out_dir: str,
    delivery_sink: list[object],
    cancel_reason: str = "",
) -> RunResult:
    """组装 run 的返回。写出回执与闭环状态分开，取消不改写成闭环失败。"""
    from fxapk.core.report_delivery import combine_deliveries

    payload: RunResult = {
        "status": status,
        "closure": closure,
        "strict_case": bool(strict_case),
        "steps": steps,
        "report_paths": report_paths,
        "package_name": package_name,
        "out_dir": out_dir,
        "report_delivery": combine_deliveries(delivery_sink),
    }
    if cancel_reason:
        payload["cancel_reason"] = cancel_reason
    return payload


def run(
    apk_path: str,
    *,
    out_dir: str = "out",
    online: bool = True,
    auto_fix: bool = True,
    capture_duration: int = 60,
    three_rounds: bool = False,
    formats: list[str] | None = None,
    mode: str = ANALYSIS_MODE_PASSIVE,
    deep_enrich: bool | None = None,
    repackage: bool = True,
    strict_case: bool = False,
    on_progress: Callable[[str], None] | None = None,
    confirm: Callable[[str], object] | None = None,
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    tls_backend: str = "auto",
    auto_bypass: bool = True,
    strict_unmodified_closure: bool = False,
    android_ui: bool = True,
    mirror: bool = True,
    during_round: Callable[..., object] | None = None,
    android_ui_plugin: AndroidUiPlugin | None = None,
    web_supplement: str | None = None,
    web_supplement_request: dict | None = None,
    serial: str | None = None,
) -> RunResult:
    """一键全自动：体检 → 静态 → 脱壳 → 抓包 → 合并，回一份结构化总报告。

    普通步骤失败不中断后续。确认拒绝、Ctrl+C 和确认回调失败返回 status=cancelled，
    不再启动后续抓包、旁路和闭环。全程仅 on_progress/confirm 回调 + 结构化返回。

    Args:
        apk_path: 待分析的 APK 文件路径。
        out_dir: 报告 / 产物输出目录。
        online: 静态分析是否联网富化归属（WHOIS/ICP/ASN）。默认 True（联网，与 cli analyze 一致）。
        auto_fix: 体检时是否对 frida-server / CA 等调 provision 自动修复。
        capture_duration: 抓包时长（秒）。
        formats: 报告格式，默认 ``["html", "json"]``。
        strict_case: 标记调用方要求严格闭环；核心仍结构化返回，不抛出或退出进程。
        on_progress: 可选进度回调（GUI 弹窗 / CLI echo；None → no-op）。
        confirm: 抓包前的确认钩子。None 表示按已有授权继续。返回 False、Abort、
                 KeyboardInterrupt 或回调异常都会取消后续步骤。

    Returns:
        dict：{status, closure, steps, report_paths, package_name, out_dir, report_delivery}。
        取消由结果表达，不抛给调用方；未执行闭环时 closure.status 为 not_run。
        正常走到闭环但缺报告时，整体仍为 failed，以保持严格模式退出语义。
    """
    fmts = list(formats) if formats else list(_DEFAULT_FORMATS)
    steps: list[StepResult] = []
    report_paths: list[str] = []
    package_name = ""
    # 静态分析得到的 Report，供抓包后 merge 就地补全；任意类型（避免顶层 import pipeline/Report）。
    report: object | None = None
    closure: dict[str, object] = {
        "schema_version": "1.0",
        "status": "not_run",
        "checks": [],
        "targets": [],
        "source_summary": {},
        "gaps": ["pipeline_stopped_before_closure"],
        "next_actions": [],
    }
    delivery_sink: list[object] = []
    preview = ExitStack()

    try:
        from fxapk.dynamic.capabilities import TLS_BACKENDS

        if tls_backend not in TLS_BACKENDS:
            steps.append(
                _step(
                    _STEP_CAPTURE,
                    _ERROR,
                    f"tls_backend 取值非法：{tls_backend!r}（可选 {' / '.join(TLS_BACKENDS)}）",
                )
            )
            return _finish_run(
                status="failed",
                closure=closure,
                strict_case=strict_case,
                steps=steps,
                report_paths=report_paths,
                package_name=package_name,
                out_dir=out_dir,
                delivery_sink=delivery_sink,
            )
        # 0) 设备探测 + **钉定单台 serial**：必须在体检之前选定。多设备/一机多 transport
        #    （模拟器常被列成多条目，尤其 adb root 触发重连后）下，下游 adb/frida 命令必须
        #    带 -s/-D，否则 "more than one device" → 体检装 CA/代理/reverse/getprop/frida
        #    部署一连串失败。这里先钉定一个（emulator-* 优先），has_device 由它是否为 None 推出，
        #    并贯穿进体检与之后每一步（体检/装 CA 同样需要 serial，否则多设备下照样炸）。
        try:
            target_serial = (
                (serial.strip() or None) if serial is not None else device.select_target_serial()
            )
        except Exception:
            logger.exception("[auto] 设备探测/选定异常，按无设备处理")
            target_serial = None
        has_device = target_serial is not None
        if target_serial is not None:
            logger.info(
                "[auto] 已钉定目标设备 serial=%s（下游 adb -s / frida -D）", target_serial
            )

        # 1) 环境体检（自检 + 自修）。带 serial：体检/装 CA 全程钉定同一台。失败不中断后续静态分析。
        doctor_root_info: dict[str, bool] = {}
        root_token = _DOCTOR_ROOT_SINK.set(doctor_root_info)
        try:
            steps.append(
                _run_doctor(serial=target_serial, auto_fix=auto_fix, on_progress=on_progress)
            )
        finally:
            _DOCTOR_ROOT_SINK.reset(root_token)

        # 2) 静态分析（load_apk → pipeline.run → 写报告）。
        static_step, report, package_name, static_paths, base = _run_static(
            apk_path, out_dir=out_dir, online=online, formats=fmts, mode=mode,
            deep_enrich=deep_enrich,
            on_progress=on_progress, web_supplement=web_supplement,
            web_supplement_request=web_supplement_request,
            delivery_sink=delivery_sink,
        )
        steps.append(static_step)
        _extend_unique(report_paths, static_paths)
        if report is not None and not has_device:
            from fxapk.core.web_supplement_runtime import route_stripped_cdp

            route_stripped_cdp(
                report, web_supplement, web_supplement_request,
                dynamic=True, device=False, observer_started=False,
            )
            if isinstance(getattr(report, "meta", None), dict) and report.meta.get("web_supplement_runtime"):
                _extend_unique(
                    report_paths,
                    _write_reports(
                        report, out_dir=out_dir, formats=fmts, base=base,
                        delivery_sink=delivery_sink,
                    ),
                )

        # 2.5) 把选定 serial 记入静态报告 meta，便于排查（report 此时才有，可能为 None：静态失败时）。
        if target_serial is not None and report is not None:
            meta = getattr(report, "meta", None)
            if isinstance(meta, dict):
                meta["target_serial"] = target_serial

        # 3.4) 确保 frida-server 在跑且是 **root**（脱壳/抓包 spawn 注入必须 root，否则 jailed）。
        #      自愈逻辑在 ensure_frida_server，但 doctor「看见在跑就 OK」不会调它 → 非 root 实例
        #      不会被换掉。这里显式调一次，触发「非 root → 杀掉以 root 重启」自愈。失败不阻断。
        if has_device:
            preview.enter_context(mirror_session(target_serial, enabled=mirror))
            _ensure_root_frida_server(serial=target_serial, on_progress=on_progress)

        # 3.5) 安装 APK 到设备（脱壳/抓包 spawn 前置）：frida -f <包名> 要 spawn 的是**已安装**
        #      的 app；只分析 APK 文件而设备上没装 → "unable to find application"。仅有设备才做。
        install_ok = True
        if has_device:
            install_step = _run_install_app(apk_path, serial=target_serial, on_progress=on_progress)
            steps.append(install_step)
            # ★身份可信性前提：装原包失败（最常见是上一次旁路轮留下的 wrapper 仍在设备上、签名不同
            #   → UPDATE_INCOMPATIBLE），此时设备上跑的**不是**本次要分析的原版 APK。流水线仍继续
            #   （抓到什么算什么），但绝不能把那一轮的证据标成 original-runtime——见下方 apk_identity。
            install_ok = install_step.get("status") == _DONE

        # 3) 脱壳：仅有设备才做（产出 dex 由 unpack 内部 reanalyze 回灌）。
        unpack_step, unpack_paths, unpacked_report = _run_unpack(
            apk_path,
            out_dir=out_dir,
            has_device=has_device,
            serial=target_serial,
            on_progress=on_progress,
        )
        steps.append(unpack_step)
        _extend_unique(report_paths, unpack_paths)

        # 3.5) ★把后续全程切到脱壳版报告。
        #      脱壳的**全部价值**在于隐藏 DEX 里的端点/配置能进最终报告与闭环；若这里不换，
        #      capture/merge/closure 与最终写出的报告全都还在壳桩上跑，脱壳等于白做——
        #      结果是「步骤显示脱壳成功、报告里却一条隐藏端点都没有」。
        if unpacked_report is not None:
            report = _adopt_unpacked_report(report, unpacked_report, apk_path=apk_path)
            package_name = report.package_name or package_name

        # 4) 第一遍（original 基线）：★始终跑原版 APK + floor PCAP，绝不重打包、绝不注入行为修改
        #    shim。产物落 out/pass1-original/，与第二遍物理隔离（两遍都会写 runtime_report.json/flows/pcap）。
        pass1_out = str(Path(out_dir) / "pass1-original")
        capture_round_paths: list[str] = []
        round_records: list[dict] = []
        active_ui_plugin = _resolve_android_ui_plugin(
            android_ui_plugin, enabled=android_ui, has_device=has_device and bool(package_name),
        )
        if three_rounds and has_device and package_name:
            from fxapk.dynamic.capture_sequence import run_rounds, targeted_hooks
            from fxapk.dynamic.capture_adaptation import build_capture_adaptation
            interaction_callback = _window_callbacks(
                during_round, active_ui_plugin,
                serial=target_serial, package_name=package_name, sample_sha256=_apk_sha256(apk_path),
            )
            if active_ui_plugin is not None and target_serial is None:
                steps.append(_step("Android UI 插件", _SKIPPED, "未钉定设备 serial，跳过 UI round driver"))
            if isinstance(report, Report):
                report.meta["capture_adaptation"] = build_capture_adaptation(
                    report, unpacked=unpacked_report is not None,
                    targeted_observers=targeted_hooks(report, unpacked=unpacked_report is not None),
                )
            def _deferring_capture(package: str, **kwargs: Any) -> Any:
                from fxapk.dynamic import capture as capture_mod

                meta = getattr(report, "meta", None)
                before = len(meta.get("web_supplement_runtime") or []) if isinstance(meta, dict) else 0
                try:
                    return capture_mod.run(package, mirror=False, **kwargs)
                except Exception:
                    after = meta.get("web_supplement_runtime") if isinstance(meta, dict) else None
                    if not (isinstance(after, list) and len(after) > before):
                        from fxapk.core.web_supplement_runtime import note_cdp_round_not_executed

                        note_cdp_round_not_executed(
                            report, web_supplement, web_supplement_request,
                            round_id=str(kwargs.get("pass_tag") or ""),
                        )
                    raise

            round_records = run_rounds(
                package_name, report=report, unpacked=unpacked_report is not None,
                out_dir=pass1_out, duration=capture_duration, serial=target_serial,
                sample_sha256=_apk_sha256(apk_path),
                before_round=lambda message: _confirm(confirm, message),
                during_round=interaction_callback,
                web_observer_factory=_web_observer_factory(
                    out_dir, web_supplement, web_supplement_request, report,
                ),
                runner=_deferring_capture,
                **({"tls_backend": tls_backend} if tls_backend != "auto" else {}),
            )
            for record in round_records:
                steps.append(_step(f"抓包轮{record['round']}:{record['kind']}", record["status"], record["reason"]))
                if record["status"] in (_DONE, _DEGRADED):
                    path = record.get("runtime_report_path")
                    if path:
                        capture_round_paths.append(path)
            runtime_report_path = next((record.get("runtime_report_path", "") for record in round_records
                                        if record.get("kind") == "pcap"), "")
            capture_step = _step(_STEP_CAPTURE, _DONE if capture_round_paths else _ERROR,
                                 f"三轮采集产生 {len(capture_round_paths)} 份运行时材料；逐轮状态见步骤")
        else:
            single_interaction = _single_window_interaction(
                during_round, active_ui_plugin,
                serial=target_serial, package_name=package_name, sample_sha256=_apk_sha256(apk_path),
                directory=Path(pass1_out),
            )
            capture_step, runtime_report_path = _run_capture(
                package_name,
                out_dir=pass1_out,
                has_device=has_device,
                serial=target_serial,
                duration=capture_duration,
                on_progress=on_progress,
                confirm=confirm,
                report=report,
                interaction=single_interaction,
                web_observer=_one_web_observer(
                    pass1_out, web_supplement, web_supplement_request, report=report, publish_dir=out_dir,
                ),
                # ★设备侧 floor pcap 的远端路径按 pass 区分：pull 失败时 capture 会**特意保留**远端那份
                #   供手动重拉，两遍共用固定路径的话第二遍起手的 rm -f 会把它删掉（不可恢复的证据丢失）。
                pass_tag="pass1",
                tls_backend=tls_backend,
            )
            steps.append(capture_step)
            if (
                has_device
                and report is not None
                and (
                    not package_name
                    or (
                        capture_step.get("status") == _ERROR
                        and "未预期异常" in str(capture_step.get("detail") or "")
                    )
                )
            ):
                from fxapk.core.web_supplement_runtime import route_stripped_cdp

                route_stripped_cdp(
                    report, web_supplement, web_supplement_request,
                    dynamic=True, device=True, observer_started=False,
                )
            if runtime_report_path:
                capture_round_paths.append(runtime_report_path)


        if report is not None and isinstance(getattr(report, "meta", None), dict):
            if report.meta.get("web_supplement_runtime"):
                _extend_unique(
                    report_paths,
                    _write_reports(
                        report, out_dir=out_dir, formats=fmts, base=base,
                        delivery_sink=delivery_sink,
                    ),
                )

        # 本次实际抓的 APK 身份。第一遍恒 original；第二遍成功启动才补 wrapper。
        # ★路径可同名、可被覆盖，哈希才是身份——报告里必须能回答「这份证据采自哪个 APK」。
        # ★``which`` 必须反映**设备上实际在跑什么**，不能想当然标 original：安装原包失败时（典型是
        #   上一次旁路轮的 wrapper 仍在设备上、签名不同装不上），第一遍 spawn 到的是那个遗留 wrapper，
        #   把它的流量标成 original-runtime 就是伪造证据身份——不可判定时标 unknown 并说明原因。
        apk_identity: dict[str, Any] = {
            "which": "original" if (install_ok or not has_device) else "unknown",
            "original": {"path": apk_path, "sha256": _apk_sha256(apk_path)},
            "wrapper": None,
        }
        if not (install_ok or not has_device):
            apk_identity["identity_warning"] = (
                "原包安装失败（可能是此前旁路轮的去壳重打包版仍在设备上），"
                "本轮实际运行的 APK 身份不可确认；证据不得按 original-runtime 采信"
            )
        pass2_runtime_report: str | None = None
        pass2_variant: str = ""  # 旁路轮实测 variant（由 capture 按是否真注入 shim 算出，不由本层假定）
        pass2_sha: str | None = None
        pass2_step_status: str = ""
        pass2_step_detail: str = ""
        pass2_out: str = str(Path(out_dir) / "pass2-modified")
        pass2_ran_on_wrapper: bool = False
        pass2_antidetect_used: str = ""
        base_identity_which = str(apk_identity["which"])

        # 4.5) 旁路轮（第二遍，modified-runtime）：
        #      硬前置①第一遍确有基线产物、②判据建议（三轮模式同时审视 pcap 基线与 probe 轮）、
        #      ③取得显式行为修改授权 OR（已 root 设备 + auto_bypass=True）。
        #      去壳重打包按 best-effort 执行：成功则在 wrapper 上跑，跳过/失败/禁用则在原包上直接跑旁路抓包。
        pass1_payload = _read_runtime_payload(runtime_report_path)
        pass1_status = (str(next((record.get("status", "error") for record in round_records
                                 if record.get("kind") == "pcap"), "error")) if three_rounds and round_records
                        else str(capture_step.get("status") or ""))
        if not (pass1_status in (_DONE, _DEGRADED) and runtime_report_path and pass1_payload):
            # ★硬前置：没有 original 基线就绝不允许跑 modified——否则唯一的运行时证据将全部来自
            #   被我方诱导的那一轮，且无从对照。这条比"判据建议与否"更优先。
            steps.append(
                _step(_STEP_BYPASS, _SKIPPED, "无第一遍 original 基线产物，拒绝执行旁路轮（先修环境/重抓）")
            )
        else:
            suggests, reason = _evaluate_pass1_bypass(
                pass1_status,
                pass1_payload,
                three_rounds=bool(three_rounds and round_records),
                round_records=round_records,
            )
            if not suggests:
                # 第一遍健康：不跑旁路是正常路径，记一条 skipped 让"为什么没跑"可查（非降级）。
                steps.append(_step(_STEP_BYPASS, _SKIPPED, reason))
            else:
                explicit_auth = allow_behavior_modification is True and antidetect != "off"
                auto_enabled = False
                if not explicit_auth and auto_bypass and has_device:
                    if "rooted" in doctor_root_info:
                        is_rooted = doctor_root_info["rooted"]
                    else:
                        is_rooted = device.probe_root_su_mode(target_serial) is not None
                    auto_enabled = is_rooted
                if not (explicit_auth or auto_enabled):
                    steps.append(
                        _step(
                            _STEP_BYPASS,
                            _SKIPPED,
                            f"判据建议旁路，但未取得行为修改授权（--allow-behavior-modification --antidetect both|java|native，或已 root 设备启用 --auto-bypass）：{reason}",
                        )
                    )
                else:
                    effective_allow_mod = True
                    effective_antidetect = antidetect if antidetect != "off" else "both"
                    pass2_antidetect_used = effective_antidetect
                    auth_label = "显式授权" if explicit_auth else "Root 真机自动启用旁路"
                    _emit(
                        on_progress,
                        f"旁路轮：{reason}（{auth_label}，antidetect={effective_antidetect}）",
                    )
                    # ★去壳重打包按 best-effort 执行：成功则跑 wrapper，禁用/跳过/失败则直接在已装原包上跑旁路抓包。
                    if repackage:
                        repack_step, wrapper_apk_path = _run_repackage(
                            apk_path,
                            package_name,
                            # ★必须传主 out_dir，不能传 pass2_out：repackage 固定从 <out_dir>/dump 取脱壳 DEX，
                            #   而脱壳产物落在主 out/dump（第 3 步产出）。
                            out_dir=out_dir,
                            has_device=has_device,
                            serial=target_serial,
                            on_progress=on_progress,
                        )
                        repack_step = repack_step.copy()
                        repack_step["name"] = _STEP_BYPASS_REPACKAGE
                        steps.append(repack_step)
                        if repack_step.get("status") == _DONE and wrapper_apk_path:
                            apk_identity["wrapper"] = {
                                "path": wrapper_apk_path,
                                "sha256": _apk_sha256(wrapper_apk_path),
                            }
                            pass2_ran_on_wrapper = True
                        else:
                            logger.info(
                                "[auto] 去壳重打包未产出 wrapper（status=%s），旁路轮直接在原包上执行",
                                repack_step.get("status"),
                            )
                    else:
                        steps.append(
                            _step(
                                _STEP_BYPASS_REPACKAGE,
                                _SKIPPED,
                                "调用方已禁用去壳重打包，旁路轮直接在已安装原包上执行",
                            )
                        )
                    pass2_interaction = _single_window_interaction(
                        during_round, active_ui_plugin,
                        serial=target_serial, package_name=package_name,
                        sample_sha256=_apk_sha256(apk_path),
                        directory=Path(pass2_out),
                    )
                    pass2_step, pass2_path = _run_capture(
                        package_name,
                        out_dir=pass2_out,
                        has_device=has_device,
                        serial=target_serial,
                        duration=capture_duration,
                        on_progress=on_progress,
                        confirm=confirm,
                        report=None,
                        allow_behavior_modification=effective_allow_mod,
                        antidetect=effective_antidetect,
                        tls_backend=tls_backend,
                        pass_tag="pass2",  # 设备侧 floor pcap 与第一遍分开，绝不覆盖 original 基线
                        interaction=pass2_interaction,
                    )
                    pass2_step = pass2_step.copy()
                    pass2_step["name"] = _STEP_BYPASS_CAPTURE
                    steps.append(pass2_step)
                    pass2_step_status = str(pass2_step.get("status") or "")
                    pass2_step_detail = str(pass2_step.get("detail") or "")
                    if pass2_step_status in (_DONE, _DEGRADED) and pass2_path:
                        pass2_runtime_report = pass2_path
                        # ★据实读回 capture 的实测 variant（shim 实际未注入时为 original-runtime）。
                        pass2_variant = str(
                            _read_runtime_payload(pass2_path).get("runtime_variant") or ""
                        ) or "unknown"
                        from fxapk.core.integrity import sha256_file

                        try:
                            if Path(pass2_path).is_file():
                                pass2_sha = sha256_file(pass2_path)
                        except OSError:
                            logger.warning("[auto] 计算旁路轮 runtime_report sha256 失败：%s", pass2_path)
                            pass2_sha = None

        preview.close()

        # 4.9) 落 APK 身份并把旁路轮产物接入主报告合并链：
        #      - 保留 pass2_runtime_report / pass2_runtime_variant（实测值）与 pass2_runtime_report_sha256；
        #      - 若旁路轮跑在 wrapper 上且当前身份非 unknown，更新 which="wrapper"（绝不覆盖安装失败产生的 unknown）；
        #      - 把校验哈希后的旁路轮 runtime_report.json 并入主报告（端点、凭据、解密明文与 capture_quality）。
        pass2_verified_hashes: dict[str, str] = {}
        if pass2_runtime_report:
            apk_identity["pass2_runtime_report"] = pass2_runtime_report
            apk_identity["pass2_runtime_variant"] = pass2_variant or "unknown"
            if pass2_sha:
                apk_identity["pass2_runtime_report_sha256"] = pass2_sha
            if pass2_ran_on_wrapper and apk_identity.get("which") != "unknown":
                apk_identity["which"] = "wrapper"

        if three_rounds and round_records:
            for record in round_records:
                record.setdefault("identity_which", base_identity_which)
            if pass2_runtime_report and pass2_sha:
                round_records.append({
                    "round": len(round_records) + 1,
                    "kind": "bypass",
                    "mode": "both",
                    "duration_seconds": capture_duration,
                    "output_dir": pass2_out,
                    "requested_hooks": [f"antidetect:{pass2_antidetect_used or 'both'}"],
                    "status": pass2_step_status or _DONE,
                    "reason": pass2_step_detail,
                    "observation_method": "instrumented_bypass",
                    "identity_verified": False,
                    "identity_which": str(apk_identity.get("which") or "unknown"),
                    "sample_sha256": _apk_sha256(apk_path),
                    "runtime_report_path": pass2_runtime_report,
                    "runtime_report_sha256": pass2_sha,
                    "pass_tag": "pass2",
                })
                if pass2_runtime_report not in capture_round_paths:
                    capture_round_paths.append(pass2_runtime_report)
        elif pass2_runtime_report:
            if pass2_sha:
                pass2_verified_hashes[pass2_runtime_report] = pass2_sha
                if pass2_runtime_report not in capture_round_paths:
                    capture_round_paths.append(pass2_runtime_report)
            else:
                logger.warning(
                    "[auto] 旁路轮 runtime_report.json 不存在或无法计算哈希，跳过并入主报告：%s",
                    pass2_runtime_report,
                )

        if report is not None:
            report.meta["capture_apk_identity"] = apk_identity
            if three_rounds and round_records:
                report.meta["capture_rounds"] = [
                    {key: value for key, value in record.items() if key != "result"}
                    for record in round_records
                ]

        try:
            _merge_capture_stage(
                report,
                capture_step=capture_step,
                capture_round_paths=capture_round_paths,
                round_records=round_records if three_rounds else None,
                apk_identity=apk_identity,
                out_dir=out_dir,
                base=base,
                formats=fmts,
                on_progress=on_progress,
                steps=steps,
                report_paths=report_paths,
                delivery_sink=delivery_sink,
                pass2_verified_hashes=pass2_verified_hashes or None,
                strict_unmodified_closure=strict_unmodified_closure,
            )
        except KeyboardInterrupt as exc:
            raise AutoCancelled("merge_interrupted") from exc

        if three_rounds and isinstance(report, Report) and round_records:
            from fxapk.dynamic.capture_safety import compare_rounds

            report.meta["capture_safety_comparison"] = compare_rounds(report.meta.get("capture_rounds", []))
            from fxapk.dynamic.capture_sequence import complement_decryption
            original_round_records = [
                rec for rec in round_records
                if rec.get("kind") != "bypass" and rec.get("identity_which") == "original"
            ]
            report.meta["cross_round_decryption"] = complement_decryption(report, original_round_records)
            from fxapk.core.closure import evaluate_capture_quality, refresh_visibility_snapshot
            report.meta["capture_quality"] = evaluate_capture_quality(
                {"sequence_rounds": report.meta.get("capture_rounds", [])},
                **({"strict_unmodified_closure": True} if strict_unmodified_closure else {}),
            )
            refresh_visibility_snapshot(report.meta)
        elif (
            not three_rounds
            and strict_unmodified_closure
            and isinstance(report, Report)
            and isinstance(report.meta.get("capture_quality"), Mapping)
        ):
            from fxapk.core.closure import evaluate_capture_quality, refresh_visibility_snapshot

            raw_signals = report.meta.get("capture_signals")
            q_src: Mapping[str, Any] = (
                raw_signals if isinstance(raw_signals, Mapping) else report.meta["capture_quality"]
            )
            report.meta["capture_quality"] = evaluate_capture_quality(
                q_src, strict_unmodified_closure=True,
            )
            refresh_visibility_snapshot(report.meta)

        # 6) 案件闭环：无论动态是否完整，只要静态报告存在都执行并把缺口显式写入报告。
        if report is not None:
            # Fallback for an exception escaping the call. A normal return
            # replaces it; cancellation keeps its separate terminal states.
            closure.update(status="failed", gaps=["closure_execution_error"])
            try:
                close_step, closure, close_paths = _run_closure(
                    report,
                    out_dir=out_dir,
                    base=base,
                    online=online,
                    mode=mode,
                    require_dynamic=has_device,
                    strict_unmodified_closure=strict_unmodified_closure,
                    on_progress=on_progress,
                    delivery_sink=delivery_sink,
                    report_paths=report_paths,
                )
            except KeyboardInterrupt as exc:
                raise AutoCancelled("closure_interrupted") from exc
            steps.append(close_step)
            _extend_unique(report_paths, close_paths)
        else:
            steps.append(_step(_STEP_CLOSE, _SKIPPED, "无可用于闭环的报告，未执行"))
            closure["gaps"] = ["no_report_for_closure"]
            closure["next_actions"] = ["rerun case closure after static analysis succeeds"]
    except AutoCancelled as exc:
        logger.info("[auto] 人工取消，停止本轮剩余步骤：%s", exc.code)
        closure_interrupted = exc.code == "closure_interrupted"
        if closure_interrupted:
            steps.append(_step(_STEP_CLOSE, _DEGRADED, "案件闭环已开始，但未完成（人工中断）"))
        else:
            steps.append(_step("人工取消", _SKIPPED, "用户取消或确认失败，后续抓包、旁路和闭环未执行"))
        closure = {
            "schema_version": "1.0",
            "status": "interrupted" if closure_interrupted else "not_run",
            "checks": [],
            "targets": [],
            "source_summary": {},
            "gaps": ["closure_interrupted" if closure_interrupted else "cancelled_before_closure"],
            "next_actions": [],
        }
        return _finish_run(
            status="cancelled",
            closure=closure,
            strict_case=strict_case,
            steps=steps,
            report_paths=report_paths,
            package_name=package_name,
            out_dir=out_dir,
            delivery_sink=delivery_sink,
            cancel_reason=exc.reason,
        )
    except Exception:
        # 顶层兜底：任何未预期异常都转成结构化结果，绝不抛给调用方（GUI 单按钮要稳）。
        # 人工取消已在上面单独返回，不会被这里收成普通失败。
        logger.exception("[auto] run 未预期异常（已转结构化结果）")
        steps.append(_step("一键全自动", _ERROR, "流水线发生未预期异常（详见日志）"))
    finally:
        preview.close()

    closure_status = str(closure.get("status") or "failed")
    return _finish_run(
        status="failed" if closure_status == "not_run" else closure_status,
        closure=closure,
        strict_case=strict_case,
        steps=steps,
        report_paths=report_paths,
        package_name=package_name,
        out_dir=out_dir,
        delivery_sink=delivery_sink,
    )


def analyze_static(
    apk_path: str,
    *,
    out_dir: str = "out",
    online: bool = True,
    formats: list[str] | None = None,
    mode: str = ANALYSIS_MODE_PASSIVE,
    on_progress: Callable[[str], None] | None = None,
) -> dict:
    """仅静态分析（无 doctor / 无设备 / 无动态）：load_apk → pipeline.run → 写报告。绝不抛。

    供 GUI「静态分析」按钮与任何只想跑纯静态的程序化调用直接使用——
    复用与 ``run`` 第 2 步完全相同的 ``_run_static`` / ``_write_reports``，
    **不复制任何分析器逻辑**，与 ``run`` 的静态步骤口径严格一致。

    与 ``run`` 同样的设计铁律：禁 print/typer/input；异常被吞成结构化结果；
    on_progress 回调安全调用（None → no-op；回调抛异常吞 + logging）。

    Args:
        apk_path: 待分析的 APK 文件路径。
        out_dir: 报告输出目录。
        online: 是否联网富化归属（WHOIS/ICP/ASN）。默认 True（联网，与 cli analyze 一致）。
        formats: 报告格式，默认 ``["html", "json"]``。
        on_progress: 可选进度回调（GUI 弹窗 / None → no-op）。

    Returns:
        dict：{steps, report_paths, package_name, out_dir}，结构与 ``run`` 一致
        （steps 仅含一个「静态分析」步骤），便于 GUI 复用同一套结果解析。绝不抛。
    """
    from fxapk.core.report_delivery import combine_deliveries

    fmts = list(formats) if formats else list(_DEFAULT_FORMATS)
    delivery_sink: list[object] = []
    try:
        static_step, _report, package_name, static_paths, _base = _run_static(
            apk_path, out_dir=out_dir, online=online, formats=fmts, mode=mode,
            on_progress=on_progress, delivery_sink=delivery_sink,
        )
        return {
            "steps": [static_step],
            "report_paths": list(static_paths),
            "package_name": package_name,
            "out_dir": out_dir,
            "report_delivery": combine_deliveries(delivery_sink),
        }
    except Exception:
        # _run_static 自身已吞异常；此处为外层兜底，确保任何意外都转结构化结果，绝不抛。
        logger.exception("[auto] analyze_static 未预期异常（已转结构化结果）：%s", apk_path)
        return {
            "steps": [_step(_STEP_STATIC, _ERROR, "静态分析发生未预期异常（详见日志）")],
            "report_paths": [],
            "package_name": "",
            "out_dir": out_dir,
        }


# ---------------------------------------------------------------------------
# 各步骤（每步独立 try/except，失败不中断后续、绝不抛）
# ---------------------------------------------------------------------------


def _run_doctor(
    *, serial: str | None = None, auto_fix: bool, on_progress: Callable[[str], None] | None
) -> StepResult:
    """步骤 1：动态前置环境体检 + 自修。失败转 error step，不中断后续。

    serial 透传给 doctor.run（多设备消歧：体检/装 CA 全程钉定同一台）；None 时退回旧行为。
    """
    _emit(on_progress, "步骤 1/5：环境体检（设备/root/frida/mitmproxy/CA）")
    try:
        from fxapk.dynamic import doctor

        result = doctor.run(serial=serial, auto_fix=auto_fix, on_progress=on_progress)
        items = result.get("items") or [] if isinstance(result, dict) else []
        root_sink = _DOCTOR_ROOT_SINK.get()
        if root_sink is not None and isinstance(items, list):
            for it in items:
                if isinstance(it, dict) and it.get("name") == "设备 root":
                    root_sink["rooted"] = bool(it.get("ok"))
                    break
        ok = bool(result.get("ok")) if isinstance(result, dict) else False
        n_ok = sum(1 for it in items if isinstance(it, dict) and it.get("ok"))
        detail = (
            f"体检{'通过' if ok else '存在未通过的关键项'}："
            f"{n_ok}/{len(items)} 项 OK"
        )
        # 体检本身跑完即 done（结论是否 ok 写进 detail，不阻断后续：无设备时静态仍要跑）。
        return _step(_STEP_DOCTOR, _DONE, detail)
    except Exception:  # noqa: BLE001 - 体检失败不中断流水线
        logger.exception("[auto] 环境体检步骤异常")
        return _step(_STEP_DOCTOR, _ERROR, "环境体检发生未预期异常（详见日志）")


def _resolve_android_ui_plugin(
    explicit_plugin: AndroidUiPlugin | None,
    *,
    enabled: bool,
    has_device: bool,
) -> AndroidUiPlugin | None:
    """仅在有设备且启用 --android-ui 时惰性发现 fxapk-android-ui 插件（离线零冷启动开销）。"""
    if explicit_plugin is not None:
        return explicit_plugin
    if not enabled or not has_device:
        return None
    try:
        from fxapk.plugins.registry import discover_plugins

        plugins, _statuses = discover_plugins(("android_ui",))
        for plugin in plugins:
            if callable(getattr(plugin, "run_round", None)):
                return plugin
    except Exception:  # noqa: BLE001 - 可选插件发现失败绝不阻断抓包主链
        logger.debug("[auto] 惰性发现 android_ui 插件失败（已忽略）", exc_info=True)
    return None


def _window_callbacks(
    during_round: Callable[..., object] | None,
    android_ui_plugin: AndroidUiPlugin | None,
    *,
    serial: str | None,
    package_name: str,
    sample_sha256: str | None,
) -> Callable[..., object] | None:
    """Keep the caller callback and the Android UI plugin in one capture window."""
    if during_round is None and (android_ui_plugin is None or serial is None):
        return None

    def invoke(
        number: int, kind: str, capture_mode: str, directory: Path,
        *, deadline_monotonic: float | None = None,
    ) -> object:
        outcome: object = None
        if during_round is not None:
            from fxapk.dynamic.capture import _invoke_interaction

            if deadline_monotonic is None:
                outcome = during_round(number, kind, capture_mode, directory)
            else:
                outcome = _invoke_interaction(
                    during_round, number, kind, capture_mode, directory,
                    deadline_monotonic=deadline_monotonic,
                )
        if android_ui_plugin is not None and serial is not None:
            outcome = android_ui_plugin.run_round(CaptureRoundContext(
                serial=serial,
                package_name=package_name,
                round_id=f"round{number}-{kind}",
                round_kind=kind,
                out_dir=directory,
                sample_sha256=sample_sha256,
                capture_mode=capture_mode,
                deadline_monotonic=deadline_monotonic,
            ))
        return outcome

    return invoke


def _single_window_interaction(
    during_round: Callable[..., object] | None,
    android_ui_plugin: AndroidUiPlugin | None,
    *,
    serial: str | None,
    package_name: str,
    sample_sha256: str | None,
    directory: Path,
) -> Callable[..., object] | None:
    bound = _window_callbacks(
        during_round, android_ui_plugin,
        serial=serial, package_name=package_name, sample_sha256=sample_sha256,
    )
    if bound is None:
        return None

    def interaction(*, deadline_monotonic: float | None = None) -> object:
        return bound(1, "pcap", "single", directory, deadline_monotonic=deadline_monotonic)

    return interaction


def _web_config(out_dir: str, path: str | None, request: dict | None) -> AnalysisConfig:
    return AnalysisConfig(
        online=False, out_dir=out_dir, web_supplement=path, web_supplement_request=request,
        hermes="off",
    )


def _one_web_observer(
    out_dir: str, path: str | None, request: dict | None, report: object | None = None,
    publish_dir: str | None = None,
) -> object | None:
    from fxapk.core.web_supplement_runtime import make_capture_observer

    if not path and request is None:
        return None
    return make_capture_observer(
        _web_config(out_dir, path, request), report=report, publish_dir=publish_dir or out_dir,
    )


def _web_observer_factory(
    out_dir: str, path: str | None, request: dict | None, report: object | None = None,
):
    if not path and request is None:
        return None

    def factory(number: int, kind: str, directory: Path) -> object | None:
        del number, kind
        return _one_web_observer(str(directory), path, request, report=report, publish_dir=out_dir)

    return factory


def _run_static(
    apk_path: str,
    *,
    out_dir: str,
    online: bool,
    formats: list[str],
    mode: str = ANALYSIS_MODE_PASSIVE,
    deep_enrich: bool | None = None,
    on_progress: Callable[[str], None] | None,
    web_supplement: str | None = None,
    web_supplement_request: dict | None = None,
    delivery_sink: list[object] | None = None,
) -> tuple[StepResult, Report | None, str, list[str], str]:
    """步骤 2：静态分析 load_apk → pipeline.run → 写报告。

    Returns:
        (step, report, package_name, report_paths, base)。失败时 report=None、包名空串、
        路径空列表、base 回退到 APK 名（仍合法，供 merge 同 base 重渲），step.status=error，
        但不抛（后续脱壳/抓包仍可在有设备时进行）。
    """
    _emit(on_progress, "步骤 2/5：静态分析（load_apk → pipeline → 写报告）")
    # base 在 try 外先算：即便 load_apk/pipeline 失败，merge 步骤也用同一 base（保持一致）。
    base = report_base(apk_path, "")
    try:
        # 惰性 import：避免顶层加载 androguard / pipeline / report（慢、且 GUI 冷启动友好）。
        from fxapk.core import pipeline
        from fxapk.core.apk import load_apk

        from fxapk.core.web_supplement_runtime import static_web_arguments

        static_path, static_request = static_web_arguments(web_supplement, web_supplement_request)
        config = AnalysisConfig(
            online=online, out_dir=out_dir, formats=list(formats), mode=mode,
            deep_enrich=deep_enrich,
            web_supplement=static_path, web_supplement_request=static_request,
            hermes="auto",
        )
        ctx = load_apk(apk_path, config)
        package_name = ctx.package_name or ""
        # base 升级：拿到包名后用「APK 名→包名」回退链重算，覆盖 apk 名清理后为空的边界。
        base = report_base(apk_path, package_name)
        # ApkContext 运行期满足 AnalysisContext 协议；pyright 对 cached_property→property
        # 协议匹配有已知局限，显式忽略（见 cli.analyze / unpack._reanalyze 同处说明）。
        report = pipeline.run(ctx, config)  # type: ignore[arg-type]
        # 把真实联网状态落到 meta：merge 生成运行时线索时据此决定 online 分级标注
        # （与 cli.analyze 一致，离线扫描下运行时端点不被当成已联网核实）。
        report.meta["online"] = config.online
        # 解析后检材字节变化：保留快照哈希并回收 Hermes 派生投影（与 cli.analyze 口径一致）。
        snapshot_sha = getattr(ctx, "sample_sha256", "") or report.meta.get("sample_sha256")
        if _is_sha256_hex(snapshot_sha):
            post_sha = _apk_sha256(apk_path)
            if post_sha and post_sha != snapshot_sha:
                # pipeline 已按解析快照写入 sample_sha256，此处不改写样本身份。
                report.analysis_status = "failed"
                report.completeness = 0.0
                pipeline.invalidate_upload_config(report)
                pipeline.reconcile_hermes_identity_mismatch(report)

        report_paths = _write_reports(
            report, out_dir=out_dir, formats=formats, base=base, delivery_sink=delivery_sink,
        )

        detail = (
            f"静态分析完成：包名 {package_name or '(未知)'}，"
            f"端点 {len(report.endpoints)}，线索 {len(report.leads)}"
        )
        return _step(_STEP_STATIC, _DONE, detail), report, package_name, report_paths, base
    except AutoCancelled:
        raise
    except Exception:  # noqa: BLE001 - load_apk(ApkParseError 等)/pipeline 失败不中断流水线
        logger.exception("[auto] 静态分析步骤异常：%s", apk_path)
        return _step(_STEP_STATIC, _ERROR, "静态分析发生未预期异常（详见日志）"), None, "", [], base


def _write_reports(
    report: object,
    *,
    out_dir: str,
    formats: list[str],
    base: str,
    delivery_sink: list[object] | None = None,
) -> list[str]:
    """写出静态报告（``<base>.json`` / ``<base>.html``）。单格式失败不致命，记 logging。

    不依赖 cli 私有函数：直接惰性 import report.{json,html}，与 merge 重渲口径一致。
    文件名用 ``base``（APK 名去后缀），与 cli.analyze / merge 重渲严格同 base。
    返回成功写出的报告路径列表。失败格式写入 ``delivery_sink``，不把旧文件当成这次成功。
    """
    from fxapk.core.report_delivery import ReportDelivery

    out_path = Path(out_dir)
    try:
        out_path.mkdir(parents=True, exist_ok=True)
    except OSError:
        logger.exception("[auto] 创建输出目录失败：%s", out_dir)

    paths: list[str] = []
    requested: list[str] = []
    written_formats: list[str] = []
    failed_formats: list[str] = []
    skipped: list[str] = []
    if "json" in formats:
        requested.append("json")
        target = out_path / f"{base}.json"
        try:
            from fxapk.report import json as report_json

            report_json.dump(report, str(target))  # type: ignore[arg-type]
            paths.append(str(target))
            written_formats.append("json")
        except Exception:
            logger.exception("[auto] 写出 %s 失败：%s", target.name, target)
            failed_formats.append("json")
    if "html" in formats:
        requested.append("html")
        target = out_path / f"{base}.html"
        try:
            from fxapk.dynamic.merge import publish_html_report

            # 同目录暂存后原子替换：重渲失败时保留上一次完整写出的 HTML。
            publish_html_report(report, target)  # type: ignore[arg-type]
            paths.append(str(target))
            written_formats.append("html")
        except Exception:
            logger.exception("[auto] 写出 %s 失败：%s", target.name, target)
            failed_formats.append("html")
    if "pdf" in formats:
        requested.append("pdf")
        skipped.append("pdf")
    if delivery_sink is not None and requested:
        delivery_sink.append(
            ReportDelivery(
                tuple(requested), tuple(written_formats), tuple(failed_formats), tuple(skipped),
            )
        )
    return paths


def _ensure_root_frida_server(
    *, serial: str | None = None, on_progress: Callable[[str], None] | None
) -> None:
    """脱壳/抓包前确保 frida-server 在跑且是 root（触发非 root → root 自愈）。绝不抛、不阻断。

    不产 step（仅作前置保障，结果体现在后续 spawn 成败上）；失败只 logging。
    serial 透传给 provision（多设备消歧）；None 时退回旧行为。
    """
    _emit(on_progress, "确保 frida-server 以 root 运行（spawn 注入前置）")
    try:
        from fxapk.dynamic import provision

        res = provision.ensure_frida_server(serial=serial)
        action = res.get("action")
        if action == "restarted_as_root":
            _emit(on_progress, "检测到 frida-server 非 root，已以 root 重启")
        logger.info("[auto] ensure_frida_server: ok=%s action=%s", res.get("ok"), action)
    except Exception:  # noqa: BLE001 — 前置保障失败不中断流水线
        logger.exception("[auto] ensure_frida_server 异常（继续，spawn 若失败会有提示）")


def _run_install_app(
    apk_path: str, *, serial: str | None = None, on_progress: Callable[[str], None] | None
) -> StepResult:
    """安装 APK 到设备（脱壳/抓包 spawn 前置）。失败不阻断流水线（设备或已装兼容版本）。

    成功 → done；失败 → error（带原因，如签名冲突需先 uninstall），但后续步骤仍尝试
    （unpack/capture 会以 "unable to find application" 给出明确提示）。绝不抛。
    serial 透传给 provision（多设备消歧）；None 时退回旧行为。
    """
    _emit(on_progress, "安装 APK 到设备（frida spawn 前置：需 app 已安装）")
    try:
        from fxapk.dynamic import provision

        res = provision.install_apk(apk_path, serial=serial)
    except Exception:  # noqa: BLE001 — 安装异常不中断流水线
        logger.exception("[auto] 安装 APK 异常：%s", apk_path)
        return _step(_STEP_INSTALL, _ERROR, "安装 APK 发生未预期异常（详见日志）")
    detail = str(res.get("detail") or "")
    if res.get("ok"):
        return _step(_STEP_INSTALL, _DONE, detail or "APK 已安装到设备")
    return _step(_STEP_INSTALL, _ERROR, detail or "APK 安装失败（设备上若无此 app，spawn 会失败）")


def _run_unpack(
    apk_path: str,
    *,
    out_dir: str,
    has_device: bool,
    serial: str | None = None,
    on_progress: Callable[[str], None] | None,
) -> tuple[StepResult, list[str], Report | None]:
    """步骤 3：脱壳（仅有设备才做）。无设备 → skipped；失败 → error，均不中断。

    serial 透传给 unpack.run（多设备消歧）；None 时退回旧行为（-FU）。

    Returns:
        ``(step, report_paths, 回灌后的 Report 或 None)``。第三项非空表示脱壳 DEX 已重分析完成，
        调用方**必须**把后续流程切到它——否则 capture/merge/closure 仍在壳桩报告上跑。
    """
    if not has_device:
        _emit(on_progress, "步骤 3/5：脱壳（无设备，优雅跳过）")
        return _step(_STEP_UNPACK, _SKIPPED, "未检测到在线设备，跳过真机脱壳"), [], None

    _emit(on_progress, "步骤 3/5：脱壳（frida-dexdump dump 隐藏 DEX 并回灌重分析）")
    holder: list[Report] = []
    try:
        from fxapk.dynamic import unpack

        result = unpack.run(
            apk_path, out=out_dir, reanalyze=True, serial=serial,
            on_reanalyzed=holder.append,
        )
        step, paths = _fold_dynamic_step(_STEP_UNPACK, result)
        return step, paths, holder[0] if holder else None
    except Exception:  # noqa: BLE001 - 脱壳失败不中断流水线
        logger.exception("[auto] 脱壳步骤异常：%s", apk_path)
        return _step(_STEP_UNPACK, _ERROR, "脱壳发生未预期异常（详见日志）"), [], None


#: 描述**本次运行**而非样本内容的 meta 键。脱壳回灌报告由 unpack 自己跑一遍 pipeline 产出，
#: 拿不到这些，必须从被它取代的静态报告继承过来。
#:
#: ★为什么是白名单而不是整体 merge：其余 meta 键（is_hardened / packed / dex_* …）描述的是**样本**，
#: 脱壳后本就该重新计算，照搬会把壳桩的结论糊到去壳报告上。
#:
#: ★``online`` 漏继承的后果是方向性的：``_reanalyze`` 固定以 ``AnalysisConfig(online=False)`` 跑
#: （回灌只做静态重解，富化留给后续 closure），产出的报告里根本没有这个键；而 ``merge`` 读
#: ``meta.get("online", True)`` 决定运行时线索要不要标「离线扫描，归属未查询」。于是一次 ``--offline``
#: 运行在脱壳成功后，会把「压根没查」渲染成「查过」——正是这个字段存在的意义所反。
_RUN_SCOPED_META_KEYS = ("online", "mode", "target_serial")


def _apply_preserved_web_meta(meta: dict, preserved: dict) -> None:
    """字面写入，便于 meta 契约扫描看见键。只覆盖本函数返回的显式投影。"""
    if "_web_supplement_raws" in preserved:
        meta["_web_supplement_raws"] = preserved["_web_supplement_raws"]
    if "web_supplement" in preserved:
        meta["web_supplement"] = preserved["web_supplement"]
    if "web_observation_plan" in preserved:
        meta["web_observation_plan"] = preserved["web_observation_plan"]
    if "web_observations" in preserved:
        meta["web_observations"] = preserved["web_observations"]
    if "web_supplement_runtime" in preserved:
        meta["web_supplement_runtime"] = preserved["web_supplement_runtime"]


def _strip_derived_hermes_for_carry(report: Report) -> Report:
    """Exclude unrequested derived-hermes endpoints/leads when carrying static evidence into dynamic reports."""
    from copy import deepcopy
    from fxapk.analyzers.classify import _LEAD_VALUE_PREFIX
    from fxapk.core.admission import PURPOSES, evaluate_usage
    from fxapk.core.models import LeadCategory, has_case_evidence

    def _is_hermes(ref: object) -> bool:
        src = getattr(ref, "source", None)
        return isinstance(src, str) and src.strip().casefold() == "derived-hermes"

    clean_endpoints = []
    for ep in report.endpoints:
        evs = list(getattr(ep, "evidences", []) or [])
        if any(_is_hermes(ev) for ev in evs):
            kept = [deepcopy(ev) for ev in evs if not _is_hermes(ev)]
            if not kept:
                continue
            clone = deepcopy(ep)
            clone.evidences = kept
            admission = clone.enrichment.get("evidence_admission")
            if isinstance(admission, dict):
                refreshed = {
                    purpose: evaluate_usage(clone.evidences, purpose)
                    for purpose in admission
                    if purpose in PURPOSES
                }
                if refreshed:
                    clone.enrichment["evidence_admission"] = refreshed
                else:
                    clone.enrichment.pop("evidence_admission", None)
            clean_endpoints.append(clone)
        else:
            clean_endpoints.append(ep)

    cls_prefix = f"{_LEAD_VALUE_PREFIX}："
    clean_leads = []
    for lead in report.leads:
        refs = list(getattr(lead, "source_refs", []) or [])
        if any(_is_hermes(ref) for ref in refs):
            kept_refs = [deepcopy(ref) for ref in refs if not _is_hermes(ref)]
            if not kept_refs:
                continue
            is_cls_lead = (
                getattr(lead, "category", None) == LeadCategory.CONFIG_KEY
                and isinstance(getattr(lead, "value", None), str)
                and lead.value.startswith(cls_prefix)
            )
            if is_cls_lead:
                if not has_case_evidence(kept_refs):
                    continue
                clone = deepcopy(lead)
                clone.source_refs = kept_refs
                raw_notes = str(clone.notes or "")
                marker = "（命中信号："
                if marker in raw_notes:
                    base_note = raw_notes.split(marker, 1)[0]
                elif raw_notes.startswith("命中信号："):
                    base_note = ""
                else:
                    base_note = raw_notes
                kept_descs = "、".join(
                    str(r.snippet) for r in kept_refs if isinstance(getattr(r, "snippet", None), str) and r.snippet
                )
                if kept_descs:
                    clone.notes = f"{base_note}（命中信号：{kept_descs}）" if base_note else f"命中信号：{kept_descs}"
                else:
                    clone.notes = base_note
                clean_leads.append(clone)
                continue
            clone = deepcopy(lead)
            clone.source_refs = kept_refs
            clean_leads.append(clone)
        else:
            clean_leads.append(lead)

    return Report(
        package_name=report.package_name,
        meta=report.meta,
        leads=clean_leads,
        endpoints=clean_endpoints,
        findings=report.findings,
        analyzer_status=report.analyzer_status,
        enricher_status=report.enricher_status,
        analysis_status=report.analysis_status,
        completeness=report.completeness,
        critical_failures=report.critical_failures,
        skipped_analyzers=report.skipped_analyzers,
    )


def _adopt_unpacked_report(
    static_report: Report | None, unpacked: Report, *, apk_path: str
) -> Report:
    """把脱壳回灌后的报告立为后续流程的**当前报告**，继承运行上下文，并留下可核查的血缘。

    ★「脱壳成功」与「脱壳结果已成为当前报告的输入」是两件事，必须分开记录：前者只说 DEX dump
    出来了，后者才说明最终报告/闭环看到了那些 DEX。二者混为一谈时，「步骤显示脱壳成功、报告却
    还是壳桩」这种情况从数据上根本看不出来。

    被取代的原报告整份归档（不嵌套旧快照），原报告上脱壳重分析无法再生的端点、线索和
    REA 去重键并入当前报告。当前对象已有的档位、降档和样本事实保持不动。
    """
    meta = unpacked.meta if isinstance(unpacked.meta, dict) else {}
    unpacked.meta = meta
    prior = static_report.meta if static_report is not None and isinstance(
        static_report.meta, dict
    ) else {}
    existing = meta.get("artifact_lineage")
    existing_lineage = dict(existing) if isinstance(existing, dict) else {}
    if existing_lineage:
        inherited = list(existing_lineage.get("inherited_run_context") or [])
        for key in _RUN_SCOPED_META_KEYS:
            if key in prior and key not in meta:
                meta[key] = prior[key]
    else:
        inherited = [k for k in _RUN_SCOPED_META_KEYS if k in prior and k not in meta]
        for key in inherited:
            meta[key] = prior[key]
    _apply_preserved_web_meta(meta, preserved_web_meta(prior, meta))
    if static_report is not None:
        carried_source = static_report
        unpacked_hermes = meta.get("hermes_analysis")
        prior_hermes = prior.get("hermes_analysis")
        static_sha = prior.get("sample_sha256")
        same_sample = _is_sha256_hex(static_sha) and static_sha == meta.get("sample_sha256")
        hermes_carry_ok = (
            same_sample
            and isinstance(prior_hermes, dict)
            and prior_hermes.get("status") in ("ok", "partial")
            and isinstance(unpacked_hermes, dict)
            and unpacked_hermes.get("status") in ("ok", "partial")
        )
        if not hermes_carry_ok:
            carried_source = _strip_derived_hermes_for_carry(static_report)
        merge_carried_evidence(unpacked, carried_source)
    lineage = {
        "active_input": "unpacked",           # 当前报告基于脱壳回灌的 DEX
        "apk_path": apk_path,
        "unpacked_dex_count": meta.get("unpacked_dex_count", 0),
        "superseded_static_hardened": bool(prior.get("is_hardened")),
        "superseded_static_packed": prior.get("packed"),
        "inherited_run_context": inherited,   # 哪些运行上下文是从被取代的静态报告接过来的
    }
    lineage.update(extend_phase_history(static_report, existing_lineage, apk_path))
    meta["artifact_lineage"] = lineage
    logger.info(
        "[auto] 后续流程切换到脱壳回灌报告（%s 个 DEX，继承运行上下文 %s）：%s",
        meta.get("unpacked_dex_count", 0), inherited or "无", apk_path,
    )
    return unpacked


_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


def _is_sha256_hex(value: object) -> bool:
    """是否为 64 位小写十六进制 SHA-256 样本身份。"""
    return isinstance(value, str) and _SHA256_HEX_RE.fullmatch(value) is not None


def _apk_sha256(path: str | None) -> str | None:
    """算 APK 文件的 sha256（分块读，不整文件进内存）。路径缺失/不可读 → None（best-effort，绝不抛）。

    ★P0-c：报告里必须写明「这一遍实际抓的是哪个 APK」——路径可以同名、可以被覆盖，哈希才是身份。
    repackage 侧不产哈希（通读确认无 hashlib），故由本层新算。
    """
    if not path:
        return None
    try:
        file_path = Path(path)
        if not file_path.is_file():
            return None
        digest = hashlib.sha256()
        with file_path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception:  # noqa: BLE001 - 算不出哈希不该中断流水线，缺身份好过崩
        logger.exception("[auto] 计算 APK sha256 失败（记为缺失，不中断）：%s", path)
        return None


def _run_repackage(
    apk_path: str,
    package_name: str,
    *,
    out_dir: str,
    has_device: bool,
    serial: str | None = None,
    on_progress: Callable[[str], None] | None,
) -> tuple[StepResult, str | None]:
    """步骤 3.6：去壳重打包（仅有设备才做）。无设备 → skipped；异常 → error，均不中断流水线。

    去壳成功 → done（去壳版已装回，capture 将抓此版）；无料/判定不过 → repackage 内部降级 skipped
    （重装原包，capture 仍跑原版）。serial 透传（多设备消歧）。

    ★P0-c：第二元素返回 **wrapper APK 路径**（仅 status==done 时非 None），供编排层把「设备上实际
    在跑哪个 APK」的身份贯穿进报告。此前这里返回的是 ``_fold_dynamic_step`` 折出的 ``report_paths``——
    而 ``repackage.run`` 只设 ``artifacts``、从不设 ``report_paths``，故那个返回值**恒为空列表**、
    wrapper 路径从没被任何人读到过（不是「有值但被丢弃」，是压根没取对字段）。
    """
    if not has_device:
        _emit(on_progress, "步骤 3.6：去壳重打包（无设备，优雅跳过）")
        return _step(_STEP_REPACKAGE, _SKIPPED, "未检测到在线设备，跳过去壳重打包"), None

    _emit(on_progress, "步骤 3.6：去壳重打包（脱壳 DEX 装回 → 重签 → 装去壳版供 capture 抓）")
    try:
        from fxapk.dynamic import repackage

        result = repackage.run(apk_path, out=out_dir, serial=serial, package_name=package_name)
        step, _ = _fold_dynamic_step(_STEP_REPACKAGE, result)
        # ★只有 done 才代表「去壳版真的装上了、设备在跑它」；skipped 是 repackage 内部降级重装原包
        #   （四联判定不过/无料），error 是异常——两者设备上跑的都是原版，绝不能标成 wrapper。
        wrapper_path: str | None = None
        if step.get("status") == _DONE and isinstance(result, dict):
            artifacts = result.get("artifacts") or []
            if isinstance(artifacts, list) and artifacts:
                wrapper_path = str(artifacts[0])
        return step, wrapper_path
    except Exception:  # noqa: BLE001 - 去壳重打包失败不中断流水线
        logger.exception("[auto] 去壳重打包步骤异常：%s", apk_path)
        return _step(_STEP_REPACKAGE, _ERROR, "去壳重打包发生未预期异常（详见日志）"), None


def _explicit_int_zero(sources: tuple[Mapping[str, Any], ...], key: str) -> bool:
    """仅当某层级显式存在非 bool 整数键且等于 0 时返回 True；字段缺失返回 False。"""
    for src in sources:
        if key in src:
            val = src.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                return val == 0
    return False


def _pass1_suggests_bypass(capture_status: str, rr_payload: dict, *, instrumentation_expected: bool = True) -> tuple[bool, str]:
    """据第一遍（original 基线）的产出，判断是否**建议**跑第二遍旁路。纯函数，绝不抛。

    Returns:
        ``(建议与否, 理由)``。理由恒为人可读的中文串——即便判"不建议"也给出原因，
        调用方要拿它写进 skipped 步骤的 detail，说明"为什么没跑第二遍"。
    """
    if capture_status not in (_DONE, _DEGRADED):
        return False, "第一遍未产出 original 基线（先修环境/重抓），不进第二遍"
    if not isinstance(rr_payload, Mapping):
        return False, "第一遍基线不可判定（runtime_report 缺失），拒绝据以推荐旁路"
    signals = rr_payload.get("capture_signals")
    signals = signals if isinstance(signals, dict) else {}
    quality = signals.get("quality")
    quality = quality if isinstance(quality, dict) else {}
    # ★字段缺失 ≠ 零。缺 endpoint_total 说明这份 payload 本身不可信（旧格式/写坏），此时按「基线不可判定」
    #   拒绝，遵「不可判定不得返回正常值」。有合法 endpoints 数组时可退而求其次按其长度判。
    total = rr_payload.get("endpoint_total")
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        # 负数同样是坏值（计数不可能为负），退回按 endpoints 数组长度判，再不行就是不可判定。
        eps = rr_payload.get("endpoints")
        total = len(eps) if isinstance(eps, list) else None
    if total is None:
        return False, "第一遍基线不可判定（runtime_report 缺 endpoint_total/endpoints），拒绝据以推荐旁路"

    count_sources: tuple[Mapping[str, Any], ...] = (quality, signals, rr_payload)
    reasons: list[str] = []
    if total == 0:
        reasons.append("业务端点为零")
    if _explicit_int_zero(count_sources, "business_candidate_count"):
        reasons.append("业务候选端点为零")
    if _explicit_int_zero(count_sources, "target_attributed_count"):
        reasons.append("目标归属端点为零")
    if instrumentation_expected and signals.get("frida_retreated") is True:
        reasons.append(f"frida 秒退熔断（{signals.get('frida_retreat_count') or 0} 次）")
    hook_status = signals.get("hook_ready_status")
    if instrumentation_expected and hook_status in ("unconfirmed", "none"):
        reasons.append(f"frida hook 未就绪（{hook_status}，疑反 frida）")
    if capture_status == _DEGRADED:
        reasons.append("抓包降级（无证据路径）")
    if not reasons:
        return False, "第一遍未出现旁路触发信号（业务端点非零、未秒退、无降级），无需旁路"
    return True, "；".join(reasons)


def _instrumentation_expected(payload: object, default: bool) -> bool:
    """从 capture_signals.frida_instrumentation_requested 读取本轮是否实际请求了 Frida 插桩。"""
    if isinstance(payload, Mapping):
        signals = payload.get("capture_signals")
        if isinstance(signals, Mapping):
            requested = signals.get("frida_instrumentation_requested")
            if isinstance(requested, bool):
                return requested
    return default


def _evaluate_pass1_bypass(
    pass1_status: str,
    pass1_payload: dict,
    *,
    three_rounds: bool,
    round_records: list[dict],
) -> tuple[bool, str]:
    """评估第一遍（单轮或三轮 pcap+probe）是否建议执行旁路轮。"""
    if not three_rounds:
        return _pass1_suggests_bypass(
            pass1_status,
            pass1_payload,
            instrumentation_expected=_instrumentation_expected(pass1_payload, True),
        )

    pcap_suggests, pcap_reason = _pass1_suggests_bypass(
        pass1_status, pass1_payload, instrumentation_expected=False,
    )
    if "不可判定" in pcap_reason:
        return False, pcap_reason

    probe_suggests = False
    probe_reason = ""
    probe_rec = next((rec for rec in round_records if rec.get("kind") == "probe"), None)
    if isinstance(probe_rec, dict):
        probe_status = str(probe_rec.get("status") or "")
        probe_path = str(probe_rec.get("runtime_report_path") or "")
        probe_payload = _read_runtime_payload(probe_path) if probe_path else {}
        probe_expected = _instrumentation_expected(probe_payload, True)
        if probe_status in (_DONE, _DEGRADED) and probe_payload:
            probe_suggests, probe_reason = _pass1_suggests_bypass(
                probe_status, probe_payload, instrumentation_expected=probe_expected,
            )
            if "不可判定" in probe_reason:
                probe_suggests = False
                probe_reason = ""
        elif probe_status == _ERROR and probe_payload and probe_expected:
            probe_signals = probe_payload.get("capture_signals")
            if isinstance(probe_signals, dict):
                err_reasons: list[str] = []
                if probe_signals.get("frida_retreated") is True:
                    err_reasons.append(
                        f"frida 秒退熔断（{probe_signals.get('frida_retreat_count') or 0} 次）"
                    )
                hook_status = probe_signals.get("hook_ready_status")
                if hook_status in ("unconfirmed", "none"):
                    err_reasons.append(f"frida hook 未就绪（{hook_status}，疑反 frida）")
                if err_reasons:
                    probe_suggests = True
                    probe_reason = "；".join(err_reasons)

    if pcap_suggests and probe_suggests:
        if probe_reason == pcap_reason:
            return True, pcap_reason
        return True, f"基线轮：{pcap_reason}；探针轮：{probe_reason}"
    if probe_suggests:
        return True, f"探针轮：{probe_reason}"
    return pcap_suggests, pcap_reason


def _read_runtime_payload(runtime_report_path: str) -> dict:
    """读回 runtime_report.json（供判据用）。缺失 / 坏 JSON → ``{}``（不抛，但记日志）。"""
    if not runtime_report_path:
        return {}
    try:
        payload = json.loads(Path(runtime_report_path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - 读不回第一遍产物只影响"要不要建议旁路"，不该中断流水线
        logger.exception("[auto] 读取第一遍 runtime_report.json 失败：%s", runtime_report_path)
        return {}
    return payload if isinstance(payload, dict) else {}


def _run_capture(
    package_name: str,
    *,
    out_dir: str,
    has_device: bool,
    serial: str | None = None,
    duration: int,
    on_progress: Callable[[str], None] | None,
    confirm: Callable[[str], object] | None,
    report: object = None,
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    tls_backend: str = "auto",
    pass_tag: str = "",
    web_observer: object | None = None,
    interaction: Callable[..., object] | None = None,
) -> tuple[StepResult, str]:
    """步骤 4：抓包（有设备 + 有包名才做）。先 confirm 提示用户操作 app 触发网络。

    serial 透传给 capture.run（多设备消歧）；None 时退回旧行为（-U）。
    report（静态分析报告）透传给 capture.run，让 ``decide_capture`` 的四律决策
    （floor 优先 / 秒退熔断阈值 / 总预算时间盒 / native 预判）真正驱动抓包引擎。

    Returns:
        (step, runtime_report_path)。runtime_report_path：抓包成功时 runtime_report.json
        的路径（供 merge 读回），否则空串。
    """
    if not has_device:
        _emit(on_progress, "步骤 4/5：抓包（无设备，优雅跳过）")
        return _step(_STEP_CAPTURE, _SKIPPED, "未检测到在线设备，跳过真机抓包"), ""
    if not package_name:
        _emit(on_progress, "步骤 4/5：抓包（包名未知，跳过）")
        return _step(_STEP_CAPTURE, _SKIPPED, "包名未知（静态分析失败？），跳过抓包"), ""

    # 抓包前提示用户操作 app 触发网络（GUI 弹窗 / CLI 等回车）；confirm 为 None 则不等待。
    _confirm(
        confirm,
        f"即将抓包约 {duration} 秒，请在模拟器/设备上操作 app"
        "（登录/支付/拉配置）触发网络；准备好后继续",
    )

    _emit(on_progress, f"步骤 4/5：抓包（{package_name}，约 {duration} 秒）")
    try:
        from fxapk.dynamic import capture

        result = capture.run(
            package_name,
            out=out_dir,
            duration=duration,
            serial=serial,
            mirror=False,
            report=report,
            allow_behavior_modification=allow_behavior_modification,
            antidetect=antidetect,
            tls_backend=tls_backend,
            pass_tag=pass_tag,
            web_observer=web_observer,
            interaction=interaction,
        )
        step, _ = _fold_dynamic_step(_STEP_CAPTURE, result)
        # ★局部保留 degraded：`_fold_dynamic_step` 把它折成 error（全局既有行为，不在本片动），但抓包
        #   的 degraded 语义是「跑完了、只是没有可用证据路径」——与「压根没跑起来」的 error 完全不同，
        #   且它正是判断要不要跑旁路轮的关键信号之一。只在本函数还原该状态并照常解析报告路径，
        #   使 degraded 判据在生产链路真正可达（否则那条分支只有纯函数测试能触发）。
        raw_status = str(result.get("status") or "") if isinstance(result, dict) else ""
        if raw_status == _DEGRADED and step["status"] == _ERROR:
            step = step.copy()
            step["status"] = _DEGRADED
        runtime_path = ""
        if step["status"] in (_DONE, _DEGRADED):
            runtime_path = _resolve_runtime_report_path(result)
            if runtime_path and _runtime_report_foreign(runtime_path, package_name):
                step = _step(_STEP_CAPTURE, _ERROR, "运行时报告写明的包名与本次目标不符，拒绝作为证据")
                runtime_path = ""
        elif step["status"] == _ERROR:
            from fxapk.dynamic.capture_sequence import bounded_runtime_report
            from fxapk.dynamic.merge import import_runtime_diagnostics_only

            bounded = bounded_runtime_report(out_dir)
            produced = {
                Path(item).resolve()
                for item in (result.get("report_paths") or [])
                if isinstance(item, str)
            } if isinstance(result, dict) else set()
            if bounded is not None and bounded in produced:
                runtime_path = str(bounded)
                import_runtime_diagnostics_only(report, runtime_path)
        return step, runtime_path
    except AutoCancelled:
        raise
    except Exception:  # noqa: BLE001 - 抓包失败不中断流水线
        logger.exception("[auto] 抓包步骤异常：%s", package_name)
        return _step(_STEP_CAPTURE, _ERROR, "抓包发生未预期异常（详见日志）"), ""


def _merge_capture_stage(
    report: Report | None,
    *,
    capture_step: StepResult,
    capture_round_paths: list[str],
    round_records: list[dict] | None,
    apk_identity: Mapping[str, object],
    out_dir: str,
    base: str,
    formats: list[str],
    on_progress: Callable[[str], None] | None,
    steps: list[StepResult],
    report_paths: list[str],
    delivery_sink: list[object],
    pass2_verified_hashes: Mapping[str, str] | None = None,
    strict_unmodified_closure: bool = False,
) -> None:
    """Merge existing capture reports in order; multi-round and Pass-2 outputs enforce a hash gate.

    Single-round degraded capture still produced a runtime report: merge it so its quality and
    input gaps reach the report instead of reading as "no runtime observation".
    """
    status = capture_step["status"]
    mergeable = status == _DONE or (round_records is None and status == _DEGRADED)
    if mergeable and report is not None and capture_round_paths:
        for round_path in capture_round_paths:
            namespace = None
            if round_records is not None:
                namespace = _verified_merge_namespace(round_path, round_records)
                if namespace is None:
                    steps.append(_step(_STEP_MERGE, _ERROR, "运行时材料已变化或缺失，拒绝合并"))
                    continue
            elif pass2_verified_hashes and round_path in pass2_verified_hashes:
                from fxapk.core.integrity import sha256_file

                expected_pass2 = pass2_verified_hashes[round_path]
                try:
                    unchanged = sha256_file(round_path) == expected_pass2
                except OSError:
                    logger.warning("[auto] 旁路轮 runtime_report.json 校验读取失败：%s", round_path)
                    unchanged = False
                if not unchanged:
                    steps.append(_step(_STEP_MERGE, _ERROR, "旁路轮运行时材料已变化或缺失，拒绝合并"))
                    continue
                namespace = f"capture:{expected_pass2}"
            merge_extra: dict[str, Any] = {}
            if namespace:
                merge_extra["evidence_namespace"] = namespace
            if strict_unmodified_closure:
                merge_extra["strict_unmodified_closure"] = True
            merge_step, merge_paths = _run_merge(
                report,
                round_path,
                out_dir=out_dir,
                base=base,
                formats=formats,
                on_progress=on_progress,
                delivery_sink=delivery_sink,
                **merge_extra,
            )
            steps.append(merge_step)
            _extend_unique(report_paths, merge_paths)
            if round_records is not None:
                for row in report.meta.get("capture_rounds", []):
                    if row.get("runtime_report_path") == round_path:
                        row["merge_status"] = merge_step["status"]
                        payload = _read_runtime_payload(round_path)
                        row["artifact_verified"] = True
                        row["identity_which"] = row.get("identity_which") or apk_identity.get("which", "unknown")
                        original_identity = apk_identity.get("original")
                        row["original_sample_sha256"] = (
                            original_identity.get("sha256") if isinstance(original_identity, dict) else None)
                        row["runtime_variant"] = payload.get("runtime_variant", "unknown")
                        row["package_matches"] = payload.get("package_name") == report.package_name
                        signals = payload.get("capture_signals")
                        attribution = signals.get("pcap_app_attribution") if isinstance(signals, dict) else None
                        if isinstance(attribution, dict) and type(attribution.get("target_uid")) is int:
                            row["target_uid"] = attribution["target_uid"]
                        row["quality_after_merge"] = (
                            dict(report.meta.get("capture_quality", {}))
                            if merge_step["status"] == _DONE else {}
                        )
                        row["decryption_after_merge"] = dict(report.meta.get("runtime_decrypt_stats", {}))
    elif (
        round_records is None
        and status in (_DONE, _DEGRADED)
        and isinstance(report, Report)
        and not capture_round_paths
    ):
        steps.append(
            _record_runtime_report_not_listed(
                report,
                out_dir=out_dir,
                base=base,
                formats=formats,
                on_progress=on_progress,
                report_paths=report_paths,
                delivery_sink=delivery_sink,
            )
        )
    else:
        steps.append(
            _step(
                _STEP_MERGE,
                _SKIPPED,
                "抓包未成功或无静态报告，无运行时端点可并入",
            )
        )


def _record_runtime_report_not_listed(
    report: Report,
    *,
    out_dir: str,
    base: str,
    formats: list[str],
    on_progress: Callable[[str], None] | None,
    report_paths: list[str],
    delivery_sink: list[object],
) -> StepResult:
    """单轮抓包 done/degraded 却未列出本次 runtime_report.json：落读取缺口回执，不并入任何旧文件。"""
    try:
        from fxapk.core.report_delivery import ReportDelivery
        from fxapk.dynamic import merge

        stats = merge.record_runtime_report_not_listed(
            report, out_dir, base, formats=list(formats), on_progress=on_progress,
        )
    except AutoCancelled:
        raise
    except Exception:  # noqa: BLE001 - 记录缺口失败不破坏已产出静态报告
        logger.exception("[auto] 记录运行时输入缺口失败")
        return _step(_STEP_MERGE, _ERROR, "抓包未列出本次 runtime_report.json，且运行时输入缺口未能写入报告")
    paths = stats.get("report_paths") or []
    _extend_unique(report_paths, [str(p) for p in paths] if isinstance(paths, list) else [])
    delivery = stats.get("report_delivery")
    if delivery is not None:
        delivery_sink.append(delivery)
    if isinstance(delivery, ReportDelivery) and delivery.blocks_success():
        return _step(_STEP_MERGE, _ERROR, "抓包未列出本次 runtime_report.json；运行时输入缺口已记录，但报告重渲未完成")
    return _step(
        _STEP_MERGE,
        _SKIPPED,
        "抓包未列出本次 runtime_report.json：运行时输入记为不可用，未并入（目录里的旧文件不算本次证据）",
    )


def _verified_merge_namespace(
    runtime_path: str, round_records: Iterable[Mapping[str, object]],
) -> str | None:
    """Return the existing evidence namespace only when the recorded bytes still match."""
    from fxapk.core.integrity import sha256_file

    expected = next(
        (record.get("runtime_report_sha256") for record in round_records
         if record.get("runtime_report_path") == runtime_path),
        None,
    )
    if expected is None:
        return None
    try:
        unchanged = sha256_file(runtime_path) == expected
    except OSError:
        unchanged = False
    return f"capture:{expected}" if unchanged else None


def _run_merge(
    report: object,
    runtime_report_path: str,
    *,
    out_dir: str,
    base: str,
    formats: list[str],
    on_progress: Callable[[str], None] | None,
    evidence_namespace: str | None = None,
    delivery_sink: list[object] | None = None,
    strict_unmodified_closure: bool = False,
) -> tuple[StepResult, list[str]]:
    """步骤 5：把运行时端点并回主报告并重渲。失败 → error，但不破坏已产出静态报告。

    ``base`` 必须与静态首次写出同一 base，否则重渲会写到 report.* 而静态在 <apk>.*，产两套。

    Returns:
        (step, report_paths)。report_paths 为重渲后的报告路径。
    """
    _emit(on_progress, "步骤 5/5：合并运行时端点并重渲报告")
    try:
        from fxapk.core.models import Report
        from fxapk.dynamic import merge

        if not isinstance(report, Report):
            logger.warning("[auto] 合并步骤收到非 Report 对象，跳过：%r", type(report).__name__)
            return _step(_STEP_MERGE, _SKIPPED, "无有效静态报告，跳过合并"), []

        rerender_extra: dict[str, Any] = {}
        if evidence_namespace:
            rerender_extra["evidence_namespace"] = evidence_namespace
        if strict_unmodified_closure:
            rerender_extra["strict_unmodified_closure"] = True
        stats = merge.merge_and_rerender(
            report,
            None,
            out_dir,
            base,
            formats=list(formats),
            on_progress=on_progress,
            runtime_report_path=runtime_report_path,
            **rerender_extra,
        )
        merged = stats.get("merged", 0)
        new_leads = stats.get("new_leads", 0)
        report_paths = stats.get("report_paths") or []
        if not isinstance(report_paths, list):
            report_paths = []
        delivery = stats.get("report_delivery")
        if delivery_sink is not None and delivery is not None:
            delivery_sink.append(delivery)
        detail = (
            f"运行时端点并入：新增端点 {merged}，新增线索 {new_leads}；"
            f"重渲报告 {len(report_paths)} 份"
        )
        from fxapk.core.report_delivery import ReportDelivery

        if isinstance(delivery, ReportDelivery) and delivery.blocks_success():
            return (
                _step(_STEP_MERGE, _ERROR, "报告重渲未完成"),
                [str(p) for p in report_paths],
            )
        return _step(_STEP_MERGE, _DONE, detail), [str(p) for p in report_paths]
    except AutoCancelled:
        raise
    except Exception:  # noqa: BLE001 - 合并失败不破坏已产出静态报告
        logger.exception("[auto] 合并运行时端点步骤异常")
        return _step(_STEP_MERGE, _ERROR, "合并运行时端点发生未预期异常（详见日志）"), []


def _run_closure(
    report: object,
    *,
    out_dir: str,
    base: str,
    online: bool,
    mode: str,
    require_dynamic: bool,
    strict_unmodified_closure: bool = False,
    on_progress: Callable[[str], None] | None,
    report_paths: list[str],
    delivery_sink: list[object] | None = None,
) -> tuple[StepResult, dict[str, object], list[str]]:
    """Run deterministic case gates and persist them without raising to callers."""
    _emit(on_progress, "步骤 6/6：多源富化、五层归因与案件闭环验收")
    try:
        from fxapk.core import report_io
        from fxapk.core.closure import ClosureConfig, close_report
        from fxapk.core.models import Report

        if not isinstance(report, Report):
            closure = {
                "schema_version": "1.0",
                "status": "failed",
                "targets": [],
                "gaps": ["invalid static report"],
                "next_actions": ["rerun static analysis"],
            }
            return _step(_STEP_CLOSE, _SKIPPED, "无有效静态报告，案件闭环失败"), closure, []

        closure = close_report(
            report,
            ClosureConfig(
                online=online,
                mode=mode,
                require_dynamic=require_dynamic,
                strict_unmodified_closure=strict_unmodified_closure,
            ),
        )
        json_written: Path | None = None
        html_written: Path | None = None

        def acknowledge_json(path: Path) -> None:
            nonlocal json_written
            json_written = path

        def acknowledge_html(path: Path) -> None:
            nonlocal html_written
            html_written = path

        try:
            paths = report_io.write_report(
                report,
                Path(out_dir) / f"{base}.json",
                atomic_html_refresh=True,
                on_json_written=acknowledge_json,
                on_html_written=acknowledge_html,
            )
        except (AutoCancelled, KeyboardInterrupt):
            # File presence is not evidence of a write by this run.
            acknowledged = [
                (fmt, str(path))
                for fmt, path in (("json", json_written), ("html", html_written))
                if path is not None
            ]
            _extend_unique(report_paths, [path for _, path in acknowledged])
            if delivery_sink is not None and acknowledged:
                from fxapk.core.report_delivery import ReportDelivery

                written_formats = tuple(fmt for fmt, _ in acknowledged)
                delivery_sink.append(ReportDelivery(written_formats, written_formats, (), ()))
            raise
        except Exception:
            logger.exception("[auto] 案件闭环结果写回失败")
            # File presence isn't proof of this run's write. The writer confirms
            # JSON only after atomic replacement and before refreshing HTML.
            if json_written is not None:
                detail = "闭环已计算：JSON 已写出，HTML 副本未写回"
                delivered = [str(json_written)]
                requested, written, failed = ("json", "html"), ("json",), ("html",)
            else:
                detail = "闭环已计算，但结果未能写回报告"
                delivered = []
                requested, written, failed = ("json",), (), ("json",)
            if delivery_sink is not None:
                from fxapk.core.report_delivery import ReportDelivery

                delivery_sink.append(ReportDelivery(requested, written, failed, ()))
            return _step(_STEP_CLOSE, _ERROR, detail), closure, delivered
        if delivery_sink is not None:
            from fxapk.core.report_delivery import ReportDelivery

            written = ["json"]
            if any(str(path).endswith(".html") for path in paths):
                written.append("html")
            delivery_sink.append(ReportDelivery(tuple(written), tuple(written), (), ()))
        targets = closure.get("targets")
        gaps = closure.get("gaps")
        target_count = len(targets) if isinstance(targets, list) else 0
        gap_count = len(gaps) if isinstance(gaps, list) else 0
        detail = (
            f"闭环状态 {closure.get('status', 'failed')}；"
            f"主目标 {target_count}；未闭环项 {gap_count}"
        )
        return _step(_STEP_CLOSE, _DONE, detail), closure, paths
    except AutoCancelled:
        raise
    except Exception as exc:  # noqa: BLE001 - auto core always returns structured failure
        logger.exception("[auto] 案件闭环步骤异常")
        reason = f"case closure execution failed ({type(exc).__name__})"
        closure = {
            "schema_version": "1.0",
            "status": "failed",
            "targets": [],
            "gaps": [reason],
            "next_actions": ["rerun fxapk case close against the static report"],
        }
        return _step(_STEP_CLOSE, _ERROR, reason), closure, []


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------


def _fold_dynamic_step(name: str, result: object) -> tuple[StepResult, list[str]]:
    """把 DynamicResult（unpack/capture 返回）折叠成一个 step + 其 report_paths。

    status 直接沿用 DynamicResult 的 done/skipped/error；detail 用 reason。
    """
    if not isinstance(result, dict):
        logger.warning("[auto] %s 返回非 dict，按 error 处理：%r", name, type(result).__name__)
        return _step(name, _ERROR, "返回值非预期格式"), []
    status = str(result.get("status") or _ERROR)
    folded_status: StepStatus
    if status == _DONE or status == _SKIPPED or status == _ERROR:
        folded_status = status
    else:
        folded_status = _ERROR
    reason = str(result.get("reason") or "")
    raw_paths = result.get("report_paths") or []
    report_paths = [str(p) for p in raw_paths] if isinstance(raw_paths, list) else []
    return _step(name, folded_status, reason), report_paths


def _resolve_runtime_report_path(capture_result: object) -> str:
    """只认 capture 本次 report_paths 列出的 runtime_report.json；没列出 → 空串。

    不回退到 ``<out>/runtime_report.json``：本次没写出时，那里只可能是旧运行（甚至别的样本）
    的残留。与 cli._resolve_runtime_report_path 同口径（不动 capture 契约）。
    """
    if isinstance(capture_result, dict):
        for p in capture_result.get("report_paths") or []:
            if isinstance(p, str) and Path(p).name == "runtime_report.json":
                return p
    return ""


def _runtime_report_foreign(runtime_report_path: str, package_name: str) -> bool:
    """报告可读且写明了别的包名 → 不属于本次目标。读不回交给 merge 记读取缺口。"""
    recorded = _read_runtime_payload(runtime_report_path).get("package_name")
    return recorded is not None and recorded != package_name


def _extend_unique(acc: list[str], new: list[str]) -> None:
    """把 new 中尚未出现的路径就地追加进 acc（去重、保持首现顺序）。"""
    for p in new:
        if p and p not in acc:
            acc.append(p)


__all__ = ["analyze_static", "run"]
