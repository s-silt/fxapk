"""PB-2f：``fxapk/cli.py`` 门面瘦身。在基准提交上运行可重现同一份改动：

    python tools/codemods/pb_2f_cli.py

命令实现搬到 ``fxapk/commands/{analyze_cmd,dynamic_cmd,probe_cmd,case_cmd}.py`` 的 ``<名>_impl``；``fxapk.cli`` 原位置
保留 ``@app.command(...)`` 装饰器、完整签名与文档字符串，函数体转调 ``<名>_impl``，命令顺序、参数与帮助文本不变。拆出模块运行期经
``fxapk.cli`` 取属性（测试对 ``fxapk.cli`` 打桩）。留在门面：钉死函数 ``_merge_config_probe_into_report``、
Typer ``app`` 与回调、参数门面常量，以及读写 ``report.meta`` 的函数（``analyze``、``_report_dict_for``、
``config_probe_cmd``、``_sample_id_of``、``_defer_cdp_pre_observer``、``_run_dynamic_after_static``）：
META_WRITE_OWNER 与 meta 孤儿基线按源文件路径核对产生 / 消费方（tests/contracts）。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "codemods"))

from _phase_b_split import SplitPlan, run, write  # noqa: E402

#: 对 ``fxapk.cli`` 打桩或经它取用的名字（按 AST 在 tests/、fxapk/、plugins/ 中收集）。
PATCHED = frozenset({
    "_adb_owned_at_start", "_cleanup_adb_quiet", "_publish_offline_local_artifacts", "_run_dynamic_after_static",
    "_write_reports", "app", "device", "load_apk", "build_inventory",
    # 测试经 fxapk.cli 取用的导入名。
    "ApkParseError", "_echo_extra_dex_result", "_print_auto_result", "_write_sha256_sidecar",
    # 门面从 fxapk.core.apk（PB-2a 门面）导入的名字：拆出模块经 fxapk.cli 取，不在导入时绑定另一个门面的属性。
    "_split_input",
    # 原计划要求保留全量符号门面：门面不再自用的导入也保留为属性。
    "ANALYSIS_MODES", "Any", "ReportDelivery", "_print_batch_result", "_print_doctor_result", "click",
    "closure_exit_code",
})

TARGETS = {
    "analyze_cmd": (
        "静态分析相关子命令与辅助（自 ``fxapk.cli`` 拆出；``analyze`` 本身读写 report.meta，留在门面）。",
        (
            "_validate_mode", "_invalidate_hermes_after_identity_change", "_SINGLE_APK_REQUIRED", "_require_single_apk",
            "batch", "selfcheck", "_resolve_extra_dex", "leak_scan_cmd",
        ),
    ),
    "dynamic_cmd": (
        "动态子命令：脱壳、重打包、抓包、设备体检、一把梭与运行时结果回灌（自 ``fxapk.cli`` 拆出）。",
        (
            "_adb_owned_at_start", "_cleanup_adb_quiet", "unpack", "repackage", "capture", "doctor", "auto",
            "capture_plan_cmd", "_report_aliases_runtime_artifact", "_directory_folds_case",
            "_merge_runtime_into_report", "_resolve_runtime_report_path", "_report_from_json_dict",
            "_rerender_html_if_present",
        ),
    ),
    "probe_cmd": (
        "探针与流量线索子命令：probe-leads、pcap-leads、config-channel、port-normalize（自 ``fxapk.cli`` 拆出）。",
        (
            "probe_leads", "_SOCKET_SNAPSHOT_GLOBS", "_discover_socket_snapshots", "pcap_leads", "config_channel_cmd",
            "_config_probe_evidence_key", "port_normalize_cmd",
        ),
    ),
    "case_cmd": (
        "报告消费子命令：diff、jsonl、export、digest、letters（自 ``fxapk.cli`` 拆出）。",
        ("diff", "jsonl", "_read_report_json", "_read_report_object", "export", "digest", "letters"),
    ),
}

PLAN = SplitPlan(
    facade_path=ROOT / "fxapk" / "cli.py",
    facade_module="fxapk.cli",
    targets=TARGETS,
    patched=PATCHED,
    target_package="fxapk.commands",
    registrars=frozenset({"app"}),
)

if __name__ == "__main__":
    for path in write(PLAN, run(PLAN)):
        print(path.relative_to(ROOT).as_posix())
