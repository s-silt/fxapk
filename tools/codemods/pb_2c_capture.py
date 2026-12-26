"""PB-2c：``fxapk/dynamic/capture.py`` 门面瘦身。在基准提交上运行可重现同一份改动：

    python tools/codemods/pb_2c_capture.py

留在门面：钉死函数 ``_capture`` 与 ``run``、模块顶部全部配置 / 上限常量与模块状态（``_PROXY_*``、
``_FLOOR_*``、``_ECAPTURE_*``、``_TLS_KEYLOG_MAX_BYTES``、``_NOISE_PATTERNS_CACHE``、``_BROTLI_CAP_SUPPORTED`` 等），
以及 eCapture、流量解析、pcap 合并与报告写出各段。拆出模块运行期经门面取属性（测试对门面打桩约 400 处）。
``_mitm_port_ready`` 的默认参数在定义时捕获 ``_MITM_PORT_READY_TIMEOUT``，留在门面以保持求值时机。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "codemods"))

from _phase_b_split import SplitPlan, run, write  # noqa: E402

#: 对 ``fxapk.dynamic.capture`` 打桩或经它取用的名字（monkeypatch.setattr、mock.patch 字符串、属性赋值，
#: 以及测试里与顶层名相同的字符串常量；按 AST 在 tests/、fxapk/、plugins/ 中收集）。
PATCHED = frozenset({
    "_NOISE_PATTERNS_CACHE", "_READY_STARTUP_SEC", "_SocketSampler", "_TLS_KEYLOG_MAX_BYTES", "_adb", "_adb_capture",
    "_adb_clear_proxy", "_adb_db_size", "_adb_pull_db", "_adb_pull_to", "_adb_remove_reverse", "_adb_reverse",
    "_adb_root_capture", "_adb_root_stream_file", "_adb_set_proxy", "_app_uid", "_app_uids", "_bridge_source",
    "_brotli_output_cap_supported", "_build_injection_source", "_capture", "_capture_uid_socket_snapshot",
    "_check_frida_version_match", "_cleanup_exported_db_tmp", "_detect_missing", "_device_cleanup_serial",
    "_device_frida_version", "_discover_ecapture_libssl", "_find_device_tcpdump", "_find_or_push_ecapture",
    "_frida_device_reachable", "_frida_session_alive", "_index_flows_by_remote", "_kill_spawned_app",
    "_mitm_port_ready", "_monotonic", "_new_exported_db_tmp", "_parse_flows", "_parse_messages",
    "_proxy_settings_residue", "_proxy_startup_notice", "_pull_and_verify_ecapture", "_pull_exported_databases",
    "_pull_plain_sqlite_databases", "_pull_shared_prefs_credentials", "_push_tcpdump", "_read_proc_stderr",
    "_resolve_target_uids", "_restore_proxy", "_reverse_destination", "_short_path_if_ascii",
    "_source_confirmed_mitm_flows", "_start_ecapture", "_start_floor_pcap", "_start_frida_session",
    "_start_frida_unpinning", "_start_mitmdump", "_stop_ecapture", "_stop_floor_pcap", "_teardown_frida_session",
    "_terminate", "_wait", "decide_capture", "run",
    "_make_bridge_loader",
    # 经门面取模块再打桩（monkeypatch.setattr(capture.tempfile, "gettempdir", …)），门面须保留该导入。
    "tempfile",
    # 原计划要求 capture.py 保留全量符号门面：门面不再自用的导入也保留为属性。
    "shlex", "shutil",
})

TARGETS = {
    "_capture_proxy": (
        "mitmproxy 代理：启动 mitmdump、设备代理设置的写入 / 回读 / 恢复与 adb reverse（自 ``fxapk.dynamic.capture`` 拆出）。",
        (
            "_start_mitmdump", "_proxy_settings_residue", "_proxy_readback", "_ProxyWriteReceipt", "_adb_set_proxy",
            "_adb_clear_proxy", "_INACTIVE_PROXY_VALUES", "_proxy_inactive",
            "_is_capture_proxy_value", "_is_capture_proxy", "_references_capture_proxy", "_restore_proxy",
            "_proxy_startup_notice", "_device_cleanup_serial", "_adb_reverse", "_reverse_destination",
            "_adb_remove_reverse",
        ),
    ),
    "_capture_floor": (
        "底层 pcap：设备侧 tcpdump 推送 / 启停、netstate 快照与 pcap 有效性校验（自 ``fxapk.dynamic.capture`` 拆出）。",
        (
            "_FloorPcap", "_NET_FIELDS", "_FLOOR_NETSTATE_NAME", "_snapshot_netstate", "_write_floor_netstate",
            "_find_device_tcpdump", "_push_tcpdump", "_start_floor_pcap", "_PCAP_MAGICS", "_floor_pcap_valid",
            "_stop_floor_pcap",
        ),
    ),
    "_capture_frida": (
        "Frida：unpinning 注入、Java bridge 装载、会话启停、版本匹配与就绪度投影（自 ``fxapk.dynamic.capture`` 拆出）。",
        (
            "FRIDA_UNPINNING_JS", "_start_frida_unpinning", "CHANNELS", "_BRIDGE_REQUEST", "_BRIDGE_RESPONSE",
            "_BRIDGE_EVAL_ERROR", "_FRIDA_JAVA_BRIDGE_LOADER_JS", "_bridge_source", "_make_bridge_loader",
            "_SELECTABLE_HOOKS", "_build_injection_source", "_frida_device_serial", "_addressing_context",
            "_start_frida_session", "_teardown_frida_session", "_kill_spawned_app", "_FRIDA_SERVER_REMOTE",
            "_device_frida_version", "_frida_device_reachable", "_check_frida_version_match", "_frida_bridge_status",
            "_extract_bridge_failures", "_FRIDA_DEPENDENT_LAYERS", "_frida_readiness_projection",
            "_finalize_frida_readiness", "_frida_hook_status", "_frida_session_alive",
        ),
    ),
    "_capture_pull": (
        "设备取证拉取：adb pull 落地、shared_prefs 凭据与应用数据库导出（自 ``fxapk.dynamic.capture`` 拆出）。",
        (
            "_short_path_if_ascii", "_ascii_staging_dir", "_adb_pull_to", "_SHARED_PREFS_DIR", "_ANDROID_PER_USER_RANGE",
            "_app_data_roots", "_local_db_name", "_pull_shared_prefs_credentials", "_list_shared_prefs_files",
            "_read_shared_prefs_file", "_DATABASES_DIR", "_EXPORTED_DB_TMP_PREFIX", "_EXPORTED_DB_TMP_RE",
            "_PLAIN_DB_NAME_RE", "_new_exported_db_tmp", "_cleanup_exported_db_tmp", "_is_safe_plain_db_name",
            "_validated_exported_plain_path", "_pull_exported_databases", "_adb_pull_db", "_adb_db_size",
            "_is_plain_sqlite_event", "_bind_plain_sqlite_events", "_pull_plain_sqlite_databases",
            "_pull_exported_tmp_dir",
        ),
    ),
}

PLAN = SplitPlan(
    facade_path=ROOT / "fxapk" / "dynamic" / "capture.py",
    facade_module="fxapk.dynamic.capture",
    targets=TARGETS,
    patched=PATCHED,
)

if __name__ == "__main__":
    for path in write(PLAN, run(PLAN)):
        print(path.relative_to(ROOT).as_posix())
