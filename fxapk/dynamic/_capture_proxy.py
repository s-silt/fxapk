"""mitmproxy 代理：启动 mitmdump、设备代理设置的写入 / 回读 / 恢复与 adb reverse（自 ``fxapk.dynamic.capture`` 拆出）。"""

from __future__ import annotations

import importlib
import logging
import subprocess
from dataclasses import dataclass
from pathlib import Path
from fxapk.core import tools
from fxapk.dynamic import (
    STATUS_DEGRADED,
    STATUS_DONE,
    DynamicResult,
    provision,
)
from fxapk.dynamic._capture_procs import _path_is_ascii as _path_is_ascii
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import fxapk.dynamic.capture as _facade_module
    from fxapk.core.models import Endpoint

logger = logging.getLogger("fxapk.dynamic.capture")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.capture``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.capture``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.capture")


def _read_mitm_session(
    flows_file: Path, *, channel_ok: bool,
) -> tuple[list[Endpoint], list[dict[str, Any]], dict[str, Any] | None]:
    if not channel_ok:
        return [], [], None
    facade = _facade()
    reader = tools.mitm_reader_python()
    if reader is None:
        return facade._parse_flows(flows_file), facade._parse_messages(flows_file), None

    from ._mitm_reader import read_session

    collector: dict[str, Endpoint] = {}
    messages: list[dict[str, Any]] = []
    noise = facade._load_noise_patterns()

    def consume(flow: object) -> None:
        if facade._is_noise_host(facade._flow_host(flow), noise):
            return
        facade._collect_flow_endpoints(flow, str(flows_file), collector)
        msg = facade._message_from_flow(flow) or facade._config_message_from_flow(flow)
        if msg is not None:
            messages.append(msg)

    receipt = read_session(reader, flows_file, consume)
    return list(collector.values()), messages, receipt


def _attach_mitm_reader_signals(
    signals: dict[str, Any], receipt: dict[str, Any] | None, result: DynamicResult, playbook: list[str],
) -> None:
    if receipt is None:
        return
    signals["mitm_reader"] = receipt
    if receipt["reason_codes"]:
        signals["degraded"] = True
        reason = f"独立 mitmproxy 读取不完整（{','.join(receipt['reason_codes'])}）"
        playbook.append(reason)
        if result["status"] == STATUS_DONE:
            result.update(status=STATUS_DEGRADED, reason=reason)


def _start_mitmdump(flows_file: Path) -> subprocess.Popen[bytes]:
    """启动 mitmdump 子进程（-w flows_file）。失败抛异常由上层 finally 兜底清理。

    frozen 时经 tools.frida_invocation 自调用内置 mitmdump；源码时用 PATH。
    """
    inv = tools.frida_invocation("mitmdump")
    if not inv:  # _detect_missing 已确认存在，此处防御
        raise RuntimeError("mitmdump/mitmproxy 不可用")
    args = [
        *inv,
        "-w",
        str(flows_file),
        "--listen-host",
        _facade()._PROXY_HOST,
        "--listen-port",
        str(_facade()._PROXY_PORT),
    ]
    logger.info("[capture] 启动 mitmdump：%s", " ".join(args))
    return _facade()._spawn_logged(args, flows_file.parent / ".diag" / "mitmdump.stderr.log")


def _proxy_settings_residue(serial: str | None = None) -> tuple[bool, dict[str, str]]:
    """读回**整组**全局代理键。返回 ``(读取是否全部成功, 仍有值的键→值)``。

    ★只读 ``http_proxy`` 会漏：清它之后 ConnectivityService 仍按
    ``global_http_proxy_host``/``global_http_proxy_port`` 走回环代理。

    ★``read_ok`` 必须单独回报：``_adb_capture`` 用 ``None`` 表示超时/非零退出，
    把它和真正的 ``null`` 一起压成"没值"，会让"命令根本没跑成"伪装成"设备很干净"——
    清理后的验证一旦这样误判，就会在设备仍挂着代理时报告清理成功。
    """
    residue: dict[str, str] = {}
    read_ok = True
    for key in _facade()._PROXY_SETTING_KEYS:
        out = _facade()._adb_capture(["shell", "settings", "get", "global", key], serial)
        if not out:
            read_ok = False  # 读不到 ≠ 没设置
            continue
        value = out.rstrip("\r\n")
        if "\n" in value or "\r" in value:
            read_ok = False
        elif value != "null":
            residue[key] = value
    return read_ok, residue


def _proxy_readback(serial: str | None = None) -> str:
    """读回设备全局 HTTP 代理值（``settings get global http_proxy``，去空白）；取不到/未设返回空串。"""
    out = _facade()._adb_capture(["shell", "settings", "get", "global", "http_proxy"], serial)
    val = (out or "").strip()
    return "" if val in ("", "null") else val


@dataclass
class _ProxyWriteReceipt:
    acknowledged: bool = False


def _adb_set_proxy(serial: str | None = None, *, receipt: _ProxyWriteReceipt | None = None) -> bool:
    """Return immediate readback separately from the device's write acknowledgement."""
    target = f"{_facade()._PROXY_HOST}:{_facade()._PROXY_PORT}"
    acknowledged = _facade()._adb(["shell", "settings", "put", "global", "http_proxy", target], serial)
    if receipt is not None:
        receipt.acknowledged = acknowledged
    current = _proxy_readback(serial)
    if current == target:
        return True
    if current not in _INACTIVE_PROXY_VALUES["http_proxy"]:
        # Avoid replaying a write over an observed external change.
        return False
    # Do not replay the write over unreadable or externally configured companion keys.
    known, settings = _facade()._proxy_settings_residue(serial)
    if not known or not _proxy_inactive(settings):
        return False
    root_written = provision._adb_root_shell(f"settings put global http_proxy {target}", serial)
    if receipt is not None:
        receipt.acknowledged = acknowledged or root_written
    if _proxy_readback(serial) == target:
        logger.info("[capture] 设备全局代理经 root 兜底设置成功（读回确认 %s）", target)
        return True
    logger.warning("[capture] 设置设备全局代理失败/读回未确认（降级：MITM 可能不可用）")
    return False


def _adb_clear_proxy(serial: str | None = None) -> bool:
    """还原设备全局代理（``settings delete global http_proxy``），**读回确认**后才算成功。

    ★返回值必须可信：调用方据此写审计记录。只看 ``settings delete`` 的退出码不够——
    退出 0 不代表真删掉（同 ``settings put`` 那侧的已知问题：可能被策略拦、需 root）。
    若谎称已清，设备实际仍挂着死代理、持续无网，报告却写"已恢复"。
    """
    failed_keys: list[str] = []
    for key in _facade()._PROXY_SETTING_KEYS:
        if not _facade()._adb(["shell", "settings", "delete", "global", key], serial):
            failed_keys.append(key)
    if len(failed_keys) == len(_facade()._PROXY_SETTING_KEYS):
        # ★adb 层面整个不通（设备掉线/adb 不可用）时，后面的读回同样拿不到真实状态，
        #   空结果会被误读成"已清干净"。这种情况必须直接判失败，不能靠读回背书。
        logger.warning(
            "[capture] 清除设备全局代理失败：adb 命令全部未成功，设备状态未知（请手动还原）"
        )
        return False
    if failed_keys:
        logger.warning("[capture] 清除设备全局代理键失败：%s（请手动还原）", failed_keys)
    # ★读回确认必须查整组：只查 http_proxy 会在 global_http_proxy_host/port 仍在时
    #   给出"已清干净"的假结论，而那正是设备继续走回环代理的原因。
    read_ok, residue = _facade()._proxy_settings_residue(serial)
    if residue:
        logger.warning(
            "[capture] 清除后设备仍残留代理键 %r——部分应用/系统组件可能仍无法联网"
            "（请手动执行 settings delete global 逐个清除）",
            residue,
        )
        return False
    if not read_ok:
        # 读回本身没跑成 → 设备当前状态未知，不能宣称已清干净。
        logger.warning("[capture] 清除后读回未全部成功，设备代理状态未知（请手动确认）")
        return False
    return True


_INACTIVE_PROXY_VALUES = {
    "http_proxy": frozenset({"", ":0"}),
    "global_http_proxy_host": frozenset({""}),
    "global_http_proxy_port": frozenset({"", "0"}),
    "global_http_proxy_exclusion_list": frozenset({""}),
    "global_proxy_pac_url": frozenset({""}),
}


def _proxy_inactive(settings: dict[str, str]) -> bool:
    return all(value in _INACTIVE_PROXY_VALUES[key] for key, value in settings.items())


def _is_capture_proxy_value(key: str, value: str) -> bool:
    return (
        (key == "http_proxy" and value == f"{_facade()._PROXY_HOST}:{_facade()._PROXY_PORT}")
        or (key == "global_http_proxy_host" and value == _facade()._PROXY_HOST)
        or (key == "global_http_proxy_port" and value == str(_facade()._PROXY_PORT))
    )


def _is_capture_proxy(settings: dict[str, str]) -> bool:
    """Require the legacy target and allow only known Android-derived companion keys."""
    return settings.get("http_proxy") == f"{_facade()._PROXY_HOST}:{_facade()._PROXY_PORT}" and all(
        value in _INACTIVE_PROXY_VALUES[key] or _is_capture_proxy_value(key, value)
        for key, value in settings.items()
    )


def _references_capture_proxy(settings: dict[str, str]) -> bool:
    return (
        settings.get("http_proxy") == f"{_facade()._PROXY_HOST}:{_facade()._PROXY_PORT}"
        or (
            settings.get("global_http_proxy_host") == _facade()._PROXY_HOST
            and settings.get("global_http_proxy_port") == str(_facade()._PROXY_PORT)
        )
    )


def _restore_proxy(
    serial: str | None, original: dict[str, str], write_acknowledged: bool
) -> str:
    """Only remove values proven to belong to this run; unknown is never success."""
    ok, current = _facade()._proxy_settings_residue(serial)
    if not ok:
        return "unverified"
    if current == original:
        return "restored"
    if not write_acknowledged or not _is_capture_proxy(current):
        return "unverified" if _references_capture_proxy(current) else "external_preserved"
    # Only known disabled defaults can be replayed; never interpolate arbitrary
    # settings in a device shell command. Re-read after the legacy key, which
    # Android may apply to the companion keys as a group.
    if not _proxy_inactive(original):
        return "unverified"
    for key in _facade()._PROXY_SETTING_KEYS:
        ok, current = _facade()._proxy_settings_residue(serial)
        if not ok:
            return "unverified"
        if any(
            original.get(k) != value and value not in _INACTIVE_PROXY_VALUES[k]
            and not _is_capture_proxy_value(k, value)
            for k, value in current.items()
        ):
            return "unverified" if _references_capture_proxy(current) else "external_preserved"
        if current.get(key) == original.get(key):
            continue
        if key in original:
            value = original[key]
            _facade()._adb(["shell", "settings", "put", "global", key, _facade().shlex.quote(value)], serial)
        else:
            _facade()._adb(["shell", "settings", "delete", "global", key], serial)
    ok, current = _facade()._proxy_settings_residue(serial)
    return "restored" if ok and current == original else "unverified"


def _proxy_startup_notice(serial: str | None) -> str:
    """A matching loopback value is not provenance, including at early exit."""
    ok, settings = _facade()._proxy_settings_residue(serial)
    if not ok:
        return "起手：全局代理状态无法核验，未自动改动"
    if _references_capture_proxy(settings):
        if serial is not None and _facade()._reverse_destination(serial) == (True, None):
            state = "未见对应 ADB 反向转发，系统代理可能导致设备无法联网"
        else:
            state = "若对应 ADB 反向转发不可用，设备可能无法联网"
        keys = "、".join(_facade()._PROXY_SETTING_KEYS)
        return (
            f"起手：发现指向抓包端口的全局代理，归属未确认，保留原样。{state}。"
            f"请在同一设备用 adb reverse --list 核对转发，再用 adb shell settings get global <键>"
            f" 逐项核对 {keys}；只按已知的抓包前配置恢复，勿整组清除。"
        )
    return ""


def _device_cleanup_serial(serial: str | None) -> str | None:
    if serial:
        return serial
    resolved = (_facade()._adb_capture(["get-serialno"]) or "").strip()
    return resolved if resolved != "unknown" and len(resolved.split()) == 1 else None


def _adb_reverse(serial: str | None = None) -> bool:
    endpoint = f"tcp:{_facade()._PROXY_PORT}"
    # ADB enforces ownership at creation. A list-then-bind check alone races.
    return _facade()._adb(["reverse", "--no-rebind", endpoint, endpoint], serial)


def _reverse_destination(serial: str | None) -> tuple[bool, str | None]:
    raw = _facade()._adb_capture(["reverse", "--list"], serial)
    if raw is None:
        return False, None
    endpoint = f"tcp:{_facade()._PROXY_PORT}"
    remotes: list[str] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3:
            return False, None
        if parts[1] == endpoint:
            remotes.append(parts[2])
    return (False, None) if len(remotes) > 1 else (True, remotes[0] if remotes else None)


def _adb_remove_reverse(serial: str | None = None) -> str:
    endpoint = f"tcp:{_facade()._PROXY_PORT}"
    known, destination = _facade()._reverse_destination(serial)
    if not known:
        return "unverified"
    if destination is None:
        return "removed"
    if destination != endpoint:
        return "external_preserved"
    _facade()._adb(["reverse", "--remove", endpoint], serial)
    known, destination = _facade()._reverse_destination(serial)
    return "removed" if known and destination is None else "unverified"
