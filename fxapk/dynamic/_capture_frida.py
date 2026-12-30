"""Frida：unpinning 注入、Java bridge 装载、会话启停、版本匹配与就绪度投影（自 ``fxapk.dynamic.capture`` 拆出）。"""

from __future__ import annotations

import importlib
import importlib.metadata
import hashlib
import uuid
import logging
import re
import subprocess
from pathlib import Path
from collections.abc import Mapping
from typing import Any
from fxapk.core import device, tools
from fxapk.dynamic import (
    cryptohook,
    provision,
    probe_coverage,
)
from fxapk.dynamic._capture_procs import _path_is_ascii as _path_is_ascii
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import fxapk.dynamic.capture as _facade_module

logger = logging.getLogger("fxapk.dynamic.capture")


if TYPE_CHECKING:

    def _facade():
        """门面 ``fxapk.dynamic.capture``：运行期取属性，对门面打的桩照样生效。"""
        return _facade_module

else:

    def _facade():
        """门面 ``fxapk.dynamic.capture``：运行期取属性，对门面打的桩照样生效。"""
        return importlib.import_module("fxapk.dynamic.capture")


# 内置通用 frida SSL unpinning 脚本：覆盖 OkHttp3 CertificatePinner、
# javax.net.ssl.X509TrustManager（自定义 TrustManager 全放行）、TrustManagerImpl
# （Android N+ 系统校验入口）。best-effort：单个 hook 失败不影响其它。
FRIDA_UNPINNING_JS: str = r"""
// fxapk 内置通用 SSL unpinning（best-effort，覆盖最常见的 pinning 路径）。
if (typeof Java !== "undefined" && Java && Java.available) {
Java.perform(function () {
    // 1) 自定义 TrustManager：替换为全放行的 X509TrustManager。
    try {
        var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        var SSLContext = Java.use('javax.net.ssl.SSLContext');
        var TrustManager = Java.registerClass({
            name: 'org.apkscan.TrustAllManager',
            implements: [X509TrustManager],
            methods: {
                checkClientTrusted: function (chain, authType) {},
                checkServerTrusted: function (chain, authType) {},
                getAcceptedIssuers: function () { return []; }
            }
        });
        var TrustManagers = [TrustManager.$new()];
        var SSLContextInit = SSLContext.init.overload(
            '[Ljavax.net.ssl.KeyManager;',
            '[Ljavax.net.ssl.TrustManager;',
            'java.security.SecureRandom'
        );
        SSLContextInit.implementation = function (km, tm, sr) {
            SSLContextInit.call(this, km, TrustManagers, sr);
        };
        console.log('[apkscan] SSLContext TrustManager hooked');
    } catch (e) {
        console.log('[apkscan] SSLContext hook skip: ' + e);
    }

    // 2) OkHttp3 CertificatePinner.check：直接返回（放行）。
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List')
            .implementation = function (host, peerCertificates) {
                console.log('[apkscan] OkHttp3 CertificatePinner.check bypass: ' + host);
                return;
            };
        console.log('[apkscan] OkHttp3 CertificatePinner hooked');
    } catch (e) {
        console.log('[apkscan] OkHttp3 hook skip: ' + e);
    }

    // 3) Android N+ TrustManagerImpl.verifyChain：返回原始链（跳过 pin 校验）。
    try {
        var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
        TrustManagerImpl.verifyChain.implementation = function (
            untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData
        ) {
            console.log('[apkscan] TrustManagerImpl.verifyChain bypass: ' + host);
            return untrustedChain;
        };
        console.log('[apkscan] TrustManagerImpl hooked');
    } catch (e) {
        console.log('[apkscan] TrustManagerImpl hook skip: ' + e);
    }
});
}
"""


def _start_frida_unpinning(
    package: str, out_path: Path, serial: str | None = None
) -> subprocess.Popen[bytes] | None:
    """写出内置 unpinning 脚本，frida 注入并 spawn 目标 app。

    设备选择：serial 非空时用 ``-D <serial>`` 钉定那台（多设备/一机多 transport 下，
    ``-U`` 会因有多个可达设备而 ambiguous）；serial=None 退回 ``-U``（向后兼容无设备
    选择的旧路径/测试）。

    frida 缺失/启动失败 → 记 warning 返回 None（不抛，抓包仍可在无 unpinning 下进行）。
    frozen 时经 tools.frida_invocation 自调用内置 frida；源码时用 PATH。

    注意：frida-tools ≥14 删除了 ``--no-pause``（不暂停已是默认，传它会
    ``unrecognized arguments`` 让 frida 秒退、unpinning 永不注入）；故只对老版本(<14)
    才补 ``--no-pause``，版本拿不到则按新版处理（不加）。
    """
    inv = tools.frida_invocation("frida")
    if not inv:
        logger.warning("[capture] frida 不可用，跳过 unpinning 注入")
        return None

    js_path = out_path / "unpinning.js"
    try:
        js_path.write_text(FRIDA_UNPINNING_JS, encoding="utf-8")
    except Exception:
        logger.exception("[capture] 写出 frida unpinning 脚本失败，跳过注入")
        return None

    device_flags = ["-D", serial] if serial else ["-U"]
    args = [*inv, *device_flags, "-f", package, "-l", str(js_path), "-q"]
    host_major = re.match(r"(\d+)\.", provision.host_frida_version())
    if host_major is not None and int(host_major.group(1)) < 14:
        args.append("--no-pause")  # 仅老版 frida-tools(<14) 需要；新版默认不暂停
    logger.info("[capture] frida 注入 unpinning 并启动 app：%s", " ".join(args))
    try:
        return _facade()._spawn_logged(args, out_path / ".diag" / "frida.stderr.log")
    except Exception:
        logger.exception("[capture] 启动 frida 失败，跳过注入")
        return None


# 表驱动的运行时事件通道：(name, msg_type, normalize)。crypto 主通道单独走
# make_message_handler（含 error 诊断），其余 7 路统一用 make_typed_handler 注册，避免 8 段
# 近乎相同的 script.on 复制粘贴（改一处即全通道生效）。sink 由调用方按 name 顺序传入。
CHANNELS: tuple[tuple[str, str, Any], ...] = (
    ("jsbridge", cryptohook.JSBRIDGE_MSG_TYPE, cryptohook.normalize_jsbridge_event),
    ("sensitive_api", cryptohook.SENSITIVE_API_MSG_TYPE, cryptohook.normalize_sensitive_api_event),
    ("antidetect", cryptohook.ANTIDETECT_MSG_TYPE, cryptohook.normalize_antidetect_event),
    ("credential", cryptohook.CREDENTIAL_MSG_TYPE, cryptohook.normalize_credential_event),
    ("sqlcipher", cryptohook.SQLCIPHER_MSG_TYPE, cryptohook.normalize_sqlcipher_event),
    # ★ 隐私护栏：normalize_clipboard_event 抽地址丢全文，sink 只留链上地址、绝不落剪贴板原文。
    ("clipboard", cryptohook.CLIPBOARD_MSG_TYPE, cryptohook.normalize_clipboard_event),
    # 无障碍远控：多数需引导式人工动态，launch-only 常为空——属预期。
    ("remote_control", cryptohook.ACCESSIBILITY_MSG_TYPE, cryptohook.normalize_remote_control_event),
)


#: Frida 17 起 GumJS 不再内置 Java/ObjC bridge：脚本一引用 ``Java``，运行时就 send 一条
#: ``frida:load-bridge`` 向宿主要源码，宿主回 ``frida:bridge-loaded``。frida-tools 的 REPL/CLI
#: 自带这个应答器，Python API 没有——于是同一份脚本在 CLI 下能跑、用 ``create_script`` 就
#: ``Java is not defined``。实测正是这条：CLI/REPL attach 成功而 Python runner 一个事件都收不到。
_BRIDGE_REQUEST = "frida:load-bridge"


_BRIDGE_RESPONSE = "frida:bridge-loaded"


_BRIDGE_EVAL_ERROR = "fxapk_bridge_eval_error"


#: ★注入端的另一半：Python ``create_script()`` 不会像 frida-tools REPL 那样自动安装语言桥的
#: lazy global，于是脚本里的 ``Java`` 既不存在、也**永远不会发出** ``frida:load-bridge``。
#: 只做宿主应答器是修了一半——实测表现为 bridge_status 恒 ``requested=[]``、
#: 会话建立、进程存活、仍报 ``ReferenceError: 'Java' is not defined``，酷似样本反检测。
#: 这段前导复刻 REPL 的公开协议：首次读取 ``Java`` 时向宿主索取源码，收到后由
#: ``Script.evaluate`` 装成真正的全局值。**必须排在任何 ``Java.perform`` 之前。**
_FRIDA_JAVA_BRIDGE_LOADER_JS = r"""
(() => {
  function defineBridge(name) {
    if (typeof globalThis[name] !== "undefined") return;
    let loaded = false;
    let value;
    function setMissing() {
      value = undefined;
      loaded = true;
      Object.defineProperty(globalThis, name, {
        value: undefined,
        enumerable: true,
        configurable: true,
        writable: true
      });
      return undefined;
    }
    Object.defineProperty(globalThis, name, {
      enumerable: true,
      configurable: true,
      get() {
        if (loaded) return value;
        loaded = true;
        value = undefined;
        let filename = "";
        let source = "";
        send({ type: "frida:load-bridge", name: name });
        recv("frida:bridge-loaded", message => {
          filename = (message && message.filename) ? String(message.filename) : (name.toLowerCase() + ".js");
          source = (message && typeof message.source === "string") ? message.source : "";
        }).wait();
        if (!source) {
          return setMissing();
        }
        try {
          value = Script.evaluate(
            "/frida/bridges/" + filename,
            "(function () { " + [
              source,
              'Object.defineProperty(globalThis, ' + JSON.stringify(name) + ', { value: bridge, enumerable: true, configurable: true });',
              "return bridge;"
            ].join("\n") + " })();"
          );
          return value;
        } catch (err) {
          console.error("[capture] failed to evaluate Frida " + name + " bridge: " + err);
          try {
            send({ type: "fxapk_bridge_eval_error", bridge: name, error: String(err && err.message || err) });
          } catch (_sendErr) {
            console.error("[capture] failed to send bridge eval error: " + _sendErr);
          }
          return setMissing();
        }
      }
    });
  }
  defineBridge("Java");
})();
"""


def _bridge_source(name: str) -> tuple[str, str] | None:
    """取 frida-tools 随包的 bridge 源码 ``(文件名, 源码)``；找不到 → None。绝不抛。

    直接复用 frida-tools 的 ``bridges/*.js``：与 CLI/REPL 用的是同一份，版本随 frida-tools 走，
    不在本仓库另存一份 237KB 的副本去承担版本漂移。
    """
    try:
        import importlib.util
        from pathlib import Path as _Path

        spec = importlib.util.find_spec("frida_tools")
        if spec is None or not spec.submodule_search_locations:
            return None
        root = _Path(next(iter(spec.submodule_search_locations)))
        for cand in (root / "bridges").glob("*.js"):
            if cand.stem.lower() == str(name).lower():
                if not cand.is_file():
                    continue
                text = cand.read_text(encoding="utf-8")
                if not text.strip():
                    logger.warning("[capture] frida bridge 文件 %s 为空，视作缺失", cand.name)
                    return None
                return cand.name, text
    except Exception:  # noqa: BLE001 — 取 bridge 失败不得阻断注入
        logger.debug("[capture] 读取 frida bridge 源码失败", exc_info=True)
    return None


def _make_bridge_loader(script: Any, state: dict[str, Any]) -> Any:
    """应答 GumJS 的 bridge 请求（Frida 17+）。把结果记进 ``state`` 供收尾如实呈现。

    ★不静默失败：拿不到 bridge 就把原因记下来。否则表现是"会话建好了、hook 一个没装上、
      事件全空"——正是本模块反复要避免的假成功。
    """
    def _handler(message: Any, _data: Any) -> None:
        matched_name: str | None = None
        responded = False
        try:
            if not isinstance(message, dict) or message.get("type") != "send":
                return
            payload = message.get("payload")
            if not isinstance(payload, dict):
                return
            msg_type = payload.get("type")
            if msg_type == _BRIDGE_EVAL_ERROR:
                bridge_name = str(payload.get("bridge") or payload.get("name") or "")
                err_text = str(payload.get("error") or "unknown evaluation error")[:1024]
                if bridge_name:
                    failed = state.get("failed")
                    if not isinstance(failed, dict):
                        failed = {}
                        state["failed"] = failed
                    failed[bridge_name] = err_text
                    loaded = state.get("loaded")
                    if isinstance(loaded, list):
                        state["loaded"] = [
                            item for item in loaded if str(item).lower() != bridge_name.lower()
                        ]
                    logger.warning(
                        "[capture] 运行时 %s bridge 求值失败：%s——该语言桥 hook 将失效",
                        bridge_name,
                        err_text,
                    )
                return
            if msg_type != _BRIDGE_REQUEST:
                return
            name = str(payload.get("name") or "")
            matched_name = name
            state.setdefault("requested", []).append(name)
            found = _facade()._bridge_source(name)
            if found is None:
                state.setdefault("missing", []).append(name)
                logger.warning(
                    "[capture] 运行时索取 %s bridge 但本机取不到（frida-tools 未安装或版本不带该 bridge）"
                    "——Java hook 将全部失效，事件会是空的",
                    name,
                )
                script.post({"type": _BRIDGE_RESPONSE, "name": name, "source": ""})
                responded = True
                return
            filename, source = found
            script.post({"type": _BRIDGE_RESPONSE, "name": name, "filename": filename, "source": source})
            responded = True
            state.setdefault("loaded", []).append(name)
            logger.info("[capture] 已向运行时提供 %s bridge（%s，Frida 17+ 不再内置）", name, filename)
        except Exception:
            logger.debug("[capture] bridge 应答异常（忽略）", exc_info=True)
            if matched_name is not None and not responded:
                if matched_name not in state.get("missing", []):
                    state.setdefault("missing", []).append(matched_name)
                try:
                    script.post({"type": _BRIDGE_RESPONSE, "name": matched_name, "source": ""})
                except Exception:
                    logger.debug("[capture] bridge 异常兜底空应答失败（忽略）", exc_info=True)

    return _handler


_SELECTABLE_HOOKS = frozenset({
    "crypto", "jsbridge", "sensitive_api", "okhttp", "sqlcipher", "clipboard", "accessibility", "config_body", "config_consumer",
})


def _build_injection_source(
    *,
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    selected_hooks: tuple[str, ...] | None = None,
    enable_tls_unpinning: bool = True,
) -> str:
    """Use bundled observers only; sample strings are never executable script."""
    hooks = {
        "crypto": cryptohook.FRIDA_CRYPTO_HOOK_JS,
        "jsbridge": cryptohook.FRIDA_JSBRIDGE_HOOK_JS,
        "sensitive_api": cryptohook.FRIDA_SENSITIVE_API_HOOK_JS,
        "okhttp": cryptohook.FRIDA_OKHTTP_HOOK_JS,
        "sqlcipher": cryptohook.FRIDA_SQLCIPHER_HOOK_JS,
        "clipboard": cryptohook.FRIDA_CLIPBOARD_HOOK_JS,
        "accessibility": cryptohook.FRIDA_ACCESSIBILITY_HOOK_JS,
        "config_body": cryptohook._load_frida_js("config_body_hook.js"),
        "config_consumer": cryptohook._load_frida_js("config_consumer_hook.js"),
    }
    if selected_hooks is not None and (
        not isinstance(selected_hooks, tuple) or not selected_hooks
        or any(not isinstance(name, str) or name not in hooks for name in selected_hooks)
    ):
        raise ValueError("invalid requested hook profile")
    selected = set(hooks) - {"config_body", "config_consumer"} if selected_hooks is None else set(selected_hooks)
    if "config_consumer" in selected and "config_body" not in selected:
        raise ValueError("config_consumer_requires_config_body")
    parts: list[str] = []
    if allow_behavior_modification is True and antidetect in ("native", "both"):
        parts.append(cryptohook.FRIDA_NATIVE_ANTIDETECT_JS)
    parts.extend([_FRIDA_JAVA_BRIDGE_LOADER_JS, probe_coverage.load_bootstrap()])
    if enable_tls_unpinning:
        parts.append(FRIDA_UNPINNING_JS)
    for name in ("crypto", "jsbridge", "sensitive_api"):
        if name in selected:
            parts.append(hooks[name])
    if allow_behavior_modification is True and antidetect in ("java", "both"):
        parts.append(cryptohook.FRIDA_ANTIDETECT_JS)
    for name in ("okhttp", "sqlcipher", "clipboard", "accessibility", "config_consumer", "config_body"):
        if name in selected:
            parts.append(hooks[name])
    return "\n".join(parts)


def _frida_device_serial(handle: Any) -> str | None:
    if getattr(handle, "type", None) != "usb":
        return None
    device_id = getattr(handle, "id", None)
    if isinstance(device_id, str) and 0 < len(device_id) <= 128 and re.fullmatch(r"[A-Za-z0-9._:-]+", device_id):
        return device_id
    return None


def _record_frida_device(
    handle: Any, serial: str | None, probe_state: dict[str, Any] | None,
) -> None:
    if not serial or probe_state is None or probe_state.get("device_match_ok") is False:
        return
    try:
        observed = _frida_device_serial(handle)
    except Exception:
        logger.debug("[capture] 无法核对 Frida 设备标识", exc_info=True)
        return
    if observed:
        probe_state["device_match_ok"] = observed == serial


def _addressing_context(context: dict[str, Any], serial: str | None, *, modified: bool) -> dict[str, Any]:
    scope = {**context, "capture_ref": "observer:" + uuid.uuid4().hex,
             "runtime_variant": "modified-runtime" if modified else "original-runtime",
             "process_start": None, "target_attributed": False}
    if serial and type(context.get("pid")) is int and context["pid"] > 0:
        try:
            from fxapk.dynamic.recovery import _identity

            identity = _identity(serial, context["pid"], context["package"])
            if str(identity["start_ticks"]).isdigit():
                scope.update(process_start=str(identity["start_ticks"]), target_attributed=True)
        except (OSError, ValueError, KeyError, IndexError):
            logger.debug("addressing process identity unavailable", exc_info=True)
    return scope


def _start_frida_session(
    package: str,
    sink: list[dict[str, Any]],
    jsbridge_sink: list[dict[str, Any]] | None = None,
    api_sink: list[dict[str, Any]] | None = None,
    antidetect_sink: list[dict[str, Any]] | None = None,
    credential_sink: list[dict[str, Any]] | None = None,
    sqlcipher_sink: list[dict[str, Any]] | None = None,
    clipboard_sink: list[dict[str, Any]] | None = None,
    remote_control_sink: list[dict[str, Any]] | None = None,
    serial: str | None = None,
    *,
    allow_behavior_modification: bool = False,
    antidetect: str = "off",
    shim_state: dict[str, bool] | None = None,
    probe_state: dict[str, Any] | None = None,
    selected_hooks: tuple[str, ...] | None = None,
    enable_tls_unpinning: bool = True,
    config_body_sink: list[dict[str, Any]] | None = None,
    config_body_directory: Path | None = None,
    addressing_event_sink: list[Any] | None = None,
) -> tuple[Any, Any]:
    """用 frida-core（``import frida``）spawn 目标 app 并注入 unpinning + 运行时 hook 套件。

    与 subprocess 路径（``_start_frida_unpinning``）的关键差异：frida-core 提供
    ``send()``/``on_message`` 双向通道，能把活体 AES key/iv/明文（P0）+ JS-bridge 暴露面/
    敏感 API 调用（P1）**结构化回传** Python，这是 subprocess 单向 console.log 做不到的。

    Args:
        package: 目标应用包名（spawn）。
        sink: 收集 crypto 事件的共享列表（``make_message_handler`` 写入）。
        jsbridge_sink: 收集 JS-bridge 事件（None 则不注册该通道）。
        api_sink: 收集敏感 API 调用事件（None 则不注册该通道）。
        serial: 目标设备 serial。非空时经 ``frida.get_device(serial)`` 钉定那台（多设备/
                一机多 transport 下 ``get_usb_device`` 会因多个可达设备 ambiguous）；
                None 退回 ``get_usb_device``（向后兼容无设备选择的旧路径/测试）。

    Returns:
        ``(session, script)``：成功 → 两者非 None（脚本已 load、app 已 resume）；
        frida-core 不可用 / spawn / attach / load 任一失败 → ``(None, None)`` + warning，
        由调用方回退 subprocess 路径。**绝不抛**：失败必清理已 spawn 的进程，避免回退路径
        二次 spawn 冲突（同包名 already running）。
    """
    try:
        import frida  # type: ignore[import-not-found]  # lazy：缺库时回退 subprocess
    except Exception as exc:  # noqa: BLE001 — 缺 frida-core 不阻断，回退 subprocess
        logger.warning(
            "[capture] frida-core（import frida）不可用，回退 subprocess unpinning"
            "（无运行时密钥回传）：%s",
            exc,
        )
        return None, None

    device_handle: Any = None
    pid: Any = None
    session: Any = None
    try:
        # ★在保护性 try 内构建注入脚本：万一某 JS 片段异常（非 str 等）也降级为 (None, None)，
        #   守住本函数「绝不抛」契约（拼接异常不该穿透给调用方）。
        source = _facade()._build_injection_source(
            allow_behavior_modification=allow_behavior_modification,
            antidetect=antidetect,
            enable_tls_unpinning=enable_tls_unpinning,
            **({"selected_hooks": selected_hooks} if selected_hooks is not None else {}),
        )
        script_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
        if probe_state is not None:
            probe_state["script_sha256"] = script_sha256
            probe_state["script_sha256_source"] = "assembled_injection_source"
        # serial 钉定那台（-D 等价）；None 退回 USB（向后兼容）。
        if serial:
            device_handle = frida.get_device(serial, timeout=_facade()._FRIDA_USB_TIMEOUT)
        else:
            device_handle = frida.get_usb_device(timeout=_facade()._FRIDA_USB_TIMEOUT)
        _record_frida_device(device_handle, serial, probe_state)
        pid = device_handle.spawn([package])
        valid_spawned_pid = isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
        if probe_state is not None and valid_spawned_pid:
            probe_state["observed_pid"] = pid
            probe_state["observed_pid_source"] = "frida_spawn"
        capture_context: dict[str, Any] = {
            "script_sha256": script_sha256,
            "package": package,
            "pid": pid if valid_spawned_pid else None,
            "uid": None,
            "round": None,
            "pass_tag": None,
            "sample_sha256": None,
        }
        if probe_state is not None:
            for name in ("round", "pass_tag", "sample_sha256"):
                value = probe_state.get(name)
                if probe_state.get(f"{name}_source") == "caller_declared" and (
                    type(value) is int or isinstance(value, str) and len(value) <= 512
                ):
                    capture_context[name] = value
        session = device_handle.attach(pid)
        # 在会话上寄存 device 句柄，供 _frida_session_alive 用 enumerate_processes 复验 pid 存活。
        try:
            session._fxapk_device = device_handle  # type: ignore[attr-defined]
        except Exception:
            logger.debug("[capture] 无法在会话上寄存 device 句柄（忽略，liveness 退化为仅看 detached）", exc_info=True)
        script = session.create_script(source)
        if config_body_sink is not None and config_body_directory is not None:
            from fxapk.dynamic.config_artifacts import ConfigBodyCollector

            scope = _addressing_context(capture_context, serial or _frida_device_serial(device_handle),
                                       modified=allow_behavior_modification is True and antidetect != "off")
            collector = ConfigBodyCollector(config_body_directory, scope)

            def _config_body_handler(message: Any, data: Any) -> None:
                collector.on_message(message, data)
                config_body_sink[:] = collector.records()

            script.on("message", _config_body_handler)
            if addressing_event_sink is not None:
                from fxapk.dynamic.addressing_events import AddressingEventCollector

                event_collector = AddressingEventCollector(config_body_directory, scope, sessions=addressing_event_sink)

                def _addressing_event_handler(message: Any, data: Any) -> None:
                    event_collector.on_message(message, data)

                script.on("message", _addressing_event_handler)
        # ★Frida 17+：Java bridge 不再内置，运行时会在 load 期间索取。应答器必须**先于
        #   script.load() 注册**——请求就是 load 过程中发出来的，晚一步就赶不上。
        bridge_state: dict[str, Any] = {}
        script.on("message", _facade()._make_bridge_loader(script, bridge_state))
        if probe_state is not None:
            def _probe_status_handler(message: Any, _data: Any) -> None:
                try:
                    if isinstance(message, dict) and message.get("type") == "send":
                        probe_coverage.record_status(probe_state, message.get("payload"))
                except Exception:
                    logger.debug("[capture] probe coverage message failed", exc_info=True)

            script.on("message", _probe_status_handler)
        try:
            session._fxapk_bridge_state = bridge_state  # type: ignore[attr-defined]
        except Exception:
            logger.debug("[capture] 无法在会话寄存 bridge 状态（忽略）", exc_info=True)
        # crypto 主通道（含 error 诊断）单独走 make_message_handler。
        script.on(
            "message",
            cryptohook.make_message_handler(sink, capture_context=capture_context),
        )
        # 其余 7 路运行时事件通道表驱动注册（sink 顺序与 CHANNELS 严格对齐；None 则跳过该通道）。
        channel_sinks = (
            jsbridge_sink,
            api_sink,
            antidetect_sink,
            credential_sink,
            sqlcipher_sink,
            clipboard_sink,
            remote_control_sink,
        )
        for (name, msg_type, normalize), chan_sink in zip(CHANNELS, channel_sinks):
            if chan_sink is None:
                continue
            script.on(
                "message",
                cryptohook.make_typed_handler(
                    chan_sink,
                    msg_type,
                    normalize,
                    capture_context=capture_context,
                ),
            )
        script.load()
        # ★P0-a：shim 一旦 load 进目标进程，样本行为即可能被改写、流量即可能被诱导。此处**立刻**把
        #   事实写进调用方持有的 shim_state（而不是靠返回值）——resume 之后到 return 之间的任何异常都会
        #   让本函数返回 (None, None)，若 sticky 只在调用方按返回值置位，那段已被诱导的流量就会被标成
        #   original-runtime（假 original，放行诱导证据升"实连已观测"/complete）。
        if shim_state is not None and allow_behavior_modification is True and antidetect != "off":
            shim_state["injected"] = True
        device_handle.resume(pid)
        logger.info("[capture] frida-core spawn+attach 成功：pid=%s package=%s", pid, package)
        return session, script
    except Exception as exc:  # noqa: BLE001 — frida-core 任一环节失败 → 回退 subprocess
        logger.warning(
            "[capture] frida-core 注入失败，回退 subprocess unpinning：%s%s",
            exc,
            device.frida_spawn_hint(str(exc)),
        )
        # 清理已 spawn 的进程/会话，避免 subprocess 回退 `-f` 二次 spawn 冲突。
        if session is not None:
            try:
                session.detach()
            except Exception:
                logger.debug("[capture] 清理 frida-core 会话失败（忽略）", exc_info=True)
        if pid is not None and device_handle is not None:
            try:
                device_handle.kill(pid)
            except Exception:
                logger.debug("[capture] 清理 frida-core spawned 进程失败（忽略）", exc_info=True)
        return None, None


def _teardown_frida_session(
    session: Any, script: Any, serial: str | None = None
) -> None:
    """best-effort 收尾 frida-core 会话：unload → detach → kill 目标设备 spawned 进程。

    优先复用会话寄存的 ``_fxapk_device`` 句柄；缺失时仅在提供 ``serial`` 时按目标
    ``serial`` 解析设备，避免多设备环境下误触其他 USB 设备。异常记日志不抛。
    """
    pid = getattr(session, "pid", None) if session is not None else None
    device_handle = getattr(session, "_fxapk_device", None) if session is not None else None
    if script is not None:
        try:
            script.unload()
        except Exception:
            logger.debug("[capture] frida-core script.unload 失败（忽略）", exc_info=True)
    if session is not None:
        try:
            session.detach()
        except Exception:
            logger.debug("[capture] frida-core session.detach 失败（忽略）", exc_info=True)
    # 仅当拿到真实正整数 pid 才 kill（测试替身的 object() 会话无 pid → 跳过，不触真 frida）。
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        if device_handle is not None:
            try:
                device_handle.kill(pid)
                logger.debug("[capture] 收尾已通过会话设备句柄 kill spawned app：pid=%s", pid)
            except Exception:
                logger.debug(
                    "[capture] 收尾经会话设备句柄 kill spawned app 失败（忽略）：pid=%s",
                    pid,
                    exc_info=True,
                )
        elif serial:
            _facade()._kill_spawned_app(pid, serial)
        else:
            _facade()._kill_spawned_app(pid)


def _kill_spawned_app(pid: int, serial: str | None = None) -> None:
    """best-effort kill 指定 ``serial`` 设备上 frida spawn 的目标进程。绝不抛。"""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return
    if not serial:
        logger.debug("[capture] 收尾缺少目标设备 serial，跳过 kill spawned app：pid=%s", pid)
        return
    try:
        import frida  # type: ignore[import-not-found]

        frida.get_device(serial, timeout=_facade()._FRIDA_USB_TIMEOUT).kill(pid)
        logger.debug("[capture] 收尾已 kill spawned app：serial=%s pid=%s", serial, pid)
    except Exception:
        logger.debug(
            "[capture] 收尾 kill spawned app 失败（忽略）：serial=%s pid=%s",
            serial,
            pid,
            exc_info=True,
        )


# frida-server 在设备上的常驻路径（与 provision 部署口径一致）。
_FRIDA_SERVER_REMOTE = "/data/local/tmp/frida-server"


def _device_frida_version(serial: str | None = None) -> str:
    """best-effort 取设备端 frida-server 版本。

    尝试 ``adb shell <frida-server> --version`` 解析 semver；缺 adb / 设备拿不到
    （非常见，frida-server 路径不定 / 无 root / 不支持 --version）→ ''（不抛）。
    设计为"拿不到只校在跑、不阻断"，故空串由调用方按"无法比对"处理。
    """
    exe = tools.adb_path()
    if not exe:
        logger.debug("[capture] adb 不可用，无法取设备 frida-server 版本")
        return ""
    args = [exe]
    if serial:
        args += ["-s", serial]
    args += ["shell", _FRIDA_SERVER_REMOTE, "--version"]
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=device._DEFAULT_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("[capture] 取设备 frida-server 版本超时")
        return ""
    except Exception:
        logger.exception("[capture] 取设备 frida-server 版本异常")
        return ""

    return provision._frida_version_output(proc)


def _frida_device_reachable(serial: str | None = None) -> bool | None:
    """用 frida-core（``import frida``）连设备并 ``enumerate_processes()`` 实测验收 frida 是否真可用。

    Returns: ``True``=可枚举进程（frida 就绪）/ ``False``=连上设备但枚举失败（frida-server 未起/
    版本不配）/ ``None``=frida-core 不可用或连不上设备（无法判定）。best-effort、绝不抛。
    """
    try:
        import frida  # type: ignore[import-not-found]  # lazy：缺库时无法验收
    except Exception:
        return None
    try:
        dev = (
            frida.get_device(serial, timeout=_facade()._FRIDA_USB_TIMEOUT)
            if serial
            else frida.get_usb_device(timeout=_facade()._FRIDA_USB_TIMEOUT)
        )
    except Exception:
        logger.debug("[capture] frida 连设备失败，无法枚举验收", exc_info=True)
        return None
    try:
        dev.enumerate_processes()
        return True
    except Exception:
        logger.debug("[capture] frida enumerate_processes 失败（frida-server 未起/版本不配）", exc_info=True)
        return False


def _installed_version(distribution: str) -> str:
    try:
        version = importlib.metadata.version(distribution)
    except (importlib.metadata.PackageNotFoundError, OSError, ValueError):
        logger.debug("[capture] 无法读取 %s 版本", distribution, exc_info=True)
        return ""
    return version if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version) else ""


def _check_frida_version_match(
    serial: str | None = None, *, receipt: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """校验主机 frida 与设备 frida-server 版本是否一致（best-effort，不阻断注入）。

    Returns:
        (ok, msg)。一致 → (True, '')；明确不一致 → (False, 警告文案)。
        ★P1(#6)：任一版本取不到时不再静默按通过（PATH 混用/frida-server 未起会掩盖真不配），
        改用 ``_frida_device_reachable`` 实测 ``enumerate_processes`` 验收：可枚举→静默通过；
        连上但枚举失败→(False, 警告)；无法验收(缺 frida-core/连不上)→不阻断但只 debug。
    """
    host_ver = provision.host_frida_version()
    dev_ver = _facade()._device_frida_version(serial)
    if receipt is not None:
        python_ver = _installed_version("frida")
        versions = {host_ver, dev_ver, python_ver} - {""}
        comparable = True if host_ver and dev_ver else None
        receipt.update(
            host_version=host_ver, server_version=dev_ver, python_version=python_ver,
            tools_version=_installed_version("frida-tools"),
            version_match_ok=False if len(versions) > 1 else comparable,
        )
    # 任一取不到 → 版本不可比对：用 frida 实测枚举验收，而非静默通过。
    if not host_ver or not dev_ver:
        reachable = _facade()._frida_device_reachable(serial)
        if receipt is not None:
            receipt["enumeration_ok"] = reachable
        if reachable is False:
            msg = (
                "frida 版本无法比对，且设备进程枚举验收失败"
                "（frida-server 可能未起或与主机版本不配），注入可能失败"
            )
            logger.warning("[capture] %s", msg)
            return False, msg
        logger.debug(
            "[capture] frida 版本无法比对（主机=%r 设备=%r），枚举验收=%r，不阻断",
            host_ver,
            dev_ver,
            reachable,
        )
        return True, ""
    if host_ver != dev_ver:
        msg = (
            f"主机 frida {host_ver} 与设备 frida-server {dev_ver} 版本不一致，"
            "注入可能失败"
        )
        logger.warning("[capture] %s", msg)
        return False, msg
    return True, ""


def _record_frida_preflight(
    serial: str | None, playbook: list[str], warnings: list[str],
) -> dict[str, Any]:
    receipt: dict[str, Any] = {}
    ok, msg = _facade()._check_frida_version_match(serial, receipt=receipt)
    if not ok:
        logger.warning("[capture] %s", msg)
        playbook.append(msg)
        warnings.append(msg)
    return receipt


def _frida_bridge_status(session: Any) -> dict[str, Any]:
    """本次会话的 Java/ObjC bridge 供给与求值情况（Frida 17+）。绝不抛。

    Java bridge 供给/求值与家族级 hook 注册状态分开记录；unsupported API 本身不证明反检测。
    """
    empty: dict[str, Any] = {"requested": [], "loaded": [], "missing": [], "failed": {}, "eval_failed": []}
    if session is None:
        return empty
    try:
        st = getattr(session, "_fxapk_bridge_state", None)
        if isinstance(st, dict):
            failed_raw = st.get("failed")
            failed = (
                {str(k): str(v) for k, v in failed_raw.items()}
                if isinstance(failed_raw, Mapping)
                else {}
            )
            failed_lower = {k.lower() for k in failed}
            loaded = [x for x in (st.get("loaded") or []) if str(x).lower() not in failed_lower]
            return {
                "requested": list(st.get("requested") or []),
                "loaded": loaded,
                "missing": list(st.get("missing") or []),
                "failed": failed,
                "eval_failed": sorted(failed),
            }
    except Exception:
        logger.debug("[capture] 读取 bridge 状态失败（忽略）", exc_info=True)
    return empty


def _extract_bridge_failures(bridge_status: Mapping[str, Any] | None) -> tuple[dict[str, str], list[str]]:
    if not isinstance(bridge_status, Mapping):
        return {}, []
    failed_raw = bridge_status.get("failed")
    failed = (
        {str(k): str(v) for k, v in failed_raw.items()}
        if isinstance(failed_raw, Mapping)
        else {}
    )
    eval_failed = sorted(failed)
    if not eval_failed and isinstance(bridge_status.get("eval_failed"), list):
        eval_failed = sorted({str(x) for x in bridge_status["eval_failed"] if str(x)})
    return failed, eval_failed


#: frida 未就绪时受影响的既有证据层（仅列名，不采集/不暴露其内容）。
_FRIDA_DEPENDENT_LAYERS: tuple[str, ...] = ("function_level_call", "business_plaintext")


def _frida_readiness_projection(
    *,
    frida_requested: bool,
    version_match_ok: bool | None,
    session_alive: bool,
    subprocess_started: bool,
    subprocess_exited: bool,
    retreated: bool,
    observed: bool = True,
    pre_window_hook_status: str | None = None,
    bridge_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """把动态窗口前已测得的 frida 状态投影成纯状态元数据。不新增任何探测。

    pre_window_status：``not_requested`` / ``unobserved``（未走到测量点）/ ``session_alive``（会话或子进程
    在 grace 后仍存活，hook 安装待收尾确认）/ ``not_ready``（已测得：秒退、熔断、或未能启动）。

    pre_window_hook_readiness：窗口前已测得的 hook 注册状态，与进程/会话存活分开记录：
    ``confirmed``（窗口前 probe_state 已报全部家族 installed）/ ``not_ready`` / ``unobserved`` /
    ``not_requested``。``pre_window_*`` 字段一经投影不随收尾 hook 状态改写。
    """
    failed, eval_failed = _extract_bridge_failures(bridge_status)
    if not frida_requested:
        status = "not_requested"
    elif not observed:
        status = "unobserved"
    elif session_alive or (subprocess_started and not subprocess_exited):
        status = "session_alive"
    else:
        status = "not_ready"
    if status in ("not_requested", "not_ready", "unobserved"):
        hook = status
    elif eval_failed or pre_window_hook_status == "java-unavailable":
        hook = "not_ready"
    elif pre_window_hook_status == "confirmed":
        hook = "confirmed"
    else:
        hook = "unobserved"
    layers = list(_FRIDA_DEPENDENT_LAYERS) if hook in ("not_ready", "unobserved") else []
    return {
        "pre_window_status": status,
        "pre_window_hook_readiness": hook,
        "pre_window_affected_evidence_layers": layers,
        "status": status,
        "version_match_ok": version_match_ok,
        "retreated": retreated,
        "subprocess_exited": subprocess_exited,
        "hook_ready_status": None,
        "failed": failed,
        "eval_failed": eval_failed,
        "affected_evidence_layers": list(layers),
    }


def _finalize_frida_readiness(
    readiness: dict[str, Any],
    *,
    hook_status: str | None,
    bridge_status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """并入收尾已测得的 hook_ready_status 与 bridge 求值失败状态。"""
    out = dict(readiness)
    out["hook_ready_status"] = hook_status
    pre = out.get("pre_window_status")
    if pre == "session_alive":
        out["status"] = "ready" if hook_status == "confirmed" else "unobserved"
    else:
        out["status"] = pre
    failed, eval_failed = _extract_bridge_failures(bridge_status if bridge_status is not None else out)
    out["failed"] = failed
    out["eval_failed"] = eval_failed
    if eval_failed and out.get("status") in ("session_alive", "ready", "unobserved"):
        out["status"] = "not_ready"
    out["affected_evidence_layers"] = (
        list(_FRIDA_DEPENDENT_LAYERS) if out["status"] in ("not_ready", "unobserved") else []
    )
    return out


def _frida_hook_status(session: Any, probe_state: dict[str, Any] | None = None) -> str:
    """Return confirmed only when each requested family reported installed registrations."""
    if session is None:
        return "none"
    try:
        if isinstance(probe_state, dict):
            if probe_state.get("java_bridge_ready") is False:
                return "java-unavailable"
            requested = probe_state.get("requested_hooks")
            families = probe_state.get("families")
            if (
                isinstance(requested, list)
                and requested
                and isinstance(families, dict)
                and all(
                    isinstance(families.get(name), dict)
                    and families[name].get("registration_status") == "installed"
                    for name in requested
                )
            ):
                return "confirmed"
            return "unconfirmed"
        flag = getattr(session, "_fxapk_hook_ready", None)
        if isinstance(flag, dict):
            ready = flag.get("ready")
            if ready is False:
                return "java-unavailable"
    except Exception:
        logger.debug("[capture] 读 hook_ready 标志异常", exc_info=True)
    return "unconfirmed"


def _frida_session_alive(session: Any) -> bool:
    """判定 frida-core 会话对应的 spawned 进程是否仍存活（resume 后未秒退）。

    优先看 ``session.is_detached``（frida 在目标进程退出/崩溃时把会话标 detached）；
    再尽力用会话的 device+pid 重新 ``enumerate_processes`` 确认 pid 仍在。任一确凿判死 →
    False；拿不到判据（测试替身/接口缺失）→ 保守判 True（不误降级正常会话）。绝不抛。

    真机上 detached / 进程消失才是"秒退"的确证；单测 monkeypatch 本函数直接给期望结果。
    """
    # TODO(real-device): 需真机验证后方可依赖——is_detached / enumerate_processes 只有真机可信。
    if session is None:
        return False
    # 1) 会话是否已 detached（进程崩溃/退出时 frida 置位）。
    is_detached = getattr(session, "is_detached", None)
    try:
        detached = is_detached() if callable(is_detached) else bool(is_detached)
    except Exception:
        logger.debug("[capture] 读取 session.is_detached 失败（忽略）", exc_info=True)
        detached = False
    if detached:
        logger.warning("[capture] frida-core 会话已 detached（spawned 进程疑似秒退）")
        return False
    # 2) 重新 enumerate 确认 spawned pid 仍在（拿不到设备/pid → 不据此判死）。
    pid = getattr(session, "pid", None)
    device_handle = getattr(session, "_fxapk_device", None)
    if isinstance(pid, int) and device_handle is not None:
        enum = getattr(device_handle, "enumerate_processes", None)
        if callable(enum):
            try:
                procs: Any = enum()
                live_pids = {getattr(p, "pid", None) for p in procs}
            except Exception:
                logger.debug("[capture] enumerate_processes 失败（忽略，不据此判死）", exc_info=True)
                return True
            if pid not in live_pids:
                logger.warning("[capture] spawned pid=%s 不在设备进程表（秒退）", pid)
                return False
    return True
