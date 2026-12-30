"""Frida 17 的 Java bridge 供给 + frida-server 真实运行 UID。

两件事都来自真机实测，且都属同一类：**"看起来就绪"与"真的能用"是两回事**。

1. Frida 17 起 GumJS 不再内置 Java bridge。脚本一引用 ``Java``，运行时会 send 一条
   ``frida:load-bridge`` 向宿主要源码。frida-tools 的 CLI/REPL 自带应答器，Python API 没有——
   于是同一份脚本在 CLI 下跑得通，用 ``create_script`` 就 ``Java is not defined``：
   会话建立、进程存活、事件全空。

2. frida-server 能被 ``frida-ps`` 枚举，不代表它以 root 跑着。实测因 Windows 侧启动命令的引号
   被 adb 拆开，它以 UID=2000 起来了，spawn/attach 一概失败，现象酷似样本反 Frida。
"""

from __future__ import annotations

import importlib.metadata
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import device
from fxapk.dynamic import _capture_frida, capture, doctor


# ---------------------------------------------------------------------------
# Java bridge 供给
# ---------------------------------------------------------------------------


class _Script:
    """最小 script 替身：记下 post 出去的内容。"""

    def __init__(self) -> None:
        self.posted: list[dict] = []

    def post(self, obj: dict) -> None:
        self.posted.append(obj)


def _request(name: str = "java") -> dict:
    return {"type": "send", "payload": {"type": "frida:load-bridge", "name": name}}


def test_java_bridge_request_is_answered(monkeypatch: pytest.MonkeyPatch) -> None:
    """★核心：运行时索取 java bridge 时，宿主必须回源码。

    不回 = 脚本里 Java 未定义 = 全部 Java hook 静默失效，而会话照样"成功"。

    这里替掉 ``_bridge_source``，测的是**应答协议本身**——本机装没装 frida-tools
    不该左右这条断言。真源码能否读到是另一回事，见
    ``test_real_frida_tools_bridge_is_readable``（该条按环境跳过）。
    """
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: ("java.js", "// Java bridge"))
    script, state = _Script(), {}
    capture._make_bridge_loader(script, state)(_request(), None)

    assert len(script.posted) == 1, "没有应答 bridge 请求"
    msg = script.posted[0]
    assert msg["type"] == "frida:bridge-loaded"
    assert msg["filename"] == "java.js"
    assert msg["source"] == "// Java bridge"
    assert state["loaded"] == ["java"]
    assert not state.get("missing")


def test_real_frida_tools_bridge_is_readable() -> None:
    """★集成：装了 frida-tools 时，必须真能从中读出 java bridge 源码。

    与上一条分工：上一条锁应答协议（处处可跑），这条锁"路径/文件名约定还对不对"——
    frida-tools 改了 ``bridges/`` 布局时，这条会红。
    """
    try:
        importlib.metadata.version("frida-tools")
    except importlib.metadata.PackageNotFoundError:
        pytest.skip("本机未安装 frida-tools")
    found = capture._bridge_source("java")
    assert found is not None
    filename, source = found
    assert filename.endswith(".js")
    assert "Java" in source and len(source) > 10_000, "读到的不像真 bridge 源码"


def test_missing_bridge_is_recorded_not_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """★取不到 bridge 时必须留痕，且回发空源码解除 recv(...).wait() 死锁。

    否则一方面会表现为"会话建好了、hook 一个没装上、事件全空"（假成功），
    另一方面脚本端 ``recv("frida:bridge-loaded", ...).wait()`` 会永久卡死 ``script.load()``。
    """
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: None)
    script, state = _Script(), {}
    capture._make_bridge_loader(script, state)(_request(), None)

    assert script.posted == [{"type": "frida:bridge-loaded", "name": "java", "source": ""}]
    assert state["missing"] == ["java"], "取不到 bridge 这件事必须记下来"
    assert not state.get("loaded")


@pytest.mark.parametrize("msg", [
    {"type": "error", "payload": {}},
    {"type": "send", "payload": {"type": "别的消息"}},
    {"type": "send", "payload": "不是 dict"},
    "根本不是 dict",
])
def test_loader_ignores_unrelated_messages(msg: Any) -> None:
    """只应答 bridge 请求；别的消息一概不碰（同一条通道上还有 7 路业务事件）。"""
    script, state = _Script(), {}
    capture._make_bridge_loader(script, state)(msg, None)
    assert script.posted == [] and state == {}


def test_session_registers_the_bridge_loader_before_load(monkeypatch: pytest.MonkeyPatch) -> None:
    """★接线锁：应答器必须由 ``_start_frida_session`` 注册，且**先于 script.load()**。

    bridge 请求就是 load 过程中发出来的，晚注册一步就赶不上——表现为会话建立、事件全空。
    只测应答器本身好不好使，挡不住"写了但没接上"。
    """
    order: list[str] = []

    class _Sc:
        def on(self, _name: str, cb: Any) -> None:
            order.append(getattr(cb, "__qualname__", ""))

        def load(self) -> None:
            order.append("LOAD")

        def post(self, _o: dict) -> None:
            pass

    class _Se:
        pid = 1

        def create_script(self, _s: str) -> "_Sc":
            return _Sc()

        def detach(self) -> None:
            pass

    class _Dev:
        def spawn(self, _a: Any) -> int:
            return 1

        def attach(self, _p: int) -> "_Se":
            return _Se()

        def resume(self, _p: int) -> None:
            pass

        def kill(self, _p: int) -> None:
            pass

    import sys
    import types

    fake = types.ModuleType("frida")
    fake.get_usb_device = lambda **_k: _Dev()  # type: ignore[attr-defined]
    fake.get_device = lambda *_a, **_k: _Dev()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "frida", fake)

    session, _script = capture._start_frida_session("com.x", [])
    assert session is not None, "前提：注入路径应当成功"

    bridge_at = next((i for i, q in enumerate(order) if "_make_bridge_loader" in q), None)
    assert bridge_at is not None, "会话没有注册 Java bridge 应答器"
    assert bridge_at < order.index("LOAD"), "应答器晚于 script.load() 注册，赶不上 bridge 请求"


def test_session_injects_agent_side_bridge_loader_before_java_hooks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """★注入端必须先安装 Java lazy getter —— 只有宿主应答器不会凭空产生 bridge 请求。

    这正是上一版漏掉的另一半：宿主应答写好了，但普通 ``create_script`` 的脚本里
    ``Java`` 既不存在也不会去要，于是请求从未发生（真机实测 bridge_status 恒
    ``requested=[]``），照样报 ``ReferenceError: 'Java' is not defined``。
    只测应答器，挡不住这种「一半的修复」。
    """
    captured: dict[str, str] = {}

    class _Sc:
        def on(self, _name: str, _cb: Any) -> None:
            pass

        def load(self) -> None:
            pass

    class _Se:
        pid = 1

        def create_script(self, source: str) -> "_Sc":
            captured["source"] = source
            return _Sc()

    class _Dev:
        def spawn(self, _args: Any) -> int:
            return 1

        def attach(self, _pid: int) -> "_Se":
            return _Se()

        def resume(self, _pid: int) -> None:
            pass

        def kill(self, _pid: int) -> None:
            pass

    import sys
    import types

    fake = types.ModuleType("frida")
    fake.get_usb_device = lambda **_kwargs: _Dev()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "frida", fake)

    session, _script = capture._start_frida_session("com.x", [])

    assert session is not None
    source = captured["source"]
    request_at = source.index('type: "frida:load-bridge"')
    first_java_hook_at = source.index("Java.perform")
    assert request_at < first_java_hook_at, "bridge 请求排在 Java.perform 之后，来不及"
    assert 'recv("frida:bridge-loaded"' in source
    assert "Script.evaluate" in source


def test_bridge_status_separates_two_kinds_of_failure() -> None:
    """★hook 没装上时，要分得清"宿主没给 bridge"与"样本反检测/ART 不可用"。

    两者的补法完全不同：前者装 frida-tools，后者换探针。
    """
    class _S:
        _fxapk_bridge_state = {"requested": ["java"], "loaded": [], "missing": ["java"]}

    st = capture._frida_bridge_status(_S())
    assert st["missing"] == ["java"] and st["loaded"] == []
    assert capture._frida_bridge_status(None) == {
        "requested": [], "loaded": [], "missing": [], "failed": {}, "eval_failed": [],
    }


# ---------------------------------------------------------------------------
# frida-server 真实运行 UID
# ---------------------------------------------------------------------------


class _P:
    def __init__(self, out: str) -> None:
        self.stdout = out
        self.stderr = ""
        self.returncode = 0


def _fake_adb(pid_out: str, status_out: str):
    def _run(cmd: str, serial: str | None = None) -> Any:
        if "pidof" in cmd:
            return _P(pid_out) if pid_out is not None else None
        if "/status" in cmd:
            return _P(status_out) if status_out is not None else None
        return _P("")
    return _run


def test_uid_reads_real_uid_from_proc_status(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(device, "_adb_root_command",
                        _fake_adb("4213\n", "Name:\tfrida-server\nUid:\t0\t0\t0\t0\n"))
    assert device.frida_server_uid("dev1") == 0


def test_uid_detects_the_shell_uid_case(monkeypatch: pytest.MonkeyPatch) -> None:
    """★实测那次：引号被拆，frida-server 以 shell（2000）跑着。"""
    monkeypatch.setattr(device, "_adb_root_command",
                        _fake_adb("4213\n", "Name:\tfrida-server\nUid:\t2000\t2000\t2000\t2000\n"))
    assert device.frida_server_uid("dev1") == 2000


@pytest.mark.parametrize("pid_out, status_out", [
    (None, None),          # pidof 都跑不了
    ("", ""),              # 没有该进程
    ("4213\n", None),      # 读不到 /proc
    ("4213\n", "Name:\tfrida-server\n"),  # status 里没有 Uid 行
])
def test_uid_is_none_when_undeterminable(monkeypatch: pytest.MonkeyPatch,
                                         pid_out: Any, status_out: Any) -> None:
    """★读不到必须是 None（不知道），不能猜成 0 或非 0。"""
    monkeypatch.setattr(device, "_adb_root_command", _fake_adb(pid_out, status_out))
    assert device.frida_server_uid("dev1") is None


def test_doctor_fails_the_item_on_non_root_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    """★接线锁：非 root 的 UID 必须把 doctor 那一项判为不就绪。

    只记日志不改判，等于让"进程在但用不了"继续伪装成就绪。
    """
    monkeypatch.setattr(device, "frida_server_uid", lambda _s=None: 2000)
    item = {"name": "设备 frida-server 运行且版本匹配", "ok": True, "detail": "已就绪", "fix_cmd": []}

    out = doctor._annotate_frida_uid(item, "dev1")

    assert out["ok"] is False
    assert "UID=2000" in out["detail"] and "非 root" in out["detail"]
    assert any("pkill" in c for c in out["fix_cmd"])


def test_doctor_does_not_flip_when_uid_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    """★读不到 UID 不得改判——"不知道"不是"坏了"。"""
    monkeypatch.setattr(device, "frida_server_uid", lambda _s=None: None)
    item = {"name": "x", "ok": True, "detail": "已就绪", "fix_cmd": []}

    out = doctor._annotate_frida_uid(item, "dev1")

    assert out["ok"] is True
    assert "判不出来" in out["detail"]


def test_doctor_notes_root_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(device, "frida_server_uid", lambda _s=None: 0)
    out = doctor._annotate_frida_uid({"name": "x", "ok": True, "detail": "d", "fix_cmd": []}, None)
    assert out["ok"] is True and "root" in out["detail"]


# ---------------------------------------------------------------------------
# 接线：两个信号都要真的走到出口
# ---------------------------------------------------------------------------


def test_doctor_run_actually_checks_the_uid(monkeypatch: pytest.MonkeyPatch) -> None:
    """★接线锁：``doctor.run`` 必须真的调 UID 核验。

    只测 ``_annotate_frida_uid`` 本身，挡不住"函数写了但 run 里没调"。
    """
    seen: list[Any] = []
    monkeypatch.setattr(device, "frida_server_uid",
                        lambda s=None: (seen.append(s), 2000)[1])

    res = doctor.run(serial="dev1")

    assert seen, "doctor.run 没有核验 frida-server 的运行 UID"
    item = next((i for i in res["items"] if i["name"] == doctor._NAME_FRIDA_SERVER), None)
    assert item is not None and "UID=2000" in item["detail"]


def test_doctor_fails_when_frida17_cannot_supply_the_bridge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """★体检必须提前拦住"供不上 bridge"。

    否则 doctor 报"就绪"、注入报"成功"、事件全空——真机上白跑一轮才从错误串里认出根因。
    """
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: None)
    item = {"name": doctor._NAME_HOST_FRIDA, "ok": True, "detail": "主机 frida CLI 版本：17.2.1",
            "fix_cmd": []}

    out = doctor._annotate_java_bridge(item, "17.2.1")

    assert out["ok"] is False, "供不上 Java bridge 却仍判就绪"
    assert "静默失效" in out["detail"]
    assert any("frida-tools" in c for c in out["fix_cmd"])


def test_doctor_passes_when_bridge_source_is_obtainable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """★措辞必须收敛为「源码可取得」，不得写成「可供给/已就绪」。

    本项只验证宿主端拿得到 bridges/java.js（必要条件），**不验证运行时 Java.perform
    真能跑**。曾写成「可供给」而成为假阳性：真机上源码在、注入端却从未发出请求，
    doctor 报绿而 hook 全空。运行时验收只能靠一次实际注入（capture 的 frida_bridges 三态）。
    """
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: ("java.js", "x"))
    out = doctor._annotate_java_bridge(
        {"name": "x", "ok": True, "detail": "d", "fix_cmd": []}, "17.2.1")

    assert out["ok"] is True
    assert "源码可取得" in out["detail"]
    assert "尚未运行时验证" in out["detail"], "没有如实标注本检查的边界"
    assert "可供给" not in out["detail"], "措辞过强：文件存在 ≠ 运行时可用"


@pytest.mark.parametrize("ver", ["16.7.19", "15.2.2", "", "不是版本号"])
def test_doctor_does_not_flip_on_pre17_or_unknown_version(
    monkeypatch: pytest.MonkeyPatch, ver: str,
) -> None:
    """★别误伤：17 之前内置 bridge，不装 frida-tools 也能用；版本读不出也不得改判。"""
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: None)
    out = doctor._annotate_java_bridge(
        {"name": "x", "ok": True, "detail": "d", "fix_cmd": []}, ver)
    assert out["ok"] is True, f"版本 {ver!r} 不该因缺 bridge 被判不就绪"
    assert out["fix_cmd"] == []


def test_host_frida_check_actually_calls_the_bridge_annotation() -> None:
    """★接线锁：``_check_host_frida`` 必须真的调 bridge 核验。

    只测 ``_annotate_java_bridge`` 本身，挡不住"函数写了但没人调"。
    """
    import inspect

    src = inspect.getsource(doctor._check_host_frida)
    assert "_annotate_java_bridge" in src, "主机 frida 检查没有核验 Java bridge 供给能力"


def test_capture_signals_carry_bridge_status() -> None:
    """★接线锁：bridge 供给情况必须进 capture_signals。

    不进去，读报告的人就分不清"hook 没装上"是因为宿主没给 bridge，还是样本反检测——
    两者的补法完全不同。
    """
    import inspect

    src = inspect.getsource(capture._capture)
    assert '"frida_bridges"' in src, "capture_signals 里没有 frida_bridges，状态没人读"
    assert "_frida_bridge_status(frida_session)" in src


def test_bridge_loader_js_preserves_frida16_java_and_avoids_missing_bridge_deadlock() -> None:
    """Frida <=16 内置 Java 绝不被覆写；Frida 17 缺 bridge 时返回 undefined 且不死锁。"""
    import shutil
    import subprocess
    from pathlib import Path

    loader_js = capture._FRIDA_JAVA_BRIDGE_LOADER_JS
    assert 'if (typeof globalThis[name] !== "undefined") return;' in loader_js
    assert "if (!source)" in loader_js
    assert 'if (typeof Java !== "undefined" && Java && Java.available)' in capture.FRIDA_UNPINNING_JS
    compat_js = (
        Path(capture.__file__).parent / "frida_js" / "sample_runtime_compat.js"
    ).read_text(encoding="utf-8")
    assert 'if (typeof Java !== "undefined" && Java && Java.available)' in compat_js

    if shutil.which("node") is None:
        return

    harness = (
        "const vm = require('vm');\n"
        f"const loader = {loader_js!r};\n"
        f"const unpin = {capture.FRIDA_UNPINNING_JS!r};\n"
        f"const compat = {compat_js!r};\n"
        # 1) Frida <=16: builtin Java already exists -> never overwritten, zero send() calls
        "const sent16 = [];\n"
        "const builtinJava = { available: true, perform(fn) { builtinJava.calls++; } , calls: 0 };\n"
        "const ctx16 = { console, send(m) { sent16.push(m); }, recv() { throw new Error('must not recv on Frida 16'); } };\n"
        "ctx16.globalThis = ctx16; ctx16.Java = builtinJava;\n"
        "vm.runInNewContext(loader + '\\n' + unpin + '\\n' + compat, ctx16);\n"
        "if (ctx16.Java !== builtinJava) throw new Error('clobbered builtin Java');\n"
        "if (sent16.length !== 0) throw new Error('unexpected bridge request on Frida 16');\n"
        "if (builtinJava.calls !== 2) throw new Error('expected unpin + compat Java.perform');\n"
        # 2) Frida 17 missing bridge: host replies with empty source -> no deadlock, defines undefined data property, guards skip cleanly
        "const sent17m = [];\n"
        "const ctx17m = { console, send(m) { sent17m.push(m); }, recv(t, cb) { return { wait() { cb({ type: t, name: 'Java', source: '' }); } }; }, Script: { evaluate() { throw new Error('must not evaluate empty bridge'); } } };\n"
        "ctx17m.globalThis = ctx17m;\n"
        "vm.runInNewContext(loader + '\\n' + unpin + '\\n' + compat + '\\nvar again = globalThis.Java;', ctx17m);\n"
        "if (sent17m.length !== 1) throw new Error('expected single bridge request when missing, got ' + sent17m.length);\n"
        "if (typeof ctx17m.Java !== 'undefined') throw new Error('missing bridge must resolve to undefined');\n"
        "const desc17m = Object.getOwnPropertyDescriptor(ctx17m, 'Java');\n"
        "if (!desc17m || desc17m.get !== undefined || desc17m.value !== undefined) throw new Error('missing bridge must define undefined data property');\n"
        # 3) Frida 17 valid bridge with re-entrant globalThis.Java read during eval -> no recursion/deadlock, installs bridge
        "const sent17ok = [];\n"
        "let reentrantType = '';\n"
        "const ctx17ok = { console, send(m) { sent17ok.push(m); }, recordReentrant(t) { reentrantType = t; }, recv(t, cb) { return { wait() { cb({ type: t, name: 'Java', filename: 'java.js', source: 'recordReentrant(typeof globalThis.Java); const bridge = { available: true, calls: 0, perform() { this.calls++; } };' }); } }; }, Script: { evaluate(_p, code) { return vm.runInContext(code, ctx17ok); } } };\n"
        "ctx17ok.globalThis = ctx17ok;\n"
        "vm.createContext(ctx17ok);\n"
        "vm.runInContext(loader + '\\n' + unpin + '\\n' + compat, ctx17ok);\n"
        "if (sent17ok.length !== 1) throw new Error('expected single bridge request on load, got ' + sent17ok.length);\n"
        "if (reentrantType !== 'undefined') throw new Error('re-entrant read during eval must see undefined, got ' + reentrantType);\n"
        "if (!ctx17ok.Java || ctx17ok.Java.calls !== 2) throw new Error('loaded bridge did not run Java.perform');\n"
        # 4) Frida 17 corrupted bridge source: Script.evaluate throws -> logs via console.error, defines undefined, downstream hooks survive
        "const sent17bad = [];\n"
        "const errs17bad = [];\n"
        "let downstreamRan = false;\n"
        "const ctx17bad = { console: { log() {}, error(m) { errs17bad.push(String(m)); } }, send(m) { sent17bad.push(m); }, markDownstream() { downstreamRan = true; }, recv(t, cb) { return { wait() { cb({ type: t, name: 'Java', filename: 'java.js', source: 'throw new SyntaxError(\"corrupted bridge\");' }); } }; }, Script: { evaluate(_p, code) { return vm.runInContext(code, ctx17bad); } } };\n"
        "ctx17bad.globalThis = ctx17bad;\n"
        "vm.createContext(ctx17bad);\n"
        "vm.runInContext(loader + '\\n' + unpin + '\\n' + compat + '\\nmarkDownstream();', ctx17bad);\n"
        "if (sent17bad.filter(m => m.type === 'frida:load-bridge').length !== 1) throw new Error('corrupted bridge should request once');\n"
        "const evalErrs17 = sent17bad.filter(m => m.type === 'fxapk_bridge_eval_error');\n"
        "if (evalErrs17.length !== 1 || evalErrs17[0].bridge !== 'Java' || !String(evalErrs17[0].error).includes('corrupted bridge')) throw new Error('corrupted bridge must report fxapk_bridge_eval_error');\n"
        "if (errs17bad.length !== 1) throw new Error('corrupted bridge must log via console.error');\n"
        "if (!downstreamRan) throw new Error('corrupted bridge aborted downstream hooks');\n"
        "const desc17bad = Object.getOwnPropertyDescriptor(ctx17bad, 'Java');\n"
        "if (!desc17bad || desc17bad.get !== undefined || desc17bad.value !== undefined) throw new Error('corrupted bridge must define undefined data property');\n"
    )
    proc = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"node harness failed:\n{proc.stderr}"


def test_bridge_source_rejects_empty_whitespace_and_nonfile_bridges(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any,
) -> None:
    """空文件、纯空白文件或同名目录 bridges/java.js 均不得视作可用 bridge。"""
    import importlib.machinery
    import importlib.util

    fake_pkg = tmp_path / "frida_tools"
    bridges_dir = fake_pkg / "bridges"
    bridges_dir.mkdir(parents=True)
    fake_spec = importlib.machinery.ModuleSpec("frida_tools", None, is_package=True)
    fake_spec.submodule_search_locations = [str(fake_pkg)]
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, _orig=importlib.util.find_spec: fake_spec if name == "frida_tools" else _orig(name),
    )

    java_path = bridges_dir / "java.js"
    # 1) Directory named java.js -> rejected
    java_path.mkdir()
    assert capture._bridge_source("java") is None
    java_path.rmdir()

    # 2) Empty file -> rejected
    java_path.write_text("", encoding="utf-8")
    assert capture._bridge_source("java") is None

    # 3) Whitespace-only file -> rejected
    java_path.write_text("   \n\t\r\n  ", encoding="utf-8")
    assert capture._bridge_source("java") is None

    # 4) Non-empty file -> accepted
    java_path.write_text("const bridge = {};", encoding="utf-8")
    assert capture._bridge_source("java") == ("java.js", "const bridge = {};")


def test_bridge_loader_posts_fallback_empty_response_on_unexpected_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """命中 frida:load-bridge 后发生意外异常，仍须兜底回发空应答解除 recv(...).wait() 死锁。"""
    def _boom(_name: str) -> Any:
        raise RuntimeError("unexpected bridge lookup error")

    monkeypatch.setattr(capture, "_bridge_source", _boom)
    script, state = _Script(), {}
    capture._make_bridge_loader(script, state)(_request("Java"), None)
    assert script.posted == [{"type": "frida:bridge-loaded", "name": "Java", "source": ""}]
    assert state["missing"] == ["Java"]

    # First post() fails on normal source -> fallback empty post still attempted
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: ("java.js", "// bridge"))

    class _FlakyScript:
        def __init__(self) -> None:
            self.posted: list[dict] = []
            self.calls = 0

        def post(self, obj: dict) -> None:
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("transient post error")
            self.posted.append(obj)

    flaky, state2 = _FlakyScript(), {}
    capture._make_bridge_loader(flaky, state2)(_request("Java"), None)
    assert flaky.posted == [{"type": "frida:bridge-loaded", "name": "Java", "source": ""}]
    assert state2["missing"] == ["Java"]
    assert not state2.get("loaded")


def test_doctor_flags_cli_python_16_17_mismatch_and_reports_java_bridge_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """doctor 必须同时核对 CLI 与 Python frida 主版本，并明确报告 java_bridge 状态。"""
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: ("java.js", "// bridge"))

    # CLI 16 vs Python 17 -> 跨 16/17 边界失配
    monkeypatch.setattr(doctor.provision, "host_frida_version", lambda: "16.7.19")
    monkeypatch.setattr(doctor, "_python_frida_version", lambda: "17.11.0")
    item, host_ver = doctor._check_host_frida()
    assert host_ver == "16.7.19"
    assert item["ok"] is False
    assert "16.7.19" in item["detail"] and "17.11.0" in item["detail"]
    assert "16/17" in item["detail"]
    assert any("pip install" in cmd for cmd in item["fix_cmd"])
    assert item["java_bridge"] == "frida_tools.bridges.java:available"

    # CLI 17 vs Python 16 -> 同样跨 16/17 边界失配
    monkeypatch.setattr(doctor.provision, "host_frida_version", lambda: "17.11.0")
    monkeypatch.setattr(doctor, "_python_frida_version", lambda: "16.7.19")
    item_rev, _ = doctor._check_host_frida()
    assert item_rev["ok"] is False
    assert "16/17" in item_rev["detail"]
    assert any("pip install" in cmd for cmd in item_rev["fix_cmd"])

    # CLI 16 + Python 16 -> builtin 就绪
    monkeypatch.setattr(doctor.provision, "host_frida_version", lambda: "16.7.19")
    monkeypatch.setattr(doctor, "_python_frida_version", lambda: "16.7.19")
    item16, _ = doctor._check_host_frida()
    assert item16["ok"] is True
    assert item16["java_bridge"] == "builtin"
    assert "builtin" in item16["detail"]

    # CLI 17 + Python 17 + bridge 缺失 -> missing 且不就绪
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: None)
    monkeypatch.setattr(doctor.provision, "host_frida_version", lambda: "17.11.0")
    monkeypatch.setattr(doctor, "_python_frida_version", lambda: "17.11.0")
    item17m, _ = doctor._check_host_frida()
    assert item17m["ok"] is False
    assert item17m["java_bridge"] == "frida_tools.bridges.java:missing"
    assert any("frida-tools" in cmd for cmd in item17m["fix_cmd"])


def test_bridge_eval_error_removes_loaded_and_surfaces_in_status_and_readiness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PR-1 #4: Script.evaluate failure must record state['failed'], drop from loaded, and surface in readiness."""
    monkeypatch.setattr(capture, "_bridge_source", lambda _n: ("java.js", "throw new SyntaxError('bad');"))
    script, state = _Script(), {}
    handler = capture._make_bridge_loader(script, state)

    handler(_request("Java"), None)
    assert len(script.posted) == 1
    assert state["loaded"] == ["Java"]

    handler(
        {
            "type": "send",
            "payload": {"type": "fxapk_bridge_eval_error", "bridge": "Java", "error": "SyntaxError: bad"},
        },
        None,
    )
    assert len(script.posted) == 1  # Must not send a spurious bridge-loaded reply
    assert state["loaded"] == []
    assert state["failed"] == {"Java": "SyntaxError: bad"}

    class _Sess:
        _fxapk_bridge_state = state

    st = capture._frida_bridge_status(_Sess())
    assert st["loaded"] == []
    assert st["failed"] == {"Java": "SyntaxError: bad"}
    assert st["eval_failed"] == ["Java"]

    pre = capture._frida_readiness_projection(
        frida_requested=True,
        version_match_ok=True,
        session_alive=True,
        subprocess_started=False,
        subprocess_exited=False,
        retreated=False,
        pre_window_hook_status="confirmed",
        bridge_status=st,
    )
    assert pre["pre_window_hook_readiness"] == "not_ready"
    assert pre["eval_failed"] == ["Java"]
    assert pre["failed"] == {"Java": "SyntaxError: bad"}

    final = capture._finalize_frida_readiness(pre, hook_status="confirmed", bridge_status=st)
    assert final["status"] == "not_ready"
    assert final["eval_failed"] == ["Java"]
    assert final["failed"] == {"Java": "SyntaxError: bad"}
    assert final["affected_evidence_layers"] == list(capture._FRIDA_DEPENDENT_LAYERS)


@pytest.mark.parametrize(("code", "stdout", "stderr"), [
    (1, "17.32.3", ""),
    (0, "", "error: expected 17.32.3"),
    (0, "error from 192.0.2.1", ""),
    (0, "17.32.3\n17.18.0", ""),
])
def test_diagnostic_text_cannot_confirm_frida_versions(
    monkeypatch: pytest.MonkeyPatch, code: int, stdout: str, stderr: str,
) -> None:
    monkeypatch.setattr(capture.tools, "adb_path", lambda: "adb")
    monkeypatch.setattr(capture.tools, "frida_invocation", lambda name: ["frida"])
    result = subprocess.CompletedProcess([], code, stdout, stderr)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: result)
    assert capture.provision.host_frida_version() == ""
    assert capture._device_frida_version("synthetic") == ""


def test_incomplete_package_metadata_does_not_interrupt_capture(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(importlib.metadata, "version", lambda name: None)
    assert _capture_frida._installed_version("frida") == ""
    assert _capture_frida._installed_version("frida-tools") == ""


@pytest.mark.parametrize(("server", "python", "expected", "matched"), [
    ("17.32.3", "17.32.3", "matched", True),
    ("17.18.0", "17.32.3", "version_mismatch", False),
    ("17.32.3", "17.18.0", "version_mismatch", False),
    ("", "17.32.3", "unverified", None),
])
def test_compatibility_survives_capture_and_merge(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
    server: str, python: str, expected: str, matched: bool | None,
) -> None:
    from fxapk.dynamic.merge import merge_capture_quality
    from tests.test_capture import _FakeProc, _set_capabilities, _stub_orchestration
    from tests.test_capture_sequence import report

    _set_capabilities(monkeypatch)
    calls = _stub_orchestration(monkeypatch, mitm=_FakeProc(), frida=_FakeProc())
    monkeypatch.setattr(capture, "_check_frida_version_match", _capture_frida._check_frida_version_match)
    monkeypatch.setattr(capture, "_parse_flows", lambda _: [])
    monkeypatch.setattr(capture.provision, "host_frida_version", lambda: "17.32.3")
    monkeypatch.setattr(capture, "_device_frida_version", lambda serial: server)
    monkeypatch.setattr(_capture_frida, "_installed_version", {"frida": python, "frida-tools": "14.13.2"}.__getitem__)
    enumerated: list[str] = []

    def reachable(serial: str) -> bool:
        enumerated.append(serial)
        return True

    def session(*args: Any, **kwargs: Any) -> tuple[None, None]:
        kwargs["probe_state"]["device_match_ok"] = True
        return None, None

    monkeypatch.setattr(capture, "_frida_device_reachable", reachable)
    monkeypatch.setattr(capture, "_start_frida_session", session)
    main = report()
    result = capture.run(
        main.package_name, out_dir=str(tmp_path), serial="synthetic", duration=1, android_ui=False,
    )
    assert calls["waited"] and result["status"] == "done"
    assert enumerated == ([] if server else ["synthetic"])
    path = tmp_path / "runtime_report.json"
    signals = json.loads(path.read_text(encoding="utf-8"))["capture_signals"]
    receipt = signals["frida_compatibility"]
    assert receipt == {
        "host_version": "17.32.3", "python_version": python, "server_version": server,
        "tools_version": "14.13.2", "version_match_ok": matched, "device_match_ok": True,
        "status": expected, **({} if server else {"enumeration_ok": True}),
    }
    assert signals["frida_readiness"]["version_match_ok"] is matched
    assert result["capture_signals"]["frida_compatibility"] == receipt
    quality = merge_capture_quality(main, str(path))
    assert main.meta["capture_signals"]["frida_compatibility"] == receipt
    assert quality["frida_compatibility_status"] == expected
    assert quality["dynamic_status"] != "complete"
