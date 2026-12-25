"""fxapk.dynamic.repackage 单测：去壳重打包（zip 替 DEX + 重签 + 装回 + 四联判活 + 降级）。

铁律呼应：返回 DynamicResult 五字段、绝不抛、subprocess 文件重定向不用 PIPE。
全 mock：不碰真机、不调真 apksigner/zipalign/keytool、不开真 frida。
"""

from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

from fxapk.dynamic import STATUS_DONE, STATUS_ERROR, STATUS_SKIPPED
from fxapk.dynamic import repackage


def _make_apk(path: Path, *, dex: bytes = b"dex\n035\x00orig") -> None:
    """造一个最小原 APK zip：manifest + classes.dex + lib + 旧签名。"""
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", b"<manifest/>")
        z.writestr("classes.dex", dex)
        z.writestr("lib/arm64-v8a/libx.so", b"\x7fELF")
        z.writestr("META-INF/CERT.RSA", b"oldsig")
        z.writestr("META-INF/MANIFEST.MF", b"old")


def _make_dump(out_dir: Path, dexes: list[bytes]) -> None:
    dump = out_dir / "dump"
    dump.mkdir(parents=True, exist_ok=True)
    for i, d in enumerate(dexes):
        (dump / f"d{i}.dex").write_bytes(d)


def _caps_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repackage.tools, "has_apksigner", lambda: True)
    monkeypatch.setattr(repackage.tools, "has_zipalign", lambda: True)
    monkeypatch.setattr(repackage.device, "has_device", lambda: True)
    monkeypatch.setattr(repackage, "_resolve_package_name", lambda p: "com.fraud.app")
    monkeypatch.setattr(repackage.device, "force_stop_app", lambda p, serial=None: None)


def _patch_build_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """zipalign / 重签 桩成功（创建目标文件 + 返回 None）。"""
    monkeypatch.setattr(repackage, "_zipalign", lambda s, d, pb: (d.write_bytes(b"aligned"), None)[1])
    monkeypatch.setattr(
        repackage, "_ensure_keystore_and_sign", lambda s, d, pb: (d.write_bytes(b"signed"), None)[1]
    )


def _patch_provision(monkeypatch: pytest.MonkeyPatch, *, install_ok: bool = True) -> list[str]:
    """桩 provision.uninstall_app/install_apk，记录调用顺序。"""
    import fxapk.dynamic.provision as prov

    order: list[str] = []
    monkeypatch.setattr(prov, "uninstall_app", lambda p, serial=None: (order.append("uninstall"), {"ok": True})[1])
    monkeypatch.setattr(
        prov, "install_apk",
        lambda p, serial=None: (order.append("install"), {"ok": install_ok, "detail": "Success" if install_ok else "signatures do not match"})[1],
    )
    return order


# ---------------------------------------------------------------------------
# 能力 / 输入校验
# ---------------------------------------------------------------------------


def test_missing_tools_skipped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(repackage.tools, "has_apksigner", lambda: False)
    monkeypatch.setattr(repackage.tools, "has_zipalign", lambda: True)
    monkeypatch.setattr(repackage.device, "has_device", lambda: True)
    res = repackage.run("x.apk", out=str(tmp_path))
    assert res["status"] == STATUS_SKIPPED
    assert "apksigner" in res["reason"]
    assert res["playbook"]


def test_bad_package_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _caps_ok(monkeypatch)
    monkeypatch.setattr(repackage, "_resolve_package_name", lambda p: "bad name!")
    res = repackage.run("x.apk", out=str(tmp_path))
    assert res["status"] == STATUS_ERROR
    assert "包名" in res["reason"]


def test_dump_empty_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _caps_ok(monkeypatch)
    apk = tmp_path / "s.apk"
    _make_apk(apk)
    res = repackage.run(str(apk), out=str(tmp_path / "out"))  # 无 dump 目录
    assert res["status"] == STATUS_ERROR
    assert "脱壳 DEX" in res["reason"]


def test_dex_all_invalid_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _caps_ok(monkeypatch)
    apk = tmp_path / "s.apk"
    _make_apk(apk)
    out = tmp_path / "out"
    _make_dump(out, [b"NOT a dex", b"also not"])  # 无 dex magic
    res = repackage.run(str(apk), out=str(out))
    assert res["status"] == STATUS_ERROR
    assert "无法可靠重组" in res["reason"]


# ---------------------------------------------------------------------------
# 成功 / 构建失败 / 降级
# ---------------------------------------------------------------------------


def test_repackage_success_done_uninstall_before_install(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _caps_ok(monkeypatch)
    _patch_build_ok(monkeypatch)
    monkeypatch.setattr(repackage, "_verdict_app_alive", lambda pkg, ser: (True, "存活且可附"))
    order = _patch_provision(monkeypatch, install_ok=True)

    apk = tmp_path / "s.apk"
    _make_apk(apk)
    out = tmp_path / "out"
    _make_dump(out, [b"dex\n035\x00aaaa", b"dex\n035\x00bb"])

    res = repackage.run(str(apk), out=str(out))
    assert res["status"] == STATUS_DONE
    assert res["artifacts"] and res["artifacts"][0].endswith("-deshelled.apk")
    assert order == ["uninstall", "install"]  # 先卸原包再装去壳包（签名必变）


def test_zipalign_fail_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _caps_ok(monkeypatch)
    monkeypatch.setattr(repackage, "_zipalign", lambda s, d, pb: "zipalign 失败（rc=1）")
    apk = tmp_path / "s.apk"
    _make_apk(apk)
    out = tmp_path / "out"
    _make_dump(out, [b"dex\n035\x00aaaa"])
    res = repackage.run(str(apk), out=str(out))
    assert res["status"] == STATUS_ERROR
    assert "zipalign" in res["reason"]


def test_sign_fail_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _caps_ok(monkeypatch)
    monkeypatch.setattr(repackage, "_zipalign", lambda s, d, pb: (d.write_bytes(b"a"), None)[1])
    monkeypatch.setattr(repackage, "_ensure_keystore_and_sign", lambda s, d, pb: "apksigner 重签失败（rc=1）")
    apk = tmp_path / "s.apk"
    _make_apk(apk)
    out = tmp_path / "out"
    _make_dump(out, [b"dex\n035\x00aaaa"])
    res = repackage.run(str(apk), out=str(out))
    assert res["status"] == STATUS_ERROR
    assert "apksigner" in res["reason"]


def test_install_fail_degrades_to_error_and_reinstalls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _caps_ok(monkeypatch)
    _patch_build_ok(monkeypatch)
    _patch_provision(monkeypatch, install_ok=False)  # 去壳包装不上
    degraded: list[bool] = []
    monkeypatch.setattr(repackage, "_degrade_reinstall_original", lambda *a: degraded.append(True))

    apk = tmp_path / "s.apk"
    _make_apk(apk)
    out = tmp_path / "out"
    _make_dump(out, [b"dex\n035\x00aaaa"])
    res = repackage.run(str(apk), out=str(out))
    assert res["status"] == STATUS_ERROR
    assert degraded == [True]  # 已尝试重装原包供 capture 兜底


def test_verdict_fail_degrades_to_skipped_and_reinstalls(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _caps_ok(monkeypatch)
    _patch_build_ok(monkeypatch)
    _patch_provision(monkeypatch, install_ok=True)
    monkeypatch.setattr(repackage, "_verdict_app_alive", lambda pkg, ser: (False, "进程秒退"))
    degraded: list[bool] = []
    monkeypatch.setattr(repackage, "_degrade_reinstall_original", lambda *a: degraded.append(True))

    apk = tmp_path / "s.apk"
    _make_apk(apk)
    out = tmp_path / "out"
    _make_dump(out, [b"dex\n035\x00aaaa"])
    res = repackage.run(str(apk), out=str(out))
    assert res["status"] == STATUS_SKIPPED  # 装上但起不来 → 降级（绝不报 done）
    assert "秒退" in res["reason"]
    assert degraded == [True]


# ---------------------------------------------------------------------------
# 纯函数：DEX 映射 / zip 替换 / subprocess 范式
# ---------------------------------------------------------------------------


def test_map_dump_to_classes_biggest_is_main(tmp_path: Path) -> None:
    big = tmp_path / "big.dex"
    big.write_bytes(b"dex\n035\x00" + b"x" * 100)
    small = tmp_path / "small.dex"
    small.write_bytes(b"dex\n035\x00" + b"y" * 10)
    mapping = repackage._map_dump_to_classes([small, big])
    assert mapping is not None
    assert mapping[big] == "classes.dex"  # 最大者作主 classes.dex
    assert mapping[small] == "classes2.dex"


def test_map_dump_to_classes_none_when_no_valid_dex(tmp_path: Path) -> None:
    bad = tmp_path / "x.dex"
    bad.write_bytes(b"not a dex")
    assert repackage._map_dump_to_classes([bad]) is None


def test_replace_dex_in_zip_swaps_dex_and_drops_old_sig(tmp_path: Path) -> None:
    base = tmp_path / "base.apk"
    _make_apk(base, dex=b"dex\n035\x00ORIGINAL")
    new_dex = tmp_path / "new.dex"
    new_dex.write_bytes(b"dex\n035\x00DESHELLED")
    out = tmp_path / "out.apk"
    repackage._replace_dex_in_zip(base, {new_dex: "classes.dex"}, out)
    with zipfile.ZipFile(out, "r") as z:
        names = z.namelist()
        assert z.read("classes.dex") == b"dex\n035\x00DESHELLED"  # DEX 被替换
        assert "lib/arm64-v8a/libx.so" in names  # 资源/lib 保留
        assert not any(n.startswith("META-INF/") and n.lower().endswith((".rsa", ".mf")) for n in names)  # 旧签名删除


def test_run_tool_no_pipe_has_timeout_stdin_devnull(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """回归：外部工具 subprocess 绝不用 PIPE（Java 孙进程持管道致超时卡死），须文件重定向+timeout+stdin=DEVNULL。"""
    seen: dict[str, Any] = {}

    class _FakeProc:
        returncode = 0

    def _fake_run(args: list[str], **kwargs: Any) -> _FakeProc:
        seen["kwargs"] = kwargs
        return _FakeProc()

    monkeypatch.setattr(repackage.subprocess, "run", _fake_run)
    rc, _tail = repackage._run_tool(["apksigner", "--version"])
    assert rc == 0
    kw = seen["kwargs"]
    assert not kw.get("capture_output")
    assert kw.get("stdout") not in (None, subprocess.PIPE)  # 重定向到文件
    assert kw.get("stderr") == subprocess.STDOUT
    assert kw.get("stdin") == subprocess.DEVNULL
    assert kw.get("timeout") == repackage._TOOL_TIMEOUT


# --- A1: logcat FATAL 崩溃块窗口匹配（不误判无关 FATAL） -----------------------

def test_logcat_fatal_ignores_unrelated_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    """★codex A1：无关进程的 FATAL + 本包名出现在 buffer 别处 → 不误判本包崩溃。"""
    buf = "\n".join([
        "01-01 E AndroidRuntime: FATAL EXCEPTION: main",
        "01-01 E AndroidRuntime: Process: com.other.app, PID: 999",
        "01-01 E AndroidRuntime:   at com.other.Foo",
        "01-01 I ActivityManager: Start com.fraud.app normally",  # 本包名，但不在崩溃块内
    ])
    monkeypatch.setattr(repackage, "_adb", lambda sub, serial: buf)
    assert repackage._logcat_has_fatal("com.fraud.app", None) is False


def test_logcat_fatal_detects_own_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    """本包名在 FATAL 崩溃块窗口内 → 判崩溃。"""
    buf = "\n".join([
        "01-01 E AndroidRuntime: FATAL EXCEPTION: main",
        "01-01 E AndroidRuntime: Process: com.fraud.app, PID: 123",
        "01-01 E AndroidRuntime:   at com.fraud.Bar",
    ])
    monkeypatch.setattr(repackage, "_adb", lambda sub, serial: buf)
    assert repackage._logcat_has_fatal("com.fraud.app", None) is True


# --- A3: 真实 launcher 解析 + 启动前清 logcat + 可打桩 _wait -------------------

def test_resolve_launcher_component(monkeypatch: pytest.MonkeyPatch) -> None:
    """★codex A3：从 resolve-activity --brief 解析真实 launcher 组件（不硬编码 .MainActivity）。"""
    monkeypatch.setattr(
        repackage, "_adb",
        lambda sub, serial: "priority=0\ncom.fraud.app/com.fraud.app.SplashActivity\n",
    )
    assert repackage._resolve_launcher_component("com.fraud.app", None) == \
        "com.fraud.app/com.fraud.app.SplashActivity"


def test_resolve_launcher_none_when_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repackage, "_adb", lambda sub, serial: "no match\n")
    assert repackage._resolve_launcher_component("com.fraud.app", None) is None


def test_verdict_clears_logcat_before_launch_and_uses_wait(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """★A1：启动前先 logcat -c 清残留；★A3：等待走可打桩 _wait，单测不真睡。"""
    calls: list[list[str]] = []

    def _rec_adb(sub: list[str], serial: object) -> str:
        calls.append(sub)
        return ""

    monkeypatch.setattr(repackage, "_adb", _rec_adb)
    monkeypatch.setattr(repackage, "_resolve_launcher_component", lambda p, s: "com.fraud.app/.A")
    monkeypatch.setattr(repackage, "_process_alive", lambda p, s: True)
    monkeypatch.setattr(repackage, "_logcat_has_fatal", lambda p, s: False)
    monkeypatch.setattr(repackage, "_frida_attachable", lambda p, s: True)
    waited: list[float] = []
    monkeypatch.setattr(repackage, "_wait", lambda d: waited.append(d))

    ok, _msg = repackage._verdict_app_alive("com.fraud.app", None)
    assert ok is True
    assert calls[0] == ["logcat", "-c"], "启动前未先清 logcat"
    assert waited == [repackage._SPAWN_GRACE], "未走可打桩 _wait（单测会真睡）"


# --- 安全回归：launcher 组件白名单 + am start 单引号包裹（防样本 manifest 命令注入） ---


def test_resolve_launcher_component_rejects_shell_metachars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """★安全回归：样本 manifest 可控的 activity 名含 shell 元字符 → 拒绝返回 None（回退 monkey）。"""
    for bad in (
        "com.fraud.app/.A;id",
        "com.fraud.app/.A$(id)",
        "com.fraud.app/.A`id`",
        "com.fraud.app/.A B",
        "com.fraud.app/.A|sh",
        "com.fraud.app/.A\tid",
    ):
        monkeypatch.setattr(repackage, "_adb", lambda sub, serial, _b=bad: _b + "\n")
        assert repackage._resolve_launcher_component("com.fraud.app", None) is None, bad


def test_resolve_launcher_component_accepts_valid_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """合法类名（含相对 ``.Foo``、全限定、内部类 ``$``）照常放行。"""
    cases = {
        "com.fraud.app/com.fraud.app.SplashActivity": "com.fraud.app/com.fraud.app.SplashActivity",
        "com.fraud.app/.MainActivity": "com.fraud.app/.MainActivity",
        "com.fraud.app/com.fraud.app.Outer$Inner": "com.fraud.app/com.fraud.app.Outer$Inner",
    }
    for raw, want in cases.items():
        monkeypatch.setattr(repackage, "_adb", lambda sub, serial, _r=raw: _r + "\n")
        assert repackage._resolve_launcher_component("com.fraud.app", None) == want


def test_verdict_quotes_component_for_am_start(monkeypatch: pytest.MonkeyPatch) -> None:
    """★安全回归：am start -n 的组件实参必须经 _shq 单引号包裹（纵深防御，设备 shell 不重分词）。"""
    calls: list[list[str]] = []

    def _rec_adb(sub: list[str], serial: object) -> str:
        calls.append(sub)
        return ""

    monkeypatch.setattr(repackage, "_adb", _rec_adb)
    monkeypatch.setattr(
        repackage, "_resolve_launcher_component", lambda p, s: "com.fraud.app/.A"
    )
    monkeypatch.setattr(repackage, "_process_alive", lambda p, s: True)
    monkeypatch.setattr(repackage, "_logcat_has_fatal", lambda p, s: False)
    monkeypatch.setattr(repackage, "_frida_attachable", lambda p, s: True)
    monkeypatch.setattr(repackage, "_wait", lambda d: None)

    ok, _ = repackage._verdict_app_alive("com.fraud.app", None)
    assert ok is True
    am_calls = [c for c in calls if c[:3] == ["shell", "am", "start"]]
    assert am_calls, "未发起 am start"
    # 组件实参必须是单引号包裹后的单个 argv（adb 重拼后设备 shell 不再分词）。
    assert am_calls[0] == ["shell", "am", "start", "-n", "'com.fraud.app/.A'"]


def test_replace_dex_in_zip_blocks_forged_file_size_bomb_and_cleans_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """伪造 file_size=64 但实际膨胀 64 KiB 的条目必须流式阻断且不留残留输出文件。"""
    from fxapk.core import apk as apk_mod
    from tests.test_zip_bomb_bounded_extract import _patch_headers

    base = tmp_path / "bomb.apk"
    with zipfile.ZipFile(base, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00OLD")
        zf.writestr("res/payload.bin", b"\x00" * (64 * 1024), compress_type=zipfile.ZIP_DEFLATED)
    _patch_headers(base, "res/payload.bin", uncompressed_size=64)
    new_dex = tmp_path / "new.dex"
    new_dex.write_bytes(b"dex\n035\x00NEW")
    out = tmp_path / "out.apk"
    monkeypatch.setattr(apk_mod, "_MAX_DECOMPRESSED_FILE_BYTES", 4096)
    with pytest.raises(ValueError):
        repackage._replace_dex_in_zip(base, {new_dex: "classes.dex"}, out)
    assert not out.exists()


def test_replace_dex_in_zip_blocks_cumulative_archive_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """单条目未超限但整包累计超过 _MAX_REPACK_TOTAL_BYTES 时必须中止并清理输出。"""
    base = tmp_path / "multi.apk"
    with zipfile.ZipFile(base, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00OLD")
        zf.writestr("res/a.bin", b"a" * 3000)
        zf.writestr("res/b.bin", b"b" * 3000)
    new_dex = tmp_path / "new.dex"
    new_dex.write_bytes(b"dex\n035\x00NEW")
    out = tmp_path / "out.apk"
    monkeypatch.setattr(repackage, "_MAX_REPACK_TOTAL_BYTES", 4096)
    with pytest.raises(ValueError):
        repackage._replace_dex_in_zip(base, {new_dex: "classes.dex"}, out)
    assert not out.exists()


def test_process_alive_requires_exact_package_match(monkeypatch: pytest.MonkeyPatch) -> None:
    """ps -A 回退必须精确匹配末列进程名，且 pidof 非数字输出不得误判存活。"""
    ps_other = "USER PID PPID VSZ RSS WCHAN ADDR S NAME\nu0_a1 200 1 0 0 0 0 S com.example.app.helper\n"
    ps_exact = "USER PID PPID VSZ RSS WCHAN ADDR S NAME\nu0_a1 201 1 0 0 0 0 S com.example.app\n"

    def _adb_other(sub: list[str], serial: object) -> str:
        return "pidof: not found\n" if sub[:2] == ["shell", "pidof"] else ps_other

    monkeypatch.setattr(repackage, "_adb", _adb_other)
    assert repackage._process_alive("com.example.app", None) is False

    def _adb_exact(sub: list[str], serial: object) -> str:
        return "" if sub[:2] == ["shell", "pidof"] else ps_exact

    monkeypatch.setattr(repackage, "_adb", _adb_exact)
    assert repackage._process_alive("com.example.app", None) is True

    monkeypatch.setattr(repackage, "_adb", lambda sub, serial: "321 654\n")
    assert repackage._process_alive("com.example.app", None) is True


def test_replace_dex_in_zip_preserves_multichunk_deflate_entry(tmp_path: Path) -> None:
    """合法 65,537 字节（跨 64 KiB 块边界）DEFLATE 条目在流式有界解压后必须逐字节保留。"""
    payload = b"A" * (65537)
    base = tmp_path / "valid_large.apk"
    with zipfile.ZipFile(base, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00OLD")
        zf.writestr("assets/data.bin", payload, compress_type=zipfile.ZIP_DEFLATED)
    new_dex = tmp_path / "new.dex"
    new_dex.write_bytes(b"dex\n035\x00NEW")
    out = tmp_path / "out.apk"
    repackage._replace_dex_in_zip(base, {new_dex: "classes.dex"}, out)
    with zipfile.ZipFile(out, "r") as zf:
        assert zf.read("assets/data.bin") == payload
        assert zf.read("classes.dex") == b"dex\n035\x00NEW"
