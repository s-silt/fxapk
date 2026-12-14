"""fxapk.dynamic.provision 单测：requests / lzma / subprocess / shutil.which / 文件系统全 mock。

策略（无真机/无外网，离线锁行为）：
- subprocess 调用：monkeypatch provision._adb / provision._adb_ok 或 subprocess.run。
- shutil.which：monkeypatch 控制工具是否在 PATH。
- 下载：monkeypatch requests.get + lzma.decompress。
- 文件系统：tmp_path + monkeypatch _mitm_ca_path / Path.home。

覆盖：ABI 各值 / 版本解析 / 有无网络 / 有无 root / CA 已装-未装-无 root 降级 /
所有函数结构化返回不抛不 print。
"""

from __future__ import annotations

import hashlib
import io as _io
import logging
import lzma
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from fxapk.core import device, tools
from fxapk.dynamic import provision


@pytest.fixture(autouse=True)
def _default_strict_frida_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """旧部署单测各自覆盖启动状态；默认把新增的严格验收隔离为通过。"""
    monkeypatch.setattr(
        device,
        "frida_server_probe",
        lambda serial=None, expected_version="": device.FridaServerProbe(
            ok=True,
            detail="root + version + attach ok",
            pid=1234,
            version=expected_version,
        ),
    )


# ---------------------------------------------------------------------------
# 测试替身
# ---------------------------------------------------------------------------


class _FakeCompleted:
    """subprocess.CompletedProcess 的最小替身。"""

    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _patch_which(monkeypatch: pytest.MonkeyPatch, present: set[str]) -> None:
    """monkeypatch shutil.which（tools.safe_which 底层）：仅 present 集合内的命令"在 PATH"。"""
    def _which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in present else None

    monkeypatch.setattr(tools.shutil, "which", _which)


# ---------------------------------------------------------------------------
# device_abi
# ---------------------------------------------------------------------------


def test_device_abi_parses_getprop(monkeypatch):
    monkeypatch.setattr(
        provision, "_adb", lambda extra, serial=None: _FakeCompleted(0, "arm64-v8a\n")
    )
    assert provision.device_abi() == "arm64-v8a"


def test_device_abi_no_adb_returns_empty(monkeypatch):
    monkeypatch.setattr(provision, "_adb", lambda extra, serial=None: None)
    assert provision.device_abi() == ""


def test_device_abi_nonzero_exit_returns_empty(monkeypatch):
    monkeypatch.setattr(
        provision, "_adb", lambda extra, serial=None: _FakeCompleted(1, "")
    )
    assert provision.device_abi() == ""


def test_device_abi_timeout_returns_empty(monkeypatch):
    # _adb 内部已把 TimeoutExpired 转 None；这里直接验证 None → ''。
    _patch_which(monkeypatch, {"adb"})

    def _raise_timeout(*args: Any, **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd="adb", timeout=5.0)

    monkeypatch.setattr(provision.subprocess, "run", _raise_timeout)
    assert provision.device_abi() == ""


# ---------------------------------------------------------------------------
# host_frida_version
# ---------------------------------------------------------------------------


def test_host_frida_version_parses_semver(monkeypatch):
    _patch_which(monkeypatch, {"frida"})
    monkeypatch.setattr(
        provision.subprocess, "run", lambda *a, **k: _FakeCompleted(0, "16.5.9\n")
    )
    assert provision.host_frida_version() == "16.5.9"


def test_host_frida_version_no_frida_returns_empty(monkeypatch):
    _patch_which(monkeypatch, set())
    assert provision.host_frida_version() == ""


def test_host_frida_version_unparseable_returns_empty(monkeypatch):
    _patch_which(monkeypatch, {"frida"})
    monkeypatch.setattr(
        provision.subprocess, "run", lambda *a, **k: _FakeCompleted(0, "not a version")
    )
    assert provision.host_frida_version() == ""


# ---------------------------------------------------------------------------
# ensure_frida_server — 前置 / 映射 / 降级
# ---------------------------------------------------------------------------


def test_ensure_frida_server_already_running_ok(monkeypatch):
    # 已在跑 + 确认 root → already_running（严格 is_root：需显式 mock 为 True 走此路径）。
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(device, "frida_server_is_root", lambda serial=None: True)
    res = provision.ensure_frida_server()
    assert res["ok"] is True
    assert res["action"] == "already_running"


def test_ensure_frida_server_abi_mapping_arm64(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    captured: dict[str, str] = {}

    def _fake_dl(url: str, dest: Path, on_progress: Any) -> str:
        captured["url"] = url
        return "boom"  # 让流程止于下载，避免后续 adb

    monkeypatch.setattr(provision, "_download_and_extract", _fake_dl)
    provision.ensure_frida_server()
    assert "android-arm64.xz" in captured["url"]


@pytest.mark.parametrize(
    "abi,fabi",
    [
        ("armeabi-v7a", "arm"),
        ("armeabi", "arm"),
        ("x86_64", "x86_64"),
        ("x86", "x86"),
    ],
)
def test_ensure_frida_server_abi_mapping_arm_x86_x86_64(monkeypatch, abi, fabi):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: abi)
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    captured: dict[str, str] = {}

    def _fake_dl(url: str, dest: Path, on_progress: Any) -> str:
        captured["url"] = url
        return "boom"

    monkeypatch.setattr(provision, "_download_and_extract", _fake_dl)
    provision.ensure_frida_server()
    assert f"android-{fabi}.xz" in captured["url"]


def test_ensure_frida_server_unknown_abi_error_with_fix_cmd(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "mips")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "mips" in res["detail"]
    assert res["fix_cmd"]


def test_ensure_frida_server_download_false_returns_skipped_with_fix_cmd(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    res = provision.ensure_frida_server(download=False)
    assert res["ok"] is False
    assert res["action"] == "skipped"
    assert res["fix_cmd"]
    joined = "\n".join(res["fix_cmd"])
    assert "adb push" in joined
    assert "/data/local/tmp/frida-server" in joined


def test_ensure_frida_server_no_host_version_error(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "")
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "pip install frida-tools" in res["fix_cmd"]


def test_ensure_frida_server_no_abi_error(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "")
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "adb devices" in res["fix_cmd"]


def test_ensure_frida_server_builds_correct_github_url(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    captured: dict[str, str] = {}

    def _fake_dl(url: str, dest: Path, on_progress: Any) -> str:
        captured["url"] = url
        return "boom"

    monkeypatch.setattr(provision, "_download_and_extract", _fake_dl)
    provision.ensure_frida_server()
    assert captured["url"] == (
        "https://github.com/frida/frida/releases/download/"
        "16.5.9/frida-server-16.5.9-android-arm64.xz"
    )


# ---------------------------------------------------------------------------
# ensure_frida_server — 下载 / 解压 / push / 验证（用 urllib+lzma mock）
# ---------------------------------------------------------------------------


def _xz_bytes(payload: bytes | None = None) -> bytes:
    # 解压后需 ≥ _FRIDA_MIN_SERVER_BYTES（完整性下限），否则被当损坏下载拒绝；用可压缩的
    # 大 payload（重复字节，xz 后仍很小）模拟真实 frida-server ELF 体量。
    if payload is None:
        payload = b"\x7fELF" + b"\x00" * 1_100_000
    return lzma.compress(payload)


def _fake_requests_get(content: bytes):
    """构造 requests 风格的假响应工厂（.content + .raise_for_status + 流式 iter_content + close）。"""

    class _Resp:
        content = b""

        def raise_for_status(self) -> None:
            return None

        def iter_content(self, chunk_size: int = 65536):  # noqa: ANN201 - 假响应
            for i in range(0, len(self.content), chunk_size):
                yield self.content[i : i + chunk_size]

        def close(self) -> None:
            return None

    def _get(url: str, timeout: float = 0, stream: bool = False):
        r = _Resp()
        r.content = content
        return r

    return _get


def test_ensure_frida_server_download_uses_requests_and_lzma_mocked(monkeypatch, tmp_path):
    import requests

    # 第一次 running=False（进入部署），部署后验证为 True。
    states = iter([False, True])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, True))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")

    monkeypatch.setattr(requests, "get", _fake_requests_get(_xz_bytes()))
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)

    res = provision.ensure_frida_server()
    assert res["ok"] is True
    assert res["action"] == "deployed"
    assert res["version"] == "16.5.9"


def test_ensure_frida_server_network_error_returns_error_not_raise(monkeypatch):
    import requests

    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")

    def _raise_conn(url: str, timeout: float = 0, **_kw: object) -> None:
        raise requests.exceptions.ConnectionError("no route to host")

    monkeypatch.setattr(requests, "get", _raise_conn)
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "无网络" in res["detail"]
    assert res["fix_cmd"]


def test_ensure_frida_server_http_404_returns_version_not_found(monkeypatch):
    import requests

    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "99.99.99")

    def _raise_404(url: str, timeout: float = 0, **_kw: object) -> None:
        resp = requests.Response()
        resp.status_code = 404
        raise requests.exceptions.HTTPError("404", response=resp)

    monkeypatch.setattr(requests, "get", _raise_404)
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert "不存在" in res["detail"]


def test_ensure_frida_server_lzma_error_returns_error(monkeypatch):
    import requests

    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")

    monkeypatch.setattr(requests, "get", _fake_requests_get(b"not-valid-xz-bytes"))
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "lzma" in res["detail"]


def test_bounded_lzma_decompress_rejects_bomb() -> None:
    """★回归（codex 全库审计 P1）：有界解压——小压缩体积解压出巨量时超上限即中止（防 XZ 炸弹 OOM，root 部署链尤须防）。"""
    bomb = lzma.compress(b"\x00" * 200_000)  # 压缩后极小、解压 200KB
    with pytest.raises(ValueError, match="XZ 炸弹"):
        provision._bounded_lzma_decompress(bomb, 1000)  # 上限 1000 < 200KB → 拒绝
    assert provision._bounded_lzma_decompress(bomb, 1_000_000) == b"\x00" * 200_000  # 限内正常


def test_extract_xz_sha256_pin(monkeypatch, tmp_path) -> None:
    """★回归（codex 全库审计 P1）：FXAPK_FRIDA_SERVER_SHA256 提供期望值时——不匹配拒绝部署、匹配放行（防同尺寸替换）。"""
    payload = b"\x7fELF" + b"\x00" * 1_100_000  # > _FRIDA_MIN_SERVER_BYTES，过体积下限进到 SHA 校验
    xz = _xz_bytes(payload)
    dest = tmp_path / "frida-server"
    monkeypatch.setenv("FXAPK_FRIDA_SERVER_SHA256", "0" * 64)  # 错误期望 → 拒绝
    err = provision._extract_xz_to(xz, dest)
    assert "SHA256" in err and not dest.exists()
    monkeypatch.setenv("FXAPK_FRIDA_SERVER_SHA256", hashlib.sha256(payload).hexdigest())  # 正确 → 放行
    assert provision._extract_xz_to(xz, dest) == ""
    assert dest.read_bytes() == payload


def test_ensure_frida_server_push_failure_no_root_error(monkeypatch):
    states = iter([False])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, False))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )

    # push 失败。
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: False)
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "push" in res["detail"]


def test_ensure_frida_server_chmod_failure_points_to_no_root(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )

    # push 成功，chmod（含 su）失败。
    def _adb_ok(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        return extra[0] == "push"

    monkeypatch.setattr(provision, "_adb_ok", _adb_ok)
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert "未 root" in res["detail"]


def test_ensure_frida_server_verify_fail_returns_error(monkeypatch):
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)
    # 始终 False → 验证轮询全失败。
    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "验证" in res["detail"]


def test_ensure_frida_server_success_deployed_ok(monkeypatch):
    states = iter([False, False, True])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, True))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "x86_64")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)
    res = provision.ensure_frida_server()
    assert res["ok"] is True
    assert res["action"] == "deployed"
    assert res["abi"] == "x86_64"


def test_ensure_frida_server_start_command_blocking_does_not_false_fail(monkeypatch):
    """HIGH 回归锁：后台启动命令（含 '&'）被 adb shell 阻塞而超时返回 False 时，
    只要随后轮询 frida_server_running 成功，仍应判 deployed——不因启动步 returncode
    误报失败（frida-server 部署经典坑）。"""
    # push/chmod 之前 running=False，进入部署；启动后轮询第一次即 True。
    states = iter([False, True])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, True))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)
    # adbd 已 root（AOSP rootful）→ root_started 由能力判定为真，与启动步 returncode 解耦。
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)

    start_attempts: list[str] = []

    def _adb_ok(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        joined = " ".join(extra)
        # 模拟后台启动命令被 adb shell 长驻进程管道阻塞 → 超时 → _adb_ok 返回 False。
        if extra[0] == "shell" and provision._FRIDA_SERVER_REMOTE in joined and (
            "setsid" in joined or "nohup" in joined
        ):
            start_attempts.append(joined)
            return False
        return True  # push / chmod 成功

    monkeypatch.setattr(provision, "_adb_ok", _adb_ok)
    res = provision.ensure_frida_server()
    # 启动命令确实被尝试（脱离会话写法，含 setsid/nohup 重定向）。
    assert start_attempts
    assert any(">/dev/null" in c for c in start_attempts)
    # 即便启动步返回 False，轮询成功 + adbd root → 仍判 deployed（不假失败、不误报非 root）。
    assert res["ok"] is True
    assert res["action"] == "deployed"


def test_ensure_frida_server_start_uses_detached_redirected_command(monkeypatch):
    """启动 frida-server 必须脱离 adb 会话（setsid/nohup）并重定向 std{out,err}，
    否则长驻进程会挂住 adb shell。"""
    states = iter([False, True])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, True))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)

    seen: list[list[str]] = []

    def _adb_ok(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        seen.append(extra)
        return True

    monkeypatch.setattr(provision, "_adb_ok", _adb_ok)
    provision.ensure_frida_server()

    start_cmds = [
        e[1]
        for e in seen
        if e[0] == "shell"
        and len(e) == 2
        and provision._FRIDA_SERVER_REMOTE in e[1]
        and ("setsid" in e[1] or "nohup" in e[1])
    ]
    assert start_cmds, "应有脱离会话的后台启动命令"
    for c in start_cmds:
        assert ">/dev/null" in c  # std{out,err} 被重定向，adb shell 才会立即返回


def test_start_frida_server_su_device_only_root_no_nonroot_race(monkeypatch):
    """su 型设备（adbd 非 root、su 可用，如 MuMu）：只经 su -c 起 **root** 实例，**绝不**再直执
    非 root 起 frida-server。

    根因回归锁：旧实现对每条启动命令既 su -c（root）又直执 adb shell（非 root），两者抢端口
    27042，非 root 实例若先 bind，frida-server 就以非 root 跑 → spawn 全 jailed（"重启成功却
    仍 jailed"）。本用例钉死：su 设备上只起 root、无非 root 竞争者；pkill 用 -x（不自伤）。
    """
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: False)  # adbd 非 root
    monkeypatch.setattr(provision, "_su_uid0", lambda serial=None: True)  # su 可拿 uid=0
    su_cmds: list[str] = []
    direct_starts: list[list[str]] = []

    def _fake_su_ok(cmd, serial=None):  # noqa: ANN001
        su_cmds.append(cmd)
        return True

    def _fake_adb_ok(extra, serial=None, **_kw):  # noqa: ANN001
        joined = " ".join(extra)
        if (
            extra
            and extra[0] == "shell"
            and provision._FRIDA_SERVER_REMOTE in joined
            and ("setsid" in joined or "nohup" in joined)
        ):
            direct_starts.append(extra)  # 记录任何"直执非 root 起 frida-server"
        return True

    monkeypatch.setattr(provision, "_su_ok", _fake_su_ok)
    monkeypatch.setattr(provision, "_adb_ok", _fake_adb_ok)

    assert provision._start_frida_server_background(None) is True
    # 多法杀旧实例（pkill -f 匹配 cmdline + pidof 兜底；MuMu comm 被隐藏时 -x 会漏杀）。
    assert "pkill -f frida-server" in su_cmds
    assert any("pidof frida-server" in c for c in su_cmds)
    assert any("setsid" in c or "nohup" in c for c in su_cmds)  # 经 su 起了 root 实例
    assert direct_starts == []  # **绝不**直执非 root 起 frida-server（关键：不抢端口变 jailed）


def test_su_ok_single_quotes_command_as_one_adb_arg(monkeypatch):
    """核心修复回归锁：su -c 必须把整条命令**单引号包裹成单个 adb shell 参数**，否则
    Superuser.apk/KingUser 型 su 会把 cmd 的 flags（如 pkill 的 -f）当成 su 自己的选项。"""
    seen: list[list[str]] = []

    def _adb_ok(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        seen.append(extra)
        return False  # 全失败，强制把三种 su 形态都走一遍

    monkeypatch.setattr(provision, "_adb_ok", _adb_ok)
    provision._su_ok("pkill -f frida-server")

    # 每条都是 ["shell", "su ... -c '<cmd>'"]：cmd 被单引号包裹，作为单个 adb 参数（不外泄 -f）。
    for extra in seen:
        assert extra[0] == "shell"
        assert len(extra) == 2  # 关键：不是 ["shell","su","-c","pkill","-f",...] 那种会被 su 吞 flags 的形态
        assert "-c '" in extra[1]
        assert "'pkill -f frida-server'" in extra[1]
    forms = [e[1].split(" -c ")[0] for e in seen]
    assert forms == ["su 0 sh", "su", "su 0", "su root sh"]  # 统一 root su 形态全试（兼容性）


def test_su_ok_escapes_inner_single_quotes(monkeypatch):
    """cmd 内含单引号也能安全包裹（POSIX '\\'' 转义），不破坏引号配对。"""
    seen: list[str] = []
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: seen.append(extra[1]) or False)
    provision._su_ok("echo it's ok")
    assert seen
    assert "'echo it'\\''s ok'" in seen[0]


def test_ensure_frida_server_on_progress_called(monkeypatch):
    states = iter([False, True])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, True))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)

    msgs: list[str] = []
    res = provision.ensure_frida_server(on_progress=msgs.append)
    assert res["ok"] is True
    assert msgs  # 至少上报过若干阶段


def test_ensure_frida_server_temp_file_cleaned(monkeypatch):
    """下载临时文件应在 finally 被清理。"""
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: False)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")

    seen: dict[str, str] = {}

    def _fake_dl(url: str, dest: Path, on_progress: Any) -> str:
        seen["dest"] = str(dest)
        return "boom"  # 提前返回，但临时文件已建

    monkeypatch.setattr(provision, "_download_and_extract", _fake_dl)
    provision.ensure_frida_server()
    assert "dest" in seen
    assert not Path(seen["dest"]).exists()


def test_ensure_frida_server_never_raises_on_running_probe_exception(monkeypatch):
    def _boom(serial: str | None = None) -> bool:
        raise RuntimeError("adb exploded")

    monkeypatch.setattr(device, "frida_server_running", _boom)
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "")
    res = provision.ensure_frida_server()
    assert res["ok"] is False  # 不抛


# ---------------------------------------------------------------------------
# subject_hash_old：openssl / cryptography 对拍
# ---------------------------------------------------------------------------


@pytest.fixture
def real_ca_pem(tmp_path) -> Path:
    """用 cryptography 生成一张自签 CA（subject CN=mitmproxy）写成 PEM。"""
    crypto = pytest.importorskip("cryptography")  # noqa: F841
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "mitmproxy"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "mitmproxy"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1))
        .not_valid_after(datetime.datetime(2040, 1, 1))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    pem_path = tmp_path / "mitmproxy-ca-cert.pem"
    pem_path.write_bytes(pem)
    return pem_path


def _expected_hash(pem_path: Path) -> str:
    from cryptography import x509

    cert = x509.load_pem_x509_certificate(pem_path.read_bytes())
    d = hashlib.md5(cert.subject.public_bytes()).digest()
    val = d[0] | d[1] << 8 | d[2] << 16 | d[3] << 24
    return "%08x" % val


def test_subject_hash_via_openssl_parses_output(monkeypatch, tmp_path):
    pem = tmp_path / "ca.pem"
    pem.write_bytes(b"dummy")
    _patch_which(monkeypatch, {"openssl"})
    monkeypatch.setattr(
        provision.subprocess, "run", lambda *a, **k: _FakeCompleted(0, "9a5ba575\n")
    )
    assert provision._hash_via_openssl(pem) == "9a5ba575"


def test_subject_hash_via_openssl_no_openssl_returns_empty(monkeypatch, tmp_path):
    pem = tmp_path / "ca.pem"
    pem.write_bytes(b"dummy")
    _patch_which(monkeypatch, set())
    assert provision._hash_via_openssl(pem) == ""


def test_subject_hash_via_cryptography_md5_le_4bytes(real_ca_pem):
    expected = _expected_hash(real_ca_pem)
    assert provision._hash_via_cryptography(real_ca_pem) == expected


def test_subject_hash_openssl_and_cryptography_agree(monkeypatch, real_ca_pem):
    """对拍：真 openssl（若装）与 cryptography 退路结果一致。"""
    expected = _expected_hash(real_ca_pem)
    crypto_hash = provision._hash_via_cryptography(real_ca_pem)
    assert crypto_hash == expected
    # _subject_hash_old 走优先 openssl，缺则退 cryptography，结果都应等于 expected。
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)  # 强制走 cryptography
    assert provision._subject_hash_old(real_ca_pem) == expected


def test_subject_hash_no_openssl_no_cryptography_error(monkeypatch, tmp_path):
    pem = tmp_path / "ca.pem"
    pem.write_bytes(b"dummy")
    _patch_which(monkeypatch, set())  # 无 openssl

    import builtins

    real_import = builtins.__import__

    def _no_crypto(name: str, *args: Any, **kwargs: Any):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError("no cryptography")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _no_crypto)
    assert provision._subject_hash_old(pem) == ""


# ---------------------------------------------------------------------------
# ensure_mitm_ca
# ---------------------------------------------------------------------------


@pytest.fixture
def fake_ca(monkeypatch, tmp_path) -> Path:
    """让 provision._mitm_ca_path 指向 tmp_path 下一个已存在的假 CA。"""
    ca = tmp_path / "mitmproxy-ca-cert.pem"
    ca.write_bytes(b"-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n")
    monkeypatch.setattr(provision, "_mitm_ca_path", lambda: ca)
    monkeypatch.setattr(provision, "_subject_hash_old", lambda p: "c8750f0d")
    return ca


def test_ensure_mitm_ca_already_trusted_ok(monkeypatch, fake_ca):
    # 系统库 ls 命中 → already_trusted。
    def _adb_ok(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        return extra[:2] == ["shell", "ls"]

    monkeypatch.setattr(provision, "_adb_ok", _adb_ok)
    res = provision.ensure_mitm_ca()
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["action"] == "already_trusted"
    assert res["subject_hash"] == "c8750f0d"
    assert "c8750f0d.0" in res["store_path"]


def test_ensure_mitm_ca_generates_when_missing(monkeypatch, tmp_path):
    ca = tmp_path / "mitmproxy-ca-cert.pem"  # 初始不存在
    monkeypatch.setattr(provision, "_mitm_ca_path", lambda: ca)
    monkeypatch.setattr(provision, "_subject_hash_old", lambda p: "c8750f0d")

    def _gen(ca_path: Path, on_progress: Any) -> bool:
        ca_path.write_bytes(b"generated-pem")
        return True

    monkeypatch.setattr(provision, "_generate_ca", _gen)
    # ls 命中（视作已装）以便走最短成功路径，重点验证"生成被触发"。
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: extra[:2] == ["shell", "ls"])
    res = provision.ensure_mitm_ca()
    assert ca.exists()
    assert res["ca_path"] == str(ca)


def test_ensure_mitm_ca_missing_and_cannot_generate_error(monkeypatch, tmp_path):
    ca = tmp_path / "mitmproxy-ca-cert.pem"
    monkeypatch.setattr(provision, "_mitm_ca_path", lambda: ca)
    monkeypatch.setattr(provision, "_generate_ca", lambda ca_path, on_progress: False)
    res = provision.ensure_mitm_ca()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert any("mitmproxy" in c for c in res["fix_cmd"])


def test_ensure_mitm_ca_hash_unavailable_error(monkeypatch, fake_ca):
    monkeypatch.setattr(provision, "_subject_hash_old", lambda p: "")
    res = provision.ensure_mitm_ca()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "pip install cryptography" in res["fix_cmd"]


def test_ensure_mitm_ca_installs_system_store_ok(monkeypatch, fake_ca):
    # ls 不命中 → 走主路；root/remount/push/chmod 全成功。
    def _adb_ok(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        if extra[:2] == ["shell", "ls"]:
            return False
        return True

    monkeypatch.setattr(provision, "_adb_ok", _adb_ok)
    res = provision.ensure_mitm_ca()
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["action"] == "installed_system"
    assert "/system/etc/security/cacerts/c8750f0d.0" == res["store_path"]


def test_ensure_mitm_ca_falls_back_to_user_store_on_readonly_system(monkeypatch, fake_ca):
    # remount 失败 → 主路不通；用户库 push/cp 成功 → installed_user_store。
    # 关键：用户库路径**不算已信任**（Android 10+ 默认不生效，需 magisk/重启），
    # 故 ok=False、verified=False——避免 doctor 把"已写入待生效"误判为绿（不假成功）。
    def _adb_ok(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        cmd = " ".join(extra)
        if extra[:2] == ["shell", "ls"]:
            return False  # 未已信任
        if extra == ["root"]:
            return True
        # remount 全失败（adb remount / 直执 mount / su mount）→ 系统库主路不通。
        if extra == ["remount"] or "remount" in cmd:
            return False
        # 系统库 cp 不会到（remount 失败短路）；用户库 push 中转 + cp（直执/su）全成功。
        return True

    monkeypatch.setattr(provision, "_adb_ok", _adb_ok)
    res = provision.ensure_mitm_ca()
    # 已写入用户库，但未确证生效 → 不假成功。
    assert res["ok"] is False
    assert res["verified"] is False
    assert res["action"] == "installed_user_store"
    assert "/data/misc/user/0/cacerts-added/c8750f0d.0" == res["store_path"]
    # detail 必须点明"待 magisk/重启生效 + HTTPS 仍密文"，不让用户误以为已 OK。
    assert "magisk" in res["detail"].lower()
    assert "密文" in res["detail"]


def test_ensure_mitm_ca_no_root_returns_error_with_fix_cmd(monkeypatch, fake_ca):
    # 全部 adb_ok 失败（无 root / 离线）→ error + 完整手动命令。
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: False)
    res = provision.ensure_mitm_ca()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "密文" in res["detail"]
    assert res["fix_cmd"]
    joined = "\n".join(res["fix_cmd"])
    assert "c8750f0d.0" in joined
    assert "/system/etc/security/cacerts" in joined


def test_ensure_mitm_ca_never_raises_on_adb_failure(monkeypatch, fake_ca):
    def _boom(extra: list[str], serial: str | None = None, **_kw: object) -> bool:
        raise RuntimeError("adb exploded")

    monkeypatch.setattr(provision, "_adb_ok", _boom)
    # 不抛即通过（函数内不应让 _adb_ok 异常逃逸——但 _adb_ok 自身已吞；
    # 这里直接注入会抛的替身，验证 ensure_mitm_ca 整体不崩——若它直接调替身则需 ensure 容错）。
    try:
        res = provision.ensure_mitm_ca()
    except Exception as exc:  # pragma: no cover - 失败诊断
        pytest.fail(f"ensure_mitm_ca raised: {exc}")
    assert res["ok"] is False


def test_ensure_mitm_ca_on_progress_called(monkeypatch, fake_ca):
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: extra[:2] == ["shell", "ls"])
    msgs: list[str] = []
    provision.ensure_mitm_ca(on_progress=msgs.append)
    assert msgs


# ---------------------------------------------------------------------------
# GUI-ready：无 print / typer / sys.exit；全部返回结构化 dict
# ---------------------------------------------------------------------------


def test_all_functions_return_structured_dict_no_print(monkeypatch, capsys, fake_ca):
    """抽样调用所有对外函数，断言返回结构化 dict 且无 stdout 输出。"""
    monkeypatch.setattr(provision, "_adb", lambda extra, serial=None: _FakeCompleted(0, "arm64-v8a"))
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: extra[:2] == ["shell", "ls"])

    abi = provision.device_abi()
    ver = provision.host_frida_version()
    fs = provision.ensure_frida_server()
    ca = provision.ensure_mitm_ca()

    assert isinstance(abi, str)
    assert isinstance(ver, str)
    for d in (fs, ca):
        assert isinstance(d, dict)
        assert "ok" in d and "action" in d and "detail" in d and "fix_cmd" in d
        assert isinstance(d["fix_cmd"], list)

    captured = capsys.readouterr()
    assert captured.out == ""


def test_module_has_no_forbidden_calls():
    """核心模块禁 print( / typer. / sys.exit( / input(（源码级自检）。"""
    src = Path(provision.__file__).read_text(encoding="utf-8")
    # 去掉 docstring 中关于禁令的说明行后再查，避免误命中注释里的字面量。
    for forbidden in ("print(", "typer.", "sys.exit(", "input("):
        # 允许出现在注释/docstring 的说明里：本测试仅保证没有"裸调用"形态。
        # 简化策略：逐行检查非注释、非纯文档行。
        for line in src.splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith('"') or stripped.startswith("-"):
                continue
            assert forbidden not in line, f"forbidden {forbidden!r} in: {line}"


# 占位：保证 io 导入被使用（部分替身用 BytesIO 风格时引用），避免 ruff F401。
_ = _io.BytesIO


# ---------------------------------------------------------------------------
# GBK 回归：动态 subprocess 必须 encoding=utf-8 + errors=replace
# ---------------------------------------------------------------------------


def test_adb_subprocess_uses_utf8_replace(monkeypatch: pytest.MonkeyPatch) -> None:
    """真机实测 bug 回归：adb/frida 子进程曾因 text=True 缺 encoding，在 Windows 上按
    GBK 解输出，遇非 GBK 字节（如 0xad）崩 _readerthread。锁死：必须传 encoding=utf-8 +
    errors=replace，坏字节降级替换而非崩溃。"""
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")
    captured: dict[str, Any] = {}

    def _spy_run(_args: list[str], **kwargs: Any) -> _FakeCompleted:
        captured.update(kwargs)
        return _FakeCompleted(returncode=0, stdout="ok")

    monkeypatch.setattr(provision.subprocess, "run", _spy_run)
    provision._adb(["devices"])

    assert captured.get("encoding") == "utf-8"
    assert captured.get("errors") == "replace"


def _trust_device_frida_binary(monkeypatch: pytest.MonkeyPatch, sha: str = "ab" * 32) -> None:
    """纵深防御桩：设备端 frida-server 哈希与本机期望一致（重启路径的前置核对）。"""
    monkeypatch.setattr(provision, "_expected_frida_server_sha256", lambda serial=None: sha)
    monkeypatch.setattr(provision, "_remote_file_sha256", lambda serial, path: sha)


def test_ensure_frida_server_restarts_non_root_as_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """真机实测自愈：检测到非 root frida-server → 杀掉以 root 重启，action=restarted_as_root。"""
    monkeypatch.setattr(provision.device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(provision.device, "frida_server_is_root", lambda serial=None: False)
    monkeypatch.setattr(provision, "_frida_binary_present", lambda serial=None: True)  # 二进制已部署
    _trust_device_frida_binary(monkeypatch)
    started: list[object] = []

    def _fake_start(serial: object = None, *, expected_sha256: object = None) -> bool:
        started.append(serial)
        return True  # su/adbd 拿到 root，成功以 root 起起来

    monkeypatch.setattr(provision, "_start_frida_server_background", _fake_start)
    monkeypatch.setattr(provision.time, "sleep", lambda *_a: None)

    res = provision.ensure_frida_server()
    assert res["ok"] is True
    assert res["action"] == "restarted_as_root"
    assert started  # 确实调了重启


def test_ensure_frida_server_does_not_accept_enumeration_only_false_positive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """旧 BUG1：能枚举/磁盘版本存在，但没有可附加 root server 时必须自愈，不能 already_running。"""
    monkeypatch.setattr(provision.device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(provision.device, "frida_server_is_root", lambda serial=None: True)
    probes = iter(
        [
            provision.device.FridaServerProbe(ok=False, detail="没有部署路径对应进程"),
            provision.device.FridaServerProbe(
                ok=True, detail="root + attach ok", pid=4321, version="17.15.3"
            ),
        ]
    )
    monkeypatch.setattr(
        provision.device,
        "frida_server_probe",
        lambda serial=None, expected_version="": next(probes),
    )
    monkeypatch.setattr(provision, "_frida_binary_present", lambda serial=None: True)
    _trust_device_frida_binary(monkeypatch)
    monkeypatch.setattr(provision, "_start_frida_server_background", lambda serial=None, **_kw: True)
    monkeypatch.setattr(provision, "host_frida_version", lambda: "17.15.3")
    monkeypatch.setattr(provision.time, "sleep", lambda *_a: None)

    res = provision.ensure_frida_server()

    assert res["ok"] is True
    assert res["action"] == "restarted_as_root"


def test_ensure_frida_server_running_not_root_reports_honestly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """核心修复：frida-server 在跑但 su 没把它起成 root（root_started=False）→ 不假成功，
    如实 action=running_not_root + ok=False（避免下游白走 spawn 报 jailed 却显示成功）。"""
    monkeypatch.setattr(provision.device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(provision.device, "frida_server_is_root", lambda serial=None: False)
    monkeypatch.setattr(provision, "_frida_binary_present", lambda serial=None: True)  # 二进制已部署
    _trust_device_frida_binary(monkeypatch)
    monkeypatch.setattr(provision, "_start_frida_server_background", lambda serial=None, **_kw: False)
    monkeypatch.setattr(provision, "_su_uid0", lambda serial=None: False)
    monkeypatch.setattr(provision.time, "sleep", lambda *_a: None)

    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "running_not_root"
    assert "jailed" in res["detail"]
    assert res["fix_cmd"]  # 给手动起 root 的命令


def test_ensure_frida_server_running_but_binary_absent_falls_through_to_deploy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """MuMu 实测根因：frida_server_running **误判**"在跑"但 /data/local/tmp/frida-server 根本
    不存在 → 不去重启幽灵二进制 + 假报成功，而是**落到部署流程**（push 二进制 + 以 root 起）。"""
    monkeypatch.setattr(provision.device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(provision.device, "frida_server_is_root", lambda serial=None: False)
    monkeypatch.setattr(provision, "_frida_binary_present", lambda serial=None: False)  # 二进制未部署
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(provision, "_download_and_extract", lambda url, dest, on_progress: "")
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda *_a: None)

    res = provision.ensure_frida_server()
    # 关键：走了部署（push + 起 root），而不是"restarted_as_root"假成功。
    assert res["action"] == "deployed"
    assert res["ok"] is True


def test_ensure_frida_server_already_running_root_no_restart(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """root frida-server 已在跑 → already_running，不重启。"""
    monkeypatch.setattr(provision.device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(provision.device, "frida_server_is_root", lambda serial=None: True)
    started: list[object] = []
    monkeypatch.setattr(
        provision, "_start_frida_server_background", lambda serial=None: started.append(serial)
    )
    res = provision.ensure_frida_server()
    assert res["ok"] is True
    assert res["action"] == "already_running"
    assert not started  # 没重启


# ---------------------------------------------------------------------------
# frida-server 启动前 SHA256 核对（纵深防御：防 shell 权限替换二进制后被 root 拉起）
# ---------------------------------------------------------------------------


def test_start_frida_server_background_rejects_hash_mismatch(monkeypatch):
    """设备端 frida-server SHA256 与期望不符 → 拒绝以 root 启动（返回 False，不发任何启动命令）。"""
    monkeypatch.setattr(provision, "_remote_file_sha256", lambda serial, path: "bb" * 32)
    calls: list[object] = []
    monkeypatch.setattr(provision, "_su_ok", lambda cmd, serial=None: calls.append(cmd) or True)
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: calls.append(extra) or True)

    assert provision._start_frida_server_background(None, expected_sha256="aa" * 32) is False
    assert calls == []  # 连杀旧进程/启动命令都没发


def test_start_frida_server_background_hash_unreadable_proceeds_with_warning(
    monkeypatch,
):
    """设备端哈希读不出（无 sha256sum）→ 记 warning 按未验证继续（不阻断老设备）。"""
    monkeypatch.setattr(provision, "_remote_file_sha256", lambda serial, path: "")
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)

    assert provision._start_frida_server_background(None, expected_sha256="aa" * 32) is True


def test_ensure_frida_server_untrusted_binary_falls_through_to_deploy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """设备端 frida-server 哈希与期望不符 → 不做 root 重启，落部署流程重推校验过的二进制。"""
    payload = b"x" * 100
    pushed_sha = hashlib.sha256(payload).hexdigest()

    def _dl(url: str, dest: Path, on_progress: Any) -> str:
        Path(dest).write_bytes(payload)
        return ""

    monkeypatch.setattr(provision.device, "frida_server_running", lambda serial=None: True)
    monkeypatch.setattr(provision.device, "frida_server_is_root", lambda serial=None: False)
    monkeypatch.setattr(provision, "_frida_binary_present", lambda serial=None: True)
    monkeypatch.setattr(provision, "_expected_frida_server_sha256", lambda serial=None: "aa" * 32)
    # 第一次调用（重启路径核对）返回不符值 → 不信任；之后（部署路径核对）返回与 push 一致。
    remote_shas = iter(["bb" * 32])
    monkeypatch.setattr(
        provision,
        "_remote_file_sha256",
        lambda serial, path: next(remote_shas, pushed_sha),
    )
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(provision, "_download_and_extract", _dl)
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda *_a: None)
    started: list[object] = []
    monkeypatch.setattr(
        provision,
        "_start_frida_server_background",
        lambda serial=None, **_kw: started.append(serial) or True,
    )

    res = provision.ensure_frida_server()
    # 关键：不走 restarted_as_root；部署路径会以期望哈希再调一次启动（此处被桩掉）。
    assert res["action"] == "deployed"
    assert res["ok"] is True
    assert started  # 部署路径确实发起了启动


def test_ensure_frida_server_deploy_rejects_remote_hash_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """部署路径：push 后设备端哈希与本次推送字节不一致 → 拒绝以 root 启动，报 error。"""
    states = iter([False])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, False))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "16.5.9")
    monkeypatch.setattr(
        provision, "_download_and_extract", lambda url, dest, on_progress: ""
    )
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    # 设备端返回一个与 push 字节不同的哈希 → 正向不匹配。
    monkeypatch.setattr(provision, "_remote_file_sha256", lambda serial, path: "cd" * 32)
    started: list[object] = []
    monkeypatch.setattr(
        provision,
        "_start_frida_server_background",
        lambda serial=None, **_kw: started.append(serial) or True,
    )
    monkeypatch.setattr(provision.time, "sleep", lambda *_a: None)

    res = provision.ensure_frida_server()
    assert res["ok"] is False
    assert res["action"] == "error"
    assert "SHA256" in res["detail"]
    assert started == []  # 拒绝启动


# ---------------------------------------------------------------------------
# install_apk：dynamic spawn 前置（adb install -r -t -g）
# ---------------------------------------------------------------------------


def test_install_apk_success(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "x.apk"
    apk.write_bytes(b"PK\x03\x04")
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(
        provision.subprocess, "run", lambda *a, **k: _FakeCompleted(0, "Success\n")
    )
    res = provision.install_apk(str(apk))
    assert res["ok"] is True


def test_install_apk_signature_conflict_hints_uninstall(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    apk = tmp_path / "x.apk"
    apk.write_bytes(b"PK")
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(
        provision.subprocess,
        "run",
        lambda *a, **k: _FakeCompleted(
            1, "", "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]"
        ),
    )
    res = provision.install_apk(str(apk))
    assert res["ok"] is False
    assert "uninstall" in res["detail"]


def test_install_apk_no_adb(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "x.apk"
    apk.write_bytes(b"PK")
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "")
    assert provision.install_apk(str(apk))["ok"] is False


def test_install_apk_missing_file(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")
    assert provision.install_apk("/no/such/file.apk")["ok"] is False


# ---------------------------------------------------------------------------
# uninstall_app：批量分析逐个收尾（adb uninstall <pkg>，只卸本批装的）
# ---------------------------------------------------------------------------


def test_uninstall_app_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(
        provision.subprocess, "run", lambda *a, **k: _FakeCompleted(0, "Success\n")
    )
    res = provision.uninstall_app("com.evil.app")
    assert res["ok"] is True


def test_uninstall_app_builds_adb_uninstall_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")

    def _capture(args: list[str], **k: object) -> _FakeCompleted:
        captured["args"] = args
        return _FakeCompleted(0, "Success\n")

    monkeypatch.setattr(provision.subprocess, "run", _capture)
    provision.uninstall_app("com.evil.app", serial="emulator-5554")
    assert captured["args"] == [
        "/usr/bin/adb", "-s", "emulator-5554", "uninstall", "com.evil.app"
    ]


def test_uninstall_app_no_adb(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "")
    assert provision.uninstall_app("com.evil.app")["ok"] is False


def test_uninstall_app_empty_package_rejected_without_adb_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")

    def _boom(*a: object, **k: object) -> _FakeCompleted:
        raise AssertionError("空包名不应触达 subprocess")

    monkeypatch.setattr(provision.subprocess, "run", _boom)
    assert provision.uninstall_app("")["ok"] is False


def test_uninstall_app_failure_not_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")
    monkeypatch.setattr(
        provision.subprocess,
        "run",
        lambda *a, **k: _FakeCompleted(1, "", "Failure [DELETE_FAILED_INTERNAL_ERROR]"),
    )
    res = provision.uninstall_app("com.evil.app")
    assert res["ok"] is False
    assert "DELETE_FAILED" in res["detail"]


def test_uninstall_app_timeout_not_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(provision.tools, "adb_path", lambda: "/usr/bin/adb")

    def _timeout(*a: object, **k: object) -> _FakeCompleted:
        raise provision.subprocess.TimeoutExpired(cmd="adb", timeout=60)

    monkeypatch.setattr(provision.subprocess, "run", _timeout)
    assert provision.uninstall_app("com.evil.app")["ok"] is False


# ---------------------------------------------------------------------------
# _extract_xz_to：lzma 解压抽取（含体积下限兜底，不抛）
# ---------------------------------------------------------------------------


def test_extract_xz_to_success_writes_file(tmp_path: Path) -> None:
    """合法 .xz（解压后体积 ≥ 下限）→ 解压成功写盘，返回 ''。"""
    payload = b"\x7fELF" + b"\x00" * 1_100_000
    compressed = lzma.compress(payload)
    dest = tmp_path / "frida-server.bin"
    err = provision._extract_xz_to(compressed, dest)
    assert err == ""
    assert dest.exists()
    assert dest.read_bytes() == payload


def test_extract_xz_to_too_small_returns_error_no_raise(tmp_path: Path) -> None:
    """解压后体积过小（< 下限）→ 返回错误串、不写盘、不抛（挡截断/投毒）。"""
    compressed = lzma.compress(b"tiny")
    dest = tmp_path / "frida-server.bin"
    err = provision._extract_xz_to(compressed, dest)
    assert err != ""
    assert "体积" in err
    assert not dest.exists()


def test_extract_xz_to_bad_xz_returns_error_no_raise(tmp_path: Path) -> None:
    """非法 .xz 字节 → 返回错误串不抛。"""
    dest = tmp_path / "frida-server.bin"
    err = provision._extract_xz_to(b"not-valid-xz-bytes", dest)
    assert err != ""
    assert "lzma" in err
    assert not dest.exists()


# ---------------------------------------------------------------------------
# _bundled_frida_server_xz：frozen 时优先用内置 .xz（免下载）
# ---------------------------------------------------------------------------


def test_bundled_frida_server_xz_found_when_frozen(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """frozen + _internal/frida-servers/ 下有对应 .xz → 返回其路径。"""
    internal = tmp_path / "_internal"
    fs_dir = internal / "frida-servers"
    fs_dir.mkdir(parents=True)
    xz = fs_dir / "frida-server-17.11.0-android-arm64.xz"
    xz.write_bytes(b"\x00")
    # frozen=True 且 _MEIPASS 指向 _internal（onedir 实际布局）。
    monkeypatch.setattr(tools, "frozen", lambda: True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(internal), raising=False)
    got = provision._bundled_frida_server_xz("17.11.0", "arm64")
    assert got is not None
    assert got == xz


def test_bundled_frida_server_xz_missing_file_returns_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """frozen 但内置无对应 ABI 的 .xz → None（回退下载）。"""
    internal = tmp_path / "_internal"
    (internal / "frida-servers").mkdir(parents=True)
    monkeypatch.setattr(tools, "frozen", lambda: True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(internal), raising=False)
    assert provision._bundled_frida_server_xz("17.11.0", "x86") is None


def test_bundled_frida_server_xz_not_frozen_returns_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """非 frozen（源码态）→ 无内置，恒 None（走下载兜底）。"""
    monkeypatch.setattr(tools, "frozen", lambda: False)
    assert provision._bundled_frida_server_xz("17.11.0", "arm64") is None


# ---------------------------------------------------------------------------
# _ensure_frida_server_impl：部署优先用内置，缺则回退下载
# ---------------------------------------------------------------------------


def test_ensure_frida_server_prefers_bundled_no_download(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """内置有对应 .xz → 用内置解压部署，**完全跳过 github 下载**（requests 不被调用）。"""
    states = iter([False, True])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, True))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "17.11.0")

    # 造一个内置 .xz（合法、解压后够大）。
    xz = tmp_path / "frida-server-17.11.0-android-arm64.xz"
    xz.write_bytes(lzma.compress(b"\x7fELF" + b"\x00" * 1_100_000))
    monkeypatch.setattr(provision, "_bundled_frida_server_xz", lambda ver, fabi: xz)

    # requests 一旦被调用就炸 —— 断言走内置时绝不下载。
    import requests

    def _boom_get(*a: Any, **k: Any) -> None:
        raise AssertionError("走内置时不应调用 requests.get（应免下载）")

    monkeypatch.setattr(requests, "get", _boom_get)
    # _download_and_extract 也不应被调用。
    monkeypatch.setattr(
        provision,
        "_download_and_extract",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("不应走下载兜底")),
    )

    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)

    msgs: list[str] = []
    res = provision.ensure_frida_server(on_progress=msgs.append)
    assert res["ok"] is True
    assert res["action"] == "deployed"
    assert res["version"] == "17.11.0"
    assert any("内置" in m for m in msgs)  # 上报了"使用内置 frida-server"


def test_ensure_frida_server_falls_back_to_download_when_no_bundled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """内置无对应 ABI（_bundled_frida_server_xz→None）→ 回退调 _download_and_extract。"""
    states = iter([False, True])
    monkeypatch.setattr(device, "frida_server_running", lambda serial=None: next(states, True))
    monkeypatch.setattr(provision, "device_abi", lambda serial=None: "arm64-v8a")
    monkeypatch.setattr(provision, "host_frida_version", lambda: "17.11.0")
    monkeypatch.setattr(provision, "_bundled_frida_server_xz", lambda ver, fabi: None)

    called: dict[str, str] = {}

    def _fake_dl(url: str, dest: Path, on_progress: Any) -> str:
        called["url"] = url
        return ""  # 下载成功

    monkeypatch.setattr(provision, "_download_and_extract", _fake_dl)
    monkeypatch.setattr(provision, "_adb_ok", lambda extra, serial=None, **_kw: True)
    monkeypatch.setattr(provision, "_adbd_is_root", lambda serial=None: True)
    monkeypatch.setattr(provision.time, "sleep", lambda s: None)

    res = provision.ensure_frida_server()
    assert res["ok"] is True
    assert res["action"] == "deployed"
    assert "url" in called  # 回退确实走了下载
    assert "android-arm64.xz" in called["url"]


# ---------------------------------------------------------------------------
# ★codex 真机 BUG4：su 型设备每条 root 命令因首探 adb shell 失败刷假的「adb 非零退出」告警；
#   复审加固：adb-root 无 su 设备上首探是权威执行，其真 stderr 不能被降噪吞掉。
# ---------------------------------------------------------------------------
def test_adb_root_shell_no_false_warning_on_su_fallback(monkeypatch, caplog) -> None:
    """首探 adb shell 失败（非 root adbd）→ su 成功；不刷任何告警（codex BUG4 核心降噪）。"""

    def _fake_adb(extra, serial=None):  # noqa: ANN001, ANN202
        # su 路径成功；直接 adb shell 首探返回非零（模拟 [ id -u ] || exit 1 非 root 退 1）。
        if len(extra) >= 2 and extra[1].startswith("su"):
            return _FakeCompleted(0, "", "")
        return _FakeCompleted(1, "", "not root")

    monkeypatch.setattr(provision, "_adb", _fake_adb)
    with caplog.at_level(logging.WARNING, logger="fxapk.dynamic.provision"):
        assert provision._adb_root_shell("kill -INT 123", None) is True
    joined = " ".join(r.getMessage() for r in caplog.records)
    assert "adb 非零退出" not in joined and "root 命令失败" not in joined  # 首探失败静默、su 成功


def test_adb_root_shell_recovers_real_stderr_when_both_fail(monkeypatch, caplog) -> None:
    """★复审加固：adb-root 无 su 设备——首探权威执行失败且 su 也失败。首探真 stderr 不被吞（留 DEBUG 可查），
    两路皆败补一条 WARNING 指向它。"""

    def _fake_adb(extra, serial=None):  # noqa: ANN001, ANN202
        if len(extra) >= 2 and extra[1].startswith("su"):
            return _FakeCompleted(127, "", "su: not found")  # 无 su → 误导性 su-not-found
        return _FakeCompleted(1, "", "avc: denied write /system")  # 首探权威执行的真因

    monkeypatch.setattr(provision, "_adb", _fake_adb)
    with caplog.at_level(logging.DEBUG, logger="fxapk.dynamic.provision"):
        assert provision._adb_root_shell("cp /a /system/b", None) is False
    debug_txt = " ".join(r.getMessage() for r in caplog.records if r.levelno == logging.DEBUG)
    warn_txt = " ".join(r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING)
    assert "avc: denied write /system" in debug_txt  # 首探真 stderr 保留在 DEBUG、未被吞
    assert "均失败" in warn_txt  # 两路皆败补 WARNING 指向 DEBUG
