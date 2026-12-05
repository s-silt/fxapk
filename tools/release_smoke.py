"""发版前对核心 wheel 跑一遍用户会走的离线路径。

本脚本不核验发布清单（8 个发行包、16 份归档及 SHA256SUMS.txt）。
归档清单由 release_preflight 核验，插件 wheel 由 release_plugin_smoke 验证。

在**已装好该 wheel 的干净环境**里执行（用 ``python -I`` 隔离源码树）::

    /tmp/smoke/bin/python -I tools/release_smoke.py --expect-version 2.2.0

步骤：隔离 venv 与本地 wheel 来源校验 → CLI/模块路径归属隔离环境 → 版本与
``selfcheck --offline`` 校验 → 合成 APK 离线分析 → digest → 证据打包 → 校验 →
单字节损坏副本校验必须非零。
只用标准库造合成夹具，不联网、不碰设备。任一步失败即非零退出，发版流程据此不上传。
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def _require_local_wheel(dist: importlib.metadata.Distribution) -> None:
    raw_origin = dist.read_text("direct_url.json")
    try:
        origin = json.loads(raw_origin) if raw_origin else None
    except ValueError as exc:
        raise SystemExit("fxapk 缺少有效的本地 wheel direct_url.json 元数据") from exc
    if not (
        isinstance(origin, dict)
        and isinstance(origin.get("archive_info"), dict)
        and "dir_info" not in origin
        and isinstance(origin.get("url"), str)
        and origin["url"].startswith("file://")
        and origin["url"].endswith(".whl")
    ):
        raise SystemExit("fxapk 必须来自本地预构建 .whl 安装")


def _fxapk(prefix: Path, checkout: Path) -> Path:
    exe = Path(sys.executable).parent / ("fxapk.exe" if os.name == "nt" else "fxapk")
    if not exe.is_file():
        raise SystemExit("当前环境没有 fxapk 命令")
    resolved = exe.resolve()
    if not resolved.is_relative_to(prefix) or resolved.is_relative_to(checkout):
        raise SystemExit(f"fxapk 命令不来自隔离 venv：{resolved}")
    return exe


def _sanitized_env(root: Path) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key.upper()
        in {"PATH", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "LANG", "LC_ALL"}
    }
    for key in (
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "TMP",
        "TEMP",
        "TMPDIR",
    ):
        env[key] = str(root)
    env.update(PYTHONUTF8="1", NO_COLOR="1")
    return env


def _run(
    args: list[str],
    *,
    root: Path,
    expect_zero: bool = True,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        args,
        cwd=root,
        env=_sanitized_env(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    if expect_zero and proc.returncode != 0:
        raise SystemExit(f"命令失败（{proc.returncode}）：{args}\n{proc.stderr[-2000:]}")
    return proc


def _extract_import_path(detail: str) -> str:
    start_marker = "import_path="
    end_marker = " distribution="
    start = detail.find(start_marker)
    if start < 0:
        return ""
    start += len(start_marker)
    end = detail.find(end_marker, start)
    return detail[start:end].strip() if end > start else ""


def _synthetic_apk(path: Path) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", '<manifest package="com.example.synthetic"/>')
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 200)
        zf.writestr("assets/config.json", '{"api":"https://api.example.com/v1"}')


def _corrupt_first_member(src: Path, dst: Path) -> None:
    data = bytearray(src.read_bytes())
    with zipfile.ZipFile(src) as zf:
        info = next(
            (item for item in zf.infolist() if not item.is_dir() and item.compress_size > 0),
            None,
        )
    if info is None:
        raise SystemExit("归档没有可供完整性校验的常规成员")
    header = info.header_offset
    if data[header : header + 4] != b"PK\x03\x04":
        raise SystemExit("无法定位归档首成员本地文件头")
    name_len = int.from_bytes(data[header + 26 : header + 28], "little")
    extra_len = int.from_bytes(data[header + 28 : header + 30], "little")
    payload_start = header + 30 + name_len + extra_len
    offset = payload_start + min(1, info.compress_size - 1)
    if offset >= len(data):
        raise SystemExit("归档首成员载荷偏移越界")
    data[offset] ^= 0xFF
    dst.write_bytes(bytes(data))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--expect-version", required=True)
    ns = parser.parse_args(argv)

    if not sys.flags.isolated or sys.prefix == sys.base_prefix:
        raise SystemExit("必须在隔离 venv 中以 python -I 运行 release_smoke.py")

    prefix = Path(sys.prefix).resolve()
    checkout = Path(__file__).resolve().parents[1]

    core = importlib.metadata.distribution("fxapk")
    _require_local_wheel(core)
    if core.version != ns.expect_version:
        raise SystemExit(f"分发版本不符：期望 {ns.expect_version}，实际 {core.version!r}")
    if core.metadata.get_all("License-Expression", []) != ["MIT"]:
        raise SystemExit("核心 wheel 缺少 License-Expression: MIT 元数据")

    cli_spec = importlib.util.find_spec("fxapk.cli")
    if cli_spec is None or cli_spec.origin is None:
        raise SystemExit("无法定位已安装的 fxapk.cli 模块")
    cli_origin = Path(cli_spec.origin).resolve()
    if not cli_origin.is_relative_to(prefix) or cli_origin.is_relative_to(checkout):
        raise SystemExit("fxapk 来自源码树或隔离 venv 之外，而不是已安装的 wheel")
    if importlib.util.find_spec("apkscan") is not None:
        raise SystemExit("wheel 仍带有 apkscan 导入包")

    fxapk_exe = _fxapk(prefix, checkout)
    if shutil.which("apkscan", path=str(Path(sys.executable).parent)):
        raise SystemExit("wheel 仍注册了 apkscan 命令别名")

    with tempfile.TemporaryDirectory(prefix="fxapk-release-smoke-") as tmp:
        root = Path(tmp)
        version = _run([str(fxapk_exe), "--version"], root=root).stdout.strip()
        if version != f"fxapk {ns.expect_version}":
            raise SystemExit(f"版本不符：期望 fxapk {ns.expect_version}，实际 {version!r}")
        _run([str(fxapk_exe), "--version-verbose"], root=root)

        selfcheck_proc = _run([str(fxapk_exe), "selfcheck", "--offline"], root=root)
        selfcheck_payload = json.loads(selfcheck_proc.stdout)
        if not isinstance(selfcheck_payload, dict) or selfcheck_payload.get("ok") is not True:
            raise SystemExit("selfcheck --offline 未通过")
        components = {
            row["name"]: row
            for row in selfcheck_payload.get("components", [])
            if isinstance(row, dict) and isinstance(row.get("name"), str)
        }
        version_row = components.get("version")
        if not isinstance(version_row, dict) or version_row.get("status") != "ok":
            raise SystemExit("selfcheck --offline 的 version 组件状态异常")
        import_path = _extract_import_path(str(version_row.get("detail", "")))
        if not import_path or not Path(import_path).resolve().is_relative_to(prefix):
            raise SystemExit(f"已安装 CLI 的 import_path 不在隔离 venv 内：{import_path!r}")
        if (components.get("online-enrichment") or {}).get("status") != "disabled":
            raise SystemExit("selfcheck --offline 未跳过 online-enrichment")
        if (components.get("device") or {}).get("status") != "disabled":
            raise SystemExit("selfcheck --offline 未跳过 device 探测")

        apk = root / "synthetic.apk"
        _synthetic_apk(apk)
        expected_sha256 = hashlib.sha256(apk.read_bytes()).hexdigest()
        out = root / "out"
        _run([str(fxapk_exe), "analyze", str(apk), "--offline", "--out", str(out)], root=root)
        report_path = out / "synthetic.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise SystemExit("analyze 产出的报告顶层不是 JSON 对象")
        meta = report.get("meta")
        if not isinstance(meta, dict) or meta.get("sample_sha256") != expected_sha256:
            raise SystemExit("报告的 sample_sha256 与合成 APK 不符")
        if meta.get("online") is not False:
            raise SystemExit("离线分析报告中 meta 的 online 标记不为 False")

        digest_proc = _run([str(fxapk_exe), "digest", str(report_path)], root=root)
        digest_payload = json.loads(digest_proc.stdout)
        if not isinstance(digest_payload, dict) or digest_payload.get("sha256") != expected_sha256:
            raise SystemExit("digest 摘要的 sha256 与合成 APK 不符")

        archive = root / "evidence.zip"
        _run([str(fxapk_exe), "evidence", "pack", str(out), "--out", str(archive)], root=root)
        verified = _run([str(fxapk_exe), "evidence", "verify", str(archive)], root=root)
        if json.loads(verified.stdout.strip().splitlines()[-1]).get("state") != "verified":
            raise SystemExit(f"证据校验未通过：{verified.stdout[-500:]}")

        bad = root / "evidence-corrupt.zip"
        _corrupt_first_member(archive, bad)
        rejected = _run(
            [str(fxapk_exe), "evidence", "verify", str(bad)],
            root=root,
            expect_zero=False,
        )
        if rejected.returncode == 0:
            raise SystemExit("损坏的证据归档通过了校验")
        err_lines = [line for line in rejected.stderr.strip().splitlines() if line.strip()]
        if not err_lines or json.loads(err_lines[-1]).get("state") != "failed":
            raise SystemExit(f"损坏归档未产出 failed 校验回执：{rejected.stderr[-500:]}")

    print(f"release smoke OK：{version}；损坏归档退出码 {rejected.returncode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
